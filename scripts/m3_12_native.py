"""Fail-closed native operations on the independently enrolled production successor."""

from __future__ import annotations

import fcntl
import os
import re
import subprocess
import sys
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from lowerduckpond_static_host_agent.caddy_admin import _running_caddy_service_identity
from lowerduckpond_static_host_agent.caddy_startup import CaddyStartupStore
from lowerduckpond_static_host_agent.durable import DurableDirectory
from lowerduckpond_static_host_agent.entrypoints import _open_caddy_control_runtime
from lowerduckpond_static_host_agent.first_canary import VIEW, fence_worker_view, project_launch
from lowerduckpond_static_host_agent.host_restore_gate import require_restore_admission
from lowerduckpond_static_host_agent.locks import LockName, StateBusyError
from lowerduckpond_static_host_agent.platform_launch import (
    LAUNCH,
    _launch_bytes,
    _optional,
    initialize_launch,
    verify_launch,
)
from lowerduckpond_static_host_agent.repository import StateRecordPath, StateRepository
from lowerduckpond_static_host_agent.successor_rollback import PhysicalRollback, _generation

from scripts import m3_11_production_initialize as locks
from scripts import m3_11_production_lease as lease
from scripts import m3_11_production_observe as predecessor_state
from scripts import m3_11_production_probe as probe
from scripts import m3_11_production_records as predecessor_records
from scripts.m3_11_playbook_recap import MAX_RECEIPT_BYTES, validate_recap
from scripts.m3_12_canary_recap import recap_context as recovery_recap_context
from scripts.m3_12_canary_recap import recovery_recap_interval
from scripts.m3_12_contracts import (
    CANARY_DROPLET,
    CANARY_PREDECESSOR_HEAD,
    CANARY_TRANSACTION,
    FIRST_CANARY,
    LIVE_EVIDENCE_AGE,
    MAX_RECORD_BYTES,
    AdmissionContext,
    Document,
    Evidence,
    ValidationError,
    decode,
    decode_launch_admission,
    digest,
    encode,
    instant,
    receipt_time,
    require,
    require_canary_binding,
    require_canary_decision,
    validate_admission,
    validate_launch,
)
from scripts.m3_12_successor import (
    CONFIGURATION_PHASES,
    accepted_predecessor,
    guard_configuration,
    stage_configuration,
)
from scripts.m3_12_successor_journal import Snapshot, SuccessorJournal
from scripts.m3_12_transaction import Reconciliation, RollbackReadback

RUNTIME = Path("/run/lowerduckpond-m3-12")
LEASE = RUNTIME / "lease"
UNIT = "lowerduckpond-m3-12-action.service"
ROOT = Path("/var/lib/lowerduckpond/convergence/m3-12")
STATE = Path("/var/lib/lowerduckpond/static")
SELECTION = Path("/opt/lowerduckpond/static-host-agent/current")
PREDECESSOR = ROOT.parent / "m3-11"
CANDIDATE = Path("/opt/lowerduckpond/static-host-agent")
PUBLICATION = Path("/etc/lowerduckpond/static-publication.json")
REQUIRE_CGROUP = Path("/proc/self/cgroup")
CGROUP_EVENTS = Path("/sys/fs/cgroup/system.slice") / UNIT / "cgroup.events"
HEX_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
CANARY_PLAYBOOK_HOST = "lowerduckpond_production_01"


@dataclass(frozen=True)
class NativeAuthority:
    context: AdmissionContext
    predecessor: str
    candidate: Document
    platform: Document
    preflight: Document


def read_enrollment(journal: SuccessorJournal, target: Document) -> Document:
    """Match root-enrolled host identity, not hostname or transport arguments."""
    require(not os.path.lexists("/.dockerenv"), "production-enrollment-is-disposable")
    raw = journal.read("enrollment.json")
    record = decode_json_object(raw)
    from scripts.m3_12_droplet_observe import (  # noqa: PLC0415 - native guest admission only
        production_enrollment_machine_sha256,
    )

    require(
        raw == encode(record)
        and record
        == {
            "format": "lowerduckpond-m3-12-production-enrollment-v1",
            "machineSha256": production_enrollment_machine_sha256(journal.owner),
            "inventorySha256": target["inventorySha256"],
            "leaseDomainSha256": target["leaseDomainSha256"],
        }
        and digest(record) == target["enrollmentSha256"],
        "native-production-host-changed",
    )
    return record


def decode_json_object(raw: bytes) -> Document:
    from lowerduckpond_static_contracts import decode_json_object as decode_object  # noqa: PLC0415

    return decode_object(raw)


def read_authority(journal: SuccessorJournal, token: str) -> NativeAuthority:
    """Reopen first-canary authority after contention on its namespace read."""
    lease.require_action(LEASE, owner=0, token=token)
    snapshot = journal.snapshot()
    while True:
        try:
            return _read_authority(journal, token, snapshot)
        except StateBusyError as error:
            if (
                str(error) != f"{LockName.TENANT_STATE.filename} is busy"
                or decode(snapshot.original, "transaction")["transactionId"] != CANARY_TRANSACTION
            ):
                raise
        # Drop the state lock before rechecking authority. The caller still
        # owns the only action and has not executed its command.
        with StateRepository(STATE, expected_owner=journal.owner) as repository:
            repository.read(StateRecordPath.platform_namespace(), blocking=True)
        lease.require_action(LEASE, owner=0, token=token)
        require(journal.snapshot() == snapshot, "native-successor-authority-changed-while-waiting")


def _read_authority(journal: SuccessorJournal, token: str, snapshot: Snapshot) -> NativeAuthority:
    """Read P4/P5 evidence from protected custody and reobserve the actual host."""
    original = decode(snapshot.original, "transaction")
    target = decode(journal.read("target.json"), "target")
    candidate = decode(journal.read("candidate.json"), "candidate")
    platform = decode(journal.read("platform.json"), "platform")
    require(
        target["targetKind"] == "production-host" and target["purpose"] == "production",
        "native-production-purpose-required",
    )
    read_enrollment(journal, target)
    predecessor_raw = predecessor_records.operate(PREDECESSOR, ["read"], b"", owner=0)
    predecessor_chain = predecessor_records.decode(predecessor_raw)
    prior, previous = accepted_predecessor(predecessor_chain)
    canary = original["transactionId"] == CANARY_TRANSACTION
    lease_sha = sha256(token.encode()).hexdigest()
    now = datetime.now(UTC)
    if canary:
        from scripts.m3_12_canary_enrollment import read_bound_invocation  # noqa: PLC0415

        invocation, preflight = read_bound_invocation(journal, lease_sha, now)
    else:
        invoked_raw = journal.read("invocation.json")
        invocation = decode_json_object(invoked_raw)
        key = invocation["preflightSha256"]
        preflight = Evidence({key: evidence_bytes(journal, key)}).read(key, "receipt")
        require(
            invoked_raw == encode(invocation)
            and set(invocation)
            == {
                "format",
                "transactionSha256",
                "invocationId",
                "leaseSha256",
                "preflightSha256",
                "qualifiedDisposablePlatformSha256",
            }
            and invocation["format"] == "lowerduckpond-m3-12-native-invocation-v1",
            "native-successor-invocation-changed",
        )
    require(
        invocation["transactionSha256"] == snapshot.history.transaction_sha256
        and invocation["leaseSha256"] == lease_sha
        and not os.path.lexists(ROOT / "revoked"),
        "native-successor-invocation-changed",
    )
    binding = original["binding"]
    require(
        binding["targetSha256"] == digest(target)
        and binding["candidateSha256"] == digest(candidate)
        and binding["platformSha256"] == digest(platform)
        and target["predecessorSha256"] == original["predecessorSha256"] == prior
        and target["successorProposalSha256"] == original["originalProposalSha256"]
        and target["leaseDomainSha256"] == original["leaseDomainSha256"],
        "native-successor-original-changed",
    )
    selected = SELECTION.resolve(strict=True)
    require(
        SELECTION.is_symlink()
        and selected
        in {
            CANDIDATE / previous["candidate"]["artifact_sha256"],
            CANDIDATE / candidate["hostAgentSha256"],
        },
        "native-successor-artifact-changed",
    )
    with StateRepository(STATE, expected_owner=0) as repository:
        namespace = repository.read(StateRecordPath.platform_namespace()).document
    require(digest(namespace) == platform["namespaceSha256"], "native-successor-namespace-changed")

    completed = instant(preflight["finishedAt"])
    require(
        preflight["kind"] == "live-preflight"
        and preflight["binding"] == binding
        and preflight["invocationId"] == invocation["invocationId"]
        and instant(preflight["oldestSupportingAt"])
        <= instant(preflight["startedAt"])
        <= completed
        <= now
        and (
            not snapshot.history.pending
            or snapshot.phases[-1]["invocationId"] != invocation["invocationId"]
            or completed <= snapshot.history.recorded_at
        ),
        "native-current-preflight-required",
    )
    context = AdmissionContext(
        now=now,
        invocation_id=invocation["invocationId"],
        enrolled_target=target,
        candidate_sha256=digest(candidate),
        platform_sha256=digest(platform),
        authority_sha256=original["authorizationSha256"],
        lease_sha256=lease_sha,
        run_id=binding["runId"],
        active_authority=True,
        revoked=False,
        tenant_history=False,
        tenant_generation=False,
        unfinished_lifecycle=False,
        production_identifiers=frozenset(),
        qualified_disposable_platform_sha256=invocation.get("qualifiedDisposablePlatformSha256"),
        transaction_id=original["transactionId"],
        predecessor_transaction=previous["transaction_id"],
        predecessor_head=sha256(predecessor_chain[-1][1]).hexdigest(),
    )
    if canary:
        decision = Evidence(
            {context.authority_sha256: evidence_bytes(journal, context.authority_sha256)}
        ).read(context.authority_sha256, "first-canary-decision")
        require_canary_decision(decision, target, binding, context)
        from scripts.m3_12_droplet_observe import host_identity, metadata_identity  # noqa: PLC0415

        require(
            metadata_identity()[0] == CANARY_DROPLET
            and host_identity() == decision["hostIdentity"],
            "first-canary-wrong-guest",
        )
    return NativeAuthority(context, prior, candidate, platform, preflight)


def evidence_bytes(journal: SuccessorJournal, key: str) -> bytes:
    require(
        isinstance(key, str) and HEX_SHA.fullmatch(key) is not None,
        "native-successor-evidence-key-invalid",
    )
    raw = journal.read("evidence-" + key + ".json")
    require(sha256(raw).hexdigest() == key, "native-successor-evidence-changed")
    return raw


def gate(journal: SuccessorJournal, raw: bytes, token: str) -> str:
    trusted = read_authority(journal, token)
    return guard_configuration(
        journal,
        decode_json_object(raw),
        trusted.context,
        predecessor_sha256=trusted.predecessor,
        candidate=trusted.candidate,
        state=STATE,
        directory=ROOT,
    )


def _launch_effect_absent() -> bool:
    return not (
        os.path.lexists(STATE.joinpath(*LAUNCH))
        or any(
            os.path.lexists(ROOT / name)
            for name in ("admission.json", "launch-intent.json", "launch-receipt.json", VIEW)
        )
    )


def launch(journal: SuccessorJournal, token: str) -> Document:
    snapshot = journal.snapshot()
    require(
        snapshot.history.phase == "durable-launch"
        and snapshot.history.pending
        and len(snapshot.rollbacks) % 2 == 0,
        "native-successor-launch-not-pending",
    )
    trusted = read_authority(journal, token)
    selected = CANDIDATE / trusted.candidate["hostAgentSha256"]
    require(
        SELECTION.resolve(strict=True) == selected
        and (
            (
                snapshot.phases[-1]["leaseSha256"] == trusted.context.lease_sha256
                and snapshot.phases[-1]["invocationId"] == trusted.context.invocation_id
            )
            or os.path.lexists(ROOT / "launch-intent.json")
        ),
        "native-successor-activation-not-current",
    )
    raw = journal.read("prepared-admission.json")
    admission = decode_launch_admission(raw)

    direct = admission["prerequisites"]
    require(
        direct["livePreflight"] == digest(trusted.preflight),
        "native-successor-admission-preflight-changed",
    )
    # Restrict the wait to the first initializer. Existing launch bytes are
    # reconciled by the original same-intent recovery path.
    canary = admission["format"] == FIRST_CANARY
    first_canary_launch = canary and _launch_effect_absent()
    if first_canary_launch:
        pin = journal.read("preceding-generation.json")
        dark = (_dark_publication(), _running_caddy_service_identity())
    require_dark_health()
    evidence = admission_evidence(journal, admission)
    if canary:
        pending = snapshot.phases[-1]
        require(
            pending["evidenceSha256"] == pending["stageConfigurationSha256"] == digest(admission),
            "native-successor-launch-admission-changed",
        )
    require_launch_backup(journal, snapshot, trusted, admission, evidence)

    def reopen_lease() -> AdmissionContext:
        # The native initializer already owns tenant-state; avoid nested access.
        lease.require_action(LEASE, owner=0, token=token)
        require(not os.path.lexists(ROOT / "revoked"), "native-successor-invocation-revoked")
        if first_canary_launch:
            _require_only_readback_process()
            require(
                journal.snapshot() == snapshot
                and SELECTION.is_symlink()
                and SELECTION.resolve(strict=True) == selected
                and _launch_effect_absent()
                and journal.read("prepared-admission.json") == raw
                and journal.read("preceding-generation.json") == pin
                and (_dark_publication(), _running_caddy_service_identity()) == dark,
                "first-canary-launch-changed-while-waiting",
            )
            # The admission check inside the initializer now sees the clock
            # after the wait, including when preparing evidence expired.
            return replace(trusted.context, now=datetime.now(UTC))
        return trusted.context

    receipt = initialize_launch(
        STATE, ROOT, raw, evidence, reopen_lease, blocking=first_canary_launch
    )
    if canary:
        project_launch(journal.root, journal.owner)
    return receipt


def require_launch_backup(
    journal: SuccessorJournal,
    snapshot: Snapshot,
    trusted: NativeAuthority,
    admission: Document,
    evidence: Evidence,
) -> None:
    backup = evidence.read(admission["prerequisites"]["backupRestore"], "receipt")
    completed = [
        row
        for row in snapshot.phases
        if row["phase"] == "final-backup-verification" and row["transition"] == "committed"
    ]
    require(
        len(completed) == 1 and completed[0]["evidenceSha256"] == backup["observationSha256"],
        "native-successor-final-backup-changed",
    )

    if admission["format"] == FIRST_CANARY:
        from scripts.m3_12_backup_evidence import require_committed_restore  # noqa: PLC0415

        require_committed_restore(journal, snapshot, backup, trusted.context)


def read_canary_launch_effect(
    journal: SuccessorJournal, snapshot: Snapshot, *, allow_incomplete: bool = False
) -> tuple[Document, Document | None, Document]:
    """Reopen the exact launch and, for a replacement, its durable intent prefix.

    The caller holds the native action exclusion and checks the current lease,
    selected artifact, dark health, and final backup proof.
    """
    require(
        snapshot.history.phase == "durable-launch"
        and snapshot.history.pending
        and journal.snapshot() == snapshot,
        "native-successor-launch-head-changed",
    )
    pending = snapshot.phases[-1]
    original = decode(snapshot.original, "transaction")
    raw = journal.read("admission.json")
    admission = decode_launch_admission(raw)
    try:
        receipt = verify_launch(STATE, ROOT, owner=journal.owner)
    except FileNotFoundError:
        if not allow_incomplete:
            raise
        receipt = None
    require(
        original["transactionId"] == CANARY_TRANSACTION
        and admission["format"] == FIRST_CANARY
        and admission["binding"] == original["binding"]
        and admission["authoritySha256"] == original["authorizationSha256"]
        and admission["invocationId"] == pending["invocationId"]
        and admission["leaseSha256"] == pending["leaseSha256"]
        and raw == encode(admission)
        and digest(admission) == pending["evidenceSha256"] == pending["stageConfigurationSha256"]
        and (receipt is None or digest(admission) == receipt["admissionSha256"]),
        "native-successor-launch-receipt-changed",
    )
    effect = {
        "phase": "durable-launch",
        "headSha256": snapshot.history.head_sha256,
        "startInvocationId": pending["invocationId"],
        "startLeaseSha256": pending["leaseSha256"],
        "configurationSha256": pending["stageConfigurationSha256"],
        "admissionSha256": digest(admission),
        "backupReceiptSha256": admission["prerequisites"]["backupRestore"],
    }
    if receipt is None:
        effect.update(read_incomplete_launch(journal, snapshot, raw, admission))
    else:
        effect.update(intentSha256=receipt["intentSha256"], launchReceiptSha256=digest(receipt))
    require(journal.snapshot() == snapshot, "native-successor-launch-head-changed")
    return admission, receipt, effect


def read_incomplete_launch(
    journal: SuccessorJournal, snapshot: Snapshot, raw: bytes, admission: Document
) -> Document:
    intent_raw = journal.read("launch-intent.json")
    intent = decode(intent_raw, "launch-intent")
    launch, receipt = _launch_bytes(admission, intent)
    validate_launch(raw, intent_raw, launch, receipt)
    activation = snapshot.phases[-2]
    proof = decode_json_object(evidence_bytes(journal, activation["evidenceSha256"]))
    pin = activation_rollback_pin(journal)
    require(
        journal.read("prepared-admission.json") == raw
        and _optional(journal.root, ("launch-receipt.json",), journal.owner) is None
        and not any(
            os.path.lexists(ROOT / name)
            for name in ("revoked", "rollback-request.json", "publication-fence.json", VIEW)
        )
        and activation["phase"] == "activation-preparation"
        and activation["transition"] == "committed"
        and activation["evidenceSha256"] == activation["stageConfigurationSha256"]
        and proof["format"] == "lowerduckpond-m3-12-first-canary-activation-observation-v1"
        and proof["transactionSha256"] == snapshot.history.transaction_sha256
        and proof["backupReceiptSha256"] == admission["prerequisites"]["backupRestore"]
        and proof["selectedArtifactSha256"] == admission["candidate"]["hostAgentSha256"]
        and proof["rollbackPinSha256"] == pin,
        "native-successor-launch-prefix-changed",
    )
    with DurableDirectory.open(
        STATE, expected_owner=journal.owner, expected_directory_mode=0o700
    ) as state:
        visible = _optional(state, LAUNCH, journal.owner)
    require(visible in (None, launch), "native-successor-launch-prefix-changed")
    return {
        "intentSha256": digest(intent),
        "launchRecordSha256": None if visible is None else sha256(visible).hexdigest(),
        "launchReceiptSha256": None,
        "rollbackPinSha256": pin,
    }


def _require_launch_replacement(
    journal: SuccessorJournal,
    current: Snapshot,
    trusted: NativeAuthority,
    launched_at: str,
    effect: Document,
) -> None:
    from scripts.m3_12_canary_enrollment import read_bound_invocation  # noqa: PLC0415

    context = trusted.context
    _, preflight = read_bound_invocation(journal, context.lease_sha256, context.now)
    observation = decode_json_object(evidence_bytes(journal, preflight["observationSha256"]))
    require(
        context.transaction_id == CANARY_TRANSACTION
        and context.active_authority
        and not (
            context.revoked
            or context.tenant_history
            or context.tenant_generation
            or context.unfinished_lifecycle
            or current.rollbacks
        )
        and context.invocation_id != effect["startInvocationId"]
        and context.lease_sha256 != effect["startLeaseSha256"]
        and preflight == trusted.preflight
        and preflight["invocationId"] == context.invocation_id
        and max(current.history.recorded_at, instant(launched_at))
        <= instant(preflight["startedAt"])
        and context.now - instant(preflight["oldestSupportingAt"]) <= LIVE_EVIDENCE_AGE
        and observation["guestReadback"].get("pendingEffect") == effect
        and journal.snapshot() == current,
        "native-successor-launch-replacement-preflight-changed",
    )
    predecessor_state._empty(journal.owner)


def finish_incomplete_canary_launch(
    journal: SuccessorJournal,
    current: Snapshot,
    token: str,
    admission: Document,
    effect: Document,
) -> Document:
    """Complete only the suffix of the exact intent covered by the fresh readback."""
    with (
        locks._lock(locks.REPOSITORY_LOCK, fcntl.LOCK_EX, journal.owner),
        locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH, journal.owner),
    ):
        trusted = read_authority(journal, token)
        context = trusted.context
        _require_only_readback_process()
        require_dark_health()
        require(
            SELECTION.resolve(strict=True) == CANDIDATE / trusted.candidate["hostAgentSha256"]
            and read_canary_launch_effect(journal, current, allow_incomplete=True)
            == (admission, None, effect),
            "native-successor-launch-prefix-changed",
        )
        intent = decode(journal.read("launch-intent.json"), "launch-intent")
        require(digest(intent) == effect["intentSha256"], "native-successor-launch-prefix-changed")
        _require_launch_replacement(journal, current, trusted, intent["intendedAt"], effect)
        admission_sources = admission_evidence(journal, admission)
        require_launch_backup(journal, current, trusted, admission, admission_sources)

        # The bound preflight already reobserved target safety and original
        # successor authority. Derive their invocation-scoped receipts from it.
        preflight = trusted.preflight
        prerequisites = {**admission["prerequisites"], "livePreflight": digest(preflight)}
        records = {key: evidence_bytes(journal, key) for key in prerequisites.values()}
        records[context.authority_sha256] = evidence_bytes(journal, context.authority_sha256)
        for slot, kind, observation in (
            ("targetSafety", "target-safety", preflight["observationSha256"]),
            ("successor", "successor-lease", admission["target"]["successorProposalSha256"]),
        ):
            reviewed = {**preflight, "kind": kind, "observationSha256": observation}
            key = digest(reviewed)
            prerequisites[slot] = key
            records[key] = encode(reviewed)
        fresh = encode(
            {
                **admission,
                "invocationId": context.invocation_id,
                "leaseSha256": context.lease_sha256,
                "preparedAt": receipt_time(context.now),
                "prerequisites": prerequisites,
            }
        )

        def reopen_lease() -> AdmissionContext:
            lease.require_action(LEASE, owner=0, token=token)
            require(not os.path.lexists(ROOT / "revoked"), "native-successor-invocation-revoked")
            return context

        return initialize_launch(STATE, ROOT, fresh, Evidence(records), reopen_lease)


def prepare_canary_admission(journal: SuccessorJournal, token: str, reviewed: Document) -> Document:
    """Assemble first-launch admission from existing protected receipts."""
    require(
        reviewed.keys()
        == {
            "component",
            "transportBootstrap",
            "darkStage",
            "darkRepeat",
            "targetSafety",
            "predecessor",
            "successor",
        },
        "first-canary-admission-review-invalid",
    )
    owner = journal.owner
    with locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH, owner):
        _require_only_readback_process()
        trusted = read_authority(journal, token)
        context = trusted.context
        snapshot = journal.snapshot()
        require(
            context.transaction_id == CANARY_TRANSACTION
            and snapshot.history.phase == "durable-launch"
            and not snapshot.history.pending
            and not snapshot.rollbacks
            and SELECTION.is_symlink()
            and SELECTION.resolve(strict=True) == CANDIDATE / trusted.candidate["hostAgentSha256"]
            and not os.path.lexists(STATE / "platform" / "launch.json")
            and not any(
                os.path.lexists(ROOT / name)
                for name in (
                    "admission.json",
                    "launch-intent.json",
                    "launch-receipt.json",
                    "rollback-request.json",
                    "publication-fence.json",
                    VIEW,
                )
            ),
            "first-canary-admission-not-ready",
        )
        require_dark_health()
        predecessor_state._empty(owner)
        original = decode(snapshot.original, "transaction")
        decision = decode(
            evidence_bytes(journal, original["authorizationSha256"]), "first-canary-decision"
        )
        commits = {row["phase"]: row for row in snapshot.phases if row["transition"] == "committed"}
        backup = commits["final-backup-verification"]
        link_raw = journal.read(f"backup-proof-{backup['previousSha256']}.json")
        link = decode_json_object(link_raw)
        require(
            link_raw == encode(link)
            and set(link) == {"receiptSha256", "observationSha256"}
            and link["observationSha256"] == backup["evidenceSha256"],
            "first-canary-admission-backup-changed",
        )
        prepared_at = receipt_time(context.now)
        try:
            retained = journal.read("prepared-admission.json")
        except FileNotFoundError:
            retained = None
        if retained is not None:
            prepared_at = decode_launch_admission(retained)["preparedAt"]
        admission = {
            "format": FIRST_CANARY,
            "binding": original["binding"],
            "target": dict(context.enrolled_target),
            "candidate": trusted.candidate,
            "platform": trusted.platform,
            "invocationId": context.invocation_id,
            "authoritySha256": context.authority_sha256,
            "leaseSha256": context.lease_sha256,
            "preparedAt": prepared_at,
            "prerequisites": {
                **reviewed,
                "livePreflight": digest(trusted.preflight),
                "backupRestore": link["receiptSha256"],
            },
            "decision": decision,
        }
        evidence = admission_evidence(journal, admission)
        for slot, phase_name, kind in (
            ("darkStage", "dark-staging", "dark-stage"),
            ("darkRepeat", "dark-repeat", "dark-repeat"),
        ):
            row = commits[phase_name]
            receipt = evidence.read(reviewed[slot], "receipt")
            require(
                receipt["kind"] == kind
                and receipt["invocationId"] == row["invocationId"]
                and receipt["observationSha256"] == row["evidenceSha256"]
                and instant(receipt["finishedAt"]) <= instant(row["recordedAt"]),
                "first-canary-admission-dark-evidence-changed",
            )
            evidence_bytes(journal, row["evidenceSha256"])
        raw = encode(admission)
        validate_admission(raw, context, evidence)
        require_launch_backup(journal, snapshot, trusted, admission, evidence)
        lease.require_action(LEASE, owner=owner, token=token)
        _require_only_readback_process()
        require(
            journal.snapshot() == snapshot
            and SELECTION.resolve(strict=True) == CANDIDATE / trusted.candidate["hostAgentSha256"]
            and retained in (None, raw),
            "first-canary-admission-readback-changed",
        )
        journal.immutable("prepared-admission.json", raw)
        return {"admissionSha256": digest(admission)}


def retain_canary_recovered_dark_stage(journal: SuccessorJournal, token: str) -> Document:
    """Retain a launch prerequisite from an already committed recovery play."""
    trusted = read_authority(journal, token)
    snapshot = journal.snapshot()
    _require_only_readback_process()
    require(
        trusted.context.transaction_id == CANARY_TRANSACTION
        and not snapshot.rollbacks
        and "durable-launch" not in snapshot.history.completed
        and not os.path.lexists(ROOT / "launch-intent.json")
        and not os.path.lexists(STATE / "platform" / "launch.json"),
        "first-canary-dark-stage-evidence-unavailable",
    )
    rows = [
        row
        for row in snapshot.phases
        if row["phase"] == "dark-staging" and row["transition"] == "committed"
    ]
    require(len(rows) == 1, "first-canary-dark-stage-evidence-unavailable")
    committed = rows[0]
    raw = evidence_bytes(journal, committed["evidenceSha256"])
    completion = decode_json_object(raw)
    interval = completion.get("playbookInterval")
    if not isinstance(interval, dict):
        raise ValidationError("first-canary-dark-stage-interval-unavailable")
    require(
        raw == encode(completion)
        and completion["format"] == "lowerduckpond-m3-12-dark-recovery-completion-v1"
        and completion["priorHeadSha256"] == committed["previousSha256"]
        and completion["configurationSha256"] == committed["stageConfigurationSha256"]
        and completion["selectedArtifactSha256"] == trusted.candidate["hostAgentSha256"]
        and completion["processDrained"] is True
        and set(interval) == {"startedAt", "finishedAt"},
        "first-canary-dark-stage-interval-unavailable",
    )
    original = decode(snapshot.original, "transaction")
    preflight = decode(evidence_bytes(journal, completion["preflightSha256"]), "receipt")
    require(
        preflight["kind"] == "live-preflight"
        and preflight["binding"] == original["binding"]
        and preflight["invocationId"] == committed["invocationId"]
        and instant(preflight["finishedAt"])
        <= instant(interval["startedAt"])
        <= instant(interval["finishedAt"])
        and instant(receipt_time(instant(interval["finishedAt"])))
        <= instant(committed["recordedAt"]),
        "first-canary-dark-stage-interval-changed",
    )
    validate_recap(
        evidence_bytes(journal, completion["playbookRecapSha256"]),
        recovery_recap_context(completion["bindingSha256"]),
        idempotent=False,
        expected_host=CANARY_PLAYBOOK_HOST,
    )
    receipt = {
        "format": "lowerduckpond-m3-12-receipt-v1",
        "binding": original["binding"],
        "invocationId": committed["invocationId"],
        "kind": "dark-stage",
        "startedAt": receipt_time(instant(interval["startedAt"])),
        "finishedAt": receipt_time(instant(interval["finishedAt"])),
        "oldestSupportingAt": preflight["oldestSupportingAt"],
        "observationSha256": committed["evidenceSha256"],
        "outcome": "passed",
    }
    receipt_raw = encode(receipt)
    decode(receipt_raw, "receipt")
    lease.require_action(LEASE, owner=journal.owner, token=token)
    _require_only_readback_process()
    require(journal.snapshot() == snapshot, "first-canary-dark-stage-head-changed")
    key = digest(receipt)
    journal.immutable(f"evidence-{key}.json", receipt_raw)
    return {"receiptSha256": key}


def canary_launch_phase(
    journal: SuccessorJournal, operation: str, token: str, *, replacement: bool = False
) -> Document:
    require(not replacement or operation == "reconcile", "native-successor-launch-not-pending")
    trusted = read_authority(journal, token)
    current = journal.snapshot()
    _require_only_readback_process()
    require(
        current.history.phase == "durable-launch"
        and len(current.rollbacks) % 2 == 0
        and SELECTION.resolve(strict=True) == CANDIDATE / trusted.candidate["hostAgentSha256"],
        "native-successor-activation-not-current",
    )
    require_dark_health()
    if operation == "start":
        require(not current.history.pending, "native-successor-launch-already-started")
        require(
            not os.path.lexists(ROOT / "launch-intent.json")
            and not os.path.lexists(ROOT / "launch-receipt.json")
            and not os.path.lexists(STATE / "platform" / "launch.json"),
            "native-successor-launch-effect-already-present",
        )
        raw = journal.read("prepared-admission.json")
        admission = decode_launch_admission(raw)
        evidence = admission_evidence(journal, admission)
        require(
            admission["format"] == FIRST_CANARY
            and admission["prerequisites"]["livePreflight"] == digest(trusted.preflight),
            "native-successor-admission-preflight-changed",
        )
        require_launch_backup(journal, current, trusted, admission, evidence)
        validate_admission(raw, trusted.context, evidence)
        key = configuration = digest(admission)
        transition, outcome = "started", "not-applied"
    else:
        require(
            operation == "reconcile" and current.history.pending,
            "native-successor-launch-not-pending",
        )
        pending = current.phases[-1]
        if not replacement:
            require(
                pending["leaseSha256"] == trusted.context.lease_sha256
                and pending["invocationId"] == trusted.context.invocation_id,
                "native-successor-launch-owner-changed",
            )
        admission, receipt, effect = read_canary_launch_effect(
            journal, current, allow_incomplete=replacement
        )
        reviewed_effect = effect
        if receipt is None:
            receipt = finish_incomplete_canary_launch(journal, current, token, admission, effect)
            reopened, verified, effect = read_canary_launch_effect(journal, current)
            require(
                reopened == admission
                and verified == receipt
                and effect["intentSha256"] == reviewed_effect["intentSha256"],
                "native-successor-launch-readback-changed",
            )
        if replacement:
            _require_launch_replacement(
                journal, current, trusted, receipt["launchedAt"], reviewed_effect
            )
        configuration = effect["configurationSha256"]
        evidence = admission_evidence(journal, admission)
        require_launch_backup(journal, current, trusted, admission, evidence)
        project_launch(journal.root, journal.owner)
        require(
            read_canary_launch_effect(journal, current) == (admission, receipt, effect),
            "native-successor-launch-readback-changed",
        )
        if replacement:
            fresh = read_authority(journal, token)
            require(
                fresh.context.invocation_id == trusted.context.invocation_id
                and fresh.context.lease_sha256 == trusted.context.lease_sha256
                and fresh.candidate == trusted.candidate
                and SELECTION.resolve(strict=True)
                == CANDIDATE / fresh.candidate["hostAgentSha256"],
                "native-successor-launch-owner-changed",
            )
            require_dark_health()
            _require_launch_replacement(
                journal, current, fresh, receipt["launchedAt"], reviewed_effect
            )
            require_launch_backup(journal, current, fresh, admission, evidence)
            trusted = fresh
        raw, key = encode(receipt), digest(receipt)
        transition, outcome = "committed", "committed"
    lease.require_action(LEASE, owner=0, token=token)
    _require_only_readback_process()
    require(journal.snapshot() == current, "native-successor-launch-head-changed")
    journal.immutable(f"evidence-{key}.json", raw)
    return journal.advance(
        transition, trusted.context, Reconciliation(key, outcome, True, True, configuration)
    )


def admission_evidence(journal: SuccessorJournal, admission: Document) -> Evidence:
    records = {key: evidence_bytes(journal, key) for key in admission["prerequisites"].values()}
    if admission["format"] == FIRST_CANARY:
        key = admission["authoritySha256"]
        records[key] = evidence_bytes(journal, key)
        return Evidence(records)
    report_key = admission["prerequisites"]["completeDisposable"]
    report = Evidence(records).read(report_key, "report")
    require(report["completion"]["kind"] == "complete-disposable", "wrong-disposable-proof")
    keys = {report["sealSha256"], *report["completion"]["receipts"].values()}
    records.update({key: evidence_bytes(journal, key) for key in keys})
    seal = Evidence(records).read(report["sealSha256"], "seal")
    keys = {seal["admissionSha256"], seal["launchReceiptSha256"]}
    records.update({key: evidence_bytes(journal, key) for key in keys})
    prior = Evidence(records).read(seal["admissionSha256"], "admission")
    receipt = Evidence(records).read(seal["launchReceiptSha256"], "launch-receipt")
    keys = {
        receipt["launchRecordSha256"],
        receipt["intentSha256"],
        *prior["prerequisites"].values(),
    }
    records.update({key: evidence_bytes(journal, key) for key in keys})
    return Evidence(records)


def _systemctl(*arguments: str) -> None:
    subprocess.run(  # noqa: S603 - fixed native unit and operations
        ["/usr/bin/systemctl", *arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )


def _dark_publication() -> bytes:
    with DurableDirectory.open(
        PUBLICATION.parent, expected_owner=0, expected_directory_mode=0o700
    ) as config:
        raw = config.read_regular(
            (PUBLICATION.name,), expected_owner=0, expected_mode=0o400, maximum_bytes=4096
        )
    require(
        decode_json_object(raw)
        == {
            "format": "lowerduckpond-static-publication-gate-v1",
            "static_publication_enabled": False,
        },
        "native-successor-launch-requires-dark-state",
    )
    return raw


def require_dark_health() -> None:
    require_restore_admission()
    _dark_publication()
    require_current_caddy()


def require_current_caddy() -> None:
    health = subprocess.run(
        ["/usr/local/libexec/lowerduckpond/check-caddy-publication-open"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    require(health.returncode == 0 and health.stdout == b"current\n", "native-successor-unhealthy")


def _require_only_readback_process() -> None:
    # An action-lock alone does not establish that all earlier descendants
    # left the fixed ExitType=cgroup unit.
    processes = CGROUP_EVENTS.with_name("cgroup.procs").read_text(encoding="ascii")
    stats = CGROUP_EVENTS.with_name("cgroup.stat").read_text(encoding="ascii")
    require(
        processes.splitlines() == [str(os.getpid())] and "nr_descendants 0" in stats.splitlines(),
        "first-canary-dark-action-not-drained",
    )


def canary_preparation(journal: SuccessorJournal, token: str) -> Document:
    """Record readiness only after reopening the staged and selected artifacts."""
    trusted = read_authority(journal, token)
    current = journal.snapshot()
    require(
        trusted.context.transaction_id == CANARY_TRANSACTION
        and current.history.phase == "preparation"
        and not current.rollbacks,
        "first-canary-preparation-unavailable",
    )
    from scripts.m3_12_canary_baseline import _verify_artifact  # noqa: PLC0415

    owner = journal.owner
    with locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH, owner):
        _require_only_readback_process()
        raw = predecessor_records.operate(PREDECESSOR, ["read"], b"", owner=owner)
        accepted, original = accepted_predecessor(predecessor_records.decode(raw))
        require(accepted == trusted.predecessor, "first-canary-preparation-predecessor-changed")
        predecessor = original["candidate"]["artifact_sha256"]
        candidate = trusted.candidate["hostAgentSha256"]

        def selected() -> None:
            require(
                candidate != predecessor
                and SELECTION.is_symlink()
                and SELECTION.resolve(strict=True) == CANDIDATE / predecessor
                and not os.path.lexists(STATE / "platform" / "launch.json")
                and not os.path.lexists(ROOT / "launch-intent.json"),
                "first-canary-preparation-not-original",
            )

        selected()
        for artifact in (predecessor, candidate):
            _verify_artifact(artifact)
        require_dark_health()
        predecessor_state._empty(owner)
        selected()
        fresh = read_authority(journal, token)
        require(
            journal.snapshot() == current
            and fresh.predecessor == trusted.predecessor
            and fresh.candidate == trusted.candidate
            and fresh.preflight == trusted.preflight
            and fresh.context.invocation_id == trusted.context.invocation_id
            and fresh.context.lease_sha256 == trusted.context.lease_sha256,
            "first-canary-preparation-authority-changed",
        )
        _require_only_readback_process()
        configuration = {
            "operation": "stage-only",
            "selectedArtifactSha256": predecessor,
            "stagedArtifactSha256": candidate,
        }
        config_sha = digest(configuration)
        observation = {
            "format": "lowerduckpond-m3-12-first-canary-preparation-observation-v1",
            "transactionSha256": current.history.transaction_sha256,
            "priorHeadSha256": current.history.head_sha256,
            "configuration": configuration,
            "invocationId": fresh.context.invocation_id,
            "leaseSha256": fresh.context.lease_sha256,
            "preflightSha256": digest(fresh.preflight),
        }
        if not current.history.pending:
            key = digest(observation)
            journal.immutable(f"evidence-{key}.json", encode(observation))
            intent = journal.advance(
                "started", fresh.context, Reconciliation(key, "not-applied", True, True, config_sha)
            )
        else:
            intent = current.phases[-1]
            recorded = decode_json_object(evidence_bytes(journal, intent["evidenceSha256"]))
            require(
                recorded.get("format") == observation["format"]
                and recorded.get("configuration") == configuration
                and recorded.get("transactionSha256") == current.history.transaction_sha256
                and recorded.get("priorHeadSha256") == intent["previousSha256"],
                "first-canary-preparation-intent-changed",
            )
        observation.update(
            format="lowerduckpond-m3-12-first-canary-preparation-completion-v1",
            priorHeadSha256=digest(intent),
        )
        key = digest(observation)
        journal.immutable(f"evidence-{key}.json", encode(observation))
        return journal.advance(
            "committed",
            fresh.context,
            Reconciliation(
                key,
                "committed",
                True,
                True,
                config_sha,
            ),
        )


def _retain_ordinary_dark_receipt(
    journal: SuccessorJournal,
    current: Snapshot,
    fresh: NativeAuthority,
    interval: Document,
    observation: Document,
) -> None:
    """Retain launch evidence bound to the observation that the phase will consume."""
    receipt = {
        "format": "lowerduckpond-m3-12-receipt-v1",
        "binding": decode(current.original, "transaction")["binding"],
        "invocationId": fresh.context.invocation_id,
        "kind": "dark-repeat" if observation["phase"] == "dark-repeat" else "dark-stage",
        "startedAt": receipt_time(instant(interval["startedAt"])),
        "finishedAt": receipt_time(instant(interval["finishedAt"])),
        "oldestSupportingAt": fresh.preflight["oldestSupportingAt"],
        "observationSha256": digest(observation),
        "outcome": "passed",
    }
    raw = encode(receipt)
    decode(raw, "receipt")
    journal.immutable(f"evidence-{digest(receipt)}.json", raw)


def _canary_dark(
    journal: SuccessorJournal, trusted: NativeAuthority, token: str, recap: bytes | None = None
) -> Document:
    current = journal.snapshot()
    phase_name = current.history.phase
    require(
        trusted.context.transaction_id == CANARY_TRANSACTION
        and phase_name in {"dark-staging", "dark-repeat"}
        and current.history.pending == (recap is not None)
        and not current.rollbacks,
        "first-canary-dark-intent-unavailable",
    )
    if phase_name is None:
        raise ValueError("first-canary-dark-intent-unavailable")
    owner = journal.owner
    artifact = trusted.candidate["hostAgentSha256"]
    config_sha = digest(stage_configuration(phase_name, artifact))
    recap_context = current.history.head_sha256
    interval = None
    if recap is not None:
        recap, interval = recovery_recap_interval(recap, trusted.preflight, trusted.context.now)
        pending = current.phases[-1]
        require(
            interval is None
            or (
                instant(interval["startedAt"]) >= instant(pending["recordedAt"])
                and decode_json_object(evidence_bytes(journal, pending["evidenceSha256"]))[
                    "preflightSha256"
                ]
                == digest(trusted.preflight)
            ),
            "first-canary-dark-recap-chronology",
        )
        require(
            pending["invocationId"] == trusted.context.invocation_id
            and pending["leaseSha256"] == trusted.context.lease_sha256
            and pending["stageConfigurationSha256"] == config_sha,
            "first-canary-dark-recap-authority-changed",
        )
        if recap_context is None:
            raise ValueError("first-canary-dark-intent-unavailable")
        validate_recap(
            recap,
            recap_context,
            idempotent=phase_name == "dark-repeat",
            expected_host=CANARY_PLAYBOOK_HOST,
        )
    with locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH, owner):
        _require_only_readback_process()
        if phase_name == "dark-staging" and recap is None:
            raw = predecessor_records.operate(PREDECESSOR, ["read"], b"", owner=owner)
            accepted, original = accepted_predecessor(predecessor_records.decode(raw))
            require(accepted == trusted.predecessor, "first-canary-dark-predecessor-changed")
            expected_artifact = original["candidate"]["artifact_sha256"]
        else:
            expected_artifact = artifact
        expected_path = CANDIDATE / expected_artifact

        def selected() -> None:
            require(
                SELECTION.is_symlink()
                and SELECTION.resolve(strict=True) == expected_path
                and not os.path.lexists(STATE / "platform" / "launch.json")
                and not os.path.lexists(ROOT / "launch-intent.json"),
                "first-canary-dark-preconditions-changed",
            )

        selected()
        require_dark_health()
        predecessor_state._empty(owner)
        selected()
        fresh = read_authority(journal, token)
        require(
            fresh.candidate == trusted.candidate
            and fresh.preflight == trusted.preflight
            and fresh.context.invocation_id == trusted.context.invocation_id
            and fresh.context.lease_sha256 == trusted.context.lease_sha256
            and journal.snapshot() == current,
            "first-canary-dark-authority-changed",
        )
        _require_only_readback_process()
        observed = {
            "format": "lowerduckpond-m3-12-first-canary-dark-intent-observation-v1",
            "transactionSha256": current.history.transaction_sha256,
            "priorHeadSha256": current.history.head_sha256,
            "phase": phase_name,
            "invocationId": fresh.context.invocation_id,
            "leaseSha256": fresh.context.lease_sha256,
            "preflightSha256": digest(fresh.preflight),
            "configurationSha256": config_sha,
            "selectedArtifactSha256": expected_artifact,
        }
        if recap is not None:
            observed["format"] = "lowerduckpond-m3-12-first-canary-dark-completion-observation-v1"
            recap_sha = sha256(recap).hexdigest()
            observed["playbookRecapSha256"] = recap_sha
            journal.immutable(f"evidence-{recap_sha}.json", recap)
            if interval is not None:
                observed["playbookInterval"] = interval
        key = digest(observed)
        journal.immutable(f"evidence-{key}.json", encode(observed))
        if interval is not None:
            _retain_ordinary_dark_receipt(journal, current, fresh, interval, observed)
        return journal.advance(
            "started" if recap is None else "committed",
            fresh.context,
            Reconciliation(
                key, "not-applied" if recap is None else "committed", True, True, config_sha
            ),
        )


def canary_backup_start(journal: SuccessorJournal, token: str) -> Document:
    """Reopen the committed dark repeat; do not ask for another handoff."""
    trusted = read_authority(journal, token)
    current = journal.snapshot()
    artifact = trusted.candidate["hostAgentSha256"]
    owner = journal.owner
    require(
        trusted.context.transaction_id == CANARY_TRANSACTION
        and current.history.phase == "final-backup-verification"
        and not current.history.pending
        and not current.rollbacks
        and trusted.context.now - instant(trusted.preflight["oldestSupportingAt"])
        <= LIVE_EVIDENCE_AGE,
        "native-successor-backup-not-ready",
    )
    repeat = current.phases[-1]
    require(
        repeat["phase"] == "dark-repeat" and repeat["transition"] == "committed",
        "native-successor-backup-repeat-missing",
    )
    with locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH, owner):
        _require_only_readback_process()
        require_dark_health()
        predecessor_state._empty(owner)
        require(
            SELECTION.is_symlink()
            and SELECTION.resolve(strict=True) == CANDIDATE / artifact
            and not os.path.lexists(STATE / "platform" / "launch.json")
            and not any(
                os.path.lexists(ROOT / name)
                for name in (
                    "revoked",
                    "launch-intent.json",
                    "launch-receipt.json",
                    "admission.json",
                    "rollback-request.json",
                    "publication-fence.json",
                    VIEW,
                )
            ),
            "native-successor-backup-dark-state-changed",
        )
        raw = probe.read(probe.BACKUP, owner=owner, mode=0o600)
        flags = probe.configuration(raw)
        require(
            all(
                flags.get(name) == "true"
                for name in (
                    "LOWERDUCKPOND_BACKUP_STATIC_RECOVERY_ENABLED",
                    "LOWERDUCKPOND_AUDIT_ROTATION_ENABLED",
                )
            ),
            "native-successor-backup-configuration-changed",
        )
        evidence_bytes(journal, repeat["evidenceSha256"])
        configuration = sha256(raw).hexdigest()
        view = {
            "format": "lowerduckpond-m3-12-final-backup-start-observation-v1",
            "artifactSha256": artifact,
            "configurationSha256": configuration,
            "repeatHeadSha256": current.history.head_sha256,
            "transactionSha256": current.history.transaction_sha256,
        }
        key = digest(view)
        lease.require_action(LEASE, owner=owner, token=token)
        _require_only_readback_process()
        require(journal.snapshot() == current, "native-successor-backup-head-changed")
        journal.immutable(f"evidence-{key}.json", encode(view))
        return journal.advance(
            "started",
            trusted.context,
            Reconciliation(key, "not-applied", True, True, configuration),
        )


def activation_rollback_pin(journal: SuccessorJournal) -> str:
    """Reopen the write-once target and its verified platform-only generation."""
    raw = journal.read("preceding-generation.json")
    pin = decode_json_object(raw)
    require(
        set(pin) == {"generation", "manifestSha256"} and raw == encode(pin),
        "first-canary-activation-pin-changed",
    )
    with (
        _open_caddy_control_runtime() as runtime,
        runtime.locked(),
        runtime.open_verified_generation(pin["generation"]) as generation,
    ):
        require(
            _generation(generation, preceding=True) == pin,
            "first-canary-activation-pin-changed",
        )
    return sha256(raw).hexdigest()


def activation_proof(
    journal: SuccessorJournal, current: Snapshot, trusted: NativeAuthority
) -> Document:
    """Measure the stable activation inputs under repository and selection locks."""
    from scripts.m3_12_backup_evidence import require_committed_restore  # noqa: PLC0415

    owner = journal.owner
    context = trusted.context
    artifact = trusted.candidate["hostAgentSha256"]
    backup = current.phases[-2 if current.history.pending else -1]
    require(
        backup["phase"] == "final-backup-verification" and backup["transition"] == "committed",
        "first-canary-activation-backup-changed",
    )
    _require_only_readback_process()
    require_dark_health()
    predecessor_state._empty(owner)
    require(
        SELECTION.is_symlink()
        and SELECTION.resolve(strict=True) == CANDIDATE / artifact
        and not os.path.lexists(STATE / "platform" / "launch.json")
        and not any(
            os.path.lexists(ROOT / name)
            for name in (
                "launch-intent.json",
                "launch-receipt.json",
                "admission.json",
                "prepared-admission.json",
                "publication-fence.json",
                "rollback-request.json",
                VIEW,
            )
        ),
        "first-canary-activation-dark-state-changed",
    )
    link = decode_json_object(journal.read(f"backup-proof-{backup['previousSha256']}.json"))
    receipt = decode(evidence_bytes(journal, link["receiptSha256"]), "receipt")
    require_committed_restore(journal, current, receipt, context)
    wire = decode_json_object(evidence_bytes(journal, backup["evidenceSha256"]))
    chain = predecessor_records.decode(
        predecessor_records.operate(PREDECESSOR, ["read"], b"", owner=owner)
    )
    predecessor, original = accepted_predecessor(chain)
    lineage = decode_json_object(dict(chain)["lineage"])["observations"]
    configuration = sha256(probe.read(probe.BACKUP, owner=owner, mode=0o600)).hexdigest()
    require(
        receipt["kind"] == "final-backup-restore"
        and receipt["outcome"] == "passed"
        and receipt["binding"] == decode(current.original, "transaction")["binding"]
        and instant(receipt["finishedAt"]) <= instant(backup["recordedAt"])
        and predecessor == trusted.predecessor
        and wire["repositoryBinding"] == original["repository_binding"]
        and wire["lineageSha256"] == lineage["lineage_sha256"]
        and wire["proof"]["index_sha256"] == lineage["audit_head_sha256"]
        and configuration == backup["stageConfigurationSha256"],
        "first-canary-activation-backup-changed",
    )
    return {
        "format": "lowerduckpond-m3-12-first-canary-activation-observation-v1",
        "transactionSha256": current.history.transaction_sha256,
        "backupHeadSha256": digest(backup),
        "backupReceiptSha256": digest(receipt),
        "backupObservationSha256": backup["evidenceSha256"],
        "selectedArtifactSha256": artifact,
        "rollbackPinSha256": activation_rollback_pin(journal),
        "preflightSha256": digest(trusted.preflight),
    }


def activation_effect(current: Snapshot, proof: Document) -> Document:
    head = current.phases[-1]
    return {
        "phase": "activation-preparation",
        "headSha256": digest(head),
        "startInvocationId": head["invocationId"],
        "startLeaseSha256": head["leaseSha256"],
        "configurationSha256": head["stageConfigurationSha256"],
        "activationProofSha256": digest(proof),
        "backupReceiptSha256": proof["backupReceiptSha256"],
    }


def canary_activation_preparation(
    journal: SuccessorJournal, operation: str, token: str
) -> Document:
    from scripts.m3_12_canary_enrollment import read_bound_invocation  # noqa: PLC0415

    trusted = read_authority(journal, token)
    context = trusted.context
    current = journal.snapshot()
    require(
        context.transaction_id == CANARY_TRANSACTION
        and current.history.phase == "activation-preparation"
        and operation in {"start", "reconcile"}
        and current.history.pending == (operation == "reconcile")
        and not current.rollbacks,
        "first-canary-activation-not-ready",
    )
    head = current.phases[-1]
    replacement = head["leaseSha256"] != context.lease_sha256
    require(
        replacement == (head["invocationId"] != context.invocation_id),
        "first-canary-activation-owner-changed",
    )
    pending = head
    backup = current.phases[-2 if current.history.pending else -1]
    with (
        locks._lock(locks.REPOSITORY_LOCK, fcntl.LOCK_EX, journal.owner),
        locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH, journal.owner),
    ):
        measured = trusted
        if replacement:
            old, preflight = read_bound_invocation(journal, head["leaseSha256"], context.now)
            require(
                old["invocationId"] == head["invocationId"],
                "first-canary-activation-owner-changed",
            )
            measured = NativeAuthority(
                context, trusted.predecessor, trusted.candidate, trusted.platform, preflight
            )
        proof = activation_proof(journal, current, measured)
        if replacement:
            readback = decode_json_object(
                evidence_bytes(journal, trusted.preflight["observationSha256"])
            )["guestReadback"]
            require(
                readback.get("pendingEffect") == activation_effect(current, proof)
                and instant(readback["startedAt"]) > current.history.recorded_at,
                "first-canary-activation-owner-changed",
            )
            if not current.history.pending:
                proof["preflightSha256"] = digest(trusted.preflight)
        key = digest(proof)
        if current.history.pending:
            require(
                pending["previousSha256"] == digest(backup)
                and pending["stageConfigurationSha256"] == pending["evidenceSha256"] == key
                and evidence_bytes(journal, key) == encode(proof),
                "first-canary-activation-proof-changed",
            )
        fresh = read_authority(journal, token)
        _require_only_readback_process()
        require(
            journal.snapshot() == current
            and fresh.context.invocation_id == context.invocation_id
            and fresh.context.lease_sha256 == context.lease_sha256
            and fresh.preflight == trusted.preflight
            and fresh.candidate == trusted.candidate
            and fresh.predecessor == trusted.predecessor,
            "first-canary-activation-authority-changed",
        )
        journal.immutable(f"evidence-{key}.json", encode(proof))
        return journal.advance(
            "committed" if current.history.pending else "started",
            fresh.context,
            Reconciliation(
                key, "committed" if current.history.pending else "not-applied", True, True, key
            ),
        )


def phase(journal: SuccessorJournal, operation: str, token: str) -> Document:
    trusted = read_authority(journal, token)
    current = journal.snapshot()
    require(
        trusted.context.transaction_id != CANARY_TRANSACTION
        or current.history.phase != "acceptance",
        "first-canary-customer-acceptance-closed",
    )
    require(
        operation != "reconcile"
        or trusted.context.transaction_id != CANARY_TRANSACTION
        or current.history.phase != "final-backup-verification",
        "first-canary-requires-native-backup-verification",
    )
    if (
        operation == "start"
        and trusted.context.transaction_id == CANARY_TRANSACTION
        and current.history.phase in {"dark-staging", "dark-repeat"}
    ):
        return _canary_dark(journal, trusted, token)
    require(
        operation != "reconcile"
        or trusted.context.transaction_id != CANARY_TRANSACTION
        or current.history.phase not in {"dark-staging", "dark-repeat"},
        "first-canary-requires-dark-playbook-proof",
    )
    require(
        trusted.context.transaction_id != CANARY_TRANSACTION
        or current.history.phase != "preparation",
        "first-canary-requires-native-preparation",
    )
    if (
        trusted.context.transaction_id == CANARY_TRANSACTION
        and current.history.phase == "durable-launch"
    ):
        return canary_launch_phase(journal, operation, token)
    if (
        operation == "start"
        and trusted.context.transaction_id == CANARY_TRANSACTION
        and current.history.phase == "final-backup-verification"
    ):
        return canary_backup_start(journal, token)
    if (
        trusted.context.transaction_id == CANARY_TRANSACTION
        and current.history.phase == "activation-preparation"
    ):
        return canary_activation_preparation(journal, operation, token)
    record = decode_json_object(journal.read("phase-readback.json"))
    require(
        set(record)
        == {
            "format",
            "transactionSha256",
            "priorHeadSha256",
            "phase",
            "invocationId",
            "leaseSha256",
            "readbackSha256",
            "outcome",
            "processDrained",
            "originalPreconditions",
            "configurationSha256",
        }
        and record["format"] == "lowerduckpond-m3-12-native-phase-readback-v1"
        and record["transactionSha256"] == current.history.transaction_sha256
        and record["priorHeadSha256"] == current.history.head_sha256
        and record["phase"] == current.history.phase
        and record["invocationId"] == trusted.context.invocation_id
        and record["leaseSha256"] == trusted.context.lease_sha256
        and record["processDrained"] is True
        and type(record["originalPreconditions"]) is bool,
        "native-successor-readback-changed",
    )
    raw = evidence_bytes(journal, record["readbackSha256"])
    if operation == "reconcile" and current.history.phase == "durable-launch":
        if record["outcome"] == "committed":
            require(
                raw == encode(verify_launch(STATE, ROOT)),
                "native-successor-launch-readback-changed",
            )
            if trusted.context.transaction_id == CANARY_TRANSACTION:
                project_launch(journal.root, journal.owner)
        else:
            require(
                not os.path.lexists(ROOT / "launch-intent.json"),
                "native-successor-launch-resume-required",
            )
    if operation == "start":
        transition = "started"
    else:
        transition = "committed" if record["outcome"] == "committed" else "not-applied"
    return journal.advance(
        transition,
        trusted.context,
        Reconciliation(
            evidence_sha256=record["readbackSha256"],
            outcome=record["outcome"],
            drained=True,
            preconditions_hold=record["originalPreconditions"],
            stage_configuration_sha256=record["configurationSha256"],
        ),
    )


def physical(journal: SuccessorJournal, token: str, operation: str) -> Document:
    trusted = read_authority(journal, token)
    with (
        _open_caddy_control_runtime() as runtime,
        CaddyStartupStore.open(Path("/etc/caddy/intents"), expected_owner=0) as startup,
    ):
        engine = PhysicalRollback(
            STATE,
            ROOT,
            PUBLICATION,
            runtime,
            require_lease=lambda: lease.require_action(LEASE, owner=0, token=token),
            restart=lambda: _systemctl("restart", "caddy.service"),
            startup=startup,
        )
        if operation == "pin-predecessor":
            require(
                journal.snapshot().history.phase == "preparation", "native-successor-not-preparing"
            )
            return engine.pin_predecessor()
        current = journal.snapshot()
        raw = journal.read("rollback-request.json")
        decision = decode(raw, "rollback")
        require(
            decision["transactionSha256"] == current.history.transaction_sha256
            and decision["priorHeadSha256"] == current.history.head_sha256,
            "native-successor-rollback-head-changed",
        )

        def authorize() -> None:
            if operation == "resume-rollback":
                require(
                    bool(current.rollbacks) and current.rollbacks[-1] == decision,
                    "native-successor-original-rollback-missing",
                )
                if trusted.context.transaction_id == CANARY_TRANSACTION:
                    fence_worker_view(journal.root, journal.owner, closed=True)
                return
            require(
                not current.rollbacks or current.rollbacks[-1] != decision,
                "native-successor-use-rollback-resume",
            )
            authority = decode_json_object(journal.read("rollback-readback.json"))
            require(
                authority
                == {
                    "format": "lowerduckpond-m3-12-native-rollback-readback-v1",
                    "invocationId": trusted.context.invocation_id,
                    "authorizationSha256": decision["authorizationSha256"],
                    "readbackSha256": decision["readbackSha256"],
                    "samePolicy": True,
                },
                "native-successor-rollback-authorization-changed",
            )
            evidence_bytes(journal, decision["readbackSha256"])
            journal.rollback(
                raw,
                trusted.context,
                RollbackReadback(
                    invocation_id=trusted.context.invocation_id,
                    authorization_sha256=authority["authorizationSha256"],
                    evidence_sha256=authority["readbackSha256"],
                    preceding_generation_sha256=decision["precedingGenerationSha256"],
                    retained_launch_sha256=decision["retainedLaunchSha256"],
                    retained_intent_sha256=decision["retainedIntentSha256"],
                    drained=True,
                    platform_only_compatible=True,
                    irreversible_history=False,
                    policy_unchanged=True,
                    rollback_active=len(current.rollbacks) % 2 == 1,
                ),
            )
            if trusted.context.transaction_id == CANARY_TRANSACTION:
                fence_worker_view(journal.root, journal.owner, closed=True)

        result = engine.reconcile(decision, authorize=authorize)
        if (
            trusted.context.transaction_id == CANARY_TRANSACTION
            and decision["action"] == "reactivate-same-policy"
        ):
            require(
                journal.snapshot().rollbacks[-1] == decision
                and len(journal.snapshot().rollbacks) % 2 == 0
                and not os.path.lexists(ROOT / "publication-fence.json"),
                "first-canary-rollback-pending",
            )
            fence_worker_view(journal.root, journal.owner, closed=False)
        return result


def drain_unit(unit: str, events_file: Path) -> None:
    result = subprocess.run(  # noqa: S603 - fixed successor unit
        ["/usr/bin/systemctl", "stop", unit], capture_output=True, check=False
    )
    if result.returncode:
        state = subprocess.run(  # noqa: S603 - fixed successor unit and field
            ["/usr/bin/systemctl", "show", unit, "--property=LoadState", "--value"],
            capture_output=True,
            check=False,
        )
        require(state.stdout == b"not-found\n", "native-successor-action-not-drained")
    try:
        events = events_file.read_text(encoding="ascii")
    except FileNotFoundError:
        return
    require("populated 0" in events.splitlines(), "native-successor-action-still-running")


def drain() -> None:
    drain_unit(UNIT, CGROUP_EVENTS)


def require_owner_enrollment(journal: SuccessorJournal) -> None:
    """Do not acquire an action lease from an incomplete original record set."""
    transaction = decode(journal.read("transaction.json"), "transaction")
    target = decode(journal.read("target.json"), "target")
    require(
        target["targetKind"] == "production-host"
        and target["purpose"] == "production"
        and digest(target) == transaction["binding"]["targetSha256"]
        and not os.path.lexists(ROOT / "revoked"),
        "native-successor-owner-enrollment-changed",
    )
    read_enrollment(journal, target)


def dispatch(journal: SuccessorJournal, arguments: list[str]) -> int:
    if arguments[:1] == ["first-canary-enroll-original"]:
        _, expected = arguments
        from scripts.m3_12_canary_enrollment import enroll_original  # noqa: PLC0415

        require(not os.path.lexists(ROOT / "revoked"), "native-successor-revoked")
        enroll_original(journal, ROOT / "reviewed-enrollment", expected)
        return 0
    if arguments == ["owner"]:
        require_owner_enrollment(journal)
        RUNTIME.mkdir(mode=0o700, exist_ok=True)
        LEASE.mkdir(mode=0o700, exist_ok=True)
        with lease.controller(LEASE, owner=0, drain=drain) as token:
            print(token, flush=True)
            require(
                sys.stdin.buffer.read(8) in {b"", b"release\n"}, "native-successor-control-invalid"
            )
        return 0
    require(
        REQUIRE_CGROUP.read_text(encoding="ascii") == f"0::/system.slice/{UNIT}\n",
        "native-successor-outside-action",
    )
    operation, token, *extra = arguments
    if operation == "gate":
        require(not extra, "native-successor-command-invalid")
        raw = sys.stdin.buffer.read(MAX_RECORD_BYTES + 1)
        require(len(raw) <= MAX_RECORD_BYTES, "native-successor-command-invalid")
        print(gate(journal, raw, token))
        return 0
    with lease.action(LEASE, owner=0, token=token):
        return _under_action(journal, operation, token, extra)


def canary_initial_guest_readback(journal: SuccessorJournal, token: str) -> Document:
    """Read the exact first-entry guest under the active lease; do not admit it."""
    from scripts.m3_12_canary_baseline import observe_initial_preflight_guest  # noqa: PLC0415

    lease.require_action(LEASE, owner=0, token=token)
    snapshot = journal.snapshot()
    original = decode(snapshot.original, "transaction")
    require(
        original["transactionId"] == CANARY_TRANSACTION
        and not snapshot.phases
        and not snapshot.rollbacks
        and not os.path.lexists(ROOT / "revoked"),
        "first-canary-initial-preflight-not-available",
    )
    binding = original["binding"]
    target = decode(journal.read("target.json"), "target")
    candidate = decode(journal.read("candidate.json"), "candidate")
    platform = decode(journal.read("platform.json"), "platform")
    decision = decode(
        evidence_bytes(journal, original["authorizationSha256"]), "first-canary-decision"
    )
    require(
        digest(target) == binding["targetSha256"]
        and digest(candidate) == binding["candidateSha256"]
        and digest(platform) == binding["platformSha256"]
        and original["predecessorSha256"] == target["predecessorSha256"]
        and original["leaseDomainSha256"] == target["leaseDomainSha256"],
        "first-canary-initial-preflight-original-changed",
    )
    require_canary_binding(decision, target, binding)
    enrollment = read_enrollment(journal, target)
    started = datetime.now(UTC)
    observed = observe_initial_preflight_guest(
        decision["hostIdentity"],
        predecessor_sha256=original["predecessorSha256"],
        namespace_sha256=platform["namespaceSha256"],
        candidate_artifact_sha256=candidate["hostAgentSha256"],
        enrollment_machine_sha256=enrollment["machineSha256"],
    )
    lease.require_action(LEASE, owner=0, token=token)
    require(not os.path.lexists(ROOT / "revoked"), "native-successor-revoked")
    return {
        "format": "lowerduckpond-m3-12-first-canary-leased-guest-readback-v1",
        "transactionSha256": snapshot.history.transaction_sha256,
        "leaseSha256": sha256(token.encode()).hexdigest(),
        "binding": binding,
        "targetInventorySha256": target["inventorySha256"],
        "startedAt": started.isoformat(timespec="microseconds"),
        "finishedAt": datetime.now(UTC).isoformat(timespec="microseconds"),
        "guest": observed,
    }


def canary_pending_backup_readback(journal: SuccessorJournal, token: str) -> Document:
    return _canary_pending_readback(journal, token, launch_effect=False)


def canary_pending_launch_readback(journal: SuccessorJournal, token: str) -> Document:
    return _canary_pending_readback(journal, token, launch_effect=True)


def canary_activation_readback(journal: SuccessorJournal, token: str) -> Document:
    return _canary_pending_readback(journal, token, launch_effect=False, activation=True)


def _canary_pending_readback(  # noqa: PLR0915 - one locked measurement for fixed effects
    journal: SuccessorJournal, token: str, *, launch_effect: bool, activation: bool = False
) -> Document:
    """Measure the fixed pending phase and its verified durable effect."""
    from scripts import m3_12_canary_baseline as baseline  # noqa: PLC0415
    from scripts import m3_12_droplet_observe as guest  # noqa: PLC0415
    from scripts.m3_12_backup_evidence import reopen_sealed_pending_restore  # noqa: PLC0415
    from scripts.m3_12_canary_enrollment import read_bound_invocation  # noqa: PLC0415

    owner = journal.owner
    lease_sha = sha256(token.encode()).hexdigest()
    phase_name = "durable-launch" if launch_effect else "final-backup-verification"
    if activation:
        phase_name = "activation-preparation"
    lease.require_action(LEASE, owner=owner, token=token)
    with (
        locks._lock(locks.REPOSITORY_LOCK, fcntl.LOCK_EX, owner),
        locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH, owner),
    ):
        _require_only_readback_process()
        started = datetime.now(UTC)
        snapshot = journal.snapshot()
        history = snapshot.history
        original = decode(snapshot.original, "transaction")
        require(
            original["transactionId"] == CANARY_TRANSACTION
            and history.phase == phase_name
            and (activation or history.pending)
            and not snapshot.rollbacks,
            "first-canary-pending-backup-unavailable",
        )
        pending = snapshot.phases[-1]
        binding = original["binding"]
        target = decode(journal.read("target.json"), "target")
        candidate = decode(journal.read("candidate.json"), "candidate")
        platform = decode(journal.read("platform.json"), "platform")
        artifact = candidate["hostAgentSha256"]
        decision = decode(
            evidence_bytes(journal, original["authorizationSha256"]), "first-canary-decision"
        )
        require_canary_binding(decision, target, binding)
        require(
            digest(target) == binding["targetSha256"]
            and digest(candidate) == binding["candidateSha256"]
            and digest(platform) == binding["platformSha256"]
            and target["predecessorSha256"] == original["predecessorSha256"]
            and target["successorProposalSha256"] == original["originalProposalSha256"]
            and target["leaseDomainSha256"] == original["leaseDomainSha256"]
            and lease_sha != pending["leaseSha256"],
            "first-canary-pending-backup-binding-changed",
        )
        old, preflight = read_bound_invocation(journal, pending["leaseSha256"], started)
        require(
            old["invocationId"] == pending["invocationId"]
            and instant(preflight["finishedAt"]) <= history.recorded_at,
            "first-canary-pending-backup-start-owner-changed",
        )
        historical = AdmissionContext(
            now=started,
            invocation_id=pending["invocationId"],
            enrolled_target=target,
            candidate_sha256=digest(candidate),
            platform_sha256=digest(platform),
            authority_sha256=original["authorizationSha256"],
            lease_sha256=pending["leaseSha256"],
            run_id=binding["runId"],
            active_authority=False,
            revoked=False,
            tenant_history=False,
            tenant_generation=False,
            unfinished_lifecycle=False,
            production_identifiers=frozenset(),
        )

        def measure() -> tuple[Document, Document]:
            forbidden: tuple[str, ...] = (
                "revoked",
                "rollback-request.json",
                "publication-fence.json",
            )
            if not launch_effect:
                forbidden += (
                    "launch-intent.json",
                    "launch-receipt.json",
                    "admission.json",
                    VIEW,
                )
            lease.require_action(LEASE, owner=owner, token=token)
            _require_only_readback_process()
            require(
                journal.snapshot() == snapshot
                and not any(os.path.lexists(ROOT / name) for name in forbidden),
                "first-canary-pending-backup-state-changed",
            )
            require_dark_health()
            predecessor_state._empty(owner)
            enrolled = read_enrollment(journal, target)
            _, predecessor, accepted = baseline._accepted(owner)
            sample: Document = guest.observe(owner)
            if launch_effect:
                admission, _, effect = read_canary_launch_effect(
                    journal, snapshot, allow_incomplete=True
                )
                require(
                    sample["metadata"]["dropletId"] == CANARY_DROPLET
                    and sample["hostIdentity"] == decision["hostIdentity"]
                    and sample["state"]
                    == {
                        "artifactSha256": artifact,
                        "launchPresent": (
                            effect["launchReceiptSha256"] is not None
                            or effect.get("launchRecordSha256") is not None
                        ),
                        "publication": "dark",
                    },
                    "first-canary-pending-launch-state-changed",
                )
            else:
                baseline._checked_state(sample, decision["hostIdentity"], artifact)
            with StateRepository(STATE, expected_owner=owner) as repository:
                namespace = repository.read(StateRecordPath.platform_namespace()).document
            require(
                predecessor == original["predecessorSha256"]
                and digest(namespace)
                == platform["namespaceSha256"]
                == digest(accepted["namespace"]),
                "first-canary-pending-backup-binding-changed",
            )
            observed = {
                "format": "lowerduckpond-m3-12-canary-guest-baseline-v1",
                "guest": sample,
                "enrollmentMachineSha256": enrolled["machineSha256"],
                "predecessorSha256": predecessor,
                "predecessorHeadSha256": CANARY_PREDECESSOR_HEAD,
                "namespaceSha256": digest(namespace),
                "repositoryBinding": accepted["repository_binding"],
            }
            if activation:
                proof = activation_proof(
                    journal,
                    snapshot,
                    NativeAuthority(historical, predecessor, candidate, platform, preflight),
                )
                if history.pending:
                    key = digest(proof)
                    require(
                        pending["stageConfigurationSha256"] == pending["evidenceSha256"] == key
                        and evidence_bytes(journal, key) == encode(proof),
                        "first-canary-activation-proof-changed",
                    )
                return observed, activation_effect(snapshot, proof)
            if launch_effect:
                require_launch_backup(
                    journal,
                    snapshot,
                    NativeAuthority(historical, predecessor, candidate, platform, preflight),
                    admission,
                    admission_evidence(journal, admission),
                )
                return observed, effect
            configuration = sha256(probe.read(probe.BACKUP, owner=owner, mode=0o600)).hexdigest()
            require(
                predecessor == original["predecessorSha256"]
                and digest(namespace)
                == platform["namespaceSha256"]
                == digest(accepted["namespace"])
                and configuration == pending["stageConfigurationSha256"]
                and evidence_bytes(journal, pending["evidenceSha256"])
                == encode(
                    {
                        "format": "lowerduckpond-m3-12-final-backup-start-observation-v1",
                        "artifactSha256": artifact,
                        "configurationSha256": configuration,
                        "repeatHeadSha256": pending["previousSha256"],
                        "transactionSha256": history.transaction_sha256,
                    }
                ),
                "first-canary-pending-backup-start-changed",
            )
            receipt, _ = reopen_sealed_pending_restore(journal, snapshot, historical)
            proof = decode_json_object(evidence_bytes(journal, receipt["observationSha256"]))
            require(
                proof["repositoryBinding"] == accepted["repository_binding"],
                "first-canary-pending-backup-repository-changed",
            )
            return observed, {
                "phase": "final-backup-verification",
                "headSha256": history.head_sha256,
                "startInvocationId": pending["invocationId"],
                "startLeaseSha256": pending["leaseSha256"],
                "configurationSha256": configuration,
                "backupReceiptSha256": digest(receipt),
                "backupObservationSha256": receipt["observationSha256"],
            }

        first, effect = measure()
        baseline._verify_artifact(artifact)
        capacity = [probe.capacity(path, owner=owner) for path in probe.CAPACITY_PATHS]
        require(
            measure() == (first, effect) and journal.snapshot() == snapshot,
            "first-canary-pending-backup-readback-changed",
        )
        return {
            "format": "lowerduckpond-m3-12-first-canary-leased-guest-readback-v1",
            "transactionSha256": history.transaction_sha256,
            "leaseSha256": lease_sha,
            "binding": binding,
            "targetInventorySha256": target["inventorySha256"],
            "startedAt": started.isoformat(timespec="microseconds"),
            "finishedAt": datetime.now(UTC).isoformat(timespec="microseconds"),
            "pendingEffect": effect,
            "guest": {
                "format": "lowerduckpond-m3-12-first-canary-initial-guest-preflight-v1",
                "baselineSha256": digest(first),
                "baseline": first,
                "bootSha256": first["guest"]["bootSha256"],
                "candidateArtifactSha256": artifact,
                "capacity": capacity,
                "repositoryBinding": first["repositoryBinding"],
            },
        }


def publish_initial_invocation(  # noqa: PLR0913 - fixed, mutually exclusive readback routes
    journal: SuccessorJournal,
    token: str,
    reviewed_receipt_sha256: str,
    *,
    pending_backup: bool = False,
    pending_launch: bool = False,
    activation: bool = False,
) -> Document:
    """Publish reviewed bytes corroborated by the selected native measurement."""
    from scripts.m3_12_canary_enrollment import load_reviewed_invocation  # noqa: PLC0415

    lease.require_action(LEASE, owner=0, token=token)
    lease_sha256 = sha256(token.encode()).hexdigest()
    evidence = load_reviewed_invocation(
        ROOT / f"reviewed-invocation-{lease_sha256}",
        owner=journal.owner,
        reviewed_receipt_sha256=reviewed_receipt_sha256,
    )
    prior = decode(evidence.receipt, "receipt")
    reviewed = decode_json_object(evidence.observation)["guestReadback"]
    snapshot = journal.snapshot()
    require(
        sum((pending_backup, pending_launch, activation)) <= 1,
        "first-canary-pending-preflight-changed",
    )
    if pending_backup or pending_launch or activation:
        phase_name = "durable-launch" if pending_launch else "final-backup-verification"
        readback = (
            canary_pending_launch_readback if pending_launch else canary_pending_backup_readback
        )
        if activation:
            phase_name = "activation-preparation"
            readback = canary_activation_readback
        require(
            snapshot.history.phase == phase_name and (activation or snapshot.history.pending),
            "first-canary-pending-preflight-changed",
        )
        live = readback(journal, token)
        effect = live["pendingEffect"]
        pending = snapshot.phases[-1]
        require(
            effect["phase"] == phase_name
            and effect["headSha256"] == snapshot.history.head_sha256
            and effect["startInvocationId"] == pending["invocationId"]
            and effect["startLeaseSha256"] == pending["leaseSha256"]
            and effect["configurationSha256"] == pending["stageConfigurationSha256"]
            and reviewed.get("pendingEffect") == effect
            and prior["invocationId"] != pending["invocationId"]
            and lease_sha256 != pending["leaseSha256"]
            and instant(reviewed["startedAt"]) > snapshot.history.recorded_at,
            "first-canary-pending-preflight-changed",
        )
    else:
        require("pendingEffect" not in reviewed, "first-canary-invocation-guest-changed")
        live = canary_initial_guest_readback(journal, token)
    require(
        all(
            reviewed[key] == live[key]
            for key in (
                "format",
                "transactionSha256",
                "leaseSha256",
                "binding",
                "targetInventorySha256",
            )
        )
        and all(
            reviewed["guest"][key] == live["guest"][key]
            for key in (
                "format",
                "baselineSha256",
                "bootSha256",
                "candidateArtifactSha256",
                "repositoryBinding",
            )
        )
        and prior["startedAt"] == receipt_time(instant(reviewed["startedAt"]))
        and prior["finishedAt"] == receipt_time(instant(reviewed["finishedAt"]))
        and instant(prior["oldestSupportingAt"])
        <= instant(reviewed["startedAt"])
        <= instant(reviewed["finishedAt"])
        <= instant(live["startedAt"]),
        "first-canary-invocation-guest-changed",
    )
    lease.require_action(LEASE, owner=0, token=token)
    require(journal.snapshot() == snapshot, "first-canary-invocation-head-changed")
    require(not os.path.lexists(ROOT / "revoked"), "native-successor-revoked")
    raw = evidence.publish(
        journal,
        lease_sha256=lease_sha256,
        reviewed_observation_sha256=prior["observationSha256"],
        now=datetime.now(UTC),
    )
    return decode_json_object(raw)


def canary_pending_dark(journal: SuccessorJournal, token: str) -> Document:
    """Return the original pending receipt under the exact live canary lease."""
    trusted = read_authority(journal, token)
    current = journal.snapshot()
    require(
        trusted.context.transaction_id == CANARY_TRANSACTION
        and current.history.pending
        and current.history.phase in {"dark-staging", "dark-repeat"},
        "first-canary-dark-not-pending",
    )
    pending = current.phases[-1]
    require(
        pending["transition"] == "started"
        and pending["transactionSha256"] == current.history.transaction_sha256
        and pending["invocationId"] == trusted.context.invocation_id
        and pending["leaseSha256"] == trusted.context.lease_sha256
        and pending["stageConfigurationSha256"]
        == digest(stage_configuration(pending["phase"], trusted.candidate["hostAgentSha256"])),
        "first-canary-dark-pending-authority-changed",
    )
    return pending


def _under_action(journal: SuccessorJournal, operation: str, token: str, extra: list[str]) -> int:
    if operation == "action" and len(extra) == 1:
        trusted = read_authority(journal, token)
        phase_name = journal.snapshot().history.phase
        if phase_name not in CONFIGURATION_PHASES or phase_name is None:
            raise ValueError("native-successor-no-configuration-stage")
        guard_configuration(
            journal,
            stage_configuration(phase_name, trusted.candidate["hostAgentSha256"]),
            trusted.context,
            predecessor_sha256=trusted.predecessor,
            candidate=trusted.candidate,
            state=STATE,
            directory=ROOT,
        )
        return subprocess.call(["/bin/sh", "-c", extra[0]])  # noqa: S603 - leased Ansible channel
    publish_operations = {
        "first-canary-publish-initial-invocation": (False, False, False),
        "first-canary-publish-pending-backup-invocation": (True, False, False),
        "first-canary-publish-pending-launch-invocation": (False, True, False),
        "first-canary-publish-activation-invocation": (False, False, True),
    }
    if operation in publish_operations:
        require(len(extra) == 1, "native-successor-command-invalid")
        pending_backup, pending_launch, activation = publish_operations[operation]
        result = publish_initial_invocation(
            journal,
            token,
            extra[0],
            pending_backup=pending_backup,
            pending_launch=pending_launch,
            activation=activation,
        )
        sys.stdout.buffer.write(encode(result))
        return 0
    require(not extra, "native-successor-command-invalid")
    direct_operations = {
        "first-canary-read-initial-guest": canary_initial_guest_readback,
        "first-canary-read-pending-backup-guest": canary_pending_backup_readback,
        "first-canary-read-pending-launch-guest": canary_pending_launch_readback,
        "first-canary-read-activation-guest": canary_activation_readback,
        "first-canary-verify-preparation": canary_preparation,
        "first-canary-pending-dark": canary_pending_dark,
        "first-canary-retain-recovered-dark-stage": retain_canary_recovered_dark_stage,
    }
    if operation in direct_operations:
        result = direct_operations[operation](journal, token)
    elif operation == "launch":
        result = launch(journal, token)
    elif operation == "first-canary-prepare-admission":
        raw = sys.stdin.buffer.read(MAX_RECORD_BYTES + 1)
        require(len(raw) <= MAX_RECORD_BYTES, "first-canary-admission-review-invalid")
        reviewed = decode_json_object(raw)
        require(raw == encode(reviewed), "first-canary-admission-review-invalid")
        result = prepare_canary_admission(journal, token, reviewed)
    elif operation in {"first-canary-final-backup", "first-canary-commit-sealed-backup"}:
        from scripts.m3_12_native_backup import run as final_backup  # noqa: PLC0415

        def backup_dark() -> None:
            _require_only_readback_process()
            require_dark_health()
            predecessor_state._empty(journal.owner)

        sealed = operation == "first-canary-commit-sealed-backup"
        result = final_backup(
            journal,
            lambda: read_authority(journal, token),
            backup_dark if sealed else require_dark_health,
            sealed_only=sealed,
        )
    elif operation == "first-canary-reconcile-durable-launch":
        result = canary_launch_phase(journal, "reconcile", token, replacement=True)
    elif operation == "first-canary-finish-dark":
        limit = 2 * MAX_RECEIPT_BYTES  # bounded canonical envelope around the recap
        recap = sys.stdin.buffer.read(limit + 1)
        require(len(recap) <= limit, "first-canary-dark-recap-too-large")
        result = _canary_dark(journal, read_authority(journal, token), token, recap)
    elif operation in {"start", "reconcile"}:
        result = phase(journal, operation, token)
    elif operation in {"pin-predecessor", "rollback", "resume-rollback"}:
        result = physical(journal, token, operation)
    else:
        raise ValueError("native-successor-command-invalid")
    sys.stdout.buffer.write(encode(result))
    return 0


def main() -> int:
    try:
        require(os.geteuid() == 0, "native-successor-root-required")
        with DurableDirectory.open(ROOT, expected_owner=0, expected_directory_mode=0o700) as root:
            return dispatch(SuccessorJournal(root, 0), sys.argv[1:])
    except Exception:
        print("m3_12_successor_action_refused", file=sys.stderr)
        return 2
