"""Resume the separately reviewed interrupted first-canary dark-staging phase."""

from __future__ import annotations

import fcntl
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from lowerduckpond_static_host_agent import successor_rollback as rollback
from lowerduckpond_static_host_agent.backup_identity import RepositoryIdentity
from lowerduckpond_static_host_agent.caddy_admin import verify_running_caddy
from lowerduckpond_static_host_agent.caddy_runtime import CaddyRuntime
from lowerduckpond_static_host_agent.caddy_startup import CaddyStartupStore
from lowerduckpond_static_host_agent.durable import DurableDirectory
from lowerduckpond_static_host_agent.entrypoints import _open_caddy_control_runtime
from lowerduckpond_static_host_agent.first_canary import VIEW
from lowerduckpond_static_host_agent.locks import LockName, StateBusyError
from lowerduckpond_static_host_agent.repository import StateRecordPath, StateRepository

from scripts import m3_11_production_initialize as locks
from scripts import m3_11_production_lease as lease
from scripts import m3_11_production_observe as predecessor_state
from scripts import m3_11_production_probe as probe
from scripts import m3_11_production_records as predecessor_records
from scripts import m3_12_canary_baseline as baseline
from scripts import m3_12_droplet_observe as guest
from scripts import m3_12_native as host
from scripts.m3_11_playbook_recap import MAX_RECEIPT_BYTES, validate_recap
from scripts.m3_12_canary_enrollment import load_reviewed_invocation, read_bound_invocation
from scripts.m3_12_contracts import (
    CANARY_PREDECESSOR_HEAD,
    CANARY_TRANSACTION,
    LIVE_EVIDENCE_AGE,
    MAX_RECORD_BYTES,
    AdmissionContext,
    Document,
    ValidationError,
    decode,
    digest,
    encode,
    instant,
    receipt_time,
    require,
    require_canary_binding,
)
from scripts.m3_12_successor import accepted_predecessor, stage_configuration
from scripts.m3_12_successor_journal import Snapshot, SuccessorJournal
from scripts.m3_12_transaction import Reconciliation

FORMAT = "lowerduckpond-m3-12-canary-dark-recovery-binding-v1"
APPROVAL_FORMAT = "lowerduckpond-m3-12-canary-dark-recovery-approval-v1"
SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
PIN_FORMAT = "lowerduckpond-m3-12-dark-recovery-rollback-approval-v1"


def pin_review(journal: SuccessorJournal, key: str, approval: str, snapshot: Snapshot) -> Document:
    record = host.decode_json_object(host.evidence_bytes(journal, key))
    reference = record.get("predecessor")
    require(
        isinstance(reference, dict)
        and set(reference) == {"generation", "manifestSha256"}
        and isinstance(reference["generation"], str)
        and isinstance(reference["manifestSha256"], str)
        and SHA.fullmatch(reference["manifestSha256"]) is not None
        and record
        == {
            "format": PIN_FORMAT,
            "recoveryApprovalSha256": approval,
            "transactionSha256": snapshot.history.transaction_sha256,
            "pendingHeadSha256": snapshot.history.head_sha256,
            "predecessor": reference,
        },
        "dark-recovery-rollback-review-changed",
    )
    assert isinstance(reference, dict)  # noqa: S101 - narrowed after the required runtime check
    return reference


def require_active_predecessor(runtime: CaddyRuntime, reference: Document) -> None:
    active = runtime.read_active()
    require(active == reference["generation"], "dark-recovery-rollback-generation-changed")
    with runtime.open_verified_generation(active) as generation:
        require(
            rollback._generation(generation, preceding=True) == reference,
            "dark-recovery-rollback-manifest-changed",
        )
        verify_running_caddy(generation)
    require(runtime.read_active() == active, "dark-recovery-rollback-generation-changed")


def require_selected_predecessor(runtime: CaddyRuntime, reference: Document) -> None:
    require_active_predecessor(runtime, reference)
    with CaddyStartupStore.open(Path("/etc/caddy/intents"), expected_owner=0) as startup:
        require(startup.inventory_is_empty(), "dark-recovery-caddy-startup-pending")


@dataclass(frozen=True)
class Observation:
    """Digests from the separately verified package and current native readback."""

    boot_sha256: str
    package_sha256: str
    preflight_sha256: str
    partial_effect_sha256: str
    selected_artifact_sha256: str | None = None


def expected_binding(
    journal: SuccessorJournal,
    reviewed_approval_sha256: str,
    authority: AdmissionContext,
    observed: Observation,
) -> bytes:
    """Compute a new binding only within the separately pinned pre-lease approval."""
    snapshot = reviewed_pending(journal, reviewed_approval_sha256, observed)
    transaction = decode(snapshot.original, "transaction")
    target = decode(journal.read("target.json"), "target")
    pending = snapshot.phases[-1]
    native = transaction["binding"]
    require(
        authority.transaction_id == CANARY_TRANSACTION
        and authority.active_authority
        and not authority.revoked
        and not authority.tenant_history
        and not authority.tenant_generation
        and not authority.unfinished_lifecycle,
        "dark-recovery-authority-changed",
    )
    require(
        native["targetSha256"] == digest(target) == digest(dict(authority.enrolled_target))
        and target["targetKind"] == "production-host"
        and target["purpose"] == "production"
        and native["runId"] == authority.run_id
        and native["candidateSha256"] == authority.candidate_sha256
        and native["platformSha256"] == authority.platform_sha256
        and transaction["authorizationSha256"] == authority.authority_sha256
        and pending["invocationId"] != authority.invocation_id
        and pending["leaseSha256"] != authority.lease_sha256,
        "dark-recovery-authority-changed",
    )
    require(
        SHA.fullmatch(observed.preflight_sha256) is not None,
        "dark-recovery-readback-digest-invalid",
    )
    return encode(
        {
            "format": FORMAT,
            "reviewedApprovalSha256": reviewed_approval_sha256,
            "preflightSha256": observed.preflight_sha256,
            "newInvocationId": authority.invocation_id,
            "newLeaseSha256": authority.lease_sha256,
        }
    )


def original_pin(journal: SuccessorJournal, snapshot: Snapshot, approval: str) -> Document:
    link = journal.read(f"dark-recovery-rollback-{approval}.json")
    key = host.decode_json_object(link)["reviewSha256"]
    reference = pin_review(journal, key, approval, snapshot)
    require(
        link == encode({"reviewSha256": key})
        and journal.read(rollback.PREDECESSOR[0]) == encode(reference),
        "dark-recovery-rollback-pin-changed",
    )
    return reference


def successor_anchor(journal: SuccessorJournal, snapshot: Snapshot) -> Document:
    """Reopen the original claim and its historical proof without renewing it."""
    old = journal.read(f"dark-recovery-head-{snapshot.history.head_sha256}.json")
    binding = host.decode_json_object(old)
    require(
        set(binding)
        == {
            "format",
            "reviewedApprovalSha256",
            "preflightSha256",
            "newInvocationId",
            "newLeaseSha256",
        }
        and binding["format"] == FORMAT
        and old == encode(binding),
        "dark-recovery-original-binding-invalid",
    )
    approval = binding["reviewedApprovalSha256"]
    raw = host.evidence_bytes(journal, binding["preflightSha256"])
    receipt = decode(raw, "receipt")
    invocation, checked = read_bound_invocation(
        journal, binding["newLeaseSha256"], datetime.now(UTC)
    )
    require(
        checked == receipt and invocation["preflightSha256"] == binding["preflightSha256"],
        "dark-recovery-original-preflight-changed",
    )
    observation = host.decode_json_object(
        host.evidence_bytes(journal, receipt["observationSha256"])
    )
    require(
        receipt["invocationId"] == binding["newInvocationId"] == observation["invocationId"]
        and observation["leaseSha256"] == binding["newLeaseSha256"]
        and observation["guestReadback"]["darkRecovery"]["reviewedApprovalSha256"] == approval
        and observation["guestReadback"]["darkRecovery"]["pendingHeadSha256"]
        == snapshot.history.head_sha256,
        "dark-recovery-original-preflight-changed",
    )
    original = host.decode_json_object(host.evidence_bytes(journal, approval))
    require(
        original["format"] == APPROVAL_FORMAT and "successor" not in original,
        "dark-recovery-original-approval-invalid",
    )
    reviewed_pending(
        journal,
        approval,
        Observation(
            original["bootSha256"], original["packageSha256"], "", original["partialEffectSha256"]
        ),
    )
    reference = original_pin(journal, snapshot, approval)
    return {
        "bindingSha256": sha256(old).hexdigest(),
        "approvalSha256": approval,
        "preflightSha256": binding["preflightSha256"],
        "leaseSha256": binding["newLeaseSha256"],
        "invocationId": binding["newInvocationId"],
        "predecessor": reference,
        "pinLinkSha256": sha256(
            journal.read(f"dark-recovery-rollback-{approval}.json")
        ).hexdigest(),
    }


def _historical_recovery_claim(
    journal: SuccessorJournal, snapshot: Snapshot, raw: bytes
) -> tuple[Document, Document, Document]:
    """Authenticate a superseded claim without granting it live authority."""
    claim = host.decode_json_object(raw)
    require(
        set(claim)
        == {
            "format",
            "reviewedApprovalSha256",
            "preflightSha256",
            "newInvocationId",
            "newLeaseSha256",
        }
        and claim["format"] == FORMAT
        and raw == encode(claim),
        "dark-recovery-replacement-claim-invalid",
    )
    key = claim["reviewedApprovalSha256"]
    prior = host.decode_json_object(host.evidence_bytes(journal, key))
    selection = prior.get("selectedCandidate")
    require(selection is None or isinstance(selection, dict), "dark-recovery-selection-invalid")
    reviewed_pending(
        journal,
        key,
        Observation(
            prior["bootSha256"],
            prior["packageSha256"],
            "",
            prior["partialEffectSha256"],
            selection["artifactSha256"] if selection is not None else None,
        ),
    )
    receipt = decode(host.evidence_bytes(journal, claim["preflightSha256"]), "receipt")
    invocation, checked = read_bound_invocation(journal, claim["newLeaseSha256"], datetime.now(UTC))
    readback = host.decode_json_object(host.evidence_bytes(journal, receipt["observationSha256"]))[
        "guestReadback"
    ]
    require(
        checked == receipt
        and invocation["preflightSha256"] == claim["preflightSha256"]
        and receipt["invocationId"] == claim["newInvocationId"]
        and readback["guest"]["bootSha256"] == prior["bootSha256"]
        and readback.get("selectedCandidate") == prior.get("selectedCandidate")
        and readback["darkRecovery"]
        == {
            "reviewedApprovalSha256": key,
            "pendingHeadSha256": snapshot.history.head_sha256,
            "packageSha256": prior["packageSha256"],
            "partialEffectSha256": prior["partialEffectSha256"],
            "processDrained": True,
        },
        "dark-recovery-replacement-preflight-changed",
    )
    return claim, prior, receipt


def _replacement_slot(
    journal: SuccessorJournal,
    snapshot: Snapshot,
    approval: str,
    anchor: Document,
    replaces: str | None,
) -> tuple[str, list[tuple[Document, Document]]]:
    """Find one current tip or the vacant slot immediately after it."""
    head = snapshot.history.head_sha256
    slot = f"dark-recovery-successor-{head}.json"
    parent: str | None = None
    previous: list[tuple[Document, Document]] = []
    seen: set[str] = set()
    try:
        raw = journal.read(slot)
    except FileNotFoundError:
        require(replaces is None, "dark-recovery-replacement-parent-not-current")
        return slot, previous
    while True:
        key = sha256(raw).hexdigest()
        try:
            claim, decision, receipt = _historical_recovery_claim(journal, snapshot, raw)
        except (FileNotFoundError, KeyError, TypeError) as exc:
            raise ValidationError("dark-recovery-replacement-proof-missing") from exc
        require(
            key not in seen
            and decision["successor"] == anchor
            and decision.get("replacesBindingSha256") == parent,
            "dark-recovery-replacement-chain-changed",
        )
        seen.add(key)
        child = f"dark-recovery-replacement-{head}-{key}.json"
        try:
            next_raw = journal.read(child)
        except FileNotFoundError:
            if claim["reviewedApprovalSha256"] == approval:
                return slot, previous
            require(replaces == key, "dark-recovery-replacement-parent-not-current")
            return child, [*previous, (claim, receipt)]
        previous.append((claim, receipt))
        parent, slot, raw = key, child, next_raw


def binding_name(journal: SuccessorJournal, approval: str, snapshot: Snapshot) -> str:
    record = host.decode_json_object(host.evidence_bytes(journal, approval))
    if "successor" in record:
        anchor = successor_anchor(journal, snapshot)
        require(record["successor"] == anchor, "dark-recovery-successor-anchor-changed")
        return _replacement_slot(
            journal, snapshot, approval, anchor, record.get("replacesBindingSha256")
        )[0]
    return f"dark-recovery-head-{snapshot.history.head_sha256}.json"


def reviewed_pending(
    journal: SuccessorJournal, reviewed_approval_sha256: str, observed: Observation
) -> Snapshot:
    """Require the unchanged original intent before admitting any new invocation."""
    require(
        SHA.fullmatch(reviewed_approval_sha256) is not None, "invalid-dark-recovery-approval-digest"
    )
    snapshot = journal.snapshot()
    history = snapshot.history
    transaction = decode(snapshot.original, "transaction")
    require(
        transaction["transactionId"] == CANARY_TRANSACTION
        and history.phase == "dark-staging"
        and history.pending
        and history.head_sha256 is not None
        and history.completed == ("preparation",)
        and not snapshot.rollbacks,
        "dark-recovery-not-pending-original-stage",
    )
    pending = snapshot.phases[-1]
    native = transaction["binding"]
    require(
        all(
            SHA.fullmatch(value) is not None
            for value in (
                observed.boot_sha256,
                observed.package_sha256,
                observed.partial_effect_sha256,
            )
        ),
        "dark-recovery-readback-digest-invalid",
    )
    approval = {
        "format": APPROVAL_FORMAT,
        "transactionSha256": history.transaction_sha256,
        "pendingHeadSha256": history.head_sha256,
        "configurationSha256": pending["stageConfigurationSha256"],
        "targetSha256": native["targetSha256"],
        "candidateSha256": native["candidateSha256"],
        "platformSha256": native["platformSha256"],
        "bootSha256": observed.boot_sha256,
        "packageSha256": observed.package_sha256,
        "partialEffectSha256": observed.partial_effect_sha256,
        "oldInvocationId": pending["invocationId"],
        "oldLeaseSha256": pending["leaseSha256"],
    }
    raw = journal.read(f"evidence-{reviewed_approval_sha256}.json")
    reviewed = host.decode_json_object(raw)
    if "successor" in reviewed:
        approval["successor"] = successor_anchor(journal, snapshot)
    if "replacesBindingSha256" in reviewed:
        parent = reviewed["replacesBindingSha256"]
        require(
            "successor" in approval
            and isinstance(parent, str)
            and SHA.fullmatch(parent) is not None,
            "dark-recovery-replacement-parent-invalid",
        )
        approval["replacesBindingSha256"] = parent
    selection = reviewed.get("selectedCandidate")
    if selection is not None:
        candidate = decode(journal.read("candidate.json"), "candidate")
        require(
            "replacesBindingSha256" in approval
            and isinstance(selection, dict)
            and set(selection) == {"artifactSha256", "activeCustodySeconds"}
            and selection["artifactSha256"]
            == candidate["hostAgentSha256"]
            == observed.selected_artifact_sha256
            and type(selection["activeCustodySeconds"]) is int
            and selection["activeCustodySeconds"] > 0,
            "dark-recovery-selected-candidate-review-changed",
        )
        approval["selectedCandidate"] = selection
    require(
        sha256(raw).hexdigest() == reviewed_approval_sha256 and raw == encode(approval),
        "dark-recovery-approval-changed",
    )
    return snapshot


def _require_native_invocation(
    journal: SuccessorJournal, authority: AdmissionContext, observed: Observation
) -> None:
    invocation, preflight = read_bound_invocation(journal, authority.lease_sha256, authority.now)
    require(
        invocation["invocationId"] == authority.invocation_id
        and invocation["preflightSha256"] == observed.preflight_sha256 == digest(preflight),
        "dark-recovery-native-invocation-changed",
    )


def publish_binding(
    journal: SuccessorJournal,
    reviewed_approval_sha256: str,
    authority: AdmissionContext,
    observed: Observation,
) -> str:
    """Publish once under caller-held native owner and action exclusion.

    The live invocation and its preflight must already be durably present.
    No journal slot is claimed if the evidence cannot be authenticated.
    """
    expected = expected_binding(journal, reviewed_approval_sha256, authority, observed)
    _require_native_invocation(journal, authority, observed)
    journal.immutable(binding_name(journal, reviewed_approval_sha256, journal.snapshot()), expected)
    return verify_binding(journal, reviewed_approval_sha256, authority, observed)


def verify_binding(
    journal: SuccessorJournal,
    reviewed_approval_sha256: str,
    authority: AdmissionContext,
    observed: Observation,
) -> str:
    """Require the one immutable continuation for this approved old pending head."""
    expected = expected_binding(journal, reviewed_approval_sha256, authority, observed)
    raw = journal.read(binding_name(journal, reviewed_approval_sha256, journal.snapshot()))
    require(raw == expected, "dark-recovery-binding-changed")
    _require_native_invocation(journal, authority, observed)
    return sha256(raw).hexdigest()


def bound_configuration_receipt(
    journal: SuccessorJournal,
    reviewed_approval_sha256: str,
    authority: AdmissionContext,
    observed: Observation,
    request: Document,
) -> Document:
    """Recheck exact pending evidence before allowing the separately reviewed action.

    This helper performs no action; it is not a substitute for native host,
    action-lock, selected-artifact, or dark postcondition verification.
    """
    prior = journal.snapshot()
    verify_binding(journal, reviewed_approval_sha256, authority, observed)
    require(journal.snapshot() == prior, "dark-recovery-head-changed")
    candidate = decode(journal.read("candidate.json"), "candidate")
    configuration = stage_configuration("dark-staging", candidate["hostAgentSha256"])
    pending = prior.phases[-1]
    require(
        digest(candidate) == authority.candidate_sha256
        and encode(request) == encode(configuration)
        and pending["stageConfigurationSha256"] == digest(configuration),
        "dark-recovery-configuration-changed",
    )
    return pending


def recovery_recap_context(
    journal: SuccessorJournal,
    reviewed_approval_sha256: str,
    authority: AdmissionContext,
    observed: Observation,
) -> str:
    """Separate the replacement run's recap from every prior attempt's recap."""
    return recap_context(verify_binding(journal, reviewed_approval_sha256, authority, observed))


def recap_context(binding: str) -> str:
    return digest(
        {
            "format": "lowerduckpond-m3-12-canary-dark-recovery-recap-context-v1",
            "bindingSha256": binding,
        }
    )


TIMED_RECAP = "lowerduckpond-m3-12-dark-recovery-timed-recap-v1"


def timed_recovery_recap(raw: bytes, started: datetime, finished: datetime) -> bytes:
    """Bind an observed controller interval to the exact Ansible recap."""
    require(0 < len(raw) <= MAX_RECEIPT_BYTES, "dark-recovery-recap-size-invalid")
    return encode(
        {
            "format": TIMED_RECAP,
            "startedAt": started.isoformat(timespec="microseconds"),
            "finishedAt": finished.isoformat(timespec="microseconds"),
            "recap": host.decode_json_object(raw),
        }
    )


def recovery_recap_interval(
    raw: bytes, preflight: Document, now: datetime
) -> tuple[bytes, Document | None]:
    """Validate timing without changing the ordinary recap contract."""
    document = host.decode_json_object(raw)
    if document.get("format") != TIMED_RECAP:
        return raw, None
    require(
        set(document) == {"format", "startedAt", "finishedAt", "recap"} and raw == encode(document),
        "dark-recovery-timed-recap-invalid",
    )
    started = instant(document["startedAt"])
    finished = instant(document["finishedAt"])
    require(
        instant(preflight["finishedAt"]) <= started <= finished <= now,
        "dark-recovery-timed-recap-chronology",
    )
    return encode(document["recap"]), {
        "startedAt": document["startedAt"],
        "finishedAt": document["finishedAt"],
    }


def verify_recovery_recap(
    journal: SuccessorJournal,
    reviewed_approval_sha256: str,
    authority: AdmissionContext,
    observed: Observation,
    recap: bytes,
) -> str:
    """Validate the replacement recap, not the live postcondition or drain."""
    context = recovery_recap_context(journal, reviewed_approval_sha256, authority, observed)
    validate_recap(recap, context, idempotent=False, expected_host=host.CANARY_PLAYBOOK_HOST)
    return sha256(recap).hexdigest()


PARTIAL_FILES = (
    (Path("/usr/local/libexec/lowerduckpond/host-restore-gate"), 0o755),
    (Path("/etc/systemd/system/lowerduckpond-restore-gate.service"), 0o644),
)
ABSENT = (
    "revoked",
    "launch-intent.json",
    "launch-receipt.json",
    "admission.json",
    "rollback-request.json",
    "publication-fence.json",
    VIEW,
)
READBACK_FIELDS = (
    "format",
    "transactionSha256",
    "leaseSha256",
    "binding",
    "targetInventorySha256",
    "darkRecovery",
)
GUEST_FIELDS = (
    "format",
    "baselineSha256",
    "bootSha256",
    "candidateArtifactSha256",
    "repositoryBinding",
)


def partial_effect() -> Document:
    """Measure the two fixed files from the partial playbook and their protected metadata."""
    files = []
    for path, mode in PARTIAL_FILES:
        before = path.lstat()
        raw = probe.read(path, owner=0, mode=mode)
        after = path.lstat()
        require(
            before.st_gid == after.st_gid == 0
            and (before.st_dev, before.st_ino, before.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_ctime_ns)
            and path.resolve(strict=True) == path
            and bool(raw),
            "dark-recovery-partial-effect-custody",
        )
        files.append(
            {
                "path": str(path),
                "mode": mode,
                "sha256": sha256(raw).hexdigest(),
                "modifiedNs": str(after.st_mtime_ns),
            }
        )
    return {"format": "lowerduckpond-m3-12-dark-recovery-partial-effect-v1", "files": files}


def require_owner_interval(seconds: int) -> None:
    """Read the active owner's finite systemd interval in exact microseconds."""
    property_value = subprocess.run(
        [
            "/usr/bin/busctl",
            "--json=short",
            "get-property",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1/unit/lowerduckpond_2dm3_2d12_2drecovery_2downer_2eservice",
            "org.freedesktop.systemd1.Service",
            "RuntimeMaxUSec",
        ],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    require(
        property_value.returncode == 0
        and host.decode_json_object(property_value.stdout)
        == {"type": "t", "data": seconds * 1_000_000},
        "dark-recovery-owner-interval-changed",
    )


def selected_candidate_readback(identity: Document, artifact: str) -> tuple[Document, str]:
    """Measure the selected successor without attributing its bytes to M3.11."""
    with (
        locks._lock(locks.REPOSITORY_LOCK, fcntl.LOCK_EX, 0),
        locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH, 0),
    ):
        accepted = baseline._accepted(0)
        _, predecessor, earlier = accepted
        marker = earlier["predecessor"].encode()
        require(
            probe.read(probe.COMPLETION, owner=0, mode=0o400) == marker,
            "dark-recovery-selected-predecessor-marker-changed",
        )
        machine = guest.production_enrollment_machine_sha256(0)
        observed = guest.observe(0)
        baseline._checked_state(observed, identity, artifact)
        baseline._verify_artifact(artifact)
        config = probe.read(probe.BACKUP, owner=0, mode=0o600)
        env = probe.environment(
            config, region="nyc3", locator=baseline.BACKUP_LOCATOR, recovery=True, rotation=True
        )
        restic = json.loads(probe.repository_config(env), object_pairs_hook=probe.unique_object)
        require(
            isinstance(restic, dict)
            and type(restic.get("version")) is int
            and restic["version"] == probe.RESTIC_VERSION
            and isinstance(restic.get("id"), str)
            and SHA.fullmatch(restic["id"]) is not None,
            "dark-recovery-selected-repository-config-invalid",
        )
        binding = RepositoryIdentity(restic["id"], probe.NODE, env["RESTIC_REPOSITORY"]).binding()
        capacity = [probe.capacity(path, owner=0) for path in probe.CAPACITY_PATHS]
        predecessor_state._empty(0)
        require(
            binding["value"] == earlier["repository_binding"]
            and guest.observe(0) == observed
            and guest.production_enrollment_machine_sha256(0) == machine
            and baseline._accepted(0) == accepted
            and probe.read(probe.COMPLETION, owner=0, mode=0o400) == marker
            and probe.read(probe.BACKUP, owner=0, mode=0o600) == config,
            "dark-recovery-selected-baseline-changed",
        )
    measured = {
        "format": "lowerduckpond-m3-12-canary-guest-baseline-v1",
        "guest": observed,
        "enrollmentMachineSha256": machine,
        "predecessorSha256": predecessor,
        "predecessorHeadSha256": CANARY_PREDECESSOR_HEAD,
        "namespaceSha256": digest(earlier["namespace"]),
        "repositoryBinding": binding["value"],
    }
    return {
        "format": "lowerduckpond-m3-12-first-canary-initial-guest-preflight-v1",
        "baselineSha256": digest(measured),
        "baseline": measured,
        "bootSha256": observed["bootSha256"],
        "candidateArtifactSha256": artifact,
        "capacity": capacity,
        "repositoryBinding": binding["value"],
    }, earlier["candidate"]["artifact_sha256"]


@dataclass(frozen=True)
class Recovery:
    journal: SuccessorJournal
    token: str
    approval: str
    package: str

    @property
    def lease_sha256(self) -> str:
        return sha256(self.token.encode()).hexdigest()

    def _action(self) -> None:
        lease.require_action(host.LEASE, owner=0, token=self.token)

    def selection_review(self) -> Document | None:
        approval = host.decode_json_object(host.evidence_bytes(self.journal, self.approval))
        selection = approval.get("selectedCandidate")
        if selection is not None and not isinstance(selection, dict):
            raise ValidationError("dark-recovery-selection-invalid")
        return selection

    def _pin_reference(self, snapshot: Snapshot) -> Document:
        try:
            reviewed = host.decode_json_object(host.evidence_bytes(self.journal, self.approval))
            if "successor" in reviewed:
                return successor_anchor(self.journal, snapshot)["predecessor"]  # type: ignore[no-any-return]
            return original_pin(self.journal, snapshot, self.approval)
        except FileNotFoundError:
            raise ValueError("dark-recovery-rollback-pin-missing") from None

    def pin_predecessor(self, key: str) -> Document:
        require(
            "successor"
            not in host.decode_json_object(host.evidence_bytes(self.journal, self.approval)),
            "dark-recovery-successor-cannot-pin",
        )
        host._require_only_readback_process()
        observed, trusted, configuration = self._current()
        prior = self.journal.snapshot()
        self._pending_readback(observed, trusted, configuration)
        reference = pin_review(self.journal, key, self.approval, prior)
        with (
            locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH, 0),
            _open_caddy_control_runtime() as runtime,
            CaddyStartupStore.open(Path("/etc/caddy/intents"), expected_owner=0) as startup,
        ):
            raw = predecessor_records.operate(host.PREDECESSOR, ["read"], b"", owner=0)
            accepted, original = accepted_predecessor(predecessor_records.decode(raw))
            engine = rollback.PhysicalRollback(
                host.STATE,
                host.ROOT,
                host.PUBLICATION,
                runtime,
                require_lease=self._action,
                restart=lambda: None,
                startup=startup,
            )
            with engine.locked() as (records, _):
                require(
                    accepted == trusted.predecessor
                    and guest.selected_artifact(0) == original["candidate"]["artifact_sha256"]
                    and not engine.gate(),
                    "dark-recovery-rollback-predecessor-changed",
                )
                require_active_predecessor(runtime, reference)
                require(
                    self._observe()[:2] == (replace(observed, preflight_sha256=""), prior),
                    "dark-recovery-rollback-state-changed",
                )
                host._require_only_readback_process()
                rollback._store(records, rollback.PREDECESSOR, reference, 0)
                self.journal.immutable(
                    f"dark-recovery-rollback-{self.approval}.json", encode({"reviewSha256": key})
                )
        return self._pin_reference(prior)

    def _observe(self) -> tuple[Observation, Snapshot, Document]:
        self._action()
        effect = partial_effect()
        key = digest(effect)
        require(
            host.evidence_bytes(self.journal, key) == encode(effect),
            "dark-recovery-partial-effect-changed",
        )
        selection = self.selection_review()
        selected = guest.selected_artifact(0) if selection is not None else None
        observed = Observation(guest.boot_sha256(), self.package, "", key, selected)
        snapshot = reviewed_pending(self.journal, self.approval, observed)
        require(
            all(not os.path.lexists(host.ROOT / name) for name in ABSENT)
            and not os.path.lexists(host.STATE / "platform" / "launch.json")
            and guest.publication_state(0) == "dark",
            "dark-recovery-publication-or-rollback-changed",
        )
        if selection is not None:
            require(
                not any(
                    os.path.lexists(host.ROOT / name)
                    for name in ("prepared-admission.json", "canary-closed")
                ),
                "dark-recovery-selected-admission-changed",
            )
        tx = decode(snapshot.original, "transaction")
        target = decode(self.journal.read("target.json"), "target")
        candidate = decode(self.journal.read("candidate.json"), "candidate")
        platform = decode(self.journal.read("platform.json"), "platform")
        pending = snapshot.phases[-1]
        host.evidence_bytes(self.journal, pending["evidenceSha256"])
        configuration = stage_configuration("dark-staging", candidate["hostAgentSha256"])
        require(
            tx["binding"]["targetSha256"] == digest(target)
            and tx["binding"]["candidateSha256"] == digest(candidate)
            and tx["binding"]["platformSha256"] == digest(platform)
            and tx["predecessorSha256"] == target["predecessorSha256"]
            and tx["originalProposalSha256"] == target["successorProposalSha256"]
            and tx["leaseDomainSha256"] == target["leaseDomainSha256"]
            and pending["stageConfigurationSha256"] == digest(configuration)
            and pending["leaseSha256"] != self.lease_sha256,
            "dark-recovery-original-changed",
        )
        return observed, snapshot, configuration

    def _facts(self, observed: Observation, snapshot: Snapshot) -> Document:
        return {
            "reviewedApprovalSha256": self.approval,
            "pendingHeadSha256": snapshot.history.head_sha256,
            "packageSha256": self.package,
            "partialEffectSha256": observed.partial_effect_sha256,
            "processDrained": True,
        }

    def read_guest(self) -> Document:
        """Reobserve the accepted dark predecessor before a new owner can bind."""
        host._require_only_readback_process()
        observed, snapshot, _ = self._observe()
        old = snapshot.phases[-1]
        old_invocation, _ = read_bound_invocation(
            self.journal, old["leaseSha256"], datetime.now(UTC)
        )
        require(
            old_invocation["invocationId"] == old["invocationId"],
            "dark-recovery-original-invocation-changed",
        )
        tx = decode(snapshot.original, "transaction")
        target = decode(self.journal.read("target.json"), "target")
        platform = decode(self.journal.read("platform.json"), "platform")
        candidate = decode(self.journal.read("candidate.json"), "candidate")
        decision = decode(
            host.evidence_bytes(self.journal, tx["authorizationSha256"]), "first-canary-decision"
        )
        require_canary_binding(decision, target, tx["binding"])
        enrollment = host.read_enrollment(self.journal, target)
        started = datetime.now(UTC)
        host.require_dark_health()
        selection = self.selection_review()
        if selection is None:
            readback = baseline.observe_initial_preflight_guest(
                decision["hostIdentity"],
                predecessor_sha256=tx["predecessorSha256"],
                namespace_sha256=platform["namespaceSha256"],
                candidate_artifact_sha256=candidate["hostAgentSha256"],
                enrollment_machine_sha256=enrollment["machineSha256"],
            )
            predecessor_artifact = readback["baseline"]["guest"]["state"]["artifactSha256"]
        else:
            require_owner_interval(selection["activeCustodySeconds"])
            readback, predecessor_artifact = selected_candidate_readback(
                decision["hostIdentity"], selection["artifactSha256"]
            )
            measured = readback["baseline"]
            require(
                measured["predecessorSha256"] == tx["predecessorSha256"]
                and measured["namespaceSha256"] == platform["namespaceSha256"]
                and measured["enrollmentMachineSha256"] == enrollment["machineSha256"],
                "dark-recovery-selected-enrollment-changed",
            )
            with _open_caddy_control_runtime() as runtime, runtime.locked():
                require_selected_predecessor(runtime, self._pin_reference(snapshot))
        old_evidence = {
            "format": "lowerduckpond-m3-12-first-canary-dark-intent-observation-v1",
            "transactionSha256": snapshot.history.transaction_sha256,
            "priorHeadSha256": old["previousSha256"],
            "phase": "dark-staging",
            "invocationId": old["invocationId"],
            "leaseSha256": old["leaseSha256"],
            "preflightSha256": old_invocation["preflightSha256"],
            "configurationSha256": old["stageConfigurationSha256"],
            "selectedArtifactSha256": predecessor_artifact,
        }
        require(
            host.evidence_bytes(self.journal, old["evidenceSha256"]) == encode(old_evidence),
            "dark-recovery-original-intent-evidence-changed",
        )
        with StateRepository(host.STATE, expected_owner=0) as repository:
            namespace = repository.read(StateRecordPath.platform_namespace()).document
        require(
            digest(namespace) == platform["namespaceSha256"]
            and observed.boot_sha256 == readback["bootSha256"]
            and self._observe()[:2] == (observed, snapshot),
            "dark-recovery-guest-changed",
        )
        host._require_only_readback_process()
        result = {
            "format": "lowerduckpond-m3-12-first-canary-leased-guest-readback-v1",
            "transactionSha256": snapshot.history.transaction_sha256,
            "leaseSha256": self.lease_sha256,
            "binding": tx["binding"],
            "targetInventorySha256": target["inventorySha256"],
            "startedAt": started.isoformat(timespec="microseconds"),
            "finishedAt": datetime.now(UTC).isoformat(timespec="microseconds"),
            "guest": readback,
            "darkRecovery": self._facts(observed, snapshot),
        }
        if selection is not None:
            result["selectedCandidate"] = selection
        return result

    def _check_unclaimed(self, prior: Snapshot, receipt: Document) -> None:
        try:
            raw = self.journal.read(binding_name(self.journal, self.approval, prior))
        except FileNotFoundError:
            return
        expected = {
            "format": FORMAT,
            "reviewedApprovalSha256": self.approval,
            "preflightSha256": digest(receipt),
            "newInvocationId": receipt["invocationId"],
            "newLeaseSha256": self.lease_sha256,
        }
        require(raw == encode(expected), "dark-recovery-pending-head-already-bound")

    def bind(self, receipt_sha256: str) -> Document:
        """Publish a reviewed preflight only after matching it to a new native read."""
        evidence = load_reviewed_invocation(
            host.ROOT / f"reviewed-invocation-{self.lease_sha256}",
            owner=0,
            reviewed_receipt_sha256=receipt_sha256,
        )
        receipt = decode(evidence.receipt, "receipt")
        observation = host.decode_json_object(evidence.observation)
        reviewed = observation["guestReadback"]
        live = self.read_guest()
        prior = self.journal.snapshot()
        require(
            all(reviewed[field] == live[field] for field in READBACK_FIELDS)
            and all(reviewed["guest"][field] == live["guest"][field] for field in GUEST_FIELDS)
            and reviewed.get("selectedCandidate") == live.get("selectedCandidate")
            and receipt["invocationId"] not in {row["invocationId"] for row in prior.phases}
            and receipt["startedAt"] == receipt_time(instant(reviewed["startedAt"]))
            and receipt["finishedAt"] == receipt_time(instant(reviewed["finishedAt"]))
            and instant(live["startedAt"]) - LIVE_EVIDENCE_AGE
            <= instant(receipt["oldestSupportingAt"])
            <= instant(reviewed["startedAt"])
            and prior.history.recorded_at
            < instant(receipt["startedAt"])
            <= instant(reviewed["finishedAt"])
            <= instant(live["startedAt"])
            and SHA.fullmatch(observation["policySha256"]) is not None
            and prior.history.head_sha256 == live["darkRecovery"]["pendingHeadSha256"],
            "dark-recovery-preflight-changed",
        )
        reviewed_approval = host.decode_json_object(
            host.evidence_bytes(self.journal, self.approval)
        )
        if "successor" in reviewed_approval:
            anchor = reviewed_approval["successor"]
            old_receipt = decode(
                host.evidence_bytes(self.journal, anchor["preflightSha256"]), "receipt"
            )
            require(
                instant(old_receipt["finishedAt"]) < instant(receipt["startedAt"]),
                "dark-recovery-successor-preflight-not-fresh",
            )
            with _open_caddy_control_runtime() as runtime, runtime.locked():
                require_active_predecessor(runtime, anchor["predecessor"])
            require(
                self.lease_sha256 != anchor["leaseSha256"]
                and receipt["invocationId"] != anchor["invocationId"],
                "dark-recovery-successor-owner-reused",
            )
        if "replacesBindingSha256" in reviewed_approval:
            _, previous = _replacement_slot(
                self.journal,
                prior,
                self.approval,
                reviewed_approval["successor"],
                reviewed_approval["replacesBindingSha256"],
            )
            require(
                bool(previous)
                and instant(previous[-1][1]["finishedAt"]) < instant(receipt["startedAt"])
                and all(
                    claim["newLeaseSha256"] != self.lease_sha256
                    and claim["newInvocationId"] != receipt["invocationId"]
                    for claim, _ in previous
                ),
                "dark-recovery-replacement-authority-not-fresh",
            )
        self._check_unclaimed(prior, receipt)
        self._action()
        host._require_only_readback_process()
        raw = evidence.publish(
            self.journal,
            lease_sha256=self.lease_sha256,
            reviewed_observation_sha256=receipt["observationSha256"],
            now=datetime.now(UTC),
        )
        observed, trusted, _ = self._current()
        require(
            receipt == trusted.preflight and self.journal.snapshot() == prior,
            "dark-recovery-published-preflight-changed",
        )
        self._action()
        host._require_only_readback_process()
        publish_binding(self.journal, self.approval, trusted.context, observed)
        return host.decode_json_object(raw)

    def _current(self) -> tuple[Observation, host.NativeAuthority, Document]:
        live, prior, configuration = self._observe()
        with locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH, 0):
            trusted = host.read_authority(self.journal, self.token)
            predecessor_state._empty(0)
            require(self._observe()[:2] == (live, prior), "dark-recovery-current-state-changed")
        raw = host.evidence_bytes(self.journal, trusted.preflight["observationSha256"])
        readback = host.decode_json_object(raw)["guestReadback"]
        require(
            trusted.context.now - instant(trusted.preflight["oldestSupportingAt"])
            <= LIVE_EVIDENCE_AGE
            and readback["guest"]["bootSha256"] == live.boot_sha256
            and readback["darkRecovery"] == self._facts(live, prior)
            and readback.get("selectedCandidate") == self.selection_review(),
            "dark-recovery-published-preflight-changed",
        )
        return replace(live, preflight_sha256=digest(trusted.preflight)), trusted, configuration

    def _pending_readback(
        self, observed: Observation, trusted: host.NativeAuthority, request: Document
    ) -> Document:
        pending = bound_configuration_receipt(
            self.journal,
            self.approval,
            trusted.context,
            observed,
            request,
        )
        key = recovery_recap_context(self.journal, self.approval, trusted.context, observed)
        return {
            "pending": pending,
            "newInvocationId": trusted.context.invocation_id,
            "newLeaseSha256": trusted.context.lease_sha256,
            "recapContextSha256": key,
        }

    def pending(self, request: Document | None = None) -> Document:
        observed, trusted, configuration = self._current()
        self._pin_reference(self.journal.snapshot())
        result = self._pending_readback(
            observed, trusted, configuration if request is None else request
        )
        if request is not None:
            self._action()
            self.journal.immutable(
                f"dark-recovery-gate-{result['recapContextSha256']}.json", encode(result)
            )
        return result

    def finish(self, recap: bytes) -> Document:
        host._require_only_readback_process()
        observed, trusted, configuration = self._current()
        journal = self.journal
        prior = journal.snapshot()
        reference = self._pin_reference(prior)
        expected = self._pending_readback(observed, trusted, configuration)
        context = expected["recapContextSha256"]
        require(
            journal.read(f"dark-recovery-gate-{context}.json") == encode(expected),
            "dark-recovery-configuration-gate-missing",
        )
        recap, interval = recovery_recap_interval(recap, trusted.preflight, trusted.context.now)
        key = verify_recovery_recap(journal, self.approval, trusted.context, observed, recap)
        artifact = trusted.candidate["hostAgentSha256"]
        with locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH, 0):
            with (
                _open_caddy_control_runtime() as runtime,
                runtime.locked(),
                runtime.open_verified_generation(reference["generation"]) as generation,
            ):
                require(
                    rollback._generation(generation, preceding=True) == reference,
                    "dark-recovery-rollback-pin-changed",
                )
            require(guest.selected_artifact(0) == artifact, "dark-recovery-candidate-not-selected")
            baseline._verify_artifact(artifact)
            host.require_dark_health()
            backup = probe.read(probe.BACKUP, owner=0, mode=0o600)
            flags = probe.configuration(backup)
            require(
                all(
                    flags.get(flag) == "true"
                    for flag in (
                        "LOWERDUCKPOND_BACKUP_STATIC_RECOVERY_ENABLED",
                        "LOWERDUCKPOND_AUDIT_ROTATION_ENABLED",
                    )
                ),
                "dark-recovery-backup-configuration-changed",
            )
            new_readback, fresh, checked = self._current()
            require(
                journal.snapshot() == prior
                and new_readback == observed
                and fresh.preflight == trusted.preflight
                and checked == configuration
                and guest.selected_artifact(0) == artifact
                and probe.read(probe.BACKUP, owner=0, mode=0o600) == backup,
                "dark-recovery-final-readback-changed",
            )
            binding = verify_binding(journal, self.approval, fresh.context, new_readback)
            self._action()
            host._require_only_readback_process()
            evidence = {
                "format": "lowerduckpond-m3-12-dark-recovery-completion-v1",
                "priorHeadSha256": prior.history.head_sha256,
                "bindingSha256": binding,
                "playbookRecapSha256": key,
                "selectedArtifactSha256": artifact,
                "configurationSha256": digest(configuration),
                "preflightSha256": observed.preflight_sha256,
                "bootSha256": observed.boot_sha256,
                "partialEffectSha256": observed.partial_effect_sha256,
                "processDrained": True,
            }
            if interval is not None:
                evidence["playbookInterval"] = interval
            journal.immutable(f"evidence-{key}.json", recap)
            evidence_key = digest(evidence)
            journal.immutable(f"evidence-{evidence_key}.json", encode(evidence))
            return journal.advance(
                "committed",
                fresh.context,
                Reconciliation(evidence_key, "committed", True, True, digest(configuration)),
            )

    def dispatch(self, operation: str, args: list[str]) -> int:
        if operation == "gate" and not args:
            # The guard runs as a child of an already leased Ansible command.
            raw = sys.stdin.buffer.read(MAX_RECORD_BYTES + 1)
            require(len(raw) <= MAX_RECORD_BYTES, "dark-recovery-configuration-too-large")
            self.pending(host.decode_json_object(raw))
            print("dark-staging")
            return 0
        with lease.action(host.LEASE, owner=0, token=self.token):
            if operation == "action" and len(args) == 1:
                try:
                    self.pending()
                except StateBusyError as error:
                    if str(error) != f"{LockName.TENANT_STATE.filename} is busy":
                        raise
                    # The failed check has released selection. Wait for tenant-state
                    # access, then recheck the full binding and rollback pin before exec.
                    with StateRepository(host.STATE, expected_owner=self.journal.owner) as repo:
                        repo.read(StateRecordPath.platform_namespace(), blocking=True)
                    self.pending()
                return subprocess.call(["/bin/sh", "-c", args[0]])  # noqa: S603 - leased Ansible
            if operation == "bind" and len(args) == 1:
                result = self.bind(args[0])
            elif operation == "pin-predecessor" and len(args) == 1:
                result = self.pin_predecessor(args[0])
            else:
                require(not args, "dark-recovery-invalid-command")
                if operation == "observe":
                    result = self.read_guest()
                elif operation == "pending":
                    result = self.pending()
                elif operation == "finish":
                    payload = sys.stdin.buffer.read(MAX_RECORD_BYTES + 1)
                    require(len(payload) <= MAX_RECORD_BYTES, "dark-recovery-recap-size-invalid")
                    result = self.finish(payload)
                else:
                    raise ValueError("dark-recovery-invalid-command")
            sys.stdout.buffer.write(encode(result))
            return 0


def run(operation: str, token: str, approval: str, package: str, args: list[str]) -> int:
    """Enter from the isolated launcher after verifying candidate and package bytes."""
    require(
        os.geteuid() == 0
        and host.REQUIRE_CGROUP.read_text(encoding="ascii") == f"0::/system.slice/{host.UNIT}\n",
        "dark-recovery-outside-action",
    )
    with DurableDirectory.open(host.ROOT, expected_owner=0, expected_directory_mode=0o700) as root:
        return Recovery(SuccessorJournal(root, 0), token, approval, package).dispatch(
            operation, args
        )
