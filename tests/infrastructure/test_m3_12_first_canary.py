"""Synthetic evidence for the two-tenant production exception; no network or provider."""

import fcntl
import json
import os
import subprocess
import sys
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import replace
from datetime import UTC, datetime, timedelta, tzinfo
from functools import partial
from hashlib import sha256
from io import BytesIO, TextIOWrapper
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from typing import Any, Self, cast

import pytest
from lowerduckpond_static_host_agent import first_canary, platform_launch, successor_rollback
from lowerduckpond_static_host_agent.durable import DurabilityBoundary, DurableDirectory
from lowerduckpond_static_host_agent.locks import LockManager, LockMode, LockName
from lowerduckpond_static_host_agent.production_backup import BackupAuthority
from lowerduckpond_static_host_agent.repository import StateRepository

from infrastructure.test_m3_12_contracts import (
    _launch_paths,
    enroll,
    fixture_time,
    production_transaction,
    proof,
    retain,
    uuid,
)
from infrastructure.test_static_publication_gate import GATE, _load_gate
from scripts import m3_11_production_initialize as locks
from scripts import m3_11_production_lease as lease
from scripts import m3_11_production_observe as predecessor_state
from scripts import m3_11_production_probe as probe
from scripts import m3_11_production_records as predecessor_records
from scripts import m3_12_droplet_observe, m3_12_successor_journal
from scripts import m3_12_native as native
from scripts.m3_11_playbook_recap import COUNTERS
from scripts.m3_12_backup_evidence import seal_verified_restore
from scripts.m3_12_canary_enrollment import InvocationEvidence
from scripts.m3_12_canary_recap import timed_recovery_recap
from scripts.m3_12_contracts import (
    CANARY_DROPLET,
    CANARY_PREDECESSOR,
    CANARY_PREDECESSOR_HEAD,
    CANARY_PROJECT_SHA,
    CANARY_TRANSACTION,
    FIRST_CANARY,
    LIVE_EVIDENCE_AGE,
    PRODUCTION,
    AdmissionContext,
    Document,
    Evidence,
    ValidationError,
    decode,
    digest,
    encode,
    instant,
    receipt_time,
)
from scripts.m3_12_successor import stage_configuration
from scripts.m3_12_successor_journal import SuccessorJournal
from scripts.m3_12_transaction import PHASES, Reconciliation


def create_request(number: int) -> Document:
    return {
        "apiVersion": "hosting.lowerduckpond.net/v1alpha1",
        "kind": "OperationRequest",
        "operation": "create",
        "slug": f"m312-canary-{number}",
        "correlationId": uuid(number),
        "quotas": {"storageMiB": 100, "entries": 5000},
    }


def canary(
    tmp_path: Path, *, host_identity: Document | None = None, artifact: str | None = None
) -> tuple[Path, Path, Document, AdmissionContext, Evidence]:
    admission, context, old = enroll(PRODUCTION)
    namespace = {
        "apiVersion": "hosting.lowerduckpond.net/v1alpha1",
        "kind": "PlatformNamespace",
        "tenantOriginSuffix": "lowerduckpond.com",
        "initializedAt": fixture_time(5),
    }
    state, root = _launch_paths(tmp_path, namespace)
    admission["target"]["droplet"].update(
        projectIdSha256=CANARY_PROJECT_SHA, dropletId=CANARY_DROPLET
    )
    admission["platform"]["namespaceSha256"] = digest(namespace)
    if artifact is not None:
        admission["candidate"]["hostAgentSha256"] = artifact
        admission["binding"]["candidateSha256"] = digest(admission["candidate"])
    binding = admission["binding"]
    binding.update(
        platformSha256=digest(admission["platform"]), targetSha256=digest(admission["target"])
    )
    admission["format"] = FIRST_CANARY
    decision = {
        "format": "lowerduckpond-m3-12-first-canary-decision-v1",
        "approval": "Sentinel_c1a03d66ef1c819188af86d6dbc24b64",
        "transactionId": CANARY_TRANSACTION,
        "binding": binding,
        "predecessorSha256": admission["target"]["predecessorSha256"],
        "successorProposalSha256": admission["target"]["successorProposalSha256"],
        "hostIdentity": host_identity
        or {k: proof(k) for k in ("machineSha256", "systemUuidSha256", "hostKeySha256")},
        "operatorPrincipal": "operator@example.test",
        "renameSlug": "m312-canary-renamed",
        "unproven": [
            "complete-disposable",
            "hostile-isolation",
            "origin-outage",
            "acme-failure-and-rollover",
            "disposable-fresh-and-recovery-matrix",
        ],
        "customerAdmission": "closed",
        "creates": [
            {"slug": r["slug"], "correlationId": r["correlationId"], "requestSha256": digest(r)}
            for r in (create_request(1), create_request(2))
        ],
    }
    records: dict[str, bytes] = {}
    admission.update(authoritySha256=retain(records, decision), decision=decision)
    for slot, key in list(admission["prerequisites"].items()):
        row = old.read(key, "receipt")
        row["binding"] = binding
        admission["prerequisites"][slot] = retain(records, row)
    transaction, _ = production_transaction()
    transaction.update(
        binding=binding, transactionId=CANARY_TRANSACTION, authorizationSha256=digest(decision)
    )
    context = replace(
        context,
        enrolled_target=admission["target"],
        platform_sha256=digest(admission["platform"]),
        candidate_sha256=digest(admission["candidate"]),
        authority_sha256=digest(decision),
        transaction_id=CANARY_TRANSACTION,
        predecessor_transaction=CANARY_PREDECESSOR,
        predecessor_head=CANARY_PREDECESSOR_HEAD,
    )
    with DurableDirectory.open(
        root, expected_owner=os.geteuid(), expected_directory_mode=0o700
    ) as protected:
        journal = SuccessorJournal(protected, os.geteuid())
        journal.pin(encode(transaction))
        for field in ("target", "candidate", "platform"):
            journal.immutable(field + ".json", encode(admission[field]))
        for key, raw in records.items():
            journal.immutable("evidence-" + key + ".json", raw)
        evidence = native.admission_evidence(journal, admission)
    return state, root, admission, context, evidence


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("candidate_sha256", proof("different")),
        ("transaction_id", uuid(99)),
        ("run_id", uuid(77)),
        ("predecessor_head", proof("foreign")),
        ("predecessor_transaction", uuid(19)),
        ("tenant_history", True),
        ("unfinished_lifecycle", True),
        ("revoked", True),
    ],
)
def test_original_canary_cannot_be_replayed(tmp_path: Path, field: str, value: object) -> None:
    state, root, admission, ctx, evidence = canary(tmp_path)
    with pytest.raises(ValidationError):
        platform_launch.initialize_launch(
            state,
            root,
            encode(admission),
            evidence,
            lambda: replace(ctx, **cast(dict[str, Any], {field: value})),
            owner=os.geteuid(),
        )
    assert not (state / "platform/launch.json").exists()


@pytest.mark.parametrize(
    "change",
    [
        "backupRestore",
        "livePreflight",
        "authority",
        "wrong-target",
        "wrong-candidate",
        "foreign-create",
    ],
)
def test_canary_requires_independent_evidence(tmp_path: Path, change: str) -> None:
    state, root, admission, ctx, evidence = canary(tmp_path)
    if change == "wrong-target":
        admission["target"]["droplet"]["dropletId"] += 1
    elif change == "wrong-candidate":
        admission["candidate"]["hostAgentSha256"] = proof("other")
    elif change == "foreign-create":
        admission["decision"]["creates"][0]["slug"] = "customer"
    else:
        records = dict(evidence.records)
        key = (
            admission["authoritySha256"]
            if change == "authority"
            else admission["prerequisites"][change]
        )
        del records[key]
        evidence = Evidence(records)
    with pytest.raises(ValidationError):
        platform_launch.initialize_launch(
            state, root, encode(admission), evidence, lambda: ctx, owner=os.geteuid()
        )
    assert not (root / "launch-intent.json").exists()


def test_launch_worker_restore_and_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, root, admission, ctx, evidence = canary(tmp_path)
    owner = os.geteuid()
    receipt = platform_launch.initialize_launch(
        state, root, encode(admission), evidence, lambda: ctx, owner=owner
    )
    assert (
        platform_launch.initialize_launch(
            state, root, encode(admission), evidence, lambda: ctx, owner=owner
        )
        == receipt
    )
    with pytest.raises(ValidationError):
        decode(encode(admission), "admission")  # Ineligible for ordinary production acceptance.
    with DurableDirectory.open(
        root, expected_owner=owner, expected_directory_mode=0o700
    ) as records:
        first_canary.project_launch(records, owner)
        first_canary.project_launch(records, owner)
        view = root / first_canary.VIEW
        assert {p.name for p in view.iterdir()} == {
            "transaction.json",
            "admission.json",
            "launch-receipt.json",
            "launch-intent.json",
        }
        assert platform_launch.verify_launch(state, view, owner=owner) == receipt
        local = admission["decision"]["hostIdentity"]
        monkeypatch.setattr(m3_12_droplet_observe, "host_identity", lambda _: local)

        def open_worker() -> None:
            platform_launch.require_local_launch_binding(
                view, receipt, disposable=False, owner=owner
            )

        open_worker()
        first_canary.fence_worker_view(records, owner, closed=True)
        with pytest.raises(ValidationError, match="fenced"):
            open_worker()
        first_canary.fence_worker_view(records, owner, closed=False)
        open_worker()
        monkeypatch.setattr(
            m3_12_droplet_observe,
            "host_identity",
            lambda _: {**local, "systemUuidSha256": proof("copy")},
        )
        with pytest.raises(ValidationError, match="wrong-guest"):
            open_worker()


def test_release_readback_preserves_first_canary_launch_after_app_selection_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    a, b = proof("enrolled app A"), proof("compatible app B")
    state, root, admission, ctx, evidence = canary(tmp_path, artifact=a)
    owner = os.geteuid()
    receipt = platform_launch.initialize_launch(
        state, root, encode(admission), evidence, lambda: ctx, owner=owner
    )
    with DurableDirectory.open(
        root, expected_owner=owner, expected_directory_mode=0o700
    ) as records:
        journal = SuccessorJournal(records, owner)
        first_canary.project_launch(records, owner)
        journal.immutable("preceding-generation.json", encode({"generationId": uuid(10)}))
        journal.immutable(
            "canary-closed",
            encode(
                {
                    "format": "lowerduckpond-m3-12-first-canary-closed-v1",
                    "launchSha256": digest(receipt),
                }
            ),
        )
    protected = (
        state / "platform/launch.json",
        root / "preceding-generation.json",
        root / "canary-closed",
        *(
            root / name
            for name in (
                "transaction.json",
                "admission.json",
                "launch-intent.json",
                "launch-receipt.json",
            )
        ),
    )
    original = {path: path.read_bytes() for path in protected}

    install = tmp_path / "installed"
    for artifact in (a, b):
        (install / artifact / "site-packages").mkdir(parents=True)
    selector = install / "current"
    selector.symlink_to(install / a)

    gate = _load_gate()
    monkeypatch.setattr(gate, "INSTALLATION", selector / "site-packages")
    monkeypatch.setattr(gate, "STATE", state)
    monkeypatch.setattr(gate, "SUCCESSOR", root)
    monkeypatch.setattr(gate, "CANARY_WORKER", tmp_path / "no-worker-projection")
    monkeypatch.setattr(gate, "publication_enabled", lambda: True)
    monkeypatch.setattr(
        gate,
        "os",
        SimpleNamespace(
            path=SimpleNamespace(
                lexists=lambda path: path != "/.dockerenv" and os.path.lexists(path)
            )
        ),
    )
    monkeypatch.setattr(sys, "argv", [str(GATE), "release-readback"])
    monkeypatch.setattr(sys, "path", list(sys.path))
    host = admission["decision"]["hostIdentity"]
    monkeypatch.setattr(m3_12_droplet_observe, "host_identity", lambda _: host)

    # Adapt the protected fixture's owner. The production validators still reopen the records.
    verify_launch = partial(platform_launch.verify_launch, owner=owner)

    def verify_selected(state_path: Path, authority_path: Path) -> Document:
        assert Path(sys.path[0]).resolve(strict=True) == selector.resolve() / "site-packages"
        return verify_launch(state_path, authority_path)

    monkeypatch.setattr(platform_launch, "verify_launch", verify_selected)
    monkeypatch.setattr(
        platform_launch,
        "require_local_launch_binding",
        partial(platform_launch.require_local_launch_binding, owner=owner),
    )
    monkeypatch.setattr(
        successor_rollback,
        "DurableDirectory",
        SimpleNamespace(
            open=lambda path, *, expected_owner, expected_directory_mode: DurableDirectory.open(
                path, expected_owner=owner, expected_directory_mode=expected_directory_mode
            )
        ),
    )
    monkeypatch.setattr(
        m3_12_successor_journal,
        "SuccessorJournal",
        lambda directory, _: SuccessorJournal(directory, owner),
    )

    gate.main()
    assert capsys.readouterr().out == "enabled\n"
    selector.unlink()
    selector.symlink_to(install / b)
    gate.main()
    assert capsys.readouterr().out == "enabled\n"
    assert {path: path.read_bytes() for path in protected} == original

    monkeypatch.setattr(first_canary, "AUTHORITY", root)
    monkeypatch.setattr(first_canary, "OWNER", owner)
    monkeypatch.setattr(first_canary, "require_restore_admission", gate.require_restore_admission)
    with (
        StateRepository(state, expected_owner=owner) as repository,
        repository.transaction(mode=LockMode.EXCLUSIVE) as transaction,
        pytest.raises(ValidationError, match="first-canary-job-closed"),
    ):
        first_canary.require_job(transaction, {"request": create_request(1)})

    monkeypatch.setattr(
        m3_12_droplet_observe, "host_identity", lambda _: {**host, "hostKeySha256": proof("copy")}
    )
    with pytest.raises(SystemExit, match="78"):
        gate.main()
    assert capsys.readouterr().err == "launch_authority_unavailable\n"


def _exercise_partial_launch(  # noqa: PLR0913, PLR0915, PLR0917 - protected fixture and clean publication stop
    journal: SuccessorJournal,
    trusted: native.NativeAuthority,
    admission: Document,
    old_token: str,
    owner_stack: ExitStack,
    scenario: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = native.ROOT
    launch = native.STATE / "platform/launch.json"
    filename_visible = scenario == "partial-pre-receipt"
    boundary = (
        DurabilityBoundary.DIRECTORY_SYNC if filename_visible else DurabilityBoundary.FILE_SYNC
    )
    snapshot = journal.snapshot()
    hash_backup = admission["prerequisites"]["backupRestore"]
    original_backup = native.evidence_bytes(journal, hash_backup)

    retained_pin = journal.read("preceding-generation.json")

    class DeliberateFixtureExitError(RuntimeError):
        pass

    def stop_at(barrier: DurabilityBoundary) -> None:
        if barrier == boundary:
            raise DeliberateFixtureExitError("clean test-only publication stop")

    def interrupted(  # noqa: PLR0913 - mirror the production launch boundary
        state: Path,
        authority: Path,
        raw: bytes,
        records: Evidence,
        observe: Callable[[], AdmissionContext],
        *,
        blocking: bool = False,
    ) -> Document:
        return platform_launch.initialize_launch(
            state,
            authority,
            raw,
            records,
            observe,
            owner=journal.owner,
            failure_hook=stop_at,
            blocking=blocking,
        )

    with monkeypatch.context() as injection:
        injection.setattr(native, "initialize_launch", interrupted)
        with (
            lease.action(native.LEASE, owner=journal.owner, token=old_token),
            pytest.raises(DeliberateFixtureExitError, match="clean test-only publication stop"),
        ):
            native.launch(journal, old_token)
    assert journal.read("preceding-generation.json") == retained_pin
    if not filename_visible:
        assert {path.name for path in launch.parent.iterdir()} == {"namespace.json"}
    owner_stack.close()
    assert journal.snapshot() == snapshot
    assert not (root / "launch-receipt.json").exists()
    assert launch.exists() is filename_visible
    visible_inode = launch.stat().st_ino if filename_visible else None
    raw_admission = journal.read("admission.json")
    raw_intent = journal.read("launch-intent.json")
    original_admission = journal.read("prepared-admission.json")
    assert raw_admission == original_admission == encode(admission)
    assert (native.LEASE / "token").read_bytes() == lease.REVOKED

    def drain() -> None:
        assert (native.LEASE / "token").read_bytes() == lease.REVOKED

    def reconcile(token: str) -> int:
        operation = "first-canary-reconcile-durable-launch"
        with lease.action(native.LEASE, owner=journal.owner, token=token):
            return native._under_action(journal, operation, token, [])

    with lease.controller(native.LEASE, owner=journal.owner, drain=drain) as token:
        assert token != old_token
        with (
            pytest.raises(ValueError, match="controller was superseded"),
            lease.action(native.LEASE, owner=journal.owner, token=old_token),
        ):
            pytest.fail("retired owner retained the action")
        with lease.action(native.LEASE, owner=journal.owner, token=token):
            verified, none, effect = native.read_canary_launch_effect(
                journal, snapshot, allow_incomplete=True
            )
        assert verified == admission and none is None
        assert effect["intentSha256"] == sha256(raw_intent).hexdigest()
        assert effect["launchReceiptSha256"] is None
        assert (effect["launchRecordSha256"] is not None) is filename_visible
        reviewed = dict(effect)
        if scenario == "partial-stale":
            reviewed["headSha256"] = proof("stale pending phase")
        elif scenario == "partial-pin":
            monkeypatch.setattr(
                native, "activation_rollback_pin", lambda _journal: proof("changed pin")
            )

        when = snapshot.history.recorded_at + timedelta(minutes=1)
        fresh = replace(
            trusted.context,
            now=when + timedelta(seconds=5),
            invocation_id=uuid(96),
            lease_sha256=sha256(token.encode()).hexdigest(),
        )
        observation = {
            "format": "lowerduckpond-m3-12-first-canary-live-preflight-v1",
            "binding": admission["binding"],
            "invocationId": fresh.invocation_id,
            "leaseSha256": fresh.lease_sha256,
            "targetInventorySha256": admission["target"]["inventorySha256"],
            "guestReadback": {"pendingEffect": reviewed},
        }
        timestamp = receipt_time(when)
        preflight = {
            **trusted.preflight,
            "invocationId": fresh.invocation_id,
            "observationSha256": digest(observation),
            "startedAt": timestamp,
            "finishedAt": timestamp,
        }
        InvocationEvidence(encode(preflight), encode(observation)).publish(
            journal,
            lease_sha256=fresh.lease_sha256,
            reviewed_observation_sha256=digest(observation),
            now=fresh.now,
        )
        active = replace(trusted, context=fresh, preflight=preflight)
        monkeypatch.setattr(native, "read_authority", lambda *_args: active)
        if scenario in {"partial-stale", "partial-pin"}:
            with pytest.raises(
                ValidationError, match=r"replacement-preflight-changed|launch-prefix-changed"
            ):
                reconcile(token)
            assert journal.snapshot() == snapshot
            assert launch.exists() is filename_visible
            assert not (root / "launch-receipt.json").exists()
            return
        assert reconcile(token) == 0
        assert journal.snapshot().history.phase == "enabled-convergence"
        receipt = platform_launch.verify_launch(native.STATE, root, owner=journal.owner)
        assert receipt["intentSha256"] == effect["intentSha256"]
        assert receipt["launchedAt"] == decode(raw_intent, "launch-intent")["intendedAt"]
        if visible_inode is not None:
            assert launch.stat().st_ino == visible_inode
        assert journal.read("admission.json") == raw_admission
        assert journal.read("prepared-admission.json") == original_admission
        assert journal.read("launch-intent.json") == raw_intent
        assert journal.read("preceding-generation.json") == retained_pin
        assert native.evidence_bytes(journal, hash_backup) == original_backup
        files = [launch, root / "launch-receipt.json"]
        original_files = [(path.stat().st_ino, path.read_bytes()) for path in files]
        with pytest.raises(ValidationError, match="activation-not-current"):
            reconcile(token)
        assert original_files == [(path.stat().st_ino, path.read_bytes()) for path in files]


@pytest.mark.parametrize(
    "scenario",
    [
        "pass",
        "projection-crash",
        "wrong-backup",
        "missing-proof",
        "replacement",
        "replacement-stale-head",
        "replacement-wrong-proof",
        "partial-pre-rename",
        "partial-pre-receipt",
        "partial-stale",
        "partial-pin",
        "activation-pass",
        "activation-owner",
        "activation-replace-before-start",
        "activation-replace-after-start",
        "activation-proof",
        "activation-pin",
        "activation-intent",
        "contended-launch",
        "contended-launch-caddy",
        "contended-launch-pin",
        "contended-launch-expiry",
        "contended-launch-revoked",
    ],
)
def test_native_launch_consumes_original_backup_and_seals_worker_view(  # noqa: PLR0912, PLR0915
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str, request: pytest.FixtureRequest
) -> None:
    state, root, admission, ctx, evidence = canary(tmp_path)
    owner = os.geteuid()
    partial = scenario.startswith("partial-")
    owner_stack = ExitStack()
    request.addfinalizer(owner_stack.close)
    real_action_check = lease.require_action
    real_resource_lock = locks._lock
    if partial:
        lease_path = tmp_path / "lease"
        lease_path.mkdir(mode=0o700)
        monkeypatch.setattr(native, "LEASE", lease_path)
        old_token = owner_stack.enter_context(
            lease.controller(lease_path, owner=owner, drain=lambda: None)
        )
        admission["leaseSha256"] = sha256(old_token.encode()).hexdigest()
        ctx = replace(ctx, lease_sha256=admission["leaseSha256"])
    candidate = tmp_path / "artifacts"
    selected = candidate / admission["candidate"]["hostAgentSha256"]
    selected.mkdir(parents=True)
    selection = candidate / "current"
    selection.symlink_to(selected)
    for name, path in {
        "STATE": state,
        "ROOT": root,
        "CANDIDATE": candidate,
        "SELECTION": selection,
    }.items():
        monkeypatch.setattr(native, name, path)
    trusted = native.NativeAuthority(
        ctx,
        admission["target"]["predecessorSha256"],
        admission["candidate"],
        admission["platform"],
        evidence.read(admission["prerequisites"]["livePreflight"], "receipt"),
    )
    monkeypatch.setattr(native, "read_authority", lambda _journal, _token: trusted)
    monkeypatch.setattr(native, "require_dark_health", lambda: None)
    monkeypatch.setattr(native, "_dark_publication", lambda: b"fixture dark gate")
    monkeypatch.setattr(native, "_require_only_readback_process", lambda: None)
    monkeypatch.setattr(lease, "require_action", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(locks, "_lock", lambda *_args: nullcontext())
    monkeypatch.setattr(predecessor_state, "_empty", lambda _owner: None)
    monkeypatch.setattr(probe, "read", lambda *_args, **_kwargs: b"fixture configuration")
    monkeypatch.setattr(
        probe,
        "configuration",
        lambda _raw: {
            "LOWERDUCKPOND_BACKUP_STATIC_RECOVERY_ENABLED": "true",
            "LOWERDUCKPOND_AUDIT_ROTATION_ENABLED": "true",
        },
    )
    service = [(32, "1" * 32)]
    monkeypatch.setattr(native, "_running_caddy_service_identity", lambda: service[0])
    now = [ctx.now]

    class Clock(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> Self:
            assert tz is UTC
            return cls.fromtimestamp(now[0].timestamp(), tz)

    monkeypatch.setattr(native, "datetime", Clock)

    # The native program runs as root. The test owns its synthetic data.
    def initialize(  # noqa: PLR0913 - mirror the production launch boundary
        state: Path,
        authority: Path,
        raw: bytes,
        records: Evidence,
        observe: Callable[[], AdmissionContext],
        *,
        blocking: bool = False,
    ) -> Document:
        return platform_launch.initialize_launch(
            state, authority, raw, records, observe, owner=owner, blocking=blocking
        )

    monkeypatch.setattr(native, "initialize_launch", initialize)
    with DurableDirectory.open(
        root, expected_owner=owner, expected_directory_mode=0o700
    ) as records:
        journal = SuccessorJournal(records, owner)
        if not partial:
            journal.immutable(
                "preceding-generation.json",
                encode({"generation": uuid(99), "manifestSha256": proof("fixture pin")}),
            )
        early = replace(ctx, now=instant(fixture_time(79)))
        for phase in PHASES:
            data = Reconciliation(proof(phase), "not-applied", True, True, proof("configuration"))
            phase_ctx = early if phase in PHASES[:4] else ctx
            if phase == "durable-launch":
                break
            if phase == "activation-preparation" and partial:
                pin = encode({"generation": uuid(99), "manifestSha256": proof("fixture pin")})
                journal.immutable("preceding-generation.json", pin)
                activation = {
                    "format": "lowerduckpond-m3-12-first-canary-activation-observation-v1",
                    "transactionSha256": journal.snapshot().history.transaction_sha256,
                    "backupReceiptSha256": admission["prerequisites"]["backupRestore"],
                    "selectedArtifactSha256": admission["candidate"]["hostAgentSha256"],
                    "rollbackPinSha256": sha256(pin).hexdigest(),
                }
                key = digest(activation)
                journal.immutable(f"evidence-{key}.json", encode(activation))
                data = Reconciliation(key, "not-applied", True, True, key)
                monkeypatch.setattr(
                    native,
                    "activation_rollback_pin",
                    lambda protected: sha256(
                        protected.read("preceding-generation.json")
                    ).hexdigest(),
                )
            if phase == "activation-preparation" and scenario.startswith("activation-"):
                monkeypatch.setattr(predecessor_records, "operate", lambda *_a, **_k: b"")
                lineage = encode(
                    {
                        "observations": {
                            "lineage_sha256": proof("lineage"),
                            "audit_head_sha256": proof("index"),
                        }
                    }
                )
                monkeypatch.setattr(
                    predecessor_records,
                    "decode",
                    lambda _raw, wire=lineage: [("lineage", wire)],
                )
                monkeypatch.setattr(
                    native,
                    "accepted_predecessor",
                    lambda _rows: (
                        trusted.predecessor,
                        {"repository_binding": proof("repository")},
                    ),
                )
                monkeypatch.setattr(
                    native, "activation_rollback_pin", lambda _journal: proof("pin")
                )
                replace_before = scenario == "activation-replace-before-start"
                if not replace_before:
                    started = native.phase(journal, "start", "synthetic")
                    assert started["phase"] == phase and started["transition"] == "started"
                assert not (root / "phase-readback.json").exists()
                if scenario in {
                    "activation-owner",
                    "activation-replace-before-start",
                    "activation-replace-after-start",
                }:
                    snapshot = journal.snapshot()
                    effect = native.activation_effect(
                        snapshot, native.activation_proof(journal, snapshot, trusted)
                    )
                    if scenario == "activation-owner":
                        effect["headSha256"] = proof("stale activation head")
                    observation: Document = {
                        "guestReadback": {
                            "pendingEffect": effect,
                            "startedAt": receipt_time(
                                snapshot.history.recorded_at + timedelta(minutes=1)
                            ),
                        }
                    }
                    key = digest(observation)
                    journal.immutable(f"evidence-{key}.json", encode(observation))
                    replacement = replace(
                        ctx,
                        invocation_id=uuid(97),
                        lease_sha256=proof("new owner"),
                        now=snapshot.history.recorded_at + timedelta(minutes=3),
                    )
                    monkeypatch.setattr(
                        "scripts.m3_12_canary_enrollment.read_bound_invocation",
                        lambda *_a: ({"invocationId": ctx.invocation_id}, trusted.preflight),
                    )
                    authority = replace(
                        trusted,
                        context=replacement,
                        preflight={**trusted.preflight, "observationSha256": key},
                    )
                    monkeypatch.setattr(
                        native, "read_authority", lambda *_a, active=authority: active
                    )
                    if replace_before:
                        started = native.phase(journal, "start", "synthetic")
                        assert started["invocationId"] == replacement.invocation_id
                elif scenario == "activation-proof":
                    backup_key = journal.snapshot().phases[-2]["evidenceSha256"]
                    path = root / f"evidence-{backup_key}.json"
                    altered = json.loads(path.read_bytes())
                    altered["proof"]["index_sha256"] = proof("changed proof")
                    path.write_bytes(encode(altered))
                elif scenario == "activation-pin":
                    monkeypatch.setattr(
                        native, "activation_rollback_pin", lambda _journal: proof("changed pin")
                    )
                elif scenario == "activation-intent":
                    journal.immutable("launch-intent.json", b"unexpected effect")
                if scenario in {
                    "activation-pass",
                    "activation-replace-before-start",
                    "activation-replace-after-start",
                }:
                    committed = native.phase(journal, "reconcile", "synthetic")
                    assert committed["transition"] == "committed"
                    assert committed["previousSha256"] == digest(started)
                    assert journal.snapshot().history.phase == "durable-launch"
                else:
                    with pytest.raises(
                        ValidationError, match=r"activation-|evidence-changed|final-backup"
                    ):
                        native.phase(journal, "reconcile", "synthetic")
                    assert journal.snapshot().phases[-1] == started
                assert not (root / "launch-receipt.json").exists()
                assert not (state / "platform/launch.json").exists()
                return
            if phase == "dark-repeat":
                earlier_authority = replace(
                    phase_ctx, invocation_id=uuid(98), lease_sha256=proof("retired dark owner")
                )
                repeat = encode({"fixture": "committed dark repeat"})
                data = replace(data, evidence_sha256=digest({"fixture": "committed dark repeat"}))
                journal.immutable(f"evidence-{data.evidence_sha256}.json", repeat)
                phase_ctx = earlier_authority
            if phase == "final-backup-verification":
                with monkeypatch.context() as patch:
                    patch.setattr(
                        native,
                        "read_authority",
                        lambda _journal, _token, context=phase_ctx: replace(
                            trusted, context=context
                        ),
                    )
                    started = native.phase(journal, "start", "synthetic")
                assert started["invocationId"] == ctx.invocation_id
                data = replace(data, stage_configuration_sha256=started["stageConfigurationSha256"])
                assert not (root / "phase-readback.json").exists()
            else:
                journal.advance("started", phase_ctx, data)
            if phase == "final-backup-verification" and scenario != "wrong-backup":
                history = journal.snapshot().history
                assert history.head_sha256 is not None
                backup_authority = BackupAuthority(
                    history.transaction_sha256,
                    history.head_sha256,
                    ctx.authority_sha256,
                    admission["candidate"]["hostAgentSha256"],
                    proof("repository"),
                    proof("lineage"),
                    {},
                    None,
                )
                backup, data = seal_verified_restore(
                    journal,
                    ctx,
                    backup_authority,
                    {
                        "snapshot_id": proof("snapshot"),
                        "descriptor_sha256": proof("descriptor"),
                        "index_sha256": proof("index"),
                        "restored_tree_sha256": proof("tree"),
                        "report_sha256": ctx.authority_sha256,
                    },
                    started=instant(fixture_time(80)),
                    finished=instant(fixture_time(81)),
                    expected_index_sha256=proof("index"),
                )
                admission["prerequisites"]["backupRestore"] = digest(backup)
                phase_ctx = replace(ctx, now=instant(fixture_time(81)))
                if scenario == "missing-proof":
                    (root / f"evidence-{backup['observationSha256']}.json").unlink()
            journal.advance("committed", phase_ctx, replace(data, outcome="committed"))
        journal.immutable("prepared-admission.json", encode(admission))
        if scenario == "missing-proof":
            with pytest.raises(ValidationError, match="final-backup-record-missing"):
                native.phase(journal, "start", "synthetic")
            assert not (state / "platform/launch.json").exists()
        elif scenario == "wrong-backup":
            with pytest.raises(ValidationError, match="final-backup-changed"):
                native.phase(journal, "start", "synthetic")
            assert not (state / "platform/launch.json").exists()
        else:
            started = native.phase(journal, "start", "synthetic")
            backup_proof = (root / f"evidence-{backup['observationSha256']}.json").read_bytes()
            assert started["evidenceSha256"] == digest(admission)
            assert not (root / "phase-readback.json").exists()
            if partial:
                for lock_name in ("REPOSITORY_LOCK", "SELECTION_LOCK"):
                    lock_path = tmp_path / lock_name
                    lock_path.touch(mode=0o600)
                    monkeypatch.setattr(locks, lock_name, lock_path)
                monkeypatch.setattr(locks, "_lock", real_resource_lock)
                monkeypatch.setattr(
                    lease,
                    "require_action",
                    lambda path, *, owner, token: real_action_check(
                        path, owner=journal.owner, token=token
                    ),
                )
                _exercise_partial_launch(
                    journal, trusted, admission, old_token, owner_stack, scenario, monkeypatch
                )
                return
            if scenario == "projection-crash" or scenario.startswith("replacement"):
                project = first_canary.project_launch

                def interrupted(source: DurableDirectory, uid: int) -> None:
                    project(source, uid)
                    (root / first_canary.VIEW / "launch-receipt.json").unlink()
                    raise OSError("interrupted during worker projection")

                with monkeypatch.context() as patch:
                    patch.setattr(native, "project_launch", interrupted)
                    with pytest.raises(OSError, match="interrupted"):
                        native.launch(journal, "synthetic")
                receipt = platform_launch.verify_launch(state, root, owner=owner)
                intent_bytes = (root / "launch-intent.json").read_bytes()
                receipt_bytes = (root / "launch-receipt.json").read_bytes()
                pending_snapshot = journal.snapshot()
                reopened, measured, effect = native.read_canary_launch_effect(
                    journal, pending_snapshot
                )
                assert reopened == admission and measured == receipt
                assert effect["headSha256"] == pending_snapshot.history.head_sha256
                assert effect["launchReceiptSha256"] == digest(receipt)
                assert effect["backupReceiptSha256"] == digest(backup)
                assert journal.snapshot() == pending_snapshot
                with monkeypatch.context() as patch:
                    patch.setattr(
                        SuccessorJournal,
                        "snapshot",
                        lambda _journal: pending_snapshot._replace(
                            history=replace(pending_snapshot.history, head_sha256=proof("stale")),
                        ),
                    )
                    with pytest.raises(ValidationError, match="launch-head-changed"):
                        native.read_canary_launch_effect(journal, pending_snapshot)
                with monkeypatch.context() as patch:
                    patch.setattr(
                        native,
                        "verify_launch",
                        lambda *_args, **_kwargs: receipt | {"admissionSha256": proof("wrong")},
                    )
                    with pytest.raises(ValidationError, match="launch-receipt-changed"):
                        native.read_canary_launch_effect(journal, pending_snapshot)

                def duplicate_initialization(*_args: object, **_kwargs: object) -> None:
                    pytest.fail("receipt reconciliation must not initialize launch")

                monkeypatch.setattr(native, "initialize_launch", duplicate_initialization)
                if scenario.startswith("replacement"):
                    sampled = max(
                        instant(receipt["launchedAt"]), pending_snapshot.history.recorded_at
                    ) + timedelta(seconds=1)
                    fresh = replace(
                        ctx,
                        now=sampled + timedelta(seconds=1),
                        invocation_id=uuid(97),
                        lease_sha256=proof("launch replacement lease"),
                    )
                    reviewed = dict(effect)
                    if scenario == "replacement-stale-head":
                        reviewed["headSha256"] = proof("stale launch head")
                    elif scenario == "replacement-wrong-proof":
                        reviewed["launchReceiptSha256"] = proof("wrong launch receipt")
                    observation = {
                        "format": "lowerduckpond-m3-12-first-canary-live-preflight-v1",
                        "binding": admission["binding"],
                        "invocationId": fresh.invocation_id,
                        "leaseSha256": fresh.lease_sha256,
                        "targetInventorySha256": admission["target"]["inventorySha256"],
                        "guestReadback": {"pendingEffect": reviewed},
                    }
                    timestamp = sampled.strftime("%Y-%m-%dT%H:%M:%SZ")
                    preflight = {
                        "format": "lowerduckpond-m3-12-receipt-v1",
                        "binding": admission["binding"],
                        "invocationId": fresh.invocation_id,
                        "kind": "live-preflight",
                        "startedAt": timestamp,
                        "finishedAt": timestamp,
                        "oldestSupportingAt": timestamp,
                        "observationSha256": digest(observation),
                        "outcome": "passed",
                    }
                    InvocationEvidence(encode(preflight), encode(observation)).publish(
                        journal,
                        lease_sha256=fresh.lease_sha256,
                        reviewed_observation_sha256=digest(observation),
                        now=fresh.now,
                    )
                    active = replace(trusted, context=fresh, preflight=preflight)
                    monkeypatch.setattr(native, "read_authority", lambda *_: active)
                    with pytest.raises(ValidationError, match="launch-owner-changed"):
                        native.phase(journal, "reconcile", "synthetic")
                    if scenario != "replacement":

                        def unexpected_projection(*_args: object) -> None:
                            pytest.fail("stale effect must refuse before projection")

                        monkeypatch.setattr(native, "project_launch", unexpected_projection)
                        with pytest.raises(ValidationError, match="replacement-preflight-changed"):
                            native.canary_launch_phase(
                                journal, "reconcile", "synthetic", replacement=True
                            )
                        assert journal.snapshot() == pending_snapshot
                        assert (root / "launch-intent.json").read_bytes() == intent_bytes
                        assert (root / "launch-receipt.json").read_bytes() == receipt_bytes
                        return
                    committed = native.canary_launch_phase(
                        journal, "reconcile", "synthetic", replacement=True
                    )
                    assert committed["invocationId"] == fresh.invocation_id
                    assert committed["leaseSha256"] == fresh.lease_sha256
                    assert committed["evidenceSha256"] == digest(receipt)
                else:
                    native.phase(journal, "reconcile", "synthetic")
                assert (root / "launch-intent.json").read_bytes() == intent_bytes
                assert (root / "launch-receipt.json").read_bytes() == receipt_bytes
                assert (
                    root / f"evidence-{backup['observationSha256']}.json"
                ).read_bytes() == backup_proof
                assert not (root / "phase-readback.json").exists()
                assert journal.snapshot().history.phase == "enabled-convergence"
            elif scenario.startswith("contended-launch"):

                def during_wait() -> None:
                    if scenario == "contended-launch-caddy":
                        service[0] = (33, "2" * 32)
                    elif scenario == "contended-launch-pin":
                        (root / "preceding-generation.json").write_bytes(b"different pin")
                    elif scenario == "contended-launch-expiry":
                        now[0] += LIVE_EVIDENCE_AGE + timedelta(seconds=1)
                    elif scenario == "contended-launch-revoked":
                        (root / "revoked").touch(mode=0o600)

                if scenario == "contended-launch":
                    receipt = _contended_launch(journal, during_wait, monkeypatch)
                else:
                    reason = {
                        "contended-launch-expiry": "stale-canary-evidence",
                        "contended-launch-revoked": "native-successor-invocation-revoked",
                    }.get(scenario, "first-canary-launch-changed-while-waiting")
                    with pytest.raises(ValidationError, match=reason):
                        _contended_launch(journal, during_wait, monkeypatch)
                    assert not (root / "launch-intent.json").exists()
                    assert not (state / "platform/launch.json").exists()
                    assert journal.snapshot().phases[-1] == started
                    return
            else:
                receipt = native.launch(journal, "synthetic")
            assert receipt == platform_launch.verify_launch(
                state, root / first_canary.VIEW, owner=owner
            )


def _contended_launch(
    journal: SuccessorJournal, during_wait: Callable[[], None], monkeypatch: pytest.MonkeyPatch
) -> Document:
    waiting = Event()
    acquire = LockManager.acquire

    @contextmanager
    def observed_lock(
        manager: LockManager,
        name: LockName,
        *,
        mode: LockMode = LockMode.EXCLUSIVE,
        blocking: bool = False,
    ) -> Iterator[None]:
        if name is LockName.TENANT_STATE and blocking:
            waiting.set()
        with acquire(manager, name, mode=mode, blocking=blocking):
            yield

    monkeypatch.setattr(LockManager, "acquire", observed_lock)
    with (
        (native.STATE / "locks/tenant-state.lock").open("rb") as held,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        fcntl.flock(held.fileno(), fcntl.LOCK_EX)
        result = pool.submit(native.launch, journal, "synthetic")
        try:
            assert waiting.wait(5)
            assert not (native.ROOT / "launch-intent.json").exists()
            during_wait()
        finally:
            fcntl.flock(held.fileno(), fcntl.LOCK_UN)
        return result.result(timeout=5)


@pytest.mark.parametrize("phase", ["dark-staging", "dark-repeat"])
@pytest.mark.parametrize("mode", ["timed", "legacy", "pre-pending", "foreign-owner", "wrong-head"])
def test_native_ordinary_dark_retains_only_exact_timed_receipts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str, mode: str
) -> None:
    state, root, admission, ctx, evidence = canary(tmp_path)
    candidate_root = tmp_path / "artifacts"
    selected = candidate_root / admission["candidate"]["hostAgentSha256"]
    selected.mkdir(parents=True)
    selection = candidate_root / "current"
    selection.symlink_to(selected)
    monkeypatch.setattr(native, "STATE", state)
    monkeypatch.setattr(native, "ROOT", root)
    monkeypatch.setattr(native, "CANDIDATE", candidate_root)
    monkeypatch.setattr(native, "SELECTION", selection)
    monkeypatch.setattr(native, "require_dark_health", lambda: None)
    monkeypatch.setattr(native, "_require_only_readback_process", lambda: None)
    monkeypatch.setattr(locks, "_lock", lambda *_args: nullcontext())
    monkeypatch.setattr(predecessor_state, "_empty", lambda _owner: None)
    preflight = evidence.read(admission["prerequisites"]["livePreflight"], "receipt")
    current = replace(ctx, now=instant(fixture_time(85)))
    if mode == "foreign-owner":
        current = replace(current, invocation_id=uuid(98), lease_sha256=proof("other lease"))
    trusted = native.NativeAuthority(
        current,
        admission["target"]["predecessorSha256"],
        admission["candidate"],
        admission["platform"],
        preflight,
    )
    monkeypatch.setattr(native, "read_authority", lambda *_args: trusted)

    with DurableDirectory.open(
        root, expected_owner=os.geteuid(), expected_directory_mode=0o700
    ) as directory:
        journal = SuccessorJournal(directory, os.geteuid())
        before = replace(ctx, now=instant(fixture_time(79)))
        for prior in PHASES[: PHASES.index(phase)]:
            row = Reconciliation(proof(prior), "not-applied", True, True, proof("config"))
            journal.advance("started", before, row)
            journal.advance("committed", before, replace(row, outcome="committed"))
        configuration = digest(stage_configuration(phase, selected.name))
        start = {"preflightSha256": digest(preflight)}
        journal.immutable(f"evidence-{digest(start)}.json", encode(start))
        pending = journal.advance(
            "started",
            before,
            Reconciliation(digest(start), "not-applied", True, True, configuration),
        )
        recap = encode(
            {
                "format": "lowerduckpond-m3-11-playbook-recap-v1",
                "context_sha256": proof("wrong head") if mode == "wrong-head" else digest(pending),
                "hosts": {native.CANARY_PLAYBOOK_HOST: dict(dict.fromkeys(COUNTERS, 0), ok=1)},
            }
        )
        started = instant(fixture_time(78 if mode == "pre-pending" else 80))
        finished = instant(fixture_time(81))
        payload = recap if mode == "legacy" else timed_recovery_recap(recap, started, finished)
        monkeypatch.setattr(sys, "stdin", TextIOWrapper(BytesIO(payload)))
        if mode not in {"timed", "legacy"}:
            with pytest.raises(ValueError):
                native._under_action(journal, "first-canary-finish-dark", "fixture", [])
            assert journal.snapshot().phases[-1] == pending
            return

        assert native._under_action(journal, "first-canary-finish-dark", "fixture", []) == 0
        committed = journal.snapshot().phases[-1]
        assert committed["previousSha256"] == digest(pending)
        observation = json.loads(native.evidence_bytes(journal, committed["evidenceSha256"]))
        assert observation["playbookRecapSha256"] == sha256(recap).hexdigest()
        expected = {
            "format": "lowerduckpond-m3-12-receipt-v1",
            "binding": admission["binding"],
            "invocationId": ctx.invocation_id,
            "kind": "dark-repeat" if phase == "dark-repeat" else "dark-stage",
            "startedAt": fixture_time(80),
            "finishedAt": fixture_time(81),
            "oldestSupportingAt": preflight["oldestSupportingAt"],
            "observationSha256": committed["evidenceSha256"],
            "outcome": "passed",
        }
        if mode == "legacy":
            assert "playbookInterval" not in observation
            assert not (root / f"evidence-{digest(expected)}.json").exists()
        else:
            assert native.evidence_bytes(journal, digest(expected)) == encode(expected)


def test_preparation_reopens_review_and_native_audit_blocks_first_intent(tmp_path: Path) -> None:
    state, root, admission, ctx, evidence = canary(tmp_path)

    def prepare() -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(  # noqa: S603 - fixed local preparation CLI and owned fixture
            [sys.executable, "-B", "-m", "scripts.m3_12_diagnostics", "prepare", str(root)],
            capture_output=True,
            check=False,
        )

    review = prepare()
    assert review.returncode == 0, review.stderr
    assert json.loads(review.stdout)["authoritySha256"] == digest(admission["decision"])
    fixture = (
        Path(__file__).parents[2] / "tests/static-publication/fixtures/accepted/audit-entry.json"
    )
    entry = json.loads(fixture.read_bytes())
    path = state / "audit/segment-00000000000000000000.jsonl"
    path.write_bytes(encode(entry))
    path.chmod(0o600)
    with pytest.raises(ValidationError, match="launch-history-or-work"):
        platform_launch.initialize_launch(
            state, root, encode(admission), evidence, lambda: ctx, owner=os.geteuid()
        )
    assert not (root / "launch-intent.json").exists()
    (root / ("evidence-" + ctx.authority_sha256 + ".json")).unlink()
    assert prepare().returncode != 0
