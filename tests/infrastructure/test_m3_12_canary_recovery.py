"""A recovery binding cannot outlive or replace the original pending intent."""

from __future__ import annotations

import os
import shlex
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest
from lowerduckpond_static_host_agent.backup_identity import RepositoryIdentity
from lowerduckpond_static_host_agent.durable import DurableDirectory, StatePathError
from lowerduckpond_static_host_agent.locks import StateBusyError
from lowerduckpond_static_host_agent.repository import StateRecordPath, StateRepository

from scripts import m3_12_canary_recovery as recovery
from scripts.m3_11_playbook_recap import COUNTERS
from scripts.m3_11_production_converge import HOST
from scripts.m3_12_canary_enrollment import InvocationEvidence
from scripts.m3_12_canary_recovery import (
    APPROVAL_FORMAT,
    FORMAT,
    PIN_FORMAT,
    Observation,
    Recovery,
    bound_configuration_receipt,
    expected_binding,
    pin_review,
    publish_binding,
    recovery_recap_context,
    successor_anchor,
    verify_binding,
    verify_recovery_recap,
)
from scripts.m3_12_contracts import (
    CANARY_DROPLET,
    AdmissionContext,
    Document,
    ValidationError,
    digest,
    encode,
    instant,
)
from scripts.m3_12_successor import stage_configuration
from scripts.m3_12_successor_journal import SuccessorJournal
from scripts.m3_12_transaction import Reconciliation

from .test_m3_12_contracts import fixture_time, proof, receipt
from .test_m3_12_first_canary import canary


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "selector",
        "predecessor-marker",
        "repository",
        "rollback",
        "startup-intent",
        "custody",
        "launch",
        "admission",
        "boot",
    ],
)
def test_recovery_observes_already_selected_candidate(  # noqa: PLR0915 - one guarded readback
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fault: str
) -> None:
    state, root, admission, authority, _ = canary(tmp_path)
    owner = os.geteuid()
    predecessor_artifact = proof("accepted M3.11")
    artifact = admission["candidate"]["hostAgentSha256"]
    head_selection = artifact if fault != "selector" else predecessor_artifact
    transaction = recovery.decode((root / "transaction.json").read_bytes(), "transaction")
    capacity = 100800
    boot, package = proof("same boot"), proof("reviewed installed package")
    binding = RepositoryIdentity(
        proof("repository"), recovery.probe.NODE, recovery.baseline.BACKUP_LOCATOR
    ).binding()["value"]
    marker = b"protected predecessor marker"
    original = {
        "candidate": {"artifact_sha256": predecessor_artifact},
        "predecessor": marker.decode(),
        "namespace": recovery.host.decode_json_object(
            (state / "platform/namespace.json").read_bytes()
        ),
        "repository_binding": binding,
    }
    selection = {"artifactSha256": artifact, "activeCustodySeconds": capacity}
    caddy_pin = {"generation": authority.invocation_id, "manifestSha256": proof("original pin")}
    effect = {"format": "fixture observed restore gate"}
    configuration = digest(stage_configuration("dark-staging", artifact))
    sampled = {
        "metadata": {"dropletId": CANARY_DROPLET},
        "hostIdentity": admission["decision"]["hostIdentity"],
        "bootSha256": boot,
        "state": {"artifactSha256": head_selection, "launchPresent": False, "publication": "dark"},
    }
    machine = proof("enrolled machine")
    verified = []
    monkeypatch.setattr(recovery.host, "STATE", state)
    monkeypatch.setattr(recovery.host, "ROOT", root)
    monkeypatch.setattr(
        recovery,
        "StateRepository",
        lambda path, *, expected_owner: StateRepository(path, expected_owner=owner),
    )
    monkeypatch.setattr(recovery.host, "_require_only_readback_process", lambda: None)
    monkeypatch.setattr(recovery.host, "require_dark_health", lambda: None)
    monkeypatch.setattr(recovery.host, "read_enrollment", lambda *_: {"machineSha256": machine})
    monkeypatch.setattr(recovery.lease, "action", lambda *_args, **_kwargs: nullcontext())
    monkeypatch.setattr(Recovery, "_action", lambda _self: None)
    monkeypatch.setattr(recovery, "successor_anchor", lambda *_: {"predecessor": caddy_pin})
    monkeypatch.setattr(recovery, "partial_effect", lambda: effect)
    runtime = SimpleNamespace(
        locked=nullcontext,
        read_active=lambda: (
            "different generation" if fault == "rollback" else caddy_pin["generation"]
        ),
        open_verified_generation=nullcontext,
    )
    monkeypatch.setattr(
        recovery,
        "_open_caddy_control_runtime",
        lambda: nullcontext(runtime),
    )
    monkeypatch.setattr(
        recovery.rollback, "_generation", lambda _generation, *, preceding: caddy_pin
    )
    monkeypatch.setattr(
        recovery, "verify_running_caddy", lambda _generation: verified.append(caddy_pin)
    )
    monkeypatch.setattr(
        recovery.CaddyStartupStore,
        "open",
        lambda *_a, **_k: nullcontext(
            SimpleNamespace(inventory_is_empty=lambda: fault != "startup-intent")
        ),
    )
    monkeypatch.setattr(recovery.guest, "selected_artifact", lambda _owner: head_selection)
    monkeypatch.setattr(
        recovery.guest, "boot_sha256", lambda: boot if fault != "boot" else proof("wrong boot")
    )
    monkeypatch.setattr(recovery.guest, "publication_state", lambda _owner: "dark")
    monkeypatch.setattr(recovery.guest, "observe", lambda _owner: sampled)
    monkeypatch.setattr(
        recovery.guest, "production_enrollment_machine_sha256", lambda _owner: machine
    )
    monkeypatch.setattr(recovery.locks, "_lock", lambda *_: nullcontext())
    monkeypatch.setattr(recovery.predecessor_state, "_empty", lambda _owner: None)
    monkeypatch.setattr(
        recovery.baseline,
        "_accepted",
        lambda _: (b"accepted chain", transaction["predecessorSha256"], original),
    )
    monkeypatch.setattr(recovery.baseline, "_verify_artifact", verified.append)
    measured_marker = b"changed marker" if fault == "predecessor-marker" else marker
    monkeypatch.setattr(
        recovery.probe,
        "read",
        lambda path, **_kwargs: (
            measured_marker if path == recovery.probe.COMPLETION else b"protected config"
        ),
    )
    monkeypatch.setattr(
        recovery.probe,
        "environment",
        lambda *_a, **_k: {"RESTIC_REPOSITORY": recovery.baseline.BACKUP_LOCATOR},
    )
    monkeypatch.setattr(
        recovery.probe,
        "repository_config",
        lambda _env: encode(
            {
                "version": recovery.probe.RESTIC_VERSION,
                "id": proof("other" if fault == "repository" else "repository"),
            }
        ),
    )
    monkeypatch.setattr(recovery.probe, "capacity", lambda path, *, owner: {"path": str(path)})
    monkeypatch.setattr(
        recovery.subprocess,
        "run",
        lambda args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=encode(
                {"type": "t", "data": (capacity if fault != "custody" else 14400) * 1_000_000}
            ),
        ),
    )
    if fault == "launch":
        (root / "launch-intent.json").touch()
    if fault == "admission":
        (root / "prepared-admission.json").touch()

    with DurableDirectory.open(
        root, expected_owner=owner, expected_directory_mode=0o700
    ) as records:
        journal = SuccessorJournal(records, owner)
        ready = Reconciliation(proof("ready"), "not-applied", True, True, configuration)
        journal.advance("started", authority, ready)
        prepared = journal.advance("committed", authority, replace(ready, outcome="committed"))
        old_preflight = proof("original predecessor preflight")
        intent = {
            "format": "lowerduckpond-m3-12-first-canary-dark-intent-observation-v1",
            "transactionSha256": digest(transaction),
            "priorHeadSha256": digest(prepared),
            "phase": "dark-staging",
            "invocationId": authority.invocation_id,
            "leaseSha256": authority.lease_sha256,
            "preflightSha256": old_preflight,
            "configurationSha256": configuration,
            "selectedArtifactSha256": predecessor_artifact,
        }
        monkeypatch.setattr(
            recovery,
            "read_bound_invocation",
            lambda *_: (intent | {"preflightSha256": old_preflight}, {}),
        )
        journal.immutable(f"evidence-{digest(intent)}.json", encode(intent))
        pending = journal.advance(
            "started", authority, replace(ready, evidence_sha256=digest(intent))
        )
        journal.immutable(f"evidence-{digest(effect)}.json", encode(effect))
        reviewed = {
            "format": APPROVAL_FORMAT,
            "transactionSha256": digest(transaction),
            "pendingHeadSha256": digest(pending),
            "configurationSha256": configuration,
            **{
                key: transaction["binding"][key]
                for key in ("targetSha256", "candidateSha256", "platformSha256")
            },
            "bootSha256": boot,
            "packageSha256": package,
            "partialEffectSha256": digest(effect),
            "oldInvocationId": authority.invocation_id,
            "oldLeaseSha256": authority.lease_sha256,
            "successor": {"predecessor": caddy_pin},
            "replacesBindingSha256": proof("current claim"),
            "selectedCandidate": selection,
        }
        journal.immutable(f"evidence-{digest(reviewed)}.json", encode(reviewed))
        action = Recovery(journal, "new fixture lease", digest(reviewed), package)
        before = journal.snapshot()
        if fault == "none":
            assert action.dispatch("observe", []) == 0
            result = recovery.host.decode_json_object(capsys.readouterr().out.encode())
            assert result["selectedCandidate"] == selection
            assert set(result["darkRecovery"]) == {
                "reviewedApprovalSha256",
                "pendingHeadSha256",
                "packageSha256",
                "partialEffectSha256",
                "processDrained",
            }
            assert result["guest"]["baseline"]["guest"]["state"]["artifactSha256"] == artifact
            assert result["guest"]["repositoryBinding"] == binding
            assert journal.read(f"evidence-{digest(intent)}.json") == encode(intent)
            assert verified == [artifact, caddy_pin]
        else:
            cause = {
                "selector": "selected-candidate-review-changed",
                "predecessor-marker": "selected-predecessor-marker-changed",
                "repository": "selected-baseline-changed",
                "rollback": "rollback-generation-changed",
                "startup-intent": "caddy-startup-pending",
                "custody": "owner-interval-changed",
                "launch": "publication-or-rollback-changed",
                "admission": "selected-admission-changed",
                "boot": "approval-changed",
            }[fault]
            with pytest.raises(ValidationError, match=f"dark-recovery-{cause}"):
                action.dispatch("observe", [])
        assert journal.snapshot() == before


@pytest.mark.parametrize(
    "outcome", ["success", "command-fails", "changed-authority", "refused", "other-lock"]
)
def test_recovery_action_rechecks_before_running_once(  # noqa: PLR0915 - one lease and pending journal
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    state, root, admission, authority, _ = canary(tmp_path)
    owner = os.geteuid()
    configuration = digest(
        stage_configuration("dark-staging", admission["candidate"]["hostAgentSha256"])
    )
    output = tmp_path / "command-runs"
    lease_path = tmp_path / "lease"
    lease_path.mkdir(mode=0o700)
    status = 17 if outcome == "command-fails" else 0
    command = f"printf ran >> {shlex.quote(str(output))}; exit {status}"
    contended = outcome not in {"refused", "other-lock"}
    held, release = Event(), Event()
    checks = 0

    def health_verifier() -> None:
        with (
            StateRepository(state, expected_owner=owner) as repo,
            repo.publication_transaction(blocking=True),
        ):
            held.set()
            assert release.wait(5)

    def check_authority(_action: Recovery) -> tuple[None, None, None]:
        nonlocal checks
        checks += 1
        if outcome == "other-lock":
            raise StateBusyError("publication.lock is busy")
        if outcome == "refused" or (outcome == "changed-authority" and release.is_set()):
            raise ValidationError("dark-recovery-authority-changed")
        try:
            with StateRepository(state, expected_owner=owner) as repo:
                repo.read(StateRecordPath.platform_namespace())
        except StateBusyError:
            release.set()
            raise
        return None, None, None

    monkeypatch.setattr(recovery.host, "STATE", state)
    monkeypatch.setattr(recovery.host, "LEASE", lease_path)
    action_lease = recovery.lease.action
    monkeypatch.setattr(
        recovery.lease,
        "action",
        lambda path, *, owner, token: action_lease(path, owner=os.geteuid(), token=token),
    )
    monkeypatch.setattr(Recovery, "_current", check_authority)
    monkeypatch.setattr(Recovery, "_pending_readback", lambda *_args: {})
    with (
        DurableDirectory.open(root, expected_owner=owner, expected_directory_mode=0o700) as records,
        recovery.lease.controller(lease_path, owner=owner, drain=lambda: None) as token,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        journal = SuccessorJournal(records, owner)
        ready = Reconciliation(proof("ready"), "not-applied", True, True, configuration)
        done = replace(ready, outcome="committed")
        journal.advance("started", authority, ready)
        journal.advance("committed", authority, done)
        journal.advance("started", authority, ready)
        prior = journal.snapshot()
        approval = {"format": APPROVAL_FORMAT}
        key = digest(approval)
        target = {"generation": authority.invocation_id, "manifestSha256": proof("original pin")}
        review = {
            "format": PIN_FORMAT,
            "recoveryApprovalSha256": key,
            "transactionSha256": prior.history.transaction_sha256,
            "pendingHeadSha256": prior.history.head_sha256,
            "predecessor": target,
        }
        journal.immutable(f"evidence-{key}.json", encode(approval))
        journal.immutable(f"evidence-{digest(review)}.json", encode(review))
        journal.immutable(
            f"dark-recovery-rollback-{key}.json", encode({"reviewSha256": digest(review)})
        )
        journal.immutable("preceding-generation.json", encode(target))
        action = Recovery(journal, token, key, proof("package"))
        if contended:
            health = pool.submit(health_verifier)
            assert held.wait(5)
        try:
            if outcome in {"success", "command-fails"}:
                assert action.dispatch("action", [command]) == status
                assert output.read_text() == "ran"
            elif outcome == "other-lock":
                with pytest.raises(StateBusyError, match=r"publication\.lock"):
                    action.dispatch("action", [command])
            else:
                with pytest.raises(ValidationError, match="dark-recovery-authority-changed"):
                    action.dispatch("action", [command])
        finally:
            release.set()
        if contended:
            health.result()
        if outcome not in {"success", "command-fails"}:
            assert not output.exists()
        assert checks == (2 if contended else 1)
        assert journal.snapshot() == prior
        assert action._pin_reference(prior) == target


def test_missing_and_conflicting_rollback_pin_refused(tmp_path: Path) -> None:
    _, root, admission, authority, _ = canary(tmp_path)
    configuration = digest(
        stage_configuration("dark-staging", admission["candidate"]["hostAgentSha256"])
    )
    approval = proof("reviewed recovery")
    with DurableDirectory.open(
        root, expected_owner=os.geteuid(), expected_directory_mode=0o700
    ) as records:
        journal = SuccessorJournal(records, os.geteuid())
        journal.advance(
            "started",
            authority,
            Reconciliation(proof("ready"), "not-applied", True, True, configuration),
        )
        journal.advance(
            "committed",
            authority,
            Reconciliation(proof("done"), "committed", True, True, configuration),
        )
        pending = journal.advance(
            "started",
            authority,
            Reconciliation(proof("dark"), "not-applied", True, True, configuration),
        )
        snapshot = journal.snapshot()
        recovery = Recovery(journal, "unused", approval, proof("package"))
        with pytest.raises(ValueError, match="dark-recovery-rollback-pin-missing"):
            recovery._pin_reference(snapshot)
        approval = digest({"format": "fixture"})
        journal.immutable(f"evidence-{approval}.json", encode({"format": "fixture"}))
        recovery = replace(recovery, approval=approval)
        target = {
            "generation": authority.invocation_id,
            "manifestSha256": proof("reviewed manifest"),
        }
        review = {
            "format": PIN_FORMAT,
            "recoveryApprovalSha256": approval,
            "transactionSha256": pending["transactionSha256"],
            "pendingHeadSha256": digest(pending),
            "predecessor": target,
        }
        for field in ("transactionSha256", "pendingHeadSha256", "recoveryApprovalSha256"):
            other = review | {field: proof("foreign " + field)}
            other_key = digest(other)
            journal.immutable(f"evidence-{other_key}.json", encode(other))
            with pytest.raises(ValidationError, match="dark-recovery-rollback-review-changed"):
                pin_review(journal, other_key, approval, snapshot)
        key = digest(review)
        journal.immutable(f"evidence-{key}.json", encode(review))
        journal.immutable(f"dark-recovery-rollback-{approval}.json", encode({"reviewSha256": key}))
        with pytest.raises(ValueError, match="dark-recovery-rollback-pin-missing"):
            recovery._pin_reference(snapshot)
        conflict = target | {"manifestSha256": proof("other manifest")}
        journal.immutable("preceding-generation.json", encode(conflict))
        with pytest.raises(ValidationError, match="dark-recovery-rollback-pin-changed"):
            recovery._pin_reference(snapshot)
        assert journal.read("preceding-generation.json") == encode(conflict)
        assert journal.snapshot() == snapshot


def _assert_one_owner(
    journal: SuccessorJournal,
    key: str,
    new: AdmissionContext,
    observed: Observation,
    admission: Document,
) -> None:
    head = journal.snapshot().history.head_sha256
    name = f"dark-recovery-head-{head}.json"
    bound = journal.read(name)
    assert expected_binding(journal, key, new, observed) == bound
    assert verify_binding(journal, key, new, observed) == sha256(bound).hexdigest()
    request = stage_configuration("dark-staging", admission["candidate"]["hostAgentSha256"])
    current = journal.snapshot()
    assert bound_configuration_receipt(journal, key, new, observed, request) == current.phases[-1]
    for different in (
        {**request, "publication_enabled": True},
        stage_configuration("dark-staging", proof("another artifact")),
        stage_configuration("acceptance", admission["candidate"]["hostAgentSha256"]),
    ):
        with pytest.raises(ValidationError, match="dark-recovery-configuration-changed"):
            bound_configuration_receipt(journal, key, new, observed, different)
    assert journal.snapshot() == current
    _assert_recap_context(journal, key, new, observed)
    other = replace(new, lease_sha256=proof("second replacement lease"))
    # Another lease could be proposed, but cannot replace an existing immutable binding.
    assert expected_binding(journal, key, other, observed) != bound
    with pytest.raises(ValidationError, match="dark-recovery-binding-changed"):
        verify_binding(journal, key, other, observed)
    other_preflight, evidence, observation_digest = _replacement_preflight(admission, other)
    other_observed = replace(observed, preflight_sha256=digest(other_preflight))
    evidence.publish(
        journal,
        lease_sha256=other.lease_sha256,
        reviewed_observation_sha256=observation_digest,
        now=other.now,
    )
    with pytest.raises(ValidationError, match="successor-original-conflict"):
        publish_binding(journal, key, other, other_observed)
    assert journal.read(name) == bound


def _assert_recap_context(
    journal: SuccessorJournal, key: str, authority: AdmissionContext, observed: Observation
) -> None:
    before = journal.snapshot()
    context = recovery_recap_context(journal, key, authority, observed)
    recap = {
        "format": "lowerduckpond-m3-11-playbook-recap-v1",
        "context_sha256": context,
        "hosts": {HOST: dict.fromkeys(COUNTERS, 0) | {"ok": 1, "changed": 1}},
    }
    assert verify_recovery_recap(journal, key, authority, observed, encode(recap)) == digest(recap)
    # Original and replacement receipts share the same pending phase head.
    # The prior run's recap must still fail even with success counters.
    old_recap = encode({**recap, "context_sha256": before.history.head_sha256})
    with pytest.raises(ValueError, match="intended host and inputs"):
        verify_recovery_recap(journal, key, authority, observed, old_recap)
    assert journal.snapshot() == before


def _replacement_preflight(
    admission: Document, new: AdmissionContext, **extra: object
) -> tuple[Document, InvocationEvidence, str]:
    invocation_observation = {
        "format": "lowerduckpond-m3-12-first-canary-live-preflight-v1",
        "binding": admission["binding"],
        "invocationId": new.invocation_id,
        "leaseSha256": new.lease_sha256,
        "targetInventorySha256": admission["target"]["inventorySha256"],
        **extra,
    }
    observation_digest = digest(invocation_observation)
    preflight = receipt(
        {**admission, "invocationId": new.invocation_id},
        "live-preflight",
        60,
        61,
        observation_digest,
    )
    evidence = InvocationEvidence(encode(preflight), encode(invocation_observation))
    return preflight, evidence, observation_digest


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "wrong-head",
        "wrong-boot",
        "wrong-package",
        "wrong-candidate",
        "wrong-preflight",
        "unpublished-invocation",
        "forged-preflight",
        "wrong-partial-effect",
        "old-lease",
        "old-invocation",
        "wrong-target",
        "revoked",
        "tenant-history",
        "committed",
        "already-launched",
        "wrong-digest",
        "symlink",
    ],
)
def test_recovery_binding_uses_protected_native_evidence(  # noqa: PLR0912, PLR0915 - single evidence lifecycle
    tmp_path: Path, fault: str
) -> None:
    _, root, admission, old, _ = canary(tmp_path)
    owner = os.geteuid()
    candidate = admission["candidate"]
    configuration = digest(stage_configuration("dark-staging", candidate["hostAgentSha256"]))
    ready = Reconciliation(proof("ready"), "not-applied", True, True, configuration)
    complete = Reconciliation(proof("complete"), "committed", True, True, configuration)
    new = replace(
        old, invocation_id="01a21fa0-ea1e-7000-8000-111111111111", lease_sha256=proof("new lease")
    )
    new = replace(new, now=instant(fixture_time(62)))
    preflight, evidence, observation_digest = _replacement_preflight(admission, new)
    preflight_digest = proof("forged") if fault == "forged-preflight" else digest(preflight)
    observed = Observation(proof("boot"), proof("package"), preflight_digest, proof("partial"))
    with DurableDirectory.open(
        root, expected_owner=owner, expected_directory_mode=0o700
    ) as records:
        journal = SuccessorJournal(records, owner)
        journal.advance("started", old, ready)
        journal.advance("committed", old, complete)
        pending = journal.advance("started", old, ready)
        approved = {
            "format": APPROVAL_FORMAT,
            "transactionSha256": pending["transactionSha256"],
            "pendingHeadSha256": digest(pending) if fault != "wrong-head" else proof("other-head"),
            "configurationSha256": configuration,
            "targetSha256": digest(admission["target"]),
            "candidateSha256": digest(candidate),
            "platformSha256": digest(admission["platform"]),
            "bootSha256": observed.boot_sha256,
            "packageSha256": observed.package_sha256,
            "partialEffectSha256": observed.partial_effect_sha256,
            "oldInvocationId": old.invocation_id,
            "oldLeaseSha256": old.lease_sha256,
        }
        expected_digest = digest(approved)
        if fault == "none":
            preflight, evidence, observation_digest = _replacement_preflight(
                admission,
                new,
                guestReadback={
                    "darkRecovery": {
                        "reviewedApprovalSha256": expected_digest,
                        "pendingHeadSha256": digest(pending),
                    }
                },
            )
            observed = replace(observed, preflight_sha256=digest(preflight))
        if fault != "unpublished-invocation":
            evidence.publish(
                journal,
                lease_sha256=new.lease_sha256,
                reviewed_observation_sha256=observation_digest,
                now=new.now,
            )
        if fault == "wrong-digest":
            expected_digest = proof("wrong digest")
        name = f"evidence-{expected_digest}.json"
        if fault == "symlink":
            target = tmp_path / "outside"
            target.write_bytes(encode(approved))
            target.chmod(0o600)
            (root / name).symlink_to(target)
        else:
            journal.immutable(name, encode(approved))
        bound = {
            "format": FORMAT,
            "reviewedApprovalSha256": expected_digest,
            "preflightSha256": observed.preflight_sha256,
            "newInvocationId": new.invocation_id,
            "newLeaseSha256": new.lease_sha256,
        }
        binding_name = f"dark-recovery-head-{digest(pending)}.json"
        if fault in {"committed", "already-launched"}:
            journal.advance("committed", old, complete)
            if fault == "already-launched":
                while journal.snapshot().history.phase != "durable-launch":
                    journal.advance("started", old, ready)
                    journal.advance("committed", old, complete)
                journal.advance("started", old, ready)
        new = replace(
            new,
            **{
                "wrong-candidate": {"candidate_sha256": proof("other")},
                "old-lease": {"lease_sha256": old.lease_sha256},
                "old-invocation": {"invocation_id": old.invocation_id},
                "wrong-target": {"enrolled_target": {**new.enrolled_target, "purpose": "changed"}},
                "revoked": {"revoked": True},
                "tenant-history": {"tenant_history": True},
            }.get(fault, {}),
        )
        field = {
            "wrong-boot": "boot_sha256",
            "wrong-package": "package_sha256",
            "wrong-preflight": "preflight_sha256",
            "wrong-partial-effect": "partial_effect_sha256",
        }.get(fault)
        if field:
            observed = replace(observed, **{field: proof("other")})
        before = journal.snapshot()
        if fault == "none":
            assert publish_binding(journal, expected_digest, new, observed) == digest(bound)
            assert publish_binding(journal, expected_digest, new, observed) == digest(bound)
            _assert_one_owner(journal, expected_digest, new, observed, admission)
            _assert_successor(journal, approved, new, observed, admission)
        elif fault == "unpublished-invocation":
            with pytest.raises(FileNotFoundError):
                publish_binding(journal, expected_digest, new, observed)
        elif fault == "symlink":
            with pytest.raises(StatePathError, match="no-follow regular file"):
                publish_binding(journal, expected_digest, new, observed)
        else:
            with pytest.raises(ValidationError, match="dark-recovery"):
                publish_binding(journal, expected_digest, new, observed)
        if fault != "none":
            with pytest.raises(FileNotFoundError):
                journal.read(binding_name)
        assert journal.snapshot() == before


def _assert_successor(  # noqa: PLR0915 - preserve and inspect one complete claim chain
    journal: SuccessorJournal,
    approved: Document,
    owner: AdmissionContext,
    observed: Observation,
    admission: Document,
) -> None:
    approval = digest(approved)
    original = journal.snapshot()
    head = original.history.head_sha256
    target = {"generation": owner.invocation_id, "manifestSha256": proof("original pin")}
    review = {
        "format": PIN_FORMAT,
        "recoveryApprovalSha256": approval,
        "transactionSha256": original.history.transaction_sha256,
        "pendingHeadSha256": head,
        "predecessor": target,
    }
    key = digest(review)
    journal.immutable(f"evidence-{key}.json", encode(review))
    journal.immutable(f"dark-recovery-rollback-{approval}.json", encode({"reviewSha256": key}))
    journal.immutable("preceding-generation.json", encode(target))
    anchor = successor_anchor(journal, original)
    original_files = {
        name: journal.read(name)
        for name in (
            f"dark-recovery-head-{head}.json",
            f"dark-recovery-rollback-{approval}.json",
            "preceding-generation.json",
            f"evidence-{key}.json",
            f"evidence-{observed.preflight_sha256}.json",
            f"invocation-{owner.lease_sha256}.json",
        )
    }
    assert anchor["predecessor"] == target
    decision = approved | {"successor": anchor, "packageSha256": proof("successor package")}
    decision_key = digest(decision)
    journal.immutable(f"evidence-{decision_key}.json", encode(decision))
    context = recovery_recap_context(journal, approval, owner, observed)
    for number, conflict in ((2, False), (3, True)):
        new = replace(
            owner,
            invocation_id=f"01a21fa0-ea1e-7000-8000-11111111111{number}",
            lease_sha256=proof(f"successor {number}"),
        )
        preflight, evidence, obs = _replacement_preflight(
            admission,
            new,
            guestReadback={
                "guest": {"bootSha256": observed.boot_sha256},
                "darkRecovery": {
                    "reviewedApprovalSha256": decision_key,
                    "pendingHeadSha256": head,
                    "packageSha256": decision["packageSha256"],
                    "partialEffectSha256": observed.partial_effect_sha256,
                    "processDrained": True,
                },
            },
        )
        evidence.publish(
            journal, lease_sha256=new.lease_sha256, reviewed_observation_sha256=obs, now=new.now
        )
        readback = replace(
            observed, package_sha256=decision["packageSha256"], preflight_sha256=digest(preflight)
        )
        if not conflict:
            publish_binding(journal, decision_key, new, readback)
            assert recovery_recap_context(journal, decision_key, new, readback) != context
        else:
            with pytest.raises(ValidationError, match="successor-original-conflict"):
                publish_binding(journal, decision_key, new, readback)
    parent_name = f"dark-recovery-successor-{head}.json"
    parent = sha256(journal.read(parent_name)).hexdigest()
    retired = decision_key
    selected_artifact = admission["candidate"]["hostAgentSha256"]
    selection = {"artifactSha256": selected_artifact, "activeCustodySeconds": 100800}
    for number in (4, 5):
        new = replace(
            owner,
            invocation_id=f"01a21fa0-ea1e-7000-8000-11111111111{number}",
            lease_sha256=proof(f"replacement {number}"),
        )
        decision = approved | {
            "successor": anchor,
            "replacesBindingSha256": parent,
            "selectedCandidate": selection,
        }
        decision_key = digest(decision)
        journal.immutable(f"evidence-{decision_key}.json", encode(decision))
        preflight, evidence, obs = _replacement_preflight(
            admission,
            new,
            guestReadback={
                "guest": {"bootSha256": observed.boot_sha256},
                "selectedCandidate": selection,
                "darkRecovery": {
                    "reviewedApprovalSha256": decision_key,
                    "pendingHeadSha256": head,
                    "packageSha256": decision["packageSha256"],
                    "partialEffectSha256": observed.partial_effect_sha256,
                    "processDrained": True,
                },
            },
        )
        evidence.publish(
            journal, lease_sha256=new.lease_sha256, reviewed_observation_sha256=obs, now=new.now
        )
        readback = replace(
            observed, preflight_sha256=digest(preflight), selected_artifact_sha256=selected_artifact
        )
        with pytest.raises(ValidationError, match="selected-candidate-review-changed"):
            publish_binding(
                journal, decision_key, new, replace(readback, selected_artifact_sha256=None)
            )
        claimed = publish_binding(journal, decision_key, new, readback)
        assert publish_binding(journal, decision_key, new, readback) == claimed
        with pytest.raises(ValidationError, match="replacement-parent-not-current"):
            recovery.binding_name(journal, retired, original)
        competing = decision | {"partialEffectSha256": proof(f"competing {number}")}
        competing_key = digest(competing)
        journal.immutable(f"evidence-{competing_key}.json", encode(competing))
        with pytest.raises(ValidationError, match="replacement-parent-not-current"):
            recovery.binding_name(journal, competing_key, original)
        original_files[parent_name] = journal.read(parent_name)
        parent_name = f"dark-recovery-replacement-{head}-{parent}.json"
        retired = decision_key
        parent = claimed
    assert journal.snapshot() == original
    assert all(journal.read(name) == raw for name, raw in original_files.items())
