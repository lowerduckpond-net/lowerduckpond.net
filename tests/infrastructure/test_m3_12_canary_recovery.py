"""A recovery binding cannot outlive or replace the original pending intent."""

from __future__ import annotations

import os
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest
from lowerduckpond_static_host_agent.durable import DurableDirectory, StatePathError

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
    for number in (4, 5):
        new = replace(
            owner,
            invocation_id=f"01a21fa0-ea1e-7000-8000-11111111111{number}",
            lease_sha256=proof(f"replacement {number}"),
        )
        decision = approved | {"successor": anchor, "replacesBindingSha256": parent}
        decision_key = digest(decision)
        journal.immutable(f"evidence-{decision_key}.json", encode(decision))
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
        readback = replace(observed, preflight_sha256=digest(preflight))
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
