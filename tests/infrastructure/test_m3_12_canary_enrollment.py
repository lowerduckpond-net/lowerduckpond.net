"""Protected enrollment pins only a reviewed, independently observed original."""

from __future__ import annotations

import fcntl
import json
import os
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path

import pytest
from lowerduckpond_static_host_agent.durable import DurableDirectory, StatePathError

from scripts import m3_11_production_lease as lease
from scripts import m3_12_canary_baseline as baseline
from scripts import m3_12_canary_prepare_invocation as operator
from scripts import m3_12_native as native
from scripts.m3_12_canary_enrollment import (
    InvocationEvidence,
    OriginalRecords,
    invocation_name,
    load_reviewed_invocation,
    load_reviewed_packet,
    read_bound_invocation,
)
from scripts.m3_12_contracts import (
    CANARY_PREDECESSOR_HEAD,
    Document,
    ValidationError,
    decode,
    digest,
    encode,
    instant,
)
from scripts.m3_12_successor import stage_configuration
from scripts.m3_12_successor_journal import SuccessorJournal
from scripts.m3_12_transaction import Reconciliation

from .test_m3_12_contracts import fixture_time, proof
from .test_m3_12_contracts import receipt as preflight_receipt
from .test_m3_12_first_canary import canary


def assert_enrollment_lock_blocks(d: DurableDirectory, publish: Callable[[], None]) -> None:
    descriptor = d.duplicate_descriptor()
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(ValidationError, match="canary-enrollment-busy"):
            publish()
    finally:
        os.close(descriptor)


@pytest.mark.parametrize(
    "fault", ["none", "wrong-review", "wrong-inventory", "machine", "conflict", "concurrent"]
)
def test_enrollment_exact_original(tmp_path: Path, fault: str) -> None:
    _, root, admission, _, _ = canary(tmp_path)
    tx = decode((root / "transaction.json").read_bytes(), "transaction")
    target = admission["target"]
    decision = admission["decision"]
    platform = admission["platform"]
    identity = decision["hostIdentity"]
    inventory = {
        "format": "lowerduckpond-m3-12-canary-inventory-observation-v1",
        "hostIdentity": identity,
        "providerIdentitySha256": target["droplet"]["providerIdentitySha256"],
        "metadataIdentitySha256": target["droplet"]["metadataIdentitySha256"],
        "stateSha256": target["stateSha256"],
        "addressSetSha256": target["addressSetSha256"],
    }
    baseline = {
        "format": "lowerduckpond-m3-12-canary-guest-baseline-v1",
        "guest": {"hostIdentity": identity},
        "predecessorHeadSha256": CANARY_PREDECESSOR_HEAD,
        "predecessorSha256": tx["predecessorSha256"],
        "namespaceSha256": platform["namespaceSha256"],
        "enrollmentMachineSha256": proof("machine file bytes"),
    }
    target["inventorySha256"] = digest(inventory)
    target["transport"]["identitySha256"] = identity["hostKeySha256"]
    target["enrollmentSha256"] = digest(
        {
            "format": "lowerduckpond-m3-12-production-enrollment-v1",
            "machineSha256": baseline["enrollmentMachineSha256"],
            "inventorySha256": target["inventorySha256"],
            "leaseDomainSha256": tx["leaseDomainSha256"],
        }
    )
    tx["binding"]["targetSha256"] = digest(target)
    decision["binding"] = tx["binding"]
    tx["authorizationSha256"] = digest(decision)
    records = OriginalRecords(
        *(encode(x) for x in (tx, target, admission["candidate"], platform, decision))
    )
    expected = digest(tx) if fault != "wrong-review" else proof("different review")
    if fault == "wrong-inventory":
        inventory["stateSha256"] = proof("other state")
    if fault == "machine":
        baseline["enrollmentMachineSha256"] = proof("other machine")
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    owner = os.geteuid()
    with DurableDirectory.open(out, expected_owner=owner, expected_directory_mode=0o700) as d:
        journal = SuccessorJournal(d, owner)
        if fault == "conflict":
            journal.immutable("target.json", b"conflict")
        before = sorted(p.name for p in out.iterdir())

        def publish() -> None:
            records.publish(
                journal,
                reviewed_transaction_sha256=expected,
                observe_baseline=lambda: baseline,
                inventory=inventory,
            )

        if fault == "none":
            publish()
            assert journal.snapshot().history.transaction_sha256 == expected
            # Existing exact files are reused, rather than replaced.
            record = out / "target.json"
            inode = record.stat().st_ino
            publish()
            assert record.stat().st_ino == inode
        elif fault == "concurrent":
            assert_enrollment_lock_blocks(d, publish)
            assert sorted(p.name for p in out.iterdir()) == before
            publish()
            assert journal.snapshot().history.transaction_sha256 == expected
        else:
            with pytest.raises(ValidationError, match="canary-enrollment"):
                publish()
            assert sorted(p.name for p in out.iterdir()) == before


@pytest.mark.parametrize("fault", ["none", "wrong-lease", "other-review", "future", "conflict"])
def test_invocation_pins_exact_lease_and_preflight(tmp_path: Path, fault: str) -> None:
    _, root, admission, _, _ = canary(tmp_path)
    target = admission["target"]
    lease = proof("live lease")
    observed = {
        "format": "lowerduckpond-m3-12-first-canary-live-preflight-v1",
        "binding": admission["binding"],
        "invocationId": admission["invocationId"],
        "leaseSha256": lease if fault != "wrong-lease" else proof("changed lease"),
        "targetInventorySha256": target["inventorySha256"],
    }
    receipt = preflight_receipt(
        admission, "live-preflight", 60, 62 if fault == "receipt-time" else 61, digest(observed)
    )
    proof_key = digest(observed) if fault != "other-review" else proof("other review")
    now = instant(fixture_time(62 if fault != "future" else 60))
    candidate = InvocationEvidence(encode(receipt), encode(observed))
    owner = os.geteuid()
    with DurableDirectory.open(root, expected_owner=owner, expected_directory_mode=0o700) as d:
        journal = SuccessorJournal(d, owner)
        name = invocation_name(lease)
        if fault == "conflict":
            journal.immutable(name, b"conflict")
        before = sorted(p.name for p in root.iterdir())
        if fault != "none":
            with pytest.raises(ValidationError, match="canary-invocation"):
                candidate.publish(
                    journal, lease_sha256=lease, reviewed_observation_sha256=proof_key, now=now
                )
            assert sorted(p.name for p in root.iterdir()) == before
        else:
            raw = candidate.publish(
                journal, lease_sha256=lease, reviewed_observation_sha256=proof_key, now=now
            )
            assert journal.read(name) == raw
            assert journal.read(f"evidence-{proof_key}.json") == encode(observed)
            assert journal.read(f"evidence-{digest(receipt)}.json") == encode(receipt)
            assert not (root / "invocation.json").exists()
            invocation, opened_receipt = read_bound_invocation(journal, lease, now)
            assert encode(invocation) == raw
            assert opened_receipt == receipt
            with pytest.raises(FileNotFoundError):
                read_bound_invocation(journal, proof("other live lease"), now)
            assert (
                candidate.publish(
                    journal, lease_sha256=lease, reviewed_observation_sha256=proof_key, now=now
                )
                == raw
            )


@pytest.mark.parametrize("fault", ["partial", "wrong-target", "revoked", "complete"])
def test_owner_requires_committed_matching_enrollment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    _, root, admission, _, _ = canary(tmp_path)
    monkeypatch.setattr(native, "ROOT", root)
    checked = []
    monkeypatch.setattr(native, "read_enrollment", lambda journal, target: checked.append(target))
    if fault == "partial":
        (root / "transaction.json").unlink()
    if fault == "wrong-target":
        original = admission["target"]
        other = {**original, "inventorySha256": proof("other inventory")}
        target_file = root / "target.json"
        target_file.write_bytes(encode(other))
        target_file.chmod(0o600)
    if fault == "revoked":
        (root / "revoked").touch()
    owner = os.geteuid()
    with DurableDirectory.open(root, expected_owner=owner, expected_directory_mode=0o700) as d:
        journal = SuccessorJournal(d, owner)
        if fault == "complete":
            native.require_owner_enrollment(journal)
            assert checked == [admission["target"]]
        elif fault == "partial":
            with pytest.raises(FileNotFoundError):
                native.require_owner_enrollment(journal)
        else:
            with pytest.raises(ValidationError, match="owner-enrollment-changed"):
                native.require_owner_enrollment(journal)
        if fault != "complete":
            assert not checked


@pytest.mark.parametrize("fault", ["none", "symlink", "mode", "noncanonical"])
def test_reviewed_packet_checks_protected_members(tmp_path: Path, fault: str) -> None:
    packet = tmp_path / "packet"
    packet.mkdir(mode=0o700)
    members = ("transaction", "target", "candidate", "platform", "decision", "inventory")
    for member in members:
        path = packet / f"{member}.json"
        path.write_bytes(encode({"member": member}))
        path.chmod(0o600)
    inventory = packet / "inventory.json"
    if fault == "symlink":
        inventory.unlink()
        inventory.symlink_to(packet / "target.json")
    if fault == "mode":
        inventory.chmod(0o644)
    if fault == "noncanonical":
        inventory.write_bytes(b'{"member": "inventory"}')
    if fault == "none":
        records, found = load_reviewed_packet(packet, owner=os.geteuid())
        assert records.transaction == encode({"member": "transaction"})
        assert found == {"member": "inventory"}
    else:
        with pytest.raises(ValidationError if fault == "noncanonical" else StatePathError):
            load_reviewed_packet(packet, owner=os.geteuid())


@pytest.mark.parametrize(
    "fault", ["none", "inactive-lease", "revoked-after-observation", "history-already-started"]
)
def test_first_guest_action_only_observes_under_the_current_lease(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    _, root, admission, authority, _ = canary(tmp_path)
    monkeypatch.setattr(native, "ROOT", root)
    token = "a" * 64
    calls: list[str] = []

    def check_lease(_path: Path, *, owner: int, token: str) -> None:
        assert token == "a" * 64 and owner == 0
        calls.append("lease")
        if fault == "inactive-lease":
            raise ValueError("stale-lease")

    def observe(identity: dict[str, str], **exact: str) -> dict[str, str]:
        calls.append("observe")
        assert identity == admission["decision"]["hostIdentity"]
        assert exact["candidate_artifact_sha256"] == admission["candidate"]["hostAgentSha256"]
        if fault == "revoked-after-observation":
            (root / "revoked").touch()
        return {"bootSha256": proof("observed boot")}

    monkeypatch.setattr(lease, "require_action", check_lease)
    monkeypatch.setattr(baseline, "observe_initial_preflight_guest", observe)
    monkeypatch.setattr(
        native, "read_enrollment", lambda *_: {"machineSha256": proof("enrolled machine")}
    )
    owner = os.geteuid()
    with DurableDirectory.open(root, expected_owner=owner, expected_directory_mode=0o700) as d:
        journal = SuccessorJournal(d, owner)
        if fault == "history-already-started":
            config = digest(
                stage_configuration("dark-staging", admission["candidate"]["hostAgentSha256"])
            )
            staged = Reconciliation(proof("before"), "not-applied", True, True, config)
            journal.advance("started", authority, staged)
        before = sorted(p.name for p in root.iterdir())
        if fault == "none":
            result = native.canary_initial_guest_readback(journal, token)
            assert result["leaseSha256"] == sha256(token.encode()).hexdigest()
            assert result["targetInventorySha256"] == admission["target"]["inventorySha256"]
            assert result["guest"]["bootSha256"] == proof("observed boot")
            assert instant(result["startedAt"]) <= instant(result["finishedAt"])
        else:
            with pytest.raises(
                ValueError,
                match=r"stale-lease|native-successor-revoked|initial-preflight-not-available",
            ):
                native.canary_initial_guest_readback(journal, token)
    assert calls == (
        ["lease"]
        if fault in {"inactive-lease", "history-already-started"}
        else ["lease", "observe", "lease"]
    )
    assert sorted(p.name for p in root.iterdir() if p.name != "revoked") == before


@pytest.mark.parametrize("fault", ["none", "receipt", "observation", "symlink"])
def test_reviewed_invocation_packet_pins_both_members(tmp_path: Path, fault: str) -> None:
    _, _, admission, _, _ = canary(tmp_path)
    observed = encode({"fixture": "operator observation"})
    receipt = encode(
        preflight_receipt(admission, "live-preflight", 60, 61, sha256(observed).hexdigest())
    )
    directory = tmp_path / "reviewed"
    directory.mkdir(mode=0o700)
    receipt_file, observation_file = directory / "receipt.json", directory / "observation.json"
    receipt_file.write_bytes(receipt if fault != "receipt" else b"altered")
    receipt_file.chmod(0o600)
    observation_file.write_bytes(observed if fault != "observation" else b"altered")
    observation_file.chmod(0o600)
    if fault == "symlink":
        other = directory / "other.json"
        observation_file.rename(other)
        observation_file.symlink_to(other)
    expected = sha256(receipt).hexdigest()
    if fault == "none":
        assert load_reviewed_invocation(
            directory, owner=os.geteuid(), reviewed_receipt_sha256=expected
        ) == InvocationEvidence(receipt, observed)
    else:
        with pytest.raises(StatePathError if fault == "symlink" else ValidationError):
            load_reviewed_invocation(
                directory, owner=os.geteuid(), reviewed_receipt_sha256=expected
            )


@pytest.mark.parametrize(
    "fault", ["none", "boot", "repository", "candidate", "chronology", "receipt-time"]
)
def test_publish_initial_invocation_rechecks_live_guest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    _, root, admission, _, _ = canary(tmp_path)
    monkeypatch.setattr(native, "ROOT", root)
    monkeypatch.setattr(lease, "require_action", lambda *_args, **_kwargs: None)
    token = "b" * 64
    key = sha256(token.encode()).hexdigest()
    target = admission["target"]
    guest = {
        "format": "lowerduckpond-m3-12-first-canary-initial-guest-preflight-v1",
        "baselineSha256": proof("baseline"),
        "bootSha256": proof("boot"),
        "candidateArtifactSha256": admission["candidate"]["hostAgentSha256"],
        "repositoryBinding": proof("repository"),
        "capacity": [{"available_bytes": 100}],
    }
    readback = {
        "format": "lowerduckpond-m3-12-first-canary-leased-guest-readback-v1",
        "transactionSha256": sha256((root / "transaction.json").read_bytes()).hexdigest(),
        "leaseSha256": key,
        "binding": admission["binding"],
        "targetInventorySha256": target["inventorySha256"],
        "guest": guest,
        "startedAt": fixture_time(60).replace("Z", ".000100+00:00"),
        "finishedAt": fixture_time(64 if fault == "chronology" else 61).replace(
            "Z", ".000900+00:00"
        ),
    }
    current = {
        **guest,
        "capacity": [{"available_bytes": 99}],
        **{
            name: proof("changed")
            for name, mode in (
                ("bootSha256", "boot"),
                ("repositoryBinding", "repository"),
                ("candidateArtifactSha256", "candidate"),
            )
            if mode == fault
        },
    }
    monkeypatch.setattr(
        native,
        "canary_initial_guest_readback",
        lambda *_: {**readback, "guest": current, "startedAt": fixture_time(63)},
    )
    observed = {
        "format": "lowerduckpond-m3-12-first-canary-live-preflight-v1",
        "binding": admission["binding"],
        "invocationId": admission["invocationId"],
        "leaseSha256": key,
        "targetInventorySha256": target["inventorySha256"],
        "guestReadback": readback,
    }
    receipt = preflight_receipt(
        admission, "live-preflight", 60, 62 if fault == "receipt-time" else 61, digest(observed)
    )
    packet = root / f"reviewed-invocation-{key}"
    packet.mkdir(mode=0o700)
    for name, document in (("receipt.json", receipt), ("observation.json", observed)):
        (packet / name).write_bytes(encode(document))
        (packet / name).chmod(0o600)
    owner = os.geteuid()
    before = sorted(p.name for p in root.iterdir())
    with DurableDirectory.open(root, expected_owner=owner, expected_directory_mode=0o700) as d:
        journal = SuccessorJournal(d, owner)
        if fault == "none":
            published = native.publish_initial_invocation(journal, token, digest(receipt))
            assert journal.read(invocation_name(key)) == encode(published)
        else:
            with pytest.raises(ValidationError, match="invocation-guest-changed"):
                native.publish_initial_invocation(journal, token, digest(receipt))
            assert sorted(p.name for p in root.iterdir()) == before


@pytest.mark.parametrize("fault", ["none", "policy", "lease", "boot", "capacity", "time"])
def test_operator_packet_pins_actual_policy_and_leased_measurements(
    tmp_path: Path, fault: str
) -> None:
    from scripts.m3_12_canary_read_scope import PREDECESSOR_ARTIFACT  # noqa: PLC0415

    _, root, admission, _, _ = canary(tmp_path)
    tx = decode((root / "transaction.json").read_bytes(), "transaction")
    target, platform, decision = (admission[x] for x in ("target", "platform", "decision"))
    identity = decision["hostIdentity"]
    scope = {
        "format": "lowerduckpond-m3-12-canary-inventory-observation-v1",
        "hostIdentity": identity,
        "providerIdentitySha256": target["droplet"]["providerIdentitySha256"],
        "metadataIdentitySha256": target["droplet"]["metadataIdentitySha256"],
        "stateSha256": target["stateSha256"],
        "addressSetSha256": target["addressSetSha256"],
    }
    baseline = {
        "format": "lowerduckpond-m3-12-canary-guest-baseline-v1",
        "guest": {
            "hostIdentity": identity,
            "bootSha256": proof("current boot"),
            "state": {
                "artifactSha256": PREDECESSOR_ARTIFACT,
                "publication": "dark",
                "launchPresent": False,
            },
        },
        "predecessorHeadSha256": CANARY_PREDECESSOR_HEAD,
        "predecessorSha256": tx["predecessorSha256"],
        "namespaceSha256": platform["namespaceSha256"],
        "enrollmentMachineSha256": proof("actual enrolled machine"),
        "repositoryBinding": proof("read repository"),
    }
    target["inventorySha256"] = digest(scope)
    target["transport"]["identitySha256"] = identity["hostKeySha256"]
    target["enrollmentSha256"] = digest(
        {
            "format": "lowerduckpond-m3-12-production-enrollment-v1",
            "machineSha256": baseline["enrollmentMachineSha256"],
            "inventorySha256": digest(scope),
            "leaseDomainSha256": tx["leaseDomainSha256"],
        }
    )
    tx["binding"]["targetSha256"] = digest(target)
    tx["createdAt"] = fixture_time(20)
    decision["binding"] = tx["binding"]
    tx["authorizationSha256"] = digest(decision)
    policy = {
        "format": "lowerduckpond-m3-12-canary-policy-readback-v1",
        "scopeSha256": digest(scope) if fault != "policy" else proof("wrong scope"),
        "providerFirewallSha256": proof("verified cloud firewall"),
        "observedAt": fixture_time(19).replace("Z", ".041000+00:00"),
        "backupPolicy": {
            "format": "lowerduckpond-m3-12-canary-backup-policy-observation-v1",
            "observedAt": fixture_time(18).replace("Z", ".025000+00:00"),
            "bucket": operator.BACKUP,
            "region": "nyc3",
            "checks": ["private-owner-acl", "no-bucket-policy", "reviewed-lifecycle", "versioning"],
            "reviewedLifecycleSha256": digest(operator.REVIEWED_RULE),
        },
    }
    lease = proof("lease")
    readback = {
        "format": "lowerduckpond-m3-12-first-canary-leased-guest-readback-v1",
        "binding": tx["binding"],
        "transactionSha256": digest(tx),
        "leaseSha256": proof("wrong lease") if fault == "lease" else lease,
        "targetInventorySha256": digest(scope),
        "startedAt": fixture_time(19 if fault == "time" else 21).replace("Z", ".020000+00:00"),
        "finishedAt": fixture_time(22).replace("Z", ".080000+00:00"),
        "guest": {
            "format": "lowerduckpond-m3-12-first-canary-initial-guest-preflight-v1",
            "bootSha256": proof("wrong boot")
            if fault == "boot"
            else baseline["guest"]["bootSha256"],
            "baselineSha256": digest(baseline),
            "baseline": baseline,
            "candidateArtifactSha256": admission["candidate"]["hostAgentSha256"],
            "repositoryBinding": baseline["repositoryBinding"],
            "capacity": [
                {
                    "path": str(path),
                    "available_bytes": 0 if fault == "capacity" else operator.MINIMUM_BYTES,
                    "available_inodes": operator.MINIMUM_INODES,
                }
                for path in operator.CAPACITY_PATHS
            ],
        },
    }
    records = OriginalRecords(
        *(encode(x) for x in (tx, target, admission["candidate"], platform, decision))
    )

    def prepare() -> InvocationEvidence:
        return operator.prepare_invocation(
            records,
            scope=scope,
            policy=policy,
            readback=readback,
            transaction_sha256=digest(tx),
            lease_sha256=lease,
            now=instant(fixture_time(24)),
        )

    if fault == "none":
        packet = prepare()
        receipt = decode(packet.receipt, "receipt")
        observation = json.loads(packet.observation)
        assert receipt["oldestSupportingAt"] == fixture_time(18)
        assert receipt["startedAt"] == fixture_time(21)
        assert receipt["finishedAt"] == fixture_time(22)
        assert receipt["observationSha256"] == digest(observation)
        assert observation["policySha256"] == digest(policy)
        assert observation["guestReadback"] == readback

        assert_local_operator_files(tmp_path, records, scope, policy, readback, lease_sha256=lease)
    else:
        with pytest.raises(ValidationError, match="canary-operator"):
            prepare()


def assert_local_operator_files(  # noqa: PLR0913 - independent files and lease pin
    tmp_path: Path,
    records: OriginalRecords,
    scope: Document,
    policy: Document,
    readback: Document,
    *,
    lease_sha256: str,
) -> None:
    local = tmp_path / "local-operator"
    local.mkdir(mode=0o700)
    original = local / "original"
    original.mkdir(mode=0o700)
    for path, raw in {
        original / "transaction.json": records.transaction,
        original / "target.json": records.target,
        original / "candidate.json": records.candidate,
        original / "platform.json": records.platform,
        original / "decision.json": records.decision,
        original / "inventory.json": encode(scope),
        local / "policy.json": encode(policy),
        local / "readback.json": encode(readback),
    }.items():
        path.write_bytes(raw)
        path.chmod(0o600)

    output = local / "invocation"

    def prepare_local(readback_path: Path) -> str:
        return operator.prepare_files(
            original,
            local / "policy.json",
            readback_path,
            output,
            transaction_sha256=sha256(records.transaction).hexdigest(),
            lease_sha256=lease_sha256,
            now=instant(fixture_time(24)),
        )

    link = local / "symlink.json"
    link.symlink_to(local / "readback.json")
    with pytest.raises(StatePathError):
        prepare_local(link)
    assert not output.exists()
    receipt_digest = prepare_local(local / "readback.json")
    verified = load_reviewed_invocation(
        output, owner=os.geteuid(), reviewed_receipt_sha256=receipt_digest
    )
    assert json.loads(verified.observation)["guestReadback"] == readback
    with pytest.raises(FileExistsError):
        prepare_local(local / "readback.json")
    assert (output / "receipt.json").read_bytes() == verified.receipt
