"""Build an operator review packet from the exact enrollment and actual readbacks."""

from __future__ import annotations

import argparse
import os
import re
import sys
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid7

from lowerduckpond_static_contracts import decode_json_object
from lowerduckpond_static_host_agent.durable import DurableDirectory

from scripts.m3_11_production_probe import CAPACITY_PATHS, MINIMUM_BYTES, MINIMUM_INODES
from scripts.m3_12_canary_backup_policy import REVIEWED_RULE
from scripts.m3_12_canary_enrollment import InvocationEvidence, load_reviewed_packet
from scripts.m3_12_canary_read_scope import BACKUP, PREDECESSOR_ARTIFACT
from scripts.m3_12_contracts import (
    CANARY_TRANSACTION,
    MAX_RECORD_BYTES,
    Document,
    ValidationError,
    decode,
    digest,
    encode,
    instant,
    receipt_time,
    require,
)

if TYPE_CHECKING:
    from scripts.m3_12_canary_enrollment import OriginalRecords


def _selected_artifact(readback: Document, artifact: str, lease_sha256: str) -> str:
    if "selectedCandidate" in readback:
        selection = readback["selectedCandidate"]
        recovery = readback.get("darkRecovery")
        require(
            "pendingEffect" not in readback
            and isinstance(recovery, dict)
            and recovery.get("processDrained") is True
            and isinstance(selection, dict)
            and set(selection) == {"artifactSha256", "activeCustodySeconds"}
            and selection["artifactSha256"] == artifact
            and type(selection["activeCustodySeconds"]) is int
            and selection["activeCustodySeconds"] > 0,
            "canary-operator-selected-candidate-invalid",
        )
        return artifact
    if "pendingEffect" not in readback:
        return PREDECESSOR_ARTIFACT
    effect = readback["pendingEffect"]
    hashes = {
        "headSha256",
        "startLeaseSha256",
        "configurationSha256",
        "backupReceiptSha256",
    }
    require(isinstance(effect, dict), "canary-operator-pending-effect-invalid")
    phase = effect.get("phase")
    optional = set()
    if phase == "durable-launch":
        hashes |= {"admissionSha256", "intentSha256"}
        if effect.get("launchReceiptSha256") is None:
            hashes.add("rollbackPinSha256")
            optional = {"launchReceiptSha256", "launchRecordSha256"}
            require(
                effect.get("launchRecordSha256") is None
                or (
                    isinstance(effect["launchRecordSha256"], str)
                    and re.fullmatch(r"[0-9a-f]{64}", effect["launchRecordSha256"]) is not None
                ),
                "canary-operator-pending-effect-invalid",
            )
        else:
            hashes.add("launchReceiptSha256")
    elif phase == "activation-preparation":
        hashes.add("activationProofSha256")
    else:
        hashes.add("backupObservationSha256")
    require(
        set(effect) == hashes | optional | {"phase", "startInvocationId"}
        and phase in {"final-backup-verification", "durable-launch", "activation-preparation"}
        and all(
            isinstance(effect[key], str) and re.fullmatch(r"[0-9a-f]{64}", effect[key]) is not None
            for key in hashes
        )
        and isinstance(effect["startInvocationId"], str)
        and re.fullmatch(
            r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", effect["startInvocationId"]
        )
        is not None
        and effect["startLeaseSha256"] != lease_sha256,
        "canary-operator-pending-effect-invalid",
    )
    return artifact


def check_live_policy(scope: Document, policy: Document) -> None:
    require(
        policy.get("format") == "lowerduckpond-m3-12-canary-policy-readback-v1"
        and policy.get("scopeSha256") == digest(scope)
        and isinstance(policy.get("providerFirewallSha256"), str)
        and bool(re.fullmatch(r"[0-9a-f]{64}", policy["providerFirewallSha256"])),
        "canary-operator-policy-scope-changed",
    )
    backup = policy["backupPolicy"]
    require(
        backup["format"] == "lowerduckpond-m3-12-canary-backup-policy-observation-v1"
        and backup["bucket"] == BACKUP
        and backup["region"] == "nyc3"
        and backup["checks"]
        == ["private-owner-acl", "no-bucket-policy", "reviewed-lifecycle", "versioning"]
        and backup["reviewedLifecycleSha256"] == digest(REVIEWED_RULE)
        and instant(backup["observedAt"]) <= instant(policy["observedAt"]),
        "canary-operator-backup-policy-changed",
    )


def prepare_invocation(  # noqa: PLR0913 - inputs are independent evidence, not caller approvals
    records: OriginalRecords,
    *,
    scope: Document,
    policy: Document,
    readback: Document,
    transaction_sha256: str,
    lease_sha256: str,
    now: datetime,
) -> InvocationEvidence:
    """Compile exact evidence for review only; no installed receipt is written here."""
    tx = decode(records.transaction, "transaction")
    target = decode(records.target, "target")
    candidate = decode(records.candidate, "candidate")
    guest = readback["guest"]
    baseline = guest["baseline"]
    records.prepare(
        reviewed_transaction_sha256=transaction_sha256, baseline=baseline, inventory=scope
    )
    check_live_policy(scope, policy)
    first, last = instant(readback["startedAt"]), instant(readback["finishedAt"])
    require(
        tx["transactionId"] == CANARY_TRANSACTION
        and readback.get("format") == "lowerduckpond-m3-12-first-canary-leased-guest-readback-v1"
        and readback["transactionSha256"] == transaction_sha256
        and readback["binding"] == tx["binding"]
        and readback["leaseSha256"] == lease_sha256
        and re.fullmatch(r"[0-9a-f]{64}", lease_sha256) is not None
        and readback["targetInventorySha256"] == target["inventorySha256"]
        and instant(tx["createdAt"]) <= first <= last <= now
        and instant(policy["observedAt"]) <= first,
        "canary-operator-leased-guest-changed",
    )
    require(
        guest.get("format") == "lowerduckpond-m3-12-first-canary-initial-guest-preflight-v1"
        and guest["baselineSha256"] == digest(baseline)
        and guest["bootSha256"] == baseline["guest"]["bootSha256"]
        and guest["repositoryBinding"] == baseline["repositoryBinding"]
        and guest["candidateArtifactSha256"] == candidate["hostAgentSha256"]
        and baseline["guest"]["state"]["artifactSha256"]
        == _selected_artifact(readback, candidate["hostAgentSha256"], lease_sha256)
        and baseline["guest"]["state"]["publication"] == "dark"
        and baseline["guest"]["state"]["launchPresent"]
        is (
            readback.get("pendingEffect", {}).get("launchReceiptSha256") is not None
            or readback.get("pendingEffect", {}).get("launchRecordSha256") is not None
        ),
        "canary-operator-guest-baseline-changed",
    )
    capacity = guest["capacity"]
    require(
        [entry["path"] for entry in capacity] == [str(path) for path in CAPACITY_PATHS]
        and all(
            type(entry.get("available_bytes")) is int
            and entry["available_bytes"] >= MINIMUM_BYTES
            and type(entry.get("available_inodes")) is int
            and entry["available_inodes"] >= MINIMUM_INODES
            for entry in capacity
        ),
        "canary-operator-guest-capacity-missing",
    )
    invocation = str(uuid7())
    observation = {
        "format": "lowerduckpond-m3-12-first-canary-live-preflight-v1",
        "binding": tx["binding"],
        "invocationId": invocation,
        "leaseSha256": lease_sha256,
        "targetInventorySha256": target["inventorySha256"],
        "policySha256": digest(policy),
        "guestReadback": readback,
    }
    receipt = {
        "format": "lowerduckpond-m3-12-receipt-v1",
        "binding": tx["binding"],
        "invocationId": invocation,
        "kind": "live-preflight",
        "startedAt": receipt_time(first),
        "finishedAt": receipt_time(last),
        "oldestSupportingAt": receipt_time(instant(policy["backupPolicy"]["observedAt"])),
        "observationSha256": digest(observation),
        "outcome": "passed",
    }
    raw = encode(receipt)
    decode(raw, "receipt")
    return InvocationEvidence(raw, encode(observation))


def _read_canonical(path: Path, owner: int) -> Document:
    with DurableDirectory.open(
        path.parent, expected_owner=owner, expected_directory_mode=0o700
    ) as directory:
        raw = directory.read_regular(
            (path.name,), expected_owner=owner, expected_mode=0o600, maximum_bytes=MAX_RECORD_BYTES
        )
    document = decode_json_object(raw, maximum_bytes=MAX_RECORD_BYTES)
    require(raw == encode(document), "canary-operator-input-not-canonical")
    return document


def prepare_files(  # noqa: PLR0913 - independent operator inputs
    original: Path,
    policy: Path,
    readback: Path,
    output: Path,
    *,
    transaction_sha256: str,
    lease_sha256: str,
    now: datetime,
) -> str:
    """Write a new local review packet, never the protected guest journal."""
    owner = os.geteuid()
    records, scope = load_reviewed_packet(original, owner=owner)
    evidence = prepare_invocation(
        records,
        scope=scope,
        policy=_read_canonical(policy, owner),
        readback=_read_canonical(readback, owner),
        transaction_sha256=transaction_sha256,
        lease_sha256=lease_sha256,
        now=now,
    )
    # Resolve the parent once via its verified descriptor. A fresh directory
    # gives the two immutable files a commit point, with receipt written last.
    with DurableDirectory.open(
        output.parent, expected_owner=owner, expected_directory_mode=0o700
    ) as parent:
        fd = parent.duplicate_descriptor()
        try:
            os.mkdir(output.name, mode=0o700, dir_fd=fd)
            with parent.open_descendant((output.name,)) as packet:
                packet.create_immutable(("observation.json",), evidence.observation)
                packet.create_immutable(("receipt.json",), evidence.receipt)
            os.fsync(fd)
        finally:
            os.close(fd)
    return sha256(evidence.receipt).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--original", required=True, type=Path, help="reviewed original packet directory"
    )
    parser.add_argument("--policy", required=True, type=Path, help="verified live policy readback")
    parser.add_argument("--readback", required=True, type=Path, help="native leased guest readback")
    parser.add_argument(
        "--output", required=True, type=Path, help="new 0700 local packet directory"
    )
    parser.add_argument("--transaction-sha256", required=True)
    parser.add_argument("--lease-sha256", required=True)
    args = parser.parse_args()
    try:
        reviewed_digest = prepare_files(
            args.original,
            args.policy,
            args.readback,
            args.output,
            transaction_sha256=args.transaction_sha256,
            lease_sha256=args.lease_sha256,
            now=datetime.now(UTC),
        )
    except (OSError, RuntimeError, ValueError, TypeError, KeyError) as error:
        label = str(error) if isinstance(error, ValidationError) else ""
        if not re.fullmatch(r"canary-(?:enrollment|operator)-[a-z-]{1,80}", label):
            label = "canary-operator-invocation-packet-refused"
        print(label, file=sys.stderr)
        return 2
    print(reviewed_digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
