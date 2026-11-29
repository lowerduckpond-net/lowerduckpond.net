"""Build an operator review packet from the exact enrollment and actual readbacks."""

from __future__ import annotations

import re
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import uuid7

from scripts.m3_11_production_probe import CAPACITY_PATHS, MINIMUM_BYTES, MINIMUM_INODES
from scripts.m3_12_canary_backup_policy import REVIEWED_RULE
from scripts.m3_12_canary_enrollment import InvocationEvidence
from scripts.m3_12_canary_read_scope import BACKUP, PREDECESSOR_ARTIFACT
from scripts.m3_12_contracts import CANARY_TRANSACTION, decode, digest, encode, instant, require

if TYPE_CHECKING:
    from scripts.m3_12_canary_enrollment import OriginalRecords
    from scripts.m3_12_contracts import Document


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
        and baseline["guest"]["state"]["artifactSha256"] == PREDECESSOR_ARTIFACT
        and baseline["guest"]["state"]["publication"] == "dark"
        and baseline["guest"]["state"]["launchPresent"] is False,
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
        "startedAt": readback["startedAt"],
        "finishedAt": readback["finishedAt"],
        "oldestSupportingAt": policy["backupPolicy"]["observedAt"],
        "observationSha256": digest(observation),
        "outcome": "passed",
    }
    raw = encode(receipt)
    decode(raw, "receipt")
    return InvocationEvidence(raw, encode(observation))
