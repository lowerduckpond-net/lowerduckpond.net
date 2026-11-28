"""Validate the original protected record set, separate from any live invocation."""

from __future__ import annotations

import fcntl
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from lowerduckpond_static_contracts import decode_json_object
from lowerduckpond_static_host_agent.durable import DurableDirectory

from scripts.m3_12_contracts import (
    CANARY_PREDECESSOR_HEAD,
    CANARY_TRANSACTION,
    MAX_RECORD_BYTES,
    Document,
    decode,
    digest,
    encode,
    instant,
    require,
    require_canary_binding,
)
from scripts.m3_12_successor_journal import SuccessorJournal


@dataclass(frozen=True)
class OriginalRecords:
    transaction: bytes
    target: bytes
    candidate: bytes
    platform: bytes
    decision: bytes

    def prepare(
        self, *, reviewed_transaction_sha256: str, baseline: Document, inventory: Document
    ) -> dict[str, bytes]:
        """Reopen reviewed bytes against independent live readings, without writing."""
        tx = decode(self.transaction, "transaction")
        target = decode(self.target, "target")
        candidate = decode(self.candidate, "candidate")
        platform = decode(self.platform, "platform")
        decision = decode(self.decision, "first-canary-decision")
        binding = tx["binding"]
        require(
            sha256(self.transaction).hexdigest() == reviewed_transaction_sha256
            and tx["transactionId"] == CANARY_TRANSACTION
            and binding["targetSha256"] == digest(target)
            and binding["candidateSha256"] == digest(candidate)
            and binding["platformSha256"] == digest(platform)
            and tx["authorizationSha256"] == digest(decision)
            and tx["predecessorSha256"] == target["predecessorSha256"]
            and tx["originalProposalSha256"] == target["successorProposalSha256"]
            and tx["leaseDomainSha256"] == target["leaseDomainSha256"],
            "canary-enrollment-review-changed",
        )
        require_canary_binding(decision, target, binding)
        identity = inventory["hostIdentity"]
        require(
            baseline["format"] == "lowerduckpond-m3-12-canary-guest-baseline-v1"
            and inventory["format"] == "lowerduckpond-m3-12-canary-inventory-observation-v1"
            and baseline["predecessorHeadSha256"] == CANARY_PREDECESSOR_HEAD
            and baseline["predecessorSha256"] == tx["predecessorSha256"]
            and baseline["namespaceSha256"] == platform["namespaceSha256"]
            and baseline["guest"]["hostIdentity"] == identity == decision["hostIdentity"]
            and target["transport"]["identitySha256"] == identity["hostKeySha256"]
            and target["inventorySha256"] == digest(inventory)
            and target["droplet"]["providerIdentitySha256"] == inventory["providerIdentitySha256"]
            and target["droplet"]["metadataIdentitySha256"] == inventory["metadataIdentitySha256"]
            and target["stateSha256"] == inventory["stateSha256"]
            and target["addressSetSha256"] == inventory["addressSetSha256"],
            "canary-enrollment-observation-changed",
        )
        machine = baseline["enrollmentMachineSha256"]
        require(
            isinstance(machine, str) and re.fullmatch(r"[0-9a-f]{64}", machine) is not None,
            "canary-enrollment-machine-invalid",
        )
        enrollment = {
            "format": "lowerduckpond-m3-12-production-enrollment-v1",
            "machineSha256": machine,
            "inventorySha256": target["inventorySha256"],
            "leaseDomainSha256": tx["leaseDomainSha256"],
        }
        require(
            digest(enrollment) == target["enrollmentSha256"], "canary-enrollment-machine-changed"
        )
        return {
            "candidate.json": self.candidate,
            "platform.json": self.platform,
            "enrollment.json": encode(enrollment),
            f"evidence-{tx['authorizationSha256']}.json": self.decision,
            "target.json": self.target,
            "transaction.json": self.transaction,
        }

    def publish(
        self,
        journal: SuccessorJournal,
        *,
        reviewed_transaction_sha256: str,
        observe_baseline: Callable[[], Document],
        inventory: Document,
    ) -> None:
        """Serialize enrollment and reobserve the guest before pinning the original."""
        descriptor = journal.root.duplicate_descriptor()
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                require(False, "canary-enrollment-busy")
            planned = self.prepare(
                reviewed_transaction_sha256=reviewed_transaction_sha256,
                baseline=observe_baseline(),
                inventory=inventory,
            )
            # Detect a conflicting set before adding any missing record.
            for name, raw in planned.items():
                try:
                    existing = journal.read(name)
                except FileNotFoundError:
                    continue
                require(existing == raw, "canary-enrollment-original-conflict")
            # The transaction is the commit record and is always pinned last.
            for name, raw in planned.items():
                journal.immutable(name, raw)
        finally:
            os.close(descriptor)


def load_reviewed_packet(path: Path, *, owner: int) -> tuple[OriginalRecords, Document]:
    """Read only fixed, protected package members; the reviewed hash is still required."""
    with DurableDirectory.open(path, expected_owner=owner, expected_directory_mode=0o700) as packet:

        def read(member: str) -> bytes:
            return packet.read_regular(
                (member,),
                expected_owner=owner,
                expected_mode=0o600,
                maximum_bytes=MAX_RECORD_BYTES,
            )

        records = OriginalRecords(
            read("transaction.json"),
            read("target.json"),
            read("candidate.json"),
            read("platform.json"),
            read("decision.json"),
        )
        raw = read("inventory.json")
        inventory = decode_json_object(raw, maximum_bytes=MAX_RECORD_BYTES)
        require(raw == encode(inventory), "canary-enrollment-inventory-not-canonical")
    return records, inventory


def enroll_original(journal: SuccessorJournal, path: Path, expected: str) -> None:
    """Bind the protected review packet to a new on-host predecessor observation."""
    from scripts.m3_12_canary_baseline import observe  # noqa: PLC0415 - native guest only

    require(journal.owner == os.geteuid() == 0, "canary-enrollment-root-required")
    require(re.fullmatch(r"[0-9a-f]{64}", expected) is not None, "canary-enrollment-review-invalid")
    records, inventory = load_reviewed_packet(path, owner=journal.owner)
    require(sha256(records.transaction).hexdigest() == expected, "canary-enrollment-review-changed")
    decision = decode(records.decision, "first-canary-decision")
    require(
        decode(records.transaction, "transaction")["authorizationSha256"] == digest(decision),
        "canary-enrollment-review-changed",
    )
    records.publish(
        journal,
        reviewed_transaction_sha256=expected,
        observe_baseline=lambda: observe(decision["hostIdentity"]),
        inventory=inventory,
    )


def invocation_name(lease_sha256: str) -> str:
    require(
        re.fullmatch(r"[0-9a-f]{64}", lease_sha256) is not None,
        "canary-invocation-lease-invalid",
    )
    return f"invocation-{lease_sha256}.json"


@dataclass(frozen=True)
class InvocationEvidence:
    receipt: bytes
    observation: bytes

    def _checked(
        self,
        journal: SuccessorJournal,
        *,
        lease_sha256: str,
        reviewed_observation_sha256: str,
        now: datetime,
    ) -> tuple[Document, Document]:
        current = journal.snapshot()
        tx = decode(current.original, "transaction")
        target = decode(journal.read("target.json"), "target")
        prior = decode(self.receipt, "receipt")
        observed = decode_json_object(self.observation)
        observed_key = sha256(self.observation).hexdigest()
        invocation = {
            "format": "lowerduckpond-m3-12-first-canary-invocation-v1",
            "transactionSha256": current.history.transaction_sha256,
            "invocationId": prior["invocationId"],
            "leaseSha256": lease_sha256,
            "preflightSha256": sha256(self.receipt).hexdigest(),
        }
        require(
            tx["transactionId"] == CANARY_TRANSACTION
            and tx["binding"]["targetSha256"] == digest(target)
            and prior["kind"] == "live-preflight"
            and prior["binding"] == tx["binding"]
            and self.observation == encode(observed)
            and observed_key == reviewed_observation_sha256 == prior["observationSha256"]
            and observed["format"] == "lowerduckpond-m3-12-first-canary-live-preflight-v1"
            and observed["binding"] == tx["binding"]
            and observed["invocationId"] == prior["invocationId"]
            and observed["leaseSha256"] == lease_sha256
            and observed["targetInventorySha256"] == target["inventorySha256"],
            "canary-invocation-preflight-changed",
        )
        require(
            instant(tx["createdAt"])
            <= instant(prior["oldestSupportingAt"])
            <= instant(prior["startedAt"])
            <= instant(prior["finishedAt"])
            <= now
            and (
                not current.history.pending
                or current.phases[-1]["invocationId"] != prior["invocationId"]
                or instant(prior["finishedAt"]) <= current.history.recorded_at
            ),
            "canary-invocation-preflight-time",
        )
        return invocation, prior

    def publish(
        self,
        journal: SuccessorJournal,
        *,
        lease_sha256: str,
        reviewed_observation_sha256: str,
        now: datetime,
    ) -> bytes:
        """Pin already checked preflight under the caller's current action lock."""
        invocation, prior = self._checked(
            journal,
            lease_sha256=lease_sha256,
            reviewed_observation_sha256=reviewed_observation_sha256,
            now=now,
        )
        observed_key = prior["observationSha256"]
        name = invocation_name(lease_sha256)
        raw = encode(invocation)
        try:
            existing = journal.read(name)
        except FileNotFoundError:
            pass
        else:
            require(existing == raw, "canary-invocation-original-conflict")
        journal.immutable(f"evidence-{observed_key}.json", self.observation)
        journal.immutable(f"evidence-{invocation['preflightSha256']}.json", self.receipt)
        journal.immutable(name, raw)
        return raw


def load_reviewed_invocation(
    directory: Path, *, owner: int, reviewed_receipt_sha256: str
) -> InvocationEvidence:
    """Open the fixed operator packet after review of exact receipt bytes.

    The receipt pins the canonical observation transitively. This reader does
    not itself prove any of the external observations or authorize publication.
    """
    require(
        re.fullmatch(r"[0-9a-f]{64}", reviewed_receipt_sha256) is not None,
        "canary-invocation-review-invalid",
    )
    with DurableDirectory.open(
        directory, expected_owner=owner, expected_directory_mode=0o700
    ) as packet:
        receipt = packet.read_regular(
            ("receipt.json",),
            expected_owner=owner,
            expected_mode=0o600,
            maximum_bytes=MAX_RECORD_BYTES,
        )
        require(
            sha256(receipt).hexdigest() == reviewed_receipt_sha256,
            "canary-invocation-receipt-changed",
        )
        verified = decode(receipt, "receipt")
        require(verified["kind"] == "live-preflight", "canary-invocation-receipt-invalid")
        observed = packet.read_regular(
            ("observation.json",),
            expected_owner=owner,
            expected_mode=0o600,
            maximum_bytes=MAX_RECORD_BYTES,
        )
        require(
            sha256(observed).hexdigest() == verified["observationSha256"],
            "canary-invocation-observation-changed",
        )
    return InvocationEvidence(receipt, observed)


def read_bound_invocation(
    journal: SuccessorJournal, lease_sha256: str, now: datetime
) -> tuple[Document, Document]:
    """Reopen the observation and receipt under the caller's active lease."""
    raw = journal.read(invocation_name(lease_sha256))
    invocation = decode_json_object(raw)
    digest_key = invocation.get("preflightSha256")
    require(
        isinstance(digest_key, str) and re.fullmatch(r"[0-9a-f]{64}", digest_key) is not None,
        "canary-invocation-preflight-invalid",
    )
    receipt = journal.read(f"evidence-{digest_key}.json")
    require(sha256(receipt).hexdigest() == digest_key, "canary-invocation-receipt-changed")
    prior = decode(receipt, "receipt")
    observed = prior["observationSha256"]
    evidence = InvocationEvidence(receipt, journal.read(f"evidence-{observed}.json"))
    calculated, checked_receipt = evidence._checked(
        journal,
        lease_sha256=lease_sha256,
        reviewed_observation_sha256=observed,
        now=now,
    )
    require(raw == encode(calculated), "canary-invocation-original-changed")
    return calculated, checked_receipt
