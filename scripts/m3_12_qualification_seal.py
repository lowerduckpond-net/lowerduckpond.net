"""Package reviewed split-disposable originals using the existing v1 seal."""

from __future__ import annotations

import argparse
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from lowerduckpond_static_contracts import decode_request, decode_result

from scripts.m3_12_contracts import (
    DISPOSABLE,
    LIVE_EVIDENCE_AGE,
    Document,
    Evidence,
    ValidationError,
    _prerequisites,
    _receipt,
    decode,
    digest,
    encode,
    instant,
    receipt_time,
    require,
    validate_report,
)
from scripts.m3_12_diagnostic_store import Attempt, publish, read
from scripts.m3_12_droplet_journey import PAIRED_PHASES, committed_dispatches
from scripts.m3_12_droplet_scope import PAIRED_ALLOCATION, _host

DRILLS = frozenset({"fresh-reboot", "portable-import", "capacity-overlap"})
COMPLETION = ("functional", "accounting", "teardown")
INTERVAL_ENDPOINTS = 2


class Custody:
    """Read only content-addressed, canonical records from the protected attempt."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.records: dict[str, bytes] = {}

    def reopen(self, key: object) -> Document:
        if not isinstance(key, str) or re.fullmatch(r"[0-9a-f]{64}", key) is None:
            raise ValidationError("invalid-proof-key")
        record = read(self.directory, f"evidence-{key}.json")
        require(digest(record) == key, "qualification-original-changed")
        self.records[key] = encode(record)
        return record


def _paired_observations(
    attempt: Attempt, scope: Document, custody: Custody, launch_key: str
) -> dict[str, dict[str, Document]]:
    committed = committed_dispatches(attempt, scope)
    require(committed.keys() == {phase.name for phase in PAIRED_PHASES}, "paired-proof-incomplete")
    original: dict[str, dict[str, Document]] = {}
    for phase in PAIRED_PHASES:
        dispatch = committed[phase.name]
        assert dispatch.receipt is not None  # noqa: S101 - only committed dispatches
        original[phase.name] = {
            name: custody.reopen(key) for name, key in dispatch.receipt["evidence"].items()
        }
    require(digest(original["launch"]["launchReceipt"]) == launch_key, "paired-launch-changed")
    finish = original["restore-reboot"]
    response = finish["restoredResponse"]
    cutover = original["restore-reboot-closed"]["closedBoot"]
    ingress = finish["nativeIngress"]
    fence = original["backup-fence"]["sourceFence"]
    backup = original["backup-fence"]["originalBackup"]
    source = original["edge"]["browser"]
    hosts = scope["resources"]["hosts"]
    require(
        cutover.get("allocationSha256") == digest(scope)
        and cutover.get("sourceTargetSha256")
        == digest(scope["resources"]["hosts"]["source"]["target"])
        and cutover.get("restoreTargetSha256")
        == digest(scope["resources"]["hosts"]["restore"]["target"])
        and cutover.get("sourceFenceSha256") == digest(fence)
        and ingress.get("cutoverSha256") == response.get("cutoverSha256") == digest(cutover)
        and ingress.get("bootSha256") == cutover.get("restoreBootSha256")
        and ingress["bootSha256"] != original["restore"]["nativeIngress"].get("bootSha256")
        and ingress.get("status")
        == {
            "restoreId": fence.get("restoreId"),
            "snapshotId": fence.get("snapshotId"),
            "phase": "complete",
            "activationPending": False,
        }
        and cutover.get("restoreId") == fence.get("restoreId")
        and backup.get("snapshotId") == fence.get("snapshotId")
        and re.fullmatch(r"[0-9a-f]{64}", str(fence.get("snapshotId", ""))) is not None
        and response.get("routingSha256") == cutover.get("routingSha256")
        and response.get("bodySha256") == source.get("bodySha256")
        and source.get("routingSha256") == response.get("routingSha256")
        and re.fullmatch(r"[0-9a-f]{64}", str(response.get("bodySha256", ""))) is not None,
        "paired-restore-proof-changed",
    )
    requests = {}
    for role, visit in (("source", source), ("restore", response)):
        request = decode(
            encode(custody.reopen(visit.get("nativeRequestSha256"))), "droplet-browser-observation"
        )
        guest = request["observation"]
        require(
            guest["bootSha256"] == cutover.get(f"{role}BootSha256")
            and _on_host(guest, hosts[role])
            and guest["state"]
            == {
                "artifactSha256": scope["candidate"]["hostAgentSha256"],
                "launchPresent": True,
                "publication": "enabled",
            },
            "paired-restore-proof-changed",
        )
        requests[role] = request
    require(
        requests["source"]["origin"] == requests["restore"]["origin"]
        and requests["source"]["requestId"] != requests["restore"]["requestId"],
        "paired-restore-proof-changed",
    )
    gate = fence.get("sourceGateDigest", {})
    require(
        isinstance(gate, dict)
        and isinstance(gate.get("value"), str)
        and finish["sourceStillFenced"]
        == {
            "routingSha256": cutover["routingSha256"],
            "role": "source",
            "targetSha256": cutover["sourceTargetSha256"],
            "bootSha256": cutover["sourceBootSha256"],
            "gateSha256": gate["value"],
            "ingressClosed": True,
            "caddyInactive": True,
        },
        "paired-source-not-fenced",
    )
    cleanup = original["teardown"]
    require(
        cleanup["hostAbsence"].keys() == hosts.keys()
        and all(_retired(row, hosts[role]) for role, row in cleanup["hostAbsence"].items())
        and cleanup["dnsAbsence"].keys()
        == {f"{zone}-source" for zone in scope["resources"]["edge"]}
        and set(cleanup["dnsAbsence"].values()) == {"absent"}
        and cleanup["archiveDisposition"].keys() == {"source-restic", "source-archive"}
        and cleanup["archiveDisposition"]["source-restic"] == "absent"
        and cleanup["archiveDisposition"]["source-archive"] in {"absent", "retained"}
        and set(cleanup["credentialClosure"].values()) <= {"revoked", "expired"},
        "paired-cleanup-unresolved",
    )
    return original


def _independent(
    review: Mapping[str, Document], scope: Document, custody: Custody, now: datetime
) -> datetime:
    require(review.keys() == DRILLS, "qualification-independent-drills-missing")
    production = decode(
        encode(custody.reopen(scope["productionExclusionsSha256"])), "droplet-journey-exclusions"
    )["hosts"]
    hosts = scope["resources"]["hosts"]
    claims = [_host(role, host, scope["runId"], production) for role, host in hosts.items()]
    run_ids = {scope["runId"]}
    oldest = now
    for kind, row in review.items():
        require(
            set(row) == {"hostSha256", "resultSha256", "teardownSha256"},
            "qualification-independent-review-invalid",
        )
        host = decode(encode(custody.reopen(row["hostSha256"])), "droplet-journey-host")
        target = host["target"]
        checked = decode(encode(custody.reopen(row["resultSha256"])), "receipt")
        binding = checked["binding"]
        identity = _host("fresh", host, binding["runId"], production)
        require(
            binding["targetKind"] == target["targetKind"] == DISPOSABLE
            and binding["runId"] not in run_ids
            and binding["targetSha256"] == digest(target)
            and binding["candidateSha256"] == digest(scope["candidate"])
            and all(
                all(value != prior[key] for key, value in identity.items()) for prior in claims
            ),
            "qualification-independent-binding-changed",
        )
        run_ids.add(binding["runId"])
        claims.append(identity)
        custody.reopen(row["teardownSha256"])
        evidence = Evidence(custody.records)
        result, _, end = _receipt(evidence, row["resultSha256"], kind, binding, now)
        teardown, start, _ = _receipt(evidence, row["teardownSha256"], "teardown", binding, now)
        require(
            end <= start and result["invocationId"] == teardown["invocationId"],
            "qualification-independent-cleanup-changed",
        )
        observed = custody.reopen(result["observationSha256"])
        settled = custody.reopen(teardown["observationSha256"])
        require(_retired(settled, host), "qualification-independent-cleanup-changed")
        artifact_key = scope["candidate"]["hostAgentSha256"]
        if kind == "fresh-reboot":
            _fresh_reboot(observed, custody, artifact_key, host)
        elif kind == "portable-import":
            _portable_import(observed, custody, artifact_key, host)
        else:
            _capacity(observed, custody, artifact_key, host)
        for receipt in (result, teardown):
            oldest = min(oldest, instant(receipt["oldestSupportingAt"]))
    return oldest


def _retired(result: Document, host: Document) -> bool:
    return (
        result.get("format") == "lowerduckpond-m3-12-initial-retirement-observation-v1"
        and result.get("allocationSha256") == host["target"]["allocationSha256"]
        and result.get("outcome") == "absent"
    )


def _on_host(guest: Document, host: Document) -> bool:
    enrollment = host["enrollment"]
    return guest["metadata"] == {
        "dropletId": host["target"]["droplet"]["dropletId"],
        "ipv4": enrollment["ipv4"],
    } and all(guest["hostIdentity"][key] == enrollment[key] for key in guest["hostIdentity"])


def _fresh_reboot(proof: Document, custody: Custody, artifact_key: str, host: Document) -> None:
    before = custody.reopen(proof.get("beforeSha256"))
    after = custody.reopen(proof.get("afterSha256"))
    require(
        all(
            row.get("format") == "lowerduckpond-m3-12-fresh-dark-observation-v1"
            and row.get("artifactSha256") == artifact_key
            for row in (before, after)
        )
        and before.get("preparationSha256") == after.get("preparationSha256")
        and before.get("originalObservationSha256") == after.get("originalObservationSha256")
        and before.get("bootSha256") != after.get("bootSha256"),
        "qualification-fresh-reboot-unproven",
    )
    original = custody.reopen(before.get("originalObservationSha256"))
    require(
        original.get("format") == "lowerduckpond-m3-12-preparation-observation-v1"
        and original.get("role") == "fresh"
        and isinstance(original.get("preparationSha256"), str)
        and re.fullmatch("[0-9a-f]{64}", original["preparationSha256"]) is not None
        and original.get("preparationSha256") == before.get("preparationSha256")
        and isinstance(original.get("observation"), dict),
        "qualification-fresh-reboot-unproven",
    )
    pristine = decode(encode(original["observation"]), "droplet-observation")
    require(
        _on_host(pristine, host)
        and pristine["bootSha256"] == before.get("bootSha256")
        and pristine["state"]
        == {"artifactSha256": None, "launchPresent": False, "publication": "absent"},
        "qualification-fresh-reboot-unproven",
    )
    for row in (before, after):
        guest = decode(
            encode(custody.reopen(row.get("guestObservationSha256"))), "droplet-observation"
        )
        require(
            _on_host(guest, host)
            and guest["bootSha256"] == row["bootSha256"]
            and guest["state"]
            == {"artifactSha256": artifact_key, "launchPresent": False, "publication": "dark"},
            "qualification-fresh-reboot-unproven",
        )


def _portable_import(proof: Document, custody: Custody, artifact_key: str, host: Document) -> None:
    records = {
        operation: decode_result(encode(custody.reopen(proof.get(f"{operation}ResultSha256"))))
        for operation in ("export", "create", "import")
    }
    source, target, imported = (records[key] for key in ("export", "create", "import"))
    request = decode_request(encode(custody.reopen(proof.get("importRequestSha256"))))
    bundle = cast(Document, source.get("exportBundle", {}))
    ported = cast(Document, imported.get("manifest", {}))
    initial = cast(Document, target.get("manifest", {}))
    guest = decode(
        encode(custody.reopen(proof.get("guestObservationSha256"))), "droplet-observation"
    )
    require(
        _on_host(guest, host)
        and guest["state"]["artifactSha256"] == artifact_key
        and all(
            row["operation"] == operation
            and row["status"] == "succeeded"
            and cast(Document, row["provenance"])["kind"] == "authorization-job"
            for operation, row in records.items()
        )
        and imported["tenantId"] == target["tenantId"] != source["tenantId"]
        and imported["canonicalOrigin"] == target["canonicalOrigin"] != source["canonicalOrigin"]
        and request["operation"] == "import"
        and request["correlationId"] == imported["correlationId"]
        and request["tenantId"] == imported["tenantId"]
        and request.get("artifact")
        == {
            "size": bundle.get("size"),
            "sha256": bundle.get("digest", {}).get("value"),
        }
        and ported.get("metadata") == initial.get("metadata")
        and ported.get("spec", {}).get("quotas") == initial.get("spec", {}).get("quotas")
        and len({row["correlationId"] for row in records.values()}) == len(records)
        and re.fullmatch(r"[0-9a-f]{64}", str(proof.get("sourceBodySha256", ""))) is not None
        and proof.get("sourceBodySha256") == proof.get("importedBodySha256"),
        "qualification-portable-import-unproven",
    )


def _capacity(proof: Document, custody: Custody, artifact_key: str, host: Document) -> None:
    first, last = (
        decode(encode(custody.reopen(proof.get(key))), "droplet-capacity-sample")
        for key in ("firstSampleSha256", "lastSampleSha256")
    )
    intervals = [proof.get(key) for key in ("backupUsec", "workersUsec")]
    reserves = proof.get("reserves")
    require(
        isinstance(reserves, dict)
        and reserves.keys() == {"memoryBytes", "diskBytes", "inodes"}
        and all(type(value) is int and value > 0 for value in reserves.values())
        and all(
            row["memoryBytes"]["MemAvailable"] >= reserves["memoryBytes"]
            and row["filesystem"]["availableBytes"] >= reserves["diskBytes"]
            and row["filesystem"]["availableInodes"] >= reserves["inodes"]
            for row in (first, last)
        )
        and all(
            isinstance(interval, list)
            and len(interval) == INTERVAL_ENDPOINTS
            and all(type(point) is int for point in interval)
            and interval[0]
            <= first["sampleStartedUsec"]
            < last["sampleFinishedUsec"]
            <= interval[1]
            for interval in intervals
        )
        and all(_on_host(row["observation"], host) for row in (first, last))
        and first["observation"] == last["observation"]
        and first["observation"]["state"]["artifactSha256"] == artifact_key
        and first["sampleStartedUsec"]
        <= first["sampleFinishedUsec"]
        < last["sampleStartedUsec"]
        <= last["sampleFinishedUsec"]
        and first["vmEvents"]["oom_kill"] == last["vmEvents"]["oom_kill"]
        and all(
            first["cgroups"][group] is not None
            and last["cgroups"][group] is not None
            and first["cgroups"][group]["cpu"]["usage_usec"]
            < last["cgroups"][group]["cpu"]["usage_usec"]
            and first["cgroups"][group]["memoryEvents"] == last["cgroups"][group]["memoryEvents"]
            for group in ("backup", "workers")
        ),
        "qualification-capacity-samples-unproven",
    )


def package(attempt: Attempt, *, reviewed_sha256: str, now: datetime) -> Document:
    """Use an independently selected review digest and original native evidence."""
    with attempt.lock("qualification-seal.lock", blocking=False):
        return _package(attempt, reviewed_sha256, now)


def _package(attempt: Attempt, reviewed_sha256: str, now: datetime) -> Document:
    directory = attempt.directory
    review = read(directory, "qualification-review.json")
    require(
        digest(review) == reviewed_sha256
        and set(review)
        == {
            "allocationSha256",
            "admissionSha256",
            "launchReceiptSha256",
            "pairedReceipts",
            "drills",
        },
        "qualification-review-changed",
    )
    scope = decode(encode(read(directory, "journey-allocation.json")), "droplet-journey-allocation")
    require(
        scope["format"] == PAIRED_ALLOCATION
        and scope["runId"] == directory.parent.name
        and scope["invocationId"] == directory.name
        and digest(scope) == review["allocationSha256"],
        "qualification-pair-changed",
    )
    custody = Custody(directory)
    admission_key = review["admissionSha256"]
    launch_key = review["launchReceiptSha256"]
    admission = decode(encode(custody.reopen(admission_key)), "admission")
    launch = decode(encode(custody.reopen(launch_key)), "launch-receipt")
    require(
        admission["target"] == scope["resources"]["hosts"]["source"]["target"]
        and admission["candidate"] == scope["candidate"]
        and admission["binding"]["runId"] == scope["runId"],
        "qualification-source-admission-changed",
    )
    for key in (
        launch["intentSha256"],
        launch["launchRecordSha256"],
        *admission["prerequisites"].values(),
    ):
        custody.reopen(key)
    oldest, _ = _prerequisites(admission, Evidence(custody.records))
    paired = _paired_observations(attempt, scope, custody, launch_key)
    independent_oldest = _independent(review["drills"], scope, custody, now)
    require(
        set(review["pairedReceipts"]) == set(COMPLETION), "qualification-paired-receipts-missing"
    )
    anchor = admission["binding"]
    groups = {
        "functional": {
            name: value
            for name, value in paired.items()
            if name not in {"retain-originals", "teardown"}
        },
        "accounting": {"retain-originals": paired["retain-originals"]},
        "teardown": {"teardown": paired["teardown"]},
    }
    previous = instant(launch["launchedAt"])
    for kind in COMPLETION:
        key = review["pairedReceipts"][kind]
        custody.reopen(key)
        original, start, previous_end = _receipt(Evidence(custody.records), key, kind, anchor, now)
        inputs = {
            phase: {name: digest(value) for name, value in rows.items()}
            for phase, rows in groups[kind].items()
        }
        require(
            previous <= start and original["observationSha256"] == digest(inputs),
            "qualification-paired-receipt-changed",
        )
        previous = previous_end
        oldest = min(oldest, instant(original["oldestSupportingAt"]))
    oldest = min(oldest, independent_oldest)
    require(now - oldest <= LIVE_EVIDENCE_AGE, "stale-disposable-proof")
    return _publish(attempt, review, anchor, oldest, now=now, custody=custody)


def _publish(  # noqa: PLR0913 - already verified original receipts and clocks
    attempt: Attempt,
    review: Document,
    binding: Document,
    oldest: datetime,
    *,
    now: datetime,
    custody: Custody,
) -> Document:
    directory = attempt.directory
    marker_name = "qualification-packaging.json"
    new_marker = False
    try:
        marker = read(directory, marker_name)
    except FileNotFoundError:
        marker = {"reviewSha256": digest(review), "packagedAt": receipt_time(now)}
        new_marker = True
    require(marker["reviewSha256"] == digest(review), "qualification-review-changed")
    measured = marker["packagedAt"]
    # The pair's functional and accounting receipts are already complete. The
    # final receipt attests that the reviewer also reopened the separate runs.
    teardown = {
        "format": "lowerduckpond-m3-12-receipt-v1",
        "binding": binding,
        "invocationId": attempt.directory.name,
        "kind": "teardown",
        "startedAt": measured,
        "finishedAt": measured,
        "oldestSupportingAt": receipt_time(oldest),
        "observationSha256": digest(review),
        "outcome": "passed",
    }
    completion = {
        "kind": "complete-disposable",
        "binding": binding,
        "receipts": {**review["pairedReceipts"], "teardown": digest(teardown)},
    }
    seal = {
        "format": "lowerduckpond-m3-12-seal-v1",
        "admissionSha256": review["admissionSha256"],
        "launchReceiptSha256": review["launchReceiptSha256"],
        "completion": completion,
        "oldestEvidenceAt": receipt_time(oldest),
        "finishedAt": measured,
        "sealedAt": measured,
    }
    documents = (review, teardown, seal)
    report = {
        "format": "lowerduckpond-m3-12-report-v1",
        "completion": completion,
        "sealSha256": digest(seal),
        "packagedAt": measured,
    }
    custody.records.update((digest(document), encode(document)) for document in documents)
    validate_report(encode(report), Evidence(custody.records), now)
    if new_marker:
        publish(directory, marker_name, marker)
    for document in (*documents, report):
        name = f"evidence-{digest(document)}.json"
        try:
            publish(directory, name, document)
        except FileExistsError:
            require(read(directory, name) == document, "qualification-original-changed")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("attempt", type=Path)
    parser.add_argument("--review-sha256", required=True)
    args = parser.parse_args()
    attempt = Attempt(args.attempt.absolute())
    print(digest(package(attempt, reviewed_sha256=args.review_sha256, now=datetime.now(UTC))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
