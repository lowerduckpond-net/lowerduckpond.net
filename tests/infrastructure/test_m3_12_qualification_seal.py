"""Exercise the operator packager and the unchanged production consumer."""

import json
import os
import sys
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from lowerduckpond_static_host_agent.durable import DurableDirectory

from infrastructure.test_m3_11_production_journal import records as records  # noqa: PLC0414
from infrastructure.test_m3_12_contracts import (
    completed,
    enroll,
    fixture_time,
    launch_records,
    receipt,
)
from infrastructure.test_m3_12_droplet_journey import (
    Offline,
    host,
    paired_scope,
    proof,
)
from infrastructure.test_m3_12_droplet_journey import fixture as fixture  # noqa: PLC0414
from scripts import m3_12_qualification_seal as publisher
from scripts.m3_12_contracts import (
    DISPOSABLE,
    PRODUCTION,
    Document,
    ValidationError,
    digest,
    encode,
    validate_admission,
)
from scripts.m3_12_diagnostic_store import Attempt, identity, publish, read
from scripts.m3_12_droplet_journey import run_journey
from scripts.m3_12_droplet_scope import ReviewedJourney
from scripts.m3_12_native import admission_evidence
from scripts.m3_12_qualification_seal import package
from scripts.m3_12_successor_journal import SuccessorJournal


def _store(attempt: Attempt, row: Document) -> str:
    key = digest(row)
    name = f"evidence-{key}.json"
    if not (attempt.directory / name).exists():
        publish(attempt.directory, name, row)
    return key


def _retirement(host_row: Document) -> Document:
    return {
        "format": "lowerduckpond-m3-12-initial-retirement-observation-v1",
        "allocationSha256": host_row["target"]["allocationSha256"],
        "outcome": "absent",
    }


def _guest(host_row: Document, candidate: str, boot: str, *, dark: bool = False) -> Document:
    enrollment = host_row["enrollment"]
    return {
        "format": "lowerduckpond-m3-12-droplet-observation-v1",
        "metadata": {
            "dropletId": host_row["target"]["droplet"]["dropletId"],
            "ipv4": enrollment["ipv4"],
        },
        "hostIdentity": {
            key: enrollment[key] for key in ("machineSha256", "systemUuidSha256", "hostKeySha256")
        },
        "bootSha256": proof(boot),
        "state": {
            "artifactSha256": candidate,
            "launchPresent": not dark,
            "publication": "dark" if dark else "enabled",
        },
    }


def _paired(
    attempt: Attempt, scope: Document, launch: Document, fault: str
) -> dict[str, dict[str, str]]:
    hosts = scope["resources"]["hosts"]
    artifact = scope["candidate"]["hostAgentSha256"]
    snapshot = proof("original Restic snapshot")
    restore_id = identity()
    fence = {
        "snapshotId": snapshot,
        "restoreId": restore_id,
        "sourceGateDigest": {"value": proof("source gate")},
    }
    cutover = {
        "allocationSha256": digest(scope),
        **{f"{role}TargetSha256": digest(hosts[role]["target"]) for role in hosts},
        **{f"{role}BootSha256": proof(role) for role in hosts},
        "restoreId": restore_id,
        "routingSha256": proof("same route map"),
        "sourceFenceSha256": digest(fence),
    }
    browser_proofs = {}
    for role, row in hosts.items():
        browser_proofs[role] = {
            "routingSha256": cutover["routingSha256"],
            "bodySha256": proof("same tenant response"),
            "nativeRequestSha256": _store(
                attempt,
                {
                    "format": "lowerduckpond-m3-12-restored-browser-request-v1",
                    "observation": _guest(row, artifact, role),
                    "origin": "https://t-1234567890abcdef1122334455667788.source.tenant.example",
                    "requestId": proof(role)[:32],
                },
            ),
        }
    return {
        "launch": {"launchReceipt": _store(attempt, launch)},
        "edge": {"browser": _store(attempt, browser_proofs["source"])},
        "backup-fence": {
            "sourceFence": _store(attempt, fence),
            "originalBackup": _store(
                attempt, {"snapshotId": proof("other backup") if fault == "snapshot" else snapshot}
            ),
        },
        "restore": {"nativeIngress": _store(attempt, {"bootSha256": proof("first restore boot")})},
        "restore-reboot-closed": {"closedBoot": _store(attempt, cutover)},
        "restore-reboot": {
            "sourceStillFenced": _store(
                attempt,
                {
                    "routingSha256": cutover["routingSha256"],
                    "role": "source",
                    "targetSha256": cutover["sourceTargetSha256"],
                    "bootSha256": cutover["sourceBootSha256"],
                    "gateSha256": fence["sourceGateDigest"]["value"],
                    "ingressClosed": fault != "writer",
                    "caddyInactive": fault != "writer",
                },
            ),
            "nativeIngress": _store(
                attempt,
                {
                    "cutoverSha256": digest(cutover),
                    "bootSha256": proof("restore"),
                    "status": {
                        "restoreId": restore_id,
                        "snapshotId": snapshot,
                        "phase": "complete",
                        "activationPending": False,
                    },
                },
            ),
            "restoredResponse": _store(
                attempt,
                {
                    **browser_proofs["restore"],
                    "cutoverSha256": digest(cutover),
                },
            ),
        },
        "teardown": {
            "hostAbsence": _store(attempt, {role: _retirement(row) for role, row in hosts.items()}),
            "dnsAbsence": _store(attempt, {"platform-source": "absent", "tenant-source": "absent"}),
            "archiveDisposition": _store(
                attempt, {"source-restic": "absent", "source-archive": "retained"}
            ),
            "credentialClosure": _store(attempt, {proof("test key"): "revoked"}),
        },
    }


def _import(attempt: Attempt) -> Document:
    accepted = Path(__file__).parents[1] / "static-publication/fixtures/accepted"
    create = json.loads((accepted / "operation-result.json").read_bytes())
    active = json.loads((accepted / "site.json").read_bytes())
    imported = {
        **create,
        "operation": "import",
        "correlationId": identity(),
        "manifest": active,
    }
    tenant = identity()
    origin = f"t-{tenant.replace('-', '')}.lowerduckpond.com"
    exported = {
        **imported,
        "operation": "export",
        "correlationId": identity(),
        "tenantId": tenant,
        "canonicalOrigin": origin,
        "manifest": {
            **active,
            "metadata": {**active["metadata"], "id": tenant, "canonicalOrigin": origin},
        },
        "exportBundle": {
            "digest": {
                "format": "lowerduckpond-archive-v1",
                "algorithm": "sha256",
                "value": proof("bundle"),
            },
            "size": 1,
        },
    }
    request = {
        "apiVersion": create["apiVersion"],
        "kind": "OperationRequest",
        "operation": "import",
        "correlationId": imported["correlationId"],
        "tenantId": imported["tenantId"],
        "artifact": {"size": 1, "sha256": proof("bundle")},
    }
    return {
        "createResultSha256": _store(attempt, create),
        "exportResultSha256": _store(attempt, exported),
        "importResultSha256": _store(attempt, imported),
        "importRequestSha256": _store(attempt, request),
        "sourceBodySha256": proof("ported body"),
        "importedBodySha256": proof("ported body"),
    }


def _capacity(attempt: Attempt, host_row: Document, artifact: str) -> Document:
    def sample(tick: int) -> str:
        usage = {
            **dict.fromkeys(
                (
                    "memory.current",
                    "memory.peak",
                    "residentAnonBytes",
                    "memory.swap.peak",
                    "cpuPeriodUsec",
                    "memory.max",
                    "memory.swap.max",
                    "pids.max",
                    "cpuQuotaUsec",
                ),
                1,
            ),
            "cpu": {"usage_usec": tick, "throttled_usec": 0},
            "memoryEvents": {"oom": 0, "oom_kill": 0},
        }
        return _store(
            attempt,
            {
                "format": "lowerduckpond-m3-12-droplet-capacity-sample-v1",
                "observation": _guest(host_row, artifact, "capacity"),
                "sampleStartedUsec": tick,
                "sampleFinishedUsec": tick + 1,
                "platform": dict.fromkeys(
                    ("os", "release", "kernel", "machine", "filesystem"), "fixture"
                ),
                "packages": dict.fromkeys(
                    ("systemd", "openssh-server", "sudo", "python3", "e2fsprogs"), "1"
                ),
                "memoryBytes": dict.fromkeys(
                    ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"), 1
                ),
                "vmEvents": dict.fromkeys(("oom_kill", "pswpin", "pswpout"), 0),
                "cpuOnline": 1,
                "cpuPressureSomeUsec": 0,
                "filesystem": dict.fromkeys(
                    (
                        "totalBytes",
                        "freeBytes",
                        "availableBytes",
                        "totalInodes",
                        "freeInodes",
                        "availableInodes",
                    ),
                    1,
                ),
                "cgroups": {"workers": usage, "backup": usage, "caddy": None, "restore": None},
                "releaseAllocation": None,
            },
        )

    return {
        "firstSampleSha256": sample(10),
        "lastSampleSha256": sample(20),
        "backupUsec": [1, 50],
        "workersUsec": [2, 45],
        "reserves": {"memoryBytes": 1, "diskBytes": 1, "inodes": 1},
    }


@pytest.fixture
def packet(
    fixture: tuple[Attempt, Document, ReviewedJourney],
    request: pytest.FixtureRequest,
) -> tuple[Attempt, Document]:
    attempt, full, reviewed = fixture
    scope = paired_scope(full)
    old_report, before = completed(DISPOSABLE)
    old_seal = before.read(old_report["sealSha256"], "seal")
    admission = before.read(old_seal["admissionSha256"], "admission")
    scope["candidate"] = admission["candidate"]
    reviewed = replace(
        reviewed,
        manifest_sha256=digest(scope),
        observed_resources=encode(scope["resources"]),
        candidate=encode(scope["candidate"]),
    )
    target = scope["resources"]["hosts"]["source"]["target"]
    admission.update(
        target=target, candidate=scope["candidate"], invocationId=scope["invocationId"]
    )
    admission["binding"].update(
        runId=scope["runId"],
        targetSha256=digest(target),
        candidateSha256=digest(scope["candidate"]),
    )
    for kind, key in admission["prerequisites"].items():
        original = before.read(key, "receipt")
        original.update(binding=admission["binding"], invocationId=admission["invocationId"])
        admission["prerequisites"][kind] = _store(attempt, original)
    intent, launch, launched = launch_records(admission, 0)
    for row in (admission, intent, launch, launched):
        _store(attempt, row)

    native = _paired(attempt, scope, launched, getattr(request, "param", "none"))
    results: dict[str, dict[str, str]] = {}

    class Witness(Offline):
        def readback(self, intent: bytes, allocation: bytes) -> bytes:
            result = json.loads(super().readback(intent, allocation))
            phase = json.loads(intent)["phase"]
            evidence = {
                name: _store(attempt, {"reviewedOriginal": f"{phase}-{name}"})
                for name in result["evidence"]
            }
            evidence.update(native.get(phase, {}))
            results[phase] = evidence
            return encode({**result, "evidence": evidence})

    assert run_journey(attempt, encode(scope), reviewed, Witness(attempt, scope))[
        "sequenceComplete"
    ]
    phases = {
        "functional": {
            name: row
            for name, row in results.items()
            if name not in {"retain-originals", "teardown"}
        },
        "accounting": {"retain-originals": results["retain-originals"]},
        "teardown": {"teardown": results["teardown"]},
    }
    paired = {
        kind: _store(attempt, receipt(admission, kind, start, start + 1, digest(phases[kind])))
        for kind, start in (("functional", 10), ("accounting", 20), ("teardown", 30))
    }
    excluded = json.loads(reviewed.production_exclusions)
    _store(attempt, excluded)
    drills = {}
    artifact = scope["candidate"]["hostAgentSha256"]
    for index, kind in enumerate(("fresh-reboot", "portable-import", "capacity-overlap"), start=40):
        run = identity()
        standalone = host("fresh", run, index, excluded["hosts"], identity_label=kind)
        context = {
            "binding": {
                **admission["binding"],
                "runId": run,
                "targetSha256": digest(standalone["target"]),
            },
            "invocationId": identity(),
        }
        if kind == "fresh-reboot":
            observed = {}
            pristine = _guest(standalone, artifact, "before")
            pristine["state"] = {
                "artifactSha256": None,
                "publication": "absent",
                "launchPresent": False,
            }
            pristine_key = _store(
                attempt,
                {
                    "format": "lowerduckpond-m3-12-preparation-observation-v1",
                    "role": "fresh",
                    "preparationSha256": proof("same original preparation"),
                    "observation": pristine,
                },
            )
            for boot in ("before", "after"):
                guest = _guest(standalone, artifact, boot, dark=True)
                observed[f"{boot}Sha256"] = _store(
                    attempt,
                    {
                        "format": "lowerduckpond-m3-12-fresh-dark-observation-v1",
                        "artifactSha256": artifact,
                        "bootSha256": guest["bootSha256"],
                        "guestObservationSha256": _store(attempt, guest),
                        "preparationSha256": proof("same original preparation"),
                        "originalObservationSha256": pristine_key,
                    },
                )
        elif kind == "portable-import":
            observed = _import(attempt)
            observed["guestObservationSha256"] = _store(
                attempt, _guest(standalone, artifact, "import")
            )
        else:
            observed = _capacity(attempt, standalone, artifact)
        drills[kind] = {
            "hostSha256": _store(attempt, standalone),
            "resultSha256": _store(
                attempt, receipt(context, kind, index, index + 1, _store(attempt, observed))
            ),
            "teardownSha256": _store(
                attempt,
                receipt(
                    context,
                    "teardown",
                    index + 2,
                    index + 3,
                    _store(attempt, _retirement(standalone)),
                ),
            ),
        }
    return attempt, {
        "allocationSha256": digest(scope),
        "admissionSha256": digest(admission),
        "launchReceiptSha256": digest(launched),
        "pairedReceipts": paired,
        "drills": drills,
    }


def test_split_proof_passes_original_production_report_gate(
    packet: tuple[Attempt, Document],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    attempt, review = packet
    publish(attempt.directory, "qualification-review.json", review)
    now = datetime.fromisoformat(fixture_time(50))

    class Clock:
        @staticmethod
        def now(_tz: object) -> datetime:
            return now

    monkeypatch.setattr(publisher, "datetime", Clock)
    monkeypatch.setattr(
        sys,
        "argv",
        ["m3_12_qualification_seal", str(attempt.directory), "--review-sha256", digest(review)],
    )
    assert publisher.main() == 0
    report_key = capsys.readouterr().out.strip()
    report = read(attempt.directory, f"evidence-{report_key}.json")
    assert (
        package(attempt, reviewed_sha256=digest(review), now=now + timedelta(minutes=2)) == report
    )
    admission, context, production = enroll(PRODUCTION, report)
    all_records = {
        path.stem.removeprefix("evidence-"): encode(read(attempt.directory, path.name))
        for path in attempt.directory.glob("evidence-*.json")
    }
    with DurableDirectory.open(
        attempt.directory, expected_owner=os.geteuid(), expected_directory_mode=0o700
    ) as root:
        journal = SuccessorJournal(root, os.geteuid())
        for key, raw in production.records.items():
            journal.immutable(f"evidence-{key}.json", raw)
        evidence = admission_evidence(journal, admission)
        assert validate_admission(encode(admission), context, evidence) == admission
    seal = all_records[report["sealSha256"]]
    assert json.loads(seal)["oldestEvidenceAt"] == fixture_time(-100)


@pytest.mark.parametrize(
    ("case", "error"),
    [
        ("missing", "qualification-independent-drills-missing"),
        ("stale", "stale-disposable-proof"),
        ("wrong-candidate", "qualification-independent-binding-changed"),
        ("wrong-host", "droplet-journey-host-binding-changed"),
        ("unclean", "qualification-independent-cleanup-changed"),
    ],
)
def test_split_proof_fails_closed(packet: tuple[Attempt, Document], case: str, error: str) -> None:
    attempt, review = packet
    now = datetime.fromisoformat(fixture_time(50))
    drill = review["drills"]["capacity-overlap"]
    if case == "missing":
        del review["drills"]["capacity-overlap"]
    elif case == "stale":
        now += timedelta(days=8)
    elif case == "wrong-host":
        drill["hostSha256"] = review["drills"]["portable-import"]["hostSha256"]
    elif case == "wrong-candidate":
        result = read(attempt.directory, f"evidence-{drill['resultSha256']}.json")
        result["binding"]["candidateSha256"] = proof("another candidate")
        drill["resultSha256"] = _store(attempt, result)
    else:
        result = read(attempt.directory, f"evidence-{drill['teardownSha256']}.json")
        result["observationSha256"] = _store(attempt, {"outcome": "unresolved"})
        drill["teardownSha256"] = _store(attempt, result)
    publish(attempt.directory, "qualification-review.json", review)
    with pytest.raises(ValidationError, match=error):
        package(attempt, reviewed_sha256=digest(review), now=now)
    assert not (attempt.directory / "qualification-packaging.json").exists()


@pytest.mark.parametrize(
    ("packet", "error"),
    [
        ("snapshot", "paired-restore-proof-changed"),
        ("writer", "paired-source-not-fenced"),
    ],
    indirect=["packet"],
)
def test_pair_does_not_seal_wrong_snapshot_or_second_writer(
    packet: tuple[Attempt, Document],
    error: str,
) -> None:
    attempt, review = packet
    publish(attempt.directory, "qualification-review.json", review)
    with pytest.raises(ValidationError, match=error):
        package(
            attempt, reviewed_sha256=digest(review), now=datetime.fromisoformat(fixture_time(50))
        )
    assert not (attempt.directory / "qualification-packaging.json").exists()
