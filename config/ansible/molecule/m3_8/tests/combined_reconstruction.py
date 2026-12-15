"""One real backup/rotation/restore history, reused by local and live qualification."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path

import audit_protection_support as audits
import audit_rotation_support as rotation
import backup_capture_support as captures
import restore_peer
import restore_scenarios as restore
import test_audit_rotation as rotation_checks
import test_backup_coherence as backups
import test_backup_identity as identity
import test_lifecycle as support
from lowerduckpond_static_host_agent.host_restore_coordinator import COORDINATOR_SECONDS
from restore_fixture import RECOVERY, UNIT, Fixture
from testinfra.host import Host

from scripts.m3_11_live_storage import LiveStorage
from scripts.m3_11_phase_receipts import Recorder
from scripts.m3_11_qualification_evidence import canonical_bytes
from scripts.qualification_timing import measure

_PRIOR_BODY = b"selected content from before recovery activation\n"
_FIRST_AUDIT_SEGMENT = f"{support.STATE_ROOT}/audit/segment-00000000000000000000.jsonl"
_RESTORE_ISSUER_CA = "/usr/local/share/ca-certificates/restore-issuer-root.crt"


@dataclass(frozen=True)
class PriorTenant:
    slug: str
    request: dict[str, object]
    result: dict[str, object]
    manifest: bytes
    audit_prefix: bytes


def populate_source(host: Host, tmp_path: Path) -> PriorTenant:
    """Use ordinary operations before activating recovery on the populated source."""
    assert support._initialize_namespace(host), "combined reconstruction needs a fresh source"
    support._ensure_disposable_publication(host)
    support._prepare_edge_probe(host)
    support._initialize_admission_pacing(host)
    connection = support._operator_inputs(tmp_path)
    slug = f"prior-{uuid.uuid7().hex[-12:]}"
    request = support._request(
        "create", str(uuid.uuid7()), slug=slug, quotas={"storageMiB": 1, "entries": 10}
    )
    result = support._submit(tmp_path, *connection, request)
    assert result["status"] == "succeeded"
    tenant, origin = str(result["tenantId"]), str(result["canonicalOrigin"])
    for body in (b"preceding retained content\n", _PRIOR_BODY):
        deployed = support._submit(
            tmp_path,
            *connection,
            support._request("deploy", str(uuid.uuid7()), tenantId=tenant),
            artifact=support._deployment_zip(body),
        )
        assert deployed["status"] == "succeeded"
    support._assert_route(host, origin, status=200, body=_PRIOR_BODY)
    support._assert_route(
        host, f"{slug}.lowerduckpond.com", status=302, redirect=f"https://{origin}/"
    )
    audit_prefix = host.file(_FIRST_AUDIT_SEGMENT).content
    assert any(
        entry["correlationId"] == request["correlationId"]
        for entry in map(json.loads, audit_prefix.splitlines())
    )
    return PriorTenant(
        slug,
        request,
        result,
        host.file(f"{support.STATE_ROOT}/tenants/{tenant}/desired.json").content,
        audit_prefix,
    )


def require_restored_prior(fixture: Fixture, tmp_path: Path, prior: PriorTenant) -> None:
    """Read the same earlier record and routes, then replay its real ordinary result."""
    destination = fixture.destination
    tenant, origin = str(prior.result["tenantId"]), str(prior.result["canonicalOrigin"])
    assert (
        destination.file(f"{support.STATE_ROOT}/tenants/{tenant}/desired.json").content
        == prior.manifest
    )
    operator = tmp_path / "prior-operator"
    connection = fixture.connection(operator)
    support._prepare_edge_probe(destination)
    support._assert_route(
        destination, origin, status=200, body=_PRIOR_BODY, server_ca=_RESTORE_ISSUER_CA
    )
    support._assert_route(
        destination,
        f"{prior.slug}.lowerduckpond.com",
        status=302,
        redirect=f"https://{origin}/",
        server_ca=_RESTORE_ISSUER_CA,
    )
    assert support._submit(operator, *connection, prior.request) == prior.result


def run(  # noqa: PLR0913 - explicit independent and live fixture inputs
    host: Host,
    tmp_path: Path,
    *,
    live_storage: LiveStorage | None = None,
    recorder: Recorder | None = None,
    existing_namespace: bool = False,
    prior: PriorTenant | None = None,
) -> tuple[Fixture, dict[str, object]]:
    """The same combined assertions serve independent and live callers."""
    with (
        measure("combined-mutation"),
        recorder.phase("backup-mutation-overlap") if recorder else nullcontext({}) as observations,
    ):
        history, overlap = backup_mutation(
            host, tmp_path, live_storage=live_storage, existing_namespace=existing_namespace
        )
        observations.update(overlap)
    with (
        measure("combined-rotation"),
        recorder.phase("protected-rotation") if recorder else nullcontext({}) as observations,
    ):
        if prior is not None:
            # Rotation protects these original ordinary audit bytes along with the
            # later records. The restore verifies the resulting protected prefix.
            assert host.file(_FIRST_AUDIT_SEGMENT).content.startswith(prior.audit_prefix)
        rotated = protected_rotation(host, tmp_path, history)
        observations.update(rotated)
    with (
        measure("combined-reconstruction"),
        recorder.phase("reconstruction") if recorder else nullcontext({}) as observations,
    ):
        fixture, restored = reconstruction(
            host,
            tmp_path,
            history,
            live_storage=live_storage,
            existing_namespace=existing_namespace,
        )
        observations.update(restored)
    with (
        measure("combined-reboot"),
        recorder.phase("reboot") if recorder else nullcontext({}) as observations,
    ):
        reboot(fixture)
        if prior is not None:
            assert rotation.archived_digests(fixture.destination) == rotated["segment_sha256"]
            require_restored_prior(fixture, tmp_path, prior)
        observations.update(restore.replay_and_retire(fixture, history.tenants, history.replay))
    return fixture, {
        **restored,
        "protected_segments": rotated["protected_segments"],
        "index_sha256": rotated["index_sha256"],
    }


def backup_mutation(
    host: Host,
    tmp_path: Path,
    *,
    live_storage: LiveStorage | None = None,
    existing_namespace: bool = False,
) -> tuple[restore.SourceHistory, dict[str, object]]:
    if live_storage is not None:
        live_storage.require_source(os.environ)
    elif os.environ.get("M3_10_ARCHIVE_BACKEND", "minio") != "minio":
        raise ValueError("combined Spaces mutation requires its explicit owned storage inputs")
    restore.activate_source(host, archived_prefix=True, existing_namespace=existing_namespace)
    history = restore.prepare_history(host, tmp_path, retain_existing=existing_namespace)
    backups._source_exclusion_canaries(host)
    request = support._request(
        "rename",
        str(uuid.uuid7()),
        tenantId=history.tenants[0],
        slug=f"combined-{uuid.uuid7().hex[-12:]}",
    )
    job = support._issue_without_handoff(host, request)
    result, descriptor = captures.race_job(host, job)
    assert result["status"] == "succeeded"
    assert {item["tenantId"] for item in descriptor["tenants"]} == set(history.tenants)
    return history, {
        "descriptor_sha256": hashlib.sha256(canonical_bytes(descriptor)).hexdigest(),
        "mutation_result_sha256": hashlib.sha256(canonical_bytes(result)).hexdigest(),
        "tenant_count": len(history.tenants),
    }


def protected_rotation(
    host: Host, tmp_path: Path, history: restore.SourceHistory
) -> dict[str, object]:
    # Keep periodic work from racing the deliberate process exits. The installed
    # service policies, production segment size, and timeout bounds are unchanged.
    assert (
        host.run(
            "systemctl stop lowerduckpond-backup.timer lowerduckpond-backup-maintenance.timer "
            "lowerduckpond-audit-verify.timer lowerduckpond-audit-rotate.timer"
        ).rc
        == 0
    )
    rotation_checks._assert_bounded_service(host)
    before = set(audits.snapshots(host))
    digests = []
    for number, point in enumerate(("lost-response", "index")):
        closed = rotation.close_full_segment(host)
        assert closed["number"] == number
        rotation.interrupt_rotation(host, point=point, number=number)
        assert host.file(f"{audits.PREFIX}/rotation-intent.json").exists
        rotation.run_bounded_rotation(host)
        digests.append(str(closed["sha256"]))
        rotation_checks._assert_completed_rotation(host, digests, before)
    protected = {
        snapshot
        for snapshot, metadata in audits.snapshots(host).items()
        if "lowerduckpond-audit-archive" in metadata["tags"]
    }
    assert len(protected) == 2  # noqa: PLR2004 - two full protected transitions
    index = host.file(f"{audits.PREFIX}/index-00000000000000000001.json").content
    lineage = json.loads(host.file(f"{support.STATE_ROOT}/platform/audit-lineage.json").content)
    assert (
        host.run(
            "install -m 0600 /dev/null /var/cache/lowerduckpond-backup/audit/ordinary-fixture"
        ).rc
        == 0
    )
    ordinary = {
        audits.ordinary_snapshot(
            host, lineage["repository"]["nodeName"], f"2020-01-01 0{hour}:00:00"
        )
        for hour in (1, 2, 3)
    }
    ordinary_before = set(audits.snapshots(host)) - protected
    audits.interrupt_maintenance(host, phase="forgotten")
    intent = json.loads(host.file(f"{audits.PREFIX}/maintenance-intent.json").content)
    removed = set(intent["removeIds"])
    assert removed & ordinary and removed <= ordinary_before and not removed & protected
    audits.interrupt_maintenance(host, phase="pruning")
    assert (
        set(json.loads(host.file(f"{audits.PREFIX}/maintenance-intent.json").content)["removeIds"])
        == removed
    )
    audits.run_unit(host, audits.MAINTENANCE_UNIT)
    remaining = set(audits.snapshots(host))
    assert protected <= remaining and not removed & remaining
    assert host.file(f"{audits.PREFIX}/index-00000000000000000001.json").content == index
    assert not host.file(f"{audits.PREFIX}/maintenance-intent.json").exists
    assert rotation.archived_digests(host) == digests
    assert (
        support._submit(tmp_path, *history.connection, history.replay["request"])
        == history.replay["result"]
    )
    return {
        "protected_segments": len(digests),
        "index_sha256": hashlib.sha256(index).hexdigest(),
        "segment_sha256": digests,
        "ordinary_snapshots_removed": len(removed),
    }


def reconstruction(
    host: Host,
    tmp_path: Path,
    history: restore.SourceHistory,
    *,
    live_storage: LiveStorage | None = None,
    existing_namespace: bool = False,
) -> tuple[Fixture, dict[str, object]]:
    fixture, tenants, replay = restore.capture_source(
        host, tmp_path, history, live_storage=live_storage
    )
    fixture.fault("dns")
    fixture.start()
    # A populated source requires verifying the preceding history. Use the
    # existing coordinator budget, including its shutdown/reporting allowance.
    seconds = COORDINATOR_SECONDS + 30 if existing_namespace else None
    fixture.wait({"installed"}, seconds=seconds)
    for unit in ("lowerduckpond-health.timer", "lowerduckpond-health.service"):
        assert fixture.destination.run(
            "systemctl show --value --property=ActiveState %s", unit
        ).stdout.strip() in {"inactive", "failed"}
    fixture.fault_observed("deniedDns", seconds=seconds)
    restore.gate_closed(fixture)
    restore_peer.check(fixture, opened=False)
    assert fixture.destination.run("systemctl stop %s", UNIT).rc == 0
    interrupted = fixture.destination.file(f"{RECOVERY}/host-restore.json").content
    assert fixture.status()["phase"] == "installed"
    fixture.fault("none")
    fixture.start()
    fixture.wait({"complete"}, seconds=seconds)
    journal = fixture.destination.file(f"{RECOVERY}/host-restore.json").content
    assert journal != interrupted
    assert not fixture.destination.file("/var/lib/lowerduckpond/recovery/restore-gate.json").exists
    assert fixture.destination.service("caddy").is_running
    restore_peer.check(fixture, opened=True)
    assert fixture.destination.service("lowerduckpond-health.timer").is_running
    restore.verify_reconstruction(fixture, replay)
    descriptor_raw = identity._restic(
        host, f"dump {fixture.snapshot} {captures.DESCRIPTOR}"
    ).encode()
    descriptor = json.loads(descriptor_raw)
    assert descriptor == replay["descriptor"]
    states = dict.fromkeys(("active", "suspended", "archived", "undeployed"), 0)
    for tenant in tenants:
        original = host.file(f"{support.STATE_ROOT}/tenants/{tenant}/desired.json").content
        assert (
            fixture.destination.file(f"{support.STATE_ROOT}/tenants/{tenant}/desired.json").content
            == original
        )
        spec = json.loads(original)["spec"]
        state = "undeployed" if spec.get("desiredDeployment") is None else spec["desiredState"]
        states[state] += 1
    assert all(count > 0 for count in states.values())
    releases = sum(len(tenant["releases"]) for tenant in descriptor["tenants"])
    assert releases >= 2  # noqa: PLR2004 - actual retained release inventory
    return fixture, {
        "snapshot_sha256": hashlib.sha256(fixture.snapshot.encode("ascii")).hexdigest(),
        "descriptor_sha256": hashlib.sha256(descriptor_raw).hexdigest(),
        "journal_sha256": hashlib.sha256(journal).hexdigest(),
        "tenant_states": states,
        "retained_releases": releases,
    }


def reboot(fixture: Fixture) -> None:
    original = fixture.destination.file(f"{RECOVERY}/host-restore.json").content
    fixture.reboot()
    assert fixture.destination.service("caddy").is_running
    assert fixture.destination.file(f"{RECOVERY}/host-restore.json").content == original
    fixture.start()
    fixture.wait({"complete"})
    assert fixture.destination.file(f"{RECOVERY}/host-restore.json").content == original
