"""Exercise application promotion and code rollback against real tenant writes."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tarfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid7

import test_app_release_bridge as bridge
import test_lifecycle as lifecycle
import test_transport_recovery as recovery
from testinfra.host import Host

from scripts.qualification_context import ARTIFACT_ENV

_PACKAGE = "packages/static-host-agent/src/lowerduckpond_static_host_agent"
_TIMER = "lowerduckpond-static-reconcile.timer"
_RECONCILE = "lowerduckpond-static-reconcile.service"
_LAUNCH = f"{bridge._STATE}/platform/launch.json"


def _file_digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _candidate(scratch: Path) -> Path:
    """Build a compatible handler revision using the same pinned source dependencies."""
    source = scratch / "source"
    source.mkdir()
    archive = subprocess.check_output(  # noqa: S603 - export the reviewed test checkout
        ["/usr/bin/git", "-C", str(bridge._ROOT), "archive", "HEAD"],
    )
    source_bytes = scratch / "source.tar"
    source_bytes.write_bytes(archive)
    with tarfile.open(source_bytes) as bundle:
        bundle.extractall(source, filter="data")
    package = source / _PACKAGE
    for module in ("deployment_handler.py", "route_handler.py"):
        path = package / module
        old = path.read_text(encoding="utf-8")
        # A terminal replay already contains an independent result copy from
        # classification. Avoid copying that private object for a second time.
        anchor = "           result = deepcopy(replay.result)"
        assert old.count(anchor) == 1, module
        path.write_text(old.replace(anchor, "           result = replay.result"), encoding="utf-8")
    path = package / "route_prepare.py"
    old = path.read_text(encoding="utf-8")
    anchor = "_require_slug_available(transaction, plan)"
    assert old.count(anchor) == 1
    start = old.index("def _require_slug_available(")
    end = old.index("def _admit_and_create_intent(")
    # Reuse validated manifests where available. Archived tenants are absent
    # from the runtime projection and retain their slug through durable state.
    replacement = """
def _require_slug_available(
    transaction: RoutePreparationTransaction,
    snapshot: TenantRouteSnapshot,
    plan: RouteTransitionPlan,
) -> None:
    metadata = cast(dict[str, object], plan.manifest["metadata"])
    candidate_slug = metadata["slug"]
    projected = {
        cast(dict[str, object], tenant.manifest["metadata"])["id"]: tenant.manifest
        for tenant in snapshot.tenants
    }
    for tenant_id in transaction.measure_inventory().tenant_ids:
        if tenant_id == plan.tenant_id:
            continue
        desired = projected.get(tenant_id)
        if desired is None:
            desired = transaction.read(StateRecordPath.tenant_desired(tenant_id)).document
        existing = desired["metadata"]
        if type(existing) is dict and existing.get("slug") == candidate_slug:
            raise RouteAuthorityDriftError("route candidate slug became unavailable")


""".lstrip()
    path.write_text(
        (old[:start] + replacement + old[end:]).replace(
            anchor, "_require_slug_available(transaction, expected_snapshot, plan)"
        ),
        encoding="utf-8",
    )
    candidate = scratch / "candidate.tar"
    result = subprocess.run(  # noqa: S603 - build the local source-only fixture revision
        [str(source / "scripts/build-static-host-agent"), str(candidate)],
        check=False,
        capture_output=True,
    )
    assert result.returncode == 0, "could not build the compatible handler revision"
    return candidate


def _promote(  # noqa: PLR0913 - binding the same installed entry point for either archive
    host: Host,
    guest: str,
    current: str,
    desired: str,
    approved: str,
    *,
    archive: str = "candidate.tar",
) -> dict[str, object]:
    plan = host.run(
        "%s plan --archive %s --sha256 %s --expect-current %s --approval %s --approval-sha256 %s",
        bridge._ACTION,
        f"{guest}/{archive}",
        desired,
        current,
        f"{guest}/approval.json",
        approved,
    )
    assert plan.rc == 0, plan.stderr
    plan_digest = json.loads(plan.stdout)["planSha256"]
    assert re.fullmatch("[0-9a-f]{64}", plan_digest)
    started = time.monotonic()
    applied = host.run("%s apply --plan-sha256 %s", bridge._ACTION, plan_digest)
    assert applied.rc == 0, applied.stderr
    print(f"Routine installed cutover took {time.monotonic() - started:.3f}s")
    result = json.loads(applied.stdout)
    assert isinstance(result, dict) and result["current"] == desired
    return result


def _check_live_traffic(
    host: Host, origin: str, body: bytes, first: threading.Event, stop: threading.Event
) -> int:
    checks = 0
    while not stop.is_set():
        lifecycle._assert_route(host, origin, status=200, body=body)
        checks += 1
        first.set()
    return checks


def _test_tenant(tmp_path: Path, connection: tuple[str, Path, Path], slug: str) -> tuple[str, str]:
    request = lifecycle._request(
        "create", str(uuid7()), slug=slug, quotas={"storageMiB": 1, "entries": 10}
    )
    result = lifecycle._submit(tmp_path, *connection, request)
    assert result["status"] == "succeeded", result
    return str(result["tenantId"]), str(result["canonicalOrigin"])


def _deployments(host: Host, tenant: str) -> set[str]:
    raw = bridge._root_python(
        host,
        """
import json
import sys
from pathlib import Path
sys.path.insert(0, '/opt/lowerduckpond/static-host-agent/current/site-packages')
from lowerduckpond_static_host_agent.locks import LockMode
from lowerduckpond_static_host_agent.repository import StateRepository
with StateRepository(Path('/var/lib/lowerduckpond/static'), expected_owner=0) as repository:
    with repository.transaction(mode=LockMode.EXCLUSIVE, blocking=True) as transaction:
        print(json.dumps(transaction.tenant_deployment_ids(sys.argv[1])))
""",
        tenant,
    )
    deployments = json.loads(raw)
    assert isinstance(deployments, list) and all(isinstance(value, str) for value in deployments)
    assert len(deployments) == len(set(deployments))
    return set(deployments)


def test_installed_routine_app_release(  # noqa: PLR0915 - the rollout and tenant sequence
    host: Host, tmp_path: Path
) -> None:
    container = bridge._owned_container(host)
    original = bridge._selected(host)
    baseline = Path(os.environ[ARTIFACT_ENV])
    assert _file_digest(baseline) == original
    bridge._prepare_neutral_backup(host)
    assert host.run("%s job-issuance", bridge._GATE).rc == 0
    lifecycle._prepare_edge_probe(host)
    lifecycle._initialize_admission_pacing(host)
    connection = lifecycle._operator_inputs(tmp_path)

    def submit(
        request: dict[str, object], artifact: bytes | None = None, *, status: str = "succeeded"
    ) -> dict[str, object]:
        result = lifecycle._submit(tmp_path, *connection, request, artifact=artifact)
        assert result["status"] == status, result
        return result

    def request(operation: str, tenant: str, **fields: object) -> dict[str, object]:
        return lifecycle._request(operation, str(uuid7()), tenantId=tenant, **fields)

    base_slug = f"routine-app-{uuid7().hex[-12:]}"
    new_slug = f"{base_slug}-renamed"
    reserved = f"{base_slug}-reserved"
    tenant, origin = _test_tenant(tmp_path, connection, base_slug)
    peer, peer_origin = _test_tenant(tmp_path, connection, reserved)
    initial = b"tenant before the routine release"
    changed = b"accepted on A and published on B"
    untouched = b"other tenant stays published after rollback"
    first_deploy = submit(request("deploy", tenant), lifecycle._deployment_zip(initial))
    first_deployment = lifecycle._desired_deployment(first_deploy)
    lifecycle._assert_route(host, origin, status=200, body=initial)
    lifecycle._assert_route(host, peer_origin, status=404)
    a_invocation, a_generation, pins = bridge._caddy(host, original)

    guest_directory = host.run("/usr/bin/mktemp -d /root/lowerduckpond-app-test.XXXXXXXX")
    guest = guest_directory.stdout.strip()
    assert guest_directory.rc == 0 and re.fullmatch(
        r"/root/lowerduckpond-app-test\.[a-zA-Z0-9]+", guest
    )
    candidate = _candidate(tmp_path)
    desired = _file_digest(candidate)
    assert desired != original
    bridge._copy(container, baseline, f"{guest}/baseline.tar")
    bridge._copy(container, candidate, f"{guest}/candidate.tar")
    bridge._bootstrap(host, container, guest, tmp_path, current=original)
    same = bridge._approval(
        host, container, guest, tmp_path, mode="routine", pair=(original, original, original)
    )
    no_op = _promote(host, guest, original, original, same, archive="baseline.tar")
    assert no_op["outcome"] == "unchanged"
    assert bridge._caddy(host, original) == (a_invocation, a_generation, pins)
    approved = bridge._approval(
        host, container, guest, tmp_path, mode="routine", pair=(original, desired, original)
    )

    # Keep the accepted A job durable without racing the automatic reconciling
    # timer. B resumes it through the real reconciler and one worker instance.
    assert host.run("/usr/bin/systemctl is-active --quiet %s", _TIMER).rc == 0
    assert host.run("/usr/bin/systemctl stop %s", _TIMER).rc == 0
    try:
        recovery._await_authorization_quiescent(host)
        deploy_request = request("deploy", tenant)
        artifact = lifecycle._deployment_zip(changed)
        job = recovery._issue_artifact_without_handoff(host, deploy_request, artifact)
        result_path = f"{bridge._STATE}/authorization/results/{job}.json"
        assert not host.file(result_path).exists
        assert bridge._selected(host) == original
        first = threading.Event()
        stop = threading.Event()
        with ThreadPoolExecutor(max_workers=1) as executor:
            traffic = executor.submit(_check_live_traffic, host, origin, initial, first, stop)
            try:
                assert first.wait(timeout=15), "no HTTPS baseline sample before promotion"
                assert _promote(host, guest, original, desired, approved)["outcome"] == "committed"
            finally:
                stop.set()
            assert traffic.result() > 1, "did not sample HTTPS continuously during cutover"
        assert bridge._selected(host) == desired
        assert bridge._caddy(host, original) == (a_invocation, a_generation, pins)
        assert not host.file(result_path).exists
        assert host.run("/usr/bin/systemctl start --wait %s", _RECONCILE).rc == 0
        deployed = recovery._await_result(host, job)
        assert deployed["status"] == "succeeded", deployed
        recovery._await_authorization_quiescent(host, job)
    finally:
        assert host.run("/usr/bin/systemctl start %s", _TIMER).rc == 0

    lifecycle._assert_route(host, origin, status=200, body=changed)
    collision = submit(request("rename", tenant, slug=reserved), status="failed")
    assert collision["errorCode"] == "state_drift"
    deployed_on_b = lifecycle._desired_deployment(deployed)
    assert deployed_on_b != first_deployment
    assert _deployments(host, tenant) == {first_deployment, deployed_on_b}
    rename_request = request("rename", tenant, slug=new_slug)
    renamed = submit(rename_request)
    submit(request("deploy", peer), lifecycle._deployment_zip(untouched))
    lifecycle._assert_route(host, f"{base_slug}.lowerduckpond.com", status=404)
    lifecycle._assert_route(
        host, f"{new_slug}.lowerduckpond.com", status=302, redirect=f"https://{origin}/"
    )
    lifecycle._assert_route(host, peer_origin, status=200, body=untouched)
    b_runtime = bridge._caddy(host, original)
    assert b_runtime[1] != a_generation and b_runtime[2] == pins
    durable = host.file(result_path).content
    assert submit(deploy_request, artifact) == deployed == json.loads(durable)
    assert submit(rename_request) == renamed
    assert host.file(result_path).content == durable
    assert _deployments(host, tenant) == {first_deployment, deployed_on_b}
    assert bridge._caddy(host, original) == b_runtime
    # Restart once with H deliberately pinned, after B has published real routes.
    assert host.run("/usr/bin/systemctl restart caddy.service").rc == 0
    restarted = bridge._caddy(host, original)
    assert restarted[0] != b_runtime[0] and restarted[1:] == b_runtime[1:]

    rolled_back = host.run("%s rollback --expect-current %s", bridge._ACTION, desired)
    assert rolled_back.rc == 0, rolled_back.stderr
    assert bridge._selected(host) == original
    assert bridge._caddy(host, original) == restarted
    assert not host.file(_LAUNCH).exists
    lifecycle._assert_route(host, origin, status=200, body=changed)
    lifecycle._assert_route(host, peer_origin, status=200, body=untouched)
    lifecycle._assert_route(host, f"{base_slug}.lowerduckpond.com", status=404)
    lifecycle._assert_route(
        host, f"{new_slug}.lowerduckpond.com", status=302, redirect=f"https://{origin}/"
    )
    assert submit(deploy_request, artifact) == deployed == json.loads(durable)
    assert host.file(result_path).content == durable
    assert submit(rename_request) == renamed
    assert _deployments(host, tenant) == {first_deployment, deployed_on_b}
    assert bridge._caddy(host, original) == restarted
    submit(request("rollback", tenant, deploymentId=first_deployment))
    submit(request("rename", tenant, slug=base_slug))
    lifecycle._assert_route(host, origin, status=200, body=initial)
    lifecycle._assert_route(host, peer_origin, status=200, body=untouched)
