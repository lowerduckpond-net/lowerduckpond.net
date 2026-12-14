"""Opt-in exact historical bridge on an owned, converged installed fixture.

The three explicit inputs are needed only for this one-time bridge. Routine
release fixtures build their own pair and need no private archive or launcher.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

import backup_capture_support as captures
import pytest
import test_backup_identity as backup
import test_lifecycle as lifecycle
from independent_fixture import require_owned_fixture
from lowerduckpond_static_contracts import canonical_json_bytes
from testinfra.backend.docker import DockerBackend
from testinfra.host import Host

from scripts.qualification_context import RUN_ENV, host_name
from scripts.qualification_groups import APP_RELEASE_BRIDGE_BASELINE

_ROOT = Path(__file__).resolve().parents[5]
_A = APP_RELEASE_BRIDGE_BASELINE
_B = "a596eacbeda7fc170f1219e2b1798c1ce49f068151605aa8877e803635170dfa"
_LEGACY = "db7f45ffbeb7d90fb65b5e460e6dcfc06b64c6f4ff88ceeb5de2084ed6b37484"
_INPUTS = {
    "LDP_APP_RELEASE_BRIDGE_A": _A,
    "LDP_APP_RELEASE_BRIDGE_B": _B,
    "LDP_APP_RELEASE_BRIDGE_LEGACY_DECODER": _LEGACY,
}
_LIBEXEC = "/usr/local/libexec/lowerduckpond"
_ARTIFACTS = "/opt/lowerduckpond/static-host-agent"
_STATE = "/var/lib/lowerduckpond/static"
_AUTHORITY = "/var/lib/lowerduckpond/convergence/m3-12"
_ACTION = f"{_LIBEXEC}/host-app-release"
_DECODER = f"{_LIBEXEC}/static-request-decoder"
_GATE = f"{_LIBEXEC}/static-publication-gate"
_RELEASE = "/var/lib/lowerduckpond/app-release"
_NAMESPACE = f"{_STATE}/platform/namespace.json"
_CADDY_FILES = {
    "/etc/systemd/system/caddy.service": 3,
    "/etc/systemd/system/caddy-recovery.service": 1,
    f"{_LIBEXEC}/check-caddy-generation": 1,
    f"{_LIBEXEC}/check-caddy-publication-open": 1,
    f"{_LIBEXEC}/check-caddy-runtime-generation": 1,
}
_EFFECTIVE_PINS = (
    ("caddy.service", "ExecStartPre", "prepare-caddy-generation-start"),
    ("caddy.service", "ExecStart", "launch-caddy-generation"),
    ("caddy.service", "ExecStartPost", "verify-caddy-generation-start"),
    ("caddy-recovery.service", "ExecStart", "recover-caddy-generation-start"),
)
_LAUNCH_FILES = (
    f"{_STATE}/platform/launch.json",
    f"{_AUTHORITY}/admission.json",
    f"{_AUTHORITY}/launch-intent.json",
    f"{_AUTHORITY}/launch-receipt.json",
    f"{_AUTHORITY}/installed-target.json",
)
_NEUTRAL_ABSENT_FILES = (
    *_LAUNCH_FILES,
    f"{_AUTHORITY}/transaction.json",
    f"{_AUTHORITY}/candidate.json",
)


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _inputs() -> tuple[Path, Path, Path]:
    paths = [os.environ.get(key) for key in _INPUTS]
    if not any(paths):
        pytest.skip("exact bridge inputs are private and supplied only for this cutover proof")
    verified = []
    for (name, expected), value in zip(_INPUTS.items(), paths, strict=True):
        assert value is not None, f"all three exact bridge inputs are required, missing {name}"
        path = Path(value)
        assert path.is_absolute() and path.is_file() and not path.is_symlink(), name
        with path.open("rb") as handle:
            assert hashlib.file_digest(handle, "sha256").hexdigest() == expected, name
        verified.append(path)
    return verified[0], verified[1], verified[2]


def _owned_container(host: Host) -> str:
    require_owned_fixture()
    name = host_name()
    assert isinstance(host.backend, DockerBackend) and host.backend.name == name
    result = subprocess.check_output(  # noqa: S603 - inspect the verified owned fixture only
        [
            "/usr/bin/docker",
            "inspect",
            "--format",
            '{{index .Config.Labels "lowerduckpond.qualification.run"}}',
            name,
        ],
        text=True,
        timeout=10,
    )
    assert result.strip() == os.environ[RUN_ENV]
    return name


def _copy(container: str, source: Path, destination: str) -> None:
    assert re.fullmatch(
        r"/root/lowerduckpond-(?:bridge|app-test)\.[a-zA-Z0-9]{8}/[a-zA-Z0-9][a-zA-Z0-9.-]*",
        destination,
    )
    result = subprocess.run(  # noqa: S603 - package staged only into the verified Docker fixture
        ["/usr/bin/docker", "cp", str(source), f"{container}:{destination}"],
        check=False,
        capture_output=True,
        timeout=45,
    )
    assert result.returncode == 0, "copy to the owned fixture failed"
    # The local DinD transport can preserve the controller UID on copy. The
    # installed bootstrap accepts only root-owned inputs under the fixed scratch directory.
    owned = subprocess.run(  # noqa: S603 - bounded to the validated fixture destination
        [
            "/usr/bin/docker",
            "exec",
            container,
            "/usr/bin/chown",
            "--recursive",
            "--no-dereference",
            "--",
            "root:root",
            destination,
        ],
        check=False,
        capture_output=True,
        timeout=15,
    )
    assert owned.returncode == 0, "staged fixture input is not owned by root"


def _root_python(host: Host, script: str, *arguments: str) -> str:
    result = host.run("/usr/bin/python3 -I -B -c %s" + " %s" * len(arguments), script, *arguments)
    assert result.rc == 0, result.stderr
    return result.stdout.strip()


def _selected(host: Host) -> str:
    selected = host.run("/usr/bin/readlink -e %s", f"{_ARTIFACTS}/current")
    assert selected.rc == 0 and selected.stdout.strip().startswith(_ARTIFACTS + "/")
    result = Path(selected.stdout.strip()).name
    assert re.fullmatch("[0-9a-f]{64}", result)
    return result


def _stage_baseline(host: Host, archive: str, legacy: str) -> None:
    previous = _selected(host)
    installed = host.run(
        "%s %s %s %s %s %s",
        f"{_LIBEXEC}/install-static-host-agent-artifact",
        archive,
        _A,
        _ARTIFACTS,
        f"{_LIBEXEC}/verify-static-host-agent-artifact",
        _STATE,
    )
    assert installed.rc == 0, installed.stderr
    # Repin only the existing generated fixture configurations to exact H during
    # setup. The bridge itself must leave these complete files byte-identical.
    _root_python(
        host,
        """
import sys
from pathlib import Path
prior, baseline, *values = sys.argv[1:]
files = [(Path(path), int(count)) for path, count in zip(values[::2], values[1::2], strict=True)]
updates = []
for path, count in files:
    original = path.read_bytes()
    assert original.count(prior.encode()) == count, path
    updates.append((path, original.replace(prior.encode(), baseline.encode())))
for path, raw in updates:
    path.write_bytes(raw)
""",
        previous,
        _A,
        *(value for path, count in _CADDY_FILES.items() for value in (path, str(count))),
    )
    assert host.run("/usr/bin/install -o root -g root -m 0755 %s %s", legacy, _DECODER).rc == 0
    assert host.run("/usr/bin/systemctl daemon-reload").rc == 0
    assert host.run("/usr/bin/systemctl restart caddy.service").rc == 0


def _caddy(host: Host, host_artifact: str = _A) -> tuple[str, str, dict[str, str]]:
    hashes = {}
    for unit, property_name, launcher in _EFFECTIVE_PINS:
        result = host.run("/usr/bin/systemctl show --property=%s --value %s", property_name, unit)
        assert result.rc == 0
        pattern = rf"{_LIBEXEC}/{launcher}\s+([0-9a-f]{{64}})\b"
        assert re.findall(pattern, result.stdout) == [host_artifact], (unit, property_name)
        arguments = [value.strip() for value in re.findall(r"argv\[\]=([^;]+)", result.stdout)]
        assert arguments
        hashes[f"{unit}:{property_name}"] = _digest(canonical_json_bytes(arguments))
        if launcher == "prepare-caddy-generation-start":
            assert f"{_LIBEXEC}/host-restore-gate --caddy" in result.stdout
    for unit in ("caddy.service", "caddy-recovery.service"):
        loaded = host.run("/usr/bin/systemctl show --property=NeedDaemonReload --value %s", unit)
        assert loaded.rc == 0 and loaded.stdout.strip() == "no", unit
        fragments = host.run(
            "/usr/bin/systemctl show --property=FragmentPath --property=DropInPaths --value %s",
            unit,
        )
        assert fragments.rc == 0 and fragments.stdout.split(), unit
        for path in fragments.stdout.split():
            assert Path(path).is_absolute()
            hashes[path] = _digest(host.file(path).content)
    for path, count in _CADDY_FILES.items():
        raw = host.file(path).content
        assert raw.count(host_artifact.encode()) == count, path
        hashes[path] = _digest(raw)
    runtime = _root_python(
        host,
        """
import sys
from hashlib import sha256
from pathlib import Path
sys.path.insert(0, '/opt/lowerduckpond/static-host-agent/current/site-packages')
from lowerduckpond_static_host_agent.caddy_admin import verify_running_caddy
from lowerduckpond_static_host_agent.entrypoints import _open_caddy_control_runtime
with _open_caddy_control_runtime() as runtime, runtime.locked():
    selected = runtime.open_active_verified()
    with selected.generation as generation:
        verify_running_caddy(generation)
        print(sha256(generation.manifest.to_bytes()).hexdigest())
""",
    )
    invocation = host.run("/usr/bin/systemctl show --property=InvocationID --value caddy.service")
    assert invocation.rc == 0 and re.fullmatch("[0-9a-f]{32}", invocation.stdout.strip())
    return invocation.stdout.strip(), runtime, hashes


def _decoder(host: Host, expected_sha: str) -> None:
    assert _digest(host.file(_DECODER).content) == expected_sha
    request = (
        _ROOT / "tests/static-publication/fixtures/accepted/operation-request.json"
    ).read_bytes()
    _root_python(
        host,
        """
import sys
from pathlib import Path
sys.path.insert(0, '/opt/lowerduckpond/static-host-agent/current/site-packages')
from lowerduckpond_static_host_agent.request_decoder import (
    RequestDecodeError, SubprocessRequestDecoder,
)
decoder = SubprocessRequestDecoder(Path('/usr/local/libexec/lowerduckpond/static-request-decoder'))
value, _ = decoder.decode(bytes.fromhex(sys.argv[1]))
assert value == bytes.fromhex(sys.argv[2])
try:
    decoder.decode(b'{')
except RequestDecodeError as error:
    assert str(error) == 'request_invalid'
else:
    raise AssertionError('installed decoder accepted invalid JSON')
""",
        request.hex(),
        canonical_json_bytes(json.loads(request)).hex(),
    )


def _launch(host: Host, *, protected: bool) -> dict[str, str]:
    assert host.run("%s job-issuance", _GATE).rc == 0
    if protected:
        return {path: _digest(host.file(path).content) for path in (*_LAUNCH_FILES, _NAMESPACE)}
    assert all(not host.file(path).exists for path in _NEUTRAL_ABSENT_FILES)
    return {_NAMESPACE: _digest(host.file(_NAMESPACE).content)}


def _prepare_neutral_backup(host: Host) -> None:
    assert all(not host.file(path).exists for path in _NEUTRAL_ABSENT_FILES)
    lifecycle._initialize_namespace(host)
    initialized = host.run("/usr/bin/systemctl start --wait %s", backup.UNIT)
    assert initialized.rc == 0, initialized.stderr
    # Install the ordinary coherent backup and recovery paths only after
    # native repository genesis exists. Keep the last task name on failure.
    installed = lifecycle._run_ansible_reapply(backup_recovery_enabled=True)
    if installed.returncode != 0:
        tasks = re.findall(r"^TASK \[([^]\n]+)\]", lifecycle.plain_output(installed), re.MULTILINE)
        last_task = tasks[-1] if tasks else "unreported"
        pytest.fail(
            f"coherent backup fixture activation exited {installed.returncode} at {last_task}"
        )


def _bootstrap(host: Host, container: str, guest: str, scratch: Path, *, current: str = _A) -> None:
    bundle = scratch / "bootstrap"
    result = subprocess.run(  # noqa: S603 - fixed checkout packaging entry point
        [str(_ROOT / "scripts/release-static-host-agent"), "bundle", "--output", str(bundle)],
        check=False,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, "release bootstrap packaging failed"
    manifest_digest = result.stdout.decode("ascii").strip()
    assert re.fullmatch("[0-9a-f]{64}", manifest_digest)
    _copy(container, bundle, f"{guest}/bootstrap")
    _copy(container, _ROOT / "scripts/stage-static-app-release", f"{guest}/stage")
    stage = host.run(
        "/usr/bin/python3 -I -B %s --bundle %s --manifest-sha256 %s "
        "--expect-current %s --host-sha256 %s",
        f"{guest}/stage",
        f"{guest}/bootstrap",
        manifest_digest,
        current,
        _digest(host.file("/etc/machine-id").content),
    )
    assert stage.rc == 0, stage.stderr


def _approval(  # noqa: PLR0913 - fixture transport and release authority are explicit
    host: Host,
    container: str,
    guest: str,
    scratch: Path,
    *,
    mode: str = "bridge",
    pair: tuple[str, str, str] = (_A, _B, _A),
) -> str:
    current, target, host_artifact = pair
    ca = lifecycle.ORIGIN_PULL_CA_CERTIFICATE
    cert = lifecycle.ORIGIN_PULL_CLIENT_CERTIFICATE
    key = lifecycle.ORIGIN_PULL_CLIENT_KEY
    body = host.file("/srv/lowerduckpond/fixture/index.html").content
    lifecycle._prepare_edge_probe(host)
    lifecycle._assert_route(host, "lowerduckpond.net", status=200, body=body)
    probe = canonical_json_bytes(
        {
            "hostname": "lowerduckpond.net",
            "sha256": _digest(body),
            "address": "127.0.0.1",
            "ca": ca,
            "cert": cert,
            "key": key,
            "path": "/",
        }
    )
    probe_file = scratch / "probe.json"
    probe_file.write_bytes(probe)
    probe_file.chmod(0o600)
    _copy(container, probe_file, f"{guest}/probe.json")
    assert (
        host.run(
            "/usr/bin/install -o root -g root -m 0600 %s %s",
            f"{guest}/probe.json",
            f"{_RELEASE}/probe.json",
        ).rc
        == 0
    )
    approval = canonical_json_bytes(
        {
            "format": "lowerduckpond-app-release-approval-v1",
            "mode": mode,
            "current": current,
            "target": target,
            "caddyArtifact": host_artifact,
            "hostIdentitySha256": _digest(host.file("/etc/machine-id").content),
            "probeSha256": _digest(probe),
        }
    )
    approval_file = scratch / "approval.json"
    approval_file.write_bytes(approval)
    approval_file.chmod(0o600)
    _copy(container, approval_file, f"{guest}/approval.json")
    return _digest(approval)


def _backup_and_restore(
    host: Host, expected_artifact: str, original_authority: dict[str, str]
) -> str:
    assert _selected(host) == expected_artifact
    listing = "snapshots --json --tag lowerduckpond-static-backup"
    before = {entry["id"] for entry in json.loads(backup._restic(host, listing))}
    captured = host.run("/usr/bin/systemctl start %s", captures.BACKUP_UNIT)
    assert captured.rc == 0, "installed coherent backup failed after promotion"
    after = {entry["id"] for entry in json.loads(backup._restic(host, listing))}
    (snapshot,) = after - before
    assert re.fullmatch("[0-9a-f]{64}", snapshot)
    descriptor = captures.restore_and_measure(host, snapshot)
    artifact = descriptor["artifactDigest"]
    assert isinstance(artifact, dict) and artifact["value"] == expected_artifact
    assert (
        _digest(backup._restic(host, f"dump {snapshot} {_NAMESPACE}").encode())
        == original_authority[_NAMESPACE]
    )
    original_launch = original_authority.get(_LAUNCH_FILES[0])
    if original_launch is None:
        assert descriptor["launchDigest"] is None
    else:
        assert descriptor["launchDigest"] is not None
        assert (
            _digest(backup._restic(host, f"dump {snapshot} {_LAUNCH_FILES[0]}").encode())
            == original_launch
        )
    assert host.run("%s --ordinary", f"{_LIBEXEC}/host-restore-gate").rc == 0
    return snapshot


def _read_b_descriptor_with_a(host: Host, snapshot: str) -> None:
    restored = backup._restic(host, f"dump {snapshot} {captures.DESCRIPTOR}")
    _root_python(
        host,
        """
import sys
sys.path.insert(0, '/opt/lowerduckpond/static-host-agent/current/site-packages')
from lowerduckpond_static_host_agent.backup_descriptor import decode_backup_descriptor
descriptor = decode_backup_descriptor(bytes.fromhex(sys.argv[1]))
assert descriptor['artifactDigest']['value'] == sys.argv[2]
""",
        restored.encode().hex(),
        _B,
    )


def test_installed_exact_app_release_bridge(host: Host, tmp_path: Path) -> None:
    archive_a, archive_b, legacy = _inputs()
    container = _owned_container(host)
    launch_mode = os.environ.get("LDP_APP_RELEASE_BRIDGE_REQUIRE_LAUNCH", "0")
    assert launch_mode in {"0", "1"}
    protected_launch = launch_mode == "1"
    if not protected_launch:
        _prepare_neutral_backup(host)
        print("Exact bridge fixture uses native backup with no production launch records")
    original_launch = _launch(host, protected=protected_launch)
    guest_dir = host.run("/usr/bin/mktemp -d /root/lowerduckpond-bridge.XXXXXXXX")
    assert guest_dir.rc == 0
    guest = guest_dir.stdout.strip()
    assert re.fullmatch(r"/root/lowerduckpond-bridge\.[a-zA-Z0-9]+", guest)
    _copy(container, archive_a, f"{guest}/A.tar")
    _copy(container, archive_b, f"{guest}/B.tar")
    _copy(container, legacy, f"{guest}/legacy")
    _stage_baseline(host, f"{guest}/A.tar", f"{guest}/legacy")
    _bootstrap(host, container, guest, tmp_path)
    assert _selected(host) == _A
    assert _launch(host, protected=protected_launch) == original_launch
    first_invocation, generation, pinned_files = _caddy(host)
    _decoder(host, _LEGACY)

    approved = _approval(host, container, guest, tmp_path)
    plan = host.run(
        "%s plan --archive %s --sha256 %s --expect-current %s --approval %s --approval-sha256 %s",
        _ACTION,
        f"{guest}/B.tar",
        _B,
        _A,
        f"{guest}/approval.json",
        approved,
    )
    assert plan.rc == 0, plan.stderr
    plan_digest = json.loads(plan.stdout)["planSha256"]
    assert re.fullmatch("[0-9a-f]{64}", plan_digest)
    started = time.monotonic()
    applied = host.run("%s apply --plan-sha256 %s", _ACTION, plan_digest)
    assert applied.rc == 0, applied.stderr
    print(f"Exact A to B cutover took {time.monotonic() - started:.3f}s")
    assert _selected(host) == _B
    second_invocation, loaded, effective = _caddy(host)
    assert second_invocation != first_invocation
    assert (loaded, effective) == (generation, pinned_files)
    canonical = _ROOT / "config/ansible/roles/static_operator/files/static-request-decoder"
    _decoder(host, _digest(canonical.read_bytes()))
    assert _launch(host, protected=protected_launch) == original_launch
    snapshot = _backup_and_restore(host, _B, original_launch)

    started = time.monotonic()
    rollback = host.run("%s rollback --expect-current %s", _ACTION, _B)
    assert rollback.rc == 0, rollback.stderr
    print(f"Exact B to A rollback took {time.monotonic() - started:.3f}s")
    assert _selected(host) == _A
    assert _caddy(host) == (second_invocation, generation, pinned_files)
    _decoder(host, _LEGACY)
    assert _launch(host, protected=protected_launch) == original_launch
    _read_b_descriptor_with_a(host, snapshot)
    assert _backup_and_restore(host, _A, original_launch) != snapshot
    assert _launch(host, protected=protected_launch) == original_launch
