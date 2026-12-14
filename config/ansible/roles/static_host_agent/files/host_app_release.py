"""Fixed root controller for an exact, reversible host-agent release pair."""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from runpy import run_path

ROOT = Path("/var/lib/lowerduckpond/app-release")
LIB = Path("/usr/local/libexec/lowerduckpond")
INSTALL = Path("/opt/lowerduckpond/static-host-agent")
STATE = Path("/var/lib/lowerduckpond/static")
REPOSITORY = Path("/var/cache/lowerduckpond-backup/repository.lock")
SELECTION = INSTALL / "selection.lock"
CADDY = Path("/etc/caddy")
SYSTEMCTL = "/usr/bin/systemctl"
CONTROLLER_UNIT = "lowerduckpond-app-release.service"
APPROVAL_FORMAT = "lowerduckpond-app-release-approval-v1"
BRIDGE_A = "3ce7c11db1aa07f6d8cd226de727f36b930d54ec6821176961982d4fa125d83a"
BRIDGE_B = "a596eacbeda7fc170f1219e2b1798c1ce49f068151605aa8877e803635170dfa"
BRIDGE_DECODER = "db7f45ffbeb7d90fb65b5e460e6dcfc06b64c6f4ff88ceeb5de2084ed6b37484"
APP_MODULES = frozenset(
    f"site-packages/lowerduckpond_static_host_agent/{name}.py"
    for name in ("deployment_handler", "route_handler", "route_prepare", "request_decoder")
)
CHECKERS = {
    "check-caddy-generation": "--authoritative-check",
    "check-caddy-publication-open": "--publication-open-check",
    "check-caddy-runtime-generation": "--runtime-authoritative-check",
}
CADDY_COMMANDS = {
    "caddy.service": {
        "ExecStartPre": "prepare-caddy-generation-start",
        "ExecStart": "launch-caddy-generation",
        "ExecStartPost": "verify-caddy-generation-start",
    },
    "caddy-recovery.service": {"ExecStart": "recover-caddy-generation-start"},
}
TRIGGERS = (
    "lowerduckpond-static-reconcile.timer",
    "lowerduckpond-static-emergency-reconcile.timer",
    "lowerduckpond-backup.timer",
    "lowerduckpond-backup-maintenance.timer",
    "lowerduckpond-audit-verify.timer",
    "lowerduckpond-audit-rotate.timer",
    "lowerduckpond-archive-export.socket",
    "lowerduckpond-archive-construction.socket",
    "lowerduckpond-archive-cleanup.socket",
)
WRITER_UNITS = (
    "lowerduckpond-static-worker@.service",
    "lowerduckpond-static-reconcile.service",
    "lowerduckpond-static-emergency-reconcile.service",
    "lowerduckpond-backup.service",
    "lowerduckpond-backup-maintenance.service",
    "lowerduckpond-backup-identity.service",
    "lowerduckpond-audit-initialize.service",
    "lowerduckpond-audit-verify.service",
    "lowerduckpond-audit-rotate.service",
    "lowerduckpond-archive-export@.service",
    "lowerduckpond-archive-construction@.service",
    "lowerduckpond-archive-cleanup@.service",
    "lowerduckpond-host-restore.service",
    "lowerduckpond-host-restore-archive-private.service",
    "lowerduckpond-host-restore-archive-installed.service",
)
SANDBOXED_WRITERS = frozenset(
    name for name in WRITER_UNITS if "archive" in name or "static-" in name
)
REQUIRED_WRITERS = frozenset(name for name in WRITER_UNITS if "-restore-archive-" not in name)
PRIVATE_DIRECTORY_MODE = 0o700
LOCK_MODE = 0o600
CADDY_REFERENCE_MODE = 0o640
CADDY_REFERENCE_LIMIT = 128
CADDY_CHECKER_MIN_ARGUMENTS = 7
DECODER_LIMIT = 16384
HEX = re.compile(r"[a-f0-9]{64}")
TRANSACTION = re.compile(r"[a-f0-9]{32}")


class ReleaseError(RuntimeError):
    """An unsafe or unsupported release state."""


def require(condition: object, message: str) -> None:
    if not condition:
        raise ReleaseError(message)


def canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def protected_directory(path: Path, *, private: bool = False) -> None:
    metadata = path.lstat()
    require(
        path.is_absolute()
        and path.resolve(strict=True) == path
        and stat.S_ISDIR(metadata.st_mode)
        and (metadata.st_uid, metadata.st_gid) == (0, 0)
        and not metadata.st_mode & 0o022
        and (not private or stat.S_IMODE(metadata.st_mode) == PRIVATE_DIRECTORY_MODE),
        "unsafe-release-directory",
    )


def file_bytes(path: Path, mode: int, limit: int = 1024 * 1024) -> bytes:
    require(path.is_absolute() and path.resolve(strict=True) == path, "unsafe-release-file")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        opened = os.fstat(source.fileno())
        require(
            stat.S_ISREG(opened.st_mode)
            and (opened.st_uid, opened.st_gid, opened.st_nlink) == (0, 0, 1)
            and stat.S_IMODE(opened.st_mode) == mode
            and 0 < opened.st_size <= limit,
            "unsafe-release-file",
        )
        raw = source.read(limit + 1)
        final = path.lstat()
        require(
            len(raw) == opened.st_size
            and (opened.st_dev, opened.st_ino, opened.st_ctime_ns)
            == (final.st_dev, final.st_ino, final.st_ctime_ns),
            "release-file-changed",
        )
    return raw


def json_document(raw: bytes) -> dict:
    value = json.loads(raw)
    require(isinstance(value, dict), "release-document-invalid")
    return value


def sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path: Path, raw: bytes, *, mode: int = 0o600) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".release-", delete=False) as handle:
        temporary = Path(handle.name)
        try:
            os.fchmod(handle.fileno(), mode)
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
            temporary.replace(path)
            sync_directory(path.parent)
        finally:
            temporary.unlink(missing_ok=True)


def remove(path: Path) -> None:
    path.unlink(missing_ok=True)
    sync_directory(path.parent)


def record(name: str) -> dict:
    return json_document(file_bytes(ROOT / name, 0o600))


def save(name: str, content: dict) -> None:
    atomic_write(ROOT / name, canonical(content))


def exists(name: str) -> bool:
    return os.path.lexists(ROOT / name)


@contextmanager
def held_lock(path: Path, *, mode: int = fcntl.LOCK_EX) -> Iterator[int]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        named = path.lstat()
        require(
            stat.S_ISREG(opened.st_mode)
            and (opened.st_uid, opened.st_gid, opened.st_size, opened.st_nlink) == (0, 0, 0, 1)
            and stat.S_IMODE(opened.st_mode) == LOCK_MODE
            and (opened.st_dev, opened.st_ino) == (named.st_dev, named.st_ino),
            "unsafe-release-lock",
        )
        fcntl.flock(fd, mode | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def require_idle_control() -> None:
    require(not exists("pending.json"), "app-release-recovery-required")
    require(not exists("full-owner"), "full-configuration-unsettled")


@contextmanager
def configuration_owner() -> Iterator[int]:
    protected_directory(ROOT, private=True)
    with held_lock(ROOT / "controller.lock") as descriptor:
        require_idle_control()
        yield descriptor


def command(*argv: str, timeout: int = 60) -> bytes:
    result = subprocess.run(argv, capture_output=True, check=False, timeout=timeout)  # noqa: S603 - fixed administrative call sites
    if result.returncode:
        name = Path(argv[0]).name
        detail = result.stderr.strip() if name.startswith("check-") else b""
        if re.fullmatch(rb"[a-z_]{1,70}", detail):
            raise ReleaseError(f"{name}-refused:{detail.decode()}")
        raise ReleaseError(f"{name}-refused:{result.returncode}")
    return result.stdout


def property_value(unit: str, key: str) -> str:
    return command(SYSTEMCTL, "show", "--value", "--property", key, unit).decode().strip()


def selected() -> str:
    link = INSTALL / "current"
    metadata = link.lstat()
    target = link.readlink()
    require(
        stat.S_ISLNK(metadata.st_mode)
        and (metadata.st_uid, metadata.st_gid) == (0, 0)
        and target.parent == INSTALL
        and HEX.fullmatch(target.name)
        and target.resolve(strict=True) == target,
        "app-selector-unsafe",
    )
    return target.name


def manifest(artifact: str) -> dict:
    require(HEX.fullmatch(artifact), "artifact-digest-invalid")
    root = INSTALL / artifact
    protected_directory(root)
    command(str(LIB / "verify-static-host-agent-artifact"), str(root))
    return json_document(file_bytes(root / "artifact-manifest.json", 0o444))


def caddy_contract(h: str) -> dict:
    values = {}
    for unit, commands in CADDY_COMMANDS.items():
        require(property_value(unit, "NeedDaemonReload") == "no", "caddy-unit-reload-pending")
        for key in ("FragmentPath", "DropInPaths"):
            paths = property_value(unit, key).split()
            values[f"{unit}:{key}"] = {
                path: digest(file_bytes(Path(path), 0o644, 131072)) for path in paths
            }
        for prop, tool in commands.items():
            effective = property_value(unit, prop)
            match = re.findall(r"argv\[\]=([^;]+)", effective)
            expected = f"{LIB / tool} {h}"
            require(
                sum(item.strip() == expected for item in match) == 1,
                "effective-caddy-pin-changed",
            )
            if unit == "caddy.service" and prop == "ExecStartPre":
                require(
                    f"{LIB / 'host-restore-gate'} --caddy" in [item.strip() for item in match],
                    "caddy-restore-gate-missing",
                )
            values[f"{unit}:{prop}"] = [item.strip() for item in match]
            values[tool] = digest(file_bytes(LIB / tool, 0o755, 32768))
    checker_args = None
    for tool, mode in CHECKERS.items():
        raw = file_bytes(LIB / tool, 0o755, 8192)
        args = shlex.split(raw.decode().replace("\\\n", " "))
        end = args.index("exec")
        actual = args[end + 1 :]
        require(
            actual[:3] == [str(LIB / "bootstrap-caddy-generation"), h, mode]
            and len(actual) >= CADDY_CHECKER_MIN_ARGUMENTS,
            "rendered-caddy-checker-pin-changed",
        )
        if checker_args is None:
            checker_args = actual[3:]
        require(checker_args == actual[3:], "rendered-caddy-checker-arguments-differ")
        values[tool] = digest(raw)
    require(checker_args is not None, "missing-caddy-checker-arguments")
    values["arguments"] = checker_args
    return values


def verify_restore() -> None:
    command(str(LIB / "host-restore-gate"), "--ordinary")


def launch_state() -> dict:
    authority = Path("/var/lib/lowerduckpond/convergence/m3-12")
    paths = (
        (STATE / "platform" / "launch.json", 0o600),
        (authority / "transaction.json", 0o600),
        (authority / "candidate.json", 0o600),
        (authority / "admission.json", 0o600),
        (authority / "launch-intent.json", 0o600),
        (authority / "launch-receipt.json", 0o600),
    )
    return {
        str(path): digest(file_bytes(path, mode)) if os.path.lexists(path) else None
        for path, mode in paths
    }


def approve_pair(approval: dict) -> None:
    a = approval["current"]
    b = approval["target"]
    h = approval["caddyArtifact"]
    old = manifest(a)
    new = old if a == b else manifest(b)
    manifest(h)
    if approval["mode"] == "bridge":
        require((a, b, h) == (BRIDGE_A, BRIDGE_B, BRIDGE_A), "bridge-pair-mismatch")
        require(
            digest(file_bytes(LIB / "static-request-decoder", 0o755, 16384)) == BRIDGE_DECODER,
            "legacy-decoder-mismatch",
        )
        return
    require(approval["mode"] == "routine", "release-mode-invalid")
    require(old["uv_lock_sha256"] == new["uv_lock_sha256"], "dependencies-require-full-path")
    require(old["python"] == new["python"], "python-target-requires-full-path")
    prior = {entry["path"]: entry for entry in old["files"]}
    candidate = {entry["path"]: entry for entry in new["files"]}
    require(prior.keys() == candidate.keys(), "installed-inventory-requires-full-path")
    changed = {name for name in prior if prior[name] != candidate[name]}
    require(changed <= APP_MODULES, "installed-interface-requires-full-path")
    require(
        file_bytes(LIB / "static-request-decoder", 0o755, 16384)
        == file_bytes(ROOT / "canonical-decoder", 0o600, 16384),
        "decoder-bridge-required",
    )


def hostname_valid(name: str) -> bool:
    return re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", name) is not None


_LOADED_CHECK = """
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from lowerduckpond_static_host_agent.caddy_admin import verify_running_caddy
from lowerduckpond_static_host_agent.entrypoints import _open_caddy_control_runtime
with _open_caddy_control_runtime() as runtime, runtime.locked():
    with runtime.open_verified_generation(runtime.read_active()) as generation:
        verify_running_caddy(generation)
"""


def verify_health(plan: dict, app: str) -> None:
    approval = plan["approval"]
    h = approval["caddyArtifact"]
    require(selected() == app, "health-check-selected-artifact-changed")
    require(caddy_contract(h) == plan["caddy"], "health-check-caddy-contract-changed")
    require(launch_state() == plan["launch"], "health-check-launch-authority-changed")
    verify_restore()
    require(property_value("caddy.service", "ActiveState") == "active", "caddy-not-active")
    for runner in (h, app) if h != app else (h,):
        result = command(
            str(LIB / "bootstrap-caddy-generation"),
            runner,
            "--runtime-authoritative-check",
            *plan["caddy"]["arguments"],
        )
        require(result.strip() == b"current", "loaded-caddy-generation-unverified")
    command("/usr/bin/python3", "-I", "-B", "-c", _LOADED_CHECK, str(INSTALL / h / "site-packages"))
    require(
        command(str(LIB / "static-publication-gate"), "release-readback").decode().strip()
        == plan["policy"],
        "publication-authority-changed",
    )
    verify_https(approval["probeSha256"])


def verify_https(expected: str) -> None:
    raw = file_bytes(ROOT / "probe.json", 0o600, 8192)
    require(digest(raw) == expected, "reviewed-https-probe-changed")
    probe = json_document(raw)
    require(
        set(probe) == {"hostname", "address", "sha256", "ca", "cert", "key", "path"},
        "invalid-https-probe",
    )
    hostname = probe["hostname"]
    path = probe["path"]
    require(
        hostname_valid(hostname)
        and re.fullmatch(r"/[a-zA-Z0-9_.~/-]*", path)
        and not path.startswith("//")
        and HEX.fullmatch(probe["sha256"]),
        "invalid-https-probe",
    )
    command_line = [
        "/usr/bin/curl",
        "-q",
        "--noproxy",
        "*",
        "--fail",
        "--silent",
        "--show-error",
        "--max-time",
        "15",
        "--max-filesize",
        "1048576",
        "--proto",
        "=https",
    ]
    address = probe["address"]
    if address is not None:
        ip = ipaddress.ip_address(address)
        address = f"[{ip}]" if isinstance(ip, ipaddress.IPv6Address) else str(ip)
        command_line.extend(("--resolve", f"{hostname}:443:{address}"))
    require((probe["cert"] is None) == (probe["key"] is None), "invalid-https-client-pair")
    require(
        probe["key"] is None or (address is not None and ip.is_loopback),
        "client-key-needs-loopback",
    )
    for field, flag in (("ca", "--cacert"), ("cert", "--cert"), ("key", "--key")):
        if probe[field] is not None:
            material = Path(probe[field])
            require(
                material.is_absolute() and material.resolve(strict=True) == material,
                "invalid-https-trust-path",
            )
            command_line.extend((flag, str(material)))
    body = command(*command_line, f"https://{hostname}{path}", timeout=20)
    require(digest(body) == probe["sha256"], "https-content-digest-mismatch")


def checked_approval(path: Path, expected: str) -> dict:
    raw = file_bytes(path, 0o600, 8192)
    require(digest(raw) == expected, "reviewed-release-approval-changed")
    approval = json_document(raw)
    require(
        set(approval)
        == {
            "format",
            "mode",
            "hostIdentitySha256",
            "current",
            "target",
            "caddyArtifact",
            "probeSha256",
        }
        and approval["format"] == APPROVAL_FORMAT
        and approval["hostIdentitySha256"] == digest(Path("/etc/machine-id").read_bytes())
        and all(
            HEX.fullmatch(approval[key])
            for key in ("current", "target", "caddyArtifact", "probeSha256")
        ),
        "release-approval-invalid",
    )
    return approval


def make_plan(args: argparse.Namespace) -> dict:
    approval = checked_approval(args.approval, args.approval_sha256)
    require(
        (args.expect_current, args.sha256) == (approval["current"], approval["target"])
        and selected() == args.expect_current,
        "reviewed-release-pair-changed",
    )
    protected_directory(args.archive.parent, private=True)
    require(
        args.archive.is_absolute()
        and args.archive.resolve(strict=True) == args.archive
        and stat.S_ISREG(args.archive.lstat().st_mode),
        "release-archive-path-unsafe",
    )
    command(
        str(LIB / "install-static-host-agent-artifact"),
        str(args.archive),
        args.sha256,
        str(INSTALL),
        str(LIB / "verify-static-host-agent-artifact"),
        str(STATE),
        "--stage-only",
        timeout=180,
    )
    approve_pair(approval)
    plan = {
        "approval": approval,
        "approvalSha256": args.approval_sha256,
        "caddy": caddy_contract(approval["caddyArtifact"]),
        "launch": launch_state(),
        "policy": command(str(LIB / "static-publication-gate"), "release-readback")
        .decode()
        .strip(),
        "transaction": uuid.uuid4().hex,
    }
    verify_health(plan, approval["current"])
    key = digest(canonical(plan))
    save(f"plan-{key}.json", plan)
    return {"planSha256": key, "transaction": plan["transaction"]}


def active_reference() -> str:
    path = CADDY / "active"
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        metadata = os.fstat(handle.fileno())
        require(
            stat.S_ISREG(metadata.st_mode)
            and metadata.st_uid == 0
            and metadata.st_nlink == 1
            and stat.S_IMODE(metadata.st_mode) == CADDY_REFERENCE_MODE
            and 0 < metadata.st_size <= CADDY_REFERENCE_LIMIT,
            "caddy-active-reference-invalid",
        )
        raw = handle.read(129)
        require(
            len(raw) == metadata.st_size and path.stat().st_ino == metadata.st_ino,
            "caddy-active-reference-changed",
        )
    return digest(raw)


def trigger_snapshot() -> dict[str, bool]:
    states = {}
    for unit in TRIGGERS:
        loaded = property_value(unit, "LoadState")
        if loaded == "not-found":
            continue
        require(loaded == "loaded", "trigger-definition-unavailable")
        state = property_value(unit, "ActiveState")
        require(state in {"active", "inactive"}, "release-trigger-not-settled")
        states[unit] = state == "active"
    return states


def reconcile_triggers(states: dict[str, bool]) -> None:
    for unit, should_be_active in states.items():
        require(unit in TRIGGERS, "unreviewed-release-trigger")
        state = property_value(unit, "ActiveState")
        if should_be_active and state != "active":
            command(SYSTEMCTL, "start", unit, timeout=120)
        elif not should_be_active and state != "inactive":
            command(SYSTEMCTL, "stop", unit, timeout=120)
    require(trigger_snapshot() == states, "release-trigger-restoration-incomplete")


def drop_in(unit: str) -> bytes:
    condition = f"[Unit]\nConditionPathExists=!{ROOT / 'writers-paused'}\n"
    if unit in SANDBOXED_WRITERS:
        condition += f"\n[Service]\nBindReadOnlyPaths={ROOT}\n"
    return condition.encode()


def probe_unit(unit: str) -> str:
    return unit.replace("@.service", "@app-release-check.service")


def verify_writer_fences() -> None:
    installed = set()
    for unit in WRITER_UNITS:
        instance = probe_unit(unit)
        if property_value(instance, "LoadState") == "not-found":
            continue
        expected = Path("/etc/systemd/system") / f"{unit}.d" / "50-app-release.conf"
        require(
            file_bytes(expected, 0o644, 4096) == drop_in(unit)
            and str(expected) in property_value(instance, "DropInPaths").split()
            and property_value(instance, "NeedDaemonReload") == "no",
            "app-release-writer-fence-not-loaded",
        )
        if unit in SANDBOXED_WRITERS:
            bindings = property_value(instance, "BindReadOnlyPaths").split()
            require(
                any(item.split(":", 1)[0] == str(ROOT) for item in bindings),
                "app-release-writer-state-not-bound",
            )
        installed.add(unit)
    require(installed >= REQUIRED_WRITERS, "app-release-worker-footprint-incomplete")


@contextmanager
def runtime_locks() -> Iterator[int]:
    # Never wait in the kernel behind an operator whose worker still needs SH.
    while True:
        with ExitStack() as stack:
            try:
                stack.enter_context(held_lock(REPOSITORY))
                descriptor = stack.enter_context(held_lock(SELECTION))
            except BlockingIOError:
                pass
            else:
                yield descriptor
                return
        time.sleep(0.25)


def drain_writers(pending: dict) -> None:
    verify_restore()
    with runtime_locks():
        require(selected() == pending["prior"], "app-changed-during-drain")
        pending["generation"] = active_reference()
        save("pending.json", pending)
        atomic_write(ROOT / "writers-paused", b"paused\n")
    for unit in pending["triggers"]:
        if property_value(unit, "ActiveState") != "inactive":
            command(SYSTEMCTL, "stop", unit, timeout=120)
            pending["stopped"].append(unit)
            save("pending.json", pending)


_CLAIM_CHECK = """
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from lowerduckpond_static_host_agent.locks import LockMode
from lowerduckpond_static_host_agent.repository import StateRepository, StateRecordPath
with StateRepository(Path(sys.argv[2]), expected_owner=0) as repository:
    with repository.transaction(mode=LockMode.EXCLUSIVE, blocking=False) as transaction:
        inventory = transaction.measure_authorization_records()
        for job_id in inventory.job_ids:
            job = transaction.read(StateRecordPath.authorization_job(job_id)).document
            if job["phase"] == "claimed":
                raise SystemExit(75)
"""


def selection_change(pending: dict, target: str, decoder: bytes | None) -> None:
    # This subprocess-free part is the only place both runtime locks are held.
    with runtime_locks() as descriptor:
        require(exists("writers-paused"), "selection-without-writer-fence")
        current = selected()
        require(current in {pending["prior"], pending["target"]}, "selection-recovery-mismatch")
        if current != target:
            command(
                "/usr/bin/python3",
                "-I",
                "-B",
                "-c",
                _CLAIM_CHECK,
                str(INSTALL / current / "site-packages"),
                str(STATE),
            )
        installer = LIB / "install-static-host-agent-artifact"
        file_bytes(installer, 0o755, 128 * 1024)
        select = run_path(str(installer))["select_destination_locked"]
        select(INSTALL, INSTALL / target, STATE, descriptor)
        if decoder is not None:
            require(0 < len(decoder) <= DECODER_LIMIT, "decoder-recovery-bytes-invalid")
            atomic_write(LIB / "static-request-decoder", decoder, mode=0o755)


def assert_generation(pending: dict) -> None:
    if pending["generation"] is not None:
        require(
            active_reference() == pending["generation"], "loaded-generation-changed-during-release"
        )


def complete(pending: dict, outcome: str) -> dict:
    if pending["phase"] != "resuming":
        # The release choice is durable before triggers or application writers resume.
        pending["phase"] = "resuming"
        pending["outcome"] = outcome
        save("pending.json", pending)
    require(pending["outcome"] == outcome, "release-recovery-outcome-changed")
    remove(ROOT / "writers-paused")
    # Persistent timer catch-up can now run against the committed app.
    reconcile_triggers(pending["triggers"])
    remove(ROOT / "intake-closed")
    receipt = {
        "transaction": pending["transaction"],
        "outcome": outcome,
        "current": pending["target"] if outcome == "committed" else pending["prior"],
        "caddyArtifact": pending["plan"]["approval"]["caddyArtifact"],
    }
    if outcome == "committed":
        if pending["operation"] == "apply":
            save(
                "rollback.json",
                {
                    "plan": pending["plan"],
                    "from": pending["prior"],
                    "to": pending["target"],
                    "decoder": pending["priorDecoder"],
                },
            )
        else:
            remove(ROOT / "rollback.json")
    save(f"result-{pending['transaction']}.json", receipt)
    if pending["planKey"] is not None:
        save(f"result-plan-{pending['planKey']}.json", receipt)
    remove(ROOT / "pending.json")
    return receipt


def recover_pending(pending: dict) -> dict:
    phase = pending["phase"]
    if phase == "resuming":
        return complete(pending, pending["outcome"])
    if phase == "committed":
        verify_health(pending["plan"], pending["target"])
        assert_generation(pending)
        return complete(pending, "committed")
    require(phase == "uncommitted", "app-release-journal-invalid")
    if exists("writers-paused"):
        manifest(pending["prior"])
        original = pending["priorDecoder"]
        selection_change(
            pending, pending["prior"], base64.b64decode(original) if original else None
        )
    require(selected() == pending["prior"], "prior-selection-not-recovered")
    if exists("writers-paused") and property_value("caddy.service", "ActiveState") != "active":
        command(SYSTEMCTL, "start", "caddy.service", timeout=120)
    verify_health(pending["plan"], pending["prior"])
    assert_generation(pending)
    return complete(pending, "restored")


def change_release(
    plan: dict, *, plan_key: str | None = None, previous: dict | None = None
) -> dict:
    approval = plan["approval"]
    require(
        approval["hostIdentitySha256"] == digest(Path("/etc/machine-id").read_bytes()),
        "release-plan-host-changed",
    )
    a, b = approval["current"], approval["target"]
    prior, target = (b, a) if previous is not None else (a, b)
    operation = "rollback" if previous is not None else "apply"
    require(selected() == prior, "release-source-changed")
    verify_writer_fences()
    verify_health(plan, prior)
    if previous is None:
        approve_pair(plan["approval"])
    else:
        manifest(target)
    transaction = plan["transaction"] if previous is None else uuid.uuid4().hex
    if target == prior:
        result = {"transaction": transaction, "outcome": "unchanged", "current": prior}
        if plan_key is not None:
            save(f"result-plan-{plan_key}.json", result)
        return result
    bridge = plan["approval"]["mode"] == "bridge"
    original = (
        base64.b64encode(file_bytes(LIB / "static-request-decoder", 0o755, 16384)).decode()
        if bridge
        else None
    )
    decoder = None
    if bridge:
        decoder = (
            base64.b64decode(previous["decoder"], validate=True)
            if previous is not None
            else file_bytes(ROOT / "canonical-decoder", 0o600, 16384)
        )
        if previous is not None:
            require(digest(decoder) == BRIDGE_DECODER, "saved-legacy-decoder-mismatch")
    pending = {
        "plan": plan,
        "planKey": plan_key,
        "transaction": transaction,
        "phase": "uncommitted",
        "operation": operation,
        "triggers": trigger_snapshot(),
        "stopped": [],
        "generation": None,
        "prior": prior,
        "target": target,
        "priorDecoder": original,
    }
    with held_lock(SELECTION, mode=fcntl.LOCK_SH):
        require(selected() == prior, "release-source-changed-before-reservation")
        save("pending.json", pending)
        atomic_write(ROOT / "intake-closed", b"closed\n")
    try:
        drain_writers(pending)
        selection_change(pending, target, decoder)
        if bridge and operation == "apply":
            command(SYSTEMCTL, "restart", "caddy.service", timeout=120)
        verify_health(plan, target)
        assert_generation(pending)
    except (OSError, ValueError, ReleaseError, subprocess.SubprocessError, SystemExit) as error:
        pending["failure"] = str(error) if isinstance(error, ReleaseError) else type(error).__name__
        save("pending.json", pending)
        try:
            recover_pending(pending)
        except (OSError, ValueError, ReleaseError, subprocess.SubprocessError, SystemExit) as error:
            raise ReleaseError(
                f"app-release-recovery-required:{transaction}:{type(error).__name__}"
            ) from None
        raise ReleaseError(f"app-release-restored:{transaction}:{pending['failure']}") from None
    pending["phase"] = "committed"
    save("pending.json", pending)
    return complete(pending, "committed")


def parser() -> argparse.ArgumentParser:
    interface = argparse.ArgumentParser()
    verbs = interface.add_subparsers(dest="verb", required=True)
    plan = verbs.add_parser("plan")
    plan.add_argument("--archive", type=Path, required=True)
    plan.add_argument("--sha256", required=True)
    plan.add_argument("--expect-current", required=True)
    plan.add_argument("--approval", type=Path, required=True)
    plan.add_argument("--approval-sha256", required=True)
    verbs.add_parser("apply").add_argument("--plan-sha256", required=True)
    verbs.add_parser("rollback").add_argument("--expect-current", required=True)
    verbs.add_parser("recover").add_argument("--transaction", required=True)
    verbs.add_parser("status")
    verbs.add_parser("full-guard")
    verbs.add_parser("full-owner").add_argument("--recover-after-boot", action="store_true")
    return interface


def service_action() -> bool:
    return f"0::/system.slice/{CONTROLLER_UNIT}\n" == Path("/proc/self/cgroup").read_text()


def full_owner(*, recover_after_boot: bool) -> None:
    with held_lock(ROOT / "controller.lock") as descriptor:
        require(not exists("pending.json"), "app-release-recovery-required")
        if recover_after_boot:
            require(
                record("full-owner")["boot"] != boot_id(), "old-full-configuration-boot-still-live"
            )
        else:
            require_idle_control()
        token = uuid.uuid4().hex + uuid.uuid4().hex
        owner = {
            "boot": boot_id(),
            "pid": os.getpid(),
            "fd": descriptor,
            "started": process_start(os.getpid()),
            "token": token,
        }
        save("full-owner", owner)
        print(token, flush=True)
        # EOF cannot prove every remote Ansible command has drained.
        if sys.stdin.buffer.readline(9) == b"release\n":
            remove(ROOT / "full-owner")


def process_start(pid: int) -> str:
    return Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19]


def boot_id() -> str:
    return digest(Path("/proc/sys/kernel/random/boot_id").read_bytes())


def check_full_owner() -> None:
    require(not exists("pending.json"), "app-release-recovery-required")
    token = sys.stdin.buffer.read(65).decode("ascii").strip()
    owner = record("full-owner")
    require(
        HEX.fullmatch(token) and token == owner["token"],
        "full-configuration-owner-invalid",
    )
    pid, descriptor = int(owner["pid"]), int(owner["fd"])
    opened = Path(f"/proc/{pid}/fd/{descriptor}").stat()
    named = (ROOT / "controller.lock").lstat()
    info = Path(f"/proc/{pid}/fdinfo/{descriptor}").read_text(encoding="ascii")
    locks = [row.split()[2:6] for row in info.splitlines() if row.startswith("lock:")]
    require(
        (opened.st_dev, opened.st_ino) == (named.st_dev, named.st_ino)
        and ["FLOCK", "ADVISORY", "WRITE", str(pid)] in locks
        and boot_id() == owner["boot"]
        and process_start(pid) == owner["started"]
        and record("full-owner") == owner,
        "full-configuration-owner-absent",
    )


def main() -> int:  # noqa: PLR0912 - explicit dispatch and recovery authority
    interface = parser()
    args = interface.parse_args()
    try:
        require(os.geteuid() == 0 and os.getegid() == 0, "app-release-requires-root")
        protected_directory(ROOT, private=True)
        require(
            file_bytes(ROOT / "enabled", 0o600, 64) == b"app-release-v1\n",
            "app-release-bootstrap-incomplete",
        )
        if args.verb == "full-guard":
            check_full_owner()
            return 0
        if args.verb == "full-owner":
            full_owner(recover_after_boot=args.recover_after_boot)
            return 0
        if args.verb in {"apply", "recover", "rollback"} and not service_action():
            return subprocess.run(  # noqa: S603 - one fixed systemd service and argument parser
                (
                    "/usr/bin/systemd-run",
                    "--quiet",
                    "--wait",
                    "--pipe",
                    "--collect",
                    "--expand-environment=no",
                    f"--unit={CONTROLLER_UNIT}",
                    "--service-type=exec",
                    "--property=ExitType=cgroup",
                    "--property=KillMode=control-group",
                    "--property=UMask=0077",
                    str(LIB / "host-app-release"),
                    *sys.argv[1:],
                ),
                check=False,
            ).returncode
        with held_lock(ROOT / "controller.lock"):
            if args.verb == "status":
                pending = record("pending.json") if exists("pending.json") else None
                result = {
                    "current": selected(),
                    "pending": pending is not None,
                    "transaction": pending["transaction"] if pending else None,
                    "phase": pending["phase"] if pending else None,
                }
            elif args.verb == "recover":
                require(TRANSACTION.fullmatch(args.transaction), "invalid-release-transaction")
                if exists("pending.json"):
                    pending = record("pending.json")
                    require(pending["transaction"] == args.transaction, "different-release-pending")
                    result = recover_pending(pending)
                else:
                    result = record(f"result-{args.transaction}.json")
            else:
                require_idle_control()
                if args.verb == "plan":
                    result = make_plan(args)
                elif args.verb == "apply":
                    key = args.plan_sha256
                    require(HEX.fullmatch(key), "invalid-release-plan-digest")
                    if exists(f"result-plan-{key}.json"):
                        result = record(f"result-plan-{key}.json")
                    else:
                        plan = record(f"plan-{key}.json")
                        require(digest(canonical(plan)) == key, "protected-release-plan-changed")
                        result = change_release(plan, plan_key=key)
                else:
                    previous = record("rollback.json")
                    require(
                        args.expect_current == previous["to"], "reviewed-rollback-selection-changed"
                    )
                    result = change_release(previous["plan"], previous=previous)
        print(canonical(result).decode(), end="")
    except (
        ReleaseError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as error:
        message = str(error) if isinstance(error, ReleaseError) else type(error).__name__
        print(f"app-release-refused:{message}", file=sys.stderr)
        return 2
    return 0
