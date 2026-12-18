"""Root supervisor for one reviewed disposable play in the leased action unit."""

from __future__ import annotations

import io
import os
import re
import select
import signal
import stat
import subprocess
import sys
import time
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path

from lowerduckpond_static_contracts import decode_json_object
from lowerduckpond_static_host_agent import source_bootstrap
from lowerduckpond_static_host_agent.host_restore_paths import private_directory

from scripts import m3_11_production_lease as lease
from scripts import m3_12_droplet_action as action
from scripts import m3_12_droplet_observe as probe
from scripts.m3_12_contracts import MAX_RECORD_BYTES, Document, digest, encode, require
from scripts.m3_12_droplet import LEASE

WORK = Path("/run/lowerduckpond-source-installer")
HOST = "m312-source"
PRIVATE_DRILLS = frozenset({"portable-import", "capacity-overlap"})
COLD_PHASES = PRIVATE_DRILLS | {"fresh", "restore", "witness"}
MAX_BUNDLE = 96 * 1024 * 1024
MAX_EXPANDED = 256 * 1024 * 1024
MAX_FILES = 10000
SILENCE = 90
CREDENTIALS = (
    "CADDY_CLOUDFLARE_API_TOKEN",
    "RESTIC_PASSWORD",
    "SPACES_BACKUP_ACCESS_KEY_ID",
    "SPACES_BACKUP_SECRET_ACCESS_KEY",
    "SPACES_ARCHIVE_ACCESS_KEY_ID",
    "SPACES_ARCHIVE_SECRET_ACCESS_KEY",
)
ENTRY = """
import sys
sys.path[:0] = sys.argv[1:3]
del sys.argv[1:3]
sys.argv[0] = 'ansible-playbook'
from ansible.cli.playbook import main
main()
"""


def check_members(archive: zipfile.ZipFile) -> None:
    seen: set[str] = set()
    size = 0
    for member in archive.infolist():
        name = member.filename
        size += member.file_size
        require(
            name not in seen
            and len(seen) < MAX_FILES
            and size <= MAX_EXPANDED
            and not Path(name).is_absolute()
            and ".." not in Path(name).parts
            and str(Path(name)) == name
            and name not in {".", ""}
            and stat.S_IFMT(member.external_attr >> 16) in {0, stat.S_IFREG}
            and member.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED},
            "source-installer-unsafe-member",
        )
        seen.add(name)


def _dark_state(artifact: str) -> None:
    root = Path("/var/lib/lowerduckpond/convergence")
    require(
        not any(
            os.path.lexists(path)
            for path in (
                root / "m3-11",
                root / "m3-12/transaction.json",
                root / "m3-12/droplet-publication/source-bootstrap.json",
                probe.LAUNCH,
            )
        )
        and probe.publication_state(0) in {"absent", "dark"}
        and probe.selected_artifact(0) in {None, artifact},
        "installer-target-not-dark",
    )


def _private_target(artifact: str, *, initial: bool) -> None:
    # Only the ordinary gate on an independent, already installed Fresh host may
    # change. Never adopt a predecessor, launch, recovery or release authority.
    root = Path("/var/lib/lowerduckpond")
    require(
        not any(
            os.path.lexists(path)
            for path in (
                root / "convergence/m3-11",
                root / "convergence/m3-12",
                root / "app-release/enabled",
                probe.RESTORE_GATE,
                probe.JOURNAL,
                probe.LAUNCH,
            )
        )
        and probe.selected_artifact(0) == artifact
        and probe.publication_state(0) in ({"dark"} if initial else {"dark", "enabled"}),
        "installer-private-target-changed",
    )
    source_bootstrap._require_closed_ingress()


def cold_owner(artifact: str, root: Path) -> None:
    handoff = _record()
    require(
        handoff["phase"] in COLD_PHASES
        and handoff["artifactSha256"] == artifact
        and handoff["observation"] == probe.observe(),
        "installer-bootstrap-identity-changed",
    )
    _dark_state(artifact)
    private_directory(LEASE.parent, owner=0)
    private_directory(LEASE, owner=0)
    with action._hold_owner(lambda: digest(handoff), owner=0) as token:
        if handoff["phase"] in PRIVATE_DRILLS:
            _private_target(artifact, initial=True)
        else:
            _dark_state(artifact)
        require(handoff["observation"] == probe.observe(), "installer-bootstrap-host-changed")
        (root / "review.json").write_bytes(encode(handoff))
        print(root, flush=True)
        print(token, flush=True)
        action._installer_control()
    require(not os.path.lexists(WORK), "installer-cleanup-incomplete")


@contextmanager
def guarded(artifact: str, token: str, phase: str = "dark-staging") -> Iterator[None]:
    require(
        os.geteuid() == 0 and action.CGROUP.read_text() == f"0::/system.slice/{action.UNIT}\n",
        "source-installer-outside-action",
    )
    with lease.action(LEASE, owner=0, token=token):
        if phase in COLD_PHASES:
            raw = (Path(__file__).resolve().parents[3] / "review.json").read_bytes()
            review: Document = decode_json_object(raw)
            require(
                review["artifactSha256"] == artifact
                and review["phase"] == phase
                and review["observation"]["bootSha256"] == probe.boot_sha256()
                and (LEASE.parent / action._lease_record(token)[0]).read_bytes()
                == encode({"handoffSha256": sha256(raw).hexdigest()}),
                "installer-owner-changed",
            )
            if phase in PRIVATE_DRILLS:
                _private_target(artifact, initial=False)
            else:
                _dark_state(artifact)
        else:
            require(
                action.require_current(artifact, token) == phase, "source-installer-stage-changed"
            )
        yield


def _unpack(raw: bytes, expected: str, artifact: str, trust: list[str]) -> None:
    require(sha256(raw).hexdigest() == expected, "source-installer-digest-changed")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        check_members(archive)
        require(
            len(trust) in (1, 2)
            and sha256(archive.read("candidate.tar")).hexdigest() == artifact
            and all(
                sha256(archive.read(f"origin-{i}.pem")).hexdigest() == value
                for i, value in enumerate(trust)
            ),
            "source-installer-inputs-changed",
        )
        for member in archive.infolist():
            path = WORK / member.filename
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(archive.read(member))


def installer_host(phase: str) -> str:
    if phase in PRIVATE_DRILLS:
        return "m312-fresh"
    return "m312-" + phase if phase in COLD_PHASES else HOST


def _play(artifact: str, request: Document, credentials: Document) -> int:
    config = WORK / "config/ansible"
    phase = request.get("phase", "dark-staging")
    host = installer_host(phase)
    common = {
        "ansible_connection": "ldp_m3_12_local",
        "ansible_python_interpreter": "/usr/bin/python3",
    }
    inventory = {
        "hosting_nodes": {"hosts": {host: {**common, "ansible_host": request["ipv4"]}}},
        "ungrouped": {"hosts": {"localhost": common}},
    }
    variables = request["variables"]
    require(
        variables["static_publication_enabled"]
        is (phase == "enabled-convergence" or phase in PRIVATE_DRILLS)
        and variables["host_recovery_bootstrap_enabled"] is (phase == "restore"),
        "installer-stage-invalid",
    )
    if host != HOST:
        variables["m3_12_pristine_install"] = True
        if phase != "restore":
            variables["firewall_web_source_cidrs"] = []
    if phase == "restore":
        # The independent restore gate closes ingress before the ordinary
        # firewall is installed and is removed only by native activation.
        # Preserve the site's reviewed proxy policy behind that gate.
        require(
            variables.get("caddy_origin_pull_enforcement_enabled") is True
            and not {
                "firewall_web_source_cidrs",
                "cloudflare_ipv4_cidrs",
                "cloudflare_ipv6_cidrs",
                "retiring_ipv4_cidrs",
                "retiring_ipv6_cidrs",
            }.intersection(variables),
            "installer-restore-firewall-invalid",
        )
        delivery = WORK / "restore-delivery"
        delivery.mkdir(mode=0o700)
        for name, content in request["delivery"].items():
            require(
                re.fullmatch(r"[a-z0-9-]+\.json", name) is not None, "installer-delivery-invalid"
            )
            with (delivery / name).open("xb") as output:
                output.write(content.encode("ascii"))
        for i in range(len(request["trust"])):
            (delivery / f"original-origin-pull-ca-{i}.pem").write_bytes(
                (WORK / f"origin-{i}.pem").read_bytes()
            )
        variables.update(
            host_recovery_input_directory=str(delivery),
            host_recovery_preflight_site_packages=str(Path(__file__).resolve().parents[1]),
        )
    variables["static_host_agent_artifact_path"] = str(WORK / "candidate.tar")
    variables["caddy_origin_pull_ca_paths"] = [
        str(WORK / f"origin-{i}.pem") for i in range(len(request["trust"]))
    ]
    (WORK / "inventory.json").write_bytes(encode(inventory))
    (WORK / "variables.json").write_bytes(encode(variables))
    (WORK / "token").write_text(request["token"])
    env = {
        **credentials,
        "RUNTIME_DIRECTORY": str(WORK),
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "HOME": str(WORK),
        "TMPDIR": str(WORK),
        "ANSIBLE_CONFIG": str(config / "ansible.cfg"),
        "ANSIBLE_PIPELINING": "true",
        "ANSIBLE_LOCAL_TEMP": str(WORK / "local"),
        "ANSIBLE_REMOTE_TEMP": str(WORK / "remote"),
        "ANSIBLE_COLLECTIONS_PATH": str(WORK / "collections"),
        "ANSIBLE_COLLECTIONS_SCAN_SYS_PATH": "false",
        "ANSIBLE_CONNECTION_PLUGINS": str(config / "plugins/connection"),
        "ANSIBLE_CALLBACK_PLUGINS": str(config / "plugins/callback"),
        "ANSIBLE_CALLBACKS_ENABLED": "ldp_m3_11_receipt,ldp_m3_12_source",
        "LDP_M3_12_SOURCE_ARTIFACT": artifact,
        "LDP_M3_12_INSTALL_PHASE": phase,
        "LDP_M3_12_SOURCE_TASK_RECEIPT": str(WORK / "progress.json"),
        "LDP_M3_11_PLAYBOOK_CONTEXT": request["context"],
        "LDP_M3_11_PLAYBOOK_RECEIPT": str(WORK / "recap.json"),
    }
    installed = Path(__file__).resolve().parents[1]
    argv = [
        sys.executable,
        "-I",
        "-B",
        "-c",
        ENTRY,
        str(installed),
        str(WORK / "lib"),
        "--inventory",
        str(WORK / "inventory.json"),
        "--limit",
        host,
        "--extra-vars",
        "@" + str(WORK / "variables.json"),
        str(config / "playbooks/site.yml"),
    ]
    with subprocess.Popen(  # noqa: S603 - fixed play and verified artifact in the action unit
        argv,
        cwd=WORK,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as child:
        return _supervise(child)


def _supervise(child: subprocess.Popen[bytes]) -> int:
    # The supervisor is the systemd main process. Its exit also kills all forks
    # (including a stuck module holding the action lock) before RuntimeDirectory removal.
    deadline = time.monotonic() + SILENCE
    last = b""
    progress = WORK / "progress.json"
    try:
        while child.poll() is None:
            if select.select([sys.stdin], [], [], 0.25)[0]:
                require(os.read(sys.stdin.fileno(), 1) == b".", "source-installer-disconnected")
                deadline = time.monotonic() + SILENCE
            require(time.monotonic() < deadline, "source-installer-heartbeat-lost")
            if progress.exists():
                with progress.open("rb") as stream:
                    current = stream.read(4097)
                if current != last:
                    sys.stdout.buffer.write(encode({"progress": current.decode("ascii")}))
                    sys.stdout.flush()
                    last = current
        return child.wait()
    finally:
        if child.poll() is None:
            child.kill()


def _record() -> Document:
    raw = sys.stdin.buffer.readline(MAX_RECORD_BYTES + 1)
    document = decode_json_object(raw, maximum_bytes=MAX_RECORD_BYTES)
    require(encode(document) == raw, "source-installer-input-invalid")
    return document


def install(artifact: str, expected: str) -> int:
    os.umask(0o077)
    signal.alarm(300)
    request = _record()
    size = request["size"]
    require(
        type(size) is int
        and 0 < size <= MAX_BUNDLE
        and re.fullmatch("[a-f0-9]{64}", request["context"]) is not None
        and os.environ.get("RUNTIME_DIRECTORY") == str(WORK)
        and list(WORK.iterdir()) == [WORK / "lib"]
        and not any((WORK / "lib").iterdir()),
        "source-installer-invalid-request",
    )
    with guarded(artifact, request["token"], request.get("phase", "dark-staging")):
        pass
    if request.get("phase") in COLD_PHASES:
        review = decode_json_object(
            (Path(__file__).resolve().parents[3] / "review.json").read_bytes()
        )
        require(review["bundleSha256"] == expected, "installer-owner-bundle-changed")
    raw = sys.stdin.buffer.read(size)
    require(len(raw) == size, "source-installer-incomplete")
    _unpack(raw, expected, artifact, request["trust"])
    del raw
    with guarded(artifact, request["token"], request.get("phase", "dark-staging")):
        print(expected, flush=True)
    credentials = _record()
    require(
        set(credentials) == set(CREDENTIALS)
        and all(isinstance(v, str) and v for v in credentials.values()),
        "source-installer-credentials-invalid",
    )
    signal.alarm(0)
    code = _play(artifact, request, credentials)
    with guarded(artifact, request["token"], request.get("phase", "dark-staging")):
        result: Document = {"returnCode": code, "bundleSha256": expected}
        for name in ("recap", "progress"):
            path = WORK / f"{name}.json"
            if path.exists():
                with path.open("rb") as stream:
                    result[name] = stream.read(4097).decode("ascii")
        sys.stdout.buffer.write(encode(result))
        sys.stdout.flush()
    return 0
