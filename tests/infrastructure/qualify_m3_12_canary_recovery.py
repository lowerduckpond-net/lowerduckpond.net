"""Exercise the installed native recovery launcher in a network-disabled Ubuntu VM."""

from __future__ import annotations

import base64
import grp
import json
import os
import pwd
import shlex
import shutil
import subprocess
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from uuid import uuid7

import yaml
from lowerduckpond_static_host_agent.caddy_bootstrap import ensure_platform_generation
from lowerduckpond_static_host_agent.caddy_generation import CaddyBinarySource
from lowerduckpond_static_host_agent.durable import DurableDirectory
from lowerduckpond_static_host_agent.successor_rollback import _generation, verify_running_caddy

from infrastructure import test_m3_11_production_journal as previous
from infrastructure.test_m3_12_contracts import fixture_time, proof
from infrastructure.test_m3_12_first_canary import canary
from scripts import m3_11_production_initialize as locks
from scripts import m3_11_production_probe as probe
from scripts import m3_11_production_records as records
from scripts import m3_12_droplet_observe as guest
from scripts import m3_12_native as native
from scripts.m3_12_canary_enrollment import InvocationEvidence
from scripts.m3_12_canary_playbook import DarkPass
from scripts.m3_12_contracts import (
    CANARY_PREDECESSOR,
    AdmissionContext,
    Document,
    decode,
    digest,
    encode,
    instant,
    receipt_time,
)
from scripts.m3_12_successor import accepted_predecessor, stage_configuration
from scripts.m3_12_successor_journal import SuccessorJournal
from scripts.m3_12_transaction import History, Reconciliation

WORK = Path("/root/m312-recovery-fixture")
ASSETS = WORK / "assets"
LIBEXEC = Path("/usr/local/libexec/lowerduckpond")
ORDINARY = LIBEXEC / "m3-12-successor-action"
RECOVERY = LIBEXEC / "m3-12-canary-dark-recovery"
HOST = native.CANARY_PLAYBOOK_HOST
REFUSED = 2
LEASE_LENGTH = 64
PREDECESSOR_ARTIFACT = "b" * 64
UNIT = [
    "/usr/bin/systemd-run",
    "--quiet",
    "--wait",
    "--pipe",
    "--collect",
    "--expand-environment=no",
    f"--unit={native.UNIT}",
    "--service-type=exec",
    "--property=ExitType=cgroup",
    "--property=KillMode=control-group",
    "--property=UMask=0077",
]
EFFECTS = (
    (LIBEXEC / "host-restore-gate", 0o755),
    (Path("/etc/systemd/system/lowerduckpond-restore-gate.service"), 0o644),
)
# Added only to the disposable candidate tree before its independent verifier seals
# the tree. Identity, selection, namespace, leases and kernel observations remain native.
FIXTURE_BOUNDARY = """
from scripts import m3_12_canary_baseline as _fixture_baseline
from scripts import m3_12_contracts as _fixture_contracts
from scripts import m3_12_droplet_observe as _fixture_guest

_fixture_head = Path('/root/m312-recovery-fixture/predecessor-head').read_text().strip()
_fixture_contracts.CANARY_PREDECESSOR_HEAD = _fixture_head
_fixture_baseline.CANARY_PREDECESSOR_HEAD = _fixture_head
_fixture_guest.metadata_identity = lambda: (_fixture_contracts.CANARY_DROPLET, '192.0.2.31')
_fixture_baseline.observe_backup_repository = lambda binding, _: binding

_fixture_dispatch = dispatch
def dispatch(journal, arguments):
    try:
        return _fixture_dispatch(journal, arguments)
    except Exception as error:
        print("native fixture dispatch:", type(error).__name__, str(error), file=sys.stderr)
        raise
"""


def write(path: Path, data: bytes, mode: int = 0o600) -> None:
    with path.open("xb") as stream:
        stream.write(data)
        os.fchmod(stream.fileno(), mode)


def replace_file(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.unlink(missing_ok=True)
    write(path, data, mode)


@contextmanager
def journal() -> Iterator[SuccessorJournal]:
    with DurableDirectory.open(
        native.ROOT, expected_owner=0, expected_directory_mode=0o700
    ) as root:
        yield SuccessorJournal(root, 0)


def stage_candidate() -> str:
    tree = WORK / "artifact"
    native_path = tree / "site-packages/scripts/m3_12_native.py"
    native_path.chmod(0o644)
    with native_path.open("a", encoding="utf-8") as stream:
        stream.write(FIXTURE_BOUNDARY)
    native_path.chmod(0o444)
    manifest = tree / "artifact-manifest.json"
    index = json.loads(manifest.read_bytes())
    source = native_path.read_bytes()
    row = next(
        row for row in index["files"] if row["path"] == "site-packages/scripts/m3_12_native.py"
    )
    row.update(size=len(source), sha256=sha256(source).hexdigest())
    manifest.chmod(0o644)
    manifest.write_text(
        json.dumps(index, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n",
        encoding="ascii",
    )
    manifest.chmod(0o444)
    archive = WORK / "fixture-candidate.tar"
    subprocess.run(  # noqa: S603 - fixed fixture archive and paths
        ["/usr/bin/tar", "-cf", str(archive), "-C", str(WORK), "artifact"], check=True
    )
    artifact = sha256(archive.read_bytes()).hexdigest()
    native.CANDIDATE.mkdir(parents=True)
    shutil.copytree(tree, native.CANDIDATE / artifact)
    shutil.copytree(tree, native.CANDIDATE / PREDECESSOR_ARTIFACT)
    (native.CANDIDATE / "selection.lock").touch(mode=0o600)
    native.SELECTION.symlink_to(native.CANDIDATE / PREDECESSOR_ARTIFACT)
    return artifact


def predecessor_chain(namespace: Document) -> list[tuple[str, bytes]]:
    previous.ORIGINAL.update(
        transaction_id=CANARY_PREDECESSOR,
        started_at=namespace["initializedAt"],
        namespace=namespace,
    )
    chain = previous.records.__wrapped__()
    accepted_predecessor(chain)
    return chain


def prepare() -> tuple[Document, AdmissionContext]:
    # A generated public identity fixture suffices for the original native reader.
    guest.HOST_KEY.parent.mkdir(exist_ok=True)
    replace_file(
        guest.HOST_KEY,
        b"ssh-ed25519 " + base64.b64encode(guest.ED25519_WIRE_HEADER + b"f" * 32) + b"\n",
        0o644,
    )
    source = WORK / "data"
    source.mkdir(mode=0o700)
    state, root, _, context, _ = canary(source, host_identity=guest.host_identity())
    namespace = json.loads((state / "platform/namespace.json").read_bytes())
    chain = predecessor_chain(namespace)
    predecessor, _ = accepted_predecessor(chain)
    write(WORK / "predecessor-head", sha256(chain[-1][1]).hexdigest().encode())
    native.ROOT.parent.mkdir(parents=True, mode=0o700)
    for name, raw in chain:
        records.operate(native.PREDECESSOR, ["publish", name], raw, owner=0)
    state.rename(native.STATE)
    root.rename(native.ROOT)
    for directory in ("intake", "exports"):
        (native.STATE / directory).mkdir(mode=0o700)
    for name in ("intake.lock", "export.lock"):
        (native.STATE / "locks" / name).touch(mode=0o600)
    artifact = stage_candidate()
    for path in probe.CAPACITY_PATHS:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    locks.REPOSITORY_LOCK.touch(mode=0o600)
    native.PUBLICATION.parent.mkdir(mode=0o700)
    write(
        native.PUBLICATION,
        encode(
            {
                "format": "lowerduckpond-static-publication-gate-v1",
                "static_publication_enabled": False,
            }
        ),
        0o400,
    )
    write(
        probe.BACKUP,
        (
            b"LOWERDUCKPOND_BACKUP_STATIC_RECOVERY_ENABLED=true\n"
            b"LOWERDUCKPOND_AUDIT_ROTATION_ENABLED=true\n"
        ),
    )
    LIBEXEC.mkdir(parents=True, exist_ok=True)
    for name in (
        "m3-12-successor-action",
        "m3-12-canary-dark-recovery",
        "verify-static-host-agent-artifact",
    ):
        write(LIBEXEC / name, (ASSETS / name).read_bytes(), 0o755)
    write(LIBEXEC / "check-caddy-publication-open", b"#!/bin/sh\nprintf 'current\\n'\n", 0o755)
    write(EFFECTS[1][0], (ASSETS / EFFECTS[1][0].name).read_bytes(), EFFECTS[1][1])
    with journal() as j:
        tx = decode(j.read("transaction.json"), "transaction")
        target = decode(j.read("target.json"), "target")
        candidate = decode(j.read("candidate.json"), "candidate")
        decision = decode(
            j.read(f"evidence-{tx['authorizationSha256']}.json"), "first-canary-decision"
        )
        enrollment = {
            "format": "lowerduckpond-m3-12-production-enrollment-v1",
            "machineSha256": guest.production_enrollment_machine_sha256(0),
            "inventorySha256": target["inventorySha256"],
            "leaseDomainSha256": target["leaseDomainSha256"],
        }
        target.update(enrollmentSha256=digest(enrollment), predecessorSha256=predecessor)
        candidate["hostAgentSha256"] = artifact
        tx["binding"].update(targetSha256=digest(target), candidateSha256=digest(candidate))
        decision.update(binding=tx["binding"], predecessorSha256=predecessor)
        tx.update(predecessorSha256=predecessor, authorizationSha256=digest(decision))
        for name, value in (
            ("transaction.json", tx),
            ("target.json", target),
            ("candidate.json", candidate),
            ("enrollment.json", enrollment),
            (f"evidence-{digest(decision)}.json", decision),
        ):
            replace_file(native.ROOT / name, encode(value))
    return tx, replace(
        context,
        enrolled_target=target,
        authority_sha256=digest(decision),
        candidate_sha256=digest(candidate),
    )


def command(argv: list[str], data: bytes = b"") -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(argv, input=data, capture_output=True, check=False)  # noqa: S603


def expect(result: subprocess.CompletedProcess[bytes], code: int, label: str) -> bytes:
    print(f"{label}: exit={result.returncode}", flush=True)
    if result.returncode != code:
        sys.stderr.buffer.write(result.stderr)
        raise AssertionError(label)
    return result.stdout


@contextmanager
def owner(*, lose: bool = False) -> Iterator[str]:
    with subprocess.Popen(  # noqa: S603 - fixed fixture dispatcher
        [str(ORDINARY), "owner"], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as process:
        assert process.stdin is not None and process.stdout is not None
        token = process.stdout.readline().strip().decode()
        assert len(token) == LEASE_LENGTH
        try:
            yield token
        finally:
            if lose:
                process.kill()
            else:
                process.stdin.write(b"release\n")
                process.stdin.flush()
        assert process.wait() == (-9 if lose else 0)


def act(
    token: str, approval: str, verb: str, *args: str, data: bytes = b""
) -> subprocess.CompletedProcess[bytes]:
    return command([*UNIT, str(RECOVERY), verb, token, approval, *args], data)


def preflight(
    tx: Document, context: AdmissionContext, invocation: str, lease_sha: str, **extras: object
) -> InvocationEvidence:
    started, finished = (fixture_time(60), fixture_time(61))
    if "guestReadback" in extras:
        readback = extras["guestReadback"]
        started = receipt_time(instant(readback["startedAt"]))
        finished = receipt_time(instant(readback["finishedAt"]))
    observation = {
        "format": "lowerduckpond-m3-12-first-canary-live-preflight-v1",
        "binding": tx["binding"],
        "invocationId": invocation,
        "leaseSha256": lease_sha,
        "targetInventorySha256": context.enrolled_target["inventorySha256"],
        **extras,
    }
    receipt = {
        "format": "lowerduckpond-m3-12-receipt-v1",
        "kind": "live-preflight",
        "binding": tx["binding"],
        "invocationId": invocation,
        "startedAt": started,
        "finishedAt": finished,
        "oldestSupportingAt": started,
        "observationSha256": digest(observation),
        "outcome": "passed",
    }
    return InvocationEvidence(encode(receipt), encode(observation))


def seed_preparation(tx: Document, context: AdmissionContext, token: str) -> None:
    ctx = replace(context, lease_sha256=sha256(token.encode()).hexdigest())
    evidence = preflight(tx, ctx, ctx.invocation_id, ctx.lease_sha256)
    preparation = proof("fixture preparation configuration")
    with journal() as j:
        evidence.publish(
            j,
            lease_sha256=ctx.lease_sha256,
            reviewed_observation_sha256=sha256(evidence.observation).hexdigest(),
            now=ctx.now,
        )
        j.advance(
            "started",
            ctx,
            Reconciliation(proof("before prep"), "not-applied", True, True, preparation),
        )
        j.advance(
            "committed",
            ctx,
            Reconciliation(proof("after prep"), "committed", True, True, preparation),
        )


def review(tx: Document, pending: Document) -> Document:
    source = (ASSETS / "original-recovery.py").read_bytes()
    package = sha256(source).hexdigest()
    packages = native.ROOT / "recovery-packages"
    packages.mkdir(mode=0o700)
    write(packages / f"{package}.py", source)
    files = [
        {
            "path": str(path),
            "mode": mode,
            "sha256": sha256(path.read_bytes()).hexdigest(),
            "modifiedNs": str(path.stat().st_mtime_ns),
        }
        for path, mode in EFFECTS
    ]
    effect = {"format": "lowerduckpond-m3-12-dark-recovery-partial-effect-v1", "files": files}
    retain(effect)
    return {
        "format": "lowerduckpond-m3-12-canary-dark-recovery-approval-v1",
        "transactionSha256": digest(tx),
        "pendingHeadSha256": digest(pending),
        "configurationSha256": pending["stageConfigurationSha256"],
        "targetSha256": tx["binding"]["targetSha256"],
        "candidateSha256": tx["binding"]["candidateSha256"],
        "platformSha256": tx["binding"]["platformSha256"],
        "bootSha256": guest.boot_sha256(),
        "packageSha256": package,
        "partialEffectSha256": digest(effect),
        "oldInvocationId": pending["invocationId"],
        "oldLeaseSha256": pending["leaseSha256"],
    }


def retain(record: Document) -> str:
    key = digest(record)
    with journal() as j:
        j.immutable(f"evidence-{key}.json", encode(record))
    return key


def play(token: str, artifact: str, context: str, *, approval: str | None = None) -> bytes:
    run = WORK / ("original-dark-repeat" if approval is None else "recovery-dark-staging")
    run.mkdir()
    receipt = run / "recap.json"
    variables = {
        "m3_11_production_guard_stage": "converge",
        "static_host_agent_artifact_sha256": artifact,
        "backup_static_recovery_enabled": True,
        "backup_audit_rotation_enabled": True,
        "static_publication_enabled": False,
        "host_recovery_bootstrap_enabled": False,
        "static_host_agent_archive_lifecycle_enabled": True,
        "caddy_generation_enabled": True,
    }
    inventory = DarkPass(
        transaction_sha256="unused-in-fixture-inventory",
        invocation="unused-in-fixture-inventory",
        lease=token,
        artifact=WORK / "artifact",
        artifact_sha256=artifact,
        identity=ASSETS / "unused-identity",
        signer=ASSETS / "unused-signer",
        known_hosts=ASSETS / "unused-known-hosts",
        ansible_playbook=Path("/usr/bin/python3"),
    ).inventory()
    fixture_hosts = inventory["all"]["children"]["hosting_nodes"]["hosts"]
    fixture_hosts[HOST].update(
        ansible_host="192.0.2.31",
        ansible_ssh_executable=str(ASSETS / "fixture-ssh"),
        ansible_python_interpreter="/usr/bin/python3",
    )
    production_tasks = yaml.safe_load((ASSETS / "podman-role-tasks.yml").read_text())
    (enable_task,) = (
        task for task in production_tasks if task["name"] == "Enable the rootless readiness unit"
    )
    runtime = pwd.getpwnam("ldp-runtime")
    variables.update(
        podman_service_user=runtime.pw_name,
        podman_service_uid=runtime.pw_uid,
        podman_service_home=runtime.pw_dir,
    )
    playbook = [
        {
            "hosts": HOST,
            "gather_facts": False,
            "become": True,
            "vars": variables,
            "tasks": [
                {"ansible.builtin.import_tasks": str(ASSETS / "m3-11-production-guard.yml")},
                {
                    "name": "Measure effective UID of guarded root task",
                    "ansible.builtin.command": {"argv": ["/usr/bin/id", "-u"]},
                    "register": "guarded_root_uid",
                    "changed_when": False,
                },
                {
                    "name": "Measure effective UID of guarded rootless task",
                    "ansible.builtin.command": {"argv": ["/usr/bin/id", "-u"]},
                    "become_user": "ldp-runtime",
                    "register": "guarded_runtime_uid",
                    "vars": {"ansible_pipelining": True},
                    "changed_when": False,
                },
                {
                    "name": "Query the real rootless user manager",
                    "ansible.builtin.command": {
                        "argv": [
                            "/usr/bin/systemctl",
                            "--user",
                            "show",
                            "--property=LoadState",
                            "--value",
                            "basic.target",
                        ],
                    },
                    "become_user": "ldp-runtime",
                    "environment": {
                        "XDG_RUNTIME_DIR": "/run/user/21000",
                        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/21000/bus",
                    },
                    "register": "guarded_runtime_bus",
                    "changed_when": False,
                },
                {
                    "name": "Verify intended identities and the rootless manager connection",
                    "ansible.builtin.assert": {
                        "that": [
                            "guarded_root_uid.stdout == '0'",
                            "guarded_runtime_uid.stdout == '21000'",
                            "guarded_runtime_bus.stdout == 'loaded'",
                        ],
                    },
                },
                {
                    "name": "Verify guarded sudo preserves command failure",
                    "ansible.builtin.command": {"argv": ["/usr/bin/false"]},
                    "become_user": runtime.pw_name,
                    "register": "guarded_failed_command",
                    "failed_when": "guarded_failed_command.rc != 1",
                    "changed_when": False,
                },
                enable_task | {"register": "guarded_enable"},
                enable_task | {"register": "guarded_enable_repeat"},
                {
                    "name": "Read back the exact readiness unit enablement",
                    "ansible.builtin.command": {
                        "argv": [
                            "/usr/bin/systemctl",
                            "--user",
                            "is-enabled",
                            "lowerduckpond-podman-ready.service",
                        ],
                    },
                    "become_user": runtime.pw_name,
                    "environment": enable_task["environment"],
                    "register": "guarded_unit_state",
                    "changed_when": False,
                },
                {
                    "name": "Verify the real enable write and idempotent repeat",
                    "ansible.builtin.assert": {
                        "that": [
                            f"guarded_enable.changed == {str(approval is not None).lower()}",
                            "not guarded_enable_repeat.changed",
                            "guarded_unit_state.stdout == 'enabled'",
                        ],
                    },
                },
                {
                    "name": "Install boot ordering for the persistent recovery gate",
                    "ansible.builtin.copy": {
                        "src": str(ASSETS / EFFECTS[1][0].name),
                        "dest": str(EFFECTS[1][0]),
                        "mode": "0644",
                        "owner": "root",
                        "group": "root",
                    },
                },
                {
                    "name": "Select the verified fixture candidate",
                    "ansible.builtin.file": {
                        "src": str(native.CANDIDATE / artifact),
                        "dest": str(native.SELECTION),
                        "state": "link",
                        "force": True,
                    },
                },
            ],
        }
    ]
    write(run / "inventory.json", encode(inventory))
    write(run / "play.json", encode(playbook))
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(run),
        "LANG": "C.UTF-8",
        "PYTHONPATH": str(WORK / "offline-python"),
        "ANSIBLE_CONNECTION_PLUGINS": str(ASSETS),
        "ANSIBLE_CALLBACK_PLUGINS": str(ASSETS),
        "ANSIBLE_CALLBACKS_ENABLED": "ldp_m3_11_receipt",
        "ANSIBLE_HOST_KEY_CHECKING": "true",
        "LDP_M3_12_LEASE_TOKEN": token,
        "LDP_M3_11_PLAYBOOK_CONTEXT": context,
        "LDP_M3_11_PLAYBOOK_RECEIPT": str(receipt),
    }
    if approval is not None:
        env["LDP_M3_12_RECOVERY_APPROVAL_SHA256"] = approval
    result = subprocess.run(  # noqa: S603 - fixed offline Ansible runner
        [
            "/usr/bin/python3",
            "-m",
            "ansible.cli.playbook",
            "-i",
            str(run / "inventory.json"),
            str(run / "play.json"),
        ],
        input=b"",
        capture_output=True,
        check=False,
        env=env,
    )
    write(run / "stdout", result.stdout)
    write(run / "stderr", result.stderr)
    # Ansible task parameters carrying the token are already no_log. Keep all
    # subprocess output private and report only status and callback counters.
    expect(result, 0, run.name)
    return receipt.read_bytes()


def fixture_generation(name: str) -> Document:
    pem = WORK / f"{name}.pem"
    subprocess.run(  # noqa: S603 - fixed offline fixture CA generator
        [
            "/usr/bin/openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            f"/CN={name}",
            "-keyout",
            str(pem.with_suffix(".key")),
            "-out",
            str(pem),
        ],
        capture_output=True,
        check=True,
    )
    ca = subprocess.check_output(  # noqa: S603 - fixed fixture CA input
        [
            "/usr/bin/openssl",
            "x509",
            "-in",
            str(pem),
            "-outform",
            "DER",
        ]
    )
    binary = Path("/usr/local/bin/caddy-fixture")
    identity = str(uuid7())
    with native._open_caddy_control_runtime() as runtime, runtime._open_generation_store() as store:
        assert ensure_platform_generation(
            runtime,
            store,
            generation_id=identity,
            binary=CaddyBinarySource(binary, owner=0, group=0),
            environment=(
                b"CLOUDFLARE_API_TOKEN="
                + b"a" * 40
                + b"\nXDG_CONFIG_HOME=/etc/caddy\nXDG_DATA_HOME=/var/lib/caddy\n"
            ),
            origin_pull_ca_der=(ca,),
            origin_pull_required=True,
        )
    result = command(["/usr/bin/systemctl", "restart", "caddy.service"])
    if result.returncode:
        sys.stderr.buffer.write(
            command(
                ["/usr/bin/journalctl", "-b", "-u", "caddy.service", "-n", "30", "--no-pager"]
            ).stdout
        )
    expect(result, 0, f"load real Caddy {name}")
    with native._open_caddy_control_runtime() as runtime, runtime.locked():
        assert runtime.read_active() == identity
        with runtime.open_verified_generation(identity) as generation:
            verify_running_caddy(generation)
            return _generation(generation, preceding=True)


def setup_caddy(artifact: str) -> Document:

    subprocess.run(
        ["/usr/sbin/useradd", "--system", "--user-group", "--home-dir", "/var/lib/caddy", "caddy"],
        check=True,
    )
    group = grp.getgrnam("caddy").gr_gid
    for directory in (native.CANDIDATE.parent, native.CANDIDATE, LIBEXEC.parent, LIBEXEC):
        directory.chmod(0o755)
    for relative, mode, gid in (
        ("/etc/caddy", 0o750, group),
        ("/etc/caddy/generations", 0o750, group),
        ("/etc/caddy/intents", 0o700, 0),
        ("/var/lib/caddy", 0o700, group),
        ("/var/log/caddy", 0o750, group),
        ("/srv/lowerduckpond", 0o755, group),
        ("/srv/lowerduckpond/fixture", 0o755, group),
    ):
        directory = Path(relative)
        directory.mkdir(mode=mode, parents=True, exist_ok=True)
        directory.chmod(mode)
        os.chown(directory, 0, gid)
    uid = pwd.getpwnam("caddy").pw_uid
    for directory in ("/var/lib/caddy", "/var/log/caddy"):
        os.chown(directory, uid, group)
    binary = Path("/usr/local/bin/caddy-fixture")
    write(binary, (ASSETS / "caddy-fixture").read_bytes(), 0o755)
    for name in (
        "prepare-caddy-generation-start",
        "launch-caddy-generation",
        "verify-caddy-generation-start",
    ):
        write(LIBEXEC / name, (ASSETS / name).read_bytes(), 0o755)
    path = "/usr/local/libexec/lowerduckpond"
    unit = f"""[Service]
Type=notify
User=caddy
Group=caddy
RuntimeDirectory=caddy
RuntimeDirectoryMode=0750
OpenFile={native.STATE}/locks/publication.lock:publication-lock
ExecStartPre=+{path}/prepare-caddy-generation-start {artifact}
ExecStart={path}/launch-caddy-generation {artifact}
ExecStartPost=/usr/bin/chmod 0620 /run/caddy/admin.sock
ExecStartPost=+{path}/verify-caddy-generation-start {artifact}
AmbientCapabilities=CAP_NET_BIND_SERVICE
UMask=0077
"""
    write(Path("/etc/systemd/system/caddy.service"), unit.encode(), 0o644)
    expect(command(["/usr/bin/systemctl", "daemon-reload"]), 0, "Caddy unit loaded")
    return fixture_generation("pre-stage")


def exercise() -> None:  # noqa: PLR0912, PLR0915 - retain the single live owner across the lifecycle
    custody_only = (WORK / "custody-only").is_file()
    owner_loss_only = custody_only or (WORK / "owner-loss-only").is_file()
    tx, ctx = prepare()
    if (WORK / "owner-service-only").is_file():
        from infrastructure.qualify_m3_12_recovery_owner import (  # noqa: PLC0415
            exercise as owner_service,
        )

        candidate = decode((native.ROOT / "candidate.json").read_bytes(), "candidate")
        owner_service(ASSETS / "m3-12-recovery-owner", candidate["hostAgentSha256"])
        print("M312_NATIVE_RECOVERY_QUALIFIED", flush=True)
        return
    artifact = decode((native.ROOT / "candidate.json").read_bytes(), "candidate")["hostAgentSha256"]
    artifact_root = native.CANDIDATE / artifact
    measured = WORK / "pre-stage-caddy.json"
    write(measured, encode(setup_caddy(artifact)))
    predecessor_generation = json.loads(measured.read_bytes())
    expect(
        command(["/usr/sbin/useradd", "--uid", "21000", "--create-home", "ldp-runtime"]),
        0,
        "installed fixture runtime user created",
    )
    runtime = pwd.getpwnam("ldp-runtime")
    unit_dir = Path(runtime.pw_dir) / ".config/systemd/user"
    unit_dir.mkdir(parents=True)
    for directory in (unit_dir, unit_dir.parent, unit_dir.parent.parent):
        os.chown(directory, runtime.pw_uid, runtime.pw_gid)
    unit = unit_dir / "lowerduckpond-podman-ready.service"
    write(
        unit,
        b"[Service]\nType=oneshot\nExecStart=/usr/bin/true\n[Install]\nWantedBy=default.target\n",
        0o644,
    )
    os.chown(unit, runtime.pw_uid, runtime.pw_gid)
    assert not (unit_dir / "default.target.wants" / unit.name).exists()
    expect(
        command(["/usr/bin/loginctl", "enable-linger", "ldp-runtime"]),
        0,
        "installed fixture runtime lingering enabled",
    )
    expect(
        command(["/usr/bin/systemctl", "start", "user@21000.service"]),
        0,
        "installed fixture runtime user manager started",
    )
    disabled = command(
        [
            "/usr/sbin/runuser",
            "-u",
            runtime.pw_name,
            "--",
            "/usr/bin/env",
            f"HOME={runtime.pw_dir}",
            "XDG_RUNTIME_DIR=/run/user/21000",
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/21000/bus",
            "/usr/bin/systemctl",
            "--user",
            "is-enabled",
            unit.name,
        ]
    )
    assert disabled.returncode == 1 and disabled.stdout.strip() == b"disabled"
    expect(
        command([str(LIBEXEC / "verify-static-host-agent-artifact"), str(artifact_root)]),
        0,
        "independent installed candidate verification",
    )
    load = "import sys; sys.path.insert(0, sys.argv[1]); from scripts import m3_12_native"
    expect(
        command(["/usr/bin/python3", "-I", "-B", "-c", load, str(artifact_root / "site-packages")]),
        0,
        "independent installed native module load",
    )
    with owner() as old_token:
        seed_preparation(tx, ctx, old_token)
        pending = decode(
            expect(
                command([*UNIT, str(ORDINARY), "start", old_token]), 0, "original native intent"
            ),
            "phase-receipt",
        )
        previous_records = {p.name: p.read_bytes() for p in native.ROOT.iterdir() if p.is_file()}
        copy_helper = shlex.join(
            [
                "/usr/bin/install",
                "-m",
                "0755",
                str(ASSETS / "host-restore-gate"),
                str(EFFECTS[0][0]),
            ]
        )
        failed = command([*UNIT, str(ORDINARY), "action", old_token, copy_helper + " && exit 44"])
        expect(failed, 44, "original native action interrupted after protected helper copy")
    approved = review(tx, pending)
    approval = retain(approved)
    pin_review_record = {
        "format": "lowerduckpond-m3-12-dark-recovery-rollback-approval-v1",
        "recoveryApprovalSha256": approval,
        "transactionSha256": digest(tx),
        "pendingHeadSha256": digest(pending),
        "predecessor": predecessor_generation,
    }
    pin_review_key = retain(pin_review_record)
    with owner(lose=True) as token:
        if not owner_loss_only:
            expect(
                command([str(RECOVERY), "observe", token, approval]),
                2,
                "outside native action unit",
            )
            expect(act(old_token, approval, "observe"), 2, "retired original lease")
            with subprocess.Popen(  # noqa: S603 - fixed fixture dispatcher
                [str(ORDINARY), "owner"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as conflict:
                assert conflict.wait() == REFUSED
            print("conflicting owner refused", flush=True)
            for field in (
                "pendingHeadSha256",
                "bootSha256",
                "candidateSha256",
                "partialEffectSha256",
            ):
                other = retain(approved | {field: proof(field)})
                expect(act(token, other, "observe"), 2, "foreign " + field)
            package_path = native.ROOT / "recovery-packages" / f"{approved['packageSha256']}.py"
            package = package_path.read_bytes()
            replace_file(package_path, package + b"\n")
            expect(act(token, approval, "observe"), 2, "tampered reviewed package")
            replace_file(package_path, package)
            helper, mode = EFFECTS[0]
            helper.chmod(0o777)
            expect(act(token, approval, "observe"), 2, "unsafe partial-effect mode")
            helper.chmod(mode)
            for name in (
                "revoked",
                "launch-intent.json",
                "rollback-request.json",
                "admission.json",
            ):
                marker = native.ROOT / name
                write(marker, b"fixture\n")
                expect(act(token, approval, "observe"), 2, "conflicting " + name)
                marker.unlink()
            observe = shlex.join([str(RECOVERY), "observe", token, approval])
            child = (
                f"sleep infinity & child=$!; {observe}; rc=$?; "
                'kill "$child"; wait "$child"; exit "$rc"'
            )
            expect(command([*UNIT, "/bin/sh", "-c", child]), 2, "undrained native descendants")
        readback = json.loads(
            expect(act(token, approval, "observe"), 0, "native protected observation")
        )
        lease_sha = sha256(token.encode()).hexdigest()
        invocation = str(uuid7())
        packet = native.ROOT / f"reviewed-invocation-{lease_sha}"
        packet.mkdir(mode=0o700)

        def publish_packet(candidate_invocation: str, read: Document) -> str:
            evidence = preflight(
                tx,
                ctx,
                candidate_invocation,
                lease_sha,
                guestReadback=read,
                policySha256=proof("fixture policy"),
            )
            replace_file(packet / "observation.json", evidence.observation)
            replace_file(packet / "receipt.json", evidence.receipt)
            return sha256(evidence.receipt).hexdigest()

        if not owner_loss_only:
            bad = publish_packet(pending["invocationId"], readback)
            expect(act(token, approval, "bind", bad), 2, "original invocation reused")
            bad = publish_packet(invocation, readback | {"leaseSha256": approved["oldLeaseSha256"]})
            expect(act(token, approval, "bind", bad), 2, "foreign reviewed readback")
            bad = publish_packet(
                invocation,
                readback | {"startedAt": fixture_time(60), "finishedAt": fixture_time(61)},
            )
            expect(act(token, approval, "bind", bad), 2, "stale reviewed preflight")
            assert not (native.ROOT / f"invocation-{lease_sha}.json").exists()
        good = publish_packet(invocation, readback)
        published = json.loads(
            expect(act(token, approval, "bind", good), 0, "native fresh binding")
        )
        assert published["invocationId"] == invocation and published["preflightSha256"] == good
        if not owner_loss_only:
            expect(act(token, approval, "pending"), 2, "pending without predecessor pin refused")
            expect(
                act(token, approval, "action", "exit 0"),
                2,
                "action without predecessor pin refused",
            )
            expect(
                act(
                    token,
                    approval,
                    "pin-predecessor",
                    retain(pin_review_record | {"pendingHeadSha256": proof("wrong pending head")}),
                ),
                2,
                "foreign rollback review head",
            )
            expect(
                act(
                    token,
                    approval,
                    "pin-predecessor",
                    retain(
                        pin_review_record
                        | {
                            "predecessor": predecessor_generation
                            | {"manifestSha256": proof("wrong manifest")}
                        }
                    ),
                ),
                2,
                "wrong rollback manifest",
            )
            expect(
                act(
                    token,
                    approval,
                    "pin-predecessor",
                    retain(
                        pin_review_record
                        | {"predecessor": predecessor_generation | {"generation": str(uuid7())}}
                    ),
                ),
                2,
                "wrong rollback generation",
            )
            pin = native.ROOT / "preceding-generation.json"
            assert not pin.exists()
            conflict = encode(
                predecessor_generation | {"manifestSha256": proof("existing conflict")}
            )
            write(pin, conflict)
            expect(
                act(token, approval, "pin-predecessor", pin_review_key),
                2,
                "conflicting pin refused",
            )
            assert pin.read_bytes() == conflict
            pin.unlink()
            write(native.ROOT / "launch-intent.json", b"fixture")
            expect(
                act(token, approval, "pin-predecessor", pin_review_key),
                2,
                "pin with launch intent refused",
            )
            (native.ROOT / "launch-intent.json").unlink()
            (native.STATE / "tenants" / str(uuid7())).mkdir(mode=0o700)
            expect(
                act(token, approval, "pin-predecessor", pin_review_key),
                2,
                "pin with tenant state refused",
            )
            next((native.STATE / "tenants").iterdir()).rmdir()
            expect(
                command(["/usr/bin/systemctl", "stop", "caddy.service"]),
                0,
                "stop Caddy for loaded-state refusal",
            )
            expect(
                act(token, approval, "pin-predecessor", pin_review_key),
                2,
                "pin with selected but unloaded Caddy refused",
            )
            expect(
                command(["/usr/bin/systemctl", "start", "caddy.service"]),
                0,
                "reload original Caddy generation",
            )
        assert (
            json.loads(
                expect(
                    act(token, approval, "pin-predecessor", pin_review_key),
                    0,
                    "native predecessor pin",
                )
            )
            == predecessor_generation
        )
        pin = native.ROOT / "preceding-generation.json"
        if not owner_loss_only:
            inode = pin.stat().st_ino
            expect(
                act(token, approval, "pin-predecessor", pin_review_key), 0, "identical pin replay"
            )
            assert pin.stat().st_ino == inode
        assert pin.read_bytes() == encode(predecessor_generation)
        binding = json.loads(expect(act(token, approval, "pending"), 0, "bound pending readback"))
        assert binding["pending"] == pending and binding["newLeaseSha256"] == lease_sha
        first_context = binding["recapContextSha256"]
        lost_token = token
        first_pending = {
            name: (native.ROOT / name).read_bytes()
            for name in (
                f"dark-recovery-head-{digest(pending)}.json",
                "preceding-generation.json",
                f"dark-recovery-rollback-{approval}.json",
            )
        }
    expect(act(lost_token, approval, "pending"), 2, "lost owner refused before replacement")
    from scripts.m3_12_canary_recovery import successor_anchor  # noqa: PLC0415 - fixture-side check

    with journal() as j:
        anchor = successor_anchor(j, j.snapshot())
    source = (ASSETS / "m3_12_canary_recovery.py").read_bytes()
    successor_package = sha256(source).hexdigest()
    if not custody_only:
        write(native.ROOT / "recovery-packages" / f"{successor_package}.py", source)
    approved_successor = approved | {"packageSha256": successor_package, "successor": anchor}
    foreign_decision = approved_successor | {
        "successor": anchor | {"bindingSha256": proof("foreign binding")}
    }
    approval = digest(approved_successor) if custody_only else retain(approved_successor)
    chain_only = custody_only and (WORK / "replacement-chain-only").is_file()
    with ExitStack() as owners:
        token = owners.enter_context(owner())

        def custody(verb: str, *args: str, data: bytes = b"") -> subprocess.CompletedProcess[bytes]:
            return command(
                [
                    *UNIT,
                    "/usr/bin/python3",
                    "-I",
                    "-B",
                    str(ASSETS / "m3-12-recovery-custody"),
                    verb,
                    artifact,
                    str(ASSETS / "m3_12_canary_recovery.py"),
                    token,
                    *args,
                ],
                data,
            )

        expect(
            act(lost_token, approval if not custody_only else anchor["approvalSha256"], "observe"),
            2,
            "superseded owner refused",
        )
        if custody_only:
            expect(
                custody("stage", digest(foreign_decision), data=encode(foreign_decision)),
                2,
                "custody foreign anchor refused",
            )
            assert not (native.ROOT / "recovery-packages" / f"{successor_package}.py").exists()
            expect(
                custody("stage", approval, data=encode(approved_successor)),
                0,
                "post-pin custody staged",
            )
            staged = native.ROOT / "recovery-packages" / f"{successor_package}.py"
            inode = staged.stat().st_ino
            expect(
                custody("stage", approval, data=encode(approved_successor)),
                0,
                "post-pin custody replay",
            )
            assert staged.stat().st_ino == inode and staged.read_bytes() == source
        else:
            foreign = retain(foreign_decision)
            expect(act(token, foreign, "observe"), 2, "foreign successor anchor refused")
        readback = json.loads(
            expect(act(token, approval, "observe"), 0, "fresh successor observation")
        )
        lease_sha = sha256(token.encode()).hexdigest()
        invocation = str(uuid7())
        target_packet = native.ROOT / f"reviewed-invocation-{lease_sha}"
        packet = WORK / "reviewed-input" if custody_only else target_packet
        packet.mkdir(mode=0o700)
        good = publish_packet(invocation, readback)
        if custody_only:
            expect(
                custody("packet", approval, str(packet), proof("wrong receipt")),
                2,
                "unreviewed packet refused",
            )
            assert not target_packet.exists()
            expect(
                custody("packet", approval, str(packet), good),
                0,
                "reviewed successor packet staged",
            )
            receipt_file = target_packet / "receipt.json"
            inode = receipt_file.stat().st_ino
            expect(custody("packet", approval, str(packet), good), 0, "reviewed packet replay")
            assert (
                receipt_file.stat().st_ino == inode
                and receipt_file.read_bytes() == (packet / "receipt.json").read_bytes()
            )
        expect(act(token, approval, "bind", good), 0, "fresh successor binding")
        binding = json.loads(
            expect(act(token, approval, "pending"), 0, "successor pending readback")
        )
        assert binding["pending"] == pending and binding["recapContextSha256"] != first_context
        assert all((native.ROOT / name).read_bytes() == raw for name, raw in first_pending.items())
        if not owner_loss_only:
            for verb, args in (
                ("first-canary-pending-dark", []),
                ("action", ["exit 0"]),
                ("reconcile", []),
                ("launch", []),
            ):
                expect(
                    command([*UNIT, str(ORDINARY), verb, token, *args]),
                    2,
                    f"ordinary {verb} fenced",
                )
        dark = stage_configuration("dark-staging", artifact)
        retired_contexts = []
        preserved_claims = {}
        if chain_only:
            claim_name = f"dark-recovery-successor-{digest(pending)}.json"
            prior_decision = approved_successor
            for number, final_replacement in ((1, False), (2, True)):
                gate = shlex.join([str(RECOVERY), "gate", token, approval])
                nested = f"printf '%s' {shlex.quote(encode(dark).decode())} | {gate} && exit 44"
                expect(
                    act(token, approval, "action", nested),
                    44,
                    f"replacement-chain guarded interruption {number}",
                )
                retired_contexts.append(binding["recapContextSha256"])
                claim_path = native.ROOT / claim_name
                claim_bytes = claim_path.read_bytes()
                preserved_claims[claim_path] = claim_bytes
                parent = sha256(claim_bytes).hexdigest()
                retired_token, retired_approval = token, approval
                owners.close()
                expect(
                    act(retired_token, retired_approval, "pending"),
                    2,
                    f"replacement-chain retired token refused {number}",
                )

                token = owners.enter_context(owner())
                lease_sha = sha256(token.encode()).hexdigest()
                decision = approved_successor | {"replacesBindingSha256": parent}
                approval = digest(decision)
                expect(
                    custody("stage", approval, data=encode(decision)),
                    0,
                    f"replacement-chain approved stage {number}",
                )
                readback = json.loads(
                    expect(act(token, approval, "observe"), 0, f"replacement observe {number}")
                )
                invocation = str(uuid7())
                packet = WORK / f"reviewed-replacement-{number}"
                packet.mkdir(mode=0o700)
                good = publish_packet(invocation, readback)
                expect(custody("packet", approval, str(packet), good), 0, "replacement packet")
                expect(act(token, approval, "bind", good), 0, f"replacement bind {number}")
                binding = json.loads(
                    expect(act(token, approval, "pending"), 0, f"replacement pending {number}")
                )
                assert binding["pending"] == pending
                assert binding["recapContextSha256"] not in retired_contexts
                claim_name = f"dark-recovery-replacement-{digest(pending)}-{parent}.json"
                if final_replacement:
                    # This is a valid prior approval, now retired by its child.
                    # Its old parent slot is no longer available to any claimant.
                    expect(
                        custody("stage", digest(prior_decision), data=encode(prior_decision)),
                        2,
                        "replacement-chain competing parent slot refused",
                    )
                prior_decision = decision
        denied = encode(dark | {"publication_enabled": True})
        gate = shlex.join([str(RECOVERY), "gate", token, approval])
        nested = f"printf '%s' {shlex.quote(denied.decode())} | {gate}"
        expect(
            act(token, approval, "action", nested),
            2,
            "public configuration rejected by nested gate",
        )
        recap = play(token, artifact, binding["recapContextSha256"], approval=approval)
        old_context = encode(json.loads(recap) | {"context_sha256": approved["pendingHeadSha256"]})
        expect(act(token, approval, "finish", data=old_context), 2, "original recap rejected")
        stale = encode(json.loads(recap) | {"context_sha256": first_context})
        expect(act(token, approval, "finish", data=stale), 2, "lost owner recap refused")
        for context in retired_contexts:
            retired_recap = encode(json.loads(recap) | {"context_sha256": context})
            expect(act(token, approval, "finish", data=retired_recap), 2, "retired recap refused")
        failed_recap = json.loads(recap)
        failed_recap["hosts"][HOST]["failures"] = 1
        expect(
            act(token, approval, "finish", data=encode(failed_recap)), 2, "failed recap rejected"
        )
        assert (native.ROOT / "phase-0000000002.json").read_bytes() == encode(pending)
        native.SELECTION.unlink()
        native.SELECTION.symlink_to(native.CANDIDATE / PREDECESSOR_ARTIFACT)
        expect(
            act(token, approval, "finish", data=recap), 2, "independent selection readback rejected"
        )
        native.SELECTION.unlink()
        native.SELECTION.symlink_to(native.CANDIDATE / artifact)
        committed = decode(
            expect(act(token, approval, "finish", data=recap), 0, "native recovery commit"),
            "phase-receipt",
        )
        assert committed["transition"] == "committed" and committed["previousSha256"] == digest(
            pending
        )
        assert committed["invocationId"] == invocation and committed["leaseSha256"] == lease_sha
        expect(act(token, approval, "finish", data=recap), 2, "duplicate completion rejected")
        assert all(
            (native.ROOT / name).read_bytes() == raw for name, raw in previous_records.items()
        )
        if chain_only:
            assert all(path.read_bytes() == raw for path, raw in preserved_claims.items())
            assert all(
                (native.ROOT / name).read_bytes() == raw for name, raw in first_pending.items()
            )
            assert guest.publication_state(0) == "dark"
            assert not (native.STATE / "platform/launch.json").exists()
            print("M312_REPLACEMENT_CHAIN_QUALIFIED", flush=True)
            print("M312_NATIVE_RECOVERY_QUALIFIED", flush=True)
            return
        if owner_loss_only and not custody_only:
            print("M312_NATIVE_RECOVERY_QUALIFIED", flush=True)
            return
        if custody_only:
            expect(custody("backup-readback"), 2, "backup readback before repeat refused")
            assert not (native.ROOT / "phase-readback.json").exists()
        again = expect(
            command([*UNIT, str(ORDINARY), "start", token]), 0, "same owner dark repeat starts"
        )
        if custody_only:
            # Reuse the already-qualified repeat flow: seed only the recap in
            # this isolated fixture, then use the real native repeat commit.
            repeated = json.loads(recap)
            repeated["context_sha256"] = sha256(again).hexdigest()
            repeated["hosts"][HOST]["changed"] = 0
            recap = encode(repeated)
        else:
            recap = play(token, artifact, sha256(again).hexdigest())
        expect(
            command([*UNIT, str(ORDINARY), "first-canary-finish-dark", token], recap),
            0,
            "same owner native dark repeat commits",
        )
        if custody_only:
            expect(custody("backup-readback"), 0, "native final backup readback staged")
            started = decode(
                expect(
                    command([*UNIT, str(ORDINARY), "start", token]),
                    0,
                    "ordinary final backup start consumes readback",
                ),
                "phase-receipt",
            )
            assert (
                started["phase"] == "final-backup-verification"
                and started["transition"] == "started"
            )
            assert all(
                (native.ROOT / name).read_bytes() == raw for name, raw in first_pending.items()
            )
            assert (
                guest.publication_state(0) == "dark"
                and not (native.STATE / "platform/launch.json").exists()
            )
            print("M312_CUSTODY_QUALIFIED", flush=True)
            print("M312_NATIVE_RECOVERY_QUALIFIED", flush=True)
            return
        expect(
            command([*UNIT, str(ORDINARY), "reconcile", token]),
            2,
            "generic backup reconciliation fenced",
        )
        expect(command([*UNIT, str(ORDINARY), "launch", token]), 2, "launch without backup fenced")
        assert not os.path.lexists(native.STATE / "platform/launch.json")
        assert not os.path.lexists(native.ROOT / "first-canary-publication")
        with journal() as j:
            history = j.snapshot().history
            assert history.completed == ("preparation", "dark-staging", "dark-repeat")
        exercise_rollback(token, invocation, lease_sha, history, predecessor_generation)
    print("M312_NATIVE_RECOVERY_QUALIFIED", flush=True)


def exercise_rollback(
    token: str, invocation: str, lease_sha: str, history: History, predecessor_generation: Document
) -> None:

    peer = fixture_generation("post-dark")
    assert peer != predecessor_generation
    with (
        native._open_caddy_control_runtime() as runtime,
        runtime.locked(),
        runtime.open_verified_generation(peer["generation"]) as current,
        runtime.open_verified_generation(predecessor_generation["generation"]) as prior,
    ):
        assert next(f.sha256 for f in current.manifest.files if f.name == "caddy.json") != next(
            f.sha256 for f in prior.manifest.files if f.name == "caddy.json"
        )
    decision = {
        "format": "lowerduckpond-m3-12-rollback-v1",
        "transactionSha256": history.transaction_sha256,
        "priorHeadSha256": history.head_sha256,
        "authorizationSha256": proof("fixture scoped rollback"),
        "invocationId": invocation,
        "leaseSha256": lease_sha,
        "readbackSha256": retain({"fixture": "independently verified dark generations"}),
        "precedingGenerationSha256": predecessor_generation["manifestSha256"],
        "decidedAt": receipt_time(datetime.now(UTC)),
        "action": "restore-platform-only",
        "retainedLaunchSha256": None,
        "retainedIntentSha256": None,
    }
    write(native.ROOT / "rollback-request.json", encode(decision))
    write(
        native.ROOT / "rollback-readback.json",
        encode(
            {
                "format": "lowerduckpond-m3-12-native-rollback-readback-v1",
                "invocationId": invocation,
                "authorizationSha256": decision["authorizationSha256"],
                "readbackSha256": decision["readbackSha256"],
                "samePolicy": True,
            }
        ),
    )
    result = json.loads(
        expect(command([*UNIT, str(ORDINARY), "rollback", token]), 0, "ordinary native rollback")
    )
    assert result["source"] == peer and result["desired"] == predecessor_generation
    with native._open_caddy_control_runtime() as runtime, runtime.locked():
        assert runtime.read_active() == predecessor_generation["generation"]
        with runtime.open_verified_generation(predecessor_generation["generation"]) as restored:
            assert _generation(restored, preceding=True) == predecessor_generation
            verify_running_caddy(restored)
    assert guest.publication_state(0) == "dark"
    assert not (native.STATE / "platform/launch.json").exists()
    with journal() as j:
        assert j.snapshot().history == history
        assert tuple(j.snapshot().rollbacks) == (decision,)
    print("M312_ROLLBACK_TARGET_VERIFIED " + json.dumps(predecessor_generation), flush=True)


if __name__ == "__main__":
    if (
        os.geteuid() != 0
        or Path("/.dockerenv").exists()
        or {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}
        or (WORK / "disposable-vm").read_bytes() != b"isolated-recovery-fixture\n"
        or os.path.lexists(native.ROOT)
        or os.path.lexists(native.STATE)
    ):
        raise SystemExit("recovery qualification requires an empty, isolated Ubuntu fixture")
    exercise()
