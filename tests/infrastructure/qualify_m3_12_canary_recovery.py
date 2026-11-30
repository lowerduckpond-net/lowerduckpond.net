"""Exercise the installed native recovery launcher in a network-disabled Ubuntu VM."""

from __future__ import annotations

import base64
import json
import os
import shlex
import shutil
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from uuid import uuid7

from lowerduckpond_static_host_agent.durable import DurableDirectory

from infrastructure import test_m3_11_production_journal as previous
from infrastructure.test_m3_12_contracts import fixture_time, proof
from infrastructure.test_m3_12_first_canary import canary
from scripts import m3_11_production_initialize as locks
from scripts import m3_11_production_probe as probe
from scripts import m3_11_production_records as records
from scripts import m3_12_droplet_observe as guest
from scripts import m3_12_native as native
from scripts.m3_12_canary_enrollment import InvocationEvidence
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
from scripts.m3_12_transaction import Reconciliation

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
def owner() -> Iterator[str]:
    with subprocess.Popen(  # noqa: S603 - fixed fixture dispatcher
        [str(ORDINARY), "owner"], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as process:
        assert process.stdin is not None and process.stdout is not None
        token = process.stdout.readline().strip().decode()
        assert len(token) == LEASE_LENGTH
        try:
            yield token
        finally:
            process.stdin.write(b"release\n")
            process.stdin.flush()
        assert process.wait() == 0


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
    source = (ASSETS / "m3_12_canary_recovery.py").read_bytes()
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
    inventory = {
        "all": {
            "hosts": {
                HOST: {
                    "ansible_host": "192.0.2.31",
                    "ansible_connection": "ldp_m3_12",
                    "ansible_become": False,
                    "ansible_ssh_executable": str(ASSETS / "fixture-ssh"),
                    "ansible_ssh_transfer_method": "piped",
                    "ansible_ssh_use_tty": False,
                    "ansible_ssh_retries": 0,
                    "ansible_python_interpreter": "/usr/bin/python3",
                }
            }
        }
    }
    playbook = [
        {
            "hosts": HOST,
            "gather_facts": False,
            "become": True,
            "vars": variables,
            "tasks": [
                {"ansible.builtin.import_tasks": str(ASSETS / "m3-11-production-guard.yml")},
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


def exercise() -> None:  # noqa: PLR0915 - retain the single live owner across the lifecycle
    tx, ctx = prepare()
    artifact = decode((native.ROOT / "candidate.json").read_bytes(), "candidate")["hostAgentSha256"]
    artifact_root = native.CANDIDATE / artifact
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
    with owner() as token:
        expect(
            command([str(RECOVERY), "observe", token, approval]), 2, "outside native action unit"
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
        for field in ("pendingHeadSha256", "bootSha256", "candidateSha256", "partialEffectSha256"):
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
        for name in ("revoked", "launch-intent.json", "rollback-request.json", "admission.json"):
            marker = native.ROOT / name
            write(marker, b"fixture\n")
            expect(act(token, approval, "observe"), 2, "conflicting " + name)
            marker.unlink()
        observe = shlex.join([str(RECOVERY), "observe", token, approval])
        child = (
            f'sleep infinity & child=$!; {observe}; rc=$?; kill "$child"; wait "$child"; exit "$rc"'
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

        bad = publish_packet(pending["invocationId"], readback)
        expect(act(token, approval, "bind", bad), 2, "original invocation reused")
        bad = publish_packet(invocation, readback | {"leaseSha256": approved["oldLeaseSha256"]})
        expect(act(token, approval, "bind", bad), 2, "foreign reviewed readback")
        bad = publish_packet(
            invocation, readback | {"startedAt": fixture_time(60), "finishedAt": fixture_time(61)}
        )
        expect(act(token, approval, "bind", bad), 2, "stale reviewed preflight")
        assert not (native.ROOT / f"invocation-{lease_sha}.json").exists()
        good = publish_packet(invocation, readback)
        published = json.loads(
            expect(act(token, approval, "bind", good), 0, "native fresh binding")
        )
        assert published["invocationId"] == invocation and published["preflightSha256"] == good
        binding = json.loads(expect(act(token, approval, "pending"), 0, "bound pending readback"))
        assert binding["pending"] == pending and binding["newLeaseSha256"] == lease_sha
        for verb, args in (
            ("first-canary-pending-dark", []),
            ("action", ["exit 0"]),
            ("reconcile", []),
            ("launch", []),
        ):
            expect(
                command([*UNIT, str(ORDINARY), verb, token, *args]), 2, f"ordinary {verb} fenced"
            )
        dark = stage_configuration("dark-staging", artifact)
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
        again = expect(
            command([*UNIT, str(ORDINARY), "start", token]), 0, "same owner dark repeat starts"
        )
        recap = play(token, artifact, sha256(again).hexdigest())
        expect(
            command([*UNIT, str(ORDINARY), "first-canary-finish-dark", token], recap),
            0,
            "same owner native dark repeat commits",
        )
        expect(
            command([*UNIT, str(ORDINARY), "reconcile", token]),
            2,
            "generic backup reconciliation fenced",
        )
        expect(command([*UNIT, str(ORDINARY), "launch", token]), 2, "launch without backup fenced")
        assert not os.path.lexists(native.STATE / "platform/launch.json")
        assert not os.path.lexists(native.ROOT / "first-canary-publication")
        with journal() as j:
            assert j.snapshot().history.completed == ("preparation", "dark-staging", "dark-repeat")
    print("M312_NATIVE_RECOVERY_QUALIFIED", flush=True)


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
