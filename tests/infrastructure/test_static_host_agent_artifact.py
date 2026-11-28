from __future__ import annotations

import ast
import errno
import fcntl
import json
import os
import runpy
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import time
from collections import Counter
from hashlib import sha256
from pathlib import Path

import pytest
from lowerduckpond_static_host_agent import ARCHIVE_SANDBOX_STATIC_PROPERTIES
from lowerduckpond_static_host_agent.archive_transport import (
    MAX_ARCHIVE_REQUEST_BYTES,
    ArchiveChannel,
)
from lowerduckpond_static_host_agent.job_runtime import _RESULT_TOTAL_SECONDS
from lowerduckpond_static_operator.client import _RESULT_WAIT_SECONDS

REPOSITORY_ROOT = Path(__file__).parents[2]
BUILDER = (REPOSITORY_ROOT / "scripts/build-static-host-agent").resolve()
PREFLIGHT = (REPOSITORY_ROOT / "scripts/preflight-m3-dark-host-production").resolve()
INSTALLER = (
    REPOSITORY_ROOT
    / "config/ansible/roles/static_host_agent/files/install-static-host-agent-artifact"
).resolve()
VERIFIER = (
    REPOSITORY_ROOT
    / "config/ansible/roles/static_host_agent/files/verify-static-host-agent-artifact"
).resolve()
NATIVE_ACTION = (
    REPOSITORY_ROOT / "config/ansible/roles/static_host_agent/files/m3-12-successor-action"
).resolve()
ARCHIVE_ROOT_MODE = 0o555
ARCHIVE_FILE_MODE = 0o444
WORKER_UNIT_TEMPLATE = (
    REPOSITORY_ROOT
    / "config/ansible/roles/static_host_agent/templates/lowerduckpond-static-worker@.service.j2"
)
SELECTION_LOCK_NAME = "selection.lock"
ARTIFACT_STAGING_TIMEOUT_SECONDS = 60


def test_installed_helper_and_worker_budgets_fit_their_enclosing_protocols() -> None:
    def seconds(template: Path, key: str) -> int:
        value = next(
            line.removeprefix(key + "=")
            for line in template.read_text().splitlines()
            if line.startswith(key + "=")
        )
        return int(value.removesuffix("min")) * 60 if value.endswith("min") else int(value[:-1])

    worker = sum(
        seconds(WORKER_UNIT_TEMPLATE, key)
        for key in ("TimeoutStartSec", "RuntimeMaxSec", "TimeoutStopSec")
    )
    assert worker + 45 <= _RESULT_TOTAL_SECONDS
    assert _RESULT_WAIT_SECONDS >= _RESULT_TOTAL_SECONDS + 60
    sender, receiver = socket.socketpair()
    with (
        sender,
        ArchiveChannel(
            receiver,
            expected_peer_uid=os.geteuid(),
            maximum_receive_bytes=MAX_ARCHIVE_REQUEST_BYTES,
        ),
    ):
        timeout = receiver.gettimeout()
        assert timeout is not None
        for name in ("construction", "cleanup", "export"):
            template = WORKER_UNIT_TEMPLATE.parent / f"lowerduckpond-archive-{name}@.service.j2"
            helper = sum(
                seconds(template, key)
                for key in ("TimeoutStartSec", "RuntimeMaxSec", "TimeoutStopSec")
            )
            assert timeout >= helper + 15


def run(*arguments: str | os.PathLike[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 -- every executable is a reviewed absolute path.
        [os.fspath(argument) for argument in arguments],
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )


def verifier_for_test(tmp_path: Path) -> Path:
    """Run the production verifier with the artifact's pinned Python runtime."""
    implementation = tmp_path / "verify-static-host-agent-artifact-implementation"
    source = VERIFIER.read_text(encoding="utf-8")
    source = source.replace("#!/usr/bin/python3 -I", f"#!{sys.executable} -I", 1)
    implementation.write_text(source, encoding="utf-8")
    implementation.chmod(0o755)

    verifier = tmp_path / "verify-static-host-agent-artifact"
    verifier.write_text(
        f'#!/bin/sh\nexec {shlex.quote(os.fspath(implementation))} --current-owner "$@"\n',
        encoding="utf-8",
    )
    verifier.chmod(0o755)
    return verifier


def create_selection_lock(install_root: Path) -> Path:
    selection_lock = install_root / SELECTION_LOCK_NAME
    selection_lock.touch(mode=0o600)
    selection_lock.chmod(0o600)
    return selection_lock


def test_host_agent_artifact_is_locked_reproducible_and_installable(
    tmp_path: Path,
) -> None:
    for helper in (INSTALLER, VERIFIER, NATIVE_ACTION):
        ast.parse(helper.read_text(encoding="utf-8"), feature_version=(3, 12))

    first = tmp_path / "first.tar"
    second = tmp_path / "second.tar"
    first_build = run(BUILDER, first)
    second_build = run(BUILDER, second)
    assert first_build.returncode == 0, first_build.stderr
    assert second_build.returncode == 0, second_build.stderr
    digest = first_build.stdout.strip()
    assert second_build.stdout.strip() == digest
    assert first.read_bytes() == second.read_bytes()
    assert first.with_suffix(".tar.sha256").read_text(encoding="ascii") == f"{digest}\n"

    with tarfile.open(first, mode="r:") as archive:
        members = archive.getmembers()
        assert all(
            member.name == "artifact" or member.name.startswith("artifact/") for member in members
        )
        assert all(member.isdir() or member.isreg() for member in members)
        assert all("__pycache__" not in Path(member.name).parts for member in members)
        assert all(member.uid == 0 and member.gid == 0 for member in members)
        assert all(
            member.mode == (ARCHIVE_ROOT_MODE if member.isdir() else ARCHIVE_FILE_MODE)
            for member in members
        )
        for launcher in ("jp.py", "jsonschema"):
            stream = archive.extractfile(f"artifact/site-packages/bin/{launcher}")
            assert stream is not None
            with stream:
                assert stream.readline() == b"#!/usr/bin/python3\n"

    install_root = tmp_path / "install"
    install_root.mkdir()
    create_selection_lock(install_root)
    state_root = tmp_path / "state"
    verifier = verifier_for_test(tmp_path)
    staged = run(INSTALLER, first, digest, install_root, verifier, state_root, "--stage-only")
    assert staged.returncode == 0, staged.stderr
    assert staged.stdout == "changed\n"
    assert (install_root / digest).is_dir()
    assert not os.path.lexists(install_root / "current")

    installed = run(INSTALLER, first, digest, install_root, verifier, state_root)
    assert installed.returncode == 0, installed.stderr
    assert installed.stdout == "changed\n"
    repeated = run(INSTALLER, first, digest, install_root, verifier, state_root)
    assert repeated.returncode == 0, repeated.stderr
    assert repeated.stdout == "unchanged\n"

    selected = (install_root / "current").resolve(strict=True)
    assert selected == install_root / digest
    manifest = json.loads((selected / "artifact-manifest.json").read_bytes())
    assert manifest["format"] == "lowerduckpond-static-host-agent-artifact-v1"
    assert manifest["python"] == "3.14"
    assert run(verifier, selected).returncode == 0
    assert_native_import_preserves_artifact(selected, verifier)
    assert_installed_worker_fixture_materializes_launch(selected, tmp_path)
    assert run(verifier, selected).returncode == 0


def assert_installed_worker_fixture_materializes_launch(artifact: Path, tmp_path: Path) -> None:
    """Exercise the actual hosted fixture writer in the isolated installed artifact."""
    witness = REPOSITORY_ROOT / "config/ansible/molecule/m3_8/m3_12_worker_view.py"
    prepared = run(
        sys.executable,
        "-I",
        "-B",
        "-c",
        r"""
from pathlib import Path
import os, runpy, sys
artifact, code, root = map(Path, sys.argv[1:])
sys.path.insert(0, str(artifact / "site-packages"))
from lowerduckpond_static_host_agent import droplet_enrollment
from lowerduckpond_static_host_agent.platform_launch import (
    require_local_launch_binding, verify_launch,
)
from scripts import m3_12_droplet_observe as observe
records = root / "worker-authority"
state = root / "worker-state"
view = records / droplet_enrollment.PUBLICATION_VIEW
observe.HOST_KEY = root / "ssh_host_ed25519_key.pub"
observe.MACHINE_ID = root / "machine-id"
observe.SYSTEM_UUID = root / "system-uuid"
observe.MACHINE_ID.write_bytes(b"1" * 32 + b"\n")
observe.SYSTEM_UUID.write_text("10000000-2000-3000-4000-500000000000\n")
droplet_enrollment.DOCKER_MARKER = root / "no-marker-in-synthetic-host-view"
launch = runpy.run_path(str(code))["create_launch"]
launch.__globals__.update(ROOT=records, STATE=state, VIEW=view)
launch(artifact.name, owner=os.geteuid())
receipt = verify_launch(state, view, owner=os.geteuid())
require_local_launch_binding(view, receipt, disposable=False, owner=os.geteuid())
assert (view / "launch-receipt.json").is_file()
""",
        artifact,
        witness,
        tmp_path,
    )
    assert prepared.returncode == 0, prepared.stderr


@pytest.mark.parametrize("fault", ["none", "changed-transaction", "changed-candidate"])
def test_first_enrollment_pins_the_artifact_before_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    wrapper = runpy.run_path(str(NATIVE_ACTION))
    reviewed_candidate = wrapper["reviewed_candidate"]
    candidate = b'{"hostAgentSha256":"' + b"a" * 64 + b'"}'
    transaction = json.dumps(
        {"binding": {"candidateSha256": sha256(candidate).hexdigest()}}
    ).encode()
    read_order = []

    def read(_directory: int, name: str, _maximum: int) -> bytes:
        read_order.append(name)
        raw = transaction if name == "transaction.json" else candidate
        changed = (fault == "changed-transaction" and name == "transaction.json") or (
            fault == "changed-candidate" and name == "candidate.json"
        )
        return raw + b" " if changed else raw

    namespace = reviewed_candidate.__globals__
    monkeypatch.setitem(
        namespace, "open_protected_directory", lambda *_: os.open(tmp_path, os.O_RDONLY)
    )
    monkeypatch.setitem(namespace, "read_protected", read)
    expected = sha256(transaction).hexdigest()
    if fault == "none":
        assert reviewed_candidate(-1, expected) == candidate
    else:
        with pytest.raises(ValueError, match=r"native reviewed .* changed"):
            reviewed_candidate(-1, expected)
    assert read_order == (
        ["transaction.json"]
        if fault == "changed-transaction"
        else ["transaction.json", "candidate.json"]
    )


def assert_native_import_preserves_artifact(artifact: Path, verifier: Path) -> None:
    scripts = artifact / "site-packages/scripts"
    # Model the real root launcher's ability to write despite artifact modes.
    scripts.chmod(0o755)
    try:
        loaded = run(
            sys.executable,
            "-I",
            "-c",
            """
from pathlib import Path
from runpy import run_path
import sys

artifact = Path(sys.argv[2])
load = run_path(sys.argv[1])["load_verified_action"]
action = load(artifact)
assert Path(sys.modules[action.__module__].__file__) == (
    artifact / "site-packages/scripts/m3_12_native.py"
)
""",
            NATIVE_ACTION,
            artifact,
        )
    finally:
        scripts.chmod(ARCHIVE_ROOT_MODE)

    assert loaded.returncode == 0, loaded.stderr
    verified = run(verifier, artifact)
    assert verified.returncode == 0, verified.stderr


def test_installer_verifies_a_concurrent_enotempty_publication_winner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    artifact = tmp_path / "artifact.tar"
    build = run(BUILDER, artifact)
    assert build.returncode == 0, build.stderr
    digest = build.stdout.strip()
    install_root = tmp_path / "install"
    install_root.mkdir()
    create_selection_lock(install_root)
    state_root = tmp_path / "state"
    verifier = verifier_for_test(tmp_path)
    destination = install_root / digest
    original_rename = Path.rename
    collided = False

    def publish_concurrent_winner(source: Path, target: Path) -> Path:
        nonlocal collided
        if not collided and target == destination and source.name.startswith(".install-"):
            collided = True
            shutil.copytree(source, target)
            raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY), target)
        return original_rename(source, target)

    monkeypatch.setattr(Path, "rename", publish_concurrent_winner)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            os.fspath(INSTALLER),
            os.fspath(artifact),
            digest,
            os.fspath(install_root),
            os.fspath(verifier),
            os.fspath(state_root),
        ],
    )
    installer = runpy.run_path(os.fspath(INSTALLER), run_name="installer_under_test")

    installer["main"]()

    captured = capsys.readouterr()
    assert collided is True
    assert captured.out == "changed\n"
    assert captured.err == ""
    assert (install_root / "current").resolve(strict=True) == destination
    assert not any(entry.name.startswith(".install-") for entry in install_root.iterdir())


def test_installer_refuses_drift_in_an_existing_version(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.tar"
    build = run(BUILDER, artifact)
    assert build.returncode == 0, build.stderr
    digest = build.stdout.strip()
    install_root = tmp_path / "install"
    install_root.mkdir()
    create_selection_lock(install_root)
    state_root = tmp_path / "state"
    verifier = verifier_for_test(tmp_path)
    assert run(INSTALLER, artifact, digest, install_root, verifier, state_root).returncode == 0

    selected = install_root / digest
    victim = next((selected / "site-packages").rglob("*.py"))
    victim.chmod(0o644)
    victim.write_bytes(victim.read_bytes() + b"\n")
    victim.chmod(ARCHIVE_FILE_MODE)

    refused = run(INSTALLER, artifact, digest, install_root, verifier, state_root)
    assert refused.returncode != 0
    assert "content drifted" in refused.stderr


def test_installer_refuses_to_select_an_upgrade_with_an_active_intent(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "artifact.tar"
    build = run(BUILDER, artifact)
    assert build.returncode == 0, build.stderr
    digest = build.stdout.strip()
    install_root = tmp_path / "install"
    install_root.mkdir()
    create_selection_lock(install_root)
    previous = install_root / "previous"
    previous.mkdir()
    (install_root / "current").symlink_to(previous, target_is_directory=True)
    state_root = tmp_path / "state"
    intents = state_root / "intents"
    intents.mkdir(parents=True)
    (intents / "legacy.json").write_text("{}", encoding="utf-8")
    verifier = verifier_for_test(tmp_path)

    staged = run(INSTALLER, artifact, digest, install_root, verifier, state_root, "--stage-only")
    assert staged.returncode == 0 and staged.stdout == "changed\n", staged.stderr
    assert run(verifier, install_root / digest).returncode == 0
    assert (install_root / "current").resolve(strict=True) == previous
    assert (intents / "legacy.json").read_text(encoding="utf-8") == "{}"

    refused = run(INSTALLER, artifact, digest, install_root, verifier, state_root)

    assert refused.returncode != 0
    assert "active lifecycle intent blocks" in refused.stderr
    assert (install_root / "current").resolve(strict=True) == previous

    (intents / "legacy.json").unlink()
    installed = run(INSTALLER, artifact, digest, install_root, verifier, state_root)
    assert installed.returncode == 0, installed.stderr
    assert (install_root / "current").resolve(strict=True) == install_root / digest


def test_installer_accepts_an_already_selected_artifact_with_an_active_intent(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "artifact.tar"
    build = run(BUILDER, artifact)
    assert build.returncode == 0, build.stderr
    digest = build.stdout.strip()
    install_root = tmp_path / "install"
    install_root.mkdir()
    create_selection_lock(install_root)
    state_root = tmp_path / "state"
    verifier = verifier_for_test(tmp_path)
    installed = run(INSTALLER, artifact, digest, install_root, verifier, state_root)
    assert installed.returncode == 0, installed.stderr
    destination = install_root / digest

    intents = state_root / "intents"
    intents.mkdir(parents=True)
    (intents / "active.json").write_text("{}", encoding="utf-8")
    repeated = run(INSTALLER, artifact, digest, install_root, verifier, state_root)

    assert repeated.returncode == 0, repeated.stderr
    assert repeated.stdout == "unchanged\n"
    assert (install_root / "current").resolve(strict=True) == destination


def test_installer_removes_a_safe_abandoned_intent_temporary_before_selection(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "artifact.tar"
    build = run(BUILDER, artifact)
    assert build.returncode == 0, build.stderr
    digest = build.stdout.strip()
    install_root = tmp_path / "install"
    install_root.mkdir()
    create_selection_lock(install_root)
    previous = install_root / "previous"
    previous.mkdir()
    (install_root / "current").symlink_to(previous, target_is_directory=True)
    state_root = tmp_path / "state"
    intents = state_root / "intents"
    intents.mkdir(parents=True)
    temporary = intents / f".ldp-state-{'a' * 32}"
    temporary.write_bytes(b"interrupted")
    temporary.chmod(0o600)
    verifier = verifier_for_test(tmp_path)

    installed = run(INSTALLER, artifact, digest, install_root, verifier, state_root)

    assert installed.returncode == 0, installed.stderr
    assert not temporary.exists()
    assert (install_root / "current").resolve(strict=True) == install_root / digest


@pytest.mark.parametrize("unsafe_shape", ["name", "mode", "symlink"])
def test_installer_refuses_an_unsafe_reserved_intent_temporary(
    tmp_path: Path,
    unsafe_shape: str,
) -> None:
    artifact = tmp_path / "artifact.tar"
    build = run(BUILDER, artifact)
    assert build.returncode == 0, build.stderr
    digest = build.stdout.strip()
    install_root = tmp_path / "install"
    install_root.mkdir()
    create_selection_lock(install_root)
    previous = install_root / "previous"
    previous.mkdir()
    (install_root / "current").symlink_to(previous, target_is_directory=True)
    state_root = tmp_path / "state"
    intents = state_root / "intents"
    intents.mkdir(parents=True)
    name = ".ldp-state-not-random" if unsafe_shape == "name" else f".ldp-state-{'a' * 32}"
    temporary = intents / name
    if unsafe_shape == "symlink":
        temporary.symlink_to(tmp_path / "outside")
    else:
        temporary.write_bytes(b"interrupted")
        temporary.chmod(0o644 if unsafe_shape == "mode" else 0o600)
    verifier = verifier_for_test(tmp_path)

    refused = run(INSTALLER, artifact, digest, install_root, verifier, state_root)

    assert refused.returncode != 0
    assert "reserved intent temporary" in refused.stderr
    assert (install_root / "current").resolve(strict=True) == previous


def test_installer_holds_selection_exclusion_across_intent_scan_and_switch(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "artifact.tar"
    build = run(BUILDER, artifact)
    assert build.returncode == 0, build.stderr
    digest = build.stdout.strip()
    install_root = tmp_path / "install"
    install_root.mkdir()
    selection_lock = create_selection_lock(install_root)
    previous = install_root / "previous"
    previous.mkdir()
    (install_root / "current").symlink_to(previous, target_is_directory=True)
    state_root = tmp_path / "state"
    intents = state_root / "intents"
    intents.mkdir(parents=True)
    verifier = verifier_for_test(tmp_path)

    descriptor = os.open(selection_lock, os.O_RDONLY | os.O_CLOEXEC)
    fcntl.flock(descriptor, fcntl.LOCK_SH)
    process = subprocess.Popen(  # noqa: S603 - fixed reviewed test helper path.
        [
            os.fspath(INSTALLER),
            os.fspath(artifact),
            digest,
            os.fspath(install_root),
            os.fspath(verifier),
            os.fspath(state_root),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        # The locked S3 SDK adds many files to stage and sync before selection.
        # Setup may take longer on a shared filesystem; lock behavior below is
        # still asserted only after the complete candidate becomes available.
        deadline = time.monotonic() + ARTIFACT_STAGING_TIMEOUT_SECONDS
        while not (install_root / digest).exists() and time.monotonic() < deadline:
            assert process.poll() is None
            time.sleep(0.01)
        assert (install_root / digest).is_dir()
        with pytest.raises(subprocess.TimeoutExpired):
            process.wait(timeout=0.1)
        (intents / "concurrent.json").write_text("{}", encoding="utf-8")
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)

    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode != 0
    assert stdout == ""
    assert "active lifecycle intent blocks" in stderr
    assert (install_root / "current").resolve(strict=True) == previous


def test_installer_resolves_an_unchanged_selection_while_holding_exclusion(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "artifact.tar"
    build = run(BUILDER, artifact)
    assert build.returncode == 0, build.stderr
    digest = build.stdout.strip()
    install_root = tmp_path / "install"
    install_root.mkdir()
    selection_lock = create_selection_lock(install_root)
    destination = install_root / digest
    state_root = tmp_path / "state"
    verifier = verifier_for_test(tmp_path)
    installed = run(INSTALLER, artifact, digest, install_root, verifier, state_root)
    assert installed.returncode == 0, installed.stderr
    assert (install_root / "current").resolve(strict=True) == destination

    descriptor = os.open(selection_lock, os.O_RDONLY | os.O_CLOEXEC)
    fcntl.flock(descriptor, fcntl.LOCK_SH)
    process = subprocess.Popen(  # noqa: S603 - fixed reviewed test helper path.
        [
            os.fspath(INSTALLER),
            os.fspath(artifact),
            digest,
            os.fspath(install_root),
            os.fspath(verifier),
            os.fspath(state_root),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            process.wait(timeout=0.1)
        other = install_root / "other"
        other.mkdir()
        replacement = install_root / ".current-test"
        replacement.symlink_to(other, target_is_directory=True)
        replacement.replace(install_root / "current")
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)

    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 0, stderr
    assert stdout == "changed\n"
    assert (install_root / "current").resolve(strict=True) == destination


def test_preflight_extraction_preserves_reviewed_modes_under_restrictive_umask(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "artifact.tar"
    build = run(BUILDER, artifact)
    assert build.returncode == 0, build.stderr

    preflight = PREFLIGHT.read_text(encoding="utf-8")
    assert 'tar --extract --same-permissions --file "${first_artifact}"' in preflight

    extracted = tmp_path / "extracted"
    extracted.mkdir()
    original_umask = os.umask(0o077)
    try:
        extraction = run(
            "tar",
            "--extract",
            "--same-permissions",
            "--file",
            artifact,
            "--directory",
            extracted,
            "--strip-components=1",
        )
    finally:
        os.umask(original_umask)
    assert extraction.returncode == 0, extraction.stderr
    assert (extracted / "site-packages").stat().st_mode & 0o777 == ARCHIVE_ROOT_MODE

    extracted.chmod(ARCHIVE_ROOT_MODE)
    verifier = verifier_for_test(tmp_path)
    verified = run(verifier, extracted)
    assert verified.returncode == 0, verified.stderr


def test_dark_worker_unit_consumes_the_reviewed_sandbox_contract() -> None:
    lines = Counter(WORKER_UNIT_TEMPLATE.read_text(encoding="utf-8").splitlines())
    expected = Counter(f"{key}={value}" for key, value in ARCHIVE_SANDBOX_STATIC_PROPERTIES)
    # This trusted root-owned entry point begins as ldp-provisioner and needs
    # exactly one sudo transition into the fixed UUID-only executor. Sudo/PAM
    # needs AF_UNIX sockets, pipe2, and resource-limit operations, while the
    # private network namespace and cgroup/rlimit ceilings remain fixed. The
    # archive helper itself retains the reviewed no-new-privileges policy.
    # The installed executor enforces cumulative local parser work separately.
    # Only the trusted coordinator can spend longer waiting for provider proofs.
    expected["RuntimeMaxSec=5min"] -= 1
    expected["RuntimeMaxSec=20min"] += 1
    expected["NoNewPrivileges=true"] -= 1
    expected["NoNewPrivileges=false"] += 1
    expected["CapabilityBoundingSet="] -= 1
    expected["CapabilityBoundingSet=CAP_CHOWN CAP_SETGID CAP_SETUID"] += 1
    expected["RestrictAddressFamilies=~AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET"] -= 1
    expected["RestrictAddressFamilies=AF_UNIX"] += 1
    expected["SystemCallFilter=~@network-io"] -= 1
    expected["SystemCallFilter=~@resources"] -= 1
    expected["SystemCallFilter=~prlimit64"] -= 1
    expected["SystemCallFilter=~pipe pipe2 mknod mknodat"] -= 1
    expected["SystemCallFilter=~mknod mknodat"] += 1
    expected["SystemCallFilter=~clone clone3 fork vfork"] -= 1
    expected["InaccessiblePaths=/proc"] -= 1
    for property_line, count in expected.items():
        assert lines[property_line] == count
    assert lines["TemporaryFileSystem=/workspace:rw,size=64M,nr_inodes=4096,mode=0700"] == 1
    assert lines["BindReadOnlyPaths=/usr"] == 1
    assert lines["BindReadOnlyPaths=/lib"] == 1
    assert lines["BindReadOnlyPaths=/lib64"] == 1
    assert lines["BindReadOnlyPaths=/etc/lowerduckpond/static-publication.json"] == 1
    assert lines["BindPaths=/run/caddy"] == 1
    assert lines["BindPaths={{ static_host_agent_release_root }}"] == 1
    assert lines["BindReadOnlyPaths=/run/systemd"] == 1
    assert lines["BindPaths=/etc/caddy"] == 1
    assert lines["InaccessiblePaths=/proc"] == 0
