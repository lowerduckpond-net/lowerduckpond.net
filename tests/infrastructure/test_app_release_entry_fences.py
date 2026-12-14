from __future__ import annotations

import fcntl
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROLES = Path(__file__).parents[2] / "config/ansible/roles"
ADAPTER = ROLES / "static_operator/files/static-operator-adapter"
PAUSE = "/var/lib/lowerduckpond/app-release/writers-paused"
INTAKE = "/var/lib/lowerduckpond/app-release/intake-closed"
REPOSITORY = "/var/cache/lowerduckpond-backup/repository.lock"
SELECTION = "/opt/lowerduckpond/static-host-agent/selection.lock"
TEMPORARY_REFUSAL = 75


@pytest.mark.parametrize(
    "path, marker_name, early",
    [
        (ADAPTER, INTAKE, True),
        (ADAPTER, INTAKE, False),
        *(
            (ROLES / "static_host_agent/files" / command, PAUSE, False)
            for command in (
                "execute-authorized-job",
                "reconcile-authorized-jobs",
                "archive-construction-service",
                "archive-cleanup-service",
                "archive-export-service",
                "emergency-delete-tenant",
            )
        ),
    ],
)
def test_launcher_refuses_before_import_even_when_the_marker_arrives_during_flock(  # noqa: PLR0913
    path: Path,
    marker_name: str,
    *,
    early: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock = tmp_path / "selection.lock"
    lock.touch(mode=0o600)
    marker = tmp_path / Path(marker_name).name
    if early:
        marker.symlink_to(tmp_path / "absent")
    real_fstat, real_flock = os.fstat, fcntl.flock
    opened: list[int] = []

    def protected(fileno: int) -> SimpleNamespace:
        metadata = real_fstat(fileno)
        assert os.path.samestat(metadata, lock.stat())
        opened.append(fileno)
        return SimpleNamespace(st_mode=metadata.st_mode, st_uid=0, st_gid=0, st_nlink=1, st_size=0)

    def close_while_waiting(fileno: int, operation: int) -> None:
        assert operation == fcntl.LOCK_SH
        real_flock(fileno, operation)
        marker.symlink_to(tmp_path / "absent")

    body, found, _ = path.read_text().partition("sys.path.insert(")
    assert found
    source = body.replace(SELECTION, str(lock)).replace(marker_name, str(marker))
    monkeypatch.setattr(os, "fstat", protected)
    monkeypatch.setattr(fcntl, "flock", close_while_waiting)
    monkeypatch.setattr(sys, "dont_write_bytecode", sys.dont_write_bytecode)
    try:
        with pytest.raises(SystemExit) as exited:
            exec(  # noqa: S102 - exercise fixed pre-import code with private test paths
                compile(
                    source + "\nraise AssertionError('selected import reached')\n",
                    str(path),
                    "exec",
                ),
                {},
            )
        assert exited.value.code == TEMPORARY_REFUSAL
        assert capsys.readouterr().err == f"app_release_{marker.name.replace('-', '_')}\n"
        assert len(opened) == (0 if early else 1)
    finally:
        for descriptor in opened:
            os.close(descriptor)


@pytest.mark.parametrize(
    "template,arguments",
    [
        ("backup.j2", []),
        ("backup-maintenance.j2", []),
        ("backup-state-identity.j2", ["--initialize"]),
        ("backup-audit-protection.j2", ["--verify"]),
    ],
)
def test_backup_refuses_after_a_wait_for_repository_exclusion(
    tmp_path: Path, template: str, arguments: list[str]
) -> None:
    source = (ROLES / "backup/templates" / template).read_text()
    _, found, before_environment = source.partition("exec 9<")
    assert found
    guard, found, _ = before_environment.partition("# shellcheck")
    assert found
    lock = tmp_path / "repository.lock"
    marker = tmp_path / "writers-paused"
    program = ("set -eu\nexec 9<" + guard).replace(REPOSITORY, str(lock)).replace(
        "${lock_path}", str(lock)
    ).replace(PAUSE, str(marker)).replace(
        "flock --exclusive 9", "echo waiting\nflock --exclusive 9"
    ) + "echo backup_environment_reached\n"
    with lock.open("wb") as parent:
        fcntl.flock(parent, fcntl.LOCK_EX)
        with subprocess.Popen(  # noqa: S603 - fixed installed shell guard with private test paths
            ["/bin/bash", "-c", program, template, *arguments],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as backup:
            assert backup.stdout is not None
            assert backup.stdout.readline() == "waiting\n"
            marker.symlink_to(tmp_path / "absent")
            fcntl.flock(parent, fcntl.LOCK_UN)
            stdout, stderr = backup.communicate(timeout=10)
            assert backup.returncode == TEMPORARY_REFUSAL
            assert stdout == ""
            assert stderr == "app_release_writers_paused\n"
