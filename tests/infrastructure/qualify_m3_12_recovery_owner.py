"""Exercise the installed owner service on a network-disabled Ubuntu fixture."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

from scripts import m3_11_production_lease as lease
from scripts import m3_12_native as native

SERVICE = "lowerduckpond-m3-12-recovery-owner.service"
RUN = Path("/run/lowerduckpond-m3-12-recovery-owner")
NATIVE = Path("/usr/local/libexec/lowerduckpond")
SYSTEMCTL = ["/usr/bin/systemctl"]


def run(*args: str) -> None:
    subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)  # noqa: S603


def state() -> str:
    return subprocess.check_output(  # noqa: S603 - fixed service query
        [*SYSTEMCTL, "show", "--property=ActiveState", "--value", SERVICE], text=True
    ).strip()


def ready(client: subprocess.Popen[bytes]) -> str:
    while state() != "active":
        assert client.poll() is None, "owner service failed to become active"
        time.sleep(0.1)
    path = RUN / "token"
    meta = path.stat()
    assert (meta.st_uid, meta.st_gid, meta.st_mode & 0o777) == (0, 0, 0o600)
    return path.read_text(encoding="ascii").strip()


def guarded(token: str) -> None:
    with lease.action(native.LEASE, owner=0, token=token):
        pass


def drained(token: str) -> None:
    assert not RUN.exists()
    assert (native.LEASE / "token").read_bytes() == lease.REVOKED
    assert not native.CGROUP_EVENTS.exists() or "populated 0" in (
        native.CGROUP_EVENTS.read_text(encoding="ascii").splitlines()
    )
    try:
        guarded(token)
    except ValueError:
        return
    raise AssertionError("retired owner token was accepted")


def exercise(asset: Path, artifact: str) -> None:
    NATIVE.chmod(0o755)
    launcher = NATIVE / "m3-12-recovery-owner"
    stage = (
        "/usr/bin/python3",
        "-I",
        "-B",
        str(asset.parent / "stage-m3-12-recovery-owner"),
        artifact,
        str(asset),
    )
    run(*stage)
    inode = launcher.stat().st_ino
    run(*stage)
    assert launcher.stat().st_ino == inode and launcher.read_bytes() == asset.read_bytes()
    print("M312_OWNER_REVIEWED_STAGING_VERIFIED", flush=True)
    command = [
        "/usr/bin/systemd-run",
        "--quiet",
        "--wait",
        "--collect",
        f"--unit={SERVICE}",
        "--property=Type=notify",
        "--property=NotifyAccess=main",
        "--property=ExitType=cgroup",
        "--property=KillMode=process",
        "--property=Restart=no",
        "--property=TimeoutStartSec=infinity",
        "--property=TimeoutStopSec=infinity",
        "--property=RuntimeMaxSec=1d",
        f"--property=RuntimeDirectory={RUN.name}",
        "--property=RuntimeDirectoryMode=0700",
        "--property=UMask=0077",
        str(launcher),
    ]
    unbounded = [part.replace("RuntimeMaxSec=1d", "RuntimeMaxSec=infinity") for part in command]
    refused = subprocess.run(  # noqa: S603 - fixed test command
        unbounded, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False
    )
    assert refused.returncode != 0 and not RUN.exists() and not native.LEASE.exists()
    print("M312_OWNER_UNBOUNDED_REFUSED", flush=True)
    for kill in (False, True):
        with subprocess.Popen(  # noqa: S603 - fixed fixture command
            command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ) as client:
            token = ready(client)
            guarded(token)
            if not kill:
                client.kill()
                client.wait()
                assert state() == "active"
                assert (RUN / "token").read_text(encoding="ascii").strip() == token
                guarded(token)
                print("M312_OWNER_CLIENT_LOSS_SURVIVED", flush=True)
            # A descendant-tracked unit present at release must be drained by the native owner.
            populate_action()
            if kill:
                run(*SYSTEMCTL, "kill", "--kill-whom=main", "--signal=KILL", SERVICE)
                assert client.wait() != 0
            else:
                run(*SYSTEMCTL, "stop", SERVICE)
            drained(token)
            print(
                "M312_OWNER_SUPERVISOR_DEATH_DRAINED" if kill else "M312_OWNER_RELEASE_DRAINED",
                flush=True,
            )

    # A fixture authorization interval only. Keep the failed unit queryable to prove the cause.
    expiry = [
        part.replace("RuntimeMaxSec=1d", "RuntimeMaxSec=30s")
        for part in command
        if part != "--collect"
    ]
    with subprocess.Popen(expiry, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as client:  # noqa: S603
        token = ready(client)
        guarded(token)
        before = custody()
        populate_action()
        run(*SYSTEMCTL, "start", SERVICE)
        assert custody() == before
        assert (RUN / "token").read_text(encoding="ascii").strip() == token
        print("M312_OWNER_RECONNECT_DID_NOT_RENEW", flush=True)
        assert client.wait() != 0
        assert property_value("Result") == "timeout"
        assert property_value("NRestarts") == "0"
        drained(token)
        print("M312_OWNER_EXPIRY_DRAINED_NO_REACQUISITION", flush=True)


def property_value(name: str) -> str:
    return subprocess.check_output(  # noqa: S603 - fixed service query
        [*SYSTEMCTL, "show", "--property=" + name, "--value", SERVICE], text=True
    ).strip()


def custody() -> tuple[str, str, str]:
    return (
        property_value("InvocationID"),
        property_value("ActiveEnterTimestampMonotonic"),
        property_value("RuntimeMaxUSec"),
    )


def populate_action() -> None:
    run(
        "/usr/bin/systemd-run",
        "--quiet",
        "--collect",
        f"--unit={native.UNIT}",
        "--property=ExitType=cgroup",
        "--property=KillMode=control-group",
        "/usr/bin/sleep",
        "infinity",
    )
    assert "populated 1" in native.CGROUP_EVENTS.read_text(encoding="ascii").splitlines()
