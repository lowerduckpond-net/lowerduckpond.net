"""Pinned one-shot transport. The controller retains the lease and verifies the recap."""

from __future__ import annotations

import re
import select
import shlex
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import IO

from lowerduckpond_static_contracts import decode_json_object

from scripts.m3_12_contracts import MAX_RECORD_BYTES, Document, encode, require
from scripts.m3_12_droplet_action import UNIT
from scripts.m3_12_droplet_ssh import Endpoint, _arguments, source_argv
from scripts.m3_12_source_local import WORK

HEARTBEAT = 15


BOOTSTRAP = Path(__file__).with_name("m3_12_installer_bootstrap.py")
COLD_ENTRY = """
import sys
sys.path.insert(0, sys.argv[1] + '/artifact/site-packages')
from scripts.m3_12_source_local import install
raise SystemExit(install(*sys.argv[2:]))
"""


def command(artifact: str, expected: str, bootstrap: str | None = None) -> list[str]:
    launcher = source_argv(artifact, "install", expected)
    if bootstrap is not None:
        require(
            re.fullmatch(r"/var/lib/ldp-installer-[a-z0-9_]{8}", bootstrap) is not None,
            "installer-bootstrap-path-invalid",
        )
        launcher = ["/usr/bin/python3", "-I", "-B", "-c", COLD_ENTRY, bootstrap, artifact, expected]
    return [
        "/usr/bin/sudo",
        "--non-interactive",
        "/usr/bin/systemd-run",
        "--quiet",
        "--wait",
        "--pipe",
        "--collect",
        "--expand-environment=no",
        f"--unit={UNIT}",
        "--service-type=exec",
        "--property=KillMode=control-group",
        "--property=TimeoutStopSec=15s",
        "--property=PrivateTmp=true",
        "--property=LimitCORE=0",
        "--property=UMask=0077",
        f"--property=RuntimeDirectory={WORK.name}",
        "--property=RuntimeDirectoryMode=0700",
        # /run can be noexec. Only the locked wheels need an executable mapping.
        f"--property=TemporaryFileSystem={WORK}/lib:rw,nodev,nosuid,exec,mode=0700,size=192M",
        *launcher,
    ]


def _receive(
    output: IO[bytes], control: IO[bytes], owner: IO[bytes], observe: Callable[[str], None]
) -> Document:
    # Progress must neither reset the heartbeat nor mask a disconnected owner.
    next_ping = time.monotonic() + HEARTBEAT
    while True:
        remaining = next_ping - time.monotonic()
        if remaining <= 0 or not select.select([output], [], [], remaining)[0]:
            for channel in (owner, control):
                channel.write(b".")
                channel.flush()
            next_ping = time.monotonic() + HEARTBEAT
            continue
        raw = output.readline(MAX_RECORD_BYTES + 1)
        result: Document = decode_json_object(raw, maximum_bytes=MAX_RECORD_BYTES)
        require(encode(result) == raw, "source-installer-result-changed")
        if "progress" in result:
            observe(result["progress"])
        if set(result) != {"progress"}:
            return result


@dataclass(frozen=True)
class Installer:
    bundle: bytes = field(repr=False)
    trust: list[str]
    phase: str = "dark-staging"
    bootstrap: str | None = None
    delivery: dict[str, str] = field(default_factory=dict, repr=False)

    @property
    def digest(self) -> str:
        return sha256(self.bundle).hexdigest()

    def execute(  # noqa: PLR0913 - private SSH and receipt channels
        self,
        endpoint: Endpoint,
        known_hosts: Path,
        request: Document,
        credentials: dict[str, str],
        owner: IO[bytes],
        *,
        observe: Callable[[str], None],
    ) -> Document:
        artifact = request["variables"]["static_host_agent_artifact_sha256"]
        args = _arguments(
            endpoint, known_hosts, shlex.join(command(artifact, self.digest, self.bootstrap))
        )
        args[1:1] = ["-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"]
        with subprocess.Popen(  # noqa: S603 - pinned endpoint, fixed unit and verified launcher
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as process:
            assert process.stdin and process.stdout  # noqa: S101 - fixed pipes
            output, control = process.stdout, process.stdin
            try:
                control.write(
                    encode(
                        {
                            **request,
                            "phase": self.phase,
                            "delivery": self.delivery,
                            "ipv4": endpoint.provider.ipv4,
                            "size": len(self.bundle),
                            "trust": self.trust,
                        }
                    )
                )
                control.write(self.bundle)
                control.flush()
                require(
                    output.readline(66) == self.digest.encode() + b"\n",
                    "source-installer-not-ready",
                )
                control.write(encode(credentials))
                control.flush()
                result = _receive(output, control, owner, observe)
                control.close()
                require(not output.read(1) and process.wait() == 0, "source-installer-incomplete")
                require(
                    result["bundleSha256"] == self.digest and type(result["returnCode"]) is int,
                    "source-installer-result-changed",
                )
                return result
            finally:
                if process.poll() is None:
                    process.kill()
