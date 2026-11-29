"""Read the one authorized production guest with the existing strict SSH pin."""

from __future__ import annotations

import os
import shlex
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from subprocess import CalledProcessError

from scripts.m3_12_contracts import CANARY_DROPLET, MAX_RECORD_BYTES, Document, decode, require
from scripts.m3_12_droplet_observe import ed25519_key
from scripts.m3_12_droplet_ssh import PROBE, REMOTE_PROBE, SSH_TRANSPORT_EXIT
from scripts.qualification_probe import bounded_command

ADDRESS = "157.230.203.161"
ALIAS = "lowerduckpond.net"


@dataclass(frozen=True)
class ProductionSSH:
    known_hosts: Path
    identity: Path = field(repr=False)
    signer: Path = field(repr=False)
    expected_pin: str

    def _private_file(self, path: Path, maximum: int) -> os.stat_result:
        meta = path.lstat()
        require(
            path.is_absolute()
            and path.resolve(strict=True) == path
            and stat.S_ISREG(meta.st_mode)
            and meta.st_uid == os.geteuid()
            and meta.st_nlink == 1
            and not meta.st_mode & 0o077
            and 0 < meta.st_size <= maximum,
            "canary-ssh-input-unsafe",
        )
        return meta

    def _verify(self) -> None:
        self._private_file(self.identity, 16 * 1024)
        pin_stat = self._private_file(self.known_hosts, 2048)
        fd = os.open(self.known_hosts, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            pinned = handle.read(2049)
            opened = os.fstat(handle.fileno())
            require(
                (opened.st_dev, opened.st_ino, opened.st_ctime_ns)
                == (pin_stat.st_dev, pin_stat.st_ino, pin_stat.st_ctime_ns),
                "canary-ssh-pin-changed",
            )
        host, separator, key = pinned.removesuffix(b"\n").partition(b" ")
        require(
            host == ALIAS.encode("ascii") and separator == b" " and b"\n" not in key,
            "canary-ssh-pin-invalid",
        )
        normalized, actual = ed25519_key(key)
        require(normalized == key and actual == self.expected_pin, "canary-ssh-pin-changed")
        meta = self.signer.lstat()
        parent = self.signer.parent.lstat()
        require(
            self.signer.is_absolute()
            and self.signer.resolve(strict=True) == self.signer
            and stat.S_ISSOCK(meta.st_mode)
            and meta.st_uid == parent.st_uid == os.geteuid()
            and not (meta.st_mode | parent.st_mode) & 0o077,
            "canary-ssh-signer-unsafe",
        )

    def read(self) -> tuple[str, Document]:
        self._verify()
        options = [
            "-F",
            "/dev/null",
            "-T",
            "-x",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "HostKeyAlgorithms=ssh-ed25519",
            "-o",
            f"HostKeyAlias={ALIAS}",
            "-o",
            f"UserKnownHostsFile={shlex.quote(str(self.known_hosts))}",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            f"IdentityAgent={shlex.quote(str(self.signer))}",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ControlMaster=no",
            "-S",
            "none",
            "-i",
            str(self.identity),
        ]
        try:
            raw = bounded_command(
                ["/usr/bin/ssh", *options, "--", f"ldp-admin@{ADDRESS}", REMOTE_PROBE],
                stdin=PROBE.read_bytes(),
                check=True,
                timeout=None,
                maximum=MAX_RECORD_BYTES,
            )
        except CalledProcessError as error:
            if error.returncode == SSH_TRANSPORT_EXIT:
                raise ConnectionError("canary-ssh-transport-failed") from None
            raise ValueError("canary-ssh-guest-probe-failed") from None
        if raw is None:
            raise ValueError("canary-ssh-guest-observation-missing")
        observed = decode(raw, "droplet-observation")
        require(
            observed["metadata"]["dropletId"] == CANARY_DROPLET
            and observed["hostIdentity"]["hostKeySha256"] == self.expected_pin,
            "canary-ssh-guest-identity-changed",
        )
        self._verify()
        return datetime.now(UTC).isoformat(timespec="microseconds"), observed
