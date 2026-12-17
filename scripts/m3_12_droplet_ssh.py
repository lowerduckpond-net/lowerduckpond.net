"""Pinned SSH observations and the fixed source handoff for a disposable host."""

from __future__ import annotations

import os
import re
import shlex
import stat
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from pathlib import Path
from subprocess import CalledProcessError
from tempfile import TemporaryDirectory
from typing import Protocol

from lowerduckpond_static_contracts import ContractError, decode_json_object, validate_uuid7

from scripts.m3_12_contracts import (
    MAX_RECORD_BYTES,
    Document,
    ValidationError,
    decode,
    encode,
    require,
)
from scripts.m3_12_droplet_inventory import ApprovedAllocation, ProviderIdentity
from scripts.m3_12_droplet_observe import ed25519_key
from scripts.qualification_probe import bounded_command

PROBE = Path(__file__).with_name("m3_12_droplet_observe.py")
REMOTE_PROBE = "/usr/bin/sudo --non-interactive /usr/bin/python3 -I -B -"
REMOTE_RESTORE = "/usr/bin/sudo --non-interactive /usr/local/sbin/restore-static-host"
SSH_TRANSPORT_EXIT = 255


@dataclass(frozen=True)
class Endpoint:
    allocation: ApprovedAllocation
    provider: ProviderIdentity
    host_public_key: bytes = field(repr=False)
    identity_file: Path = field(repr=False)

    def validate(self) -> tuple[bytes, str]:
        try:
            address = IPv4Address(self.provider.ipv4)
        except ValueError:
            raise ValidationError("droplet-ssh-scope-changed") from None
        require(
            self.provider == self.allocation.identity
            and str(address) == self.provider.ipv4
            and address.is_global
            and not address.is_multicast,
            "droplet-ssh-scope-changed",
        )
        try:
            metadata = self.identity_file.lstat()
            resolved = self.identity_file.resolve(strict=True)
        except OSError, RuntimeError:
            raise ValidationError("droplet-ssh-identity-file-unsafe") from None
        require(
            self.identity_file.is_absolute()
            and resolved == self.identity_file
            and stat.S_ISREG(metadata.st_mode)
            and metadata.st_uid == os.geteuid()
            and metadata.st_nlink == 1
            and not metadata.st_mode & 0o077,
            "droplet-ssh-identity-file-unsafe",
        )
        return ed25519_key(self.host_public_key.strip())


def _options(endpoint: Endpoint, known_hosts: Path) -> list[str]:
    return [
        "-F",
        "/dev/null",
        "-T",
        "-x",
        "-o",
        "AddressFamily=inet",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "HostKeyAlgorithms=ssh-ed25519",
        "-o",
        f"UserKnownHostsFile={shlex.quote(str(known_hosts))}",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ControlMaster=no",
        "-S",
        "none",
        "-i",
        str(endpoint.identity_file),
    ]


def _arguments(endpoint: Endpoint, known_hosts: Path, command: str = REMOTE_PROBE) -> list[str]:
    return [
        "/usr/bin/ssh",
        *_options(endpoint, known_hosts),
        "--",
        f"ldp-admin@{endpoint.provider.ipv4}",
        command,
    ]


def installation_inventory(endpoint: Endpoint, known_hosts: Path) -> Document:
    """Use the same single-host pin for native Ansible bootstrap."""
    endpoint.validate()
    return {
        "hosting_nodes": {
            "hosts": {
                f"m312-{endpoint.allocation.role}": {
                    "ansible_host": endpoint.provider.ipv4,
                    "ansible_user": "ldp-admin",
                    "ansible_connection": "ssh",
                    "ansible_ssh_args": shlex.join(_options(endpoint, known_hosts)),
                    "ansible_ssh_common_args": "",
                    "ansible_ssh_extra_args": "",
                    "ansible_ssh_transfer_method": "piped",
                    "ansible_ssh_host_key_checking": True,
                }
            }
        }
    }


class SSHExecutor(Protocol):
    def __call__(
        self,
        arguments: list[str],
        *,
        stdin: bytes,
        check: bool,
        timeout: float | None,
        maximum: int,
    ) -> bytes | None: ...


ReadExecutor = SSHExecutor


def _call(
    endpoint: Endpoint, command: str, *, stdin: bytes = b"", executor: ReadExecutor | None = None
) -> bytes:
    public_key, _ = endpoint.validate()
    with TemporaryDirectory(prefix="ldp-m3-12-known-host-") as directory:
        known_hosts = Path(directory) / "known_hosts"
        fd = os.open(known_hosts, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as file:
            file.write(endpoint.provider.ipv4.encode("ascii") + b" " + public_key + b"\n")
        try:
            execute = bounded_command if executor is None else executor
            raw = execute(
                _arguments(endpoint, known_hosts, command),
                stdin=stdin,
                check=True,
                timeout=None,
                maximum=MAX_RECORD_BYTES,
            )
        except CalledProcessError as error:
            if error.returncode == SSH_TRANSPORT_EXIT:
                raise ConnectionError("droplet-ssh-transport-failed") from None
            raise ValidationError("droplet-ssh-probe-failed") from None
        except OSError:
            raise ConnectionError("droplet-ssh-transport-failed") from None
    if raw is None:
        raise ValidationError("droplet-ssh-observation-missing")

    return raw


def require_observation(endpoint: Endpoint, doc: Document) -> None:
    _, fingerprint = endpoint.validate()
    require(
        doc["metadata"]
        == {"dropletId": endpoint.provider.droplet_id, "ipv4": endpoint.provider.ipv4}
        and doc["hostIdentity"]["hostKeySha256"] == fingerprint,
        "droplet-ssh-observation-changed",
    )


def observe(endpoint: Endpoint, *, executor: ReadExecutor | None = None) -> Document:
    """Run the fixed probe over a fresh connection with only this host key trusted."""
    raw = _call(endpoint, REMOTE_PROBE, stdin=PROBE.read_bytes(), executor=executor)
    doc = decode(raw, "droplet-observation")
    require_observation(endpoint, doc)
    return doc


def capacity_sample(endpoint: Endpoint, *, allocation: bool) -> Document:
    operation = "--capacity-allocation" if allocation else "--capacity"
    raw = _call(endpoint, f"{REMOTE_PROBE} {operation}", stdin=PROBE.read_bytes())
    sample = decode(raw, "droplet-capacity-sample")
    require_observation(endpoint, sample["observation"])
    disk = sample["filesystem"]
    memory = sample["memoryBytes"]
    require(
        (sample["releaseAllocation"] is not None) == allocation
        and sample["sampleStartedUsec"] <= sample["sampleFinishedUsec"]
        and memory["MemAvailable"] <= memory["MemTotal"]
        and memory["SwapFree"] <= memory["SwapTotal"]
        and disk["availableBytes"] <= disk["freeBytes"] <= disk["totalBytes"]
        and disk["availableInodes"] <= disk["freeInodes"] <= disk["totalInodes"],
        "droplet-capacity-sample-inconsistent",
    )
    return sample


def observe_restore_fence(
    endpoint: Endpoint, *, executor: ReadExecutor, completed_restore_id: str | None = None
) -> Document:
    command = f"{REMOTE_PROBE} --restore-fence"
    if completed_restore_id is not None:
        require(endpoint.allocation.role == "restore", "droplet-restore-readback-role-changed")
        command += f" {validate_uuid7(completed_restore_id)}"
    raw = _call(endpoint, command, stdin=PROBE.read_bytes(), executor=executor)
    record = decode(raw, "droplet-fence-observation")
    require_observation(endpoint, record["observation"])
    return record


def observe_cold_restore(endpoint: Endpoint, *, executor: ReadExecutor) -> Document:
    require(endpoint.allocation.role == "restore", "droplet-restore-readback-role-changed")
    raw = _call(
        endpoint, f"{REMOTE_PROBE} --cold-install", stdin=PROBE.read_bytes(), executor=executor
    )
    record = decode_json_object(raw, maximum_bytes=MAX_RECORD_BYTES)
    require(
        encode(record) == raw
        and set(record) == {"fence", "certificateStoreAbsent"}
        and type(record["certificateStoreAbsent"]) is bool,
        "droplet-restore-cold-readback-invalid",
    )
    fence = decode(encode(record["fence"]), "droplet-fence-observation")
    require_observation(endpoint, fence["observation"])
    return record


def observe_browser_request(
    endpoint: Endpoint, hostname: str, marker: str, *, executor: ReadExecutor
) -> Document:
    """Read a browser request from an enrolled Source or Restore on its current boot."""
    require(
        endpoint.allocation.role in {"source", "restore"}
        and re.fullmatch(r"t-[0-9a-f]{32}\.[a-z0-9.-]+", hostname) is not None
        and re.fullmatch(r"[0-9a-f]{32}", marker) is not None,
        "droplet-browser-witness-invalid",
    )
    raw = _call(
        endpoint,
        f"{REMOTE_PROBE} --browser-request {hostname} {marker}",
        stdin=PROBE.read_bytes(),
        executor=executor,
    )
    record = decode(raw, "droplet-browser-observation")
    require_observation(endpoint, record["observation"])
    return record


def restore_delivery(endpoint: Endpoint, *, executor: ReadExecutor | None = None) -> Document:
    return _restore_read(endpoint, "--verify-delivery", executor=executor)


def restore_status(endpoint: Endpoint, *, executor: ReadExecutor | None = None) -> Document:
    return _restore_read(endpoint, "--status", executor=executor)


def _restore_read(endpoint: Endpoint, operation: str, *, executor: ReadExecutor | None) -> Document:
    require(endpoint.allocation.role == "restore", "droplet-restore-readback-role-changed")
    raw = _call(endpoint, f"{REMOTE_RESTORE} {operation}", executor=executor)
    try:
        value = decode_json_object(raw, maximum_bytes=MAX_RECORD_BYTES)
    except ContractError:
        raise ValidationError("droplet-restore-response-invalid") from None
    require(encode(value) == raw, "droplet-restore-response-invalid")
    return value


def send_source_bootstrap(
    endpoint: Endpoint, artifact: str, raw: bytes, *, execute: SSHExecutor
) -> str:
    """Send only the fixed source handoff command from the verified checkout."""
    require(
        endpoint.allocation.role == "source"
        and re.fullmatch(r"[0-9a-f]{64}", artifact) is not None,
        "droplet-source-bootstrap-target-changed",
    )
    command = source_command(artifact, "receive")
    reply = _call(endpoint, command, stdin=raw, executor=execute)
    require(
        re.fullmatch(rb"[0-9a-f]{64}\n", reply) is not None,
        "droplet-source-bootstrap-response-invalid",
    )
    return reply.strip().decode("ascii")


def source_command(artifact: str, operation: str, *arguments: str) -> str:
    """Use the fixed verified-artifact launcher, with quoted arguments."""
    return shlex.join(
        ["/usr/bin/sudo", "--non-interactive", *source_argv(artifact, operation, *arguments)]
    )


def source_argv(artifact: str, operation: str, *arguments: str) -> list[str]:
    require(
        re.fullmatch(r"[0-9a-f]{64}", artifact) is not None,
        "droplet-source-bootstrap-target-changed",
    )
    launcher = (
        PROBE.parents[1] / "config/ansible/roles/static_host_agent/files/m3-12-source-bootstrap"
    ).read_text(encoding="utf-8")
    return ["/usr/bin/python3", "-I", "-B", "-c", launcher, operation, artifact, *arguments]
