"""Drive one pending pass with the original leased production transport."""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from lowerduckpond_static_contracts import decode_json_object

from scripts.m3_11_production_converge import HOST, recap
from scripts.m3_11_production_preflight import save
from scripts.m3_11_production_session import Logs
from scripts.m3_12_canary_recap import RECOVERY_BINDING_FORMAT, recap_context, timed_recovery_recap
from scripts.m3_12_contracts import MAX_RECORD_BYTES, Document, decode, digest, encode, require
from scripts.m3_12_successor import stage_configuration

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config/ansible"
SSH_TARGET = "157.230.203.161"
NATIVE = "/usr/local/libexec/lowerduckpond/m3-12-successor-action"
RECOVERY_NATIVE = "/usr/local/libexec/lowerduckpond/m3-12-canary-dark-recovery"
RECOVERY_VARIABLE = "LDP_M3_12_RECOVERY_APPROVAL_SHA256"
RECOVERY_APPROVAL_FORMAT = "lowerduckpond-m3-12-canary-dark-recovery-approval-v1"
TIMED_RECOVERY_PACKAGES = frozenset(
    (
        "ae62c93913d93ee586f63d5480f5b1d5e7c9f5768caf59e6de8feca94d83bc9e",
        "7bdf3a057b0b9cabe36d4791f776c0b22ffc20f5f002a3c418d39db455eb6902",
        "a5cba5e1bafa9d15f9b06b5380b7d10b24423cb6f29a42e18580e94582c6129e",
    )
)
SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
INPUTS = frozenset(
    {
        "ADMIN_SOURCE_CIDRS_JSON",
        "BACKUP_REPOSITORY",
        "CADDY_CLOUDFLARE_API_TOKEN",
        "CADDY_ORIGIN_PULL_CA_PATHS_JSON",
        "CADDY_ORIGIN_PULL_ENFORCEMENT_ENABLED",
        "M3_DARK_HOST_ROLLBACK_ARTIFACT_PATH",
        "RESTIC_PASSWORD",
        "SPACES_ARCHIVE_ACCESS_KEY_ID",
        "SPACES_ARCHIVE_BUCKET",
        "SPACES_ARCHIVE_SECRET_ACCESS_KEY",
        "SPACES_BACKUP_ACCESS_KEY_ID",
        "SPACES_BACKUP_SECRET_ACCESS_KEY",
        "SPACES_REGION",
        "STATIC_OPERATOR_PRINCIPAL",
        "STATIC_OPERATOR_PUBLIC_KEY",
    }
)


@dataclass(frozen=True)
class RecoveryPass:
    approval_sha256: str
    pending_head_sha256: str
    preflight_sha256: str
    reviewed_approval: bytes | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        require(
            all(
                SHA.fullmatch(key) is not None
                for key in (self.approval_sha256, self.pending_head_sha256, self.preflight_sha256)
            ),
            "first-canary-playbook-recovery-review-invalid",
        )

    def accepts_timed_recap(self) -> bool:
        """Check the same approved bytes the native launcher uses to select its package."""
        raw = self.reviewed_approval
        if raw is None:
            return False
        require(
            len(raw) <= MAX_RECORD_BYTES
            and hashlib.sha256(raw).hexdigest() == self.approval_sha256,
            "first-canary-playbook-recovery-approval-changed",
        )
        approval = decode_json_object(raw)
        package = approval.get("packageSha256")
        require(
            raw == encode(approval)
            and approval.get("format") == RECOVERY_APPROVAL_FORMAT
            and approval.get("pendingHeadSha256") == self.pending_head_sha256
            and isinstance(package, str)
            and SHA.fullmatch(package) is not None,
            "first-canary-playbook-recovery-approval-changed",
        )
        return package in TIMED_RECOVERY_PACKAGES

    def context(self, invocation: str, lease_sha256: str) -> str:
        return recap_context(
            digest(
                {
                    "format": RECOVERY_BINDING_FORMAT,
                    "reviewedApprovalSha256": self.approval_sha256,
                    "preflightSha256": self.preflight_sha256,
                    "newInvocationId": invocation,
                    "newLeaseSha256": lease_sha256,
                }
            )
        )


@dataclass(frozen=True)
class DarkPass:
    """Construct only from independently checked exact candidate and live pinned owner."""

    transaction_sha256: str
    invocation: str
    lease: str = field(repr=False)
    artifact: Path
    artifact_sha256: str
    identity: Path
    signer: Path
    known_hosts: Path
    ansible_playbook: Path
    recovery: RecoveryPass | None = None
    post_dark_directory: Path | None = None
    enabled: bool = False

    def __post_init__(self) -> None:
        require(
            not self.enabled or (self.post_dark_directory is not None and self.recovery is None),
            "first-canary-enabled-custody-required",
        )

    @property
    def lease_sha256(self) -> str:
        return hashlib.sha256(self.lease.encode()).hexdigest()

    def context(self, intent: bytes) -> str:
        if self.recovery is None:
            return hashlib.sha256(intent).hexdigest()
        return self.recovery.context(self.invocation, self.lease_sha256)

    def pending(self, raw: bytes) -> Document:
        row = decode(raw, "phase-receipt")
        phase = row["phase"]
        require(
            re.fullmatch(r"[0-9a-f]{64}", self.lease) is not None
            and self.lease != "0" * 64
            and row["transactionSha256"] == self.transaction_sha256
            and row["transition"] == "started"
            and phase
            in (
                {"enabled-convergence", "enabled-repeat"}
                if self.enabled
                else {"dark-staging", "dark-repeat"}
            )
            and row["publicationView"] == ("enabled" if self.enabled else "dark")
            and row["stageConfigurationSha256"]
            == digest(stage_configuration(phase, self.artifact_sha256)),
            "first-canary-playbook-intent-changed",
        )
        if self.recovery is None:
            require(
                row["invocationId"] == self.invocation and row["leaseSha256"] == self.lease_sha256,
                "first-canary-playbook-intent-changed",
            )
        else:
            require(
                phase == "dark-staging"
                and hashlib.sha256(raw).hexdigest() == self.recovery.pending_head_sha256
                and row["invocationId"] != self.invocation
                and row["leaseSha256"] != self.lease_sha256,
                "first-canary-playbook-recovery-head-changed",
            )
        return row

    def native_command(self, normal: str, recovery: str) -> list[str]:
        directory = self.post_dark_directory
        if directory is not None:
            require(
                self.recovery is None and directory.is_absolute() and ".." not in directory.parts,
                "first-canary-post-dark-directory-invalid",
            )
            return [
                "/usr/bin/python3",
                "-I",
                "-B",
                str(directory / "m3-12-recovery-custody"),
                "post-dark",
                self.artifact_sha256,
                str(directory / "m3_12_canary_recovery.py"),
                self.lease,
                str(directory),
                normal,
            ]
        if self.recovery is None:
            return [NATIVE, normal, self.lease]
        return [RECOVERY_NATIVE, recovery, self.lease, self.recovery.approval_sha256]

    def pending_bytes(self, raw: bytes) -> bytes:
        if self.recovery is None:
            return raw
        view = decode_json_object(raw)
        intent = encode(view["pending"])
        require(
            raw
            == encode(
                {
                    "pending": self.pending(intent),
                    "newInvocationId": self.invocation,
                    "newLeaseSha256": self.lease_sha256,
                    "recapContextSha256": self.context(intent),
                }
            ),
            "first-canary-playbook-recovery-binding-changed",
        )
        return intent

    def ssh_options(self) -> list[str]:
        return [
            "-F",
            "/dev/null",
            "-o",
            "HostKeyAlias=lowerduckpond.net",
            "-o",
            "HostKeyAlgorithms=ssh-ed25519",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            f"UserKnownHostsFile={self.known_hosts}",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            f"IdentityAgent={self.signer}",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ControlMaster=no",
            "-o",
            "ControlPath=none",
        ]

    def inventory(self) -> Document:
        return {
            "all": {
                "children": {
                    "hosting_nodes": {
                        "hosts": {
                            HOST: {
                                "ansible_host": SSH_TARGET,
                                "ansible_user": "ldp-admin",
                                "ansible_private_key_file": str(self.identity),
                                "ansible_connection": "ldp_m3_12",
                                # Task-level become must remain available for rootless roles.
                                "ansible_ssh_args": "-C",
                                "ansible_ssh_common_args": shlex.join(self.ssh_options()),
                                "ansible_ssh_transfer_method": "piped",
                                "ansible_ssh_use_tty": False,
                                "ansible_ssh_retries": 0,
                            }
                        }
                    }
                }
            }
        }


def run(
    action: DarkPass,
    intent: bytes,
    directory: Path,
    inputs: Mapping[str, str],
    observe_pending: Callable[[], bytes],
) -> bytes:
    """Retain controller evidence; the host separately verifies it before committing."""
    submit_timed_recap = action.recovery is None or action.recovery.accepts_timed_recap()
    row = action.pending(intent)
    require(observe_pending() == intent, "first-canary-playbook-not-current")
    artifact = action.artifact
    require(
        artifact.is_absolute() and artifact.is_file() and artifact.resolve(strict=True) == artifact,
        "first-canary-playbook-artifact-path",
    )
    with artifact.open("rb") as stream:
        require(
            hashlib.file_digest(stream, "sha256").hexdigest() == action.artifact_sha256,
            "first-canary-playbook-artifact-changed",
        )
    require(
        action.ansible_playbook.is_absolute()
        and action.ansible_playbook.resolve(strict=False) == action.ansible_playbook
        and action.ansible_playbook.is_file()
        and os.access(action.ansible_playbook, os.X_OK),
        "first-canary-playbook-runtime-unavailable",
    )
    require(set(inputs) <= INPUTS, "first-canary-playbook-unexpected-environment")
    logs = Logs(directory)
    attempt = Path(tempfile.mkdtemp(prefix=row["phase"] + "-", dir=logs.directory))
    inventory, variables, receipt = (
        attempt / name for name in ("inventory.json", "variables.json", "recap.json")
    )
    save(inventory, encode(action.inventory()))
    save(
        variables,
        encode(
            {
                "static_host_agent_artifact_path": str(artifact),
                "static_host_agent_artifact_sha256": action.artifact_sha256,
                "static_host_agent_verified_completed_candidate": False,
                "backup_static_recovery_enabled": True,
                "backup_audit_rotation_enabled": True,
                "static_publication_enabled": action.enabled,
                "host_recovery_bootstrap_enabled": False,
                "static_host_agent_archive_lifecycle_enabled": True,
                "caddy_generation_enabled": True,
            }
        ),
    )
    context = action.context(intent)
    recovery_environment = (
        {} if action.recovery is None else {RECOVERY_VARIABLE: action.recovery.approval_sha256}
    )
    started = datetime.now(UTC)
    result = Logs(attempt).run(
        "ansible-site",
        [
            str(action.ansible_playbook),
            "--inventory",
            str(CONFIG / "inventories/production/hosts.yml"),
            "--inventory",
            str(inventory),
            "--limit",
            HOST,
            "--extra-vars",
            "@" + str(variables),
            str(CONFIG / "playbooks/site.yml"),
        ],
        environment={
            **inputs,
            **recovery_environment,
            "PRODUCTION_ORIGIN_IPV4": SSH_TARGET,
            "PATH": "/usr/bin:/bin",
            "HOME": str(attempt),
            "LANG": "C.UTF-8",
            "ANSIBLE_CONFIG": str(CONFIG / "ansible.cfg"),
            "ANSIBLE_COLLECTIONS_PATH": str(Path.home() / ".ansible/collections"),
            "ANSIBLE_CONNECTION_PLUGINS": str(CONFIG / "plugins/connection"),
            "ANSIBLE_CALLBACK_PLUGINS": str(CONFIG / "plugins/callback"),
            "ANSIBLE_CALLBACKS_ENABLED": "ldp_m3_11_receipt",
            "ANSIBLE_LOCAL_TEMP": str(attempt),
            "ANSIBLE_HOST_KEY_CHECKING": "true",
            "LDP_M3_12_LEASE_TOKEN": action.lease,
            "LDP_M3_11_PLAYBOOK_CONTEXT": context,
            "LDP_M3_11_PLAYBOOK_RECEIPT": str(receipt),
        },
    )
    finished = datetime.now(UTC)
    require(result.status == 0, "first-canary-playbook-failed")
    raw, _ = recap(receipt, context, idempotent=row["phase"] in {"dark-repeat", "enabled-repeat"})
    timed = timed_recovery_recap(raw, started, finished)
    # Keep verified local evidence even when the final protected read refuses.
    # The caller still needs that read before it can submit the recap to commit.
    save(attempt / "timed-recap.json", timed)
    require(observe_pending() == intent, "first-canary-playbook-not-current")
    return timed if submit_timed_recap else raw


def complete_pending(action: DarkPass, directory: Path, inputs: Mapping[str, str]) -> Document:
    """Complete one pending pass under the original owner or its reviewed recovery binding."""
    logs = Logs(directory)

    def dispatch(operation: str, recovery: str, data: bytes = b"") -> bytes:
        result = logs.run(
            operation,
            [
                "/usr/bin/ssh",
                "-T",
                *action.ssh_options(),
                "-i",
                str(action.identity),
                f"ldp-admin@{SSH_TARGET}",
                shlex.join(
                    [
                        "sudo",
                        "--non-interactive",
                        "/usr/bin/systemd-run",
                        "--quiet",
                        "--wait",
                        "--pipe",
                        "--collect",
                        "--expand-environment=no",
                        "--unit=lowerduckpond-m3-12-action.service",
                        "--service-type=exec",
                        "--property=ExitType=cgroup",
                        "--property=KillMode=control-group",
                        "--property=UMask=0077",
                        *action.native_command(operation, recovery),
                    ]
                ),
            ],
            data=data,
            environment={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        )
        require(result.status == 0, "first-canary-playbook-native-" + operation)
        return result.read(MAX_RECORD_BYTES)

    mode = "enabled" if action.enabled else "dark"

    def observe() -> bytes:
        return action.pending_bytes(dispatch(f"first-canary-pending-{mode}", "pending"))

    intent = observe()
    original = action.pending(intent)
    receipt = run(action, intent, directory, inputs, observe)
    result = decode(dispatch(f"first-canary-finish-{mode}", "finish", receipt), "phase-receipt")
    require(
        result["transition"] == "committed"
        and result["previousSha256"] == hashlib.sha256(intent).hexdigest()
        and result["invocationId"] == action.invocation
        and result["leaseSha256"] == action.lease_sha256
        and all(
            result[key] == original[key]
            for key in (
                "transactionSha256",
                "phase",
                "publicationView",
                "stageConfigurationSha256",
            )
        ),
        "first-canary-playbook-commit-changed",
    )
    return result
