"""Use the pinned SSH and pipe behavior with the distinct M3.12 native lease."""

from __future__ import annotations

import os
import re
import shlex

from ansible.errors import AnsibleConnectionFailure  # type: ignore[import-untyped]
from ansible.plugins.connection import ssh  # type: ignore[import-untyped]

DOCUMENTATION = ssh.DOCUMENTATION.replace("name: ssh\n", "name: ldp_m3_12\n", 1)
EXECUTABLE = "/usr/local/libexec/lowerduckpond/m3-12-successor-action"
RECOVERY = "/usr/local/libexec/lowerduckpond/m3-12-canary-dark-recovery"
RECOVERY_VARIABLE = "LDP_M3_12_RECOVERY_APPROVAL_SHA256"


class Connection(ssh.Connection):  # type: ignore[misc]
    transport = "ldp_m3_12"
    lease_variable = "LDP_M3_12_LEASE_TOKEN"
    action_unit = "lowerduckpond-m3-12-action.service"

    def action_argv(self, token: str, cmd: str) -> list[str]:
        approval = os.environ.get(RECOVERY_VARIABLE)
        if approval is None:
            return [EXECUTABLE, "action", token, cmd]
        if re.fullmatch(r"[0-9a-f]{64}", approval) is None:
            raise AnsibleConnectionFailure("successor recovery requires its reviewed approval")
        return [RECOVERY, "action", token, approval, cmd]

    def noninteractive_become_marker(self, cmd: str, sudoable: bool) -> bytes | None:
        if self.transport != "ldp_m3_12" or not sudoable or self.become is None:
            return None
        become = self.become
        if (
            become.name != "sudo"
            or become.get_option("become_pass")
            or become.expect_prompt()
            or not re.fullmatch(r"BECOME-SUCCESS-[a-z]+", become.success)
            or become.success not in cmd
        ):
            raise AnsibleConnectionFailure("successor transport requires noninteractive sudo")
        flags = shlex.split(become.get_option("become_flags") or "")
        if not {"-n", "--non-interactive"}.intersection(flags):
            raise AnsibleConnectionFailure("successor transport requires noninteractive sudo")
        return become.success.encode("ascii")

    @staticmethod
    def check_become_result(
        result: tuple[int, bytes, bytes],
        marker: bytes,
    ) -> tuple[int, bytes, bytes]:
        status, stdout, stderr = result
        lines = stdout.splitlines(keepends=True)
        for index, line in enumerate(lines):
            if line in {marker + b"\n", marker + b"\r\n"}:
                return status, b"".join(lines[:index] + lines[index + 1 :]), stderr
        if status == 0:
            raise AnsibleConnectionFailure("successor sudo success marker is missing")
        return result

    def exec_command(
        self, cmd: str, in_data: bytes | None = None, sudoable: bool = True
    ) -> tuple[int, bytes, bytes]:
        token = os.environ.get(self.lease_variable, "")
        if (
            self.get_option("use_tty")
            or self.get_option("reconnection_retries") != 0
            or not self.get_option("host_key_checking")
            or re.fullmatch(r"[0-9a-f]{64}", token) is None
            or token == "0" * 64
            or not cmd
            or "\0" in cmd
        ):
            raise AnsibleConnectionFailure("successor transport requires the verified native lease")
        guarded = shlex.join(
            [
                "sudo",
                "--non-interactive",
                "/usr/bin/systemd-run",
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                "--expand-environment=no",
                f"--unit={self.action_unit}",
                "--service-type=exec",
                "--property=ExitType=cgroup",
                "--property=KillMode=control-group",
                "--property=UMask=0077",
                *self.action_argv(token, cmd),
            ]
        )
        marker = self.noninteractive_become_marker(cmd, sudoable)
        # The native action verifies its artifact before the nested sudo command
        # runs. SSH must not treat that verification time as a password negotiation.
        result: tuple[int, bytes, bytes] = super().exec_command(
            guarded, in_data=in_data, sudoable=sudoable and marker is None
        )
        return self.check_become_result(result, marker) if marker is not None else result

    def _file_transport_command(
        self, in_path: str, out_path: str, sftp_action: str
    ) -> tuple[int, bytes, bytes]:
        if self.get_option("ssh_transfer_method") != "piped":
            raise AnsibleConnectionFailure("successor transfers require the leased pipe")
        result: tuple[int, bytes, bytes] = super()._file_transport_command(
            in_path, out_path, sftp_action
        )
        return result
