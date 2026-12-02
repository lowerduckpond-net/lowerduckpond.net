"""Keep a guarded command's identity switch separate from SSH prompt negotiation."""

from types import SimpleNamespace
from typing import cast

import pytest
from ansible.errors import AnsibleConnectionFailure
from ansible.plugins.connection import ssh

from config.ansible.plugins.connection.ldp_m3_12 import Connection

MARKER = b"BECOME-SUCCESS-fixture"
BODY = "sudo -n -u ldp-runtime /bin/sh -c 'echo BECOME-SUCCESS-fixture; id -u'"


def transport(*, flags: str = "-H -S -n", password: str = "", prompt: bool = False) -> Connection:
    options = {"use_tty": False, "reconnection_retries": 0, "host_key_checking": True}
    become_options = {"become_flags": flags, "become_pass": password}
    return cast(
        Connection,
        SimpleNamespace(
            transport="ldp_m3_12",
            lease_variable=Connection.lease_variable,
            action_unit=Connection.action_unit,
            get_option=options.__getitem__,
            become=SimpleNamespace(
                name="sudo",
                success=MARKER.decode(),
                expect_prompt=lambda: prompt,
                get_option=become_options.__getitem__,
            ),
        ),
    )


@pytest.mark.parametrize(
    ("flags", "password", "prompt", "cmd"),
    [
        ("-n", "configured", False, BODY),
        ("-n", "", True, BODY),
        ("-H", "", False, BODY),
        ("-n", "", False, "id -u"),
    ],
)
def test_prompt_capable_or_unknown_wrappers_are_refused(
    flags: str, password: str, prompt: bool, cmd: str
) -> None:
    with pytest.raises(AnsibleConnectionFailure, match="requires noninteractive sudo"):
        Connection.noninteractive_become_marker(
            transport(flags=flags, password=password, prompt=prompt), cmd, True
        )


def test_piped_noninteractive_become_has_exact_marker() -> None:
    conn = transport()
    assert Connection.noninteractive_become_marker(conn, BODY, True) == MARKER
    assert Connection.noninteractive_become_marker(conn, "dd", False) is None


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ((0, MARKER + b"\n21000\n", b"warning"), (0, b"21000\n", b"warning")),
        ((43, MARKER + b"\r\nresult\n", b"failure"), (43, b"result\n", b"failure")),
        ((2, b"", b"native refusal"), (2, b"", b"native refusal")),
    ],
)
def test_transport_preserves_command_result(
    result: tuple[int, bytes, bytes], expected: tuple[int, bytes, bytes]
) -> None:
    assert Connection.check_become_result(result, MARKER) == expected


def test_zero_exit_without_exact_marker_is_refused() -> None:
    with pytest.raises(AnsibleConnectionFailure, match="marker is missing"):
        Connection.check_become_result((0, b"wrong " + MARKER + b"\n", b""), MARKER)


def test_execute_uses_guarded_noninteractive_pipe(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = object.__new__(Connection)
    stub = transport()
    connection.become = stub.become
    monkeypatch.setattr(connection, "get_option", stub.get_option)
    monkeypatch.setenv(Connection.lease_variable, "a" * 64)
    monkeypatch.delenv("LDP_M3_12_RECOVERY_APPROVAL_SHA256", raising=False)

    def ssh_exec(
        self: ssh.Connection, cmd: str, in_data: bytes | None = None, sudoable: bool = True
    ) -> tuple[int, bytes, bytes]:
        assert self is connection
        assert "lowerduckpond-m3-12-action.service" in cmd and "m3-12-successor-action" in cmd
        assert "BECOME-SUCCESS-fixture" in cmd and in_data == b"module payload"
        assert not sudoable
        return 0, MARKER + b"\n21000\n", b""

    monkeypatch.setattr(ssh.Connection, "exec_command", ssh_exec)
    assert connection.exec_command(BODY, b"module payload") == (0, b"21000\n", b"")
