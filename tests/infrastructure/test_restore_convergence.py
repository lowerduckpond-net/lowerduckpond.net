from __future__ import annotations

import fcntl
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from config.ansible.molecule.m3_8.restore_convergence import run
from scripts import qualification_timing as timing


@pytest.mark.parametrize("outcome", ["success", "failure", "timeout"])
def test_convergence_reaps_launcher_and_stops_children_before_releasing_fixture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    monkeypatch.setattr(timing, "_tool_output", lambda _: "unknown")
    timing.start_run(tmp_path, "minio")
    monkeypatch.setenv(timing.EVENT_ENV, str(tmp_path / "timing-events.jsonl"))
    monkeypatch.setenv(timing.CONTEXT_ENV, "restore-tls-bootstrap")
    lock = tmp_path / "child.lock"
    lock.touch(mode=0o600)
    script = """
import fcntl, os, runpy, sys, time
from types import SimpleNamespace
sys.path.insert(0, sys.argv[3])
from scripts import qualification_timing as timing

assert os.environ[timing.RESTORE_DESTINATION_ENV] == "1"
if sys.argv[2] == 'timeout':
    callback = runpy.run_path(
        sys.argv[3] + '/config/ansible/plugins/callback/ldp_timing.py'
    )['CallbackModule']()
    callback.v2_playbook_on_start(SimpleNamespace(_file_name='site.yml'))
    callback.v2_playbook_on_task_start(SimpleNamespace(
        action='ansible.builtin.command',
        get_path=lambda: sys.argv[3] + '/config/ansible/roles/caddy/tasks/main.yml:1',
        get_name=lambda: 'private fixture task name',
    ), False)
descriptor = os.open(sys.argv[1], os.O_RDONLY)
fcntl.flock(descriptor, fcntl.LOCK_EX)
child = os.fork()
if child == 0:
    time.sleep(60)
    os._exit(0)
print('private fixture output', flush=True)
if sys.argv[2] == 'timeout':
    time.sleep(60)
sys.exit(7 if sys.argv[2] == 'failure' else 0)
"""
    path = tmp_path / "converge.log"
    with path.open("wb") as log:
        arguments = [sys.executable, "-I", "-c", script, str(lock), outcome, str(timing.ROOT)]
        if outcome == "timeout":
            with pytest.raises(subprocess.TimeoutExpired):
                run(arguments, cwd=tmp_path, environment=dict(os.environ), log=log, timeout=1)
        else:
            assert run(
                arguments, cwd=tmp_path, environment=dict(os.environ), log=log, timeout=5
            ) == (7 if outcome == "failure" else 0)
    assert path.read_text() == "private fixture output\n"
    timing.finish_run(tmp_path, 0 if outcome == "success" else 2)
    report = (tmp_path / "timing.json").read_text()
    assert "private fixture output" not in report
    assert "private fixture task name" not in report

    observed = json.loads(report)
    [span] = observed["categories"]
    assert span["kind"] == (
        timing.RESTORE_DESTINATION_TIMEOUT if outcome == "timeout" else timing.RESTORE_DESTINATION
    )
    assert span["failed"] == (outcome != "success")
    if outcome == "timeout":
        [last] = observed["ansible_tasks"]["unfinished"]
        assert last["phase"] == timing.RESTORE_DESTINATION
        assert last["group"] == "restore-tls-bootstrap"
        assert last["source"] == "config/ansible/roles/caddy/tasks/main.yml"
        assert last["line"] == 1
    # The child inherited the lease, so wrapper exit alone cannot release it.
    with lock.open("rb") as stream:
        deadline = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                assert time.monotonic() < deadline, "convergence child survived cleanup"
                time.sleep(0.01)
