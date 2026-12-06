"""Bound destination convergence, including children of the tool launcher."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO

from scripts import qualification_timing as timing


def run(
    arguments: list[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    log: BinaryIO,
    # Allow twice the previous cutoff while collecting completed destination timings.
    timeout: float = 1_200,
) -> int:
    started = time.monotonic_ns()
    kind = timing.RESTORE_DESTINATION
    outcome = "failed"
    with subprocess.Popen(  # noqa: S603 - fixed playbook and owned fixture inventory
        arguments,
        cwd=cwd,
        env={**environment, timing.RESTORE_DESTINATION_ENV: "1"},
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    ) as process:
        try:
            status = process.wait(timeout=timeout)
            if status == 0:
                outcome = "completed"
            return status
        except subprocess.TimeoutExpired:
            kind = timing.RESTORE_DESTINATION_TIMEOUT
            raise
        finally:
            # Killing only uv leaves Ansible able to mutate a failed fixture
            # after the controller releases its qualification lease.
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            timing.record_span(kind, started, outcome)
