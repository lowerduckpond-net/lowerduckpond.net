"""Test-run-only timing; no task parameters, results, host names, or exceptions."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from ansible.plugins.callback import CallbackBase  # type: ignore[import-untyped]

# The controller loads callbacks outside the repository's Python import root.
sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
from scripts.m3_12_diagnostic_store import clock
from scripts.m3_12_diagnostic_transport import checkpoint
from scripts.qualification_failure import (
    capture_failure_observation,
    capture_fixture,
    record_ansible_failure,
    record_phase,
)
from scripts.qualification_task_timing import TaskEvent, finish_task, observe_result, start_task
from scripts.qualification_timing import (
    EVENT_ENV,
    RESTORE_DESTINATION,
    RESTORE_DESTINATION_ENV,
    record_span,
)

if TYPE_CHECKING:
    from ansible.executor.stats import AggregateStats  # type: ignore[import-untyped]
    from ansible.playbook import Playbook  # type: ignore[import-untyped]
    from ansible.playbook.task import Task  # type: ignore[import-untyped]


class CallbackResult(Protocol):
    _task: Task
    _result: dict[str, object]


DOCUMENTATION = """
name: ldp_timing
type: aggregate
short_description: Allowlisted qualification timings
version_added: '1.0'
description: Monotonic diagnostic spans for explicitly instrumented test runs.
requirements:
  - Enabled only by the qualification timing entry point.
"""
REBOOT_TASKS = {
    "Reboot the disposable systemd host": "reboot",
    "Wait for immutable Caddy to return after reboot": "reboot-caddy",
    "Wait for startup reconciliation to complete after reboot": "reboot-reconcile",
}
PHASES = frozenset({"create", "prepare", "converge", "verify", "destroy", "cleanup"})


class CallbackModule(CallbackBase):  # type: ignore[misc]
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "ldp_timing"
    CALLBACK_NEEDS_ENABLED = True

    def v2_playbook_on_start(self, playbook: Playbook) -> None:
        self._diagnostic_started = clock()
        checkpoint("ansible", started=self._diagnostic_started)
        self._timing_start = time.monotonic_ns()
        name = Path(playbook._file_name).stem
        if name == "verify_full_size_archive":
            name = "verify"
        self._timing_phase = name if name in PHASES else "other-playbook"
        self._task_phase = (
            RESTORE_DESTINATION
            if name == "site" and os.environ.get(RESTORE_DESTINATION_ENV) == "1"
            else None
        )
        if name == "converge" and any("molecule-idempotence-notest" in arg for arg in sys.argv):
            self._timing_phase = "idempotence"
        if os.environ.get("LDP_QUALIFICATION_TIMING_GROUP", "unclassified") == "unclassified":
            record_phase("syntax" if "--syntax-check" in sys.argv else self._timing_phase)
        self._reboot_timing: tuple[str, int] | None = None
        self._task_timing: TaskEvent | None = None
        self._task_outcome = "completed"

    def v2_playbook_on_task_start(self, task: Task, is_conditional: bool) -> None:
        self._finish_task()
        self._task_timing = start_task(
            self._task_phase or self._timing_phase, task.action, task.get_path()
        )
        self._task_outcome = "skipped"
        self._reboot_timing = None
        name = task.get_name().strip()
        if name in REBOOT_TASKS and os.environ.get(EVENT_ENV):
            self._reboot_timing = REBOOT_TASKS[name], time.monotonic_ns()

    def v2_playbook_on_handler_task_start(self, task: Task) -> None:
        self.v2_playbook_on_task_start(task, False)

    def _finish_task(self) -> None:
        finish_task(self._task_timing, self._task_outcome)
        self._task_timing = None

    def _finish_reboot(self, outcome: str) -> None:
        if self._reboot_timing:
            label, start = self._reboot_timing
            record_span(label, start, outcome)
            self._reboot_timing = None

    def v2_runner_on_ok(self, result: CallbackResult) -> None:
        observe_result(self._task_timing, result._result)
        if self._task_outcome != "failed":
            self._task_outcome = "completed"
        self._finish_reboot("completed")

    def v2_runner_on_failed(self, result: CallbackResult, ignore_errors: bool = False) -> None:
        observe_result(self._task_timing, result._result)
        self._task_outcome = "failed"
        self._finish_reboot("failed")
        if not ignore_errors:
            record_ansible_failure(
                result._task.action,
                result._task.get_path(),
                result._result,
                outcome="failed",
                task=self._task_timing,
            )

    def v2_runner_on_skipped(self, result: object) -> None:
        self._reboot_timing = None

    def v2_runner_on_unreachable(self, result: CallbackResult) -> None:
        checkpoint("ansible", 2, started=self._diagnostic_started, error=ConnectionError())
        self._task_outcome = "failed"
        self._finish_reboot("failed")
        record_ansible_failure(
            result._task.action,
            result._task.get_path(),
            result._result,
            outcome="unreachable",
            task=self._task_timing,
        )

    def v2_playbook_on_stats(self, stats: AggregateStats) -> None:
        self._finish_task()
        if self._timing_phase == "create":
            capture_fixture()
        failed = any(stats.failures.values()) or any(stats.dark.values())
        checkpoint("ansible", 2 if failed else 0, started=self._diagnostic_started)
        record_span(self._timing_phase, self._timing_start, "failed" if failed else "completed")
        if (
            failed
            and os.environ.get("LDP_QUALIFICATION_TIMING_GROUP", "unclassified") == "unclassified"
        ):
            capture_failure_observation()
