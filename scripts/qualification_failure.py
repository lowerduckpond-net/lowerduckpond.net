"""Collect allowlisted failure diagnostics without retrying or changing host state."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from scripts.m3_11_production_session import Result

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.qualification_context import host_name  # noqa: E402
from scripts.qualification_groups import LOCAL_GROUPS as INSTALLED_GROUPS  # noqa: E402
from scripts.qualification_probe import (  # noqa: E402 - standalone entry point import root
    DIGEST,
    OPERATIONS,
    UNKNOWN,
    UUID,
    bounded_command,
    document,
    filesystem,
    label,
    matching,
    sanitize,
)

REQUIRED_TOOLS = ("docker", "git", "rsync", "ssh", "uv")
MAX_HELPERS = 8
MAX_EXIT_STATUS = 255
ROLLOUT_ACTIONS = frozenset(
    {
        "journal-sync",
        "drain",
        "drained-host-authority",
        "initialize",
        "backup",
        "inspect",
        "observe",
        "ansible-bootstrap",
        "ansible-converged",
        "ansible-rotation-enabled",
        "ansible-accepted",
    }
)
# Emit only these literals, never a subprocess line, command, host or argument.
ROLLOUT_ERRORS = (
    "production_action_failed",
    "Failed to start transient service unit",
    "Host key verification failed",
    "Permission denied (publickey",
    "Connection refused",
    "Connection timed out",
    "Connection reset by peer",
    "Connection closed by",
    "UNREACHABLE!",
)
FORMAT = "lowerduckpond-qualification-failure-v1"
TRANSPORT_FAILURE_REASONS = frozenset(
    {
        "local-authority-rejected",
        "local-identity-mismatch",
        "ssh-port-unavailable",
        "ssh-port-invalid",
        "ssh-port-ambiguous",
        "access-boundary-changed",
        "invalid-peer",
        "unsupported-endpoint",
        "resolution-failed",
    }
)
CONTAINER = "lowerduckpond-ubuntu-2604"
PHASES = frozenset(
    {
        "dependencies",
        "state-inputs",
        "provider-preflight",
        "storage-acceptance",
        "create",
        "public-input-capture",
        "prepare",
        "converge",
        "idempotence",
        "verify",
        "final-accounting",
        "final-storage-proof",
        "destroy",
        "package",
        "cleanup",
        "syntax",
        "other-playbook",
    }
)
GROUPS = frozenset(INSTALLED_GROUPS) | frozenset(
    {
        "failed-retirement",
        "unclassified",
        "storage-credentials",
        "archive-credentials",
        "core",
        "export-import",
        "archive",
        "full-size-archive",
        "deletion",
        "reboot-capture",
        "reboot-verify",
        "transport-recovery",
        "quarantine-recovery",
        "accounting",
        "configuration-publication",
        "configuration-generation",
        "overlap-deployment",
        "overlap-routing",
        "cross-feature",
        "audit-protection",
        "audit-rotation",
        "backup-identity",
        "backup-coherence",
        "backup-mutation-overlap",
        "restore-reconstruction",
        "combined-reconstruction",
        "production-rollout",
        "restore-negative",
        "restore-tls-bootstrap",
    }
)
FAILURES = frozenset(
    {
        "assertion",
        "operator-transport",
        "admission-burst-exhausted",
        "ordinary-delete-ineligible",
        "test-error",
        "command-failed",
    }
)
TEST_FILES = frozenset(
    {
        "test_failed_retirement.py",
        "retirement_fixture.py",
        "test_lifecycle.py",
        "test_core_independent.py",
        "test_configuration_independent.py",
        "test_recovery_independent.py",
        "test_archive_independent.py",
        "test_cross_feature.py",
        "test_archive_lifecycle.py",
        "test_archive_full_size.py",
        "full_size_fixture.py",
        "test_archive_credentials.py",
        "test_export_import.py",
        "test_deletion.py",
        "test_reboot.py",
        "test_transport_recovery.py",
        "test_quarantine_recovery.py",
        "test_archive_completion.py",
        "test_audit_protection.py",
        "audit_protection_support.py",
        "test_audit_rotation.py",
        "audit_rotation_support.py",
        "test_backup_identity.py",
        "test_backup_coherence.py",
        "backup_capture_support.py",
        "test_restore_reconstruction.py",
        "test_combined_reconstruction.py",
        "test_combined_live.py",
        "combined_reconstruction.py",
        "combined_accounting.py",
        "public_ca_recovery.py",
        "test_production_rollout.py",
        "production_rollout_fixture.py",
        "test_restore_negative.py",
        "test_restore_tls_bootstrap.py",
        "test_restore_accounting.py",
        "restore_fixture.py",
        "restore_scenarios.py",
        "restore_negative_faults.py",
    }
)
MAX_SOURCE_LINE = 100000
CONTROLLER_STAGES = frozenset(
    {
        "docker-endpoint",
        "dependencies",
        "docker-daemon",
        "resource-collision",
        "fixture-image",
        "disposable-binding",
        "full-run-deadline",
    }
)
CONTROLLER_FAILURES = frozenset(
    {"missing-command", "nonzero-exit", "timeout", "validation", "os-error", "unknown"}
)
ANSIBLE_OUTCOMES = frozenset({"failed", "unreachable"})
ANSIBLE_FAILURES = frozenset(
    {
        "assertion",
        "capacity-prerequisite",
        "connection-refused",
        "module-exception",
        "module-failed",
        "name-resolution",
        "not-found",
        "package-manager",
        "permission-denied",
        "storage-exhausted",
        "timeout",
    }
)
ACCOUNTING_CHECKS = frozenset(
    {
        "stage-receipts",
        "fixture-identity-before-storage",
        "local-before-storage",
        "storage-absence",
        "fixture-identity-before-teardown",
        "local-before-teardown",
        "destroy",
        "image-cleanup",
    }
)


def source_line(value: object) -> int | str:
    return value if type(value) is int and 1 <= value <= MAX_SOURCE_LINE else UNKNOWN


def _directory() -> Path | None:
    events = os.environ.get("LDP_QUALIFICATION_TIMING_EVENTS")
    return Path(events).parent if events else None


def _write(path: Path, payload: dict[str, object], *, first: bool = False) -> None:
    # Replacement does not follow an old leaf symlink or block on an old FIFO.
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(payload, stream, sort_keys=True)
            stream.write("\n")
            stream.close()
            if first:
                with suppress(FileExistsError):
                    os.link(temporary, path)
            else:
                temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def _optional(path: Path) -> dict[str, object]:
    try:
        return document(path)
    except Exception:
        return {}


def record_phase(phase: str) -> None:
    directory = _directory()
    if directory and not (directory / "failure-snapshot.json").exists():
        try:
            _write(directory / "failure-phase.json", {"phase": label(phase, PHASES)})
        except Exception:
            print("Qualification diagnostic context unavailable.", file=sys.stderr)


def record_provider_preflight_failure(error: BaseException, *, phase: str, started: float) -> None:
    """Retain the constructed, secret-free provider facts, preserving the first failure."""
    try:
        from scripts import provider_preflight_diagnostics as diagnostics  # noqa: PLC0415

        payload = diagnostics.document(error, phase=phase, started=started)
        # This is also useful outside the qualification timing directory. The
        # producer copies only closed labels/numeric metadata, never messages.
        print(json.dumps(payload, sort_keys=True), file=sys.stderr)
        directory = _directory()
        if directory is not None:
            _write(directory / "failure-provider-preflight.json", payload, first=True)
    except Exception:
        print("Provider preflight diagnostic unavailable.", file=sys.stderr)


def record_controller_stage(stage: str) -> None:
    """Retain only the fixed pre-fixture operation, never its arguments or environment."""
    directory = _directory()
    if directory:
        try:
            _write(
                directory / "failure-controller-stage.json",
                {"stage": label(stage, CONTROLLER_STAGES)},
            )
        except Exception:
            print("Qualification controller context unavailable.", file=sys.stderr)


def record_controller_failure(error: BaseException) -> None:
    directory = _directory()
    if directory is None:
        return
    try:
        if isinstance(error, FileNotFoundError):
            category = "missing-command"
        elif isinstance(error, subprocess.TimeoutExpired):
            category = "timeout"
        elif isinstance(error, subprocess.CalledProcessError):
            category = "nonzero-exit"
        elif isinstance(error, ValueError):
            category = "validation"
        elif isinstance(error, OSError):
            category = "os-error"
        else:
            category = UNKNOWN
        stage = _optional(directory / "failure-controller-stage.json").get("stage")
        status = error.returncode if isinstance(error, subprocess.CalledProcessError) else UNKNOWN
        _write(
            directory / "failure-controller.json",
            {
                "stage": label(stage, CONTROLLER_STAGES),
                "category": label(category, CONTROLLER_FAILURES),
                "return_code": (
                    status if type(status) is int and 0 < status <= MAX_EXIT_STATUS else UNKNOWN
                ),
            },
            first=True,
        )
    except Exception:
        print("Qualification controller failure context unavailable.", file=sys.stderr)


def record_accounting_check(group: str, check: str) -> None:
    """Retain only the declared group and fixed outer-accounting operation."""
    directory = _directory()
    if directory:
        try:
            _write(
                directory / "failure-accounting-check.json",
                {"group": label(group, GROUPS), "check": label(check, ACCOUNTING_CHECKS)},
            )
        except Exception:
            print("Qualification accounting context unavailable.", file=sys.stderr)


def ansible_failure_category(action: str, result: dict[str, object], outcome: str) -> str:
    if action in {"ansible.builtin.assert", "assert"}:
        return "assertion"
    text = " ".join(
        value.lower() for key in ("msg", "stderr") if isinstance((value := result.get(key)), str)
    )
    patterns = (
        ("capacity-prerequisite", ("qualification_capacity_prerequisite_failed",)),
        ("storage-exhausted", ("no space left on device",)),
        (
            "name-resolution",
            (
                "temporary failure resolving",
                "temporary failure in name resolution",
                "name or service not known",
            ),
        ),
        ("connection-refused", ("connection refused", "failed to connect")),
        ("timeout", ("timed out", "timeout")),
        ("package-manager", ("apt cache", "apt-get", "dpkg")),
        ("permission-denied", ("permission denied",)),
        ("not-found", ("no such file or directory", "not found")),
    )
    category = next(
        (category for category, needles in patterns if any(needle in text for needle in needles)),
        None,
    )
    if category:
        return category
    if outcome == "unreachable":
        return "connection-refused"
    return "module-exception" if "exception" in result else "module-failed"


def _ansible_context(value: object) -> dict[str, object]:
    context = value if isinstance(value, dict) else {}
    return {
        "group": label(context.get("group"), GROUPS),
        "phase": label(context.get("phase"), PHASES),
        **{
            key: number
            if type(number := context.get(key)) is int and 0 < number < 2**63
            else UNKNOWN
            for key in ("process", "start_ns")
        },
    }


def record_ansible_failure(
    action: object, source: object, result: object, *, outcome: str, task: object = None
) -> None:
    """Record fixed classifications and source coordinates, never module output."""
    directory = _directory()
    if directory is None or (directory / "failure-ansible.json").exists():
        return
    try:
        action_name = action if isinstance(action, str) else UNKNOWN
        if re.fullmatch(r"[a-z0-9_.]{1,128}", action_name) is None:
            action_name = UNKNOWN
        match = re.fullmatch(r"(.+\.ya?ml):(\d{1,6})", source if isinstance(source, str) else "")
        path = UNKNOWN
        line: int | str = UNKNOWN
        if match:
            candidate = Path(match[1]).resolve()
            if candidate.is_relative_to(ROOT):
                path = candidate.relative_to(ROOT).as_posix()
                line = source_line(int(match[2]))
        values = result if isinstance(result, dict) else {}
        rc = values.get("rc")
        _write(
            directory / "failure-ansible.json",
            {
                "outcome": label(outcome, ANSIBLE_OUTCOMES),
                "action": action_name,
                "source": {"path": path, "line": line},
                "category": label(
                    ansible_failure_category(action_name, values, outcome), ANSIBLE_FAILURES
                ),
                "return_code": (
                    rc if type(rc) is int and -MAX_EXIT_STATUS <= rc <= MAX_EXIT_STATUS else UNKNOWN
                ),
                "no_log": values.get("_ansible_no_log") is True,
                "context": _ansible_context(task),
            },
            first=True,
        )
    except Exception:
        print("Qualification Ansible failure context unavailable.", file=sys.stderr)


def record_submission(request: dict[str, object]) -> None:
    directory = _directory()
    if directory:
        try:
            _write(
                directory / "failure-submission.json",
                {
                    "operation": label(request.get("operation"), OPERATIONS),
                    "correlation_id": matching(request.get("correlationId"), UUID),
                    "group": label(os.environ.get("LDP_QUALIFICATION_TIMING_GROUP"), GROUPS),
                },
            )
        except Exception:
            print("Qualification submission context unavailable.", file=sys.stderr)


def record_test_failure(
    category: str,
    *,
    file: str = UNKNOWN,
    line: int | str = UNKNOWN,
    operator: dict[str, object] | None = None,
) -> None:
    from scripts.qualification_operator_failure import sanitize as operator_detail  # noqa: PLC0415

    directory = _directory()
    if directory:
        try:
            submission = _optional(directory / "failure-submission.json")
            _write(
                directory / "failure-test.json",
                {
                    "category": label(category, FAILURES),
                    "group": label(os.environ.get("LDP_QUALIFICATION_TIMING_GROUP"), GROUPS),
                    "file": label(file, TEST_FILES),
                    "line": source_line(line),
                    **({"operator": operator_detail(operator)} if operator is not None else {}),
                    "submission": {
                        "operation": label(submission.get("operation"), OPERATIONS),
                        "correlation_id": matching(submission.get("correlation_id"), UUID),
                        "group": label(submission.get("group"), GROUPS),
                    },
                },
                first=True,
            )
        except Exception:
            print("Qualification failure context unavailable.", file=sys.stderr)


def _rollout_detail(raw: dict[str, object]) -> dict[str, object]:
    from scripts.m3_11_production_journal import RECORDS  # noqa: PLC0415

    status = raw.get("exit_code")
    return {
        "action": label(raw.get("action"), ROLLOUT_ACTIONS),
        "phase": label(raw.get("phase"), frozenset((*RECORDS, "complete", "absent"))),
        "exit_code": (
            status if type(status) is int and 0 < abs(status) <= MAX_EXIT_STATUS else UNKNOWN
        ),
        "error": label(raw.get("error"), frozenset(ROLLOUT_ERRORS)),
    }


def record_rollout_failure(directory: Path, action: str, phase: object, result: Result) -> None:
    error = UNKNOWN
    with suppress(OSError):
        fd = os.open(result.stderr, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if stat.S_ISREG(os.fstat(fd).st_mode):
                prefix = os.read(fd, 4096)
                error = next((text for text in ROLLOUT_ERRORS if text.encode() in prefix), UNKNOWN)
        finally:
            os.close(fd)
    _write(
        directory / "failure-rollout.json",
        _rollout_detail(
            {"action": action, "phase": phase, "exit_code": result.status, "error": error}
        ),
        first=True,
    )


def capture_fixture() -> None:
    """Bind inspection to this run's concrete container, never a later namesake."""
    directory = _directory()
    if directory is None or (directory / "failure-fixture.json").exists():
        return
    try:
        output = bounded_command(["docker", "inspect", "--format", "{{.Id}}", host_name()])
        identity = matching(output.decode("ascii").strip() if output else None, DIGEST)
        if identity != UNKNOWN:
            _write(directory / "failure-fixture.json", {"container_id": identity})
    except Exception:
        print("Qualification fixture context unavailable.", file=sys.stderr)


def required_tools() -> dict[str, str]:
    result = {}
    for name in REQUIRED_TOOLS:
        try:
            result[name] = "present" if shutil.which(name) else "missing"
        except OSError:
            result[name] = UNKNOWN
    return result


def helper_check() -> str:  # noqa: PLR0911 - distinct bounded environment outcomes
    config = Path(os.environ.get("DOCKER_CONFIG", str(Path.home() / ".docker"))) / "config.json"
    if not config.exists():
        return "not-configured"
    try:
        data = document(config)
        helpers = data.get("credHelpers", {})
        if not isinstance(helpers, dict):
            return UNKNOWN
        names = list(helpers.values())
        if data.get("credsStore"):
            names.append(data["credsStore"])
        if len(names) > MAX_HELPERS or any(
            not isinstance(n, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", n) for n in names
        ):
            return UNKNOWN
        if not names:
            return "not-configured"
        for name in set(names):
            executable = shutil.which(f"docker-credential-{name}")
            if not executable:
                return "missing"
            # Read-only list is a usability check, not registry authentication proof.
            if bounded_command([executable, "list"], timeout=2) is None:
                return "unavailable"
        return "available"
    except OSError, ValueError:
        return UNKNOWN


def temporary_crosses_mount() -> bool | str:
    """Identify the separate-TMPDIR condition rejected by archive sandbox fixtures."""
    identifiers: list[str] = []
    try:
        for path in (Path("/"), Path(tempfile.gettempdir()).resolve()):
            descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                with Path(f"/proc/self/fdinfo/{descriptor}").open() as stream:
                    raw = stream.read(4096)
                match = re.search(r"(?m)^mnt_id:\s*([0-9]+)$", raw)
                if match is None:
                    return UNKNOWN
                identifiers.append(match[1])
            finally:
                os.close(descriptor)
    except OSError:
        return UNKNOWN
    return identifiers[0] != identifiers[1]


def _observe(directory: Path, correlation: str) -> tuple[str, dict[str, object]]:
    fixture = _optional(directory / "failure-fixture.json")
    identity = matching(fixture.get("container_id"), DIGEST)
    if identity == UNKNOWN:
        return "unbound", sanitize({})
    output = bounded_command(
        [
            "docker",
            "exec",
            "--interactive",
            identity,
            "/usr/bin/python3",
            "-I",
            "-B",
            "-",
            correlation,
        ],
        timeout=55,
        stdin=(ROOT / "scripts/qualification_probe.py").read_bytes(),
    )
    if output is None:
        return "unavailable", sanitize({})
    try:
        raw = json.loads(output)
        if not isinstance(raw, dict):
            raise ValueError("invalid probe")
        return "observed", sanitize(raw)
    except ValueError:
        return "incomplete", sanitize({})


def _last_submission(directory: Path) -> tuple[str, dict[str, object], str]:
    context = _optional(directory / "failure-test.json")
    group = label(context.get("group"), GROUPS)
    if group == UNKNOWN:
        group = label(_optional(directory / "failure-accounting-check.json").get("group"), GROUPS)
    frozen = context.get("submission")
    last = frozen if isinstance(frozen, dict) else _optional(directory / "failure-submission.json")
    correlation = (
        matching(last.get("correlation_id"), UUID) if last.get("group") == group else UNKNOWN
    )
    return group, last, correlation


def capture_failure_observation() -> None:
    """Observe a failed outer playbook before Molecule's existing local teardown."""
    directory = _directory()
    if directory is None or (directory / "failure-snapshot.json").exists():
        return
    try:
        _, _, correlation = _last_submission(directory)
        started = datetime.now(UTC).isoformat()
        host_status, observed = _observe(directory, correlation)
        from scripts.qualification_archive_failure import (  # noqa: PLC0415
            collect as archive_failures,
        )

        archives = archive_failures(directory, correlation)
        _write(
            directory / "failure-snapshot.json",
            {
                "started_at": started,
                "completed_at": datetime.now(UTC).isoformat(),
                "correlation_id": correlation,
                "host_status": host_status,
                "observation": observed,
                "archive_failures": archives,
            },
        )
    except Exception:
        print("Qualification failure snapshot unavailable.", file=sys.stderr)


def _snapshot(directory: Path, correlation: str) -> tuple[str, str, dict[str, object]] | None:
    raw = _optional(directory / "failure-snapshot.json")
    try:
        start, end = raw["started_at"], raw["completed_at"]
        if not isinstance(start, str) or not isinstance(end, str):
            return None
        first, last = datetime.fromisoformat(start), datetime.fromisoformat(end)
        if (
            first.tzinfo != UTC
            or last.tzinfo != UTC
            or not first <= last <= datetime.now(UTC)
            or raw.get("host_status") != "observed"
            or raw.get("correlation_id") != correlation
            or not isinstance(raw.get("observation"), dict)
        ):
            return None
        observed = raw["observation"]
        assert isinstance(observed, dict)  # noqa: S101 - validated above
        return first.isoformat(), last.isoformat(), sanitize(observed)
    except KeyError, ValueError:
        return None


def disposition(observation: dict[str, object]) -> str:
    job = observation["job"]
    assert isinstance(job, dict)  # noqa: S101 - sanitized shape
    if (
        job["phase"] == "completed"
        and job["result_status"] == "succeeded"
        and job["execution_validated"] is True
    ):
        return "operation-succeeded"
    if (
        job["phase"] == "failed"
        and job["result_status"] == "failed"
        and job["execution_validated"] is True
    ):
        if job["executor_failure"] is True:
            return "validated-failure-before-execution"
        if job["executor_failure"] is False:
            return "validated-rollback-recorded"
        return UNKNOWN
    if job["phase"] in {"pending", "claimed"} or job["execution_validated"] is False:
        return "unresolved-recovery"
    return UNKNOWN


def local_obligations(observation: dict[str, object]) -> str:
    local = observation["local"]
    assert isinstance(local, dict)  # noqa: S101 - sanitized shape
    if (
        any(type(value) is int and value > 0 for value in local.values())
        or local["quarantine"] is True
    ):
        return "present"
    return UNKNOWN if UNKNOWN in local.values() else "none-observed"


def controller_failure(directory: Path) -> dict[str, object]:
    controller = _optional(directory / "failure-controller.json")
    status = controller.get("return_code")
    return {
        "stage": label(controller.get("stage"), CONTROLLER_STAGES),
        "category": label(controller.get("category"), CONTROLLER_FAILURES),
        "return_code": (
            status if type(status) is int and 0 < status <= MAX_EXIT_STATUS else UNKNOWN
        ),
    }


def ansible_failure(directory: Path) -> dict[str, object]:
    ansible = _optional(directory / "failure-ansible.json")
    raw_source = ansible.get("source")
    source: dict[str, object] = raw_source if isinstance(raw_source, dict) else {}
    action = ansible.get("action")
    path = source.get("path")
    status = ansible.get("return_code")
    return {
        # A nested rejection can belong to a test which subsequently passes.
        # Preserve the first record and its timing join; never classify expected
        # failures from file/line alone or claim it caused the terminal exit.
        "scope": "first-recorded-task-failure",
        "terminal_cause": "unestablished",
        "context": _ansible_context(ansible.get("context")),
        "outcome": label(ansible.get("outcome"), ANSIBLE_OUTCOMES),
        "action": (
            action
            if isinstance(action, str) and re.fullmatch(r"[a-z0-9_.]{1,128}", action)
            else UNKNOWN
        ),
        "source": {
            "path": (
                path
                if isinstance(path, str) and re.fullmatch(r"[a-zA-Z0-9_./-]{1,512}\.ya?ml", path)
                else UNKNOWN
            ),
            "line": source_line(source.get("line")),
        },
        "category": label(ansible.get("category"), ANSIBLE_FAILURES),
        "return_code": (
            status
            if type(status) is int and -MAX_EXIT_STATUS <= status <= MAX_EXIT_STATUS
            else UNKNOWN
        ),
        "no_log": ansible.get("no_log") if type(ansible.get("no_log")) is bool else UNKNOWN,
    }


def accounting_check(directory: Path) -> str:
    return label(
        _optional(directory / "failure-accounting-check.json").get("check"), ACCOUNTING_CHECKS
    )


def collect(  # noqa: PLR0912, PLR0915 - validate and assemble one bounded diagnostic
    directory: Path, status: int | None = None, phase: str | None = None
) -> Path:
    directory = directory.resolve(strict=True)
    original = _optional(directory / "failure-exit.json")
    if status is None:
        recorded = original.get("exit_status")
        if type(recorded) is not int:
            raise ValueError("no original failure status")
        status = recorded
    if type(status) is not int or not 1 <= status <= MAX_EXIT_STATUS:
        raise ValueError("a nonzero original exit status is required")
    if original and original.get("exit_status") != status:
        raise ValueError("original failure status cannot change")
    context = _optional(directory / "failure-test.json")
    group, last, correlation = _last_submission(directory)
    failed_phase = label(
        original.get("phase")
        or phase
        or ("verify" if context else _optional(directory / "failure-phase.json").get("phase")),
        PHASES,
    )
    if not original:
        _write(directory / "failure-exit.json", {"exit_status": status, "phase": failed_phase})
    started = datetime.now(UTC).isoformat()
    host_status, observed = _observe(directory, correlation)
    completed = datetime.now(UTC).isoformat()
    origin = "fresh" if host_status == "observed" else "unavailable"
    prior = _snapshot(directory, correlation)
    if host_status != "observed" and prior is not None:
        started, completed, observed = prior
        origin = "captured-before-teardown"
    metadata = _optional(directory / "timing-start.json")
    omissions = [
        section
        for section in ("artifact_sha256", "state_filesystem", "local")
        if UNKNOWN in json.dumps(observed[section])
    ]
    remote = observed["remote"]
    if not isinstance(remote, dict) or any(
        remote.get(key) == UNKNOWN for key in ("versions_and_markers", "multipart_uploads")
    ):
        omissions.append("remote")
    if correlation != UNKNOWN and UNKNOWN in json.dumps(observed["job"]):
        omissions.append("job")
    if host_status != "observed":
        omissions.append("host")
    if matching(metadata.get("source_revision"), re.compile(r"[0-9a-f]{40}")) == UNKNOWN:
        omissions.append("source_revision")
    tools = required_tools()
    operation = label(last.get("operation"), OPERATIONS) if correlation != UNKNOWN else UNKNOWN
    controller = controller_failure(directory)
    ansible = ansible_failure(directory)
    accounting = accounting_check(directory)
    from scripts.qualification_operator_failure import sanitize as operator_detail  # noqa: PLC0415

    operator = operator_detail(context.get("operator"))
    from scripts.qualification_archive_failure import before_teardown  # noqa: PLC0415
    from scripts.qualification_archive_failure import collect as archive_failures  # noqa: PLC0415

    report: dict[str, object] = {
        "format": FORMAT,
        "authority": "diagnostic-only",
        "scenario": "m3_8",
        "original_exit_status": status,
        "phase": failed_phase,
        "group": group,
        "last_submission": {
            "correlation_id": correlation,
            "operation": operation,
        },
        "failure_category": label(context.get("category", "command-failed"), FAILURES),
        "controller_failure": controller,
        "operator_failure": operator,
        "archive_failures": archive_failures(directory, correlation),
        "archive_failures_before_teardown": before_teardown(directory, correlation),
        "ansible_failure": ansible,
        "accounting_check": accounting,
        "test_location": {
            "file": label(context.get("file"), TEST_FILES),
            "line": source_line(context.get("line")),
        },
        "source_revision": matching(metadata.get("source_revision"), re.compile(r"[0-9a-f]{40}")),
        "backend": label(metadata.get("backend"), frozenset({"minio", "spaces"})),
        "observation_started_at": started,
        "observation_completed_at": completed,
        "observation_origin": origin,
        "host_observation": host_status,
        "collection": "partial" if omissions else "complete",
        "collection_omissions": omissions,
        "observation": observed,
        "last_submission_disposition": disposition(observed),
        "local_obligations": local_obligations(observed),
        "journal_scope": "recent-fixture-labels-not-bound-to-last-submission",
        "accounting_authority": "observations-only-not-locked",
        "independent_operator_storage_proof": "not-collected",
        "cleanup_authority": "none",
        "environment": {
            "required_tools": tools,
            "docker_credential_helper": helper_check(),
            "controller_worktree_filesystem": filesystem(ROOT),
            "controller_tmp_filesystem": filesystem(Path(tempfile.gettempdir())),
            "controller_tmp_crosses_mount": temporary_crosses_mount(),
            "filesystem_primitives": "not-tested-read-only",
        },
    }
    if rollout := _optional(directory / "failure-rollout.json"):
        report["rollout_failure"] = _rollout_detail(rollout)
    transport = _optional(directory / "failure-transport.json")
    if (
        transport.get("format") == "lowerduckpond-transport-failure-v1"
        and transport.get("group") == group
        and group != UNKNOWN
    ):
        frames = transport.get("frames")
        safe_frames = (
            [
                {"file": "resolve_operator_transport.py", "line": source_line(frame.get("line"))}
                for frame in frames
                if isinstance(frame, dict) and frame.get("file") == "resolve_operator_transport.py"
            ][:8]
            if isinstance(frames, list)
            else []
        )
        report["last_transport_failure"] = {
            "reason": label(transport.get("reason"), TRANSPORT_FAILURE_REASONS),
            "frames": safe_frames,
            "scope": "last-attempt-in-failed-group",
        }
    if (directory / "restore").exists():
        from scripts.qualification_restore import observations_for  # noqa: PLC0415

        try:
            report["reconstruction"] = observations_for(directory)
        except Exception:
            report["reconstruction"] = "unknown"
    destination = directory / "failure.json"
    if destination.exists():
        destination = directory / (
            "failure-observation-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ") + ".json"
        )
    _write(destination, report)
    print(f"Failure diagnostics: {destination}")
    print(f"  {report['phase']} / {group}: {report['failure_category']}; original exit {status}.")
    location = report["test_location"]
    assert isinstance(location, dict)  # noqa: S101 - constructed above
    if location["file"] != UNKNOWN:
        print(f"  Failed test location: {location['file']}:{location['line']}.")
    if controller["category"] != UNKNOWN:
        print(
            f"  Controller: {controller['stage']} / {controller['category']}; "
            f"exit {controller['return_code']}."
        )
    if operator["reason"] != UNKNOWN or operator["client_line"] != UNKNOWN:
        print(
            f"  Operator transport: {operator['reason']}; "
            f"client {operator['client_function']}:{operator['client_line']}."
        )
    if ansible["category"] != UNKNOWN:
        source = ansible["source"]
        assert isinstance(source, dict)  # noqa: S101 - constructed above
        print(
            "  First recorded Ansible failure (terminal cause unestablished): "
            f"{ansible['category']} "
            f"in {ansible['action']} "
            f"at {source['path']}:{source['line']}."
        )
    if accounting != UNKNOWN:
        print(f"  Outer accounting check: {accounting}.")
    print(
        f"  Last submission: {operation}; "
        f"outcome: {report['last_submission_disposition']}; host: {host_status}."
    )
    print(
        f"  Local obligations: {report['local_obligations']}; "
        "independent storage proof: not collected."
    )
    missing = [name for name, state in tools.items() if state == "missing"]
    if missing:
        print("  Controller prerequisites missing: " + ", ".join(missing) + ".")
    return destination


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    collect_parser = sub.add_parser("collect")
    collect_parser.add_argument("directory", type=Path)
    collect_parser.add_argument("--status", type=int)
    collect_parser.add_argument("--phase", choices=sorted(PHASES))
    sub.add_parser("fixture")
    args = parser.parse_args()
    try:
        if args.action == "fixture":
            capture_fixture()
        else:
            collect(args.directory, args.status, args.phase)
    except Exception:
        print(
            "Qualification failure diagnostics unavailable; original failure retained.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
