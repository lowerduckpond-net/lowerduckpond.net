from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]

from scripts import qualification_case as primitives
from scripts import qualification_failure as failure
from scripts import qualification_group_case as case
from scripts import qualification_group_runner as runner
from scripts import qualification_restore as restore
from scripts import qualification_timing as timing
from scripts.qualification_context import (
    ARCHIVE_ENV,
    ARTIFACT_ENV,
    HOST_ENV,
    RUN_ENV,
    resource_names,
)
from scripts.qualification_groups import GROUPS

ROOT = Path(__file__).resolve().parents[2]
FAILURE_STATUS = 17
ANSIBLE_FAILURE_STATUS = 2


def test_ci_prints_command_stderr_through_pytest_ansible_and_private_phase_log(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An unfamiliar error must survive the same output layers as an installed failure."""
    inner_test = tmp_path / "test_command_failure.py"
    inner_test.write_text(
        "import subprocess, sys\n"
        "def test_command():\n"
        "    result = subprocess.run([sys.executable, '-c', "
        "\"raise RuntimeError('synthetic-command-failure')\"], "
        "capture_output=True, text=True)\n"
        "    assert result.returncode == 0, result.stderr\n"
    )
    playbook = tmp_path / "failure.yml"
    playbook.write_text(
        yaml.safe_dump(
            [
                {
                    "name": "Exercise installed failure output",
                    "hosts": "localhost",
                    "gather_facts": False,
                    "tasks": [
                        {
                            "name": "Run the deliberately failing test",
                            "ansible.builtin.command": {
                                "argv": [
                                    sys.executable,
                                    "-m",
                                    "pytest",
                                    "-c",
                                    "/dev/null",
                                    "--color=no",
                                    str(inner_test),
                                ]
                            },
                            "changed_when": False,
                        }
                    ],
                }
            ]
        )
    )
    ansible = Path(sys.executable).with_name("ansible-playbook")
    shim = tmp_path / "phase-command"
    shim.write_text(
        f"#!{sys.executable}\nimport os\n"
        f"os.execv({str(ansible)!r}, "
        f"{[str(ansible), '-i', 'localhost,', '-c', 'local', str(playbook)]!r})\n"
    )
    shim.chmod(0o700)
    configuration = tmp_path / "ansible.cfg"
    configuration.write_text("[defaults]\n")
    environment = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "ANSIBLE_CONFIG": str(configuration),
        "ANSIBLE_NOCOLOR": "1",
        "RUNNER_TEMP": str(tmp_path),
    }
    directory = tmp_path / "ldp-installed"
    directory.mkdir()
    (directory / "fixture.json").write_text("unpublished-fixture-canary")
    status = primitives.phase(directory, environment, str(shim), "verify")
    assert status == ANSIBLE_FAILURE_STATUS
    assert "synthetic-command-failure" not in capsys.readouterr().out
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    step = next(
        step
        for step in workflow["jobs"]["ansible-m3-8"]["steps"]
        if step["name"] == "Show failed synthetic fixture phase logs"
    )
    result = subprocess.run(  # noqa: S603 - exercise the committed CI log-printing step
        ["/bin/bash", "-euo", "pipefail", "-c", step["run"]],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "RuntimeError: synthetic-command-failure" in result.stdout
    assert "test_command_failure.py" in result.stdout
    assert "unpublished-fixture-canary" not in result.stdout


@pytest.mark.parametrize(
    "outcome", ["pass", "skip", "xfail", "setup", "call", "teardown", "extra", "missing"]
)
def test_receipt_tracks_real_pytest_stages(tmp_path: Path, outcome: str) -> None:
    body = {
        "pass": "assert True",
        "skip": "pytest.skip('skip')",
        "xfail": "pytest.xfail('xfail')",
        "setup": "assert True",
        "call": "assert False",
        "teardown": "assert True",
        "extra": "assert True",
        "missing": "assert True",
    }[outcome]
    fixture = "assert False" if outcome == "setup" else "yield\n    assert False"
    text = f"import pytest\ndef test_case():\n    {body}\n"
    if outcome in {"setup", "teardown"}:
        text += f"\n@pytest.fixture(autouse=True)\ndef broken():\n    {fixture}\n"
    if outcome == "extra":
        text += "\ndef test_extra():\n    assert True\n"
    (tmp_path / "test_receipt.py").write_text(text)
    code = """
import sys, pytest
from scripts.qualification_group_runner import Completion
expected = ('test_receipt.py::test_case',)
if sys.argv[1] == 'missing':
    expected += ('test_receipt.py::test_missing',)
proof = Completion(expected)
status = pytest.main(['-q', '--rootdir=.', '-c', '/dev/null', 'test_receipt.py'], plugins=[proof])
assert proof.passed(int(status)) is (sys.argv[1] == 'pass')
"""
    result = subprocess.run(  # noqa: S603 - generated fixed test, no remote inputs
        [sys.executable, "-c", code, outcome],
        cwd=tmp_path,
        capture_output=True,
        env={**os.environ, "PYTHONPATH": str(ROOT), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    ("name", "stage"),
    [(name, stage) for name, group in GROUPS.items() for stage in group.stages],
)
def test_every_declared_node_exists_in_order_including_each_parameter(
    name: str, stage: str
) -> None:
    host = "ldp-collection-only"
    expected = list(GROUPS[name].nodes(stage, host))
    result = subprocess.run(  # noqa: S603 - collection only; no host is accessed
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            f"--hosts=docker://{host}",
            *(f"{runner.SCENARIO}/{node}" for node in expected),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    collected = [
        runner.Completion.relative(line) for line in result.stdout.splitlines() if "::test_" in line
    ]
    assert collected == expected


@pytest.fixture
def environment(tmp_path: Path) -> dict[str, str]:
    return {
        **resource_names(uuid.uuid7().hex),
        ARTIFACT_ENV: str(tmp_path / "fixture/static-host-agent.tar"),
    }


def receipts(directory: Path, env: dict[str, str], name: str) -> None:
    for stage in GROUPS[name].stages:
        (directory / f"group-{stage}.json").write_text(
            json.dumps(
                {
                    "format": runner.FORMAT,
                    "run_id": env[RUN_ENV],
                    "case": name,
                    "stage": stage,
                    "nodes": GROUPS[name].nodes(stage, env[HOST_ENV]),
                }
            )
        )
    if name == "full-size-archive":
        (directory / "case-installed.json").write_text(
            json.dumps(
                {
                    "format": primitives.INSTALLED_FORMAT,
                    "run_id": env[RUN_ENV],
                    "artifact_sha256": "a" * 64,
                    "content_sha256": "b" * 64,
                    "entries": primitives.ENTRY_COUNT,
                    "bytes": primitives.CONTENT_BYTES,
                }
            )
        )


@pytest.mark.parametrize(
    "field", ["run_id", "artifact_sha256", "content_sha256", "entries", "bytes", "private"]
)
def test_full_size_stage_rejects_invalid_installed_evidence(
    tmp_path: Path, environment: dict[str, str], field: str
) -> None:
    receipts(tmp_path, environment, "full-size-archive")
    path = tmp_path / "case-installed.json"
    receipt = json.loads(path.read_text())
    receipt[field] = "invalid-private-canary"
    path.write_text(json.dumps(receipt))
    with pytest.raises(ValueError, match="complete receipt"):
        case.stage_receipts(tmp_path, environment, "full-size-archive")


def assert_retained_installed_evidence(directory: Path, name: str) -> None:
    report = json.loads((directory / "case.json").read_text())
    if name == "full-size-archive":
        assert report["installed"] == json.loads((directory / "case-installed.json").read_text())
    else:
        assert "installed" not in report


@pytest.mark.parametrize(
    "fault",
    [
        None,
        "missing-stage",
        "other-run",
        "skipped-test",
        "local",
        "remote",
        "changed-host",
        "destroy",
        "image-cleanup",
    ],
)
@pytest.mark.parametrize("name", ["reboot-journey", "full-size-archive"])
def test_group_teardown_requires_all_stages_and_fresh_accounting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    environment: dict[str, str],
    fault: str | None,
    name: str,
) -> None:
    phases: list[str] = []
    monkeypatch.setenv("LDP_QUALIFICATION_TIMING_EVENTS", str(tmp_path / "timing-events.jsonl"))
    checks: list[str] = []

    def phase(directory: Path, env: dict[str, str], uv: str, current: str) -> int:
        phases.append(current)
        if current == "verify":
            receipts(directory, env, name)
            path = directory / f"group-{GROUPS[name].stages[-1]}.json"
            data = json.loads(path.read_text())
            if fault == "missing-stage":
                path.unlink()
            elif fault in {"other-run", "skipped-test"}:
                data["run_id" if fault == "other-run" else "nodes"] = "invalid"
                path.write_text(json.dumps(data))
        return 9 if fault == "destroy" and current == "destroy" else 0

    def owned(env: dict[str, str], **kwargs: object) -> dict[str, str]:
        checks.append("owner")
        return {
            HOST_ENV: "c" * 64 if fault == "changed-host" and phases[-1] == "verify" else "a" * 64,
            ARCHIVE_ENV: "b" * 64,
        }

    def local(env: dict[str, str], identity: str, *, terminal_artifact: str | None) -> str:
        assert terminal_artifact is None
        checks.append("local")
        if fault == "local":
            raise ValueError("pending obligations")
        return "quiescent-installed"

    def remote(env: dict[str, str], identity: str) -> None:
        checks.append("remote")
        if fault == "remote":
            raise ValueError("remote inventory unavailable")

    def image_cleanup(env: dict[str, str]) -> None:
        assert phases[-1] == "destroy"
        if fault == "image-cleanup":
            raise ValueError("owned image cleanup unavailable")
        checks.append("image")

    monkeypatch.setattr(case, "phase", phase)
    monkeypatch.setattr(case, "owned_containers", owned)
    monkeypatch.setattr(primitives, "owned_containers", owned)
    monkeypatch.setattr(case, "local_proof", local)
    monkeypatch.setattr(case, "independent_storage_absence", remote)
    monkeypatch.setattr(case, "remove_owned_image", image_cleanup)
    if fault in {None, "destroy"}:
        assert case.run_group(tmp_path, environment, "uv", name) == (9 if fault else 0)
        assert checks == ["owner", "owner", "local", "remote", "owner", "local"] + (
            ["image"] if fault is None else []
        )
        assert phases[-1] == "destroy"
    else:
        with pytest.raises((ValueError, FileNotFoundError)):
            case.run_group(tmp_path, environment, "uv", name)
        assert ("destroy" in phases) is (fault == "image-cleanup")
    assert (tmp_path / "case.json").exists() is (fault is None)
    assert not (tmp_path / "qualification.json").exists()
    if fault is None:
        assert_retained_installed_evidence(tmp_path, name)
    if fault not in {None, "destroy"}:
        assert json.loads((tmp_path / "failure-phase.json").read_text())["phase"] == (
            "final-storage-proof" if fault == "remote" else "final-accounting"
        )


@pytest.mark.parametrize("failed", ["create", "prepare", "converge", "idempotence", "verify"])
def test_failed_phase_cannot_reach_a_later_phase_or_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, environment: dict[str, str], failed: str
) -> None:
    observed: list[str] = []

    def phase(directory: Path, env: dict[str, str], uv: str, name: str) -> int:
        observed.append(name)
        return FAILURE_STATUS if name == failed else 0

    monkeypatch.setattr(case, "phase", phase)
    for module in (case, primitives):
        monkeypatch.setattr(
            module,
            "owned_containers",
            lambda env, **kwargs: {HOST_ENV: "a" * 64, ARCHIVE_ENV: "b" * 64},
        )
    assert case.run_group(tmp_path, environment, "uv", "core") == FAILURE_STATUS
    sequence = ["create", "prepare", "converge", "idempotence", "verify"]
    assert observed == sequence[: sequence.index(failed) + 1]
    assert not (tmp_path / "case.json").exists()


@pytest.mark.parametrize("name", [name for name, group in GROUPS.items() if group.reconstruction])
@pytest.mark.parametrize("fault", [None, "missing", "rotation", "before-teardown"])
def test_reconstruction_requires_final_source_idempotence_before_completion_or_teardown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    environment: dict[str, str],
    name: str,
    fault: str | None,
) -> None:
    artifact = Path(environment[ARTIFACT_ENV])
    artifact.parent.mkdir()
    artifact.write_bytes(b"selected artifact")
    source = {
        "id": "a" * 64,
        "name": "/" + environment[HOST_ENV],
        "owner": environment[RUN_ENV],
        "image": "sha256:" + "c" * 64,
    }
    monkeypatch.setattr(restore, "inspect", lambda *_: source)
    phases = []
    proof = tmp_path / "source-idempotence.json"

    def phase(directory: Path, env: dict[str, str], uv: str, current: str) -> int:
        phases.append(current)
        if current == "verify":
            receipts(directory, env, name)
            receipt = restore.source_idempotence_receipt(
                env, archived_prefix=GROUPS[name].protected_history
            )
            if fault == "rotation":
                receipt["rotation"] = not receipt["rotation"]
            if fault != "missing":
                proof.write_text(json.dumps(receipt))
        return 0

    def remote(*_: object) -> None:
        if fault == "before-teardown":
            proof.unlink()

    pair = {"destination": "d" * 64, "acme": "e" * 64}

    def paired(env: dict[str, str]) -> dict[str, str]:
        restore.require_source_idempotence(env)
        return pair

    monkeypatch.setattr(case, "phase", phase)
    for module in (case, primitives):
        monkeypatch.setattr(
            module,
            "owned_containers",
            lambda *args, **kwargs: {HOST_ENV: "a" * 64, ARCHIVE_ENV: "b" * 64},
        )
    monkeypatch.setattr(case, "independent_storage_absence", remote)
    monkeypatch.setattr(restore, "paired_proof", paired)
    monkeypatch.setattr(restore, "remove_pair", lambda *_: phases.append("remove-pair"))
    monkeypatch.setattr(case, "remove_owned_image", lambda *_: None)
    if GROUPS[name].retained_failure:
        from scripts import m3_11_retirement_case as retained  # noqa: PLC0415

        def completion(directory: Path, env: dict[str, str]) -> int:
            if fault == "before-teardown":
                proof.unlink()
            restore.require_source_idempotence(env, archived_prefix=True)
            phases.append("retain-failure")
            (directory / "case.json").write_text("{}")
            return 0

        monkeypatch.setattr(retained, "completion", completion)
    if fault is None:
        assert case.run_group(tmp_path, environment, "uv", name) == 0
        assert phases == [
            "create",
            "prepare",
            "converge",
            "verify",
            *(["retain-failure"] if GROUPS[name].retained_failure else ["remove-pair", "destroy"]),
        ]
    else:
        with pytest.raises((ValueError, FileNotFoundError)):
            case.run_group(tmp_path, environment, "uv", name)
        assert phases == ["create", "prepare", "converge", "verify"]
    assert (tmp_path / "case.json").exists() is (fault is None)


def test_partial_group_report_is_never_production_qualification(tmp_path: Path) -> None:
    from scripts.m3_10_qualification_report import verify_report  # noqa: PLC0415

    report = tmp_path / "case.json"
    report.write_text(
        json.dumps({"format": case.FORMAT, "authority": "diagnostic-only", "status": "passed"})
    )
    with pytest.raises(ValueError):
        verify_report(report, source="a" * 40, artifact="a" * 64)


def test_generated_verifier_preserves_phase_for_failure_before_pytest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, environment: dict[str, str]
) -> None:
    monkeypatch.setattr(case, "phase", lambda *args: FAILURE_STATUS)
    monkeypatch.setattr(case, "record_created_containers", lambda *args: {})
    assert case.run_group(tmp_path, environment, "uv", "core") == FAILURE_STATUS
    configuration = json.loads((tmp_path / "case-base.yml").read_text())
    playbook = configuration["ansible"]["playbooks"]["verify"]
    child = timing.child_environment(tmp_path)
    child.update({RUN_ENV: "", "M3_10_ARCHIVE_BACKEND": "minio", "M3_10_INSTALLED_REPORT": ""})
    result = subprocess.run(  # noqa: S603 - generated verifier stops before host access
        [str(ROOT / ".venv/bin/ansible-playbook"), "-i", "localhost,", "-c", "local", playbook],
        env=child,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode != 0, result.stdout + result.stderr
    assert "Require the owned local group entry point" in result.stdout
    assert "Execute every declared installed test" not in result.stdout
    assert not (tmp_path / "failure-test.json").exists()
    report = json.loads(failure.collect(tmp_path, result.returncode).read_text())
    assert report["phase"] == "verify"
    tasks = [
        json.loads(line) for line in (tmp_path / "timing-tasks.jsonl").read_text().splitlines()
    ]
    failed = next(task for task in tasks if task["outcome"] == "failed")
    assert report["ansible_failure"] == {
        "scope": "first-recorded-task-failure",
        "terminal_cause": "unestablished",
        "context": {key: failed[key] for key in ("process", "group", "phase", "start_ns")},
        "outcome": "failed",
        "action": "ansible.builtin.assert",
        "source": {
            "path": "config/ansible/molecule/m3_8/tasks/groups.yml",
            "line": 2,
        },
        "category": "assertion",
        "return_code": "unknown",
        "no_log": False,
    }
    assert report["original_exit_status"] == result.returncode
    assert not (tmp_path / "case.json").exists()


def test_ci_matrix_uses_declared_groups_and_preserves_the_complete_journey() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    jobs = workflow["jobs"]
    assert jobs["ansible-m3-8"]["strategy"]["matrix"] == (
        "${{ fromJSON(needs.installed-selection.outputs.matrix) }}"
    )
    assert jobs["ansible-m3-8"]["strategy"]["fail-fast"] is False
    assert any(
        step.get("run") == "just check-ansible-m3-8" for step in jobs["ansible-complete"]["steps"]
    )
