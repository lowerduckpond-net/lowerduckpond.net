from __future__ import annotations

import json
import shutil
import stat
import subprocess
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]
from molecule.interpolation import Interpolator, TemplateWithDefaults

from scripts import qualification_context as context
from scripts import qualification_disposable_cleanup as disposable
from scripts import qualification_failure as failure
from scripts import qualification_group_case
from scripts import qualification_local as local
from scripts import qualification_timing as timing

ROOT = Path(__file__).parents[2]
CANARY = "private-ambient-credential-canary"
PRIVATE_FILE_MODE = 0o600
PRIVATE_DIRECTORY_MODE = 0o700


@pytest.fixture(autouse=True)
def clean_context(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in context.RESOURCE_ENV:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    monkeypatch.setenv("DOCKER_HOST", "unix:///disposable/docker.sock")
    monkeypatch.setenv("M3_10_ARCHIVE_BACKEND", "minio")
    monkeypatch.setattr(local, "ensure_image", lambda _environment: "fixture-image")
    monkeypatch.setattr(disposable, "bind", lambda *_: None)
    monkeypatch.setattr(disposable, "cleanup", lambda *_: None)


def test_distinct_runs_own_all_mutable_resources(tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    environments = [local.create_environment(path) for path in (first, second)]
    configuration = (ROOT / "config/ansible/molecule/m3_8/molecule.yml").read_text()
    for path, environment in zip((first, second), environments, strict=True):
        assert context.host_name(environment) == environment[context.HOST_ENV]
        manifest = json.loads((path / "fixture.json").read_text())
        assert manifest["run_id"] == environment[context.RUN_ENV]
        assert stat.S_IMODE((path / "fixture.json").stat().st_mode) == PRIVATE_FILE_MODE
        assert stat.S_IMODE((path / "fixture").stat().st_mode) == PRIVATE_DIRECTORY_MODE
        rendered = Interpolator(TemplateWithDefaults, environment).interpolate(configuration)
        platforms = yaml.safe_load(rendered)["platforms"]
        assert platforms[0]["name"] == environment[context.HOST_ENV]
        assert platforms[1]["name"] == environment[context.ARCHIVE_ENV]
        assert platforms[0]["published_ports"] == ["0:22"]
        assert platforms[0]["image"] == environment[context.IMAGE_ENV]
        for platform in platforms:
            assert platform["labels"]["lowerduckpond.qualification.run"] == manifest["run_id"]
    for key in context.RESOURCE_ENV - {context.PORT_ENV} | {"MOLECULE_EPHEMERAL_DIRECTORY"}:
        assert environments[0][key] != environments[1][key]
    marker = Path(environments[0][context.ARTIFACT_ENV])
    marker.write_text("first fixture")
    Path(environments[1][context.ARTIFACT_ENV]).write_text("second fixture")
    assert marker.read_text() == "first fixture"
    with pytest.raises(FileExistsError):
        local.create_environment(first)
    assert marker.read_text() == "first fixture"


def test_ambient_local_resources_and_live_inputs_do_not_carry_forward(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in (
        *context.RESOURCE_ENV,
        "MOLECULE_EPHEMERAL_DIRECTORY",
        "M3_10_INSTALLED_REPORT",
        "SPACES_SECRET_ACCESS_KEY",
        "CLOUDFLARE_API_TOKEN",
        "M3_8_ARCHIVE_CONFIGURATION_JSON",
        "M3_8_STATIC_PUBLICATION_ENABLED",
        "M3_11_BACKUP_RECOVERY_ENABLED",
        "M3_11_AUDIT_ROTATION_ENABLED",
    ):
        monkeypatch.setenv(key, CANARY)
    environment = local.create_environment(tmp_path)
    assert CANARY not in json.dumps(environment)
    assert CANARY not in (tmp_path / "fixture.json").read_text()
    assert environment["M3_8_STATIC_PUBLICATION_ENABLED"] == "false"
    assert environment["M3_11_BACKUP_RECOVERY_ENABLED"] == "false"
    assert environment["M3_11_AUDIT_ROTATION_ENABLED"] == "false"
    assert environment["M3_10_ARCHIVE_BACKEND"] == "minio"


def test_live_backend_is_rejected_before_allocating_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("M3_10_ARCHIVE_BACKEND", "spaces")
    with pytest.raises(ValueError, match="secure-workstation"):
        local.create_environment(tmp_path)
    assert not list(tmp_path.iterdir())


def test_nested_reapply_keeps_the_owned_state_and_certificate_directory(tmp_path: Path) -> None:
    environment = local.create_environment(tmp_path)
    expected = environment["MOLECULE_EPHEMERAL_DIRECTORY"]
    environment.update(
        MOLECULE_EPHEMERAL_DIRECTORY="/unrelated/child-export",
        MOLECULE_INVENTORY_FILE="/unrelated/inventory",
        MOLECULE_SCENARIO_DIRECTORY="/unrelated/scenario",
    )
    nested = context.reapply_environment(environment)
    assert nested["MOLECULE_EPHEMERAL_DIRECTORY"] == expected
    assert {key for key in nested if key.startswith("MOLECULE_")} == {
        "MOLECULE_EPHEMERAL_DIRECTORY"
    }
    assert all(nested[key] == environment[key] for key in context.RESOURCE_ENV)
    assert environment["MOLECULE_EPHEMERAL_DIRECTORY"] == "/unrelated/child-export"


def test_legacy_reapply_keeps_existing_molecule_rediscovery_behavior() -> None:
    assert context.reapply_environment(
        {"PATH": "/bin", "MOLECULE_EPHEMERAL_DIRECTORY": "/child"}
    ) == {"PATH": "/bin"}


@pytest.mark.parametrize("key", sorted(context.RESOURCE_ENV))
def test_partial_or_mixed_resource_ownership_is_rejected(key: str) -> None:
    assert context.host_name({}) == context.LEGACY_HOST
    with pytest.raises(ValueError):
        context.host_name({key: "another-fixture"})
    environment = context.resource_names(uuid.uuid7().hex)
    if key == context.ARTIFACT_ENV:
        return  # Paths are allocated by the launcher, not derived from a run ID.
    environment[key] = "another-fixture"
    with pytest.raises(ValueError):
        context.host_name(environment)


@pytest.mark.parametrize(
    "run_id", ["", "../another", "a" * 32, str(uuid.uuid7()), uuid.uuid4().hex]
)
def test_invalid_run_ids_cannot_become_resource_names(run_id: str) -> None:
    with pytest.raises(ValueError, match="run identity"):
        context.resource_names(run_id)


def test_docker_context_is_resolved_and_pinned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DOCKER_CONTEXT", "chosen-fixture-daemon")
    commands: list[list[str]] = []

    def inspect(command: list[str], **kwargs: object) -> bytes:
        commands.append(command)
        assert kwargs == {"check": True}
        return b"ssh://docker@disposable.invalid\n"

    monkeypatch.setattr(local, "bounded_command", inspect)
    environment = local.create_environment(tmp_path)
    assert environment["DOCKER_HOST"] == "ssh://docker@disposable.invalid"
    assert "DOCKER_CONTEXT" not in environment
    assert commands == [
        [
            "docker",
            "context",
            "inspect",
            "chosen-fixture-daemon",
            "--format",
            "{{.Endpoints.docker.Host}}",
        ]
    ]


@pytest.mark.parametrize(
    ("error", "category"),
    [
        (subprocess.TimeoutExpired(["docker", "context", "inspect"], 5), "timeout"),
        (subprocess.CalledProcessError(125, ["docker", "context", "inspect"]), "nonzero-exit"),
    ],
)
def test_docker_context_failure_retains_typed_diagnostic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    category: str,
) -> None:
    monkeypatch.setenv("DOCKER_CONTEXT", "chosen-fixture-daemon")
    monkeypatch.setenv(timing.EVENT_ENV, str(tmp_path / "timing-events.jsonl"))

    def fail(*args: object, **kwargs: object) -> bytes:
        raise error

    monkeypatch.setattr(local, "bounded_command", fail)
    with pytest.raises(type(error)):
        local.run(tmp_path, case="core")
    assert json.loads((tmp_path / "failure-controller.json").read_text()) == {
        "stage": "docker-endpoint",
        "category": category,
        "return_code": 125 if category == "nonzero-exit" else "unknown",
    }


def test_missing_docker_context_command_is_classified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DOCKER_CONTEXT", "chosen-fixture-daemon")
    monkeypatch.setenv(timing.EVENT_ENV, str(tmp_path / "timing-events.jsonl"))

    def missing(*args: object, **kwargs: object) -> bytes:
        raise FileNotFoundError("docker")

    monkeypatch.setattr(local, "bounded_command", missing)
    with pytest.raises(FileNotFoundError):
        local.run(tmp_path, case="core")
    assert json.loads((tmp_path / "failure-controller.json").read_text()) == {
        "stage": "docker-endpoint",
        "category": "missing-command",
        "return_code": "unknown",
    }


@pytest.mark.parametrize(("missing", "category"), [(True, "missing-command"), (False, "os-error")])
def test_missing_uv_is_classified_as_a_dependency_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: bool, category: str
) -> None:
    monkeypatch.setenv(timing.EVENT_ENV, str(tmp_path / "timing-events.jsonl"))

    def lookup(name: str) -> str | None:
        if name == "docker":
            return "/usr/bin/docker"
        if missing:
            return None
        raise OSError("PATH lookup unavailable")

    monkeypatch.setattr(shutil, "which", lookup)
    with pytest.raises(FileNotFoundError if missing else OSError):
        local.run(tmp_path, case="core")
    assert json.loads((tmp_path / "failure-controller.json").read_text()) == {
        "stage": "dependencies",
        "category": category,
        "return_code": "unknown",
    }


@pytest.mark.parametrize(
    ("error", "category", "return_code"),
    [
        (
            subprocess.CalledProcessError(125, ["docker", CANARY], stderr=CANARY),
            "nonzero-exit",
            125,
        ),
        (subprocess.TimeoutExpired(["docker", CANARY], 5, stderr=CANARY), "timeout", "unknown"),
        (ValueError(CANARY), "validation", "unknown"),
        (OSError(CANARY), "os-error", "unknown"),
    ],
)
def test_disposable_binding_failure_retains_typed_diagnostic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    category: str,
    return_code: int | str,
) -> None:
    monkeypatch.setenv(timing.EVENT_ENV, str(tmp_path / "timing-events.jsonl"))
    monkeypatch.setattr(shutil, "which", lambda value: f"/usr/bin/{value}")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0 if command[1] == "version" else 1
        ),
    )

    def fail_binding(*args: object, **kwargs: object) -> None:
        raise error

    def forbid_execution(*args: object, **kwargs: object) -> int:
        pytest.fail("qualification must not execute before binding succeeds")

    monkeypatch.setattr(disposable, "bind", fail_binding)
    monkeypatch.setattr(local, "execute", forbid_execution)
    with pytest.raises(type(error)) as caught:
        local.run(tmp_path, case="audit-rotation")
    assert caught.value is error
    assert (tmp_path / "fixture.json").is_file()
    assert not (tmp_path / "disposable-cleanup-binding.json").exists()
    expected = {"stage": "disposable-binding", "category": category, "return_code": return_code}
    assert json.loads((tmp_path / "failure-controller.json").read_text()) == expected
    assert failure.controller_failure(tmp_path) == expected


def test_post_preflight_failure_is_not_reported_as_a_controller_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(timing.EVENT_ENV, str(tmp_path / "timing-events.jsonl"))
    monkeypatch.setattr(shutil, "which", lambda value: f"/usr/bin/{value}")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0 if command[1] == "version" else 1
        ),
    )

    def fail(*args: object, **kwargs: object) -> int:
        raise RuntimeError("later qualification failure")

    monkeypatch.setattr(qualification_group_case, "run_group", fail)
    monkeypatch.setattr(local, "capture_and_cleanup", lambda *args, **kwargs: True)
    with pytest.raises(RuntimeError, match="later qualification failure"):
        local.run(tmp_path, case="audit-rotation")
    assert not (tmp_path / "failure-controller.json").exists()


def test_name_collision_never_reaches_molecule_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands: list[list[str]] = []
    monkeypatch.setattr(shutil, "which", lambda value: f"/usr/bin/{value}")

    def existing(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", existing)

    def forbidden(*args: object, **kwargs: object) -> int:
        pytest.fail("Molecule must not run after an owned-name collision")

    monkeypatch.setattr(subprocess, "call", forbidden)
    with pytest.raises(ValueError, match="already exists"):
        local.run(tmp_path, case="core")
    assert all(command[1] in {"version", "inspect"} for command in commands)


def test_diagnostics_inspect_only_their_owned_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    environment = local.create_environment(tmp_path)
    for key, value in environment.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv(timing.EVENT_ENV, str(tmp_path / "timing-events.jsonl"))
    commands: list[list[str]] = []

    def inspect(command: list[str], **kwargs: object) -> bytes:
        commands.append(command)
        return ("c" * 64).encode()

    monkeypatch.setattr(failure, "bounded_command", inspect)
    failure.capture_fixture()
    assert commands[0][-1] == environment[context.HOST_ENV]

    def inspect_identity(command: list[str]) -> str:
        commands.append(command)
        return "unknown"

    monkeypatch.setattr(timing, "_tool_output", inspect_identity)
    timing.capture_fixture_identity()
    assert commands[1][2] == environment[context.HOST_ENV]
    assert commands[2][-1] == environment[context.HOST_ENV]
    assert context.LEGACY_HOST not in json.dumps(commands)


@pytest.mark.parametrize("create_only", [False, True])
def test_direct_molecule_commands_use_only_new_owned_contexts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, create_only: bool
) -> None:
    scenario = "m3_8" if create_only else "default"
    monkeypatch.setattr(shutil, "which", lambda value: f"/usr/bin/{value}")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0 if command[1] == "version" else 1
        ),
    )
    called: list[list[str]] = []

    def invoke(command: list[str], **kwargs: object) -> int:
        called.append(command)
        values = kwargs["env"]
        assert isinstance(values, dict)
        assert context.host_name(values) != context.LEGACY_HOST
        configuration = (ROOT / f"config/ansible/molecule/{scenario}/molecule.yml").read_text()
        rendered = Interpolator(TemplateWithDefaults, values).interpolate(configuration)
        assert yaml.safe_load(rendered)["platforms"][0]["name"] == values[context.HOST_ENV]
        assert Path(values[context.ARTIFACT_ENV]).is_relative_to(tmp_path)
        return 0

    monkeypatch.setattr(subprocess, "call", invoke)
    cleaned: list[Path] = []
    monkeypatch.setattr(disposable, "cleanup", cleaned.append)
    retained = []

    def capture(directory: Path, *_args: object, **_kwargs: object) -> bool:
        retained.append(directory)
        return True

    monkeypatch.setattr(local, "capture_and_cleanup", capture)
    if create_only:
        expiry = datetime.now(UTC) + timedelta(minutes=10)
        assert local.run(tmp_path, create_only=True, retain_until=expiry) == 0
        assert called[0][-3] == "create"
        assert retained == [tmp_path]
        assert not cleaned
    else:
        assert local.run(tmp_path, case="baseline") == 0
        assert called[0][-3] == "test"
        assert cleaned == [tmp_path]
        assert not retained
    assert called[0][-1] == scenario


@pytest.mark.parametrize("failed", [False, True])
def test_failed_retirement_receipt_is_finalized_only_after_disposal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failed: bool
) -> None:
    monkeypatch.setattr(shutil, "which", lambda value: f"/usr/bin/{value}")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0 if command[1] == "version" else 1
        ),
    )

    def group(directory: Path, *_: object) -> int:
        (directory / "case.json").write_text('{"destroy":"pending"}')
        return 0

    def cleanup(directory: Path) -> None:
        assert json.loads((directory / "case.json").read_text())["destroy"] == "pending"
        if failed:
            raise ValueError("cleanup failed")

    monkeypatch.setattr(qualification_group_case, "run_group", group)
    monkeypatch.setattr(disposable, "cleanup", cleanup)
    if failed:
        with pytest.raises(ValueError, match="cleanup failed"):
            local.run(tmp_path, case="failed-retirement")
        assert (tmp_path / "disposable-cleanup-error.json").is_file()
    else:
        assert local.run(tmp_path, case="failed-retirement") == 0
    assert json.loads((tmp_path / "case.json").read_text())["destroy"] == (
        "pending" if failed else "passed"
    )


def test_signalled_child_keeps_conventional_status_for_failure_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda value: f"/usr/bin/{value}")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0 if command[1] == "version" else 1
        ),
    )
    monkeypatch.setattr(local, "execute", lambda *args, **kwargs: -15)
    statuses: list[int | None] = []

    def capture(
        _directory: Path, _environment: dict[str, str], status: int | None, **kwargs: object
    ) -> bool:
        statuses.append(status)
        return True

    monkeypatch.setattr(local, "capture_and_cleanup", capture)
    assert local.run(tmp_path, case="core") == 143  # noqa: PLR2004 - SIGTERM shell status
    assert statuses == [143]
