from __future__ import annotations

import grp
import pwd
import ssl
import subprocess
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from lowerduckpond_static_host_agent import entrypoints, parser_budget
from lowerduckpond_static_host_agent.archive_cleanup_service import ArchiveCleanupClient
from lowerduckpond_static_host_agent.archive_handler import ArchiveLifecycleHandler
from lowerduckpond_static_host_agent.audit import AuditError
from lowerduckpond_static_host_agent.caddy_admin import CaddyAdminError
from lowerduckpond_static_host_agent.caddy_bootstrap import PlatformGenerationState
from lowerduckpond_static_host_agent.caddy_generation import CaddyGenerationError
from lowerduckpond_static_host_agent.caddy_routes import TenantRouteInput
from lowerduckpond_static_host_agent.caddy_runtime import (
    CADDY_PUBLICATION_LOCK_MODE,
    CADDY_RUNTIME_ROOT_MODE,
    CaddyRuntimeError,
)
from lowerduckpond_static_host_agent.caddy_startup import (
    CaddyStartIntent,
    CaddyStartMode,
    CaddyStartPhase,
    start_target,
)
from lowerduckpond_static_host_agent.create_handler import (
    CreateLifecycleError,
    CreateLifecycleHandler,
)
from lowerduckpond_static_host_agent.delete_handler import (
    DeleteLifecycleError,
    DeleteLifecycleHandler,
)
from lowerduckpond_static_host_agent.deployment_handler import DeploymentLifecycleHandler
from lowerduckpond_static_host_agent.export_handler import ExportLifecycleHandler
from lowerduckpond_static_host_agent.issuance import PublicationDisabledError
from lowerduckpond_static_host_agent.release_tree import ReleaseTreeError
from lowerduckpond_static_host_agent.repository import StateConflictError, StateRecordPath
from lowerduckpond_static_host_agent.restore_handler import (
    RestoreLifecycleError,
    RestoreLifecycleHandler,
)
from lowerduckpond_static_host_agent.route_handler import RouteLifecycleHandler
from lowerduckpond_static_host_agent.route_snapshot import (
    RouteSnapshotError,
    TenantRouteSnapshot,
)

_DISABLED_STATUS = 78
_USAGE_STATUS = 64


class UnrestoredRuntime:
    @staticmethod
    def restored_runtime_request(
        _manifest: dict[str, object],
        observed: dict[str, object] | None,
        generation_id: str | None,
    ) -> tuple[str | None, dict[str, object] | None]:
        return generation_id, observed

    @staticmethod
    def validate_restored_observation(
        _manifest: dict[str, object], _observed: dict[str, object]
    ) -> None:
        pass


def test_executor_entrypoint_registers_the_available_lifecycle_handlers(  # noqa: PLR0915 - complete installed executor wiring
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job_id = "0198d17f-6f4a-7000-8000-000000000001"
    repository = object()
    intake = object()
    release_store = object()
    export_spool = object()
    runtime = object()
    captured: dict[str, object] = {}
    terminal_checks: list[tuple[str, object, str]] = []

    def verify_terminal(_self: object, selected_job: str, record: object, *, mode: str) -> bool:
        terminal_checks.append((selected_job, record, mode))
        return True

    monkeypatch.setattr(ArchiveCleanupClient, "verify_terminal", verify_terminal)

    class _Context:
        def __init__(self, value: object) -> None:
            self._value = value

        def __enter__(self) -> object:
            assert parser_budget._active is not None
            return self._value

        def __exit__(self, *_exception: object) -> None:
            return None

    class _Executor:
        def __init__(
            self,
            selected_repository: object,
            selected_intake: object,
            **arguments: object,
        ) -> None:
            captured.update(
                repository=selected_repository,
                intake=selected_intake,
                arguments=arguments,
            )

        def execute(self, selected_job_id: str, *, blocking: bool) -> None:
            assert parser_budget._active is not None
            captured.update(job_id=selected_job_id, blocking=blocking)

    monkeypatch.setattr(
        entrypoints,
        "StateRepository",
        lambda *_args, **_kwargs: _Context(repository),
    )
    monkeypatch.setattr(
        entrypoints,
        "ArtifactIntake",
        lambda *_args, **_kwargs: _Context(intake),
    )
    monkeypatch.setattr(
        entrypoints,
        "_open_deployment_release_store",
        lambda: _Context(release_store),
    )
    monkeypatch.setattr(
        entrypoints,
        "_open_caddy_control_runtime",
        lambda: _Context(runtime),
    )
    monkeypatch.setattr(
        entrypoints, "ExportSpool", lambda *_args, **_kwargs: _Context(export_spool)
    )
    monkeypatch.setattr(entrypoints, "AuthorizationExecutor", _Executor)

    assert entrypoints.executor_main([job_id]) == 0
    assert parser_budget._active is None

    arguments = captured["arguments"]
    assert type(arguments) is dict
    unreturned = arguments["unreturned_archive_validator"]
    assert callable(unreturned)
    assert unreturned(job_id) is True
    assert terminal_checks == [(job_id, None, "accounted")]
    handlers = arguments["handlers"]
    assert type(handlers) is dict
    assert set(handlers) == {
        "archive",
        "restore",
        "delete",
        "export",
        "import",
        "create",
        "deploy",
        "rollback",
        "suspend",
        "resume",
        "rename",
        "reconcile",
    }
    assert isinstance(handlers["archive"], ArchiveLifecycleHandler)
    assert handlers["archive"]._spool is export_spool
    assert isinstance(handlers["restore"], RestoreLifecycleHandler)
    assert handlers["restore"]._spool is export_spool
    assert isinstance(handlers["delete"], DeleteLifecycleHandler)
    assert handlers["delete"]._spool is export_spool
    assert isinstance(handlers["export"], ExportLifecycleHandler)
    assert handlers["export"]._spool is export_spool
    handler = handlers["create"]
    assert isinstance(handler, CreateLifecycleHandler)
    assert handler._repository is repository
    assert handler._runtime is runtime
    route_handlers = {
        handlers[operation] for operation in ("suspend", "resume", "rename", "reconcile")
    }
    assert len(route_handlers) == 1
    route_handler = route_handlers.pop()
    assert isinstance(route_handler, RouteLifecycleHandler)
    assert route_handler._repository is repository
    assert route_handler._runtime is runtime
    deployment_handlers = {handlers[operation] for operation in ("deploy", "rollback")}
    assert len(deployment_handlers) == 1
    deployment_handler = deployment_handlers.pop()
    assert isinstance(deployment_handler, DeploymentLifecycleHandler)
    assert deployment_handler._repository is repository
    assert deployment_handler._runtime is runtime
    assert deployment_handler._intake is intake
    assert deployment_handler._release_store is release_store
    assert captured["intake"] is intake
    assert captured["job_id"] == job_id
    assert captured["blocking"] is True


@pytest.mark.parametrize(
    "failure",
    [
        CreateLifecycleError,
        DeleteLifecycleError,
        RestoreLifecycleError,
        CaddyAdminError,
        CaddyGenerationError,
        CaddyRuntimeError,
        AuditError,
        ReleaseTreeError,
        RouteSnapshotError,
        StateConflictError,
    ],
)
def test_executor_entrypoint_sanitizes_registered_handler_failures(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    failure: type[RuntimeError],
) -> None:
    class _FailingContext:
        def __enter__(self) -> None:
            raise failure("unsafe implementation detail")

        def __exit__(self, *_exception: object) -> None:
            return None

    monkeypatch.setattr(
        entrypoints,
        "StateRepository",
        lambda *_args, **_kwargs: _FailingContext(),
    )

    assert entrypoints.executor_main(["0198d17f-6f4a-7000-8000-000000000001"]) == 1
    assert capfd.readouterr().err == "authorized_job_failed\n"


def test_disabled_operator_checks_the_gate_before_opening_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    gate = tmp_path / "publication-gate"
    gate.write_text(
        "#!/bin/sh\nprintf 'publication_disabled\\n' >&2\nexit 78\n",
        encoding="utf-8",
    )
    gate.chmod(0o700)
    monkeypatch.setattr(entrypoints, "_PUBLICATION_GATE", gate)
    monkeypatch.setattr(entrypoints, "_STATE_ROOT", tmp_path / "absent-state")

    status = entrypoints.operator_main(["--principal", "operator@example.test"])

    assert status == _DISABLED_STATUS
    assert capfd.readouterr().err == "publication_disabled\n"


def test_caddy_bootstrap_and_launcher_reject_unfixed_invocations(
    capfd: pytest.CaptureFixture[str],
) -> None:
    assert entrypoints.caddy_launcher_main(["unexpected"]) == _USAGE_STATUS
    assert entrypoints.caddy_bootstrap_main(["relative", "bad"]) == _USAGE_STATUS
    assert entrypoints.caddy_start_gate_main(["unexpected"]) == 1
    assert entrypoints.caddy_start_verifier_main(["unexpected"]) == 1
    assert entrypoints.caddy_start_recovery_main(["unexpected"]) == 1
    assert entrypoints.caddy_current_generation_main(["unexpected"]) == 1

    assert capfd.readouterr().err == (
        "invalid_caddy_launcher_invocation\n"
        "invalid_caddy_bootstrap_invocation\n"
        "caddy_start_gate_failed\n"
        "caddy_start_verification_failed\n"
        "caddy_start_recovery_failed\n"
        "caddy_generation_not_current\n"
    )


def test_caddy_current_generation_check_binds_runtime_to_authoritative_state(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    repository = object()

    class Repository:
        def __init__(self, root: Path, *, expected_owner: int) -> None:
            assert root == entrypoints._STATE_ROOT
            assert expected_owner == entrypoints._EXPECTED_OWNER

        def __enter__(self) -> object:
            return repository

        def __exit__(self, *_exception: object) -> None:
            pass

    monkeypatch.setattr(entrypoints, "StateRepository", Repository)
    monkeypatch.setattr(
        entrypoints,
        "_all_tenant_runtime_state_matches",
        lambda selected: selected is repository,
    )

    assert entrypoints.caddy_current_generation_main([]) == 0
    assert capfd.readouterr().out == "current\n"


def test_caddy_current_generation_check_fails_closed_on_runtime_drift(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    class Repository:
        def __init__(self, _root: Path, *, expected_owner: int) -> None:
            assert expected_owner == entrypoints._EXPECTED_OWNER

        def __enter__(self) -> Repository:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

    monkeypatch.setattr(entrypoints, "StateRepository", Repository)
    monkeypatch.setattr(entrypoints, "_all_tenant_runtime_state_matches", lambda _repository: False)

    assert entrypoints.caddy_current_generation_main([]) == 1
    assert capfd.readouterr().err == "caddy_generation_not_current\n"


@pytest.mark.parametrize("tenant_ids", [(), ("tenant",)])
def test_authoritative_generation_selects_one_check_under_both_locks(
    monkeypatch: pytest.MonkeyPatch,
    tenant_ids: tuple[str, ...],
) -> None:
    calls: list[str] = []

    def read(path: StateRecordPath) -> object:
        assert path == StateRecordPath.platform_namespace()
        calls.append("namespace-check")
        return object()

    transaction = SimpleNamespace(
        read=read,
        measure_inventory=lambda: SimpleNamespace(tenant_ids=tenant_ids),
    )

    class _Context:
        def __init__(self, label: str, value: object) -> None:
            self.label = label
            self.value = value

        def __enter__(self) -> object:
            calls.append(f"enter:{self.label}")
            return self.value

        def __exit__(self, *_exception: object) -> None:
            calls.append(f"exit:{self.label}")

    class Repository:
        def __init__(self, root: Path, *, expected_owner: int) -> None:
            assert root == entrypoints._STATE_ROOT
            assert expected_owner == entrypoints._EXPECTED_OWNER

        def __enter__(self) -> Repository:
            calls.append("enter:repository")
            return self

        def __exit__(self, *_exception: object) -> None:
            calls.append("exit:repository")

        @staticmethod
        def publication_transaction(*, blocking: bool) -> _Context:
            assert blocking is True
            return _Context("tenant-state", transaction)

    class Runtime:
        @staticmethod
        def using_held_publication_lock(repository: object) -> _Context:
            assert isinstance(repository, Repository)
            return _Context("publication", None)

    class Startup:
        @staticmethod
        def inventory_is_empty() -> bool:
            calls.append("startup-check")
            return True

    def tenant_check(runtime: object, selected: object) -> bool:
        assert isinstance(runtime, Runtime)
        assert selected is transaction
        calls.append("tenant-check")
        return True

    def platform_check(runtime: object, store: object, **arguments: object) -> object:
        assert isinstance(runtime, Runtime)
        assert store == "store"
        assert arguments["binary"] == "binary"
        calls.append("platform-check")
        return PlatformGenerationState.UNCHANGED

    monkeypatch.setattr(entrypoints, "StateRepository", Repository)
    monkeypatch.setattr(
        entrypoints,
        "_tenant_runtime_state_matches_under_lock",
        tenant_check,
    )

    def release_check(repository: object, selected: object) -> bool:
        assert isinstance(repository, Repository)
        assert selected is transaction
        calls.append("release-check")
        return True

    monkeypatch.setattr(
        entrypoints,
        "_all_tenant_release_state_matches_under_lock",
        release_check,
    )

    def release_namespace_ids() -> tuple[str, ...]:
        calls.append("release-namespace-check")
        return ()

    monkeypatch.setattr(
        entrypoints,
        "_tenant_release_namespace_ids",
        release_namespace_ids,
    )
    monkeypatch.setattr(
        entrypoints,
        "platform_generation_state_under_lock",
        platform_check,
    )

    assert entrypoints._authoritative_caddy_generation_matches(
        Runtime(),  # type: ignore[arg-type]
        "store",  # type: ignore[arg-type]
        binary="binary",  # type: ignore[arg-type]
        environment=b"environment",
        origin_pull_ca_der=(b"ca",),
        origin_pull_required=True,
        startup=Startup(),  # type: ignore[arg-type]
    )
    assert calls == [
        "enter:repository",
        "enter:tenant-state",
        "enter:publication",
        "namespace-check",
        *(["startup-check", "tenant-check"] if tenant_ids else ["platform-check"]),
        *(["release-check"] if tenant_ids else ["release-namespace-check"]),
        "exit:publication",
        "exit:tenant-state",
        "exit:repository",
    ]


def test_authoritative_tenant_generation_fails_closed_on_release_drift(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transaction = SimpleNamespace(
        read=lambda _path: object(),
        measure_inventory=lambda: SimpleNamespace(tenant_ids=("tenant",)),
    )
    repository = SimpleNamespace(
        publication_transaction=lambda **_arguments: nullcontext(transaction)
    )
    monkeypatch.setattr(
        entrypoints,
        "StateRepository",
        lambda *_arguments, **_keywords: nullcontext(repository),
    )
    monkeypatch.setattr(
        entrypoints,
        "_tenant_runtime_state_matches_under_lock",
        lambda *_arguments, **_keywords: True,
    )
    monkeypatch.setattr(
        entrypoints,
        "_all_tenant_release_state_matches_under_lock",
        lambda *_arguments, **_keywords: False,
    )
    runtime = SimpleNamespace(using_held_publication_lock=lambda _repository: nullcontext())

    assert not entrypoints._authoritative_caddy_generation_matches(
        runtime,  # type: ignore[arg-type]
        object(),  # type: ignore[arg-type]
        binary=object(),  # type: ignore[arg-type]
        environment=b"environment",
        origin_pull_ca_der=(b"ca",),
        origin_pull_required=True,
        startup=SimpleNamespace(inventory_is_empty=lambda: True),  # type: ignore[arg-type]
    )


def test_authoritative_tenant_generation_rejects_active_startup_intent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transaction = SimpleNamespace(
        read=lambda _path: object(),
        measure_inventory=lambda: SimpleNamespace(tenant_ids=("tenant",)),
    )
    repository = SimpleNamespace(
        publication_transaction=lambda **_arguments: nullcontext(transaction)
    )
    monkeypatch.setattr(
        entrypoints,
        "StateRepository",
        lambda *_arguments, **_keywords: nullcontext(repository),
    )

    def unexpected_runtime_check(*_arguments: object, **_keywords: object) -> bool:
        pytest.fail("tenant runtime was accepted with an unresolved Caddy startup intent")

    monkeypatch.setattr(
        entrypoints,
        "_tenant_runtime_state_matches_under_lock",
        unexpected_runtime_check,
    )
    runtime = SimpleNamespace(using_held_publication_lock=lambda _repository: nullcontext())

    assert not entrypoints._authoritative_caddy_generation_matches(
        runtime,  # type: ignore[arg-type]
        object(),  # type: ignore[arg-type]
        binary=object(),  # type: ignore[arg-type]
        environment=b"environment",
        origin_pull_ca_der=(b"ca",),
        origin_pull_required=True,
        startup=SimpleNamespace(inventory_is_empty=lambda: False),  # type: ignore[arg-type]
    )


def test_authoritative_empty_generation_rejects_release_namespace_drift(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transaction = SimpleNamespace(
        read=lambda _path: object(),
        measure_inventory=lambda: SimpleNamespace(tenant_ids=()),
    )
    repository = SimpleNamespace(
        publication_transaction=lambda **_arguments: nullcontext(transaction)
    )
    monkeypatch.setattr(
        entrypoints,
        "StateRepository",
        lambda *_arguments, **_keywords: nullcontext(repository),
    )
    monkeypatch.setattr(
        entrypoints,
        "platform_generation_state_under_lock",
        lambda *_arguments, **_keywords: PlatformGenerationState.UNCHANGED,
    )
    monkeypatch.setattr(entrypoints, "_tenant_release_namespace_ids", lambda: ("tenant",))
    runtime = SimpleNamespace(using_held_publication_lock=lambda _repository: nullcontext())

    assert not entrypoints._authoritative_caddy_generation_matches(
        runtime,  # type: ignore[arg-type]
        object(),  # type: ignore[arg-type]
        binary=object(),  # type: ignore[arg-type]
        environment=b"environment",
        origin_pull_ca_der=(b"ca",),
        origin_pull_required=True,
        startup=object(),  # type: ignore[arg-type]
    )


def test_runtime_authoritative_generation_does_not_traverse_retained_releases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transaction = SimpleNamespace(
        read=lambda _path: object(),
        measure_inventory=lambda: SimpleNamespace(tenant_ids=("tenant",)),
    )
    repository = SimpleNamespace(
        publication_transaction=lambda **_arguments: nullcontext(transaction)
    )
    monkeypatch.setattr(
        entrypoints,
        "StateRepository",
        lambda *_arguments, **_keywords: nullcontext(repository),
    )
    monkeypatch.setattr(
        entrypoints,
        "_tenant_runtime_state_matches_under_lock",
        lambda *_arguments, **_keywords: True,
    )

    def unexpected_release_traversal(*_arguments: object, **_keywords: object) -> bool:
        pytest.fail("routine runtime health traversed retained release content")

    monkeypatch.setattr(
        entrypoints,
        "_all_tenant_release_state_matches_under_lock",
        unexpected_release_traversal,
    )
    runtime = SimpleNamespace(using_held_publication_lock=lambda _repository: nullcontext())

    assert entrypoints._authoritative_caddy_generation_matches(
        runtime,  # type: ignore[arg-type]
        object(),  # type: ignore[arg-type]
        binary=object(),  # type: ignore[arg-type]
        environment=b"environment",
        origin_pull_ca_der=(b"ca",),
        origin_pull_required=True,
        startup=SimpleNamespace(inventory_is_empty=lambda: True),  # type: ignore[arg-type]
        verify_release_integrity=False,
    )


@pytest.mark.parametrize("bound_empty", [False, True])
def test_authoritative_empty_generation_requires_exact_bound_inputs(
    monkeypatch: pytest.MonkeyPatch,
    bound_empty: bool,
) -> None:
    repository = SimpleNamespace(
        publication_transaction=lambda **_arguments: nullcontext(
            SimpleNamespace(
                read=lambda _path: SimpleNamespace(document={}),
                measure_inventory=lambda: SimpleNamespace(tenant_ids=()),
            )
        )
    )
    monkeypatch.setattr(
        entrypoints,
        "StateRepository",
        lambda *_arguments, **_keywords: nullcontext(repository),
    )
    monkeypatch.setattr(
        entrypoints,
        "platform_generation_state_under_lock",
        lambda *_arguments, **_keywords: PlatformGenerationState.CHANGED,
    )
    monkeypatch.setattr(
        entrypoints,
        "empty_tenant_generation_matches_under_lock",
        lambda *_arguments, **_keywords: bound_empty,
    )
    monkeypatch.setattr(entrypoints, "_tenant_release_namespace_ids", lambda: ())
    runtime = SimpleNamespace(using_held_publication_lock=lambda _repository: nullcontext())

    assert (
        entrypoints._authoritative_caddy_generation_matches(
            runtime,  # type: ignore[arg-type]
            object(),  # type: ignore[arg-type]
            binary=object(),  # type: ignore[arg-type]
            environment=b"environment",
            origin_pull_ca_der=(b"ca",),
            origin_pull_required=True,
            startup=SimpleNamespace(inventory_is_empty=lambda: True),  # type: ignore[arg-type]
        )
        is bound_empty
    )


def test_authoritative_platform_generation_requires_namespace_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing_namespace(_path: StateRecordPath) -> object:
        raise FileNotFoundError

    repository = SimpleNamespace(
        publication_transaction=lambda **_arguments: nullcontext(
            SimpleNamespace(
                read=missing_namespace,
                measure_inventory=lambda: SimpleNamespace(tenant_ids=()),
            )
        )
    )
    monkeypatch.setattr(
        entrypoints,
        "StateRepository",
        lambda *_arguments, **_keywords: nullcontext(repository),
    )
    monkeypatch.setattr(
        entrypoints,
        "platform_generation_state_under_lock",
        lambda *_arguments, **_keywords: PlatformGenerationState.UNCHANGED,
    )
    runtime = SimpleNamespace(using_held_publication_lock=lambda _repository: nullcontext())

    with pytest.raises(FileNotFoundError):
        entrypoints._authoritative_caddy_generation_matches(
            runtime,  # type: ignore[arg-type]
            object(),  # type: ignore[arg-type]
            binary=object(),  # type: ignore[arg-type]
            environment=b"environment",
            origin_pull_ca_der=(b"ca",),
            origin_pull_required=True,
            startup=object(),  # type: ignore[arg-type]
        )


def test_dark_platform_health_can_skip_uninitialized_namespace_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    namespace_reads = 0

    def unexpected_namespace(_path: StateRecordPath) -> object:
        nonlocal namespace_reads
        namespace_reads += 1
        raise AssertionError("dark platform health read publication authority")

    repository = SimpleNamespace(
        publication_transaction=lambda **_arguments: nullcontext(
            SimpleNamespace(
                read=unexpected_namespace,
                measure_inventory=lambda: SimpleNamespace(tenant_ids=()),
            )
        )
    )
    monkeypatch.setattr(
        entrypoints,
        "StateRepository",
        lambda *_arguments, **_keywords: nullcontext(repository),
    )
    monkeypatch.setattr(
        entrypoints,
        "platform_generation_state_under_lock",
        lambda *_arguments, **_keywords: PlatformGenerationState.UNCHANGED,
    )
    runtime = SimpleNamespace(using_held_publication_lock=lambda _repository: nullcontext())

    assert entrypoints._authoritative_caddy_generation_matches(
        runtime,  # type: ignore[arg-type]
        object(),  # type: ignore[arg-type]
        binary=object(),  # type: ignore[arg-type]
        environment=b"environment",
        origin_pull_ca_der=(b"ca",),
        origin_pull_required=True,
        startup=object(),  # type: ignore[arg-type]
        verify_release_integrity=False,
        require_namespace_authority=False,
    )
    assert namespace_reads == 0


@pytest.mark.parametrize(
    ("error", "expected"),
    [(None, True), (PublicationDisabledError("publication_disabled"), False)],
)
def test_publication_gate_state_controls_runtime_namespace_authority(
    monkeypatch: pytest.MonkeyPatch,
    error: Exception | None,
    expected: bool,
) -> None:
    class Gate:
        def __init__(self, executable: Path) -> None:
            assert executable == entrypoints._PUBLICATION_GATE

        @staticmethod
        def require_enabled() -> None:
            if error is not None:
                raise error

    monkeypatch.setattr(entrypoints, "CommandPublicationGate", Gate)

    assert entrypoints._publication_gate_is_enabled() is expected


def test_origin_pull_pem_conversion_returns_the_exact_der_bytes() -> None:
    expected = b"review-only-DER-certificate"
    pem = ssl.DER_cert_to_PEM_cert(expected).encode("ascii")

    assert entrypoints._pem_certificate_der(pem) == expected


@pytest.mark.parametrize("routing", [None, object()], ids=["ordinary", "enrolled"])
def test_caddy_control_runtime_opens_the_validated_lock_path(
    monkeypatch: pytest.MonkeyPatch,
    routing: object | None,
) -> None:
    opened: list[tuple[Path, Path, dict[str, object]]] = []
    expected_runtime = object()
    caddy_gid = 1002

    class RuntimeType:
        @staticmethod
        def open(root: Path, lock: Path, **arguments: object) -> object:
            opened.append((root, lock, arguments))
            return expected_runtime

    monkeypatch.setattr(entrypoints, "CaddyRuntime", RuntimeType)
    monkeypatch.setattr(
        pwd,
        "getpwnam",
        lambda _name: SimpleNamespace(pw_uid=1001),
    )
    monkeypatch.setattr(
        grp,
        "getgrnam",
        lambda _name: SimpleNamespace(gr_gid=caddy_gid),
    )

    def projection(*, group: int) -> object | None:
        assert group == caddy_gid
        return routing

    monkeypatch.setattr(entrypoints, "installed_projection", projection)
    assert entrypoints._open_caddy_control_runtime() is expected_runtime
    assert opened == [
        (
            entrypoints._CADDY_RUNTIME_ROOT,
            entrypoints._PUBLICATION_LOCK,
            {
                "expected_owner": 0,
                "expected_group": caddy_gid,
                "validation_uid": 1001,
                "validation_gid": caddy_gid,
                "expected_binary_sha256": None,
                "disposable": routing,
                "expected_lock_owner": 0,
                "expected_lock_group": 0,
                "root_mode": CADDY_RUNTIME_ROOT_MODE,
                "lock_mode": CADDY_PUBLICATION_LOCK_MODE,
            },
        )
    ]


def test_deployment_release_store_opens_the_fixed_release_roots(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opened: list[tuple[Path, Path, dict[str, object]]] = []
    expected = object()

    def open_store(
        release_root: Path,
        staging_root: Path,
        **arguments: object,
    ) -> object:
        opened.append((release_root, staging_root, arguments))
        return expected

    monkeypatch.setattr(entrypoints, "DeploymentReleaseStore", open_store)
    monkeypatch.setattr(entrypoints, "TENANT_RELEASE_ROOT", str(tmp_path / "sites"))
    monkeypatch.setattr(
        grp,
        "getgrnam",
        lambda _name: SimpleNamespace(gr_gid=1002),
    )

    assert entrypoints._open_deployment_release_store() is expected
    assert opened == [
        (
            tmp_path / "sites",
            tmp_path / "sites" / entrypoints._RELEASE_STAGING_NAME,
            {
                "expected_owner": entrypoints._RELEASE_STAGING_OWNER,
                "expected_release_group": 1002,
                "expected_staging_group": entrypoints._RELEASE_STAGING_GROUP,
            },
        )
    ]


def test_selected_tenant_runtime_binds_the_active_verified_snapshot(  # noqa: PLR0915
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = "0191e2c4-8f7a-7c3b-8d1e-5f62047a2100"
    generation_id = "0198d17f-6f4a-7000-8000-000000000001"
    deployment_id = "0191e2ca-49f2-7608-8cf3-f80ab2cab151"
    release_tree_digest = {
        "format": "lowerduckpond-release-tree-v1",
        "algorithm": "sha256",
        "value": "c" * 64,
    }
    deployment = {
        "id": deployment_id,
        "releaseTreeDigest": release_tree_digest,
    }
    active = SimpleNamespace(
        manifest={
            "metadata": {"id": tenant_id},
            "spec": {
                "desiredState": "active",
                "desiredDeployment": {"id": deployment_id},
            },
        },
        observed_state={
            "observedState": "active",
            "runtimeGenerationId": generation_id,
        },
        deployment=deployment,
    )
    suspended = SimpleNamespace(
        manifest={
            "metadata": {"id": tenant_id},
            "spec": {
                "desiredState": "suspended",
                "desiredDeployment": {"id": deployment_id},
            },
        },
        observed_state={
            "observedState": "suspended",
            "runtimeGenerationId": None,
        },
        deployment=deployment,
    )
    retained_deployments = {deployment_id: deployment}

    class Runtime:
        tenant = active
        active_generation_id = generation_id

        def __enter__(self) -> Runtime:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

        def using_held_publication_lock(self, _repository: object) -> nullcontext[None]:
            return nullcontext()

        def read_active(self) -> str:
            return self.active_generation_id

        def read_generation_route_snapshot(self, requested: str) -> SimpleNamespace:
            assert requested == self.active_generation_id
            return SimpleNamespace(platform_namespace={}, tenants=(self.tenant,))

    class Transaction(UnrestoredRuntime):
        @staticmethod
        def read(path: StateRecordPath) -> SimpleNamespace:
            assert path.tenant_id == tenant_id
            assert path.deployment_id is not None
            return SimpleNamespace(document=retained_deployments[path.deployment_id])

        @staticmethod
        def tenant_deployment_ids(requested: object) -> tuple[str, ...]:
            assert requested == tenant_id
            return tuple(sorted(retained_deployments))

    class Repository:
        @staticmethod
        def publication_transaction(*, blocking: bool) -> nullcontext[object]:
            assert blocking is True
            return nullcontext(Transaction())

    runtime = Runtime()
    repository = Repository()
    authoritative = [active]
    monkeypatch.setattr(entrypoints, "_open_caddy_control_runtime", lambda: runtime)
    monkeypatch.setattr(
        entrypoints,
        "_tenant_release_ids",
        lambda _tenant_id: (deployment_id,),
    )
    monkeypatch.setattr(
        entrypoints,
        "_tenant_release_namespace_ids",
        lambda: (tenant_id,),
    )
    measured_digests = {deployment_id: release_tree_digest}
    monkeypatch.setattr(
        entrypoints,
        "measure_release_tree",
        lambda root, **_kwargs: SimpleNamespace(
            digest=SimpleNamespace(to_dict=lambda: measured_digests[root.name])
        ),
    )
    monkeypatch.setattr(
        entrypoints,
        "snapshot_tenant_routes",
        lambda _transaction: SimpleNamespace(
            platform_namespace={},
            tenants=tuple(authoritative),
        ),
    )
    monkeypatch.setattr(
        entrypoints,
        "snapshot_tenant_authority",
        lambda _transaction: SimpleNamespace(tenants=tuple(authoritative)),
    )

    assert entrypoints._selected_tenant_runtime_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        "both",
        generation_id,
        active.manifest,
        active.observed_state,
    )
    assert entrypoints._selected_tenant_release_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        active.manifest,
    )
    assert entrypoints._all_tenant_release_state_matches(
        repository,  # type: ignore[arg-type]
    )
    assert entrypoints._all_tenant_runtime_state_matches(
        repository,  # type: ignore[arg-type]
    )
    assert not entrypoints._selected_tenant_runtime_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        "both",
        "0198d17f-6f4a-7000-8000-000000000002",
        active.manifest,
        active.observed_state,
    )
    runtime.active_generation_id = "0198d17f-6f4a-7000-8000-000000000002"
    assert entrypoints._selected_tenant_runtime_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        "both",
        None,
        active.manifest,
        active.observed_state,
    )
    runtime.active_generation_id = generation_id
    older_active = SimpleNamespace(
        manifest=active.manifest,
        observed_state={
            **active.observed_state,
            "runtimeGenerationId": "0198d17f-6f4a-7000-8000-000000000000",
        },
        deployment=deployment,
    )
    runtime.tenant = older_active
    authoritative[:] = [older_active]
    assert entrypoints._selected_tenant_runtime_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        "both",
        generation_id,
        older_active.manifest,
        older_active.observed_state,
    )
    runtime.tenant = suspended
    assert not entrypoints._all_tenant_runtime_state_matches(
        repository,  # type: ignore[arg-type]
    )
    runtime.tenant = active
    measured_digests[deployment_id] = {**release_tree_digest, "value": "d" * 64}
    assert not entrypoints._selected_tenant_release_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        active.manifest,
    )
    assert not entrypoints._all_tenant_release_state_matches(
        repository,  # type: ignore[arg-type]
    )
    measured_digests[deployment_id] = release_tree_digest
    monkeypatch.setattr(
        entrypoints,
        "_tenant_release_ids",
        lambda _tenant_id: (
            deployment_id,
            "0198d17f-6f4a-7000-8000-000000000009",
        ),
    )
    assert not entrypoints._selected_tenant_release_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        active.manifest,
    )
    monkeypatch.setattr(
        entrypoints,
        "_tenant_release_ids",
        lambda _tenant_id: (deployment_id,),
    )
    predecessor_id = "0198d17f-6f4a-7000-8000-000000000009"
    predecessor = {"id": predecessor_id, "releaseTreeDigest": release_tree_digest}
    retained_deployments[predecessor_id] = predecessor
    measured_digests[predecessor_id] = release_tree_digest
    assert not entrypoints._selected_tenant_release_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        active.manifest,
    )
    monkeypatch.setattr(
        entrypoints,
        "_tenant_release_ids",
        lambda _tenant_id: tuple(sorted(retained_deployments)),
    )
    assert entrypoints._selected_tenant_release_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        active.manifest,
    )
    measured_digests[predecessor_id] = {**release_tree_digest, "value": "e" * 64}
    assert not entrypoints._selected_tenant_release_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        active.manifest,
    )
    measured_digests[predecessor_id] = release_tree_digest
    runtime.tenant = suspended
    authoritative[:] = [suspended]
    assert entrypoints._selected_tenant_runtime_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        "absent",
        generation_id,
        suspended.manifest,
        suspended.observed_state,
    )
    assert not entrypoints._selected_tenant_runtime_matches(
        repository,  # type: ignore[arg-type]
        tenant_id,
        "both",
        generation_id,
        suspended.manifest,
        suspended.observed_state,
    )
    assert not entrypoints._selected_tenant_routes_absent(
        repository,  # type: ignore[arg-type]
        tenant_id,
    )
    runtime.tenant = SimpleNamespace(
        manifest={
            "metadata": {"id": "0191e2c4-8f7a-7c3b-8d1e-5f62047a2101"},
            "spec": {"desiredState": "active"},
        },
        observed_state={
            "observedState": "active",
            "runtimeGenerationId": generation_id,
        },
    )
    authoritative[:] = [runtime.tenant]
    assert entrypoints._selected_tenant_routes_absent(
        repository,  # type: ignore[arg-type]
        tenant_id,
    )
    authoritative.append(active)
    assert not entrypoints._selected_tenant_routes_absent(
        repository,  # type: ignore[arg-type]
        tenant_id,
    )


def test_selected_tenant_runtime_accepts_validated_archived_route_omission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = "0191e2c4-8f7a-7c3b-8d1e-5f62047a2100"
    generation_id = "0198d17f-6f4a-7000-8000-000000000001"
    manifest: dict[str, object] = {
        "metadata": {"id": tenant_id},
        "spec": {"desiredState": "archived"},
    }
    observed: dict[str, object] = {
        "tenantId": tenant_id,
        "observedState": "archived",
        "runtimeGenerationId": None,
    }

    class Runtime:
        def __enter__(self) -> Runtime:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

        @staticmethod
        def using_held_publication_lock(_repository: object) -> nullcontext[None]:
            return nullcontext()

        @staticmethod
        def read_active() -> str:
            return generation_id

        @staticmethod
        def read_generation_route_snapshot(requested: str) -> SimpleNamespace:
            assert requested == generation_id
            return SimpleNamespace(platform_namespace={}, tenants=())

    class Transaction(UnrestoredRuntime):
        @staticmethod
        def read(path: StateRecordPath) -> SimpleNamespace:
            if path == StateRecordPath.tenant_desired(tenant_id):
                return SimpleNamespace(document=manifest)
            if path == StateRecordPath.tenant_observed(tenant_id):
                return SimpleNamespace(document=observed)
            raise AssertionError(f"unexpected state read: {path}")

    class Repository:
        @staticmethod
        def publication_transaction(*, blocking: bool) -> nullcontext[object]:
            assert blocking is True
            return nullcontext(Transaction())

    monkeypatch.setattr(entrypoints, "_open_caddy_control_runtime", Runtime)
    monkeypatch.setattr(
        entrypoints,
        "snapshot_tenant_routes",
        lambda _transaction: SimpleNamespace(platform_namespace={}, tenants=()),
    )

    assert entrypoints._selected_tenant_runtime_matches(
        Repository(),  # type: ignore[arg-type]
        tenant_id,
        "absent",
        generation_id,
        manifest,
        observed,
    )

    changed = dict(observed)
    changed["reconciledAt"] = "2026-09-02T13:00:00Z"
    assert not entrypoints._selected_tenant_runtime_matches(
        Repository(),  # type: ignore[arg-type]
        tenant_id,
        "absent",
        generation_id,
        manifest,
        changed,
    )


def test_selected_tenant_runtime_accepts_only_bound_reconcile_source_drift(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = "0191e2c4-8f7a-7c3b-8d1e-5f62047a2100"
    other_id = "0191e2c4-8f7a-7c3b-8d1e-5f62047a2101"
    generation_id = "0198d17f-6f4a-7000-8000-000000000001"
    manifest: dict[str, object] = {
        "metadata": {"id": tenant_id},
        "spec": {"desiredState": "active"},
    }
    selected_observed: dict[str, object] = {
        "observedState": "active",
        "runtimeGenerationId": generation_id,
    }
    durable_observed: dict[str, object] = {
        "observedState": "suspended",
        "runtimeGenerationId": None,
    }
    selected_target = TenantRouteInput(manifest, selected_observed, None)
    expected_target = TenantRouteInput(manifest, durable_observed, None)
    unrelated_manifest: dict[str, object] = {
        "metadata": {"id": other_id},
        "spec": {"desiredState": "suspended"},
    }
    unrelated_observed: dict[str, object] = {
        "observedState": "suspended",
        "runtimeGenerationId": None,
    }
    unrelated = TenantRouteInput(unrelated_manifest, unrelated_observed, None)
    selected = TenantRouteSnapshot({}, (selected_target, unrelated))
    expected = TenantRouteSnapshot({}, (expected_target, unrelated))

    class Runtime:
        def __enter__(self) -> Runtime:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

        @staticmethod
        def using_held_publication_lock(_repository: object) -> nullcontext[None]:
            return nullcontext()

        @staticmethod
        def read_active() -> str:
            return generation_id

        @staticmethod
        def read_generation_route_snapshot(requested: str) -> TenantRouteSnapshot:
            assert requested == generation_id
            return selected

    class Transaction(UnrestoredRuntime):
        @staticmethod
        def read(path: StateRecordPath) -> SimpleNamespace:
            if path == StateRecordPath.tenant_desired(tenant_id):
                return SimpleNamespace(document=manifest)
            if path == StateRecordPath.tenant_observed(tenant_id):
                return SimpleNamespace(document=durable_observed)
            raise AssertionError(f"unexpected state read: {path}")

    class Repository:
        @staticmethod
        def publication_transaction(*, blocking: bool) -> nullcontext[object]:
            assert blocking is True
            return nullcontext(Transaction())

    monkeypatch.setattr(entrypoints, "_open_caddy_control_runtime", Runtime)
    monkeypatch.setattr(
        entrypoints,
        "snapshot_tenant_routes",
        lambda _transaction, **_kwargs: expected,
    )

    assert not entrypoints._selected_tenant_runtime_matches(
        Repository(),  # type: ignore[arg-type]
        tenant_id,
        "both",
        generation_id,
        manifest,
        durable_observed,
    )
    assert entrypoints._selected_tenant_runtime_matches(
        Repository(),  # type: ignore[arg-type]
        tenant_id,
        "both",
        generation_id,
        manifest,
        durable_observed,
        True,
    )
    assert entrypoints._all_tenant_runtime_state_matches(
        Repository(),  # type: ignore[arg-type]
        tenant_id,
    )
    assert not entrypoints._all_tenant_runtime_state_matches(
        Repository(),  # type: ignore[arg-type]
        other_id,
    )

    changed_observed: dict[str, object] = {
        "observedState": "undeployed",
        "runtimeGenerationId": None,
    }
    changed_other = TenantRouteInput(unrelated.manifest, changed_observed, None)
    selected = TenantRouteSnapshot({}, (selected_target, changed_other))
    assert not entrypoints._all_tenant_runtime_state_matches(
        Repository(),  # type: ignore[arg-type]
        tenant_id,
    )
    assert not entrypoints._selected_tenant_runtime_matches(
        Repository(),  # type: ignore[arg-type]
        tenant_id,
        "both",
        generation_id,
        manifest,
        durable_observed,
        True,
    )


def test_all_tenant_release_validation_remeasures_untouched_tenants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    selected = SimpleNamespace(name="selected")
    untouched = SimpleNamespace(name="untouched")
    measured: list[str] = []

    class Repository:
        @staticmethod
        def publication_transaction(*, blocking: bool) -> nullcontext[object]:
            assert blocking is True
            return nullcontext(object())

    def release_matches(
        _repository: object,
        _transaction: object,
        tenant: SimpleNamespace,
    ) -> bool:
        measured.append(tenant.name)
        return tenant is not untouched

    monkeypatch.setattr(
        entrypoints,
        "snapshot_tenant_authority",
        lambda _transaction: SimpleNamespace(tenants=(selected, untouched)),
    )
    monkeypatch.setattr(entrypoints, "_tenant_release_namespace_ids", lambda: ())
    monkeypatch.setattr(entrypoints, "_snapshot_tenant_id", lambda tenant: tenant.name)
    monkeypatch.setattr(entrypoints, "_tenant_release_state_matches", release_matches)

    assert not entrypoints._all_tenant_release_state_matches(
        Repository(),  # type: ignore[arg-type]
    )
    assert measured == ["selected", "untouched"]


def test_release_validation_retains_archived_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = "0198d17f-6f4a-7000-8000-000000000001"
    manifest: dict[str, object] = {
        "metadata": {"id": tenant_id},
        "spec": {"desiredState": "archived"},
    }
    archived = SimpleNamespace(manifest=manifest)

    class Repository:
        @staticmethod
        def publication_transaction(*, blocking: bool) -> nullcontext[object]:
            assert blocking is True
            return nullcontext(object())

    monkeypatch.setattr(
        entrypoints,
        "snapshot_tenant_authority",
        lambda _transaction: SimpleNamespace(tenants=(archived,)),
    )
    monkeypatch.setattr(
        entrypoints,
        "_tenant_release_state_matches",
        lambda *_arguments: True,
    )
    monkeypatch.setattr(
        entrypoints,
        "_tenant_release_namespace_ids",
        lambda: (tenant_id,),
    )

    assert entrypoints._selected_tenant_release_matches(
        Repository(),  # type: ignore[arg-type]
        tenant_id,
        manifest,
    )
    assert entrypoints._all_tenant_release_state_matches(
        Repository(),  # type: ignore[arg-type]
    )


def test_all_tenant_release_validation_rejects_unknown_tenant_namespace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = "0198d17f-6f4a-7000-8000-000000000001"
    unknown_id = "0198d17f-6f4a-7000-8000-000000000002"
    sites = tmp_path / "sites"
    (sites / unknown_id).mkdir(parents=True)
    tenant = SimpleNamespace(manifest={"metadata": {"id": tenant_id}})

    class Repository:
        @staticmethod
        def publication_transaction(*, blocking: bool) -> nullcontext[object]:
            assert blocking is True
            return nullcontext(object())

    monkeypatch.setattr(entrypoints, "TENANT_RELEASE_ROOT", str(sites))
    monkeypatch.setattr(
        entrypoints,
        "snapshot_tenant_authority",
        lambda _transaction: SimpleNamespace(tenants=(tenant,)),
    )
    monkeypatch.setattr(
        entrypoints,
        "_tenant_release_state_matches",
        lambda *_arguments: True,
    )

    assert not entrypoints._all_tenant_release_state_matches(
        Repository(),  # type: ignore[arg-type]
    )


def test_all_tenant_release_validation_rejects_extra_known_tenant_entries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = "0198d17f-6f4a-7000-8000-000000000001"
    sites = tmp_path / "sites"
    (sites / tenant_id / "releases").mkdir(parents=True)
    (sites / tenant_id / "orphan").mkdir()
    tenant = SimpleNamespace(manifest={"metadata": {"id": tenant_id}})

    class Repository:
        @staticmethod
        def publication_transaction(*, blocking: bool) -> nullcontext[object]:
            assert blocking is True
            return nullcontext(object())

    monkeypatch.setattr(entrypoints, "TENANT_RELEASE_ROOT", str(sites))
    monkeypatch.setattr(
        entrypoints,
        "snapshot_tenant_authority",
        lambda _transaction: SimpleNamespace(tenants=(tenant,)),
    )
    monkeypatch.setattr(
        entrypoints,
        "_tenant_release_state_matches",
        lambda *_arguments: True,
    )

    assert not entrypoints._all_tenant_release_state_matches(
        Repository(),  # type: ignore[arg-type]
    )


def test_release_namespace_accepts_one_exact_quiescent_staging_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = "0198d17f-6f4a-7000-8000-000000000001"
    sites = tmp_path / "sites"
    (sites / tenant_id / "releases").mkdir(parents=True)
    staging = sites / ".staging"
    staging.mkdir(mode=0o700)

    monkeypatch.setattr(entrypoints, "TENANT_RELEASE_ROOT", str(sites))
    monkeypatch.setattr(entrypoints, "_RELEASE_STAGING_OWNER", staging.stat().st_uid)
    monkeypatch.setattr(entrypoints, "_RELEASE_STAGING_GROUP", staging.stat().st_gid)

    assert entrypoints._tenant_release_namespace_ids() == (tenant_id,)


@pytest.mark.parametrize("drift", ["absent", "mode", "content", "symlink"])
def test_release_namespace_rejects_unsafe_reserved_staging_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    drift: str,
) -> None:
    sites = tmp_path / "sites"
    sites.mkdir()
    staging = sites / ".staging"
    if drift == "absent":
        pass
    elif drift == "symlink":
        staging.symlink_to(tmp_path / "missing", target_is_directory=True)
    else:
        staging.mkdir(mode=0o700)
        if drift == "mode":
            staging.chmod(0o755)
        else:
            (staging / "partial-release").mkdir()

    monkeypatch.setattr(entrypoints, "TENANT_RELEASE_ROOT", str(sites))
    if drift not in {"absent", "symlink"}:
        monkeypatch.setattr(entrypoints, "_RELEASE_STAGING_OWNER", staging.stat().st_uid)
        monkeypatch.setattr(entrypoints, "_RELEASE_STAGING_GROUP", staging.stat().st_gid)

    with pytest.raises(ReleaseTreeError, match="release staging root"):
        entrypoints._tenant_release_namespace_ids()


def test_release_namespace_rejects_an_absent_publication_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(entrypoints, "TENANT_RELEASE_ROOT", str(tmp_path / "missing"))

    with pytest.raises(ReleaseTreeError, match="tenant release root is absent"):
        entrypoints._tenant_release_namespace_ids()


def test_deleted_tenant_publication_requires_the_complete_namespace_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = "0198d17f-6f4a-7000-8000-000000000001"
    sites = tmp_path / "sites"
    sites.mkdir()
    transactions: list[bool] = []

    class Repository:
        @staticmethod
        def publication_transaction(*, blocking: bool) -> nullcontext[None]:
            transactions.append(blocking)
            return nullcontext()

    repository = Repository()
    tenant_root = sites / tenant_id
    monkeypatch.setattr(entrypoints, "TENANT_RELEASE_ROOT", str(sites))

    assert entrypoints._deleted_tenant_publication_absent(
        repository,  # type: ignore[arg-type]
        tenant_id,
    )
    tenant_root.mkdir()
    assert not entrypoints._deleted_tenant_publication_absent(
        repository,  # type: ignore[arg-type]
        tenant_id,
    )
    tenant_root.rmdir()
    tenant_root.symlink_to(tmp_path / "missing-target", target_is_directory=True)
    assert not entrypoints._deleted_tenant_publication_absent(
        repository,  # type: ignore[arg-type]
        tenant_id,
    )
    assert transactions == [True, True, True]


def test_caddy_pre_start_gate_uses_the_control_lock_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    generation_id = "0198d17f-6f4a-7000-8000-000000000001"
    invocation_id = "a" * 32
    prepared: list[tuple[object, str]] = []

    class Manifest:
        @staticmethod
        def to_bytes() -> bytes:
            return b"manifest"

    class Generation:
        manifest = Manifest()

        def __enter__(self) -> Generation:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

    class Runtime:
        def __enter__(self) -> Runtime:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

        def locked(self) -> nullcontext[None]:
            return nullcontext()

        @staticmethod
        def open_active_verified() -> SimpleNamespace:
            return SimpleNamespace(generation_id=generation_id, generation=Generation())

    class Startup:
        def __enter__(self) -> Startup:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

        @staticmethod
        def reconcile_temporaries() -> int:
            return 0

        @staticmethod
        def read() -> None:
            return None

        @staticmethod
        def prepare_start(*, active: object, invocation_id: str) -> None:
            prepared.append((active, invocation_id))

    class StartupType:
        @staticmethod
        def open(_path: Path, *, expected_owner: int) -> Startup:
            assert expected_owner == 0
            return Startup()

    monkeypatch.setattr(entrypoints, "_open_caddy_control_runtime", Runtime)
    monkeypatch.setattr(entrypoints, "CaddyStartupStore", StartupType)
    monkeypatch.setattr(entrypoints, "_systemd_invocation_id", lambda: invocation_id)
    monkeypatch.setattr(
        entrypoints,
        "_open_systemd_caddy_runtime",
        lambda: pytest.fail("ExecStartPre must not require systemd's OpenFile descriptor"),
    )

    assert entrypoints.caddy_start_gate_main([]) == 0
    assert prepared == [(start_target(generation_id, b"manifest"), invocation_id)]


def test_caddy_post_start_verifier_uses_the_control_lock_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    generation_id = "0198d17f-6f4a-7000-8000-000000000001"
    invocation_id = "b" * 32
    intent = CaddyStartIntent(
        CaddyStartMode.ORDINARY,
        CaddyStartPhase.ORDINARY_STARTING,
        start_target(generation_id, b"manifest"),
        candidate_invocations=(invocation_id,),
        invocation_id=invocation_id,
    )
    events: list[object] = []

    class Manifest:
        @staticmethod
        def to_bytes() -> bytes:
            return b"manifest"

    class Generation:
        manifest = Manifest()

        def __enter__(self) -> Generation:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

    generation = Generation()

    class Runtime:
        def __enter__(self) -> Runtime:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

        def locked(self) -> nullcontext[None]:
            return nullcontext()

        @staticmethod
        def open_active_verified() -> SimpleNamespace:
            return SimpleNamespace(generation_id=generation_id, generation=generation)

    class Startup:
        def __enter__(self) -> Startup:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

        @staticmethod
        def reconcile_temporaries() -> int:
            return 0

        @staticmethod
        def require_matching_success(*, active: object, invocation_id: str) -> object:
            events.append((active, invocation_id))
            return intent

        @staticmethod
        def commit_success(committed: object) -> None:
            events.append(committed)

    class StartupType:
        @staticmethod
        def open(_path: Path, *, expected_owner: int) -> Startup:
            assert expected_owner == 0
            return Startup()

    monkeypatch.setattr(entrypoints, "_open_caddy_control_runtime", Runtime)
    monkeypatch.setattr(entrypoints, "CaddyStartupStore", StartupType)
    monkeypatch.setattr(entrypoints, "_systemd_invocation_id", lambda: invocation_id)
    monkeypatch.setattr(entrypoints, "verify_starting_caddy", events.append)
    monkeypatch.setattr(
        entrypoints,
        "_open_systemd_caddy_runtime",
        lambda: pytest.fail("ExecStartPost must not require systemd's OpenFile descriptor"),
    )

    assert entrypoints.caddy_start_verifier_main([]) == 0
    assert events == [
        (start_target(generation_id, b"manifest"), invocation_id),
        generation,
        intent,
    ]


@pytest.mark.parametrize("wrong_pin", [False, True])
def test_caddy_recovery_checks_pin_before_selecting_and_queuing_restart(
    monkeypatch: pytest.MonkeyPatch,
    wrong_pin: bool,
) -> None:
    order: list[str] = []
    candidate = start_target("0198d17f-6f4a-7000-8000-000000000001", b"candidate")
    previous = start_target("0198d17f-6f4a-7000-8000-000000000002", b"previous")
    invocations = tuple(f"{value:032x}" for value in range(3))
    intent = CaddyStartIntent(
        mode=CaddyStartMode.TRANSACTIONAL,
        phase=CaddyStartPhase.CANDIDATE_STARTING,
        candidate=candidate,
        previous=previous,
        candidate_invocations=invocations,
        invocation_id=invocations[-1],
    )

    class Runtime:
        def __enter__(self) -> Runtime:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

        def locked(self) -> nullcontext[None]:
            return nullcontext()

        def open_verified_generation(self, generation_id: str) -> nullcontext[SimpleNamespace]:
            assert generation_id == previous.generation_id
            manifest = SimpleNamespace(
                generation_id=generation_id,
                to_bytes=lambda: b"changed" if wrong_pin else b"previous",
            )
            return nullcontext(SimpleNamespace(manifest=manifest))

        def select_active(self, generation_id: str) -> None:
            assert generation_id == previous.generation_id
            order.append("select")

    class Startup:
        def __enter__(self) -> Startup:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

        def reconcile_temporaries(self) -> int:
            return 0

        def require_rollback_target(self) -> CaddyStartIntent:
            return intent

        def mark_rollback_restart_required(
            self,
            expected: CaddyStartIntent,
        ) -> CaddyStartIntent:
            assert expected == intent
            assert order == ["select"]
            order.append("commit")
            return replace(
                intent,
                phase=CaddyStartPhase.ROLLBACK_RESTART_REQUIRED,
                invocation_id=None,
            )

    class StartupType:
        @staticmethod
        def open(_path: Path, *, expected_owner: int) -> Startup:
            assert expected_owner == 0
            return Startup()

    def run(command: list[str], **_arguments: object) -> SimpleNamespace:
        order.append("reset" if "reset-failed" in command else "start")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(entrypoints, "_open_systemd_caddy_runtime", Runtime)
    monkeypatch.setattr(entrypoints, "CaddyStartupStore", StartupType)
    monkeypatch.setattr(subprocess, "run", run)

    assert entrypoints.caddy_start_recovery_main([]) == int(wrong_pin)
    assert order == ([] if wrong_pin else ["select", "commit", "reset", "start"])


def test_caddy_recovery_releases_an_exhausted_ordinary_retry_cycle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cleared: list[bool] = []

    class Runtime:
        def __enter__(self) -> Runtime:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

        def locked(self) -> nullcontext[None]:
            return nullcontext()

    class Startup:
        def __enter__(self) -> Startup:
            return self

        def __exit__(self, *_exception: object) -> None:
            pass

        def reconcile_temporaries(self) -> int:
            return 0

        def require_rollback_target(self) -> None:
            return None

        def clear_exhausted_ordinary_start(self) -> bool:
            cleared.append(True)
            return True

    class StartupType:
        @staticmethod
        def open(_path: Path, *, expected_owner: int) -> Startup:
            assert expected_owner == 0
            return Startup()

    monkeypatch.setattr(entrypoints, "_open_systemd_caddy_runtime", Runtime)
    monkeypatch.setattr(entrypoints, "CaddyStartupStore", StartupType)

    assert entrypoints.caddy_start_recovery_main([]) == 0
    assert cleared == [True]
