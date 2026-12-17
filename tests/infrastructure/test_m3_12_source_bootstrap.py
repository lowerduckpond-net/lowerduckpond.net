"""Source delivery and the installed preflight before Caddy/Restic effects."""

from __future__ import annotations

import io
import json
import os
import ssl
import sys
from collections.abc import Callable
from dataclasses import replace
from hashlib import sha256
from itertools import count
from pathlib import Path
from types import SimpleNamespace

import pytest
from lowerduckpond_static_contracts import canonical_json_bytes
from lowerduckpond_static_host_agent import (
    caddy_runtime,
    droplet_enrollment,
    entrypoints,
    installed_routing,
    source_bootstrap,
    successor_rollback,
)
from lowerduckpond_static_host_agent.backup_identity import (
    GENESIS_PATH,
    LINEAGE_PATH,
    LINEAGE_SCHEMA,
    RepositoryIdentity,
    framed_digest,
)
from lowerduckpond_static_host_agent.caddy_admin import verify_running_caddy
from lowerduckpond_static_host_agent.caddy_generation import (
    CADDY_CONFIGURATION_NAME,
    CADDY_ENVIRONMENT_NAME,
    CADDY_GENERATION_ROOT_MODE,
    CaddyBinarySource,
    CaddyGenerationPayload,
    CaddyGenerationStore,
    PinnedCaddyGeneration,
    caddy_route_state_digest,
)
from lowerduckpond_static_host_agent.caddy_routes import (
    build_platform_only_caddy_routes,
    configured_origin_pull_policy,
)
from lowerduckpond_static_host_agent.caddy_runtime import (
    CADDY_PUBLICATION_LOCK_MODE,
    CaddyRuntime,
    PreparedCaddyExecution,
)
from lowerduckpond_static_host_agent.caddy_startup import CaddyStartupStore, start_target
from lowerduckpond_static_host_agent.disposable_routes import (
    PAIRED_ROUTING_FORMAT,
    project_native_routes,
)
from lowerduckpond_static_host_agent.host_restore_journal import HostRestoreError

from infrastructure.test_m3_12_contracts import _pin_droplet_attempt
from infrastructure.test_m3_12_contracts import droplet_attempt as droplet_attempt  # noqa: PLC0414
from infrastructure.test_m3_12_disposable_routing import _native_firewall
from infrastructure.test_m3_12_droplet_journey import fixture as fixture  # noqa: PLC0414
from infrastructure.test_m3_12_droplet_journey import proof
from infrastructure.test_m3_12_droplet_journey import records as records  # noqa: PLC0414
from scripts import m3_11_production_lease as lease
from scripts import m3_12_droplet as droplet
from scripts import m3_12_droplet_action as action
from scripts import m3_12_droplet_ingress as ingress
from scripts import m3_12_droplet_observe
from scripts.m3_12_contracts import Document, ValidationError, digest, encode
from scripts.m3_12_diagnostic_store import Attempt
from scripts.m3_12_droplet_scope import ReviewedJourney
from scripts.m3_12_successor import stage_configuration


@pytest.fixture
def handoff(
    fixture: tuple[Attempt, Document, ReviewedJourney],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Document, Path, Path]:
    _, scope, review = fixture
    source = scope["resources"]["hosts"]["source"]
    enrollment = source["enrollment"]
    authority = tmp_path / "m3-12" / droplet_enrollment.PUBLICATION_VIEW
    caddy = tmp_path / "caddy"
    caddy.mkdir(mode=0o750)
    caddy.chmod(0o750)
    for module in (source_bootstrap, installed_routing):
        monkeypatch.setattr(module, "AUTHORITY", authority)
        monkeypatch.setattr(module, "CADDY_ROOT", caddy)
    monkeypatch.setattr(droplet_enrollment, "DOCKER_MARKER", tmp_path / "absent-fixture-marker")
    monkeypatch.setattr(
        droplet_enrollment,
        "host_identity",
        lambda _owner: {
            label: enrollment[label]
            for label in ("hostKeySha256", "machineSha256", "systemUuidSha256")
        },
    )
    monkeypatch.setattr(source_bootstrap, "boot_sha256", lambda _owner: proof("source boot"))
    monkeypatch.setattr(source_bootstrap, "predecessor_digest", lambda: scope["predecessorSha256"])
    monkeypatch.setattr(source_bootstrap, "publication_state", lambda _owner: "dark")
    monkeypatch.setattr(
        source_bootstrap,
        "metadata_identity",
        lambda: (source["target"]["droplet"]["dropletId"], enrollment["ipv4"]),
    )
    monkeypatch.setattr(
        source_bootstrap.grp, "getgrnam", lambda _name: SimpleNamespace(gr_gid=os.getgid())
    )

    def observe(*command: str) -> str:
        if command[0] == "/usr/sbin/nft":
            assert command[-1] == "lowerduckpond_restore"
            return json.dumps(_native_firewall())
        assert command == (
            "/usr/bin/systemctl",
            "show",
            "--property=ActiveState",
            "--property=UnitFileState",
            "caddy.service",
        )
        return "ActiveState=inactive\nUnitFileState=masked-runtime"

    monkeypatch.setattr(source_bootstrap, "_command", observe)
    bundle = {
        "format": source_bootstrap.FORMAT,
        "artifactSha256": scope["candidate"]["hostAgentSha256"],
        "bootSha256": proof("source boot"),
        "predecessorSha256": scope["predecessorSha256"],
        "repository": "s3:https://abc7.digitaloceanspaces.com/source-restic/runs/example",
        "backupRegion": "abc7",
        "archiveBucket": "source-archive",
        "archiveRegion": "abc7",
        "routing": {
            "format": "lowerduckpond-m3-12-disposable-routing-v1",
            "allocationSha256": digest(scope),
            "runId": scope["runId"],
            "invocationId": scope["invocationId"],
            "sourceTargetSha256": digest(source["target"]),
            "restoreTargetSha256": digest(scope["resources"]["hosts"]["restore"]["target"]),
            "platform": "source.platform.example",
            "tenantScope": "source.tenant.example",
            "tenants": [],
        },
        "enrollment": {
            droplet_enrollment.TARGET: source["target"],
            droplet_enrollment.ENROLLMENT: enrollment,
            droplet_enrollment.EXCLUSIONS: json.loads(review.production_exclusions)["hosts"],
        },
    }
    return bundle, authority, caddy


def _paired_source_lineage(
    document: Document, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    routing = document["routing"]
    del routing["tenants"]
    routing.update(format=PAIRED_ROUTING_FORMAT, tenantSlugs=["paired-first", "paired-second"])
    state = tmp_path / "static"
    state.mkdir(mode=0o700)
    repository = RepositoryIdentity("a" * 64, "source-node", document["repository"])
    lineage = canonical_json_bytes(
        {
            "schema": LINEAGE_SCHEMA,
            "lineageId": document["routing"]["runId"],
            "repository": repository.document(),
            "repositoryBinding": repository.binding(),
            "namespaceDigest": framed_digest("lowerduckpond-platform-state-v1", b"fixture"),
            "initializedAt": "2026-12-15T00:00:00Z",
            "initialEntryCount": 0,
            "initialTerminalEntryDigest": None,
        }
    )
    for name in (GENESIS_PATH, LINEAGE_PATH):
        path = state.joinpath(*name)
        path.parent.mkdir(mode=0o700)
        path.write_bytes(lineage)
        path.chmod(0o600)
    monkeypatch.setattr(source_bootstrap, "STATE", state)


def test_paired_source_refuses_other_repository_before_pinning_handoff(
    handoff: tuple[Document, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    document, authority, caddy = handoff
    owner = os.geteuid()
    _paired_source_lineage(document, tmp_path, monkeypatch)
    artifact = document["artifactSha256"]
    with pytest.raises(ValidationError, match="droplet-source-repository-lineage-changed"):
        source_bootstrap.receive(
            encode(
                {**document, "repository": document["repository"].replace("source-restic", "other")}
            ),
            artifact,
            owner=owner,
        )
    assert not authority.exists()
    assert not (caddy / installed_routing.PROJECTION).exists()
    assert source_bootstrap.receive(encode(document), artifact, owner=owner) == digest(document)


def test_paired_rollback_selects_and_starts_exact_native_then_projected_caddy(  # noqa: PLR0915 - one physical round trip and its refusal boundaries
    handoff: tuple[Document, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    document, authority, caddy = handoff
    owner, group = os.geteuid(), os.getegid()
    _paired_source_lineage(document, tmp_path, monkeypatch)
    routing = source_bootstrap.DisposableRoutes.from_bytes(encode(document["routing"]))
    prior, successor = (
        "00000000-0000-7000-8000-000000000001",
        "00000000-0000-7000-8000-000000000002",
    )
    native = build_platform_only_caddy_routes(
        origin_pull_ca_der=(b"original fixture CA",), origin_pull_required=True
    )
    replacement = project_native_routes(
        build_platform_only_caddy_routes(
            origin_pull_ca_der=(b"replacement fixture CA",), origin_pull_required=True
        ),
        routing,
    )
    binary = tmp_path / "caddy-bin"
    binary.write_bytes(Path("/usr/bin/true").read_bytes())
    binary.chmod(0o755)
    binary_source = CaddyBinarySource(binary, owner, group)
    binary_digest = sha256(binary.read_bytes()).hexdigest()
    generations = caddy / "generations"
    generations.mkdir(mode=CADDY_GENERATION_ROOT_MODE)
    generations.chmod(CADDY_GENERATION_ROOT_MODE)
    targets = {}
    with CaddyGenerationStore.open(
        generations, expected_owner=owner, expected_group=group
    ) as store:
        for identity, routes in ((prior, native), (successor, replacement)):
            manifest = store.publish(
                identity,
                CaddyGenerationPayload(
                    binary_source,
                    f"CLOUDFLARE_API_TOKEN=fixture-{identity}\n".encode(),
                    routes.configuration,
                    routes.route_metadata,
                ),
            )
            targets[identity] = start_target(identity, manifest.to_bytes())

    def retain(path: Path, payload: bytes, mode: int = 0o600) -> None:
        path.write_bytes(payload)
        path.chmod(mode)

    def relocate_generation(source: Path, destination: Path) -> None:
        mode = source.stat().st_mode & 0o777
        source.chmod(mode | 0o200)
        source.rename(destination)
        destination.chmod(mode)

    authority.parent.mkdir(mode=0o700)
    pin_raw = encode({"generation": prior, "manifestSha256": targets[prior].manifest_sha256})
    retain(authority.parent.joinpath(*successor_rollback.PREDECESSOR), pin_raw)
    source_bootstrap.receive(encode(document), document["artifactSha256"], owner=owner)
    state = source_bootstrap.STATE
    for name in (
        "locks",
        "platform",
        "tenants",
        "intents",
        "audit",
        "authorization",
        "authorization/jobs",
        "authorization/results",
        "authorization/correlations",
    ):
        (state / name).mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = state / "locks/publication.lock"
    retain(lock, b"")
    retain(state / "locks/tenant-state.lock", b"")
    launch = state.joinpath(*successor_rollback.LAUNCH)
    intent = authority.joinpath(*successor_rollback.INTENT)
    retain(launch, b"fixture original launch")
    retain(intent, b"fixture original intent")
    retain(authority.joinpath(*successor_rollback.PREDECESSOR), pin_raw)
    config = tmp_path / "configuration"
    config.mkdir(mode=0o700)
    gate = config / "publication.json"
    retain(
        gate,
        encode({"format": successor_rollback.GATE_FORMAT, "static_publication_enabled": True}),
        0o400,
    )
    startup_root = caddy / "intents"
    startup_root.mkdir(mode=0o700)

    def runtime(projection: source_bootstrap.DisposableRoutes = routing) -> CaddyRuntime:
        return CaddyRuntime.open(
            caddy,
            lock,
            expected_owner=owner,
            expected_group=group,
            validation_uid=owner,
            validation_gid=group,
            expected_binary_sha256=binary_digest,
            candidate_validator=lambda *_: None,
            disposable=projection,
        )

    started = []
    invocations = count()
    live_configuration = encode(replacement.configuration)

    def verify_loaded(generation: PinnedCaddyGeneration) -> None:
        verify_running_caddy(
            generation,
            main_pid_source=lambda: "42",
            executable_digest_source=lambda _: binary_digest,
            configuration_source=lambda: live_configuration,
        )

    class ExecReplaced(BaseException):
        """End the fixture launcher where execve would replace the process."""

    execute = PreparedCaddyExecution.execute

    def capture_exec(
        self: PreparedCaddyExecution, *, inherited_environment: dict[str, str]
    ) -> None:
        def execve(binary_fd: int, argv: list[str], environment: dict[str, str]) -> None:
            nonlocal live_configuration
            assert sha256(os.pread(binary_fd, 262144, 0)).hexdigest() == binary_digest
            descriptor = int(argv[-1].rsplit("/", 1)[-1])
            assert os.get_inheritable(descriptor)
            assert environment["CLOUDFLARE_API_TOKEN"] == f"fixture-{self.generation_id}"
            live_configuration = os.pread(descriptor, 262144, 0)
            started.append(start_target(self.generation_id, self.manifest.to_bytes()))
            raise ExecReplaced

        execute(self, inherited_environment=inherited_environment, execve=execve)

    observation = source_bootstrap._command
    loopback = {"allowed": True}

    def guest_readback(*args: str) -> str:
        if args[:2] == ("/usr/bin/systemctl", "show") and "IPAddressDeny" in args:
            return (
                "IPAddressDeny=0.0.0.0/0 ::/0\nIPAddressAllow=127.0.0.0/8 ::1/128\n"
                if loopback["allowed"]
                else "IPAddressDeny=\nIPAddressAllow=\n"
            )
        return observation(*args)

    decision = {
        "action": "restore-platform-only",
        "precedingGenerationSha256": targets[prior].manifest_sha256,
        "retainedLaunchSha256": sha256(launch.read_bytes()).hexdigest(),
        "retainedIntentSha256": sha256(intent.read_bytes()).hexdigest(),
    }
    launch_receipt = {
        "launchRecordSha256": decision["retainedLaunchSha256"],
        "intentSha256": decision["retainedIntentSha256"],
        "binding": {
            "targetSha256": routing.source_target,
            "targetKind": "disposable-droplet",
            "runId": routing.run_id,
            "purpose": document["enrollment"][droplet_enrollment.TARGET]["purpose"],
        },
    }
    monkeypatch.setattr(source_bootstrap, "_command", guest_readback)
    monkeypatch.setattr(source_bootstrap, "verify_launch", lambda *_args, **_kw: launch_receipt)
    monkeypatch.setattr(entrypoints, "_CADDY_RUNTIME_ROOT", caddy)
    monkeypatch.setattr(entrypoints, "_CADDY_INTENT_ROOT", startup_root)
    monkeypatch.setattr(entrypoints, "installed_projection", lambda: routing)
    monkeypatch.setattr(
        entrypoints,
        "source_rollback_pin",
        lambda policy, root: installed_routing.source_rollback_pin(
            policy, root, owner=owner, group=group
        ),
    )
    monkeypatch.setattr(
        entrypoints,
        "require_caddy_routing",
        lambda policy: installed_routing.require_role(policy, "source", owner=owner),
    )
    root_start = source_bootstrap.require_paired_caddy_rollback_start
    monkeypatch.setattr(
        source_bootstrap,
        "require_paired_caddy_rollback_start",
        lambda policy, pin: root_start(policy, pin, owner=owner),
    )
    monkeypatch.setattr(entrypoints, "_open_caddy_control_runtime", runtime)
    monkeypatch.setattr(entrypoints, "_open_systemd_caddy_runtime", runtime)
    monkeypatch.setattr(
        entrypoints,
        "CaddyStartupStore",
        SimpleNamespace(
            open=lambda path, **_kw: CaddyStartupStore.open(path, expected_owner=owner)
        ),
    )
    monkeypatch.setattr(entrypoints, "verify_starting_caddy", verify_loaded)
    monkeypatch.setattr(successor_rollback, "verify_running_caddy", verify_loaded)
    monkeypatch.setattr(PreparedCaddyExecution, "execute", capture_exec)

    def restart() -> None:
        monkeypatch.setenv("INVOCATION_ID", f"{next(invocations):032x}")
        if (caddy / "active").read_text().strip() == prior:
            loopback["allowed"] = False
            assert entrypoints.caddy_start_gate_main([]) == 1
            loopback["allowed"] = True
            with monkeypatch.context() as changed:
                changed.setattr(source_bootstrap, "publication_state", lambda _owner: "enabled")
                assert entrypoints.caddy_start_gate_main([]) == 1
        assert entrypoints.caddy_start_gate_main([]) == 0
        with pytest.raises(ExecReplaced):
            entrypoints.caddy_launcher_main([])
        assert entrypoints.caddy_start_verifier_main([]) == 0

    historical = source_bootstrap.require_paired_caddy_predecessor(routing, owner=owner)
    with (
        runtime() as control,
        CaddyStartupStore.open(startup_root, expected_owner=owner) as startup,
    ):
        with control.locked():
            control.select_active(successor)
            active = caddy / "active"
            original_inode = active.stat().st_ino
            with pytest.raises(caddy_runtime.CaddyRouteBindingMismatchError):
                control.select_active(prior)
            with pytest.raises(caddy_runtime.CaddyRuntimeError, match="manifest differs"):
                wrong = replace(
                    historical.target, manifest_sha256=proof("wrong historical manifest")
                )
                control.select_active(prior, historical=replace(historical, target=wrong))
            with pytest.raises(caddy_runtime.CaddyRuntimeError, match="projection differs"):
                control.select_active(
                    prior,
                    historical=replace(historical, routing_sha256=proof("foreign projection")),
                )
            assert active.stat().st_ino == original_inode
        engine = successor_rollback.PhysicalRollback(
            state,
            authority,
            gate,
            control,
            require_lease=lambda: None,
            restart=restart,
            startup=startup,
            historical=historical,
            owner=owner,
        )
        monkeypatch.setattr(
            source_bootstrap,
            "publication_state",
            lambda _owner: "enabled" if engine.gate() else "dark",
        )
        assert engine.reconcile(decision)["desired"]["generation"] == prior
        assert not engine.gate()
        resume = {**decision, "action": "reactivate-same-policy"}
        original_inode = active.stat().st_ino
        relocate_generation(generations / successor, tmp_path / "retained-successor")
        with CaddyGenerationStore.open(
            generations, expected_owner=owner, expected_group=group
        ) as store:
            store.publish(
                successor,
                CaddyGenerationPayload(
                    binary_source,
                    b"CLOUDFLARE_API_TOKEN=fixture-wrong-policy\n",
                    native.configuration,
                    native.route_metadata,
                ),
            )
        with pytest.raises(caddy_runtime.CaddyRouteBindingMismatchError):
            engine.reconcile(resume)
        assert active.stat().st_ino == original_inode
        assert not authority.joinpath("physical-" + digest(resume) + ".json").exists()
        relocate_generation(generations / successor, tmp_path / "wrong-successor")
        relocate_generation(tmp_path / "retained-successor", generations / successor)
        assert engine.reconcile(resume)["desired"]["generation"] == successor
        assert engine.reconcile(resume)["desired"]["generation"] == successor
        assert engine.gate()
        assert startup.inventory_is_empty()

    assert started == [targets[prior], targets[successor]]
    assert not authority.joinpath(*successor_rollback.FENCE).exists()
    assert sha256(launch.read_bytes()).hexdigest() == decision["retainedLaunchSha256"]
    assert sha256(intent.read_bytes()).hexdigest() == decision["retainedIntentSha256"]


def test_source_delivery_pins_then_checks_effective_site_inputs(
    handoff: tuple[Document, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    document, authority, caddy = handoff
    artifact, owner = document["artifactSha256"], os.geteuid()
    raw = encode(document)
    assert source_bootstrap.receive(raw, artifact, owner=owner) == digest(document)
    assert source_bootstrap.receive(raw, artifact, owner=owner) == digest(document)
    routing = installed_routing.installed_projection(owner=owner)
    assert routing is not None
    installed_routing.require_role(routing, "source", owner=owner)
    source_bootstrap.require_source_projection(routing, owner=owner)
    configuration = project_native_routes(
        build_platform_only_caddy_routes(
            origin_pull_ca_der=(b"fixture public CA",), origin_pull_required=True
        ),
        routing,
    ).configuration
    assert set(configuration["apps"]["tls"]["automation"]["policies"][0]["subjects"]) == {
        "*.source.platform.example",
        "*.source.tenant.example",
        "source.platform.example",
        "source.tenant.example",
    }
    request = {key: document[key] for key in source_bootstrap.INPUTS}
    source_bootstrap.verify(request, artifact, owner=owner)
    for wrong in (
        {"repository": "s3:https://abc7.digitaloceanspaces.com/wrong/runs/example"},
        {"archiveBucket": "wrong-archive"},
    ):
        with pytest.raises(ValidationError, match="droplet-source-site-inputs-changed"):
            source_bootstrap.verify({**request, **wrong}, artifact, owner=owner)
    monkeypatch.setattr(source_bootstrap, "_command", lambda *_args: "{}")
    with pytest.raises(ValidationError, match="droplet-source-ingress-open"):
        source_bootstrap.verify(request, artifact, owner=owner)
    assert (authority / installed_routing.SOURCE_BOOTSTRAP).read_bytes() == raw
    assert (caddy / installed_routing.PROJECTION).stat().st_mode & 0o777 == 0o440  # noqa: PLR2004 - Caddy view


@pytest.mark.parametrize("invalid", ["boot", "role", "open-ingress", "active-caddy", "production"])
def test_source_delivery_refuses_before_creating_local_authority(
    handoff: tuple[Document, Path, Path], monkeypatch: pytest.MonkeyPatch, invalid: str
) -> None:
    document, authority, caddy = handoff
    if invalid == "boot":
        document["bootSha256"] = proof("prior boot")
    elif invalid == "role":
        document["routing"]["sourceTargetSha256"] = proof("foreign source")
    elif invalid == "open-ingress":
        monkeypatch.setattr(source_bootstrap, "_command", lambda *_args: "{}")
    elif invalid == "active-caddy":
        original = source_bootstrap._command
        monkeypatch.setattr(
            source_bootstrap,
            "_command",
            lambda *args: "active" if args[0] == "/usr/bin/systemctl" else original(*args),
        )
    else:
        (authority.parent).mkdir(mode=0o700)
        (authority.parent / "transaction.json").touch(mode=0o600)
    with pytest.raises(ValidationError):
        source_bootstrap.receive(encode(document), document["artifactSha256"], owner=os.geteuid())
    assert not authority.exists()
    assert not (caddy / installed_routing.PROJECTION).exists()


def test_pending_delivery_cannot_start_caddy_with_canonical_subjects(
    handoff: tuple[Document, Path, Path],
) -> None:
    document, authority, _ = handoff
    authority.mkdir(mode=0o700, parents=True)
    original = authority / installed_routing.SOURCE_BOOTSTRAP
    original.write_bytes(encode(document))
    original.chmod(0o600)
    with pytest.raises(HostRestoreError, match="restore_disposable_routing_role_missing"):
        installed_routing.require_caddy_routing(None)


def _launch_under_source_action(
    artifact: str,
    admission: Document,
    authority: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    owner = os.geteuid()
    document = json.loads((authority / installed_routing.SOURCE_BOOTSTRAP).read_bytes())
    with lease.controller(droplet.LEASE, owner=owner, drain=lambda: None) as token:
        record = droplet.LEASE.parent.joinpath(*action._lease_record(token))
        record.write_bytes(encode({"handoffSha256": digest(document)}))
        record.chmod(0o600)
        for phase in ("dark-staging", "dark-repeat"):
            payload = encode(stage_configuration(phase, artifact))
            monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(payload)))
            with lease.action(droplet.LEASE, owner=owner, token=token):
                assert action.dispatch(artifact, "gate", [token], owner=owner) == 0
            assert capfd.readouterr().out == "dark-staging\n"

    previous = token
    reviewed = {
        "format": action.RESUME_FORMAT,
        "artifactSha256": artifact,
        "bootSha256": document["bootSha256"],
        "darkPairSha256": proof("original paired recaps"),
        "handoffSha256": digest(document),
        "previousLeaseSha256": sha256(previous.encode()).hexdigest(),
        "sourceTargetSha256": digest(admission["target"]),
    }
    approval = authority / f"source-resume-{digest(reviewed)}.json"
    approval.write_bytes(encode(reviewed))
    approval.chmod(0o600)
    monkeypatch.setattr(action, "drain_unit", lambda *_args: None)
    monkeypatch.setattr(source_bootstrap, "selected_artifact", lambda _owner: artifact)
    monkeypatch.setattr(source_bootstrap, "require_dark_health", lambda: None)
    with action.resumed_owner(artifact, digest(reviewed), owner=owner) as token:
        assert token != previous
        _pin_droplet_attempt(authority, admission, token)
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(encode(admission))))
        with pytest.raises(ValueError, match="controller was superseded"):
            action.dispatch(artifact, "launch", [previous], owner=owner)
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(encode(admission))))
        with pytest.raises(ValidationError, match="droplet-source-launch-artifact-changed"):
            action.dispatch(proof("different launch package"), "launch", [token], owner=owner)
        assert not source_bootstrap.LAUNCH.exists()
        for _ in range(2):
            monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(encode(admission))))
            assert action.dispatch(artifact, "launch", [token], owner=owner) == 0
            result = capfd.readouterr().out.encode()
            assert result == (authority / "launch-receipt.json").read_bytes()
        payload = encode(stage_configuration("enabled-convergence", artifact))
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(payload)))
        with lease.action(droplet.LEASE, owner=owner, token=token):
            assert action.dispatch(artifact, "gate", [token], owner=owner) == 0
        assert capfd.readouterr().out == "enabled-convergence\n"


def test_enabled_site_handoff_requires_the_original_verified_launch(  # noqa: PLR0915 - shared admitted host and edge assertions
    handoff: tuple[Document, Path, Path],
    droplet_attempt: tuple[Document, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    document, _, caddy = handoff
    admission, state, authority = droplet_attempt
    owner = os.geteuid()
    artifact = admission["candidate"]["hostAgentSha256"]
    document["artifactSha256"] = artifact
    document["routing"].update(
        runId=admission["binding"]["runId"], sourceTargetSha256=digest(admission["target"])
    )
    for name in document["enrollment"]:
        document["enrollment"][name] = json.loads((authority / name).read_bytes())
    receipt = authority / installed_routing.SOURCE_BOOTSTRAP
    original = encode(document)
    receipt.write_bytes(original)
    receipt.chmod(0o600)
    routing = source_bootstrap.DisposableRoutes.from_bytes(encode(document["routing"]))
    role = authority / installed_routing.ROLE
    role.write_bytes(encode(routing.role_document("source")))
    role.chmod(0o600)
    projection = caddy / installed_routing.PROJECTION
    projection.write_bytes(encode(routing.document()))
    projection.chmod(0o440)
    monkeypatch.setattr(source_bootstrap, "AUTHORITY", authority)
    monkeypatch.setattr(installed_routing, "AUTHORITY", authority)
    monkeypatch.setattr(source_bootstrap, "STATE", state)
    monkeypatch.setattr(source_bootstrap, "LAUNCH", state / "platform/launch.json")
    monkeypatch.setattr(action, "LEASE", droplet.LEASE)
    cgroup = state.parent / "action-cgroup"
    cgroup.write_text(f"0::/system.slice/{action.UNIT}\n")
    monkeypatch.setattr(action, "CGROUP", cgroup)
    request = {key: document[key] for key in source_bootstrap.INPUTS}
    with pytest.raises(FileNotFoundError, match=r"admission\.json"):
        source_bootstrap.verify(request, artifact, publication_enabled=True, owner=owner)

    monkeypatch.setattr(
        source_bootstrap,
        "metadata_identity",
        lambda: (
            admission["target"]["droplet"]["dropletId"],
            document["enrollment"][droplet_enrollment.ENROLLMENT]["ipv4"],
        ),
    )
    with pytest.raises(FileNotFoundError, match=r"admission\.json"):
        action.dispatch(artifact, "enabled-owner", [digest(document)], owner=owner)
    _launch_under_source_action(artifact, admission, authority, monkeypatch, capfd)
    with pytest.raises(ValidationError, match="enabled-handoff-changed"):
        action.dispatch(artifact, "enabled-owner", [proof("other")], owner=owner)
    with monkeypatch.context() as allowed:
        allowed.setattr(action, "_installer_control", lambda: None)
        assert action.dispatch(artifact, "enabled-owner", [digest(document)], owner=owner) == 0
        capfd.readouterr()

    source_bootstrap.verify(request, artifact, publication_enabled=True, owner=owner)
    monkeypatch.setattr(source_bootstrap, "publication_state", lambda _owner: "enabled")
    monkeypatch.setattr(source_bootstrap, "boot_sha256", lambda _owner: proof("current reboot"))
    source_bootstrap.verify(request, artifact, publication_enabled=True, owner=owner)
    with pytest.raises(ValidationError, match="droplet-source-site-inputs-changed"):
        source_bootstrap.verify(
            {**request, "archiveBucket": "foreign"}, artifact, publication_enabled=True, owner=owner
        )
    with monkeypatch.context() as changed:
        changed.setattr(droplet, "SELECTION", caddy / "missing-selector")
        with pytest.raises(ValidationError, match="droplet-source-launch-changed"):
            source_bootstrap.verify(request, artifact, publication_enabled=True, owner=owner)
    with monkeypatch.context() as changed:
        changed.setattr(source_bootstrap, "_command", lambda *_: "{}")
        with pytest.raises(ValidationError, match="droplet-source-ingress-open"):
            source_bootstrap.verify(request, artifact, publication_enabled=True, owner=owner)

    current_launch = digest(json.loads(source_bootstrap.LAUNCH.read_bytes()))
    edge_review = {
        "format": ingress.REVIEW_FORMAT,
        "artifactSha256": artifact,
        "bootSha256": proof("current reboot"),
        "closedPolicySha256": proof("ordinary firewall"),
        "edgeSha256": proof("edge capture"),
        "firewallSha256": proof("provider firewall capture"),
        "handoffSha256": digest(document),
        "launchRecordSha256": current_launch,
        "targetSha256": routing.source_target,
    }

    def approve(row: Document) -> str:
        key = digest(row)
        approval = authority / f"source-ingress-{key}.json"
        approval.write_bytes(encode(row))
        approval.chmod(0o600)
        return key

    monkeypatch.setattr(ingress, "publication_state", lambda _owner: "enabled")
    monkeypatch.setattr(ingress, "require_current_caddy", lambda: None)
    monkeypatch.setattr(ingress, "require_restore_admission", lambda: None)
    reviewed = approve(edge_review)
    assert ingress.require_review(artifact, reviewed, owner=owner) == proof("ordinary firewall")
    old_boot = approve({**edge_review, "bootSha256": document["bootSha256"]})
    with pytest.raises(ValidationError, match="droplet-source-bootstrap-target-changed"):
        ingress.require_review(artifact, old_boot, owner=owner)
    foreign = approve({**edge_review, "launchRecordSha256": proof("unrelated launch")})
    with pytest.raises(ValidationError, match="droplet-ingress-source-changed"):
        ingress.require_review(artifact, foreign, owner=owner)
    authority.joinpath(*successor_rollback.FENCE).touch(mode=0o600)
    with pytest.raises(ValidationError, match="successor-publication-fenced"):
        source_bootstrap.verify(request, artifact, publication_enabled=True, owner=owner)
    with pytest.raises(ValidationError, match="successor-publication-fenced"):
        ingress.require_review(artifact, reviewed, owner=owner)
    assert receipt.read_bytes() == original


def _installed_bootstrap_command(
    caddy: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> Callable[..., tuple[int, str, str]]:
    for name, mode in (("generations", CADDY_GENERATION_ROOT_MODE), ("intents", 0o700)):
        (caddy / name).mkdir(mode=mode)
        (caddy / name).chmod(mode)
    lock = tmp_path / "publication.lock"
    lock.touch(mode=CADDY_PUBLICATION_LOCK_MODE)
    lock.chmod(CADDY_PUBLICATION_LOCK_MODE)
    monkeypatch.setattr(entrypoints, "_CADDY_RUNTIME_ROOT", caddy)
    monkeypatch.setattr(entrypoints, "_CADDY_GENERATION_ROOT", caddy / "generations")
    monkeypatch.setattr(entrypoints, "_CADDY_INTENT_ROOT", caddy / "intents")
    monkeypatch.setattr(entrypoints, "_PUBLICATION_LOCK", lock)
    monkeypatch.setattr(entrypoints.pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=0))
    monkeypatch.setattr(entrypoints.grp, "getgrnam", lambda _: SimpleNamespace(gr_gid=0))
    binary = tmp_path / "caddy-bin"
    binary.write_bytes(Path("/usr/bin/true").read_bytes())
    binary.chmod(0o755)
    environment = tmp_path / "environment"
    environment.write_bytes(b"CLOUDFLARE_API_TOKEN=fixture\n")
    environment.chmod(0o640)
    ca = tmp_path / "ca.pem"
    der = b"fixture public CA"
    ca.write_text(ssl.DER_cert_to_PEM_cert(der))
    ca.chmod(0o440)
    args = [
        "--origin-pull-required",
        str(binary),
        sha256(binary.read_bytes()).hexdigest(),
        str(environment),
        str(ca),
    ]

    def command(*flags: str) -> tuple[int, str, str]:
        status = entrypoints.caddy_bootstrap_main([*flags, *args])
        output = capfd.readouterr()
        return status, output.out.strip(), output.err.strip()

    # systemd's transient validation scope is outside the local filesystem fixture.
    monkeypatch.setattr(caddy_runtime, "_validate_generation_candidate", lambda *_args, **_kw: None)
    return command


def _select_forged_predecessor(caddy: Path, tmp_path: Path, drift: str) -> None:
    # Publish a manifest-consistent forgery, including a new metadata digest.
    routes = build_platform_only_caddy_routes(
        origin_pull_ca_der=(b"fixture public CA",), origin_pull_required=True
    )
    if drift == "configuration":
        routes.configuration["apps"]["http"]["servers"].clear()
    else:
        routes.route_metadata["routeState"]["platformDomain"] = "other.example"
        routes.route_metadata["routeStateDigest"] = caddy_route_state_digest(
            routes.route_metadata["routeState"]
        ).to_dict()
    bad = "0198d17f-6f4a-7000-8000-000000000099"
    with CaddyGenerationStore.open(
        caddy / "generations", expected_owner=0, expected_group=0
    ) as store:
        store.publish(
            bad,
            CaddyGenerationPayload(
                CaddyBinarySource(tmp_path / "caddy-bin", 0, 0),
                (tmp_path / "environment").read_bytes(),
                routes.configuration,
                routes.route_metadata,
            ),
        )
    (caddy / "active").write_bytes(bad.encode() + b"\n")


def _interrupt_before_selection(
    caddy: Path,
    previous: bytes,
    command: Callable[..., tuple[int, str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def stop(*_args: object, **_kwargs: object) -> None:
        raise caddy_runtime.CaddyRuntimeError("fixture interruption before selection")

    with monkeypatch.context() as patch:
        patch.setattr(caddy_runtime.CaddyRuntime, "select_active", stop)
        assert command() == (1, "", "caddy_generation_bootstrap_failed")
    assert (caddy / "active").read_bytes() == previous
    with monkeypatch.context() as patch:
        patch.setattr(source_bootstrap, "_command", lambda *_args: "{}")
        assert command("--check") == (1, "", "caddy_generation_bootstrap_failed")
        assert command() == (1, "", "caddy_generation_bootstrap_failed")
    assert (caddy / "active").read_bytes() == previous
    assert command("--check") == (0, "pending", "")


@pytest.mark.skipif(os.geteuid() != 0, reason="installed bootstrap verifies root ownership")
@pytest.mark.parametrize(
    "drift",
    [
        "none",
        "configuration",
        "metadata",
        "ingress",
        "launch",
        "wrong-artifact",
        "active-caddy",
        "interrupted",
    ],
)
def test_installed_source_platform_transition(
    handoff: tuple[Document, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    drift: str,
) -> None:
    document, _, caddy = handoff
    artifact = document["artifactSha256"]
    command = _installed_bootstrap_command(caddy, tmp_path, monkeypatch, capfd)
    # Seed the native predecessor before installing any disposable route authority.
    assert command() == (0, "changed", "")
    previous = (caddy / "active").read_bytes()
    assert command("--check") == (0, "unchanged", "")
    if drift in ("configuration", "metadata"):
        _select_forged_predecessor(caddy, tmp_path, drift)
        previous = (caddy / "active").read_bytes()
    selector = tmp_path / "current"
    target = tmp_path / artifact
    target.mkdir(mode=0o755)
    selector.symlink_to(target)

    monkeypatch.setattr(m3_12_droplet_observe, "SELECTION", selector)
    monkeypatch.setattr(source_bootstrap, "LAUNCH", tmp_path / "absent-launch", raising=False)
    source_bootstrap.receive(encode(document), artifact, owner=0)
    if drift == "ingress":
        monkeypatch.setattr(source_bootstrap, "_command", lambda *_: "{}")
    if drift == "launch":
        (tmp_path / "absent-launch").touch()
    if drift == "wrong-artifact":
        selector.unlink()
    if drift == "active-caddy":
        command_readback = source_bootstrap._command
        monkeypatch.setattr(
            source_bootstrap,
            "_command",
            lambda *args: (
                "ActiveState=active" if args[0] == "/usr/bin/systemctl" else command_readback(*args)
            ),
        )
    if drift not in ("none", "interrupted"):
        for flags in (("--check",), ()):
            assert command(*flags) == (1, "", "caddy_generation_bootstrap_failed")
        assert (caddy / "active").read_bytes() == previous
        assert not list((caddy / "intents").iterdir())
        return
    assert command("--check") == (0, "changed", "")
    assert (caddy / "active").read_bytes() == previous
    if drift == "interrupted":
        _interrupt_before_selection(caddy, previous, command, monkeypatch)
    assert command() == (0, "changed", "")
    selected = (caddy / "active").read_text().strip()
    assert selected.encode() + b"\n" != previous
    assert command("--check") == (0, "pending", "")
    with CaddyStartupStore.open(caddy / "intents", expected_owner=0) as startup:
        pending = startup.read()
        assert pending is not None and pending.previous is not None
        assert pending.previous.generation_id == previous.decode().strip()
        assert pending.candidate.generation_id == selected
        invocation = "5" * 32
        startup.prepare_start(active=pending.candidate, invocation_id=invocation)
        startup.commit_success(
            startup.require_matching_success(active=pending.candidate, invocation_id=invocation)
        )
    assert command("--check") == (0, "unchanged", "")
    assert command() == (0, "unchanged", "")
    assert (caddy / "active").read_text().strip() == selected


@pytest.mark.skipif(os.geteuid() != 0, reason="installed bootstrap verifies root ownership")
@pytest.mark.parametrize(
    "case",
    [
        "rotation",
        "missing-pin",
        "changed-pin",
        "changed-history",
        "paired-trust",
        "paired-trust-missing-pin",
        "paired-trust-changed-history",
        "legacy-trust",
    ],
)
def test_installed_source_rotates_inputs_only_with_exact_predecessor_pin(  # noqa: PLR0915 - shared full successor bootstrap
    handoff: tuple[Document, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    case: str,
) -> None:
    document, authority, caddy = handoff
    artifact = document["artifactSha256"]
    command = _installed_bootstrap_command(caddy, tmp_path, monkeypatch, capfd)
    assert command() == (0, "changed", "")
    selected = (caddy / "active").read_bytes()
    previous = selected.decode().strip()
    generations = caddy / "generations"
    with CaddyGenerationStore.open(generations, expected_owner=0, expected_group=0) as store:
        with store.open_verified(previous) as original:
            original_manifest = original.manifest.to_bytes()
        if case.endswith("changed-history"):
            # A self-consistent replacement for the same ID must still fail the pin check.
            (generations / previous).rename(generations / ".original-generation")
            routes = build_platform_only_caddy_routes(
                origin_pull_ca_der=(b"fixture public CA",), origin_pull_required=True
            )
            store.publish(
                previous,
                CaddyGenerationPayload(
                    CaddyBinarySource(tmp_path / "caddy-bin", 0, 0),
                    b"CLOUDFLARE_API_TOKEN=third-fixture\n",
                    routes.configuration,
                    routes.route_metadata,
                ),
            )

    target = tmp_path / artifact
    target.mkdir(mode=0o755)
    selector = tmp_path / "current"
    selector.symlink_to(target)
    monkeypatch.setattr(m3_12_droplet_observe, "SELECTION", selector)
    monkeypatch.setattr(source_bootstrap, "LAUNCH", tmp_path / "absent-launch")
    if case.startswith("paired-trust"):
        _paired_source_lineage(document, tmp_path, monkeypatch)
    source_bootstrap.receive(encode(document), artifact, owner=0)
    pin = authority.parent / successor_rollback.PREDECESSOR[0]
    manifest_digest = (
        proof("different predecessor")
        if case == "changed-pin"
        else sha256(original_manifest).hexdigest()
    )
    pin_bytes = encode({"generation": previous, "manifestSha256": manifest_digest})
    if not case.endswith("missing-pin"):
        pin.write_bytes(pin_bytes)
        pin.chmod(0o600)

    environment = tmp_path / "environment"
    replacement = b"CLOUDFLARE_API_TOKEN=fresh-fixture\n"
    environment.write_bytes(replacement)
    ca = tmp_path / "ca.pem"
    replacement_der = b"fixture public CA"
    if "trust" in case:
        replacement_der = b"replacement fixture public CA"
        ca.write_text(ssl.DER_cert_to_PEM_cert(replacement_der))
    if case not in ("rotation", "paired-trust"):
        assert command("--check") == (1, "", "caddy_generation_bootstrap_failed")
        assert command() == (1, "", "caddy_generation_bootstrap_failed")
        assert (caddy / "active").read_bytes() == selected
        assert not list((caddy / "intents").iterdir())
        return

    assert command("--check") == (0, "changed", "")
    assert (caddy / "active").read_bytes() == selected
    assert command() == (0, "changed", "")
    candidate = (caddy / "active").read_text().strip()
    with (
        CaddyGenerationStore.open(generations, expected_owner=0, expected_group=0) as store,
        store.open_verified(previous) as original,
        store.open_verified(candidate) as current,
    ):
        assert original.manifest.to_bytes() == original_manifest
        assert {item.name: item.sha256 for item in current.manifest.files}[
            CADDY_ENVIRONMENT_NAME
        ] == sha256(replacement).hexdigest()
        fd = current.duplicate_payload_descriptor(CADDY_CONFIGURATION_NAME)
        with os.fdopen(fd, "rb") as stream:
            assert configured_origin_pull_policy(json.load(stream)) == ((replacement_der,), True)

    # A pending replacement remains bound to its staged environment.
    environment.write_bytes(b"CLOUDFLARE_API_TOKEN=changed-after-selection\n")
    assert command("--check") == (1, "", "caddy_generation_bootstrap_failed")
    assert command() == (1, "", "caddy_generation_bootstrap_failed")
    assert (caddy / "active").read_text().strip() == candidate
    environment.write_bytes(replacement)
    assert command("--check") == (0, "pending", "")
    if case == "paired-trust":
        ca.write_text(ssl.DER_cert_to_PEM_cert(b"wrong deferred fixture CA"))
        assert command("--check") == (1, "", "caddy_generation_bootstrap_failed")
        assert (caddy / "active").read_text().strip() == candidate
    assert pin.read_bytes() == pin_bytes
