"""Pin reviewed source inputs before the existing installer can consume them."""

from __future__ import annotations

import grp
import json
import os
import sys
from urllib.parse import urlsplit

from lowerduckpond_static_contracts import decode_json_object

from lowerduckpond_static_host_agent.backup_identity import (
    GENESIS_PATH,
    LINEAGE_PATH,
    MAX_IDENTITY_BYTES,
    canonical_locator,
    decode_lineage,
)
from lowerduckpond_static_host_agent.caddy_bootstrap import generation_payload_digests
from lowerduckpond_static_host_agent.caddy_generation import (
    CADDY_CONFIGURATION_NAME,
    CADDY_ENVIRONMENT_NAME,
    MAX_CADDY_CONFIGURATION_BYTES,
    CaddyBinarySource,
    CaddyGenerationPayload,
    PinnedCaddyGeneration,
)
from lowerduckpond_static_host_agent.caddy_routes import (
    build_platform_only_caddy_routes,
    configured_origin_pull_policy,
)
from lowerduckpond_static_host_agent.caddy_runtime import CaddyRollbackPin
from lowerduckpond_static_host_agent.caddy_startup import CaddyStartTarget
from lowerduckpond_static_host_agent.disposable_routes import DisposableRoutes
from lowerduckpond_static_host_agent.droplet_enrollment import (
    ENROLLMENT,
    EXCLUSIONS,
    TARGET,
    validate_enrollment,
)
from lowerduckpond_static_host_agent.durable import DurableDirectory, StateAlreadyExistsError
from lowerduckpond_static_host_agent.host_restore_journal import full_id
from lowerduckpond_static_host_agent.host_restore_paths import private_directory
from lowerduckpond_static_host_agent.host_restore_runtime import install_runtime_input
from lowerduckpond_static_host_agent.installed_routing import (
    AUTHORITY as AUTHORITY,  # noqa: PLC0414 - shared disposable action authority
)
from lowerduckpond_static_host_agent.installed_routing import (
    CADDY_ROOT,
    PROJECTION,
    ROLE,
    SOURCE_BOOTSTRAP,
    SOURCE_ROLLBACK_PIN,
    installed_projection,
    require_role,
    source_rollback_pin,
)
from lowerduckpond_static_host_agent.platform_launch import (
    ADMISSION,
    INTENT,
    RECEIPT,
    require_local_launch_binding,
    verify_launch,
)
from lowerduckpond_static_host_agent.successor_rollback import (
    FENCE,
    PREDECESSOR,
    _generation,
    require_unfenced_publication,
)
from scripts.m3_12_contracts import (
    MAX_RECORD_BYTES,
    Document,
    decode,
    digest,
    encode,
    require,
)
from scripts.m3_12_droplet import STATE, _selected_candidate, require_metadata
from scripts.m3_12_droplet_observe import (
    LAUNCH as LAUNCH,  # noqa: PLC0414 - shared disposable launch selector
)
from scripts.m3_12_droplet_observe import (
    _command,
    _restore_firewall,
    boot_sha256,
    metadata_identity,
    publication_state,
    selected_artifact,
)
from scripts.m3_12_installed_root import predecessor_digest
from scripts.m3_12_native import require_dark_health

FORMAT = "lowerduckpond-m3-12-source-bootstrap-v1"
INPUTS = {"artifactSha256", "repository", "backupRegion", "archiveBucket", "archiveRegion"}


def _document(raw: bytes) -> tuple[Document, DisposableRoutes]:
    document: Document = decode_json_object(raw)
    require(
        set(document)
        == {"format", "bootSha256", "predecessorSha256", "routing", "enrollment", *INPUTS}
        and document["format"] == FORMAT
        and encode(document) == raw
        and all(isinstance(document[key], str) for key in INPUTS)
        and isinstance(document["enrollment"], dict)
        and set(document["enrollment"]) == {TARGET, ENROLLMENT, EXCLUSIONS},
        "droplet-source-bootstrap-invalid",
    )
    full_id(document["artifactSha256"])
    full_id(document["bootSha256"])
    full_id(document["predecessorSha256"])
    repository = document["repository"]
    require(
        repository == canonical_locator(repository)
        and repository.startswith("s3:https://")
        and urlsplit(repository.removeprefix("s3:")).hostname
        == f"{document['backupRegion']}.digitaloceanspaces.com",
        "droplet-source-repository-changed",
    )
    return document, DisposableRoutes.from_bytes(encode(document["routing"]))


def _closed(owner: int) -> None:
    require(publication_state(owner) == "dark", "droplet-source-publication-open")
    _require_closed_ingress()


def _require_closed_ingress() -> None:
    firewall = _command("/usr/sbin/nft", "--json", "list", "table", "inet", "lowerduckpond_restore")
    require(_restore_firewall(json.loads(firewall)), "droplet-source-ingress-open")


def _retain(directory: DurableDirectory, name: str, raw: bytes, owner: int) -> None:
    try:
        directory.create_immutable((name,), raw)
    except StateAlreadyExistsError:
        require(_read(directory, name, owner) == raw, "droplet-source-bootstrap-conflict")


def _read(directory: DurableDirectory, name: str, owner: int) -> bytes:
    return directory.read_regular(
        (name,), expected_owner=owner, expected_mode=0o600, maximum_bytes=MAX_RECORD_BYTES
    )


def _require_source_identity(
    document: Document,
    routing: DisposableRoutes,
    artifact: str | None,
    *,
    owner: int = 0,
    reviewed_boot: str | None = None,
) -> None:
    require(
        document["artifactSha256"] == artifact
        and (document["bootSha256"] if reviewed_boot is None else reviewed_boot)
        == boot_sha256(owner)
        and document["predecessorSha256"] == predecessor_digest(),
        "droplet-source-bootstrap-target-changed",
    )
    records = {name: encode(row) for name, row in document["enrollment"].items()}
    identity = validate_enrollment(AUTHORITY, records.__getitem__, owner=owner)
    require(
        digest(identity.target) == routing.source_target
        and identity.registration["runId"] == routing.run_id,
        "droplet-source-bootstrap-target-changed",
    )
    require_metadata(identity, metadata_identity())


def require_delivery(
    document: Document, routing: DisposableRoutes, artifact: str | None, *, owner: int = 0
) -> None:
    _require_source_identity(document, routing, artifact, owner=owner)
    _closed(owner)
    if routing.tenant_slugs:
        # A cloned predecessor cannot open a new repository under its old immutable
        # audit lineage. Reject that pairing before retaining the site handoff.
        with DurableDirectory.open(
            STATE, expected_owner=owner, expected_directory_mode=0o700
        ) as state:
            genesis, lineage = (
                state.read_regular(
                    path,
                    expected_owner=owner,
                    expected_mode=0o600,
                    maximum_bytes=MAX_IDENTITY_BYTES,
                )
                for path in (GENESIS_PATH, LINEAGE_PATH)
            )
        repository = decode_lineage(lineage)["repository"]
        require(
            genesis == lineage
            and isinstance(repository, dict)
            and repository["locator"] == document["repository"],
            "droplet-source-repository-lineage-changed",
        )
    require(
        set(
            _command(
                "/usr/bin/systemctl",
                "show",
                "--property=ActiveState",
                "--property=UnitFileState",
                "caddy.service",
            ).splitlines()
        )
        == {"ActiveState=inactive", "UnitFileState=masked-runtime"},
        "droplet-source-caddy-not-fenced",
    )


def receive(raw: bytes, artifact: str, *, owner: int = 0) -> str:
    """Deliver the pinned scope to a fenced source with a stopped prior Caddy."""
    document, routing = _document(raw)
    require_delivery(document, routing, artifact, owner=owner)
    group = grp.getgrnam("caddy").gr_gid
    if not os.path.lexists(AUTHORITY.parent):
        private_directory(AUTHORITY.parent, owner=owner)
    private_directory(AUTHORITY, owner=owner)
    with (
        DurableDirectory.open(
            AUTHORITY, expected_owner=owner, expected_directory_mode=0o700
        ) as view,
        DurableDirectory.open(
            CADDY_ROOT, expected_owner=owner, expected_directory_mode=0o750
        ) as caddy,
    ):
        # Pin the requirement first. An interrupted delivery must never allow the
        # canonical Caddy bootstrap to run before the projection is complete.
        _retain(view, SOURCE_BOOTSTRAP, raw, owner)
        for name, row in document["enrollment"].items():
            _retain(view, name, encode(row), owner)
        _retain(view, ROLE, encode(routing.role_document("source")), owner)
        install_runtime_input(
            caddy, PROJECTION, encode(routing.document()), owner=owner, group=group, mode=0o440
        )
        if routing.tenant_slugs and os.path.lexists(AUTHORITY.parent.joinpath(*PREDECESSOR)):
            target = _original_caddy_predecessor(owner)
            install_runtime_input(
                caddy,
                SOURCE_ROLLBACK_PIN,
                encode({**target.to_dict(), "routingSha256": routing.sha256}),
                owner=owner,
                group=group,
                mode=0o440,
            )
    verify({key: document[key] for key in INPUTS}, artifact, owner=owner)
    return digest(document)


def require_source_projection(routing: DisposableRoutes, *, owner: int = 0) -> None:
    """Keep Caddy fenced until the retained handoff agrees with the installed projection."""
    with DurableDirectory.open(
        AUTHORITY, expected_owner=owner, expected_directory_mode=0o700
    ) as view:
        _, reviewed = _document(_read(view, SOURCE_BOOTSTRAP, owner))
    require(routing == reviewed, "droplet-source-projection-changed")


def _original_caddy_predecessor(owner: int) -> CaddyStartTarget:
    with DurableDirectory.open(
        AUTHORITY.parent, expected_owner=owner, expected_directory_mode=0o700
    ) as records:
        raw = _read(records, PREDECESSOR[0], owner)
    row = decode_json_object(raw)
    generation, manifest = row.get("generation"), row.get("manifestSha256")
    if (
        row.keys() != {"generation", "manifestSha256"}
        or encode(row) != raw
        or not isinstance(generation, str)
        or not isinstance(manifest, str)
    ):
        raise ValueError("droplet-source-rollback-pin-invalid")
    return CaddyStartTarget(generation, manifest)


def require_paired_caddy_predecessor(
    routing: DisposableRoutes, *, owner: int = 0
) -> CaddyRollbackPin:
    """Bind the launcher view to the Source's original pre-mask manifest pin."""
    require(bool(routing.tenant_slugs), "droplet-source-rollback-not-paired")
    require_role(routing, "source", owner=owner)
    require_source_projection(routing, owner=owner)
    historical = CaddyRollbackPin(_original_caddy_predecessor(owner), routing.sha256)
    require(
        source_rollback_pin(routing, CADDY_ROOT, owner=owner) == historical,
        "droplet-source-rollback-pin-changed",
    )
    _require_closed_ingress()
    # The old generation can still carry native hostnames and its original
    # environment. Its service must stay loopback-only even with ingress closed.
    for service in ("caddy.service", "caddy-recovery.service"):
        properties = dict(
            row.split("=", 1)
            for row in _command(
                "/usr/bin/systemctl", "show", "-p", "IPAddressDeny", "-p", "IPAddressAllow", service
            ).splitlines()
        )
        require(
            set(properties.get("IPAddressDeny", "").split()) == {"0.0.0.0/0", "::/0"}
            and set(properties.get("IPAddressAllow", "").split())
            in ({"127.0.0.0/8", "::1/128"}, {"127.0.0.0/8", "::1"}),
            "droplet-source-rollback-caddy-egress-open",
        )
    return historical


def require_paired_caddy_rollback_start(
    routing: DisposableRoutes, historical: CaddyRollbackPin, *, owner: int = 0
) -> None:
    """Allow the exact native predecessor to run only behind the committed fence."""
    require(
        historical == require_paired_caddy_predecessor(routing, owner=owner)
        and publication_state(owner) == "dark",
        "droplet-source-rollback-start-unbound",
    )
    expected = {
        "generation": historical.target.generation_id,
        "manifestSha256": historical.target.manifest_sha256,
    }
    with DurableDirectory.open(
        AUTHORITY, expected_owner=owner, expected_directory_mode=0o700
    ) as records:
        pin = _read(records, PREDECESSOR[0], owner)
        raw = _read(records, FENCE[0], owner)
    fence = decode_json_object(raw)
    receipt = verify_launch(STATE, AUTHORITY, owner=owner)
    require_local_launch_binding(AUTHORITY, receipt, disposable=False, owner=owner)
    require(
        pin == encode(expected)
        and encode(fence) == raw
        and fence.get("format") == "lowerduckpond-m3-12-physical-rollback-v1"
        and fence.get("desired") == expected
        and fence.get("desiredEnabled") is False
        and fence.get("retainedLaunchSha256") == receipt["launchRecordSha256"]
        and fence.get("retainedIntentSha256") == receipt["intentSha256"]
        and receipt["binding"]["targetSha256"] == routing.source_target,
        "droplet-source-rollback-start-unbound",
    )


def matches_fenced_caddy_predecessor(
    generation: PinnedCaddyGeneration,
    *,
    routing: DisposableRoutes,
    binary: CaddyBinarySource,
    environment: bytes,
    origin_pull_ca_der: tuple[bytes, ...],
) -> bool:
    """Recognize only the exact pre-projection platform payload on the fenced source."""
    if routing.tenants or not os.path.lexists(AUTHORITY / SOURCE_BOOTSTRAP):
        return False
    pinned = False
    with DurableDirectory.open(
        AUTHORITY.parent, expected_owner=0, expected_directory_mode=0o700
    ) as records:
        try:
            raw = _read(records, PREDECESSOR[0], 0)
        except FileNotFoundError:
            # Handoffs without a rollback pin still require identical inputs.
            pass
        else:
            require(
                raw == encode(_generation(generation, preceding=True)),
                "droplet-source-predecessor-pin-changed",
            )
            pinned = True
    if pinned and routing.tenant_slugs:
        descriptor = generation.duplicate_payload_descriptor(CADDY_CONFIGURATION_NAME)
        try:
            config = decode_json_object(
                os.pread(descriptor, MAX_CADDY_CONFIGURATION_BYTES + 1, 0),
                maximum_bytes=MAX_CADDY_CONFIGURATION_BYTES,
            )
        finally:
            os.close(descriptor)
        origin_pull_ca_der, required = configured_origin_pull_policy(config)
        if not required:
            return False
    native = build_platform_only_caddy_routes(
        origin_pull_ca_der=origin_pull_ca_der,
        origin_pull_required=True,
    )
    expected = generation_payload_digests(
        CaddyGenerationPayload(binary, environment, native.configuration, native.route_metadata),
    )
    historical = {item.name: item.sha256 for item in generation.manifest.files}
    if pinned:
        # The rollback pin already binds the historical environment. The replacement
        # still uses the separately checked bootstrap environment and trust inputs.
        expected[CADDY_ENVIRONMENT_NAME] = historical[CADDY_ENVIRONMENT_NAME]
    if historical != expected:
        return False
    with DurableDirectory.open(AUTHORITY, expected_owner=0, expected_directory_mode=0o700) as view:
        document, reviewed = _document(_read(view, SOURCE_BOOTSTRAP, 0))
    require(
        reviewed == routing and not os.path.lexists(LAUNCH), "droplet-source-transition-unbound"
    )
    require_role(routing, "source", owner=0)
    require_delivery(document, routing, selected_artifact(0))
    return True


def _require_launched_source(
    view: DurableDirectory, routing: DisposableRoutes, artifact: str, owner: int
) -> Document:
    require_unfenced_publication(AUTHORITY.parent)
    receipt = verify_launch(STATE, AUTHORITY, owner=owner)
    require_local_launch_binding(AUTHORITY, receipt, disposable=False, owner=owner)
    admission = decode(_read(view, ADMISSION[0], owner), "admission")
    require(
        receipt["binding"]["targetSha256"] == routing.source_target
        and receipt["admissionSha256"] == digest(admission)
        and admission["candidate"]["hostAgentSha256"] == artifact
        and _selected_candidate(admission["candidate"]),
        "droplet-source-launch-changed",
    )
    return receipt


def verify(
    request: Document, artifact: str, *, publication_enabled: bool = False, owner: int = 0
) -> None:
    """Check both stages without granting publication or opening the web fence."""
    with DurableDirectory.open(
        AUTHORITY, expected_owner=owner, expected_directory_mode=0o700
    ) as view:
        document, routing = _document(_read(view, SOURCE_BOOTSTRAP, owner))
        require(
            request == {key: document[key] for key in INPUTS}
            and artifact == document["artifactSha256"]
            and document["predecessorSha256"] == predecessor_digest(),
            "droplet-source-site-inputs-changed",
        )
        require(installed_projection(owner=owner) == routing, "droplet-source-projection-changed")
        require_role(routing, "source", owner=owner)
        if publication_enabled:
            _require_launched_source(view, routing, artifact, owner)
            _require_closed_ingress()
        else:
            require(
                document["bootSha256"] == boot_sha256(owner),
                "droplet-source-site-inputs-changed",
            )
            _closed(owner)


def require_staged_source(raw: bytes, artifact: str, *, owner: int = 0) -> Document:
    """Reopen the exact installed handoff without touching the running dark Caddy."""
    document, routing = _document(raw)
    _require_source_identity(document, routing, artifact, owner=owner)
    with DurableDirectory.open(
        AUTHORITY, expected_owner=owner, expected_directory_mode=0o700
    ) as view:
        require(_read(view, SOURCE_BOOTSTRAP, owner) == raw, "droplet-source-handoff-changed")
    require(
        selected_artifact(owner) == artifact
        and not os.path.lexists(LAUNCH)
        and not any(
            os.path.lexists(AUTHORITY.joinpath(*row)) for row in (ADMISSION, INTENT, RECEIPT)
        ),
        "droplet-source-resume-stage-changed",
    )
    verify({key: document[key] for key in INPUTS}, artifact, owner=owner)
    require_dark_health()
    return document


def main(artifact: str, operation: str) -> int:
    try:
        require(os.geteuid() == 0, "droplet-source-root-required")
        raw = sys.stdin.buffer.read(MAX_RECORD_BYTES + 1)
        if operation == "receive":
            print(receive(raw, artifact))
        else:
            require(operation == "verify", "droplet-source-operation-invalid")
            request = decode_json_object(raw)
            enabled = request.pop("publicationEnabled", False)
            require(isinstance(enabled, bool), "droplet-source-site-inputs-changed")
            verify(request, artifact, publication_enabled=enabled is True)
            print("verified")
        return 0
    except ValueError, RuntimeError, OSError, TypeError, KeyError:
        print("m3_12_source_bootstrap_refused", file=sys.stderr)
        return 2
