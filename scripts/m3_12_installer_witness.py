"""Non-launching site witness for one independently bound SSH-only fixture.

The existing qualification controller supplies the original OpenTofu allocation,
private isolated fixture variables, public trust and pre-reviewed installer.
This does not create a journey, issue launch authority or allocate a host.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.m3_12_contracts import Document, decode, digest, receipt_time, require
from scripts.m3_12_diagnostic_store import Attempt, publish, read
from scripts.m3_12_droplet_controller import (
    COLD_STATE,
    _retain_observation,
    _scope,
    inspect_fresh_dark,
    prepare_install_handoff,
)
from scripts.m3_12_droplet_inventory import ConnectedDroplet, enrollment_records
from scripts.m3_12_droplet_ssh import Endpoint, observe
from scripts.m3_12_installer_transport import Installer
from scripts.m3_12_source_local import PRIVATE_DRILLS
from scripts.m3_12_source_operator import (
    CREDENTIALS,
    _digest,
    _require_controller_plugins,
    _run_site,
    _site_inputs,
    cold_session,
)


def _require_local_profile(variables: Document) -> None:
    # Extra vars outrank the inventory, including the connection for localhost.
    require(
        not any(key.startswith(("ansible_", "m3_")) for key in variables)
        and not ({"inventory_hostname", "hostvars", "groups", "playbook_dir"} & variables.keys()),
        "installer-connection-override",
    )


def run(  # noqa: PLR0913, PLR0917 - separate checked allocation, site and secret inputs
    directory: Path,
    endpoint: Endpoint,
    exclusions: bytes,
    artifact: Path,
    installer: Installer,
    variables: Document,
    credentials: dict[str, str],
    *,
    repeat_only: bool = False,
) -> Document:
    """Run once per private evidence directory. Recovery always requires zero change."""
    _require_local_profile(variables)
    candidate = _digest(artifact)
    require(
        installer.phase == "witness"
        and not installer.delivery
        and endpoint.allocation.role == "source"
        and variables["static_host_agent_artifact_sha256"] == candidate
        and variables["static_publication_enabled"] is False
        and variables["host_recovery_bootstrap_enabled"] is False
        and variables["firewall_web_source_cidrs"] == []
        and set(credentials) == set(CREDENTIALS)
        and all(credentials.values()),
        "installer-witness-scope-invalid",
    )
    _scope(endpoint, decode(exclusions, "droplet-production-exclusions"))
    before = observe(endpoint)
    target, _ = enrollment_records(
        endpoint.allocation,
        ConnectedDroplet(
            endpoint.provider,
            before["metadata"]["dropletId"],
            before["metadata"]["ipv4"],
            before["hostIdentity"],
            endpoint.validate()[1],
        ),
        exclusions,
    )
    final = {"artifactSha256": candidate, "publication": "dark", "launchPresent": False}
    require(
        before["state"] == (final if repeat_only else COLD_STATE[0]),
        "installer-witness-state-changed",
    )
    original = {
        "targetSha256": digest(target),
        "bootSha256": before["bootSha256"],
        "bundleSha256": installer.digest,
        "artifactSha256": candidate,
        "variablesSha256": digest(variables),
        "repeatOnly": repeat_only,
    }
    with TemporaryDirectory(dir=directory) as work:
        site = Path(work)
        _require_controller_plugins(site)
        known_hosts = _site_inputs(site, endpoint)
        publish(directory, "witness-submitted.json", original)
        with cold_session(endpoint, known_hosts, installer, before, artifact) as (owner, ready):
            evidence: Document = {**original, "leaseSha256": sha256(owner[0].encode()).hexdigest()}
            for stage in ("repeat",) if repeat_only else ("converge", "repeat"):
                context = digest({"stage": stage, **evidence})
                receipt = _run_site(
                    site,
                    endpoint,
                    owner,
                    variables,
                    context,
                    installer=ready,
                    credentials=credentials,
                    idempotent=stage == "repeat",
                )
                evidence[stage] = {"contextSha256": context, **receipt}
    require(
        observe(endpoint) == {**before, "state": final}, "installer-witness-final-state-changed"
    )
    publish(directory, "witness-result.json", evidence)
    return evidence


def run_fresh(  # noqa: PLR0913 - separately enrolled Fresh drill
    attempt: Attempt,
    endpoint: Endpoint,
    exclusions: bytes,
    artifact: Path,
    installer: Installer,
    *,
    variables: Document,
    credentials: dict[str, str],
    private_drill: str | None = None,
) -> Document:
    """Install dark. Only an explicit independent workload gets a second, fenced pass."""
    _require_local_profile(variables)
    require(
        endpoint.allocation.role == installer.phase == "fresh"
        and (private_drill is None or private_drill in PRIVATE_DRILLS)
        and "backup_repository_init" not in variables
        and not installer.delivery
        and set(credentials) == set(CREDENTIALS)
        and all(credentials.values()),
        "installer-fresh-scope-changed",
    )
    if private_drill is not None:
        repository = Path(variables.get("backup_repository", ""))
        require(
            variables.get("caddy_origin_pull_enforcement_enabled") is True
            and variables.get("static_host_agent_archive_lifecycle_enabled") is True
            and repository.is_relative_to("/mnt")
            and ".." not in repository.parts
            and repository != Path("/mnt"),
            "installer-private-profile-invalid",
        )
    with attempt.lock("droplet-journey.lock", blocking=False):
        site = prepare_install_handoff(attempt, endpoint, exclusions)
        stage = read(site, "stage.json")
        before = observe(endpoint)
        original = read(attempt.directory, "droplet-fresh-install-handoff.json")
        observation = read(attempt.directory, "droplet-fresh-observation.json")
        require(
            stage["static_host_agent_artifact_sha256"] == _digest(artifact)
            and digest(stage) == original["files"]["stage.json"]
            and before["state"] == COLD_STATE[0]
            and digest(observation) == original["originalObservationSha256"]
            and observation["observation"] == before,
            "installer-fresh-target-changed",
        )
        # Retain the exact namespace before handing it to the single-use Fresh action.
        namespace = {
            "apiVersion": "hosting.lowerduckpond.net/v1alpha1",
            "kind": "PlatformNamespace",
            "tenantOriginSuffix": "lowerduckpond.com",
            "initializedAt": receipt_time(datetime.now(UTC)),
        }
        variables = {
            **variables,
            **stage,
            "firewall_web_source_cidrs": [],
            "m3_12_fresh_namespace": namespace,
        }
        evidence = {
            "namespace": namespace,
            "handoffSha256": digest(original),
            "installerBundleSha256": installer.digest,
            "variablesSha256": digest(variables),
            "beforeSha256": digest(before),
        }
        if private_drill is not None:
            evidence["privateDrill"] = private_drill
        publish(attempt.directory, "fresh-install-submitted.json", evidence)
        with cold_session(endpoint, site / "known_hosts", installer, before, artifact) as (
            owner,
            ready,
        ):
            recap = _run_site(
                site,
                endpoint,
                owner,
                variables,
                digest(evidence),
                installer=ready,
                credentials=credentials,
            )
        dark = inspect_fresh_dark(attempt, endpoint, exclusions)
        require(dark["bootSha256"] == before["bootSha256"], "installer-fresh-boot-changed")
        result = {**evidence, **recap, "darkReadback": dark, "ownerReleased": True}
        publish(attempt.directory, "fresh-install-result.json", result)
        if private_drill is None:
            return result
        return _enable_private_drill(
            attempt,
            endpoint,
            artifact,
            replace(installer, phase=private_drill),
            variables,
            credentials,
            result,
        )


def _enable_private_drill(  # noqa: PLR0913, PLR0917 - reuse only the just-completed install inputs
    attempt: Attempt,
    endpoint: Endpoint,
    artifact: Path,
    installer: Installer,
    variables: Document,
    credentials: dict[str, str],
    installed: Document,
) -> Document:
    directory = attempt.directory
    site = directory / "install-fresh"
    dark = installed["darkReadback"]
    before = observe(endpoint)
    require(
        digest(before) == dark["guestObservationSha256"]
        and _digest(artifact) == dark["artifactSha256"]
        and installer.digest == installed["installerBundleSha256"]
        and digest(variables) == installed["variablesSha256"],
        "installer-private-inputs-changed",
    )
    enabled = {**variables, "static_publication_enabled": True}
    evidence = {
        "privateDrill": installer.phase,
        "freshInstallSha256": digest(installed),
        "variablesSha256": digest(enabled),
    }
    publish(directory, "private-drill-submitted.json", evidence)
    with cold_session(endpoint, site / "known_hosts", installer, before, artifact) as (
        owner,
        ready,
    ):
        recap = _run_site(
            site,
            endpoint,
            owner,
            enabled,
            digest(evidence),
            installer=ready,
            credentials=credentials,
        )
    after = observe(endpoint)
    require(
        after == {**before, "state": {**before["state"], "publication": "enabled"}},
        "installer-private-readback-changed",
    )
    result = {
        **evidence,
        **recap,
        "ownerReleased": True,
        "guestObservationSha256": _retain_observation(attempt, after),
    }
    publish(directory, "private-drill-result.json", result)
    return result
