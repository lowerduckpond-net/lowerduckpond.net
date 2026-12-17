"""Non-launching site witness for one independently bound SSH-only fixture.

The existing qualification controller supplies the original OpenTofu allocation,
private isolated fixture variables, public trust and pre-reviewed installer.
This does not create a journey, issue launch authority or allocate a host.
"""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.m3_12_contracts import Document, digest, require
from scripts.m3_12_diagnostic_store import publish
from scripts.m3_12_droplet_controller import COLD_STATE
from scripts.m3_12_droplet_inventory import ConnectedDroplet, enrollment_records
from scripts.m3_12_droplet_ssh import Endpoint, observe
from scripts.m3_12_installer_transport import Installer
from scripts.m3_12_source_operator import (
    CREDENTIALS,
    _digest,
    _require_controller_plugins,
    _run_site,
    _site_inputs,
    cold_session,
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
