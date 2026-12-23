"""Prepare exact edge and browser proof subjects from the witnessed P4 scope."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from hashlib import sha256
from urllib.parse import urlsplit
from uuid import UUID

from lowerduckpond_static_contracts import (
    ContractError,
    decode_json_object,
    validate_slug,
    validate_uuid7,
)
from lowerduckpond_static_host_agent.caddy_routes import CaddyRouteError

from scripts.m3_12_contracts import (
    MAX_RECORD_BYTES,
    Document,
    ValidationError,
    digest,
    encode,
    require,
)
from scripts.m3_12_diagnostic_store import read
from scripts.m3_12_disposable_routing import reviewed_routing_policy
from scripts.m3_12_droplet_ingress import POLICY, REVIEW_FORMAT, firewall_rows, proxy_ranges
from scripts.m3_12_droplet_native import AdapterInputs, inspect_host, require_endpoint
from scripts.m3_12_droplet_plan import ApprovedHostPlan, _address_set
from scripts.m3_12_droplet_ssh import Endpoint, ReadExecutor

EDGE_PHASES = frozenset({"edge"})


@dataclass(frozen=True, slots=True)
class BrowserOrigins:
    """Exact temporary origins accepted by the live qualification harness."""

    platform: str
    tenant_alias: str
    tenant_immutable: str
    tenant_unknown: str
    approved_scopes: tuple[str, str] = field(kw_only=True, repr=False)

    def __post_init__(self) -> None:
        hosts = tuple(urlsplit(origin).hostname for origin in self.all_origins)
        platform, tenant = self.approved_scopes
        self._require_scoped_hosts(hosts, platform, tenant)
        for origin, expected_host in zip(self.all_origins, hosts, strict=True):
            parsed = urlsplit(origin)
            if (
                parsed.scheme != "https"
                or parsed.hostname != expected_host
                or parsed.port is not None
                or parsed.path not in {"", "/"}
                or parsed.query
                or parsed.fragment
                or parsed.username is not None
                or parsed.password is not None
            ):
                raise ValueError("qualification origin is not the exact approved HTTPS host")

    @staticmethod
    def _require_scoped_hosts(hosts: tuple[str | None, ...], platform: str, tenant: str) -> None:
        if (
            hosts[0] != platform
            or platform == tenant
            or platform.endswith("." + tenant)
            or tenant.endswith("." + platform)
            or len(hosts) != len(set(hosts))
            or any(
                host is None
                or len(host) > 253  # noqa: PLR2004 - maximum DNS name length
                or any(
                    re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is None
                    for label in host.split(".")
                )
                for host in hosts
            )
            or any(host is None or host.partition(".")[2] != tenant for host in hosts[1:])
        ):
            raise ValueError("qualification origins are outside the approved disposable scopes")

    @property
    def tenant_origins(self) -> tuple[str, str, str]:
        return (self.tenant_alias, self.tenant_immutable, self.tenant_unknown)

    @property
    def all_origins(self) -> tuple[str, str, str, str]:
        return (self.platform, *self.tenant_origins)

    @property
    def tenant_parent_domain(self) -> str:
        return self.approved_scopes[1]

    @property
    def platform_domain(self) -> str:
        return self.approved_scopes[0]


@dataclass(frozen=True)
class EdgeSubjects:
    origin_ipv4: str
    browser: BrowserOrigins
    certificate_subjects: dict[str, tuple[str, str]]
    zone_ids: dict[str, str]
    zone_names: dict[str, str]
    certificate_ids: dict[str, dict[str, str]]


def prepare_edge_proof(
    inputs: AdapterInputs, fixture_raw: bytes, policy_raw: bytes
) -> EdgeSubjects:
    """Use a test tenant and unknown name from the original functional receipt."""
    scope, intent = inputs.open(EDGE_PHASES)
    policy = reviewed_routing_policy(scope, policy_raw)
    original = intent["prerequisites"]["functional"]
    receipt = read(inputs.attempt.directory, original["file"])
    try:
        fixture = decode_json_object(fixture_raw, maximum_bytes=MAX_RECORD_BYTES)
        require(
            set(fixture) == {"format", "tenantId", "alias", "unknown"}
            and fixture["format"] == "lowerduckpond-m3-12-edge-tenant-v1"
            and encode(fixture) == fixture_raw
            and digest(receipt) == original["sha256"]
            and digest(fixture) == receipt["evidence"]["lifecycle"],
            "droplet-edge-original-fixture-changed",
        )
        tenant_id = validate_uuid7(fixture["tenantId"])
        alias = validate_slug(fixture["alias"])
        unknown = validate_slug(fixture["unknown"])
    except ContractError:
        raise ValidationError("droplet-edge-fixture-invalid") from None

    resource = scope["resources"]
    zones = resource["edge"]
    platform_scope, tenant_scope = policy.platform, policy.tenant_scope
    try:
        canonical = policy.expected_origin(tenant_id, slug=alias)
    except CaddyRouteError:
        raise ValidationError("droplet-edge-tenant-not-enrolled") from None
    browser = BrowserOrigins(
        f"https://{platform_scope}",
        f"https://{alias}.{tenant_scope}",
        canonical,
        f"https://{unknown}.{tenant_scope}",
        approved_scopes=(platform_scope, tenant_scope),
    )
    return EdgeSubjects(
        resource["hosts"]["source"]["enrollment"]["ipv4"],
        browser,
        {
            name: (scope_name, f"*.{scope_name}")
            for name, scope_name in (
                ("platform", platform_scope),
                ("tenant", tenant_scope),
            )
        },
        {name: row["zoneId"] for name, row in zones.items()},
        {name: row["zoneName"] for name, row in zones.items()},
        {name: row["source"]["certificateIds"] for name, row in zones.items()},
    )


def prove_edge_associations(approved: EdgeSubjects, captured: Document, *, generation: str) -> str:
    """Validate a fresh independent provider projection without calling a provider."""
    require(generation in {"primary", "replacement"}, "droplet-edge-generation-invalid")
    expected = {
        zone: {
            "zoneId": approved.zone_ids[zone],
            "zoneName": approved.zone_names[zone],
            "ssl": "strict",
            "alwaysOnline": False,
            "dns": {host: {"origin": approved.origin_ipv4, "proxied": True} for host in subjects},
            "originPulls": dict.fromkeys(subjects, approved.certificate_ids[zone][generation]),
        }
        for zone, subjects in approved.certificate_subjects.items()
    }
    # Compare canonical bytes so integers cannot substitute for boolean fields.
    require(encode(captured) == encode(expected), "droplet-edge-associations-changed")
    return digest(captured)


def prove_source_firewall(
    plan: ApprovedHostPlan,
    endpoint: Endpoint,
    firewall_id: str,
    closed: Document,
    captured: Document,
) -> str:
    """Prove the one enrolled firewall is settled with only the approved HTTPS addition."""
    identity = endpoint.provider
    require(
        plan.role == endpoint.allocation.role == "source"
        and plan.run_id == endpoint.allocation.run_id
        and sha256(plan.project_id.encode()).hexdigest() == identity.project_id_sha256
        and str(UUID(firewall_id)) == firewall_id,
        "droplet-edge-provider-binding-changed",
    )
    # Both inputs come from the full effective attachment list, including tags.
    for observation in (closed, captured):
        droplet = observation["droplet"]
        require(
            droplet["id"] == identity.droplet_id
            and droplet["ipv4"] == identity.ipv4
            and droplet["name"] == plan.name
            and droplet["status"] == "active"
            and droplet["ipv6"] is False
            and observation["projectMembership"]
            == {"project": plan.project_id, "resources": [f"do:droplet:{identity.droplet_id}"]}
            and len(observation["firewalls"]) == 1,
            "droplet-edge-provider-binding-changed",
        )
        firewall = observation["firewalls"][0]
        require(
            firewall["id"] == firewall_id
            and firewall["name"] == plan.name
            and firewall["droplet_ids"] == [identity.droplet_id]
            and firewall["tags"] == []
            and firewall["settled"] is True,
            "droplet-edge-provider-binding-changed",
        )
    before, after = closed["firewalls"][0], captured["firewalls"][0]
    ssh = before["inbound_rule"]
    require(
        len(ssh) == 1
        and set(ssh[0]) == {"protocol", "port_range", "source_addresses"}
        and ssh[0]["protocol"] == "tcp"
        and ssh[0]["port_range"] == "22"
        and _address_set(ssh[0]["source_addresses"], admin=True) == frozenset(plan.admin_cidrs)
        and sorted(encode(row) for row in before["outbound_rule"])
        == sorted(encode(row) for row in after["outbound_rule"]),
        "droplet-edge-provider-baseline-changed",
    )
    edge = [rule for rule in after["inbound_rule"] if rule != ssh[0]]
    require(
        len(after["inbound_rule"]) == len(ssh) + len(edge)
        and len(edge) == 1
        and set(edge[0]) == {"protocol", "port_range", "source_addresses"}
        and edge[0]["port_range"] == "443"
        and edge[0]["protocol"] == "tcp"
        and _address_set(edge[0]["source_addresses"], admin=False)
        == frozenset(cidr for ranges in proxy_ranges().values() for cidr in ranges),
        "droplet-edge-provider-https-changed",
    )
    return digest({"closed": closed, "released": captured})


@dataclass(frozen=True)
class SourceIngressEvidence:
    fixture: bytes
    policy: bytes
    approved_plan: ApprovedHostPlan
    firewall_id: str
    closed_provider: Document
    provider: Document
    proxy: Document
    ordinary_policy: Document
    handoff_sha256: str
    launch_sha256: str


def prepare_source_ingress(
    inputs: AdapterInputs,
    endpoint: Endpoint,
    evidence: SourceIngressEvidence,
    execute: ReadExecutor,
) -> Document:
    """Prepare the root review from independent captures, without changing any fence."""
    scope, action = inputs.open(EDGE_PHASES)
    host = require_endpoint(endpoint, scope, action)
    subjects = prepare_edge_proof(inputs, evidence.fixture, evidence.policy)
    observed = inspect_host(inputs, endpoint, execute)
    artifact = scope["candidate"]["hostAgentSha256"]
    require(
        subjects.origin_ipv4 == endpoint.provider.ipv4
        and observed["state"]
        == {"artifactSha256": artifact, "publication": "enabled", "launchPresent": True},
        "droplet-edge-source-not-enabled",
    )
    return {
        "format": REVIEW_FORMAT,
        "artifactSha256": artifact,
        "bootSha256": observed["bootSha256"],
        "targetSha256": digest(host["target"]),
        "launchRecordSha256": evidence.launch_sha256,
        "handoffSha256": evidence.handoff_sha256,
        "closedPolicySha256": digest({"nftables": firewall_rows(evidence.ordinary_policy, POLICY)}),
        "edgeSha256": prove_edge_associations(subjects, evidence.proxy, generation="primary"),
        "firewallSha256": prove_source_firewall(
            evidence.approved_plan,
            endpoint,
            evidence.firewall_id,
            evidence.closed_provider,
            evidence.provider,
        ),
    }
