"""Cross-check independent production observations before canary enrollment.

This is not a credential reader, target writer, or live-preflight receipt
producer. Collection, candidate review, and action admission remain separate.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from http import HTTPStatus
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, cast
from uuid import UUID

from lowerduckpond_static_contracts import decode_json_object

from scripts.m3_11_unattended.http import Api, read_only_requests
from scripts.m3_12_canary_firewall import verify_provider_firewall
from scripts.m3_12_contracts import (
    CANARY_DROPLET,
    CANARY_PROJECT_SHA,
    digest,
    encode,
    instant,
    require,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from scripts.m3_11_unattended.http import Response
    from scripts.m3_12_contracts import Document

DROPLET = "module.host.digitalocean_droplet.host"
FIREWALL = "module.host.digitalocean_firewall.host"
RESERVED = "module.host.digitalocean_reserved_ip.host"
ASSIGNMENT = "module.host.digitalocean_reserved_ip_assignment.host"
BACKUP = "module.storage.digitalocean_spaces_bucket.backups"
ARCHIVE = "module.tenant_archives.digitalocean_spaces_bucket.archives"
PROVIDER_READS = frozenset(
    {"account", "project", "membership", "host", "address", "attachedFirewall"}
)
PROJECT_BINDINGS = (
    "digitalocean_project_resources.host",
    "digitalocean_project_resources.production",
)


def observe_scope(  # noqa: PLR0913 - independently supplied scope observations
    provider_before: Document,
    guest: Document,
    state: Document,
    provider_after: Document,
    *,
    guest_observed_at: str,
    ssh_pin_sha256: str,
    backup_binding: Document,
    archive_binding: Document,
) -> Document:
    """Bind provider, decrypted state, and strictly pinned guest observations.

    Inputs must come from the actual independent readers for this invocation.
    Firewall policy is reported only when it was compared to reviewed inputs.
    Nothing here asserts restore or launch readiness.
    """
    before = {key: value for key, value in provider_before.items() if key != "observedAt"}
    after = {key: value for key, value in provider_after.items() if key != "observedAt"}
    require(
        before == after
        and instant(provider_before["observedAt"])
        < instant(guest_observed_at)
        < instant(provider_after["observedAt"]),
        "canary-inventory-provider-changed",
    )
    require(
        after["reads"] == dict.fromkeys(PROVIDER_READS, "verified-http-200"),
        "canary-inventory-provider-incomplete",
    )
    project, droplet = after["project"], after["droplet"]
    reserved, membership = after["reservedAddress"], after["membership"]
    project_id = project["id"]
    bindings = state["bindings"]
    require(
        sha256(project_id.encode("ascii")).hexdigest() == CANARY_PROJECT_SHA
        and project["environment"] == "Production"
        and droplet["id"] == CANARY_DROPLET
        and droplet["status"] == "active"
        and membership["droplets"] == [f"do:droplet:{CANARY_DROPLET}"]
        and membership["allSettled"] is True
        and membership["configuredBackupMember"] is True
        and membership["configuredArchiveMember"] is True,
        "canary-inventory-provider-scope",
    )
    address = reserved["address"]
    require(
        all(bindings[key] == {"project": project_id} for key in PROJECT_BINDINGS)
        and bindings[DROPLET] == {"id": str(CANARY_DROPLET)}
        and reserved["attachedDropletId"] == CANARY_DROPLET
        and bindings[RESERVED] == {"ip_address": address}
        and bindings[ASSIGNMENT] == {"droplet_id": str(CANARY_DROPLET), "ip_address": address}
        and state["edgeRolloutPhase"] == "enforced",
        "canary-inventory-state-scope",
    )
    firewalls = after["attachedFirewalls"]
    require(
        len(firewalls) == 1
        and firewalls[0]["settled"] is True
        and firewalls[0]["attachedIds"] == [CANARY_DROPLET]
        and bindings[FIREWALL] == {"id": firewalls[0]["id"]},
        "canary-inventory-firewall-scope",
    )
    require(
        bindings[BACKUP] == backup_binding
        and bindings[ARCHIVE] == archive_binding
        and bindings[BACKUP] != bindings[ARCHIVE],
        "canary-inventory-storage-scope",
    )
    require(
        guest["metadata"]["dropletId"] == CANARY_DROPLET
        and guest["metadata"]["ipv4"] in droplet["ipv4"]
        and guest["hostIdentity"]["hostKeySha256"] == ssh_pin_sha256,
        "canary-inventory-guest-scope",
    )
    policy = firewalls[0].get("verifiedPolicySha256")
    identity = provider_identity(after)
    return {
        "format": "lowerduckpond-m3-12-canary-inventory-observation-v1",
        **({"verifiedProviderFirewallSha256": policy} if policy is not None else {}),
        "providerIdentitySha256": identity,
        "metadataIdentitySha256": digest(guest["metadata"]),
        "stateSha256": digest(state),
        "addressSetSha256": digest(sorted({address, *droplet["ipv4"]})),
        "hostIdentity": guest["hostIdentity"],
    }


def provider_identity(provider: Document) -> str:
    """Keep the prior identity stable when adding supplemental policy proof."""
    return digest(
        {
            **{key: value for key, value in provider.items() if key != "observedAt"},
            "attachedFirewalls": [
                {key: value for key, value in row.items() if key != "verifiedPolicySha256"}
                for row in provider["attachedFirewalls"]
            ],
        }
    )


def collect_production_scope(  # noqa: PLR0913 - independent production identity inputs
    get: Callable[[str], Response],
    *,
    project: str,
    reserved_ipv4: str,
    backup_bucket: str,
    archive_bucket: str,
    team: str,
    reviewed_firewall: ReviewedFirewall | None = None,
) -> Document:
    """Read fixed provider endpoints and keep only secret-free identity and scope."""
    require(
        sha256(project.encode("ascii")).hexdigest() == CANARY_PROJECT_SHA
        and str(IPv4Address(reserved_ipv4)) == reserved_ipv4
        and backup_bucket != archive_bucket
        and bool(team),
        "canary-provider-target-invalid",
    )
    paths = {
        "account": "/v2/account",
        "project": f"/v2/projects/{project}",
        "membership": f"/v2/projects/{project}/resources?per_page=200",
        "host": f"/v2/droplets/{CANARY_DROPLET}",
        "address": f"/v2/reserved_ips/{reserved_ipv4}",
        "attachedFirewall": f"/v2/droplets/{CANARY_DROPLET}/firewalls?per_page=200",
    }
    docs: Document = {}
    for name, path in paths.items():
        response = get(path)
        failure = {
            HTTPStatus.UNAUTHORIZED: "unauthorized",
            HTTPStatus.FORBIDDEN: "forbidden",
            HTTPStatus.NOT_FOUND: "not-found",
        }.get(response.status, "failed")
        require(response.status == HTTPStatus.OK, f"canary-provider-{name}-read-{failure}")
        docs[name] = response.body
        if name == "account":
            account = docs[name]["account"]
            require(
                account["status"] == "active" and UUID(account["team"]["uuid"]) == UUID(team),
                "canary-provider-account-changed",
            )
        if name == "project":
            found = docs[name]["project"]
            require(
                found["id"] == project
                and found["name"] == "lowerduckpond.net"
                and found["environment"] == "Production",
                "canary-provider-project-changed",
            )
    resources = _single_page(docs["membership"], "resources")
    firewalls = _single_page(docs["attachedFirewall"], "firewalls")
    verified_policy = None
    if reviewed_firewall is not None:
        require(len(firewalls) == 1, "canary-provider-firewall-count")
        verified_policy = verify_provider_firewall(
            firewalls[0],
            admin=list(reviewed_firewall.admin),
            cloudflare=list(reviewed_firewall.cloudflare),
        )
    members = {entry["urn"] for entry in resources if entry["status"] == "ok"}
    guest = docs["host"]["droplet"]
    address = docs["address"]["reserved_ip"]
    require(
        guest["id"] == CANARY_DROPLET
        and guest["status"] == "active"
        and address["ip"] == reserved_ipv4
        and address["droplet"]["id"] == CANARY_DROPLET,
        "canary-provider-allocation-changed",
    )
    return {
        "observedAt": datetime.now(UTC).isoformat(timespec="microseconds"),
        "reads": dict.fromkeys(PROVIDER_READS, "verified-http-200"),
        "teamSha256": sha256(UUID(team).bytes).hexdigest(),
        "project": {"id": project, "environment": "Production"},
        "membership": {
            "allSettled": len(members) == len(resources),
            "droplets": sorted(urn for urn in members if urn.startswith("do:droplet:")),
            "configuredBackupMember": f"do:space:{backup_bucket}" in members,
            "configuredArchiveMember": f"do:space:{archive_bucket}" in members,
        },
        "droplet": {
            "id": guest["id"],
            "status": guest["status"],
            "ipv4": sorted(
                str(IPv4Address(ip["ip_address"]))
                for ip in guest["networks"]["v4"]
                if ip["type"] == "public"
            ),
            "vcpus": guest["vcpus"],
            "memoryMiB": guest["memory"],
            "size": guest["size_slug"],
            "region": guest["region"]["slug"],
        },
        "reservedAddress": {"address": reserved_ipv4, "attachedDropletId": CANARY_DROPLET},
        "attachedFirewalls": [
            {
                "id": row["id"],
                "attachedIds": sorted(row["droplet_ids"]),
                "settled": row["status"] == "succeeded" and not row["pending_changes"],
                "rulesSha256": digest([row["inbound_rules"], row["outbound_rules"]]),
                **({"verifiedPolicySha256": verified_policy} if verified_policy else {}),
            }
            for row in firewalls
        ],
    }


def _single_page(value: Document, key: str) -> list[Document]:
    rows = value[key]
    require(
        isinstance(rows, list)
        and not value.get("links", {}).get("pages", {}).get("next")
        and all(isinstance(row, dict) for row in rows),
        "canary-provider-scope-incomplete",
    )
    return cast("list[Document]", rows)


@dataclass(frozen=True)
class ReviewedFirewall:
    """Independently reviewed ingress sets, never derived from the firewall being checked."""

    admin: tuple[str, ...]
    cloudflare: tuple[str, ...]


@dataclass(frozen=True)
class ProductionScope:
    project: str
    reserved_ipv4: str
    team: str
    ssh_pin_sha256: str
    backup_binding: Document
    archive_binding: Document


def collect_verified_scope(
    token: str,
    target: ProductionScope,
    *,
    read_state: Callable[[], Document],
    observe_pinned_guest: Callable[[], tuple[str, Document]],
    reviewed_firewall: ReviewedFirewall | None = None,
) -> Document:
    """Reconcile live GETs bracketing the trusted state and pinned guest readers."""
    api = Api("https://api.digitalocean.com", token)

    def provider() -> Document:
        return collect_production_scope(
            lambda path: api.request("GET", path),
            project=target.project,
            reserved_ipv4=target.reserved_ipv4,
            backup_bucket=target.backup_binding["name"],
            archive_bucket=target.archive_binding["name"],
            team=target.team,
            reviewed_firewall=reviewed_firewall,
        )

    with read_only_requests():
        before = provider()
        state = deepcopy(read_state())
        observed_at, guest = observe_pinned_guest()
        require(
            encode(read_state()) == encode(state),
            "canary-inventory-state-changed",
        )
        after = provider()
    return observe_scope(
        before,
        guest,
        state,
        after,
        guest_observed_at=observed_at,
        ssh_pin_sha256=target.ssh_pin_sha256,
        backup_binding=target.backup_binding,
        archive_binding=target.archive_binding,
    )


PRODUCTION_BACKEND = "lowerduckpond-net-opentofu-state-1cafc69c/production/opentofu.tfstate"
MAX_STATE_BYTES = 16 * 1024 * 1024
STATE_FIELDS = {
    DROPLET: ("id",),
    FIREWALL: ("id",),
    RESERVED: ("ip_address",),
    ASSIGNMENT: ("ip_address", "droplet_id"),
    BACKUP: ("name", "region"),
    ARCHIVE: ("name", "region"),
    **dict.fromkeys(PROJECT_BINDINGS, ("project",)),
}


def project_production_state(raw: bytes, *, expected_lineage: str) -> Document:
    """Project only the binding fields from the fixed, decrypted production backend."""
    state = cast("Document", decode_json_object(raw, maximum_bytes=MAX_STATE_BYTES))
    lineage = UUID(state["lineage"])
    serial = state["serial"]
    require(
        lineage.int != 0
        and str(lineage) == expected_lineage
        and type(serial) is int
        and serial >= 0,
        "canary-state-lineage-changed",
    )
    bindings: Document = {}
    for row in state["resources"]:
        if row["mode"] != "managed":
            continue
        name = ".".join(part for part in (row.get("module"), row["type"], row["name"]) if part)
        if name not in STATE_FIELDS:
            continue
        instances = row["instances"]
        require(
            name not in bindings
            and len(instances) == 1
            and not {"deposed", "index_key"}.intersection(instances[0]),
            "canary-state-binding-ambiguous",
        )
        attributes = instances[0]["attributes"]
        bound = {key: attributes[key] for key in STATE_FIELDS[name]}
        if name == ASSIGNMENT and type(bound["droplet_id"]) is int:
            bound["droplet_id"] = str(bound["droplet_id"])
        require(
            all(isinstance(value, str) and value for value in bound.values()),
            "canary-state-binding-invalid",
        )
        bindings[name] = bound
    require(bindings.keys() == STATE_FIELDS.keys(), "canary-state-bindings-incomplete")
    outputs = state["outputs"]
    require(
        outputs["edge_rollout_phase"]["value"] == "enforced"
        and outputs["reserved_ip_address"]["value"] == bindings[RESERVED]["ip_address"]
        and outputs["backup_bucket_name"]["value"] == bindings[BACKUP]["name"]
        and outputs["archive_bucket_name"]["value"] == bindings[ARCHIVE]["name"],
        "canary-state-outputs-changed",
    )
    return {
        "backend": PRODUCTION_BACKEND,
        "lineage": str(lineage),
        "serial": serial,
        "bindings": bindings,
        "edgeRolloutPhase": "enforced",
    }
