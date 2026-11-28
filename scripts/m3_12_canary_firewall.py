"""Compare the attached DigitalOcean firewall to reviewed production edge policy."""

from __future__ import annotations

from ipaddress import ip_network
from typing import TYPE_CHECKING

from scripts.m3_12_contracts import ValidationError, digest, require

if TYPE_CHECKING:
    from scripts.m3_12_contracts import Document

WORLD = frozenset({"0.0.0.0/0", "::/0"})
OUTBOUND = frozenset(
    {("icmp", ""), ("tcp", "53"), ("udp", "53"), ("udp", "123"), ("tcp", "80"), ("tcp", "443")}
)


def _networks(raw: object) -> frozenset[str]:
    if not isinstance(raw, list):
        raise ValidationError("canary-firewall-addresses-invalid")
    values = [str(ip_network(item, strict=True)) for item in raw if isinstance(item, str)]
    require(
        len(values) == len(set(values)) == len(raw) and bool(values),
        "canary-firewall-addresses-invalid",
    )
    return frozenset(values)


def _rules(rows: object, direction: str) -> dict[tuple[str, str], frozenset[str]]:
    if not isinstance(rows, list):
        raise ValidationError("canary-firewall-rules-invalid")
    rules: dict[tuple[str, str], frozenset[str]] = {}
    for row in rows:
        require(
            isinstance(row, dict)
            and set(row) <= {"ports", "protocol", "action", direction}
            and row.get("action", "allow") == "allow"
            and isinstance(row.get("protocol"), str)
            and isinstance(row.get("ports", ""), str),
            "canary-firewall-rule-invalid",
        )
        address_scope = row.get(direction)
        require(
            isinstance(address_scope, dict)
            and all(key == "addresses" or value == [] for key, value in address_scope.items()),
            "canary-firewall-nonaddress-rule",
        )
        protocol, ports = row["protocol"], row.get("ports", "")
        # DigitalOcean GET returns "0" for ICMP, which has no ports.
        key = (protocol, "" if protocol == "icmp" and ports == "0" else ports)
        require(key not in rules, "canary-firewall-rule-duplicate")
        rules[key] = _networks(address_scope.get("addresses"))
    return rules


def verify_provider_firewall(row: Document, *, admin: list[str], cloudflare: list[str]) -> str:
    """Read rule policy, not just membership; the caller verifies attached identity."""
    ssh, web = _networks(admin), _networks(cloudflare)
    require(not (ssh | web) & WORLD, "canary-firewall-reviewed-input-open")
    inbound = _rules(row.get("inbound_rules"), "sources")
    outbound = _rules(row.get("outbound_rules"), "destinations")
    require(
        inbound.keys() == {("tcp", "22"), ("tcp", "80"), ("tcp", "443")},
        "canary-firewall-inbound-rule-set-changed",
    )
    require(inbound[("tcp", "22")] == ssh, "canary-firewall-ssh-sources-changed")
    require(
        inbound[("tcp", "80")] == inbound[("tcp", "443")] == web,
        "canary-firewall-web-sources-changed",
    )
    require(outbound.keys() == OUTBOUND, "canary-firewall-outbound-rule-set-changed")
    require(
        all(destinations == WORLD for destinations in outbound.values()),
        "canary-firewall-outbound-destinations-changed",
    )
    return digest(
        [
            [[*key, sorted(values)] for key, values in sorted(direction.items())]
            for direction in (inbound, outbound)
        ]
    )
