from __future__ import annotations

import pytest

from scripts import m3_12_canary_firewall as firewall
from scripts.m3_12_contracts import Document, ValidationError


def rule(direction: str, protocol: str, port: str, addresses: list[str]) -> Document:
    return {
        "protocol": protocol,
        "ports": port,
        "action": "allow",
        direction: {"addresses": addresses},
    }


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "api-icmp",
        "wrong-admin",
        "world",
        "tag",
        "duplicate",
        "egress",
        "tcp-all",
        "icmp-port",
    ],
)
def test_exact_provider_policy(fault: str) -> None:
    admin, web = ["192.0.2.30/32"], ["198.51.100.0/24", "2001:db8::/32"]
    inbound = [
        rule("sources", "tcp", "22", admin),
        rule("sources", "tcp", "80", web),
        rule("sources", "tcp", "443", web),
    ]
    outbound = [
        rule("destinations", protocol, port, sorted(firewall.WORLD))
        for protocol, port in firewall.OUTBOUND
    ]
    if fault in {"api-icmp", "icmp-port"}:
        next(row for row in outbound if row["protocol"] == "icmp")["ports"] = (
            "0" if fault == "api-icmp" else "80"
        )
    elif fault == "tcp-all":
        next(row for row in outbound if row["protocol"] == "tcp")["ports"] = "0"
    elif fault == "wrong-admin":
        inbound[0]["sources"]["addresses"] = ["192.0.2.31/32"]
    elif fault == "world":
        inbound[2]["sources"]["addresses"] = ["0.0.0.0/0"]
    elif fault == "tag":
        inbound[2]["sources"]["tags"] = ["other-target"]
    elif fault == "duplicate":
        inbound.append(inbound[0])
    elif fault == "egress":
        outbound.pop()
    row = {"inbound_rules": inbound, "outbound_rules": outbound}
    if fault in {"none", "api-icmp"}:
        one = firewall.verify_provider_firewall(row, admin=admin, cloudflare=web)
        assert one
        next(row for row in outbound if row["protocol"] == "icmp")["ports"] = (
            "" if fault == "api-icmp" else "0"
        )
        inbound.reverse()
        outbound.reverse()
        assert firewall.verify_provider_firewall(row, admin=admin, cloudflare=web[::-1]) == one
    else:
        error = {
            "wrong-admin": "ssh-sources-changed",
            "world": "web-sources-changed",
            "tag": "nonaddress-rule",
            "duplicate": "rule-duplicate",
            "egress": "outbound-rule-set-changed",
            "tcp-all": "outbound-rule-set-changed",
            "icmp-port": "outbound-rule-set-changed",
        }[fault]
        with pytest.raises(ValidationError, match="canary-firewall-" + error):
            firewall.verify_provider_firewall(row, admin=admin, cloudflare=web)
