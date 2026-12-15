"""Release only the enrolled Source's temporary web fence."""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Iterable, Iterator
from hashlib import sha256
from ipaddress import (
    IPv4Network,
    IPv6Network,
    collapse_addresses,
    ip_address,
    ip_network,
    summarize_address_range,
)
from itertools import chain
from pathlib import Path

from lowerduckpond_static_host_agent import source_bootstrap
from lowerduckpond_static_host_agent.durable import DurableDirectory
from lowerduckpond_static_host_agent.host_restore_gate import require_restore_admission
from lowerduckpond_static_host_agent.installed_routing import (
    SOURCE_BOOTSTRAP,
    installed_projection,
    require_role,
)

from scripts.m3_12_contracts import Document, digest, encode, require
from scripts.m3_12_droplet_observe import _command, _restore_firewall, publication_state
from scripts.m3_12_native import require_current_caddy

REVIEW_FORMAT = "lowerduckpond-m3-12-source-ingress-v1"
REVIEW_FIELDS = {
    "artifactSha256",
    "bootSha256",
    "closedPolicySha256",
    "edgeSha256",
    "firewallSha256",
    "handoffSha256",
    "launchRecordSha256",
    "targetSha256",
}
NETWORKS = Path(__file__).resolve().parents[1] / "platform/cloudflare-networks.json"
POLICY = "lowerduckpond"
GATE = "lowerduckpond_restore"


def proxy_ranges() -> dict[str, list[str]]:
    policy = json.loads(NETWORKS.read_bytes())
    result = {}
    for protocol, version in (("ip", 4), ("ip6", 6)):
        rows = policy[f"cloudflare_ipv{version}_cidrs"] + policy[f"retiring_ipv{version}_cidrs"]
        networks = sorted(ip_network(row) for row in rows)
        require(
            bool(networks)
            and len(set(networks)) == len(networks)
            and all(network.version == version and network.prefixlen for network in networks),
            "droplet-ingress-proxy-ranges-invalid",
        )
        result[protocol] = [str(network) for network in networks]
    return result


def firewall_rows(value: Document, table: str) -> list[Document]:
    rows = []
    for row in value["nftables"]:
        name, body = next(iter(row.items()))
        if body.get("family") == "inet" and (
            body.get("table") == table or (name == "table" and body.get("name") == table)
        ):
            rows.append({name: {key: val for key, val in body.items() if key != "handle"}})
    return rows


def _networks(entries: list[object]) -> Iterator[IPv4Network | IPv6Network]:
    for entry in entries:
        if isinstance(entry, str):
            yield ip_network(entry)
        elif isinstance(entry, dict) and set(entry) == {"prefix"}:
            prefix = entry["prefix"]
            yield ip_network(f"{prefix['addr']}/{prefix['len']}")
        elif isinstance(entry, dict) and set(entry) == {"range"}:
            first, last = entry["range"]
            yield from summarize_address_range(ip_address(first), ip_address(last))
        else:
            raise ValueError("droplet-ingress-rule-changed")


def _address_space(networks: Iterable[IPv4Network | IPv6Network]) -> list[str]:
    rows = list(networks)
    return [
        str(row)
        for row in chain(
            collapse_addresses(row for row in rows if isinstance(row, IPv4Network)),
            collapse_addresses(row for row in rows if isinstance(row, IPv6Network)),
        )
    ]


def _matches(expression: list[Document], protocol: str, ranges: list[str]) -> bool:
    sources, port, state, verdict = expression
    match = sources["match"]
    return (
        match["op"] == "=="
        and match["left"] == {"payload": {"protocol": protocol, "field": "saddr"}}
        and _address_space(_networks(match["right"]["set"]))
        == _address_space(ip_network(cidr) for cidr in ranges)
        and port
        == {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                "right": 443,
            }
        }
        and state == {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}}
        and verdict == {"accept": None}
    )


def _release_state(value: Document, closed_sha: str, ranges: dict[str, list[str]]) -> str:
    rules = firewall_rows(value, POLICY)
    base, opened = [], set()
    labels = {f"ldp-source-edge-{protocol}": protocol for protocol in ranges}
    for row in rules:
        rule = row.get("rule", {})
        protocol = labels.get(rule.get("comment"))
        if protocol is None:
            base.append(row)
            continue
        require(
            protocol not in opened
            and rule["chain"] == "input"
            and _matches(rule["expr"], protocol, ranges[protocol]),
            "droplet-ingress-rule-changed",
        )
        opened.add(protocol)
    require(
        digest({"nftables": base}) == closed_sha
        and any(
            row.get("chain", {}).get("name") == "input"
            and row["chain"].get("policy") == "drop"
            and row["chain"].get("hook") == "input"
            for row in base
        ),
        "droplet-ingress-ordinary-policy-changed",
    )
    gate = firewall_rows(value, GATE)
    if not opened and _restore_firewall({"nftables": gate}):
        return "closed"
    require(opened == ranges.keys() and not gate, "droplet-ingress-partial-or-unfenced")
    return "released"


def release_policy(closed_sha: str) -> str:
    """Apply fixed proxy-only HTTPS allows and remove the temporary drop atomically."""
    ranges = proxy_ranges()

    def readback() -> str:
        value = json.loads(_command("/usr/sbin/nft", "--json", "list", "ruleset"))
        return _release_state(value, closed_sha, ranges)

    if readback() == "closed":
        commands = [
            f"add rule inet {POLICY} input {protocol} saddr {{ {', '.join(networks)} }} "
            f'tcp dport 443 ct state new accept comment "ldp-source-edge-{protocol}"'
            for protocol, networks in ranges.items()
        ]
        commands.append(f"destroy table inet {GATE}")
        subprocess.run(
            ["/usr/sbin/nft", "--file", "-"],
            input=("\n".join(commands) + "\n").encode("ascii"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )
    require(readback() == "released", "droplet-ingress-release-unverified")
    return "released"


def require_review(artifact: str, reviewed: str, *, owner: int) -> str:
    """Reopen root-custodied provider evidence, launch, role and current-boot health."""
    require(re.fullmatch(r"[0-9a-f]{64}", reviewed) is not None, "droplet-ingress-review-changed")
    with DurableDirectory.open(
        source_bootstrap.AUTHORITY, expected_owner=owner, expected_directory_mode=0o700
    ) as view:
        raw = source_bootstrap._read(view, f"source-ingress-{reviewed}.json", owner)
        review = json.loads(raw)
        handoff = source_bootstrap._read(view, SOURCE_BOOTSTRAP, owner)
        require(
            sha256(raw).hexdigest() == reviewed
            and encode(review) == raw
            and set(review) == {"format", *REVIEW_FIELDS}
            and review["format"] == REVIEW_FORMAT
            and all(
                isinstance(review[key], str) and re.fullmatch(r"[0-9a-f]{64}", review[key])
                for key in REVIEW_FIELDS
            )
            and review["artifactSha256"] == artifact
            and review["handoffSha256"] == sha256(handoff).hexdigest(),
            "droplet-ingress-review-changed",
        )
        document, routing = source_bootstrap._document(handoff)
        source_bootstrap._require_source_identity(
            document, routing, artifact, owner=owner, reviewed_boot=review["bootSha256"]
        )
        require_role(routing, "source", owner=owner)
        receipt = source_bootstrap._require_launched_source(view, routing, artifact, owner)
        require(
            receipt["launchRecordSha256"] == review["launchRecordSha256"]
            and routing.source_target == review["targetSha256"]
            and installed_projection(owner=owner) == routing
            and publication_state(owner) == "enabled",
            "droplet-ingress-source-changed",
        )
    require_restore_admission()
    require_current_caddy()
    return str(review["closedPolicySha256"])
