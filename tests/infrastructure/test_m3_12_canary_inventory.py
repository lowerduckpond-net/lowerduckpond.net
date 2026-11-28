"""Test reconciliation of three independent canary inventory views."""

from collections.abc import Callable
from copy import deepcopy

import pytest

from scripts import m3_12_canary_firewall as firewall
from scripts import m3_12_canary_inventory as scope
from scripts.m3_11_unattended.http import Api, Response, require_request
from scripts.m3_11_unattended.model import LifecycleError
from scripts.m3_12_contracts import CANARY_DROPLET, Document, ValidationError, digest, encode

from .test_m3_12_canary_firewall import rule
from .test_m3_12_contracts import fixture_time, proof

PROJECT = "2d1c1a69-d3dd-4eca-bb3f-cea6a9d7f158"
PUBLIC = "192.0.2.3"
RESERVED = "192.0.2.4"


@pytest.mark.parametrize(
    ("fault", "error"),
    [
        ("none", None),
        ("verified-firewall", None),
        ("racing", "provider-changed"),
        ("stale", "provider-changed"),
        ("incomplete", "provider-incomplete"),
        ("membership", "provider-scope"),
        ("state-ip", "state-scope"),
        ("firewall", "firewall-scope"),
        ("bucket", "storage-scope"),
        ("pin", "guest-scope"),
        ("metadata", "guest-scope"),
    ],
)
def test_canary_inventory_agrees_across_readers(fault: str, error: str | None) -> None:
    backup = {"name": "fixture-backups", "region": "nyc3"}
    archive = {"name": "fixture-archives", "region": "nyc3"}
    provider: Document = {
        "observedAt": fixture_time(1),
        "reads": dict.fromkeys(scope.PROVIDER_READS, "verified-http-200"),
        "project": {"id": PROJECT, "environment": "Production"},
        "droplet": {"id": CANARY_DROPLET, "status": "active", "ipv4": [PUBLIC, RESERVED]},
        "reservedAddress": {"address": RESERVED, "attachedDropletId": CANARY_DROPLET},
        "attachedFirewalls": [
            {"id": "fixture-firewall", "settled": True, "attachedIds": [CANARY_DROPLET]}
        ],
        "membership": {
            "droplets": [f"do:droplet:{CANARY_DROPLET}"],
            "allSettled": True,
            "configuredBackupMember": fault != "membership",
            "configuredArchiveMember": True,
        },
    }
    if fault == "verified-firewall":
        provider["attachedFirewalls"][0]["verifiedPolicySha256"] = proof("reviewed-policy")
    if fault == "incomplete":
        provider["reads"]["account"] = "read-failed"
    after = deepcopy(provider)
    after["observedAt"] = fixture_time(1 if fault == "stale" else 3)
    if fault == "racing":
        after["membership"]["allSettled"] = False
    guest = {
        "metadata": {
            "dropletId": CANARY_DROPLET,
            "ipv4": "192.0.2.99" if fault == "metadata" else PUBLIC,
        },
        "hostIdentity": {"hostKeySha256": proof("other" if fault == "pin" else "pin")},
    }
    state = {
        "edgeRolloutPhase": "enforced",
        "bindings": {
            **{key: {"project": PROJECT} for key in scope.PROJECT_BINDINGS},
            scope.DROPLET: {"id": str(CANARY_DROPLET)},
            scope.RESERVED: {"ip_address": PUBLIC if fault == "state-ip" else RESERVED},
            scope.ASSIGNMENT: {"droplet_id": str(CANARY_DROPLET), "ip_address": RESERVED},
            scope.FIREWALL: {"id": "other" if fault == "firewall" else "fixture-firewall"},
            scope.BACKUP: archive if fault == "bucket" else backup,
            scope.ARCHIVE: archive,
        },
    }

    def check() -> dict[str, object]:
        return scope.observe_scope(
            provider,
            guest,
            state,
            after,
            guest_observed_at=fixture_time(2),
            ssh_pin_sha256=proof("pin"),
            backup_binding=backup,
            archive_binding=archive,
        )

    if error:
        with pytest.raises(ValidationError, match="canary-inventory-" + error):
            check()
        return
    result = check()
    assert result["stateSha256"] == digest(state)
    assert result["hostIdentity"] == guest["hostIdentity"]
    assert result["addressSetSha256"] == digest([PUBLIC, RESERVED])
    if fault == "verified-firewall":
        assert result["verifiedProviderFirewallSha256"] == proof("reviewed-policy")
    else:
        assert "verifiedProviderFirewallSha256" not in result


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "wrong-account",
        "unauthorized-account",
        "forbidden-account",
        "forbidden",
        "paginated",
        "foreign-host",
        "reviewed-firewall",
        "firewall-drift",
    ],
)
def test_provider_scope_collects_exact_reads_and_rejects_partial_scope(fault: str) -> None:
    team = "00000000-0000-4000-8000-000000000001"
    foreign_team = "00000000-0000-4000-8000-000000000002"
    docs: dict[str, dict[str, object]] = {
        "/v2/account": {
            "account": {
                "status": "active",
                "team": {"uuid": foreign_team if fault == "wrong-account" else team},
            }
        },
        f"/v2/projects/{PROJECT}": {
            "project": {"id": PROJECT, "name": "lowerduckpond.net", "environment": "Production"}
        },
        f"/v2/projects/{PROJECT}/resources?per_page=200": {
            "links": {"pages": {"next": "ignored"} if fault == "paginated" else {}},
            "resources": [
                {"urn": urn, "status": "ok"}
                for urn in [f"do:droplet:{CANARY_DROPLET}", "do:space:backup", "do:space:archive"]
            ],
        },
        f"/v2/droplets/{CANARY_DROPLET}": {
            "droplet": {
                "id": CANARY_DROPLET,
                "status": "active",
                "vcpus": 1,
                "memory": 2048,
                "size_slug": "fixture",
                "region": {"slug": "nyc1"},
                "networks": {"v4": [{"ip_address": PUBLIC, "type": "public"}]},
            }
        },
        f"/v2/reserved_ips/{RESERVED}": {
            "reserved_ip": {
                "ip": RESERVED,
                "droplet": {"id": 1 if fault == "foreign-host" else CANARY_DROPLET},
            }
        },
        f"/v2/droplets/{CANARY_DROPLET}/firewalls?per_page=200": {
            "firewalls": [
                {
                    "id": "firewall",
                    "droplet_ids": [CANARY_DROPLET],
                    "status": "succeeded",
                    "pending_changes": [],
                    "inbound_rules": [],
                    "outbound_rules": [],
                }
            ]
        },
    }
    policy = None
    if fault in {"reviewed-firewall", "firewall-drift"}:
        policy = scope.ReviewedFirewall(("192.0.2.30/32",), ("198.51.100.0/24",))
        firewall_path = f"/v2/droplets/{CANARY_DROPLET}/firewalls?per_page=200"
        docs[firewall_path] = {
            "firewalls": [
                {
                    "id": "firewall",
                    "droplet_ids": [CANARY_DROPLET],
                    "status": "succeeded",
                    "pending_changes": [],
                    "inbound_rules": [
                        rule(
                            "sources",
                            "tcp",
                            "22",
                            ["192.0.2.31/32"] if fault == "firewall-drift" else list(policy.admin),
                        ),
                        rule("sources", "tcp", "80", list(policy.cloudflare)),
                        rule("sources", "tcp", "443", list(policy.cloudflare)),
                    ],
                    "outbound_rules": [
                        rule("destinations", protocol, port, sorted(firewall.WORLD))
                        for protocol, port in firewall.OUTBOUND
                    ],
                }
            ],
        }
    reads: list[str] = []

    def get(path: str) -> Response:
        reads.append(path)
        status = 403 if fault == "forbidden" and path.endswith("/firewalls?per_page=200") else 200
        if path == "/v2/account":
            status = {"unauthorized-account": 401, "forbidden-account": 403}.get(fault, status)
        return Response(status, docs[path])

    def collect() -> Document:
        return scope.collect_production_scope(
            get,
            project=PROJECT,
            reserved_ipv4=RESERVED,
            backup_bucket="backup",
            archive_bucket="archive",
            team=team,
            reviewed_firewall=policy,
        )

    if fault == "none":
        actual = collect()
        assert actual["membership"]["configuredBackupMember"]
        assert actual["membership"]["configuredArchiveMember"]
        assert actual["attachedFirewalls"][0]["rulesSha256"] == digest([[], []])
        assert reads == list(docs)
    elif fault in {"unauthorized-account", "forbidden-account"}:
        with pytest.raises(
            ValidationError, match=f"canary-provider-account-read-{fault.split('-', maxsplit=1)[0]}"
        ):
            collect()
        assert reads == ["/v2/account"]
    elif fault == "reviewed-firewall":
        observed = collect()["attachedFirewalls"][0]
        assert observed["verifiedPolicySha256"] != observed["rulesSha256"]
        before = collect()
        after = deepcopy(before)
        del after["attachedFirewalls"][0]["verifiedPolicySha256"]
        assert scope.provider_identity(before) == scope.provider_identity(after)
    elif fault == "firewall-drift":
        with pytest.raises(ValidationError, match="canary-firewall-ssh-sources-changed"):
            collect()
    else:
        with pytest.raises(ValidationError, match="canary-provider-"):
            collect()
        if fault == "wrong-account":
            assert reads == ["/v2/account"]


@pytest.mark.parametrize("fault", ["none", "state-changed", "mutation"])
def test_collect_scope_brackets_readers_and_forbids_mutations(
    monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    calls: list[str] = []
    state = {"serial": 9}
    guest = {"observed": True}
    target = scope.ProductionScope(
        PROJECT, RESERVED, "fixture-team", proof("pin"), {"name": "back"}, {"name": "archive"}
    )

    def request(self: Api, method: str, path: str) -> Response:
        require_request(method, None)
        assert self.origin == "https://api.digitalocean.com"
        assert method == "GET" and path == "/v2/account"
        calls.append("get")
        return Response(200, {"observed": True})

    def collect(get: Callable[[str], Response], **_target: object) -> Document:
        return get("/v2/account").body

    def get_state() -> Document:
        calls.append("state")
        return state

    def get_guest() -> tuple[str, Document]:
        calls.append("guest")
        if fault == "state-changed":
            state["serial"] += 1
        if fault == "mutation":
            require_request("POST", {})
        return fixture_time(2), guest

    def verify(
        before: Document, seen_guest: Document, seen_state: Document, after: Document, **_: object
    ) -> Document:
        calls.append("verify")
        assert before == after == {"observed": True}
        assert seen_guest == guest and seen_state == {"serial": 9}
        return {"scopeSha256": proof("reconciled")}

    monkeypatch.setattr(Api, "request", request)
    monkeypatch.setattr(scope, "collect_production_scope", collect)
    monkeypatch.setattr(scope, "observe_scope", verify)

    def run() -> Document:
        return scope.collect_verified_scope(
            "synthetic-token", target, read_state=get_state, observe_pinned_guest=get_guest
        )

    if fault == "none":
        assert run() == {"scopeSha256": proof("reconciled")}
        assert calls == ["get", "state", "guest", "state", "get", "verify"]
    elif fault == "state-changed":
        with pytest.raises(ValidationError, match="canary-inventory-state-changed"):
            run()
        assert calls == ["get", "state", "guest", "state"]
    else:
        with pytest.raises(LifecycleError, match="read-only validation"):
            run()
        assert calls == ["get", "state", "guest"]


@pytest.mark.parametrize("fault", ["none", "duplicate", "indexed", "lineage", "output"])
def test_project_state_keeps_only_fixed_bindings(fault: str) -> None:
    serial = 9
    values = {
        "project": PROJECT,
        "id": str(CANARY_DROPLET),
        "ip_address": RESERVED,
        "droplet_id": CANARY_DROPLET,
        "name": "fixture-bucket",
        "region": "nyc3",
    }
    rows: list[Document] = []
    for address, fields in scope.STATE_FIELDS.items():
        module, resource_type, name = (
            address.rsplit(".", 2) if address.count(".") > 1 else (None, *address.split("."))
        )
        rows.append(
            {
                "mode": "managed",
                "module": module,
                "type": resource_type,
                "name": name,
                "instances": [
                    {
                        "attributes": {
                            **{key: values[key] for key in fields},
                            "unrelated": "synthetic-sensitive-state",
                        }
                    }
                ],
            }
        )
    if fault == "duplicate":
        rows.append(deepcopy(rows[0]))
    if fault == "indexed":
        rows[0]["instances"][0]["index_key"] = 0
    raw = encode(
        {
            "resources": rows,
            "serial": serial,
            "lineage": "00000000-0000-4000-8000-000000000003" if fault == "lineage" else PROJECT,
            "outputs": {
                "backup_bucket_name": {"value": "fixture-bucket"},
                "archive_bucket_name": {"value": "fixture-bucket"},
                "reserved_ip_address": {"value": RESERVED},
                "edge_rollout_phase": {"value": "staged" if fault == "output" else "enforced"},
            },
        }
    )
    if fault != "none":
        with pytest.raises(ValidationError, match="canary-state-"):
            scope.project_production_state(raw, expected_lineage=PROJECT)
        return
    result = scope.project_production_state(raw, expected_lineage=PROJECT)
    assert result["backend"] == scope.PRODUCTION_BACKEND
    assert result["serial"] == serial
    assert result["bindings"][scope.ASSIGNMENT]["droplet_id"] == str(CANARY_DROPLET)
    assert b"synthetic-sensitive-state" not in encode(result)
