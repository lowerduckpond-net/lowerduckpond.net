"""Test reconciliation of three independent canary inventory views."""

from copy import deepcopy

import pytest

from scripts import m3_12_canary_inventory as scope
from scripts.m3_11_unattended.http import Response
from scripts.m3_12_contracts import CANARY_DROPLET, Document, ValidationError, digest

from .test_m3_12_contracts import fixture_time, proof

PROJECT = "2d1c1a69-d3dd-4eca-bb3f-cea6a9d7f158"
PUBLIC = "192.0.2.3"
RESERVED = "192.0.2.4"


@pytest.mark.parametrize(
    ("fault", "error"),
    [
        ("none", None),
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


@pytest.mark.parametrize(
    "fault", ["none", "wrong-account", "forbidden", "paginated", "foreign-host"]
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
    reads: list[str] = []

    def get(path: str) -> Response:
        reads.append(path)
        status = 403 if fault == "forbidden" and path.endswith("/firewalls?per_page=200") else 200
        return Response(status, docs[path])

    def collect() -> Document:
        return scope.collect_production_scope(
            get,
            project=PROJECT,
            reserved_ipv4=RESERVED,
            backup_bucket="backup",
            archive_bucket="archive",
            team=team,
        )

    if fault == "none":
        actual = collect()
        assert actual["membership"]["configuredBackupMember"]
        assert actual["membership"]["configuredArchiveMember"]
        assert actual["attachedFirewalls"][0]["rulesSha256"] == digest([[], []])
        assert reads == list(docs)
    else:
        with pytest.raises(ValidationError, match="canary-provider-"):
            collect()
        if fault == "wrong-account":
            assert reads == ["/v2/account"]
