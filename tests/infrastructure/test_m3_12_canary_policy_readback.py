"""Exercise the prior-scope and independent provider/backup comparison."""

from copy import deepcopy

import pytest

from scripts import m3_12_canary_policy_readback as readback
from scripts.m3_12_canary_inventory import provider_identity
from scripts.m3_12_contracts import Document, ValidationError, digest


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "provider-changed",
        "backup-refused",
        "policy-changed",
        "provider-before",
        "provider-after",
    ],
)
def test_policy_readback_has_no_state_credentials_or_success_on_drift(
    monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    provider = {
        "observedAt": "fixture",
        "attachedFirewalls": [
            {"id": "approved", "settled": True, "verifiedPolicySha256": "0" * 64}
        ],
    }
    scope = {
        "format": "lowerduckpond-m3-12-canary-inventory-observation-v1",
        "providerIdentitySha256": provider_identity(provider),
    }
    env = {
        "DIGITALOCEAN_TOKEN": "synthetic-provider",
        "SPACES_ACCESS_KEY_ID": "synthetic-spaces",
        "SPACES_SECRET_ACCESS_KEY": "synthetic-key",
        "ADMIN_SOURCE_CIDRS_JSON": '["192.0.2.30/32"]',
    }
    calls: list[str] = []

    def collect(*_args: object, **_kwargs: object) -> Document:
        calls.append("provider")
        if (fault == "provider-before" and len(calls) == 1) or (
            fault == "provider-after" and len(calls) > 1
        ):
            raise RuntimeError("internal provider exception")
        result = deepcopy(provider)
        if fault == "provider-changed":
            result["attachedFirewalls"][0]["id"] = "wrong"
        if fault == "policy-changed" and len(calls) > 1:
            result["attachedFirewalls"][0]["verifiedPolicySha256"] = "1" * 64
        return result

    def backup(_env: object) -> Document:
        calls.append("backup")
        if fault == "backup-refused":
            raise ValidationError("backup-refused")
        return {"verified": True}

    monkeypatch.setattr(readback, "collect_production_scope", collect)
    monkeypatch.setattr(readback, "read_backup_policy", backup)
    monkeypatch.setattr(readback, "reviewed_firewall_policy", lambda *_args, **_kwargs: None)

    def run() -> Document:
        return readback.read_policies(
            scope, team="fixture-team", reviewed_ref="a" * 40, environment=env
        )

    if fault == "none":
        observed = run()
        assert observed["scopeSha256"] == digest(scope)
        assert observed["providerFirewallSha256"] == "0" * 64
        assert observed["backupPolicy"] == {"verified": True}
    else:
        error = (
            "provider-scope-changed"
            if fault == "provider-changed"
            else fault.replace("policy-changed", "firewall-changed")
        )
        if fault in {"provider-before", "provider-after"}:
            error = f"{fault}-backup-read-failed"
        with pytest.raises(ValidationError, match=error):
            run()
    assert (
        calls
        == {
            "none": ["provider", "backup", "provider"],
            "provider-changed": ["provider"],
            "backup-refused": ["provider", "backup"],
            "policy-changed": ["provider", "backup", "provider"],
            "provider-before": ["provider"],
            "provider-after": ["provider", "backup", "provider"],
        }[fault]
    )
