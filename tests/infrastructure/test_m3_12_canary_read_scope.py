"""Check the combined canary scope observation is read-only and fail closed."""

import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from scripts import m3_12_canary_read_scope as scope
from scripts.check_cloudflare_networks import NetworkSnapshot
from scripts.m3_12_canary_inventory import ProductionScope, ReviewedFirewall
from scripts.m3_12_canary_ssh import ProductionSSH
from scripts.m3_12_canary_state import BUCKET, CREDENTIAL_ENV, REGION
from scripts.m3_12_contracts import Document, ValidationError

if TYPE_CHECKING:
    from collections.abc import Callable


@pytest.mark.parametrize("fault", ["none", "policy", "provider-missing", "state-missing", "live"])
def test_production_scope_requires_real_readers_before_returning_observation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    env = {
        "DIGITALOCEAN_TOKEN": "synthetic",
        "OPENTOFU_STATE_BUCKET": BUCKET,
        "SPACES_REGION": REGION,
        **dict.fromkeys(CREDENTIAL_ENV.values(), "synthetic-input"),
    }
    if fault == "provider-missing":
        del env["DIGITALOCEAN_TOKEN"]
    if fault == "state-missing":
        del env["OPENTOFU_ENCRYPTION_PASSPHRASE"]
    fixture = ProductionSSH(tmp_path / "pin", tmp_path / "identity", tmp_path / "signer", "0" * 64)
    tofu = tmp_path / "tofu"
    calls: list[str] = []
    policy = (
        ReviewedFirewall(("192.0.2.30/32",), ("198.51.100.0/24",)) if fault == "policy" else None
    )

    def read(_self: ProductionSSH) -> tuple[str, Document]:
        calls.append("ssh")
        return "reading", {
            "state": {
                "artifactSha256": scope.PREDECESSOR_ARTIFACT,
                "launchPresent": fault == "live",
                "publication": "dark",
            }
        }

    def read_state(path: Path, env_read: dict[str, str], *, lineage: str) -> Document:
        assert path == tofu and env_read is env and lineage == scope.STATE_LINEAGE
        calls.append("state")
        return {"serial": 9}

    def combine(
        token: str,
        target: ProductionScope,
        *,
        read_state: Callable[[], Document],
        observe_pinned_guest: Callable[[], tuple[str, Document]],
        reviewed_firewall: ReviewedFirewall | None,
    ) -> Document:
        assert reviewed_firewall == policy
        assert target.project == scope.PROJECT and token == env["DIGITALOCEAN_TOKEN"]
        assert target.ssh_pin_sha256 == fixture.expected_pin
        assert read_state() == {"serial": 9}
        assert observe_pinned_guest()[0] == "reading"
        return {"verified": True}

    monkeypatch.setattr(ProductionSSH, "read", read)
    monkeypatch.setattr(scope, "read_state", read_state)
    monkeypatch.setattr(scope, "collect_verified_scope", combine)
    if fault in {"none", "policy"}:
        assert scope.read_scope(fixture, tofu, "fixture-team", env, reviewed_firewall=policy) == {
            "verified": True
        }
        assert calls == ["state", "ssh"]
    else:
        with pytest.raises(ValidationError, match="canary-scope-"):
            scope.read_scope(fixture, tofu, "fixture-team", env)
        assert calls == (["state", "ssh"] if fault == "live" else [])


@pytest.mark.parametrize("changed", [False, True])
def test_firewall_policy_uses_published_network_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, changed: bool
) -> None:
    snapshot = tmp_path / "cloudflare.json"
    before = NetworkSnapshot(
        frozenset({"198.51.100.0/24"}),
        frozenset({"2001:db8::/32"}),
        frozenset({"203.0.113.0/24"}),
        frozenset(),
        {"203.0.113.0/24": "b" * 40},
    )
    after = NetworkSnapshot(
        frozenset({"198.51.100.0/25"}),
        before.active_ipv6,
        before.retiring_ipv4,
        before.retiring_ipv6,
        before.retiring_provenance,
    )
    values = iter([before, after if changed else before])
    seen = []

    def compare(path: Path, *, reviewed_ref: str) -> None:
        seen.append((path, reviewed_ref))

    monkeypatch.setattr(scope, "require_reviewed_snapshot", lambda _path, _ref: None)
    monkeypatch.setattr(scope, "compare_snapshot", compare)
    monkeypatch.setattr(scope, "load_snapshot", lambda _path: next(values))
    if changed:
        with pytest.raises(ValidationError, match="snapshot-changed"):
            scope.reviewed_firewall_policy(
                ["192.0.2.30/32"], reviewed_ref="a" * 40, snapshot=snapshot
            )
    else:
        assert scope.reviewed_firewall_policy(
            ["192.0.2.30/32"], reviewed_ref="a" * 40, snapshot=snapshot
        ) == ReviewedFirewall(
            ("192.0.2.30/32",), ("198.51.100.0/24", "2001:db8::/32", "203.0.113.0/24")
        )
    assert seen == [(snapshot, "a" * 40)]


@pytest.mark.parametrize("fault", ["none", "dirty", "moving-ref"])
def test_firewall_snapshot_bound_to_exact_reviewed_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    path = tmp_path / "cloudflare-networks.json"
    path.write_bytes(b"dirty" if fault == "dirty" else b"reviewed")
    ref = "main" if fault == "moving-ref" else "a" * 40
    calls: list[list[str]] = []

    def show(command: list[str], **_options: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=b"reviewed")

    monkeypatch.setattr(scope, "DEFAULT_REPOSITORY", tmp_path)
    monkeypatch.setattr(scope.subprocess, "run", show)
    if fault == "none":
        scope.require_reviewed_snapshot(path, ref)
    else:
        with pytest.raises(ValidationError, match="canary-scope-"):
            scope.require_reviewed_snapshot(path, ref)
    if fault != "moving-ref":
        assert calls == [[scope.GIT_EXECUTABLE, "-C", str(tmp_path), "show", f"{ref}:{path.name}"]]
    else:
        assert not calls
