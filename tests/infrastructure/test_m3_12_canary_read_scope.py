"""Check the combined canary scope observation is read-only and fail closed."""

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from scripts import m3_12_canary_read_scope as scope
from scripts.m3_12_canary_inventory import ProductionScope
from scripts.m3_12_canary_ssh import ProductionSSH
from scripts.m3_12_canary_state import BUCKET, CREDENTIAL_ENV, REGION
from scripts.m3_12_contracts import Document, ValidationError

if TYPE_CHECKING:
    from collections.abc import Callable


@pytest.mark.parametrize("fault", ["none", "provider-missing", "state-missing", "live"])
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
    ) -> Document:
        assert target.project == scope.PROJECT and token == env["DIGITALOCEAN_TOKEN"]
        assert target.ssh_pin_sha256 == fixture.expected_pin
        assert read_state() == {"serial": 9}
        assert observe_pinned_guest()[0] == "reading"
        return {"verified": True}

    monkeypatch.setattr(ProductionSSH, "read", read)
    monkeypatch.setattr(scope, "read_state", read_state)
    monkeypatch.setattr(scope, "collect_verified_scope", combine)
    if fault == "none":
        assert scope.read_scope(fixture, tofu, "fixture-team", env) == {"verified": True}
        assert calls == ["state", "ssh"]
    else:
        with pytest.raises(ValidationError, match="canary-scope-"):
            scope.read_scope(fixture, tofu, "fixture-team", env)
        assert calls == (["state", "ssh"] if fault == "live" else [])
