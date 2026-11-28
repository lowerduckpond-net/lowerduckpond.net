from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from scripts import m3_12_canary_backup_policy as policy
from scripts.m3_12_canary_read_scope import BACKUP
from scripts.m3_12_canary_state import REGION
from scripts.m3_12_contracts import ValidationError

if TYPE_CHECKING:
    from lowerduckpond_static_host_agent.archive_configuration import ArchiveConfiguration


def test_exact_policy_reader_keeps_credentials_out_of_observation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = object()

    def make(configuration: ArchiveConfiguration) -> object:
        assert configuration.region == REGION
        assert configuration.bucket == BACKUP
        return client

    def check(value: object, *, bucket: str) -> None:
        assert value is client and bucket == BACKUP

    monkeypatch.setattr(policy, "make_policy_client", make)
    monkeypatch.setattr(policy, "check", check)
    result = policy.read_backup_policy(
        {"SPACES_ACCESS_KEY_ID": "fixture-id", "SPACES_SECRET_ACCESS_KEY": "fixture-secret"}
    )
    assert result["bucket"] == BACKUP
    assert result["region"] == REGION
    assert "fixture-" not in str(result)


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"SPACES_ACCESS_KEY_ID": ""}, "reader-input-missing"),
        ({"SPACES_BACKUP_BUCKET": "wrong-bucket"}, "target-mismatch"),
        ({"SPACES_REGION": "wrong-region"}, "target-mismatch"),
    ],
)
def test_scope_errors_refuse_to_create_client(
    monkeypatch: pytest.MonkeyPatch, overrides: dict[str, str], error: str
) -> None:
    def refuse(_configuration: object) -> object:
        pytest.fail("scope check was bypassed")

    monkeypatch.setattr(policy, "make_policy_client", refuse)
    with pytest.raises(ValidationError, match=error):
        policy.read_backup_policy(
            {
                "SPACES_ACCESS_KEY_ID": "fixture-id",
                "SPACES_SECRET_ACCESS_KEY": "fixture-secret",
                **overrides,
            }
        )
