from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from botocore.exceptions import ClientError  # type: ignore[import-untyped]

from scripts import m3_12_canary_backup_policy as policy
from scripts.check_m3_10_provider import GateError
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


@pytest.mark.parametrize(
    ("operation", "status", "reason", "wrapped"),
    [
        ("GetBucketAcl", 403, "acl-access-denied", False),
        ("GetBucketPolicy", 403, "bucket-policy-access-denied", True),
        ("GetBucketLifecycleConfiguration", 404, "lifecycle-not-found", False),
        ("GetBucketVersioning", 503, "versioning-provider-error", False),
        ("reflected-operation", 499, "provider-read-failed", True),
    ],
)
def test_safe_spaces_diagnostic(
    monkeypatch: pytest.MonkeyPatch, operation: str, status: int, reason: str, *, wrapped: bool
) -> None:
    def fail(_client: object, *, bucket: str) -> None:
        error = ClientError(
            {
                "Error": {"Code": "reflected-secret", "Message": "reflected-secret"},
                "ResponseMetadata": {"HTTPStatusCode": status},
            },
            operation,
        )
        if wrapped:
            raise GateError("wrapped provider detail") from error
        raise error

    monkeypatch.setattr(policy, "make_policy_client", lambda _config: object())
    monkeypatch.setattr(policy, "check", fail)
    with pytest.raises(ValidationError) as outcome:
        policy.read_backup_policy(
            {"SPACES_ACCESS_KEY_ID": "fixture-id", "SPACES_SECRET_ACCESS_KEY": "fixture-secret"}
        )
    assert str(outcome.value) == f"canary-policy-spaces-{reason}"
