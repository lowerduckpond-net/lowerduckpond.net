"""Read the production canary's exact backup Space policy from ldp."""

from __future__ import annotations

import os
import sys
from datetime import UTC, datetime
from typing import TYPE_CHECKING, cast

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]
from lowerduckpond_static_host_agent.archive_configuration import ArchiveConfiguration

from scripts.check_m3_10_provider import GateError, PolicyClient
from scripts.check_m3_11_backup_policy import REVIEWED_RULE, check
from scripts.m3_10_policy_client import make_policy_client
from scripts.m3_12_canary_read_scope import BACKUP
from scripts.m3_12_canary_state import REGION
from scripts.m3_12_contracts import Document, ValidationError, digest, encode, require

if TYPE_CHECKING:
    from collections.abc import Mapping


_SPACE_OPERATIONS = {
    "GetBucketAcl": "acl",
    "GetBucketPolicy": "bucket-policy",
    "GetBucketLifecycleConfiguration": "lifecycle",
    "GetBucketVersioning": "versioning",
}
_SPACE_STATUS = {
    400: "request-rejected",
    401: "authentication-rejected",
    403: "access-denied",
    404: "not-found",
    429: "rate-limited",
    500: "provider-error",
    502: "provider-error",
    503: "provider-error",
    504: "provider-error",
}
_POLICY_FAILURES = {
    "archive ACL is not an exact private owner grant": "acl-mismatch",
    "archive bucket has an unexpected policy or lifecycle configuration": "bucket-policy-present",
    "backup Space lifecycle policy differs from reviewed configuration": "lifecycle-mismatch",
    "backup Space versioning is not enabled": "versioning-disabled",
}


def _backup_failure(error: GateError | ClientError) -> str:
    original = error if isinstance(error, ClientError) else error.__cause__
    if isinstance(original, ClientError):
        operation = _SPACE_OPERATIONS.get(original.operation_name, "provider-read")
        metadata = original.response.get("ResponseMetadata")
        status = metadata.get("HTTPStatusCode") if isinstance(metadata, dict) else None
        reason = _SPACE_STATUS.get(status, "failed") if type(status) is int else "failed"
        return f"canary-policy-spaces-{operation}-{reason}"
    return "canary-policy-spaces-" + _POLICY_FAILURES.get(str(error), "policy-refused")


def read_backup_policy(environment: Mapping[str, str]) -> Document:
    """Verify policy using existing workstation credentials, not the host's Restic key."""
    access_id = environment.get("SPACES_ACCESS_KEY_ID", "")
    secret = environment.get("SPACES_SECRET_ACCESS_KEY", "")
    require(bool(access_id.strip() and secret.strip()), "canary-backup-policy-reader-input-missing")
    for key, expected in (("SPACES_BACKUP_BUCKET", BACKUP), ("SPACES_REGION", REGION)):
        require(environment.get(key, expected) == expected, "canary-backup-policy-target-mismatch")
    try:
        configuration = ArchiveConfiguration(REGION, BACKUP, access_id, secret)
        client = cast(PolicyClient, make_policy_client(configuration))
    except (OSError, RuntimeError, ValueError, BotoCoreError) as error:
        raise ValidationError("canary-policy-spaces-client-setup-failed") from error
    try:
        check(client, bucket=BACKUP)
    except (GateError, ClientError) as error:
        raise ValidationError(_backup_failure(error)) from error
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, BotoCoreError) as error:
        raise ValidationError("canary-policy-spaces-transport-or-response-failed") from error
    return {
        "format": "lowerduckpond-m3-12-canary-backup-policy-observation-v1",
        "observedAt": datetime.now(UTC).isoformat(timespec="microseconds"),
        "bucket": BACKUP,
        "region": REGION,
        "checks": ["private-owner-acl", "no-bucket-policy", "reviewed-lifecycle", "versioning"],
        "reviewedLifecycleSha256": digest(REVIEWED_RULE),
    }


def main() -> int:
    try:
        result = read_backup_policy(os.environ)
    except OSError, RuntimeError, ValueError, BotoCoreError, ClientError:
        # A provider error can contain a request URL or signing information.
        print(
            "Production backup Space policy not verified; check reader inputs and access.",
            file=sys.stderr,
        )
        return 2
    sys.stdout.buffer.write(encode(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
