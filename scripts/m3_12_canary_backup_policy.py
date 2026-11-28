"""Read the production canary's exact backup Space policy from ldp."""

from __future__ import annotations

import os
import sys
from datetime import UTC, datetime
from typing import TYPE_CHECKING, cast

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]
from lowerduckpond_static_host_agent.archive_configuration import ArchiveConfiguration

from scripts.check_m3_10_provider import PolicyClient
from scripts.check_m3_11_backup_policy import REVIEWED_RULE, check
from scripts.m3_10_policy_client import make_policy_client
from scripts.m3_12_canary_read_scope import BACKUP
from scripts.m3_12_canary_state import REGION
from scripts.m3_12_contracts import Document, digest, encode, require

if TYPE_CHECKING:
    from collections.abc import Mapping


def read_backup_policy(environment: Mapping[str, str]) -> Document:
    """Verify policy using existing workstation credentials, not the host's Restic key."""
    access_id = environment.get("SPACES_ACCESS_KEY_ID", "")
    secret = environment.get("SPACES_SECRET_ACCESS_KEY", "")
    require(bool(access_id.strip() and secret.strip()), "canary-backup-policy-reader-input-missing")
    for key, expected in (("SPACES_BACKUP_BUCKET", BACKUP), ("SPACES_REGION", REGION)):
        require(environment.get(key, expected) == expected, "canary-backup-policy-target-mismatch")
    configuration = ArchiveConfiguration(REGION, BACKUP, access_id, secret)
    check(cast(PolicyClient, make_policy_client(configuration)), bucket=BACKUP)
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
