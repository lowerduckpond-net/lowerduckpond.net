"""Check live provider and backup policy without pulling encrypted state again."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]
from lowerduckpond_static_contracts import decode_json_object

from scripts.m3_11_unattended.http import Api, read_only_requests
from scripts.m3_12_canary_backup_policy import read_backup_policy
from scripts.m3_12_canary_inventory import collect_production_scope, provider_identity
from scripts.m3_12_canary_read_scope import ARCHIVE, BACKUP, PROJECT, reviewed_firewall_policy
from scripts.m3_12_canary_ssh import ADDRESS
from scripts.m3_12_contracts import ValidationError, digest, encode, require

if TYPE_CHECKING:
    from collections.abc import Mapping

    from scripts.m3_12_contracts import Document


MAX_ADMIN_INPUT_BYTES = 4096


def read_policies(
    scope: Document, *, team: str, reviewed_ref: str, environment: Mapping[str, str]
) -> Document:
    """Require the very same provider scope on both sides of the backup policy read."""
    token = environment.get("DIGITALOCEAN_TOKEN", "").strip()
    require(bool(token), "canary-policy-provider-input-missing")
    require(
        all(
            environment.get(key, "").strip()
            for key in ("SPACES_ACCESS_KEY_ID", "SPACES_SECRET_ACCESS_KEY")
        ),
        "canary-policy-spaces-input-missing",
    )
    require(
        scope.get("format") == "lowerduckpond-m3-12-canary-inventory-observation-v1"
        and isinstance(scope.get("providerIdentitySha256"), str)
        and bool(re.fullmatch(r"[0-9a-f]{64}", scope["providerIdentitySha256"])),
        "canary-policy-scope-invalid",
    )
    admin = _admin_list(environment)
    try:
        reviewed = reviewed_firewall_policy(admin, reviewed_ref=reviewed_ref)
    except ValidationError:
        raise
    except (OSError, ValueError, RuntimeError, TypeError, KeyError) as error:
        raise ValidationError("canary-policy-cloudflare-network-check-failed") from error
    try:
        api = Api("https://api.digitalocean.com", token)
    except RuntimeError as error:
        raise ValidationError("canary-policy-provider-token-invalid") from error

    def firewall() -> str:
        provider = collect_production_scope(
            lambda path: api.request("GET", path),
            project=PROJECT,
            reserved_ipv4=ADDRESS,
            backup_bucket=BACKUP,
            archive_bucket=ARCHIVE,
            team=team,
            reviewed_firewall=reviewed,
        )
        require(
            provider_identity(provider) == scope["providerIdentitySha256"],
            "canary-policy-provider-scope-changed",
        )
        rows = provider["attachedFirewalls"]
        require(
            len(rows) == 1
            and rows[0]["settled"] is True
            and bool(re.fullmatch(r"[0-9a-f]{64}", rows[0]["verifiedPolicySha256"])),
            "canary-policy-firewall-unverified",
        )
        return str(rows[0]["verifiedPolicySha256"])

    def read_firewall(failure: str) -> str:
        try:
            return firewall()
        except ValidationError:
            raise
        except (OSError, RuntimeError, ValueError, TypeError, KeyError) as error:
            raise ValidationError(failure) from error

    with read_only_requests():
        before = read_firewall("canary-policy-provider-before-backup-read-failed")
        backup = read_backup_policy(environment)
        after = read_firewall("canary-policy-provider-after-backup-read-failed")
        require(after == before, "canary-policy-firewall-changed")
    return {
        "format": "lowerduckpond-m3-12-canary-policy-readback-v1",
        "observedAt": datetime.now(UTC).isoformat(timespec="microseconds"),
        "scopeSha256": digest(scope),
        "reviewedNetworkRef": reviewed_ref,
        "providerFirewallSha256": before,
        "backupPolicy": backup,
    }


def _admin_list(environment: Mapping[str, str]) -> list[str]:
    raw = environment.get("ADMIN_SOURCE_CIDRS_JSON", "")
    require(0 < len(raw) <= MAX_ADMIN_INPUT_BYTES, "canary-policy-admin-input-missing")
    try:
        values = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValidationError("canary-policy-admin-input-invalid") from error
    require(
        isinstance(values, list) and bool(values) and all(isinstance(s, str) for s in values),
        "canary-policy-admin-input-invalid",
    )
    return [str(value) for value in values]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", required=True, type=Path)
    parser.add_argument("--team", required=True)
    parser.add_argument("--reviewed-ref", required=True)
    args = parser.parse_args()
    try:
        with args.scope.open("rb") as stream:
            raw = stream.read(8193)
        scope = decode_json_object(raw, maximum_bytes=8192)
        require(raw == encode(scope), "canary-policy-scope-invalid")
        result = read_policies(
            scope, team=args.team, reviewed_ref=args.reviewed_ref, environment=os.environ
        )
    except (
        OSError,
        ValueError,
        RuntimeError,
        TypeError,
        KeyError,
        BotoCoreError,
        ClientError,
    ) as error:
        message = str(error) if isinstance(error, ValidationError) else ""
        if not re.fullmatch(r"canary-(?:policy|provider|firewall|scope)-[a-zA-Z-]{1,80}", message):
            message = "canary-policy-readback-refused"
        print(message, file=sys.stderr)
        return 2
    sys.stdout.buffer.write(encode(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
