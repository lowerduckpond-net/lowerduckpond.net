"""Explicit managed fixture inputs: complete, private, bound, and never state-derived."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime, timedelta

from scripts.m3_11_qualification_evidence import fields
from scripts.m3_11_unattended.model import (
    ROLES,
    LeasePolicy,
    LifecycleError,
    identity,
    instant,
    strings,
)
from scripts.production_qualification_inputs import revision

MANAGED_ENV = "LDP_M3_11_MANAGED_INPUTS"
FORMAT = "lowerduckpond-m3-11-managed-inputs-v1"
PRODUCTION_FORMAT = "lowerduckpond-m3-11-production-credentials-v1"
FIXTURE_FORMAT = "lowerduckpond-m3-11-fixture-credentials-v1"
LEASE_FIXTURE_FORMAT = "lowerduckpond-m3-11-fixture-credentials-v2"
LEASE_BINDING = {"lease_id", "lease_manifest_sha256", "lease_policy", "lease_issued_at"}
BINDING = {
    "managed_run_id",
    "source_revision",
    "helper_revision",
    "qualification_inputs_sha256",
    "storage_target_sha256",
    "artifact_sha256",
}
SECRET_ENV = frozenset(
    {
        "SPACES_ARCHIVE_ACCESS_KEY_ID",
        "SPACES_ARCHIVE_SECRET_ACCESS_KEY",
        "SPACES_BACKUP_ACCESS_KEY_ID",
        "SPACES_BACKUP_SECRET_ACCESS_KEY",
        "SPACES_ACCESS_KEY_ID",
        "SPACES_SECRET_ACCESS_KEY",
        "CADDY_CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_API_TOKEN",
        "M3_10_TOKEN_AUDIT_TOKEN",
        "M3_10_PAGE_RULES_TOKEN",
    }
)
FORBIDDEN_PREFIXES = (
    "GH_",
    "GITHUB_",
    "OP_",
    "OPENTOFU_",
    "TF_VAR_",
    "AWS_",
    "DIGITALOCEAN_",
    "CF_BOOTSTRAP_",
    "LDP_BOOTSTRAP_",
)
PRODUCTION_RESULT = {
    "caddy": "active-exact-policy-non-expiring",
    "storage": "version-capabilities-mutual-denial-cleanup",
    "separation": "production-and-fixture-distinct",
}
FIXTURE_RESULT = dict.fromkeys(ROLES, "active-exact-policy-expiry-verified")
FIXTURE_RESULT.update(
    dict.fromkeys(("archive", "backup", "operator"), "active-exact-grants-deletion-deadline")
)
MAX_PRODUCTION_CHECK = timedelta(minutes=30)


def validate_receipt(
    value: object,
    *,
    binding: Mapping[str, object],
    kind: str,
    now: datetime,
    maximum_age: timedelta = timedelta(hours=24),
) -> dict[str, object]:
    expected = PRODUCTION_RESULT if kind == "production" else FIXTURE_RESULT
    extra = {"deadline"} if kind == "fixture" else set()
    lease = (
        kind == "fixture"
        and isinstance(value, dict)
        and value.get("format") == LEASE_FIXTURE_FORMAT
    )
    if lease:
        extra |= LEASE_BINDING
    receipt = fields(
        value,
        BINDING | {"format", "started_at", "completed_at", "checks", "identities_sha256"} | extra,
    )
    if (
        receipt["format"]
        != (
            PRODUCTION_FORMAT
            if kind == "production"
            else LEASE_FIXTURE_FORMAT
            if lease
            else FIXTURE_FORMAT
        )
        or any(receipt[key] != binding[key] for key in BINDING)
        or receipt["checks"] != expected
    ):
        raise LifecycleError("credential receipt belongs to different inputs or incomplete checks")
    identity(receipt["managed_run_id"])
    revision(receipt["source_revision"])
    revision(receipt["helper_revision"])
    if any(
        re.fullmatch(r"[0-9a-f]{64}", str(receipt[key])) is None
        for key in (
            "artifact_sha256",
            "qualification_inputs_sha256",
            "storage_target_sha256",
        )
    ):
        raise LifecycleError("credential receipt has invalid artifact or input digests")
    ids = strings(receipt["identities_sha256"])
    roles = {"archive", "backup", "caddy"} if kind == "production" else ROLES
    if (
        set(ids) != roles
        or len(set(ids.values())) != len(roles)
        or any(re.fullmatch(r"[0-9a-f]{64}", item) is None for item in ids.values())
    ):
        raise LifecycleError("credential receipt identities are incomplete or not separated")
    started, completed = instant(receipt["started_at"]), instant(receipt["completed_at"])
    if (
        not now - maximum_age <= started <= completed <= now + timedelta(minutes=5)
        or completed - started > MAX_PRODUCTION_CHECK
    ):
        raise LifecycleError("credential receipt is stale or has invalid chronology")
    if kind == "fixture":
        if lease:
            identity(receipt["lease_id"])
            if re.fullmatch(r"[0-9a-f]{64}", str(receipt["lease_manifest_sha256"])) is None:
                raise LifecycleError("fixture lease manifest binding is invalid")
            policy = LeasePolicy.parse(receipt["lease_policy"])
            issued = instant(receipt["lease_issued_at"])
            policy.require_start(now=issued, approved_sha256=policy.sha256)
            if issued > started or instant(receipt["deadline"]) != policy.deadline(issued):
                raise LifecycleError("fixture lease lifetime differs from its approved policy")
        elif instant(receipt["deadline"]) > started + timedelta(hours=14):
            raise LifecycleError("fixture receipt exceeded its approved lifetime")
        if instant(receipt["deadline"]) <= completed:
            raise LifecycleError("fixture validation completed after credential expiry")
    return receipt


def receipt_pair(
    value: object,
    *,
    binding: Mapping[str, object],
    now: datetime,
    maximum_age: timedelta = timedelta(hours=24),
) -> dict[str, dict[str, object]]:
    pair = fields(value, {"production", "fixture"})
    checked = {
        kind: validate_receipt(
            pair[kind], binding=binding, kind=kind, now=now, maximum_age=maximum_age
        )
        for kind in ("production", "fixture")
    }
    production = strings(checked["production"]["identities_sha256"])
    fixture = strings(checked["fixture"]["identities_sha256"])
    if set(production.values()) & set(fixture.values()):
        raise LifecycleError("fixture credentials cannot validate production credentials")
    return checked
