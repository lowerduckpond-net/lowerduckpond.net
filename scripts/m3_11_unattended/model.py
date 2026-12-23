"""Strict, non-secret ownership records shared with independent credential cleanup."""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal, cast

from scripts.m3_11_qualification_evidence import canonical_bytes, fields

LIFETIME = timedelta(hours=14)
CREATION_SETTLE = timedelta(minutes=5)
CLEANUP_MARGIN = timedelta(days=2)
ROLES = frozenset({"archive", "backup", "operator", "caddy", "observer", "audit", "page-rules"})
ProviderKind = Literal["spaces", "cloudflare-account", "cloudflare-user"]
PROVIDERS: frozenset[ProviderKind] = frozenset({"spaces", "cloudflare-account", "cloudflare-user"})
LEASE_POLICY_FORMAT = "lowerduckpond-m3-11-lease-policy-v1"
GENERATION_FORMAT = "lowerduckpond-m3-11-authority-generation-v1"
MONTHS_PER_YEAR = 12


class LifecycleError(RuntimeError):
    """Only fixed diagnostics may cross the private controller boundary."""


def instant(value: object) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise LifecycleError("invalid lifecycle timestamp")
    try:
        result = datetime.fromisoformat(value)
    except ValueError:
        raise LifecycleError("invalid lifecycle timestamp") from None
    if result.tzinfo != UTC:
        raise LifecycleError("invalid lifecycle timestamp")
    return result


def stamp(value: datetime) -> str:
    if value.tzinfo is None:
        raise LifecycleError("lifecycle clock must be timezone aware")
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def identity(value: object) -> str:
    if not isinstance(value, str):
        raise LifecycleError("invalid lifecycle identity")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise LifecycleError("invalid lifecycle identity") from None
    if str(parsed) != value or parsed.version != 7:  # noqa: PLR2004 - UUIDv7
        raise LifecycleError("invalid lifecycle identity")
    return value


def digest(value: object) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def strings(value: object) -> dict[str, str]:
    if not isinstance(value, dict) or any(
        not isinstance(key, str) or not isinstance(item, str) for key, item in value.items()
    ):
        raise LifecycleError("invalid lifecycle string mapping")
    return cast(dict[str, str], value)


def fingerprint(value: object) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{64}", value) is None:
        raise LifecycleError("invalid lifecycle digest")
    return value


@dataclass(frozen=True)
class LeasePolicy:
    """Explicit approved inputs; there are deliberately no operational defaults.

    Seven days is the reviewed design recommendation, not an implicit live grant.
    Parsing historical policy is independent of current admission or expiry.
    """

    approved_at: str
    start_before: str
    issuance_before: str
    credential_lifetime_seconds: int
    cleanup_reserve_seconds: int
    retain_after_failure: bool
    approval_reference: str

    def __post_init__(self) -> None:
        if (
            not instant(self.approved_at)
            < instant(self.start_before)
            <= instant(self.issuance_before)
            or any(
                type(value) is not int or not 0 < value <= 2**31 - 1
                for value in (self.credential_lifetime_seconds, self.cleanup_reserve_seconds)
            )
            or type(self.retain_after_failure) is not bool
            or not isinstance(self.approval_reference, str)
            or not 1 <= len(self.approval_reference) <= 256  # noqa: PLR2004 - bounded approval label
            or any(ord(char) < 32 for char in self.approval_reference)  # noqa: PLR2004
        ):
            raise LifecycleError("lease policy is missing explicit approved bounds")

    def document(self) -> dict[str, object]:
        return {"format": LEASE_POLICY_FORMAT, **asdict(self)}

    @property
    def sha256(self) -> str:
        return digest(self.document())

    @classmethod
    def parse(cls, value: object) -> LeasePolicy:
        data = fields(value, {"format", *cls.__dataclass_fields__})
        if data["format"] != LEASE_POLICY_FORMAT:
            raise LifecycleError("lease policy format is unsupported")
        texts = strings(
            {
                key: data[key]
                for key in ("approved_at", "start_before", "issuance_before", "approval_reference")
            }
        )
        if (
            any(
                type(data[key]) is not int
                for key in ("credential_lifetime_seconds", "cleanup_reserve_seconds")
            )
            or type(data["retain_after_failure"]) is not bool
        ):
            raise LifecycleError("lease policy bounds have invalid types")
        return cls(
            **texts,
            credential_lifetime_seconds=cast(int, data["credential_lifetime_seconds"]),
            cleanup_reserve_seconds=cast(int, data["cleanup_reserve_seconds"]),
            retain_after_failure=data["retain_after_failure"],
        )

    def deadline(self, requested_at: datetime) -> datetime:
        try:
            return requested_at + timedelta(seconds=self.credential_lifetime_seconds)
        except OverflowError:
            raise LifecycleError("lease deadline exceeds the timestamp range") from None

    def require_start(self, *, now: datetime, approved_sha256: str) -> None:
        if (
            fingerprint(approved_sha256) != self.sha256
            or not instant(self.approved_at) <= now < instant(self.start_before)
            or not now < instant(self.issuance_before) < self.deadline(now)
        ):
            raise LifecycleError("lease policy is unapproved or its start window elapsed")
