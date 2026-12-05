"""Stable dark recap wire helpers for native and controller callers.

The separately pinned recovery package retains its original implementations.
"""

from datetime import datetime

from lowerduckpond_static_contracts import decode_json_object

from scripts.m3_11_playbook_recap import MAX_RECEIPT_BYTES
from scripts.m3_12_contracts import Document, ValidationError, digest, encode, instant, require

RECOVERY_BINDING_FORMAT = "lowerduckpond-m3-12-canary-dark-recovery-binding-v1"


def recap_context(binding: str) -> str:
    return digest(
        {
            "format": "lowerduckpond-m3-12-canary-dark-recovery-recap-context-v1",
            "bindingSha256": binding,
        }
    )


TIMED_RECAP = "lowerduckpond-m3-12-dark-recovery-timed-recap-v1"


def timed_recovery_recap(raw: bytes, started: datetime, finished: datetime) -> bytes:
    """Bind an observed controller interval to the exact Ansible recap."""
    require(0 < len(raw) <= MAX_RECEIPT_BYTES, "dark-recovery-recap-size-invalid")
    return encode(
        {
            "format": TIMED_RECAP,
            "startedAt": started.isoformat(timespec="microseconds"),
            "finishedAt": finished.isoformat(timespec="microseconds"),
            "recap": decode_json_object(raw),
        }
    )


def recovery_recap_interval(
    raw: bytes, preflight: Document, now: datetime
) -> tuple[bytes, Document | None]:
    """Validate timing without changing the ordinary recap contract."""
    document = decode_json_object(raw)
    if document.get("format") != TIMED_RECAP:
        return raw, None
    require(
        set(document) == {"format", "startedAt", "finishedAt", "recap"} and raw == encode(document),
        "dark-recovery-timed-recap-invalid",
    )
    started_at, finished_at = document["startedAt"], document["finishedAt"]
    if not isinstance(started_at, str) or not isinstance(finished_at, str):
        raise ValidationError("dark-recovery-timed-recap-invalid")
    started = instant(started_at)
    finished = instant(finished_at)
    require(
        instant(preflight["finishedAt"]) <= started <= finished <= now,
        "dark-recovery-timed-recap-chronology",
    )
    return encode(document["recap"]), {
        "startedAt": started_at,
        "finishedAt": finished_at,
    }
