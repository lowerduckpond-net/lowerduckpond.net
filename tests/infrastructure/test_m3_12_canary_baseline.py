"""Read-only native baseline fixtures; these do not create launch evidence."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest
from lowerduckpond_static_host_agent.backup_identity import RepositoryIdentity

from scripts import m3_11_production_initialize as locks
from scripts import m3_11_production_observe as predecessor_state
from scripts import m3_11_production_probe as probe
from scripts import m3_12_canary_baseline as baseline
from scripts import m3_12_droplet_observe as guest
from scripts.m3_12_contracts import (
    CANARY_DROPLET,
    CANARY_PREDECESSOR_HEAD,
    Document,
    ValidationError,
    digest,
    encode,
)

from .test_m3_12_contracts import proof


@pytest.mark.parametrize(
    "fault", ["none", "not-root", "wrong-host", "live", "boot", "journal", "enrollment"]
)
def test_baseline_reads_only_exact_accepted_dark_guest(
    fault: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = proof("accepted artifact")
    identity = {"machineSha256": proof("machine")}
    namespace = {"synthetic": "namespace"}
    original = {
        "candidate": {"artifact_sha256": artifact},
        "namespace": namespace,
        "repository_binding": proof("repository"),
    }
    calls: list[str] = []

    @contextmanager
    def selection(*_args: object) -> Iterator[int]:
        calls.append("held")
        yield 1
        calls.append("released")

    def accepted(owner: int) -> tuple[bytes, str, Document]:
        assert owner == 0
        bracketing = "accepted" in calls
        calls.append("accepted")
        raw = b"changed" if bracketing and fault == "journal" else b"original"
        return raw, proof("predecessor"), original

    def sample(owner: int) -> Document:
        assert owner == 0
        bracketing = "sample" in calls
        calls.append("sample")
        return {
            "metadata": {"dropletId": 7 if fault == "wrong-host" else CANARY_DROPLET},
            "hostIdentity": identity,
            "bootSha256": proof("reboot" if bracketing and fault == "boot" else "boot"),
            "state": {
                "artifactSha256": artifact,
                "launchPresent": fault == "live",
                "publication": "dark",
            },
        }

    monkeypatch.setattr(
        baseline,
        "os",
        SimpleNamespace(
            geteuid=lambda: 1000 if fault == "not-root" else 0,
            path=SimpleNamespace(lexists=lambda _: False),
        ),
    )
    enrollment_reads = iter(
        [proof("raw machine"), proof("changed" if fault == "enrollment" else "raw machine")]
    )
    monkeypatch.setattr(
        guest, "production_enrollment_machine_sha256", lambda _: next(enrollment_reads)
    )
    monkeypatch.setattr(locks, "_lock", selection)
    monkeypatch.setattr(baseline, "_accepted", accepted)
    monkeypatch.setattr(baseline, "_verify_artifact", lambda _: calls.append("verify"))
    monkeypatch.setattr(predecessor_state, "_empty", lambda _: calls.append("empty"))
    if fault != "none":
        with pytest.raises(ValidationError, match="canary-baseline-"):
            baseline.observe(identity, _sample=sample)
        return
    result = baseline.observe(identity, _sample=sample)
    assert result["enrollmentMachineSha256"] == proof("raw machine")
    assert result["namespaceSha256"] == digest(namespace)
    assert result["predecessorSha256"] == proof("predecessor")
    assert result["repositoryBinding"] == proof("repository")
    assert calls == [
        "held",
        "accepted",
        "sample",
        "verify",
        "empty",
        "sample",
        "accepted",
        "released",
    ]


def test_production_enrollment_does_not_hash_the_trimmed_guest_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    machine = tmp_path / "machine-id"
    raw = b"a" * 32 + b"\n"
    machine.write_bytes(raw)
    monkeypatch.setattr(guest, "MACHINE_ID", machine)
    owner = machine.stat().st_uid
    observed = guest.production_enrollment_machine_sha256(owner)
    assert observed == sha256(raw).hexdigest()
    assert observed != sha256(raw.strip()).hexdigest()


@pytest.mark.parametrize("fault", ["none", "invalid-candidate", "wrong-enrollment", "reboot"])
def test_initial_guest_preflight_brackets_artifact_and_capacity(
    monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    identity = {"machineSha256": proof("host")}
    original: Document = {
        "predecessorSha256": proof("predecessor"),
        "namespaceSha256": proof("namespace"),
        "enrollmentMachineSha256": proof("raw machine"),
        "guest": {"bootSha256": proof("boot"), "state": {"artifactSha256": proof("accepted")}},
        "repositoryBinding": proof("bound repository"),
    }
    ending = {
        **original,
        "guest": {
            **original["guest"],
            "bootSha256": proof("reboot" if fault == "reboot" else "boot"),
        },
    }
    readings = iter([original, ending])
    verified: list[str] = []
    monkeypatch.setattr(baseline, "observe", lambda _: next(readings))
    monkeypatch.setattr(baseline, "_verify_artifact", verified.append)
    monkeypatch.setattr(baseline, "observe_backup_repository", lambda expected, _: expected)
    monkeypatch.setattr(probe, "capacity", lambda path, **_: {"path": str(path)})

    def sample() -> Document:
        return baseline.observe_initial_preflight_guest(
            identity,
            predecessor_sha256=proof("predecessor"),
            namespace_sha256=proof("namespace"),
            enrollment_machine_sha256=(
                proof("different") if fault == "wrong-enrollment" else proof("raw machine")
            ),
            candidate_artifact_sha256=(
                "../wrong" if fault == "invalid-candidate" else proof("candidate")
            ),
        )

    if fault == "none":
        observation = sample()
        assert observation["baselineSha256"] == digest(original)
        assert observation["bootSha256"] == proof("boot")
        assert len(observation["capacity"]) == len(probe.CAPACITY_PATHS)
    else:
        with pytest.raises(ValidationError, match="canary-guest-preflight-"):
            sample()
    assert verified == ([proof("candidate")] if fault in {"none", "reboot"} else [])


@pytest.mark.parametrize("fault", ["none", "foreign-locator", "foreign-id", "head"])
def test_initial_repository_observation_is_bound_to_accepted_production(
    monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    artifact = proof("predecessor")
    config = proof("repository config")
    expected = RepositoryIdentity(config, probe.NODE, baseline.BACKUP_LOCATOR).binding()["value"]
    observed = {
        "format": "lowerduckpond-m3-11-production-observation-v1",
        "archive_authority": {"artifactSha256": artifact},
        "last_sha256": proof("other") if fault == "head" else CANARY_PREDECESSOR_HEAD,
        "repository_config_id": proof("foreign") if fault == "foreign-id" else config,
        "repository_locator": "other" if fault == "foreign-locator" else baseline.BACKUP_LOCATOR,
        "repository_node": probe.NODE,
    }
    monkeypatch.setattr(predecessor_state, "observe", lambda **_: encode(observed))
    if fault == "none":
        assert baseline.observe_backup_repository(expected, artifact) == expected
    else:
        with pytest.raises(ValidationError, match="canary-guest-preflight-backup-"):
            baseline.observe_backup_repository(expected, artifact)
