"""The rollout protection gate checks real local history without rewriting it."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from threading import Event

import pytest
from lowerduckpond_static_contracts import canonical_json_bytes
from lowerduckpond_static_host_agent import production_rollout_backup as rollout
from lowerduckpond_static_host_agent.backup_coordinator import CapturePaths
from lowerduckpond_static_host_agent.backup_identity import BackupIdentityError
from lowerduckpond_static_host_agent.durable import StatePathError
from lowerduckpond_static_host_agent.locks import LockManager, LockMode, LockName
from lowerduckpond_static_host_agent.production_backup import BackupAuthority
from test_audit_archive_admission import available_capacity
from test_backup_genesis import ENVIRONMENT, Repository
from test_production_lineage import OWNER, initialize
from test_production_lineage import repository as repository  # noqa: PLC0414
from test_production_namespace import NAMESPACE, snapshot
from test_production_namespace import state as state  # noqa: PLC0414


@pytest.fixture
def authority(state: Path, repository: Repository) -> BackupAuthority:
    observed = initialize(state)
    return BackupAuthority(
        "1" * 64,
        "2" * 64,
        "3" * 64,
        "4" * 64,
        observed["repository_binding"],
        observed["lineage_sha256"],
        json.loads(NAMESPACE),
        None,
    )


def protect(
    state: Path,
    authority: BackupAuthority,
    *,
    genesis: str = "c" * 64,
    head: str | None = None,
    blocking: bool = False,
) -> None:
    rollout._protect(
        CapturePaths(state=state),
        state.parent,
        ENVIRONMENT,
        authority,
        genesis_snapshot_id=genesis,
        audit_head_sha256=head
        or hashlib.sha256((state / "audit/archive/head.json").read_bytes()).hexdigest(),
        owner=OWNER,
        blocking=blocking,
    )


def test_fresh_protection_is_readonly_and_preserves_original_capture_source(
    state: Path, repository: Repository, authority: BackupAuthority
) -> None:
    original = snapshot(state)
    protect(state, authority)
    protect(state, authority)
    assert snapshot(state) == original
    assert repository.writes == 1


@pytest.mark.parametrize("case", ["before", "after", "changed"])
def test_canary_protection_waits_for_audit_state_lock(
    state: Path,
    repository: Repository,
    authority: BackupAuthority,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    acquire = LockManager.acquire
    ready, held_by_audit = Event(), Event()
    state_reads = 0
    final_read = 2
    contended_read = 1 if case == "before" else final_read

    @contextmanager
    def observed_lock(
        manager: LockManager,
        name: LockName,
        *,
        mode: LockMode = LockMode.EXCLUSIVE,
        blocking: bool = False,
    ) -> Iterator[None]:
        nonlocal state_reads
        if name is LockName.TENANT_STATE:
            state_reads += 1
            if state_reads == contended_read:
                ready.set()
                assert held_by_audit.wait(5)
                assert blocking
        with acquire(manager, name, mode=mode, blocking=blocking):
            yield

    monkeypatch.setattr(LockManager, "acquire", observed_lock)
    original = snapshot(state)
    with (
        (state / "locks/tenant-state.lock").open("rb") as held,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        result = pool.submit(protect, state, authority, blocking=True)
        assert ready.wait(5)
        fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            held_by_audit.set()
            assert not result.done()
            if case == "changed":
                namespace = {**authority.namespace, "initializedAt": "2026-09-24T00:00:00Z"}
                (state / "platform/namespace.json").write_bytes(canonical_json_bytes(namespace))
        finally:
            fcntl.flock(held.fileno(), fcntl.LOCK_UN)
        if case == "changed":
            with pytest.raises(BackupIdentityError, match="lineage differs"):
                result.result(timeout=5)
        else:
            result.result(timeout=5)
            assert snapshot(state) == original
    assert state_reads == final_read and repository.writes == 1


@pytest.mark.parametrize(
    "fault", ["binding", "lineage", "namespace", "genesis", "head", "missing", "duplicate"]
)
def test_protection_refuses_changed_original_authority(
    state: Path, repository: Repository, authority: BackupAuthority, fault: str
) -> None:
    genesis, head = "c" * 64, None
    if fault == "binding":
        authority = replace(authority, repository_binding="0" * 64)
    elif fault == "lineage":
        authority = replace(authority, lineage_sha256="0" * 64)
    elif fault == "namespace":
        authority = replace(
            authority, namespace={**authority.namespace, "initializedAt": "2026-09-24T00:00:00Z"}
        )
    elif fault == "genesis":
        genesis = "d" * 64
    elif fault == "head":
        head = "0" * 64
    elif fault == "missing":
        repository.snapshots.pop()
    else:
        repository.snapshots.append({**repository.snapshots[-1], "id": "d" * 64})
    original = snapshot(state)
    with pytest.raises(BackupIdentityError):
        protect(state, authority, genesis=genesis, head=head)
    assert snapshot(state) == original and repository.writes == 1


@pytest.mark.parametrize(
    "name",
    [
        "intake",
        "exports",
        "intents",
        "authorization/jobs",
        "authorization/results",
        "authorization/correlations",
    ],
)
def test_transient_or_queued_history_is_not_an_unlaunched_rollout(
    state: Path, repository: Repository, authority: BackupAuthority, name: str
) -> None:
    (state / name / "pending").write_bytes(b"original pending work")
    (state / name / "pending").chmod(0o600)
    original = snapshot(state)
    with pytest.raises((StatePathError, BackupIdentityError)):
        protect(state, authority)
    assert snapshot(state) == original and repository.writes == 1


def test_private_workspace_refuses_symlink_without_touching_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rollout, "measure_filesystem_capacity_descriptor", available_capacity)
    target = tmp_path / "outside"
    target.mkdir(mode=0o700)
    (tmp_path / "proof").symlink_to(target, target_is_directory=True)
    with pytest.raises((StatePathError, OSError)):
        rollout._private(tmp_path / "proof", os.geteuid())
    assert not list(target.iterdir())


def test_completed_inspection_uses_fresh_protection_without_capture_or_snapshot_write(
    state: Path,
    repository: Repository,
    authority: BackupAuthority,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = state.parent / "protection"
    workspace.mkdir(mode=0o700)
    before = snapshot(state)
    gates: list[str] = []
    monkeypatch.setattr(rollout, "require_restore_admission", lambda: gates.append("admitted"))

    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("inspection must not recapture or initialize an ordinary backup")

    monkeypatch.setattr(rollout, "capture_rollout_backup", forbidden)
    monkeypatch.setattr(rollout, "retain_database", forbidden)
    monkeypatch.setattr(rollout, "verify_backup", forbidden)
    head = hashlib.sha256((state / "audit/archive/head.json").read_bytes()).hexdigest()
    # Only the permanent genesis exists. An ordinary original snapshot is not
    # required once completed rollout has passed into normal retention.
    with (
        (state / "locks/tenant-state.lock").open("rb") as first,
        (state / "locks/publication.lock").open("rb") as second,
    ):
        for _ in range(2):
            rollout.inspect(
                authority,
                {**ENVIRONMENT, "LOWERDUCKPOND_BACKUP_STATUS_SCOPE": "a" * 64},
                (first.fileno(), second.fileno()),
                genesis_snapshot_id="c" * 64,
                audit_head_sha256=head,
                workspace=workspace,
                owner=OWNER,
                paths=CapturePaths(state=state),
            )
        repository.snapshots.pop()
        with pytest.raises(BackupIdentityError):
            rollout.inspect(
                authority,
                {**ENVIRONMENT, "LOWERDUCKPOND_BACKUP_STATUS_SCOPE": "a" * 64},
                (first.fileno(), second.fileno()),
                genesis_snapshot_id="c" * 64,
                audit_head_sha256=head,
                workspace=workspace,
                owner=OWNER,
                paths=CapturePaths(state=state),
            )
    assert snapshot(state) == before and repository.writes == 1
    assert gates == ["admitted"] * 5
