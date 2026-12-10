"""The one-time canary can start a dark phase only from native observations."""

from __future__ import annotations

import fcntl
import os
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest
from lowerduckpond_static_host_agent.durable import DurableDirectory
from lowerduckpond_static_host_agent.locks import LockManager, LockMode, LockName
from lowerduckpond_static_host_agent.repository import StateRecordPath, StateRepository

from scripts import m3_11_production_initialize as locks
from scripts import m3_11_production_lease as lease
from scripts import m3_11_production_observe as predecessor_state
from scripts import m3_12_native as native
from scripts.m3_11_playbook_recap import COUNTERS
from scripts.m3_12_contracts import ValidationError, digest, encode, require
from scripts.m3_12_successor import stage_configuration
from scripts.m3_12_successor_journal import Snapshot, SuccessorJournal
from scripts.m3_12_transaction import Reconciliation

from .test_m3_12_contracts import proof
from .test_m3_12_first_canary import canary


@pytest.mark.parametrize("fault", ["none", "active", "wrong-artifact", "live", "health"])
def test_native_dark_repeat_start_records_fresh_observation(  # noqa: PLR0915 - one durable start-to-commit flow
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    state, root, admission, ctx, evidence = canary(tmp_path)
    owner = os.geteuid()
    candidate = admission["candidate"]
    artifact = candidate["hostAgentSha256"]
    artifacts = tmp_path / "artifacts"
    selected = artifacts / (artifact if fault != "wrong-artifact" else proof("unrelated"))
    selected.mkdir(parents=True)
    link = artifacts / "current"
    link.symlink_to(selected)
    for key, value in {
        "STATE": state,
        "ROOT": root,
        "SELECTION": link,
        "CANDIDATE": artifacts,
    }.items():
        monkeypatch.setattr(native, key, value)
    if fault == "live":
        (root / "launch-intent.json").touch()
    cgroup = tmp_path / "cgroup"
    cgroup.mkdir()
    (cgroup / "cgroup.procs").write_text(
        f"{os.getpid()}\n" + ("777\n" if fault == "active" else "")
    )
    (cgroup / "cgroup.stat").write_text("nr_descendants 0\n")
    monkeypatch.setattr(native, "CGROUP_EVENTS", cgroup / "cgroup.events")
    monkeypatch.setattr(locks, "_lock", lambda *_: nullcontext())
    monkeypatch.setattr(predecessor_state, "_empty", lambda _: None)

    def require_dark() -> None:
        if fault == "health":
            raise ValidationError("fixture health failure")

    monkeypatch.setattr(native, "require_dark_health", require_dark)
    trusted = native.NativeAuthority(
        ctx,
        admission["target"]["predecessorSha256"],
        candidate,
        admission["platform"],
        evidence.read(admission["prerequisites"]["livePreflight"], "receipt"),
    )
    monkeypatch.setattr(native, "read_authority", lambda *_: trusted)
    initial = Reconciliation(proof("initial"), "not-applied", True, True, proof("config"))
    committed = Reconciliation(proof("committed"), "committed", True, True, proof("config"))
    with DurableDirectory.open(
        root, expected_owner=owner, expected_directory_mode=0o700
    ) as records:
        journal = SuccessorJournal(records, owner)
        for _ in range(2):
            journal.advance("started", ctx, initial)
            journal.advance("committed", ctx, committed)
        before = journal.snapshot()
        assert before.history.phase == "dark-repeat"
        if fault != "none":
            with pytest.raises(ValidationError, match=r"first-canary-dark-|fixture health"):
                native.phase(journal, "start", "native-test-token")
            assert journal.snapshot() == before
            return
        with pytest.raises(ValidationError, match="first-canary-dark-not-pending"):
            native.canary_pending_dark(journal, "native-test-token")
        receipt = native.phase(journal, "start", "native-test-token")
        assert native.canary_pending_dark(journal, "native-test-token") == receipt
        monkeypatch.setattr(
            native,
            "read_authority",
            lambda *_: replace(trusted, context=replace(ctx, lease_sha256=proof("other lease"))),
        )
        with pytest.raises(ValidationError, match="first-canary-dark-pending-authority-changed"):
            native.canary_pending_dark(journal, "native-test-token")
        monkeypatch.setattr(native, "read_authority", lambda *_: trusted)
        assert receipt["stageConfigurationSha256"] == digest(
            stage_configuration("dark-repeat", artifact)
        )
        key = receipt["evidenceSha256"]
        observation = native.decode_json_object(journal.read(f"evidence-{key}.json"))
        assert observation["selectedArtifactSha256"] == artifact
        assert observation["priorHeadSha256"] == before.history.head_sha256
        assert digest(observation) == key
        assert journal.snapshot().history.pending
        with pytest.raises(ValidationError, match="first-canary-dark-intent-unavailable"):
            native.phase(journal, "start", "native-test-token")
        pending = journal.snapshot()
        with pytest.raises(ValidationError, match="first-canary-requires-dark-playbook-proof"):
            native.phase(journal, "reconcile", "native-test-token")
        counters = dict.fromkeys(COUNTERS, 0)
        counters["ok"] = 1
        recap = {
            "format": "lowerduckpond-m3-11-playbook-recap-v1",
            "context_sha256": pending.history.head_sha256,
            "hosts": {native.CANARY_PLAYBOOK_HOST: counters},
        }
        counters["changed"] = 1
        with pytest.raises(ValueError, match="not idempotent"):
            native._canary_dark(journal, trusted, "native-test-token", encode(recap))
        counters["changed"] = 0
        with pytest.raises(ValueError, match="exactly its intended host"):
            native._canary_dark(
                journal,
                trusted,
                "native-test-token",
                encode({**recap, "context_sha256": proof("other phase")}),
            )
        assert journal.snapshot() == pending
        result = native._canary_dark(journal, trusted, "native-test-token", encode(recap))
        assert result["transition"] == "committed"
        assert journal.snapshot().history.phase == "final-backup-verification"
        with pytest.raises(ValidationError, match="first-canary-dark-not-pending"):
            native.canary_pending_dark(journal, "native-test-token")


@pytest.mark.parametrize("revoked", [False, True])
def test_native_nested_dark_gate_waits_for_state_and_rechecks_authority(  # noqa: PLR0915
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, revoked: bool
) -> None:
    state, root, admission, context, evidence = canary(tmp_path)
    test_owner = os.geteuid()
    lease_path = tmp_path / "lease"
    lease_path.mkdir(mode=0o700)
    monkeypatch.setattr(native, "STATE", state)
    monkeypatch.setattr(native, "ROOT", root)
    monkeypatch.setattr(native, "LEASE", lease_path)
    require_action = lease.require_action

    def require_test_action(path: Path, *, owner: int, token: str) -> None:
        assert owner == 0
        require_action(path, owner=test_owner, token=token)

    monkeypatch.setattr(lease, "require_action", require_test_action)
    outer_passed, enter_nested, waiting = Event(), Event(), Event()
    acquire = LockManager.acquire

    @contextmanager
    def observe_acquire(
        manager: LockManager,
        name: LockName,
        *,
        mode: LockMode = LockMode.EXCLUSIVE,
        blocking: bool = False,
    ) -> Iterator[None]:
        if name is LockName.TENANT_STATE and blocking:
            waiting.set()
        with acquire(manager, name, mode=mode, blocking=blocking):
            yield

    monkeypatch.setattr(LockManager, "acquire", observe_acquire)
    with (
        DurableDirectory.open(
            root, expected_owner=test_owner, expected_directory_mode=0o700
        ) as records,
        lease.controller(lease_path, owner=test_owner, drain=lambda: None) as token,
        (state / "locks" / LockName.TENANT_STATE.filename).open("rb") as held,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        journal = SuccessorJournal(records, test_owner)
        ctx = replace(context, lease_sha256=sha256(token.encode()).hexdigest())
        trusted = native.NativeAuthority(
            ctx,
            admission["target"]["predecessorSha256"],
            admission["candidate"],
            admission["platform"],
            evidence.read(admission["prerequisites"]["livePreflight"], "receipt"),
        )
        config = stage_configuration("dark-repeat", trusted.candidate["hostAgentSha256"])
        observation = Reconciliation(proof("observed"), "not-applied", True, True, digest(config))
        completed = replace(observation, outcome="committed")
        for _ in range(2):
            journal.advance("started", ctx, observation)
            journal.advance("committed", ctx, completed)
        journal.advance("started", ctx, observation)
        pending = journal.snapshot()
        authority_reads: list[bool] = []
        shell_calls: list[list[str]] = []
        nested_effects: list[str] = []

        def observed_authority(
            selected: SuccessorJournal, active: str, snapshot: Snapshot
        ) -> native.NativeAuthority:
            # Substitute physical host evidence and the production ownership check.
            # The namespace read itself still takes the native, nonblocking lock.
            assert selected is journal and active == token and snapshot == pending
            authority_reads.append((root / "revoked").exists())
            require(not authority_reads[-1], "native-successor-invocation-changed")
            with StateRepository(state, expected_owner=test_owner) as repo:
                record = repo.read(StateRecordPath.platform_namespace()).document
            assert digest(record) == trusted.platform["namespaceSha256"]
            return trusted

        def execute_shell(argv: list[str]) -> int:
            shell_calls.append(argv)
            outer_passed.set()
            assert enter_nested.wait(10)
            nested_effects.append(native.gate(journal, encode(config), token))
            return 0

        def run() -> int:
            with lease.action(lease_path, owner=test_owner, token=token):
                return native._under_action(journal, "action", token, ["fixture-command"])

        monkeypatch.setattr(native, "_read_authority", observed_authority)
        monkeypatch.setattr(native, "subprocess", SimpleNamespace(call=execute_shell))
        result = pool.submit(run)
        try:
            assert outer_passed.wait(10)
            fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            enter_nested.set()
            assert waiting.wait(10) and not result.done() and not nested_effects
            if revoked:
                (root / "revoked").touch(mode=0o600)
        finally:
            fcntl.flock(held.fileno(), fcntl.LOCK_UN)
            enter_nested.set()
        if revoked:
            with pytest.raises(ValidationError, match="native-successor-invocation-changed"):
                result.result(timeout=10)
            assert not nested_effects
        else:
            assert result.result(timeout=10) == 0
            assert nested_effects == ["dark-repeat"]
        assert shell_calls == [["/bin/sh", "-c", "fixture-command"]]
        assert authority_reads == [False, False, revoked]
        assert journal.snapshot() == pending
