"""Scope and first-failure checks for running one exact leased dark playbook."""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest

from scripts import m3_12_canary_playbook as playbook
from scripts import m3_12_canary_recovery as current_recovery
from scripts.m3_11_playbook_recap import COUNTERS
from scripts.m3_11_production_converge import HOST
from scripts.m3_11_production_session import Logs, Result
from scripts.m3_12_contracts import ValidationError, decode, digest, encode
from scripts.m3_12_successor import stage_configuration
from scripts.production_qualification_inputs import git

from .test_m3_12_contracts import fixture_time, proof, uuid

LEGACY_PACKAGE = "506b2dde3c98acb8fc61acce3a57c7482b2de1315e838e3ed423335f2a4fe0c4"
PREVIOUS_TIMED_PACKAGE = "ae62c93913d93ee586f63d5480f5b1d5e7c9f5768caf59e6de8feca94d83bc9e"
CONTENTION_TIMED_PACKAGE = "7bdf3a057b0b9cabe36d4791f776c0b22ffc20f5f002a3c418d39db455eb6902"


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "repeat-changed",
        "wrong-intent",
        "failed",
        "stale",
        "missing-runtime",
        "native",
        "native-commit-changed",
        "native-enabled-repeat",
    ],
)
def test_dark_playbook_preserves_exact_pending_command(  # noqa: PLR0915 - the same bound receipt through controller and native RPC
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    tmp_path.chmod(0o700)
    artifact = tmp_path / "candidate.tar"
    artifact.write_bytes(b"approved bytes")
    sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
    token = proof("fixture lease")
    runner = tmp_path / "ansible-playbook"
    if fault != "missing-runtime":
        runner.touch(mode=0o700)
    enabled = fault == "native-enabled-repeat"
    mode = "enabled" if enabled else "dark"
    phase = f"{mode}-repeat"
    action = playbook.DarkPass(
        proof("transaction"),
        uuid(4),
        token,
        artifact,
        sha,
        tmp_path / "identity",
        tmp_path / "signer",
        tmp_path / "known_hosts",
        runner,
        post_dark_directory=tmp_path if enabled else None,
        enabled=enabled,
    )
    intent = encode(
        {
            "format": "lowerduckpond-m3-12-phase-receipt-v1",
            "transactionSha256": action.transaction_sha256,
            "previousSha256": proof("previous"),
            "phase": phase,
            "transition": "started",
            "stageConfigurationSha256": digest(
                stage_configuration(phase, proof("different") if fault == "wrong-intent" else sha)
            ),
            "publicationView": mode,
            "invocationId": action.invocation,
            "leaseSha256": hashlib.sha256(token.encode()).hexdigest(),
            "recordedAt": fixture_time(5),
            "evidenceSha256": proof("evidence"),
        }
    )
    calls: list[bytes] = []
    operations: list[str] = []
    observations = iter([intent, b"other" if fault == "stale" else intent])

    def local_runner(
        logs: Logs, name: str, argv: list[str], *, environment: dict[str, str], data: bytes = b""
    ) -> Result:
        operations.append(name)
        if name.startswith("first-canary-"):
            assert fault.startswith("native")
            assert argv[0] == "/usr/bin/ssh" and f"ldp-admin@{playbook.SSH_TARGET}" in argv
            assert "ForwardAgent=no" in argv and "--expand-environment=no" in argv[-1]
            if enabled:
                assert f" post-dark {sha} " in argv[-1] and argv[-1].endswith(f" {name}")
            else:
                assert f" {name} {token}" in argv[-1]
            assert "LDP_M3_12_LEASE_TOKEN" not in environment
            stdout, stderr = logs.paths(name)
            if name == f"first-canary-finish-{mode}":
                assert encode(json.loads(data)["recap"]) == calls[0]
                row = decode(intent, "phase-receipt")
                row.update(
                    transition="committed",
                    previousSha256=(
                        proof("changed head")
                        if fault == "native-commit-changed"
                        else hashlib.sha256(intent).hexdigest()
                    ),
                )
                stdout.write_bytes(encode(row))
            else:
                assert name == f"first-canary-pending-{mode}" and not data
                stdout.write_bytes(intent)
            return Result(0, stdout, stderr)
        assert argv[0] == str(runner)
        assert name == "ansible-site" and "--limit" in argv and HOST in argv
        directory = logs.directory
        variables = json.loads((directory / "variables.json").read_bytes())
        assert variables["static_publication_enabled"] is enabled
        assert variables["static_host_agent_artifact_sha256"] == sha
        assert "DIGITALOCEAN_TOKEN" not in environment and "SSH_AUTH_SOCK" not in environment
        inventory = json.loads((directory / "inventory.json").read_bytes())
        host = inventory["all"]["children"]["hosting_nodes"]["hosts"][HOST]
        assert host["ansible_connection"] == "ldp_m3_12"
        assert "ansible_become" not in host
        assert host["ansible_host"] == playbook.SSH_TARGET
        assert "ForwardAgent=no" in host["ansible_ssh_common_args"]
        assert "StrictHostKeyChecking=yes" in host["ansible_ssh_common_args"]
        assert token not in str(inventory) and token not in repr(action)
        context = environment["LDP_M3_11_PLAYBOOK_CONTEXT"]
        assert context == hashlib.sha256(intent).hexdigest()
        counters = dict.fromkeys(COUNTERS, 0)
        counters.update(ok=1, changed=int(fault == "repeat-changed"))
        raw = encode(
            {
                "format": "lowerduckpond-m3-11-playbook-recap-v1",
                "context_sha256": context,
                "hosts": {HOST: counters},
            }
        )
        report = directory / "recap.json"
        report.write_bytes(raw)
        report.chmod(0o600)
        calls.append(raw)
        return Result(int(fault == "failed"), directory / "stdout", directory / "stderr")

    monkeypatch.setattr(Logs, "run", local_runner)
    if fault.startswith("native"):
        if fault == "native-commit-changed":
            with pytest.raises(ValidationError, match="first-canary-playbook-commit-changed"):
                playbook.complete_pending(action, tmp_path, {})
        else:
            assert playbook.complete_pending(action, tmp_path, {})["transition"] == "committed"
        assert operations == [
            f"first-canary-pending-{mode}",
            f"first-canary-pending-{mode}",
            "ansible-site",
            f"first-canary-pending-{mode}",
            f"first-canary-finish-{mode}",
        ]
        return
    if fault != "none":
        with pytest.raises(
            (ValidationError, ValueError), match=r"first-canary-playbook|not idempotent"
        ):
            playbook.run(action, intent, tmp_path, {}, lambda: next(observations))
        assert len(calls) == int(fault not in {"wrong-intent", "missing-runtime"})
        retained = list(tmp_path.glob("*-repeat-*/timed-recap.json"))
        assert len(retained) == int(fault == "stale")
        if retained:
            assert encode(json.loads(retained[0].read_bytes())["recap"]) == calls[0]
        return
    timed = json.loads(playbook.run(action, intent, tmp_path, {}, lambda: next(observations)))
    assert encode(timed["recap"]) == calls[0]
    assert timed["startedAt"] <= timed["finishedAt"]


@pytest.mark.parametrize("fault", ["none", "changed-head", "other-recap-context", "old-lease"])
def test_recovery_pass_requires_the_reviewed_head_and_fresh_binding(
    tmp_path: Path, fault: str
) -> None:
    candidate = proof("reviewed artifact")
    pending = {
        "format": "lowerduckpond-m3-12-phase-receipt-v1",
        "transactionSha256": proof("transaction"),
        "previousSha256": proof("preparation"),
        "phase": "dark-staging",
        "transition": "started",
        "stageConfigurationSha256": digest(stage_configuration("dark-staging", candidate)),
        "publicationView": "dark",
        "invocationId": uuid(4),
        "leaseSha256": proof("old lease"),
        "recordedAt": fixture_time(5),
        "evidenceSha256": proof("evidence"),
    }
    recovery = playbook.RecoveryPass(
        proof("approval"),
        digest(pending) if fault != "changed-head" else proof("different pending head"),
        proof("fresh preflight"),
    )
    action = playbook.DarkPass(
        pending["transactionSha256"],
        uuid(5),
        proof("raw fresh lease"),
        tmp_path / "archive",
        candidate,
        tmp_path / "identity",
        tmp_path / "signer",
        tmp_path / "known_hosts",
        tmp_path / "ansible-playbook",
        recovery,
    )
    if fault == "old-lease":
        pending["leaseSha256"] = action.lease_sha256
        action = replace(action, recovery=replace(recovery, pending_head_sha256=digest(pending)))
    intended = action.context(encode(pending))
    assert intended != digest(pending)
    fresh = {
        "pending": pending,
        "newInvocationId": action.invocation,
        "newLeaseSha256": action.lease_sha256,
        "recapContextSha256": intended if fault != "other-recap-context" else digest(pending),
    }
    if fault == "none":
        assert action.pending_bytes(encode(fresh)) == encode(pending)
        assert action.native_command("first-canary-pending-dark", "pending") == [
            playbook.RECOVERY_NATIVE,
            "pending",
            action.lease,
            recovery.approval_sha256,
        ]
    else:
        with pytest.raises(ValidationError, match="first-canary-playbook-recovery"):
            action.pending_bytes(encode(fresh))


@pytest.mark.parametrize(
    "mode",
    [
        "legacy",
        "legacy-reviewed",
        "previous-timed",
        "contention-timed",
        "timed",
        "changed-approval",
    ],
)
def test_dark_recovery_finish_matches_the_pinned_package(  # noqa: PLR0915 - full controller wire path
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    archive = tmp_path / "archive.tar"
    archive.write_bytes(b"candidate")
    candidate = hashlib.sha256(archive.read_bytes()).hexdigest()
    pending = {
        "format": "lowerduckpond-m3-12-phase-receipt-v1",
        "transactionSha256": proof("transaction"),
        "previousSha256": proof("preparation"),
        "phase": "dark-staging",
        "transition": "started",
        "stageConfigurationSha256": digest(stage_configuration("dark-staging", candidate)),
        "publicationView": "dark",
        "invocationId": uuid(3),
        "leaseSha256": proof("retired lease"),
        "recordedAt": fixture_time(5),
        "evidenceSha256": proof("evidence"),
    }
    head = digest(pending)
    timed = mode in {"timed", "previous-timed", "contention-timed", "changed-approval"}
    package = LEGACY_PACKAGE
    if mode == "previous-timed":
        package = PREVIOUS_TIMED_PACKAGE
    elif mode == "contention-timed":
        package = CONTENTION_TIMED_PACKAGE
    elif timed:
        package = hashlib.sha256(Path(current_recovery.__file__).read_bytes()).hexdigest()
    approval = {
        "format": current_recovery.APPROVAL_FORMAT,
        "packageSha256": package,
        "pendingHeadSha256": head,
    }
    reviewed = None if mode == "legacy" else encode(approval)
    if mode == "changed-approval":
        reviewed = encode(approval | {"packageSha256": LEGACY_PACKAGE})
    recovery = playbook.RecoveryPass(digest(approval), head, proof("preflight"), reviewed)
    runner = tmp_path / "ansible-playbook"
    runner.touch(mode=0o700)
    action = playbook.DarkPass(
        pending["transactionSha256"],
        uuid(5),
        proof("fresh lease"),
        archive,
        candidate,
        tmp_path / "identity",
        tmp_path / "signer",
        tmp_path / "known_hosts",
        runner,
        recovery,
    )
    context = action.context(encode(pending))

    receiver = current_recovery
    if mode in {"previous-timed", "contention-timed"} or not timed:
        revision = {
            "previous-timed": "ecfe9d398cbeda63f5c491755482e836e0022366",
            "contention-timed": "c8ec0cda233a460c4630fb3ea55365f8779c42e5",
        }.get(mode, "d40ceb11c8ccfce16318ae298f5443b527e26858")
        code = git(
            playbook.ROOT,
            "show",
            f"{revision}:scripts/m3_12_canary_recovery.py",
        )
        assert hashlib.sha256(code).hexdigest() == package
        receiver = ModuleType("historical_dark_recovery")
        monkeypatch.setitem(sys.modules, receiver.__name__, receiver)
        exec(compile(code, "<pinned legacy recovery>", "exec"), receiver.__dict__)  # noqa: S102
    monkeypatch.setattr(receiver, "recovery_recap_context", lambda *_: context)
    verify_recovery_recap = vars(receiver)["verify_recovery_recap"]
    recap = encode(
        {
            "format": "lowerduckpond-m3-11-playbook-recap-v1",
            "context_sha256": context,
            "hosts": {HOST: dict.fromkeys(COUNTERS, 0) | {"ok": 1}},
        }
    )
    calls = []

    def transport(
        logs: Logs, name: str, argv: list[str], *, environment: dict[str, str], data: bytes = b""
    ) -> Result:
        calls.append(name)
        stdout, stderr = logs.paths(name)
        if name == "ansible-site":
            assert environment["LDP_M3_11_PLAYBOOK_CONTEXT"] == context
            assert argv[0] == str(runner)
            report = Path(environment["LDP_M3_11_PLAYBOOK_RECEIPT"])
            report.write_bytes(recap)
            report.chmod(0o600)
        elif name == "first-canary-pending-dark":
            stdout.write_bytes(
                encode(
                    {
                        "pending": pending,
                        "newInvocationId": action.invocation,
                        "newLeaseSha256": action.lease_sha256,
                        "recapContextSha256": context,
                    }
                )
            )
        else:
            assert name == "first-canary-finish-dark"
            if timed:
                wrapped = json.loads(data)
                data, interval = receiver.recovery_recap_interval(
                    data, {"finishedAt": wrapped["startedAt"]}, datetime.now(UTC)
                )
                assert interval is not None
            receipt_sha = verify_recovery_recap(None, recovery.approval_sha256, None, None, data)
            assert receipt_sha == hashlib.sha256(recap).hexdigest()
            stdout.write_bytes(
                encode(
                    pending
                    | {
                        "transition": "committed",
                        "previousSha256": head,
                        "invocationId": action.invocation,
                        "leaseSha256": action.lease_sha256,
                    }
                )
            )
        return Result(0, stdout, stderr)

    monkeypatch.setattr(Logs, "run", transport)
    if mode == "changed-approval":
        with pytest.raises(
            ValidationError, match="first-canary-playbook-recovery-approval-changed"
        ):
            playbook.complete_pending(action, tmp_path, {})
        assert calls == ["first-canary-pending-dark"]
    else:
        assert playbook.complete_pending(action, tmp_path, {})["transition"] == "committed"
        (retained,) = tmp_path.glob("dark-staging-*/timed-recap.json")
        assert encode(json.loads(retained.read_bytes())["recap"]) == recap
