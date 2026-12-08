"""The late canary uses the original archive and journal through fixed action custody."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING

import pytest
from lowerduckpond_static_host_agent import platform_launch
from lowerduckpond_static_host_agent.durable import DurableDirectory
from lowerduckpond_static_host_agent.production_backup import BackupAuthority

from scripts import m3_11_production_probe as probe
from scripts import m3_12_native as enrolled
from scripts.m3_11_playbook_recap import COUNTERS
from scripts.m3_12_backup_evidence import seal_verified_restore
from scripts.m3_12_canary_playbook import DarkPass
from scripts.m3_12_canary_recap import recap_context, timed_recovery_recap
from scripts.m3_12_contracts import (
    AdmissionContext,
    Document,
    Evidence,
    ValidationError,
    digest,
    encode,
    instant,
)
from scripts.m3_12_successor_journal import SuccessorJournal
from scripts.m3_12_transaction import Reconciliation

from .test_m3_12_contracts import fixture_time, proof, uuid
from .test_m3_12_first_canary import canary

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def entrypoint() -> ModuleType:
    path = SCRIPTS / "m3-12-recovery-custody"
    loader = importlib.machinery.SourceFileLoader("recovery_custody_test", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def seal(journal: SuccessorJournal, document: Document) -> str:
    key = digest(document)
    journal.immutable(f"evidence-{key}.json", encode(document))
    return key


def recap(context: str) -> bytes:
    return encode(
        {
            "format": "lowerduckpond-m3-11-playbook-recap-v1",
            "context_sha256": context,
            "hosts": {
                enrolled.CANARY_PLAYBOOK_HOST: {name: int(name == "ok") for name in COUNTERS},
            },
        }
    )


def recovered_stage(
    journal: SuccessorJournal, trusted: enrolled.NativeAuthority, package: str
) -> Document:
    authority = trusted.context
    for phase in ("preparation", "dark-staging"):
        assert journal.snapshot().history.phase == phase
        intent = journal.advance(
            "started",
            replace(authority, now=instant(fixture_time(70 if phase == "preparation" else 73))),
            Reconciliation(proof(phase), "not-applied", True, True, proof(phase + "config")),
        )
        key = digest(intent)
        if phase == "preparation":
            evidence = proof("preparation completion")
        else:
            approval = seal(
                journal,
                {
                    "format": "lowerduckpond-m3-12-canary-dark-recovery-approval-v1",
                    "packageSha256": package,
                    "transactionSha256": journal.snapshot().history.transaction_sha256,
                    "pendingHeadSha256": key,
                    "candidateSha256": authority.candidate_sha256,
                },
            )
            observation = {
                "guestReadback": {
                    "darkRecovery": {
                        "reviewedApprovalSha256": approval,
                        "packageSha256": package,
                        "pendingHeadSha256": key,
                    },
                },
            }
            trusted.preflight["observationSha256"] = seal(journal, observation)
            preflight = seal(journal, trusted.preflight)
            binding = digest(
                {
                    "format": "lowerduckpond-m3-12-canary-dark-recovery-binding-v1",
                    "reviewedApprovalSha256": approval,
                    "preflightSha256": preflight,
                    "newInvocationId": authority.invocation_id,
                    "newLeaseSha256": authority.lease_sha256,
                }
            )
            raw = recap(recap_context(binding))
            recap_key = sha256(raw).hexdigest()
            journal.immutable(f"evidence-{recap_key}.json", raw)
            evidence = seal(
                journal,
                {
                    "format": "lowerduckpond-m3-12-dark-recovery-completion-v1",
                    "priorHeadSha256": key,
                    "configurationSha256": intent["stageConfigurationSha256"],
                    "selectedArtifactSha256": trusted.candidate["hostAgentSha256"],
                    "preflightSha256": preflight,
                    "bindingSha256": binding,
                    "processDrained": True,
                    "playbookRecapSha256": recap_key,
                    "playbookInterval": {
                        "startedAt": fixture_time(74),
                        "finishedAt": fixture_time(75),
                    },
                },
            )
        journal.advance(
            "committed",
            replace(authority, now=instant(fixture_time(72 if phase == "preparation" else 75))),
            Reconciliation(evidence, "committed", True, True, intent["stageConfigurationSha256"]),
        )
    return journal.snapshot().phases[-1]


def test_fixed_post_dark_entry_preserves_sealed_backup_and_launch(  # noqa: PLR0915 - one leased sequence
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    custody = entrypoint()
    artifact = custody.ENROLLED_ARTIFACT
    owner = os.geteuid()
    state, root, admission, context, evidence = canary(tmp_path, artifact=artifact)
    install = tmp_path / "artifacts"
    selected = install / artifact
    enrolled_tree = Path(enrolled.__file__).resolve().parents[2]
    exact_archive = (enrolled_tree / "artifact-manifest.json").is_file()
    if exact_archive:
        shutil.copytree(enrolled_tree, selected)
    else:
        selected.mkdir(parents=True)
    selection = install / "current"
    selection.symlink_to(selected)
    reviewed = tmp_path / "reviewed"
    reviewed.mkdir(mode=0o700)
    for name, hash_name in (
        ("m3_12_native.py", "POST_DARK_NATIVE"),
        ("m3_12_canary_recap.py", "POST_DARK_RECAP"),
        ("m3_12_canary_recovery.py", "TIMED_PACKAGE"),
    ):
        raw = (SCRIPTS / name).read_bytes()
        # The runtime uses the fixed production digests. This test also works
        # when later reviewed main sources differ from the frozen package.
        if name == "m3_12_canary_recovery.py":
            monkeypatch.setattr(custody, "PACKAGES", {sha256(raw).hexdigest()})
        monkeypatch.setattr(custody, hash_name, sha256(raw).hexdigest())
        target = reviewed / name
        target.write_bytes(raw)
        target.chmod(0o600)

    lease_path = tmp_path / "lease"
    lease_path.mkdir(mode=0o700)
    launches: list[Document] = []
    pin = {"generation": uuid(99), "manifestSha256": proof("original Caddy manifest")}
    configuration = b"original backup configuration"
    active = enrolled.NativeAuthority(
        context,
        admission["target"]["predecessorSha256"],
        admission["candidate"],
        admission["platform"],
        evidence.read(admission["prerequisites"]["livePreflight"], "receipt"),
    )

    def authority(_journal: SuccessorJournal, _token: str) -> enrolled.NativeAuthority:
        return active

    def host_boundaries(host: ModuleType) -> None:
        for name, value in {
            "STATE": state,
            "ROOT": root,
            "CANDIDATE": install,
            "SELECTION": selection,
            "LEASE": lease_path,
            "read_authority": authority,
            "require_dark_health": lambda: None,
            "_require_only_readback_process": lambda: None,
            "_open_caddy_control_runtime": lambda: nullcontext(
                SimpleNamespace(
                    locked=nullcontext, open_verified_generation=lambda _id: nullcontext(pin)
                )
            ),
            "_generation": lambda generation, *, preceding: generation,
            "accepted_predecessor": lambda _rows: (
                active.predecessor,
                {"repository_binding": proof("repository")},
            ),
        }.items():
            monkeypatch.setattr(host, name, value, raising=False)

    def initialize(
        state: Path,
        root: Path,
        raw: bytes,
        records: Evidence,
        observe: Callable[[], AdmissionContext],
    ) -> Document:
        receipt = platform_launch.initialize_launch(state, root, raw, records, observe, owner=owner)
        launches.append(receipt)
        return receipt

    def load(name: str, raw: bytes) -> ModuleType:
        module = load_module(name, raw)
        if name == "scripts.m3_12_post_dark_native":
            host_boundaries(module)
            monkeypatch.setattr(module, "initialize_launch", initialize)
        return module

    def verify_artifact(argv: list[str], **_kwargs: object) -> None:
        name = "verify-static-host-agent-artifact"
        assert argv == [custody.LIBEXEC + name, str(selected)]
        if exact_archive:
            verifier = SCRIPTS.parent / "config/ansible/roles/static_host_agent/files" / name
            subprocess.run(  # noqa: S603 - repository verifier and test-owned artifact
                [sys.executable, "-I", "-B", str(verifier), "--current-owner", str(selected)],
                check=True,
            )

    load_module = custody.load_module
    monkeypatch.setattr(custody, "require_root_action", lambda: None)
    monkeypatch.setattr(custody, "INSTALL", install)
    monkeypatch.setattr(custody, "load_module", load)
    monkeypatch.setattr(custody, "subprocess", SimpleNamespace(run=verify_artifact, DEVNULL=-3))
    host_boundaries(enrolled)
    monkeypatch.setattr(enrolled.predecessor_state, "_empty", lambda _owner: None)
    monkeypatch.setattr(enrolled.predecessor_records, "operate", lambda *_a, **_k: b"")
    monkeypatch.setattr(
        enrolled.predecessor_records,
        "decode",
        lambda _raw: [
            (
                "lineage",
                encode(
                    {
                        "observations": {
                            "lineage_sha256": proof("lineage"),
                            "audit_head_sha256": proof("index"),
                        }
                    }
                ),
            )
        ],
    )
    monkeypatch.setattr(probe, "read", lambda *_a, **_k: configuration)
    monkeypatch.setattr(
        probe,
        "configuration",
        lambda _raw: {
            "LOWERDUCKPOND_BACKUP_STATIC_RECOVERY_ENABLED": "true",
            "LOWERDUCKPOND_AUDIT_ROTATION_ENABLED": "true",
        },
    )
    monkeypatch.setattr(enrolled.locks, "_lock", lambda *_a: nullcontext())
    require_action = enrolled.lease.require_action
    monkeypatch.setattr(
        enrolled.lease,
        "require_action",
        lambda path, *, owner, token: require_action(path, owner=os.geteuid(), token=token),
    )

    @contextmanager
    def stream(raw: bytes) -> Iterator[io.TextIOWrapper]:
        with io.TextIOWrapper(io.BytesIO(raw)) as data:
            yield data

    with (
        DurableDirectory.open(root, expected_owner=owner, expected_directory_mode=0o700) as records,
        enrolled.lease.controller(lease_path, owner=owner, drain=lambda: None) as token,
    ):
        journal = SuccessorJournal(records, owner)
        active = replace(
            active, context=replace(context, lease_sha256=sha256(token.encode()).hexdigest())
        )
        original_path = root / "transaction.json"
        original_bytes = original_path.read_bytes()
        pin_bytes = encode(pin)
        journal.immutable("preceding-generation.json", pin_bytes)
        stage = recovered_stage(journal, active, custody.TIMED_PACKAGE)
        action = DarkPass(
            journal.snapshot().history.transaction_sha256,
            active.context.invocation_id,
            token,
            reviewed / "candidate.tar",
            artifact,
            reviewed / "identity.pub",
            reviewed / "signer",
            reviewed / "known_hosts",
            Path("/usr/bin/ansible-playbook"),
            post_dark_directory=reviewed,
        )

        def call(operation: str, stdin: bytes = b"", *, minute: int = 87) -> Document:
            nonlocal active
            active = replace(
                active, context=replace(active.context, now=instant(fixture_time(minute)))
            )
            command = action.native_command(operation, "unused")
            with monkeypatch.context() as patch, stream(stdin) as data:
                patch.setattr(sys, "argv", command[3:])
                patch.setattr(sys, "stdin", data)
                patch.setattr(sys, "path", list(sys.path))
                patch.delitem(sys.modules, "scripts.m3_12_canary_recap", raising=False)
                try:
                    custody.main()
                finally:
                    sys.modules.pop("scripts.m3_12_post_dark_native", None)
                    sys.modules.pop("scripts.m3_12_reviewed_recovery", None)
            return json.loads(capsys.readouterr().out)

        native_path = reviewed / "m3_12_native.py"
        native_bytes = native_path.read_bytes()
        native_path.write_bytes(native_bytes + b"\n")
        with pytest.raises(ValueError, match="fixed recovery custody refused"):
            call("first-canary-retain-recovered-dark-stage")
        assert journal.snapshot().phases[-1] == stage
        native_path.write_bytes(native_bytes)
        stage_receipt = call("first-canary-retain-recovered-dark-stage")["receiptSha256"]
        assert stage_receipt != stage["evidenceSha256"]
        repeat_start = call("start", minute=77)
        assert call("first-canary-pending-dark") == repeat_start
        wire = timed_recovery_recap(
            recap(digest(repeat_start)), instant(fixture_time(78)), instant(fixture_time(79))
        )
        wrong = timed_recovery_recap(
            recap(proof("foreign intent")), instant(fixture_time(78)), instant(fixture_time(79))
        )
        with pytest.raises(ValueError, match="intended host"):
            call("first-canary-finish-dark", wrong, minute=79)
        assert journal.snapshot().phases[-1] == repeat_start
        repeat = call("first-canary-finish-dark", wire, minute=79)
        assert repeat["phase"] == "dark-repeat" and repeat["transition"] == "committed"

        backup_start = call("start", minute=80)
        backup, reconciliation = seal_verified_restore(
            journal,
            replace(active.context, now=instant(fixture_time(81))),
            BackupAuthority(
                journal.snapshot().history.transaction_sha256,
                digest(backup_start),
                active.context.authority_sha256,
                artifact,
                proof("repository"),
                proof("lineage"),
                {},
                None,
            ),
            {
                "snapshot_id": proof("snapshot"),
                "descriptor_sha256": proof("descriptor"),
                "index_sha256": proof("index"),
                "restored_tree_sha256": proof("tree"),
                "report_sha256": active.context.authority_sha256,
            },
            started=instant(fixture_time(80)),
            finished=instant(fixture_time(81)),
            expected_index_sha256=proof("index"),
        )
        journal.advance(
            "committed", replace(active.context, now=instant(fixture_time(81))), reconciliation
        )
        proof_name = f"evidence-{backup['observationSha256']}.json"
        backup_bytes = journal.read(proof_name)
        (root / proof_name).write_bytes(encode({"tampered": True}))
        with pytest.raises(ValidationError, match=r"final-backup|evidence-changed"):
            call("start")
        assert journal.snapshot().history.phase == "activation-preparation"
        (root / proof_name).write_bytes(backup_bytes)
        activation = call("start")
        assert activation["phase"] == "activation-preparation"
        (root / "preceding-generation.json").write_bytes(encode(pin | {"generation": uuid(91)}))
        with pytest.raises(ValidationError, match="activation-pin-changed"):
            call("reconcile")
        assert journal.snapshot().phases[-1] == activation
        (root / "preceding-generation.json").write_bytes(pin_bytes)
        assert call("reconcile")["phase"] == "activation-preparation"

        repeat_receipt = {
            "format": "lowerduckpond-m3-12-receipt-v1",
            "binding": admission["binding"],
            "invocationId": active.context.invocation_id,
            "kind": "dark-repeat",
            "startedAt": fixture_time(78),
            "finishedAt": fixture_time(79),
            "oldestSupportingAt": active.preflight["oldestSupportingAt"],
            "observationSha256": repeat["evidenceSha256"],
            "outcome": "passed",
        }
        assert journal.read(f"evidence-{digest(repeat_receipt)}.json") == encode(repeat_receipt)
        reviewed_inputs = {
            k: v
            for k, v in admission["prerequisites"].items()
            if k not in {"livePreflight", "backupRestore"}
        }
        reviewed_inputs["darkStage"] = stage_receipt
        reviewed_inputs["darkRepeat"] = digest(repeat_receipt)
        call("first-canary-prepare-admission", encode(reviewed_inputs))
        assert call("start")["phase"] == "durable-launch"
        launch = call("launch")
        assert call("reconcile")["evidenceSha256"] == digest(launch)
        with pytest.raises(ValueError, match="fixed recovery custody refused"):
            call("launch")
        assert launches == [launch]
        assert platform_launch.verify_launch(state, root, owner=owner) == launch
        assert journal.read(proof_name) == backup_bytes
        assert journal.read("preceding-generation.json") == pin_bytes
        assert original_path.read_bytes() == original_bytes
