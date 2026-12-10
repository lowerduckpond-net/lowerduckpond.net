"""The late canary uses the original archive and journal through fixed action custody."""

from __future__ import annotations

import fcntl
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Event
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, Literal

import pytest
from lowerduckpond_static_contracts import manifest_digest, result_digest
from lowerduckpond_static_host_agent import entrypoints, first_canary, platform_launch
from lowerduckpond_static_host_agent.archive_cleanup_service import ArchiveCleanupClient
from lowerduckpond_static_host_agent.durable import DurableDirectory
from lowerduckpond_static_host_agent.execution import _set_terminal_phase
from lowerduckpond_static_host_agent.issuance import (
    AuthorizationIssuer,
    CommandPublicationGate,
    PublicationDisabledError,
    VerifiedArtifact,
)
from lowerduckpond_static_host_agent.locks import LockManager, LockMode, LockName
from lowerduckpond_static_host_agent.production_backup import BackupAuthority
from lowerduckpond_static_host_agent.repository import StateRecordPath, StateRepository
from lowerduckpond_static_host_agent.route_snapshot import TenantRouteSnapshot

from scripts import m3_11_production_probe as probe
from scripts import m3_12_droplet_observe as guest
from scripts import m3_12_native as enrolled
from scripts import m3_12_successor as successor
from scripts.m3_11_playbook_recap import COUNTERS
from scripts.m3_12_backup_evidence import seal_verified_restore
from scripts.m3_12_canary_playbook import DarkPass
from scripts.m3_12_canary_recap import recap_context, timed_recovery_recap
from scripts.m3_12_contracts import (
    CANARY_COUNT,
    PRODUCTION_SLOTS,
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
from scripts.production_qualification_inputs import git

from .test_m3_12_contracts import fixture_time, proof, uuid
from .test_m3_12_first_canary import canary, create_request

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


def terminal_canary_fixture(  # noqa: PLR0915 - build one exact lifecycle in audit order
    state: Path, journal: SuccessorJournal, issuer: AuthorizationIssuer, slot: int
) -> None:
    """Build one settled fixture chain through the normal issuer and audit store."""
    fixture_root = SCRIPTS.parent / "tests/static-publication/fixtures/accepted"
    tenant, deployment_id = uuid(100 + slot), uuid(200 + slot)
    tenant_path = state / "tenants" / tenant
    result = json.loads((fixture_root / "operation-result.json").read_bytes())
    site = result["manifest"]
    create = create_request(slot)
    origin = "t-" + tenant.replace("-", "") + ".lowerduckpond.com"
    site["metadata"].update(id=tenant, slug=create["slug"], canonicalOrigin=origin)
    result.update(tenantId=tenant, canonicalOrigin=origin)
    original = enrolled.decode(journal.read("transaction.json"), "transaction")

    def write(path: StateRecordPath, document: Document) -> None:
        target = state.joinpath(*path.components)
        target.write_bytes(encode(document))
        target.chmod(0o600)

    with StateRepository(state, expected_owner=journal.owner) as repository:
        for index, operation in enumerate(("create", "deploy", "archive", "delete")):
            at = fixture_time(93 + slot * 5 + index)
            request = create
            artifact = None
            if operation != "create":
                request = {
                    "apiVersion": create["apiVersion"],
                    "kind": create["kind"],
                    "operation": operation,
                    "tenantId": tenant,
                    "correlationId": uuid(300 + slot * 5 + index),
                }
                if operation == "deploy":
                    artifact = VerifiedArtifact(4096, proof("fixture payload"))
                    request["artifact"] = {"size": artifact.size, "sha256": artifact.sha256}
                journal.immutable(
                    f"canary-job-{request['correlationId']}.json",
                    encode(
                        {
                            "format": "lowerduckpond-m3-12-first-canary-job-v1",
                            "authoritySha256": original["authorizationSha256"],
                            "createCorrelationId": create["correlationId"],
                            "requestSha256": digest(request),
                        }
                    ),
                )
            issued = issuer.issue(
                encode(request),
                operator_principal="operator@example.test",
                now=instant(at),
                artifact=artifact,
            )
            result.update(
                operation=operation,
                correlationId=request["correlationId"],
                provenance={"kind": "authorization-job", "jobId": issued.job_id},
            )
            if operation == "create":
                for directory in (
                    tenant_path,
                    tenant_path / "deployments",
                    tenant_path / "archives",
                ):
                    directory.mkdir(mode=0o700)
            if operation == "deploy":
                deployment = json.loads((fixture_root / "deployment-record.json").read_bytes())
                deployment.update(
                    id=deployment_id,
                    tenantId=tenant,
                    correlationId=request["correlationId"],
                    archiveSha256=artifact.sha256,
                    createdAt=at,
                )
                write(StateRecordPath.tenant_deployment(tenant, deployment_id), deployment)
                site["spec"].update(
                    desiredState="active",
                    desiredDeployment={
                        "id": deployment_id,
                        "archiveSha256": deployment["archiveSha256"],
                    },
                )
            if operation == "archive":
                site["spec"]["desiredState"] = "archived"
                archive = json.loads((fixture_root / "archive-record.json").read_bytes())
                correlation = request["correlationId"]
                archive.update(
                    tenantId=tenant,
                    deploymentId=deployment_id,
                    correlationId=correlation,
                    key=f"archives/{correlation}.zip",
                    manifestDigest=manifest_digest(site).to_dict(),
                    createdAt=at,
                )
                write(StateRecordPath.tenant_archive(tenant, deployment_id), archive)
                result["archiveRecord"] = archive
            if operation == "delete":
                shutil.rmtree(tenant_path)
                del result["manifest"], result["archiveRecord"], result["canonicalOrigin"]
            else:
                write(StateRecordPath.tenant_desired(tenant), site)
            audit = repository.inspect_audit()
            entry = {
                "apiVersion": create["apiVersion"],
                "kind": "AuditEntry",
                "sequence": audit.entry_count,
                "previousEntryDigest": audit.terminal_digest,
                "timestamp": at,
                "operatorPrincipal": issued.document["operatorPrincipal"],
                "operation": operation,
                "tenantId": tenant,
                "correlationId": request["correlationId"],
                "resultDigest": result_digest(result).to_dict(),
                "resultStatus": "succeeded",
            }
            if operation == "delete":
                entry["deletionEvidence"] = issued.document["expectedSource"]["deletionEvidence"]
            repository.append_audit(entry)
            repository.create_immutable(StateRecordPath.authorization_result(issued.job_id), result)
            path = StateRecordPath.authorization_job(issued.job_id)
            with repository.transaction(mode=LockMode.EXCLUSIVE) as transaction:
                job = transaction.read(path)
                _set_terminal_phase(transaction, job, result, execution_validated=True)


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
    journal: SuccessorJournal,
    trusted: enrolled.NativeAuthority,
    package: str,
    retain_entry: Callable[[], None],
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
                    "guest": {
                        "candidateArtifactSha256": trusted.candidate["hostAgentSha256"],
                        "baseline": {"predecessorSha256": trusted.predecessor},
                        "bootSha256": proof("boot"),
                    },
                    "darkRecovery": {
                        "reviewedApprovalSha256": approval,
                        "packageSha256": package,
                        "pendingHeadSha256": key,
                    },
                },
            }
            trusted.preflight["observationSha256"] = seal(journal, observation)
            preflight = seal(journal, trusted.preflight)
            retain_entry()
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


def close_with_contended_state(  # noqa: PLR0913 - independent lock and mutation witnesses
    close: Callable[[], Document],
    state: Path,
    root: Path,
    marker: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    drift: Literal["revoked", "pin"] | None,
) -> Document | None:
    tenant_wait, export_wait = Event(), Event()
    acquire = LockManager.acquire

    @contextmanager
    def reported(
        manager: LockManager,
        name: LockName,
        *,
        mode: LockMode = LockMode.EXCLUSIVE,
        blocking: bool = False,
    ) -> Iterator[None]:
        if blocking and name == LockName.TENANT_STATE:
            tenant_wait.set()
        if blocking and name == LockName.EXPORT:
            export_wait.set()
        with acquire(manager, name, mode=mode, blocking=blocking):
            yield

    changed = root / ("revoked" if drift == "revoked" else "preceding-generation.json")
    original = changed.read_bytes() if drift == "pin" else None
    with (
        (state / "locks" / "tenant-state.lock").open("rb") as tenant,
        (state / "locks" / "export.lock").open("rb") as export,
        ThreadPoolExecutor(max_workers=1) as pool,
        monkeypatch.context() as local,
    ):
        fcntl.flock(tenant, fcntl.LOCK_EX)
        fcntl.flock(export, fcntl.LOCK_EX)
        local.setattr(LockManager, "acquire", reported)
        result = pool.submit(close)
        try:
            try:
                assert tenant_wait.wait(10)
                assert not result.done() and not marker.exists()
                fcntl.flock(tenant, fcntl.LOCK_UN)
                assert export_wait.wait(10)
                assert not result.done() and not marker.exists()
                if drift == "revoked":
                    changed.touch(mode=0o600)
                elif drift == "pin":
                    assert original is not None
                    changed.write_bytes(original + b"\n")
            finally:
                fcntl.flock(tenant, fcntl.LOCK_UN)
                fcntl.flock(export, fcntl.LOCK_UN)
            if drift is None:
                return result.result(timeout=10)
            with pytest.raises(ValueError, match="fixed recovery custody refused"):
                result.result(timeout=10)
            assert not marker.exists()
            return None
        finally:
            if drift == "revoked":
                changed.unlink(missing_ok=True)
            elif original is not None:
                changed.write_bytes(original)


@pytest.mark.parametrize("closeout_drift", [None, "revoked", "pin"])
def test_fixed_post_dark_entry_preserves_sealed_backup_and_launch(  # noqa: PLR0915 - one leased sequence
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    closeout_drift: Literal["revoked", "pin"] | None,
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
        if name == "m3_12_canary_recovery.py":
            assert sha256(raw).hexdigest() == custody.TIMED_PACKAGE
        else:
            # Exercise current sources for the frozen post-dark host helpers.
            monkeypatch.setattr(custody, hash_name, sha256(raw).hexdigest())
        target = reviewed / name
        target.write_bytes(raw)
        target.chmod(0o600)

    lease_path = tmp_path / "lease"
    lease_path.mkdir(mode=0o700)
    launches: list[Document] = []
    pin = {"generation": uuid(99), "manifestSha256": proof("original Caddy manifest")}
    rollback_materialized = True
    configuration = b"original backup configuration"
    publication = tmp_path / "config" / "static-publication.json"
    publication.parent.mkdir(mode=0o700)
    active = enrolled.NativeAuthority(
        context,
        admission["target"]["predecessorSha256"],
        admission["candidate"],
        admission["platform"],
        evidence.read(admission["prerequisites"]["livePreflight"], "receipt"),
    )

    def authority(_journal: SuccessorJournal, _token: str) -> enrolled.NativeAuthority:
        return active

    def historical_generation(_generation: str) -> object:
        if not rollback_materialized:
            raise FileNotFoundError("fixture historical generation pruned by tenant lifecycle")
        return nullcontext(pin)

    def host_boundaries(host: ModuleType) -> None:
        for name, value in {
            "STATE": state,
            "ROOT": root,
            "CANDIDATE": install,
            "SELECTION": selection,
            "LEASE": lease_path,
            "read_authority": authority,
            "require_dark_health": lambda: None,
            "_dark_publication": lambda: b"dark publication",
            "_running_caddy_service_identity": lambda: (uuid(55), 123),
            "datetime": SimpleNamespace(now=lambda _tz: active.context.now),
            "require_restore_admission": lambda: None,
            "PUBLICATION": publication,
            "_require_only_readback_process": lambda: None,
            "_open_caddy_control_runtime": lambda: nullcontext(
                SimpleNamespace(locked=nullcontext, open_verified_generation=historical_generation)
            ),
            "_generation": lambda generation, *, preceding: generation,
            "accepted_predecessor": lambda _rows: (
                active.predecessor,
                {"repository_binding": proof("repository")},
            ),
        }.items():
            monkeypatch.setattr(host, name, value, raising=False)

    def initialize(  # noqa: PLR0913 - mirror the real initializer's action boundary
        state: Path,
        root: Path,
        raw: bytes,
        records: Evidence,
        observe: Callable[[], AdmissionContext],
        *,
        blocking: bool = False,
    ) -> Document:
        receipt = platform_launch.initialize_launch(
            state, root, raw, records, observe, owner=owner, blocking=blocking
        )
        launches.append(receipt)
        return receipt

    def load(name: str, raw: bytes) -> ModuleType:
        module = load_module(name, raw)
        if name == "scripts.m3_12_post_dark_native":
            host_boundaries(module)
            monkeypatch.setattr(module, "initialize_launch", initialize)
        if name == "scripts.m3_12_reviewed_recovery":

            def pending(_recovery: object) -> Document:
                return {
                    "pending": journal.snapshot().phases[-1],
                    "newInvocationId": active.context.invocation_id,
                    "newLeaseSha256": active.context.lease_sha256,
                    "recapContextSha256": proof("config gate"),
                }

            monkeypatch.setattr(module.Recovery, "pending", pending)
        return module

    def installed_command(argv: list[str], **_kwargs: object) -> object:
        if argv == [custody.LIBEXEC + "check-caddy-publication-open"]:
            return SimpleNamespace(returncode=0, stdout=b"current\n")
        if argv == [custody.LIBEXEC + "static-publication-gate", "job-issuance"]:
            return SimpleNamespace(returncode=0)
        name = "verify-static-host-agent-artifact"
        assert argv == [custody.LIBEXEC + name, str(selected)]
        if exact_archive:
            verifier = SCRIPTS.parent / "config/ansible/roles/static_host_agent/files" / name
            subprocess.run(  # noqa: S603 - repository verifier and test-owned artifact
                [sys.executable, "-I", "-B", str(verifier), "--current-owner", str(selected)],
                check=True,
            )
        return None

    load_module = custody.load_module
    monkeypatch.setattr(custody, "require_root_action", lambda: None)
    monkeypatch.setattr(custody, "INSTALL", install)
    monkeypatch.setattr(custody, "load_module", load)
    monkeypatch.setattr(custody, "subprocess", SimpleNamespace(run=installed_command, DEVNULL=-3))
    monkeypatch.setattr(
        successor,
        "verify_launch",
        lambda state, root: platform_launch.verify_launch(state, root, owner=owner),
    )
    host_boundaries(enrolled)
    monkeypatch.setattr(guest, "boot_sha256", lambda _owner: proof("boot"))
    monkeypatch.setattr(custody, "datetime", SimpleNamespace(now=lambda _tz: active.context.now))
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
        entry_proof = {}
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
            if operation == "entry-receipts":
                command[4] = operation
                command.pop()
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

        def retain_entry() -> None:
            proposal = reviewed / "proposal.json"
            proposal.write_bytes(b"wrong original proposal")
            proposal.chmod(0o600)
            with pytest.raises(ValueError, match="fixed recovery custody refused"):
                call("entry-receipts", minute=74)
            proposal.write_bytes(encode({"synthetic": "proposal"}))
            gate = root / f"dark-recovery-gate-{proof('config gate')}.json"
            gate.touch(mode=0o600)
            with pytest.raises(ValueError, match="fixed recovery custody refused"):
                call("entry-receipts", minute=74)
            gate.unlink()
            entry_proof.update(call("entry-receipts", minute=74))
            assert call("entry-receipts", minute=74) == entry_proof
            assert set(entry_proof) == {
                "component",
                "transportBootstrap",
                "predecessor",
                "successor",
            }
            for slot, key in entry_proof.items():
                receipt = enrolled.decode(journal.read(f"evidence-{key}.json"), "receipt")
                assert receipt["kind"] == PRODUCTION_SLOTS[slot]
                assert receipt["observationSha256"] == {
                    "predecessor": active.predecessor,
                    "successor": active.context.enrolled_target["successorProposalSha256"],
                }.get(slot, active.preflight["observationSha256"])
                assert receipt["startedAt"] == active.preflight["startedAt"]
                assert receipt["finishedAt"] == active.preflight["finishedAt"]

        stage = recovered_stage(journal, active, custody.TIMED_PACKAGE, retain_entry)
        package_path = reviewed / "m3_12_canary_recovery.py"
        current_package = package_path.read_bytes()
        previous_package = git(
            SCRIPTS.parent,
            "show",
            "ecfe9d398cbeda63f5c491755482e836e0022366:scripts/m3_12_canary_recovery.py",
        )
        assert sha256(previous_package).hexdigest() in custody.TIMED_PACKAGES - {
            custody.TIMED_PACKAGE
        }
        package_path.write_bytes(previous_package)
        with pytest.raises(ValueError, match="fixed recovery custody refused"):
            call("first-canary-retain-recovered-dark-stage")
        assert journal.snapshot().phases[-1] == stage
        package_path.write_bytes(current_package)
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
        with pytest.raises(ValueError, match="fixed recovery custody refused"):
            call("first-canary-retain-target-safety")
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
        monkeypatch.setattr(guest, "boot_sha256", lambda _owner: proof("wrong boot"))
        with pytest.raises(ValueError, match="fixed recovery custody refused"):
            call("first-canary-retain-target-safety", minute=86)
        monkeypatch.setattr(guest, "boot_sha256", lambda _owner: proof("boot"))
        reviewed_inputs = entry_proof | call("first-canary-retain-target-safety", minute=86)
        target = enrolled.decode(
            journal.read(f"evidence-{reviewed_inputs['targetSafety']}.json"), "receipt"
        )
        assert target["finishedAt"] == fixture_time(86)
        assert target["observationSha256"] != active.preflight["observationSha256"]
        reviewed_inputs["darkStage"] = stage_receipt
        reviewed_inputs["darkRepeat"] = digest(repeat_receipt)
        call("first-canary-prepare-admission", encode(reviewed_inputs))
        assert call("start")["phase"] == "durable-launch"
        launch = call("launch")
        assert call("reconcile")["evidenceSha256"] == digest(launch)
        with pytest.raises(ValueError, match="fixed recovery custody refused"):
            call("launch")

        action = replace(action, enabled=True)
        (root / proof_name).write_bytes(encode({"tampered": True}))
        with pytest.raises(ValidationError, match=r"final-backup|evidence-changed"):
            call("start", minute=88)
        assert journal.snapshot().history.phase == "enabled-convergence"
        assert not journal.snapshot().history.pending
        (root / proof_name).write_bytes(backup_bytes)
        enabled = call("start", minute=88)
        assert enabled["phase"] == "enabled-convergence"
        assert action.pending(encode(call("first-canary-pending-enabled"))) == enabled
        stage_configuration = enrolled.stage_configuration(enabled["phase"], artifact)
        assert enrolled.gate(journal, encode(stage_configuration), token) == enabled["phase"]
        with pytest.raises(ValidationError, match="stage-configuration-changed"):
            enrolled.gate(
                journal, encode(stage_configuration | {"publication_enabled": False}), token
            )
        with pytest.raises(ValueError, match="fixed recovery custody refused"):
            call("launch")

        def publication_view(value: bool) -> None:
            publication.unlink(missing_ok=True)
            publication.write_bytes(
                encode(
                    {
                        "format": "lowerduckpond-static-publication-gate-v1",
                        "static_publication_enabled": value,
                    }
                )
            )
            publication.chmod(0o400)

        def enabled_recap(intent: Document, *, changed: int = 0, started: int = 89) -> bytes:
            raw = json.loads(recap(digest(intent)))
            raw["hosts"][enrolled.CANARY_PLAYBOOK_HOST]["changed"] = changed
            return timed_recovery_recap(
                encode(raw), instant(fixture_time(started)), instant(fixture_time(91))
            )

        publication_view(False)
        wire = enabled_recap(enabled, changed=1)
        with pytest.raises(ValueError, match="fixed recovery custody refused"):
            call("first-canary-finish-enabled", wire, minute=91)
        assert journal.snapshot().phases[-1] == enabled
        publication_view(True)
        with pytest.raises(ValueError, match="intended host"):
            call("first-canary-finish-enabled", enabled_recap(repeat_start), minute=91)
        assert (
            call("first-canary-finish-enabled", wire, minute=91)["phase"] == "enabled-convergence"
        )
        enabled_repeat = call("start", minute=91)
        assert enabled_repeat["phase"] == "enabled-repeat"
        assert (
            enrolled.gate(
                journal,
                encode(enrolled.stage_configuration(enabled_repeat["phase"], artifact)),
                token,
            )
            == enabled_repeat["phase"]
        )
        with pytest.raises(ValueError, match="idempotent"):
            call(
                "first-canary-finish-enabled",
                enabled_recap(enabled_repeat, changed=1, started=91),
                minute=91,
            )
        assert journal.snapshot().phases[-1] == enabled_repeat
        assert (
            call(
                "first-canary-finish-enabled", enabled_recap(enabled_repeat, started=91), minute=91
            )["transition"]
            == "committed"
        )
        assert journal.snapshot().history.phase == "canary"
        with pytest.raises(ValueError, match="fixed recovery custody refused"):
            call("first-canary-close-issuance", minute=92)
        started = call("first-canary-start-jobs", minute=92)
        assert started["phase"] == "canary" and started["transition"] == "started"
        for name in ("exports", "intake"):
            (state / name).mkdir(mode=0o700)
        for name in ("export", "intake"):
            (state / "locks" / f"{name}.lock").touch(mode=0o600)
        monkeypatch.setattr(first_canary, "AUTHORITY", root)
        monkeypatch.setattr(first_canary, "OWNER", owner)
        remote_verified = True
        verified_archives = []

        def verify_retired(
            _client: ArchiveCleanupClient, job: str, record: Document, *, mode: str
        ) -> bool:
            assert mode == "retired"
            with (
                StateRepository(state, expected_owner=owner) as repo,
                repo.transaction(mode=LockMode.EXCLUSIVE),
            ):
                verified_archives.append((job, record["key"]))
            return remote_verified

        monkeypatch.setattr(ArchiveCleanupClient, "verify_terminal", verify_retired)
        route_generation = TenantRouteSnapshot(
            json.loads((state / "platform/namespace.json").read_bytes()), ()
        )

        @contextmanager
        def held_publication(repo: StateRepository) -> Iterator[None]:
            repo.require_held(LockName.PUBLICATION, mode=LockMode.EXCLUSIVE)
            repo.require_held(LockName.TENANT_STATE, mode=LockMode.EXCLUSIVE)
            yield

        monkeypatch.setattr(
            entrypoints,
            "_open_caddy_control_runtime",
            lambda: nullcontext(
                SimpleNamespace(
                    using_held_publication_lock=held_publication,
                    read_active=lambda: uuid(55),
                    read_generation_route_snapshot=lambda _id: route_generation,
                )
            ),
        )
        monkeypatch.setattr(entrypoints, "_tenant_release_namespace_ids", tuple)
        marker = root / "canary-closed"
        with StateRepository(state, expected_owner=owner) as repo:
            issuer = AuthorizationIssuer(
                repo,
                gate=CommandPublicationGate(Path("/usr/bin/true")),
                entropy=lambda size: b"\x55" * size,
            )
            terminal_canary_fixture(state, journal, issuer, 1)
            with pytest.raises(ValueError, match="fixed recovery custody refused"):
                call("first-canary-close-issuance", minute=110)
            assert not marker.exists() and not verified_archives
            terminal_canary_fixture(state, journal, issuer, 2)
            rollback_materialized = False
            remote_verified = False
            with pytest.raises(ValueError, match="fixed recovery custody refused"):
                call("first-canary-close-issuance", minute=110)
            assert not marker.exists()
            remote_verified = True
            extra_grant = root / f"canary-job-{uuid(999)}.json"
            extra_grant.touch(mode=0o600)
            with pytest.raises(ValueError, match="fixed recovery custody refused"):
                call("first-canary-close-issuance", minute=110)
            extra_grant.unlink()
            monkeypatch.setattr(entrypoints, "_tenant_release_namespace_ids", lambda: (uuid(101),))
            with pytest.raises(ValueError, match="fixed recovery custody refused"):
                call("first-canary-close-issuance", minute=110)
            assert not marker.exists()
            monkeypatch.setattr(entrypoints, "_tenant_release_namespace_ids", tuple)
            verified_archives.clear()

            def close() -> Document:
                return call("first-canary-close-issuance", minute=110)

            if closeout_drift is not None:
                assert (
                    close_with_contended_state(
                        close, state, root, marker, monkeypatch, drift=closeout_drift
                    )
                    is None
                )
                verified_archives.clear()
            closed = close_with_contended_state(close, state, root, marker, monkeypatch, drift=None)
            assert closed is not None
            inode = marker.stat().st_ino
            assert len(verified_archives) == len(set(verified_archives)) == CANARY_COUNT
            assert {row["tenantId"] for row in closed["tenants"]} == {uuid(101), uuid(102)}
            assert closed["canaryIntentSha256"] == digest(started)
            remote_verified = False
            assert call("first-canary-close-issuance", minute=111) == closed
            assert len(verified_archives) == CANARY_COUNT
            assert marker.read_bytes() == encode(closed) and marker.stat().st_ino == inode
            assert journal.snapshot().phases[-1] == started
            grant_file = root / f"canary-job-{uuid(306)}.json"
            grant_raw = grant_file.read_bytes()
            grant_file.write_bytes(encode({"modified": True}))
            with pytest.raises(ValueError, match="fixed recovery custody refused"):
                call("first-canary-close-issuance", minute=111)
            grant_file.write_bytes(grant_raw)
            assert marker.read_bytes() == encode(closed) and marker.stat().st_ino == inode
            for slot in (1, 2):
                with pytest.raises(PublicationDisabledError):
                    issuer.recognize_exact_retry(
                        encode(create_request(slot)),
                        operator_principal="operator@example.test",
                        artifact=None,
                    )
        assert launches == [launch]
        assert platform_launch.verify_launch(state, root, owner=owner) == launch
        assert journal.read(proof_name) == backup_bytes
        assert journal.read("preceding-generation.json") == pin_bytes
        assert original_path.read_bytes() == original_bytes
