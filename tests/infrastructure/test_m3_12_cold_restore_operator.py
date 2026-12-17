"""Exercise the paired delivery and fixed cold-Restore play entry."""

from __future__ import annotations

import json
import os
import runpy
import subprocess
import sys
import tarfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from infrastructure.test_m3_12_droplet_adapters import Captures, adapter, endpoint
from infrastructure.test_m3_12_droplet_controller import (
    _bind_source_launch,
    observation,
    recovery_files,
    recovery_policy,
)
from infrastructure.test_m3_12_droplet_journey import fixture as fixture  # noqa: PLC0414
from infrastructure.test_m3_12_droplet_journey import paired_scope, proof
from infrastructure.test_m3_12_droplet_journey import records as records  # noqa: PLC0414
from scripts import m3_12_cold_restore_operator as operator
from scripts import m3_12_droplet_ssh as ssh
from scripts.m3_12_contracts import Document, ValidationError, digest, encode
from scripts.m3_12_diagnostic_store import Attempt, publish, read
from scripts.m3_12_disposable_routing import POLICY_FORMAT, reviewed_routing_policy
from scripts.m3_12_droplet_controller import (
    prepare,
    prepare_cold_restore,
    prepare_install_handoff,
    stage_restore_delivery,
)
from scripts.m3_12_droplet_native import REPOSITORY
from scripts.m3_12_droplet_observe import FENCE_FORMAT
from scripts.m3_12_droplet_scope import ReviewedJourney


@pytest.fixture
def restore_case(
    fixture: tuple[Attempt, Document, ReviewedJourney],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[operator.ColdRestore, Document, dict[str, Document]]:
    attempt, full, reviewed = fixture
    scope = paired_scope(full)
    policy = {
        "format": POLICY_FORMAT,
        "runId": scope["runId"],
        "invocationId": scope["invocationId"],
        "platform": "source.platform.example",
        "tenantScope": "source.tenant.example",
        "tenants": [],
    }
    scope["sitePolicySha256"] = digest(policy)
    exact = os.environ.get("LDP_COLD_RESTORE_TEST_ARCHIVE")
    artifact = Path(exact).resolve(strict=True) if exact else tmp_path / "reviewed.tar"
    if not exact:
        artifact.write_bytes(b"cold fixture candidate")

    scope["candidate"]["hostAgentSha256"] = operator._digest(artifact)
    for role, machine in (("source", "a" * 32), ("restore", "b" * 32)):
        host = scope["resources"]["hosts"][role]
        host["enrollment"]["machineSha256"] = proof(machine)
        host["target"]["enrollmentSha256"] = digest(host["enrollment"])
    archive = scope["resources"]["storage"]["source"]["archive"]
    archive["region"] = "sfo3"
    reviewed = replace(
        reviewed,
        manifest_sha256=digest(scope),
        candidate=encode(scope["candidate"]),
        site_policy_sha256=digest(policy),
        observed_resources=encode(scope["resources"]),
    )
    source = endpoint(tmp_path, scope, "source")
    restore = endpoint(tmp_path, scope, "restore")
    reports = {role: observation(host) for role, host in (("source", source), ("restore", restore))}
    for role, report in reports.items():
        registration = scope["resources"]["hosts"][role]["enrollment"]
        report["hostIdentity"] = {name: registration[name] for name in report["hostIdentity"]}

    def observe(arguments: list[str], **_kwargs: object) -> bytes:
        role = "source" if arguments[-2].endswith(source.provider.ipv4) else "restore"
        return encode(reports[role])

    monkeypatch.setattr(ssh, "bounded_command", observe)
    excluded = encode(json.loads(reviewed.production_exclusions)["hosts"])
    targets = prepare(attempt, source, restore, excluded)
    target, fence = recovery_policy(attempt, artifact=scope["candidate"]["hostAgentSha256"])
    target["archiveTarget"] = {"region": archive["region"], "bucket": archive["bucket"]}
    trusted = recovery_files(tmp_path / "original", target, fence)
    _bind_source_launch(trusted, target, targets["source"][0], scope["runId"])
    prepare_cold_restore(
        attempt,
        source,
        restore,
        excluded,
        inputs_directory=trusted,
        routing=reviewed_routing_policy(scope, encode(policy)),
    )
    stage_restore_delivery(attempt, restore, excluded, inputs_directory=trusted)
    prepare_install_handoff(attempt, restore, excluded)
    runner = Captures(attempt, scope)
    backup = {"snapshotId": target["snapshotId"]}
    publish(attempt.directory, f"evidence-{digest(backup)}.json", backup)
    runner.evidence["backup-fence"] = {
        "sourceFence": digest(json.loads(fence)),
        "originalBackup": digest(backup),
    }
    inputs = adapter((attempt, scope, reviewed), "cold-install", runner)
    review = {
        "originPullCaSha256": [
            operator._digest(path)
            for path in sorted(
                (attempt.directory / "restore-delivery").glob("original-origin-pull-ca-*.pem")
            )
        ],
        "installerBundleSha256": proof("bundle"),
        "sitePolicy": policy,
        "backupNodeName": "fixture-source",
        "operatorPublicKey": "fixture-operator-key",
        "operatorPrincipal": "fixture-operator",
    }
    return (
        operator.ColdRestore(inputs, source, restore, review, artifact, tmp_path / "installer.zip"),
        json.loads(fence),
        reports,
    )


def test_only_enrolled_restore_applies_with_the_original_snapshot_and_closed_source(  # noqa: PLR0915 - share one pending intent across negative controls and the native command
    restore_case: tuple[operator.ColdRestore, Document, dict[str, Document]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work, fence, reports = restore_case
    attempt = work.inputs.attempt.directory
    delivered = read(attempt, "droplet-restore-delivery.json")
    artifact = operator._digest(work.artifact)
    reports["source"]["state"] = {
        "artifactSha256": artifact,
        "publication": "enabled",
        "launchPresent": True,
    }
    open_source = False
    dispatched = []

    def wire(arguments: list[str], **_kwargs: object) -> bytes:
        role = "source" if arguments[-2].endswith(work.source.provider.ipv4) else "restore"
        report = reports[role]
        command = arguments[-1]
        if command == ssh.REMOTE_PROBE:
            return encode(report)
        if command.endswith("--verify-delivery"):
            assert role == "restore"
            return encode({name: value for name, value in delivered.items() if name != "format"})
        if command.endswith("--status"):
            assert role == "restore"
            return encode({"phase": "not-started"})
        observed = {
            "format": FENCE_FORMAT,
            "observation": report,
            "gateSha256": fence["sourceGateDigest"]["value"],
            "ingressClosed": not (role == "source" and open_source),
            "caddyInactive": True,
        }
        if command.endswith("--restore-fence"):
            assert role == "source"
            return encode(observed)
        assert role == "restore" and command.endswith("--cold-install")
        return encode({"fence": observed, "certificateStoreAbsent": True})

    @contextmanager
    def session(
        destination: ssh.Endpoint,
        pin: Path,
        installer: operator.Installer,
        before: Document,
        candidate: Path,
    ) -> Iterator[tuple[object, operator.Installer]]:
        assert destination == work.destination and pin == attempt / "install-restore/known_hosts"
        assert (
            installer.phase == "restore"
            and before == reports["restore"]
            and candidate == work.artifact
        )
        assert (
            "target.json" in installer.delivery
            and set(delivered["publicationFiles"]) <= installer.delivery.keys()
        )
        yield object(), installer

    def play(
        directory: Path,
        destination: ssh.Endpoint,
        _owner: object,
        runtime: Document,
        _context: str,
        *,
        credentials: dict[str, str],
        installer: operator.Installer,
    ) -> Document:
        dispatched.append(installer.phase)
        assert set(credentials) == set(operator.SITE_CREDENTIALS)
        assert set(credentials.values()) == {"isolated-synthetic-fixture"}
        staged = read(directory, "stage.json")
        assert (
            staged["host_recovery_bootstrap_enabled"] and not staged["static_publication_enabled"]
        )
        assert runtime.items() >= staged.items()
        path = directory / "native-preflight.json"
        runtime["host_recovery_preflight_site_packages"] = str(
            _controller_packages(work.artifact, directory)
            if os.environ.get("LDP_COLD_RESTORE_TEST_ARCHIVE")
            else REPOSITORY
        )
        env = {**os.environ, "ANSIBLE_CONFIG": str(REPOSITORY / "config/ansible/ansible.cfg")}
        tasks = yaml.safe_load(
            (REPOSITORY / "config/ansible/roles/host_recovery/tasks/main.yml").read_text()
        )
        publish(
            path.parent,
            "native-preflight.json",
            [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {**staged, **runtime, "ansible_facts": {"machine_id": "b" * 32}},
                    "tasks": [
                        *tasks[:2],
                        {"ansible.builtin.debug": {"var": "host_recovery_bootstrap_inputs.stdout"}},
                    ],
                }
            ],
        )
        preflight = subprocess.run(  # noqa: S603 - local delegated preflight only
            (
                str(REPOSITORY / ".venv/bin/ansible-playbook"),
                "-i",
                "localhost,",
                "-c",
                "local",
                str(path.parent / "native-preflight.json"),
            ),
            env=env,
            check=False,
            capture_output=True,
        )
        assert preflight.returncode == 0, preflight.stdout.decode() + preflight.stderr.decode()
        assert delivered["trustedInputsDigest"]["value"].encode() in preflight.stdout
        reports["restore"]["state"] = {
            "artifactSha256": artifact,
            "publication": "dark",
            "launchPresent": False,
        }
        return {"recapSha256": proof("recap")}

    for name in operator.CREDENTIALS:
        monkeypatch.setenv(name, "isolated-synthetic-fixture")
    monkeypatch.setenv("SPACES_BACKUP_ACCESS_KEY_ID", "must-stay-on-source")
    monkeypatch.setattr(operator, "cold_session", session)
    monkeypatch.setattr(operator, "reviewed_bundle", lambda *_: b"reviewed")
    monkeypatch.setattr(operator, "_run_site", play)
    open_source = True
    with pytest.raises(ValidationError, match="droplet-cold-restore-source-not-fenced"):
        operator.run(work, execute=wire)
    open_source = False
    backup_path = attempt / f"evidence-{digest({'snapshotId': fence['snapshotId']})}.json"
    raw = backup_path.read_bytes()
    backup_path.write_bytes(encode({"snapshotId": proof("other snapshot")}))
    with pytest.raises(ValidationError, match="droplet-cold-restore-originals-changed"):
        operator.run(work, execute=wire)
    assert not dispatched
    backup_path.write_bytes(raw)
    result = operator.run(work, execute=wire)
    assert result["protectedDelivery"]["restoreStatus"] == {"phase": "not-started"}
    assert result["emptyCertificateStore"]["absent"]
    assert result["closedIngress"]["ingressClosed"]
    with pytest.raises(ValidationError, match="droplet-cold-restore-already-submitted"):
        operator.run(work, execute=wire)
    assert len(dispatched) == 1


def _controller_packages(artifact: Path, directory: Path) -> Path:
    tools = REPOSITORY / "config/ansible/roles/static_host_agent/files"
    installer = runpy.run_path(str(tools / "install-static-host-agent-artifact"))
    extracted = directory / "verified-artifact"
    extracted.mkdir(mode=0o700)
    with tarfile.open(artifact, mode="r:") as archive:
        installer["extract_archive"](archive, installer["validate_archive"](archive), extracted)
    subprocess.run(  # noqa: S603 - fixed manifest verifier on the selected archive
        (
            sys.executable,
            "-IB",
            str(tools / "verify-static-host-agent-artifact"),
            "--current-owner",
            str(extracted),
        ),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        check=True,
    )
    return extracted / "site-packages"
