"""Exercise the paired delivery and fixed cold-Restore play entry."""

from __future__ import annotations

import json
import os
import subprocess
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
        monkeypatch.setattr(operator, "_controller_packages", lambda *_: operator.REPOSITORY)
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
        "sitePolicy": policy,
        "backupNodeName": "fixture-source",
        "operatorPublicKey": "fixture-operator-key",
        "operatorPrincipal": "fixture-operator",
    }
    return (
        operator.ColdRestore(inputs, source, restore, review, artifact),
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

    local = subprocess.run

    def play(command: tuple[str, ...], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if any(arg.endswith("/verify-static-host-agent-artifact") for arg in command):
            return local(command, **kwargs)
        dispatched.append(command)
        assert (
            "--list-hosts" not in command
            and command[command.index("--limit") + 1] == "m312-restore"
        )
        env = kwargs["env"]
        assert isinstance(env, dict) and "SPACES_BACKUP_ACCESS_KEY_ID" not in env
        staged = read(attempt / "install-restore", "stage.json")
        assert (
            staged["host_recovery_bootstrap_enabled"] and not staged["static_publication_enabled"]
        )
        inventory = local(
            (command[0], "--list-hosts", *command[1:]), env=env, check=True, capture_output=True
        )
        assert b"hosts (1)" in inventory.stdout and b"m312-source" not in inventory.stdout
        path = Path(command[-2][1:])
        runtime = read(path.parent, path.name)
        tasks = yaml.safe_load(
            (operator.REPOSITORY / "config/ansible/roles/host_recovery/tasks/main.yml").read_text()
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
        preflight = local(
            (
                command[0],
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
        return subprocess.CompletedProcess(command, 0)

    for name in operator.CREDENTIALS:
        monkeypatch.setenv(name, "isolated-synthetic-fixture")
    monkeypatch.setenv("SPACES_BACKUP_ACCESS_KEY_ID", "must-stay-on-source")
    monkeypatch.setattr(operator.subprocess, "run", play)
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
