"""Run the native cold bootstrap on the independently enrolled Restore only."""

from __future__ import annotations

import argparse
import os
import runpy
import subprocess
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from lowerduckpond_static_host_agent.host_restore_bootstrap import verify_bootstrap_inputs
from lowerduckpond_static_host_agent.host_restore_fence import require_fence_policy
from lowerduckpond_static_host_agent.host_restore_inputs import RestoreInputs

from scripts.m3_12_contracts import Document, ValidationError, digest, encode, require
from scripts.m3_12_diagnostic_store import Attempt, publish, read
from scripts.m3_12_disposable_routing import reviewed_routing_policy
from scripts.m3_12_droplet_controller import COLD_STATE
from scripts.m3_12_droplet_inventory import ApprovedAllocation, ProviderIdentity
from scripts.m3_12_droplet_journey import committed_dispatches
from scripts.m3_12_droplet_native import (
    REPOSITORY,
    AdapterInputs,
    inspect_host,
    inspect_restore,
    sealed_site,
)
from scripts.m3_12_droplet_scope import PAIRED_ALLOCATION
from scripts.m3_12_droplet_ssh import (
    Endpoint,
    ReadExecutor,
    observe_cold_restore,
    observe_restore_fence,
)
from scripts.m3_12_droplet_storage import storage_target
from scripts.m3_12_source_operator import _digest, _inputs
from scripts.qualification_probe import bounded_command

COLD_INSTALL = frozenset({"cold-install"})
CREDENTIALS = (
    "LDP_RESTORE_CADDY_DNS_TOKEN",
    "LDP_RESTORE_RESTIC_PASSWORD",
    "LDP_RESTORE_RESTIC_ACCESS_KEY_ID",
    "LDP_RESTORE_RESTIC_SECRET_ACCESS_KEY",
    "LDP_RESTORE_ARCHIVE_ACCESS_KEY_ID",
    "LDP_RESTORE_ARCHIVE_SECRET_ACCESS_KEY",
)


@dataclass(frozen=True)
class ColdRestore:
    inputs: AdapterInputs
    source: Endpoint
    destination: Endpoint
    source_review: Document
    artifact: Path


def _original(work: ColdRestore, action: Document, recovery: RestoreInputs) -> Document:
    attempt = work.inputs.attempt.directory
    reference = action["prerequisites"]["backup-fence"]
    original = read(attempt, reference["file"])
    evidence = original["evidence"]
    fence = read(attempt / "restore-delivery", f"source-fence-{recovery.restore_id}.json")
    backup = read(attempt, f"evidence-{evidence['originalBackup']}.json")
    require(
        original["outcome"] == "committed"
        and digest(original) == reference["sha256"]
        and digest(fence) == evidence["sourceFence"]
        and digest(backup) == evidence["originalBackup"]
        and backup["snapshotId"] == recovery.snapshot_id,
        "droplet-cold-restore-originals-changed",
    )
    return require_fence_policy(encode(fence), recovery)


def _source_fence(
    work: ColdRestore, scope: Document, fence: Document, execute: ReadExecutor
) -> Document:
    record = observe_restore_fence(work.source, executor=execute)
    source = scope["resources"]["hosts"]["source"]
    observed = record["observation"]
    require(
        work.source.allocation.role == "source"
        and work.source.provider.document()["projectIdSha256"]
        == source["target"]["droplet"]["projectIdSha256"]
        and observed["metadata"]["dropletId"] == source["target"]["droplet"]["dropletId"]
        and observed["hostIdentity"]
        == {
            key: source["enrollment"][key]
            for key in ("hostKeySha256", "machineSha256", "systemUuidSha256")
        }
        and observed["state"]["artifactSha256"] == scope["candidate"]["hostAgentSha256"]
        and observed["state"]["launchPresent"] is True
        and record["gateSha256"] == fence["sourceGateDigest"]["value"]
        and record["ingressClosed"] is True
        and record["caddyInactive"] is True,
        "droplet-cold-restore-source-not-fenced",
    )
    return record


def _variables(work: ColdRestore, scope: Document, action: Document, ca_count: int) -> Document:
    def secret(name: str) -> str:
        return "{{ lookup('ansible.builtin.env', '" + name + "') }}"

    site = work.inputs.attempt.directory / "restore-delivery"
    repository = storage_target(scope, action, "restore", "restic")
    archive = storage_target(scope, action, "restore", "archive")
    review = work.source_review
    return {
        "firewall_admin_source_cidrs": scope["resources"]["hosts"]["restore"]["adminCidrs"],
        "caddy_origin_pull_enforcement_enabled": True,
        "caddy_origin_pull_ca_paths": [
            str(site / f"original-origin-pull-ca-{i}.pem") for i in range(ca_count)
        ],
        "static_host_agent_artifact_path": str(work.artifact),
        "static_host_agent_archive_lifecycle_enabled": True,
        "backup_node_name": review["backupNodeName"],
        "backup_repository": repository.repository,
        "backup_spaces_region": repository.region,
        "static_operator_public_key": review["operatorPublicKey"],
        "static_operator_principal": review["operatorPrincipal"],
        "caddy_cloudflare_api_token": secret(CREDENTIALS[0]),
        "backup_restic_password": secret(CREDENTIALS[1]),
        "backup_spaces_access_key_id": secret(CREDENTIALS[2]),
        "backup_spaces_secret_access_key": secret(CREDENTIALS[3]),
        "static_host_agent_archive_configuration": {
            "format": "lowerduckpond-archive-configuration-v1",
            "region": archive.region,
            "bucket": archive.bucket,
            "accessKeyId": secret(CREDENTIALS[4]),
            "secretAccessKey": secret(CREDENTIALS[5]),
        },
    }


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


def _evidence(
    work: ColdRestore, before: Document, fence: Document, execute: ReadExecutor
) -> Document:
    delivered = inspect_restore(work.inputs, work.destination, execute)
    cold = observe_cold_restore(work.destination, executor=execute)
    observed = cold["fence"]["observation"]
    require(
        delivered["restoreStatus"] == {"phase": "not-started"}
        and delivered["guestObservationSha256"] == digest(observed)
        and observed["bootSha256"] == before["bootSha256"]
        and observed["state"]["publication"] == "dark"
        and not observed["state"]["launchPresent"]
        and cold["fence"]["gateSha256"] == fence["sourceGateDigest"]["value"]
        and cold["fence"]["ingressClosed"]
        and cold["fence"]["caddyInactive"]
        and cold["certificateStoreAbsent"],
        "droplet-cold-restore-readback-unverified",
    )
    return {
        "protectedDelivery": delivered,
        "closedIngress": cold["fence"],
        "emptyCertificateStore": {"bootSha256": observed["bootSha256"], "absent": True},
    }


def run(work: ColdRestore, *, execute: ReadExecutor = bounded_command) -> Document:
    """Submit once, retain the private first play output, and prove installed cold state."""
    inputs = work.inputs
    attempt = inputs.attempt.directory
    with inputs.attempt.lock("droplet-journey.lock", blocking=False):
        scope, action = inputs.open(COLD_INSTALL)
        key = digest(action)
        marker = f"cold-install-submitted-{key}.json"
        require(
            scope["format"] == PAIRED_ALLOCATION
            and work.destination.allocation.role == "restore"
            and "cold-install" not in committed_dispatches(inputs.attempt, scope),
            "droplet-cold-restore-role-or-phase-changed",
        )
        require(not os.path.lexists(attempt / marker), "droplet-cold-restore-already-submitted")
        site = sealed_site(inputs, work.destination)
        delivery = attempt / "restore-delivery"
        recovery = RestoreInputs.load(delivery, owner=os.geteuid())
        plan = read(attempt, "droplet-cold-restore-inputs.json")
        require(
            recovery.disposable_routing
            == reviewed_routing_policy(scope, encode(work.source_review["sitePolicy"]))
            and recovery.document["launch"] is not None
            and plan["sourceLaunch"] is not None
            and plan["trustedInputs"] == recovery.digest
            and plan["destinationTargetSha256"] == site.target_sha256
            and plan["sourceTargetSha256"]
            == digest(scope["resources"]["hosts"]["source"]["target"])
            and _digest(work.artifact)
            == recovery.document["originalArtifactSha256"]
            == scope["candidate"]["hostAgentSha256"],
            "droplet-cold-restore-policy-changed",
        )
        ca_count = verify_bootstrap_inputs(delivery, recovery, owner=os.geteuid())
        fence = _original(work, action, recovery)
        source = _source_fence(work, scope, fence, execute)
        before = inspect_host(inputs, work.destination, execute)
        readback = read(attempt, f"droplet-cold-restore-readback-{digest(before)}.json")
        require(
            before["state"] in COLD_STATE and readback["inputsSha256"] == digest(plan),
            "droplet-cold-restore-target-changed",
        )
        credentials = {name: os.environ.get(name, "") for name in CREDENTIALS}
        require(all(credentials.values()), "droplet-cold-restore-credentials-missing")
        variables = _variables(work, scope, action, ca_count)
        archive = variables["static_host_agent_archive_configuration"]
        require(
            recovery.document["archiveTarget"]
            == {name: archive[name] for name in ("region", "bucket")},
            "droplet-cold-restore-archive-target-changed",
        )
        with TemporaryDirectory(prefix="cold-install-", dir=attempt) as scratch:
            variables["host_recovery_preflight_site_packages"] = str(
                _controller_packages(work.artifact, Path(scratch))
            )
            arguments = Path(scratch) / "site-inputs.json"
            publish(Path(scratch), arguments.name, variables)
            publish(
                attempt,
                marker,
                {
                    "intentSha256": key,
                    "beforeSha256": digest(before),
                    "sourceFenceSha256": digest(source),
                    "trustedInputsDigest": recovery.digest,
                },
            )
            log = attempt / f"cold-install-{key}.log"
            descriptor = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            command = (
                *site.argv[:1],
                *site.argv[2:-1],
                "--extra-vars",
                f"@{arguments}",
                site.argv[-1],
            )
            with os.fdopen(descriptor, "wb") as output:
                result = subprocess.run(  # noqa: S603 - exact play, enrolled inventory and sealed inputs
                    command,
                    env={
                        "PATH": "/usr/bin:/bin",
                        "HOME": str(Path.home()),
                        "ANSIBLE_CONFIG": str(site.config),
                        "ANSIBLE_HOME": scratch,
                        "ANSIBLE_PIPELINING": "true",
                        "ANSIBLE_SSH_RETRIES": "0",
                        **credentials,
                    },
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    check=False,
                )
            publish(attempt, f"cold-install-exit-{key}.json", {"returnCode": result.returncode})
        require(result.returncode == 0, "droplet-cold-restore-play-failed")
        evidence = _evidence(work, before, fence, execute)
        require(
            _source_fence(work, scope, fence, execute) == source,
            "droplet-cold-restore-source-fence-changed",
        )
        for record in evidence.values():
            name = f"evidence-{digest(record)}.json"
            try:
                publish(attempt, name, record)
            except FileExistsError:
                require(read(attempt, name) == record, "droplet-cold-restore-evidence-changed")
        publish(
            attempt,
            f"cold-install-result-{key}.json",
            {
                "intentSha256": key,
                "evidence": {name: digest(record) for name, record in evidence.items()},
            },
        )
        return evidence


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("attempt", type=Path)
    parser.add_argument("--source-review-sha256", required=True)
    parser.add_argument("--identity-file", required=True, type=Path)
    parser.add_argument("--restore-host-key", required=True, type=Path)
    parser.add_argument("--artifact", required=True, type=Path)
    args = parser.parse_args()
    try:
        attempt = Attempt(args.attempt.absolute())
        review, source_inputs, source = _inputs(
            attempt, args.source_review_sha256, args.identity_file
        )
        intent = read(attempt.directory, "journey-cold-install-intent.json")
        inputs = AdapterInputs(
            attempt, source_inputs.allocation, source_inputs.reviewed, encode(intent)
        )
        scope, _ = inputs.open(COLD_INSTALL)
        host = scope["resources"]["hosts"]["restore"]
        target = host["target"]
        provider = ProviderIdentity(
            target["droplet"]["projectIdSha256"],
            target["droplet"]["dropletId"],
            host["enrollment"]["ipv4"],
        )
        restore = Endpoint(
            ApprovedAllocation(
                scope["runId"],
                "restore",
                target["stateSha256"],
                target["allocationSha256"],
                target["inventorySha256"],
                target["transactionNamespaceSha256"],
                provider,
            ),
            provider,
            args.restore_host_key.read_bytes(),
            args.identity_file,
        )
        evidence = run(ColdRestore(inputs, source, restore, review, args.artifact))
    except ValidationError as error:
        parser.exit(2, f"Cold Restore refused ({error}). Inspect the private attempt.\n")
    except OSError, RuntimeError, KeyError, ValueError, TypeError:
        parser.exit(2, "Cold Restore incomplete. Inspect the private attempt.\n")
    print(digest(evidence))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
