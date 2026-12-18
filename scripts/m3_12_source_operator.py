"""Converge a reviewed fenced source, retaining one owner across the paired repeat."""

from __future__ import annotations

import argparse
import io
import os
import re
import shlex
import subprocess
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import file_digest, sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import IO

from lowerduckpond_static_contracts import decode_json_object
from lowerduckpond_static_host_agent.durable import DurableDirectory

from scripts.m3_11_playbook_recap import MAX_RECEIPT_BYTES, validate_recap
from scripts.m3_12_contracts import (
    MAX_RECORD_BYTES,
    Document,
    Evidence,
    ValidationError,
    _prerequisites,
    decode,
    digest,
    encode,
    instant,
    receipt_time,
    require,
)
from scripts.m3_12_diagnostic_store import Attempt, publish, read
from scripts.m3_12_disposable_routing import prepare_source_bootstrap
from scripts.m3_12_droplet_action import RESUME_FORMAT
from scripts.m3_12_droplet_inventory import ApprovedAllocation, ProviderIdentity
from scripts.m3_12_droplet_journey import committed_dispatches
from scripts.m3_12_droplet_native import REPOSITORY, AdapterInputs, inspect_host
from scripts.m3_12_droplet_scope import PAIRED_ALLOCATION, ReviewedJourney
from scripts.m3_12_droplet_ssh import Endpoint, _arguments, source_command
from scripts.m3_12_droplet_storage import storage_target
from scripts.m3_12_installer_bundle import reviewed
from scripts.m3_12_installer_transport import BOOTSTRAP, Installer
from scripts.m3_12_source_local import COLD_PHASES, PRIVATE_DRILLS, installer_host
from scripts.m3_12_source_local import (
    CREDENTIALS as CREDENTIALS,  # noqa: PLC0414 - public CLI names
)
from scripts.m3_12_source_local import HOST as HOST  # noqa: PLC0414 - public CLI names
from scripts.qualification_probe import bounded_command
from scripts.qualification_task_timing import task_source

FORMAT = "lowerduckpond-m3-12-source-operator-v1"
LOCAL_FORMAT = "lowerduckpond-m3-12-source-operator-local-v1"
CONFIG = REPOSITORY / "config/ansible"
KEYS = {
    "format",
    "manifestSha256",
    "predecessor",
    "predecessorBootstrapSha256",
    "sitePolicy",
    "sitePolicySha256",
    "candidate",
    "observedResources",
    "productionExclusions",
    "hostPublicKey",
    "originPullCaSha256",
    "backupNodeName",
    "operatorPublicKey",
    "operatorPrincipal",
}


def _read(directory: DurableDirectory, name: str) -> bytes:
    return directory.read_regular(
        (name,), expected_owner=os.geteuid(), expected_mode=0o600, maximum_bytes=MAX_RECORD_BYTES
    )


def _digest(path: Path) -> str:
    require(path.resolve(strict=True) == path and path.is_file(), "source-operator-unsafe-file")
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def _inputs(
    attempt: Attempt, reviewed_sha256: str, identity_file: Path
) -> tuple[Document, AdapterInputs, Endpoint]:
    with DurableDirectory.open(
        attempt.directory, expected_owner=os.geteuid(), expected_directory_mode=0o700
    ) as retained:
        raw = _read(retained, "source-operator.json")
        allocation = _read(retained, "journey-allocation.json")
        intent = _read(retained, "journey-dark-stage-intent.json")
    require(sha256(raw).hexdigest() == reviewed_sha256, "source-operator-review-changed")
    review: Document = decode_json_object(raw)
    require(
        (
            (set(review) == KEYS and review["format"] == FORMAT)
            or (
                set(review) == KEYS | {"installerBundleSha256"} and review["format"] == LOCAL_FORMAT
            )
        )
        and encode(review) == raw,
        "source-operator-review-invalid",
    )
    inputs = AdapterInputs(
        attempt,
        allocation,
        ReviewedJourney(
            review["manifestSha256"],
            tuple((row["name"], row["raw"].encode("ascii")) for row in review["predecessor"]),
            review["predecessorBootstrapSha256"],
            review["sitePolicySha256"],
            encode(review["candidate"]),
            encode(review["observedResources"]),
            encode(review["productionExclusions"]),
        ),
        intent,
    )
    scope, _ = inputs.open(frozenset({"dark-stage"}))
    host = scope["resources"]["hosts"]["source"]
    target = host["target"]
    identity = ProviderIdentity(
        target["droplet"]["projectIdSha256"],
        target["droplet"]["dropletId"],
        host["enrollment"]["ipv4"],
    )
    endpoint = Endpoint(
        ApprovedAllocation(
            run_id=scope["runId"],
            role="source",
            state_sha256=target["stateSha256"],
            allocation_sha256=target["allocationSha256"],
            inventory_sha256=target["inventorySha256"],
            transaction_namespace_sha256=target["transactionNamespaceSha256"],
            identity=identity,
        ),
        identity,
        review["hostPublicKey"].encode("ascii"),
        identity_file,
    )
    return review, inputs, endpoint


@contextmanager
def _owner(
    endpoint: Endpoint, known_hosts: Path, handoff: Document
) -> Iterator[tuple[str, IO[bytes]]]:
    command = source_command(handoff["artifactSha256"], "install-owner")
    with _session(endpoint, known_hosts, command, encode(handoff)) as (owner, _):
        yield owner


@contextmanager
def _session(
    endpoint: Endpoint, known_hosts: Path, command: str, payload: bytes, *, cold: bool = False
) -> Iterator[tuple[tuple[str, IO[bytes]], str | None]]:
    args = _arguments(endpoint, known_hosts, command)
    args[1:1] = ["-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"]
    with subprocess.Popen(  # noqa: S603 - one pinned host and fixed source owner command
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as process:
        assert process.stdin is not None and process.stdout is not None  # noqa: S101 - fixed pipes
        try:
            process.stdin.write(payload)
            process.stdin.flush()
            bootstrap = process.stdout.readline(100).decode("ascii").rstrip("\n") if cold else None
            line = process.stdout.readline(65)
            require(
                re.fullmatch(rb"[0-9a-f]{64}\n", line) is not None and line != b"0" * 64 + b"\n",
                "source-operator-owner-refused",
            )
            yield (line[:-1].decode("ascii"), process.stdin), bootstrap
            require(process.poll() is None, "source-operator-owner-ended")
        finally:
            # EOF revokes the owner and drains the fixed unit, including after interruption.
            process.stdin.close()
        require(process.wait() == 0, "source-operator-release-unverified")


def _locations(observed: Document, context: str) -> Document:
    fields: Document = {"lastStarted": None, "firstReportedFailure": None}
    if observed.get("contextSha256") != context:
        return fields
    for name in fields:
        row = observed.get(name)
        if not isinstance(row, dict) or not isinstance(row.get("source"), str):
            continue
        if type(row.get("line")) is not int:
            continue
        try:
            source, line = task_source(f"{REPOSITORY / row['source']}:{row['line']}")
        except OSError, ValueError:
            source, line = "unknown", 0
        task: Document = {"source": source, "line": line}
        if name == "firstReportedFailure":
            if row.get("outcome") not in ("failed", "unreachable"):
                continue
            task["outcome"] = row["outcome"]
        fields[name] = task
    return fields


def _site_failure(progress: Path, context: str, returncode: int) -> None:
    try:
        observed = read(progress.parent, progress.name)
    except OSError, ValueError:
        observed = {}
    fields = _locations(observed, context)
    publish(
        progress.parent,
        progress.name.replace("-tasks.", "-failure."),
        {"contextSha256": context, "returnCode": returncode, **fields},
    )
    progress.unlink(missing_ok=True)


def _site_inputs(directory: Path, endpoint: Endpoint) -> Path:
    public_key, _ = endpoint.validate()
    known_hosts = directory / "known_hosts"
    known_hosts.write_bytes(endpoint.provider.ipv4.encode() + b" " + public_key + b"\n")
    known_hosts.chmod(0o600)
    return known_hosts


def _ansible_environment(directory: Path) -> dict[str, str]:
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(directory),
        "LANG": "C.UTF-8",
        "ANSIBLE_CONFIG": str(CONFIG / "ansible.cfg"),
        "ANSIBLE_LOCAL_TEMP": str(directory),
        "ANSIBLE_COLLECTIONS_PATH": str(Path.home() / ".ansible/collections"),
        "ANSIBLE_CONNECTION_PLUGINS": str(CONFIG / "plugins/connection"),
        "ANSIBLE_CALLBACK_PLUGINS": str(CONFIG / "plugins/callback"),
        "ANSIBLE_CALLBACKS_ENABLED": "ldp_m3_11_receipt,ldp_m3_12_source",
    }


def _require_controller_plugins(directory: Path) -> None:
    # Ansible's syntax check does not require connection or callback imports.
    # Resolve them in the playbook's own environment before recording submission.
    probe = """
from inspect import getfile
from pathlib import Path
import sys

from ansible.plugins.loader import callback_loader, connection_loader

plugins = Path(sys.argv[1])
sys.path.insert(0, sys.argv[2])
for loader, family, name in (
    (connection_loader, "connection", "ldp_m3_12_local"),
    (callback_loader, "callback", "ldp_m3_11_receipt"),
    (callback_loader, "callback", "ldp_m3_12_source"),
):
    plugin = loader.get(name, class_only=True)
    expected = (plugins / family / (name + ".py")).resolve()
    if plugin is None or Path(getfile(plugin)).resolve() != expected:
        raise SystemExit(1)
"""
    result = subprocess.run(  # noqa: S603 - fixed controller interpreter and checkout plugins
        [
            str(REPOSITORY / ".venv/bin/python"),
            "-I",
            "-B",
            "-c",
            probe,
            str(CONFIG / "plugins"),
            str(REPOSITORY),
        ],
        env=_ansible_environment(directory),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    require(result.returncode == 0, "source-operator-ansible-plugins-unavailable")


def _run_site(  # noqa: PLR0913 - private controller inputs
    directory: Path,
    endpoint: Endpoint,
    owner: tuple[str, IO[bytes]],
    variables: Document,
    context: str,
    *,
    installer: Installer,
    credentials: dict[str, str],
    idempotent: bool = False,
) -> Document:
    phase = installer.phase
    host = installer_host(phase)
    prefix = "source" if phase == "dark-staging" else phase
    progress = directory.parent / f"{prefix}-site-tasks.json"
    code = -1

    def observe(record: str) -> None:
        fields = _locations(decode_json_object(record.encode()), context)
        with DurableDirectory.open(
            progress.parent, expected_owner=os.geteuid(), expected_directory_mode=0o700
        ) as retained:
            retained.replace((progress.name,), encode({"contextSha256": context, **fields}))

    token, control = owner
    started = receipt_time(datetime.now(UTC))
    archive_name = prefix + ("-repeat-recap.json" if idempotent else "-converge-recap.json")
    try:
        result = installer.execute(
            endpoint,
            directory / "known_hosts",
            {"token": token, "context": context, "variables": variables},
            credentials,
            control,
            observe=observe,
        )
        finished = receipt_time(datetime.now(UTC))
        code = result["returnCode"]
        raw = result.get("recap", "").encode("ascii")
        require(0 < len(raw) <= MAX_RECEIPT_BYTES, "source-installer-recap-missing")
        with DurableDirectory.open(
            directory.parent, expected_owner=os.geteuid(), expected_directory_mode=0o700
        ) as originals:
            originals.create_immutable((archive_name,), raw)
        require(code == 0, "source-operator-site-failed")
        counters = validate_recap(raw, context, idempotent=idempotent, expected_host=host)
    except ValueError, OSError, KeyError, TypeError, KeyboardInterrupt:
        _site_failure(progress, context, code)
        raise
    progress.unlink(missing_ok=True)
    return {
        "recapSha256": sha256(raw).hexdigest(),
        "counters": counters,
        "startedAt": started,
        "finishedAt": finished,
    }


@contextmanager
def cold_session(
    endpoint: Endpoint,
    known_hosts: Path,
    installer: Installer,
    before: Document,
    artifact: Path,
) -> Iterator[tuple[tuple[str, IO[bytes]], Installer]]:
    """Use the exact agent temporarily. Selection belongs to the actual site play."""
    key, _ = endpoint.validate()
    require(
        known_hosts.read_bytes() == endpoint.provider.ipv4.encode() + b" " + key + b"\n",
        "installer-bootstrap-host-key-changed",
    )
    raw = artifact.read_bytes()
    expected = sha256(raw).hexdigest()
    with zipfile.ZipFile(io.BytesIO(installer.bundle)) as archive:
        require(archive.read("candidate.tar") == raw, "installer-bootstrap-artifact-changed")
    require(
        installer.phase in COLD_PHASES
        and (
            installer.phase == endpoint.allocation.role
            or (installer.phase == "witness" and endpoint.allocation.role == "source")
            or (installer.phase in PRIVATE_DRILLS and endpoint.allocation.role == "fresh")
        ),
        "installer-bootstrap-role-changed",
    )
    handoff = {
        "phase": installer.phase,
        "observation": before,
        "artifactSha256": expected,
        "bundleSha256": installer.digest,
    }
    command = shlex.join(
        [
            "/usr/bin/sudo",
            "--non-interactive",
            "/usr/bin/python3",
            "-I",
            "-B",
            "-c",
            BOOTSTRAP.read_text(),
            expected,
            str(len(raw)),
        ]
    )
    with _session(endpoint, known_hosts, command, raw + encode(handoff), cold=True) as (
        owner,
        path,
    ):
        yield owner, replace(installer, bootstrap=path)


def _variables(
    review: Document, handoff: Document, artifact: Path, ca: list[Path], admin: list[str]
) -> Document:
    def credential(name: str) -> str:
        return "{{ lookup('ansible.builtin.env', '" + name + "') }}"

    return {
        "static_host_agent_artifact_path": str(artifact),
        "static_host_agent_artifact_sha256": handoff["artifactSha256"],
        "static_host_agent_verified_completed_candidate": False,
        "static_host_agent_archive_lifecycle_enabled": True,
        "caddy_generation_enabled": True,
        "static_publication_enabled": False,
        "host_recovery_bootstrap_enabled": False,
        "backup_static_recovery_enabled": True,
        "backup_audit_rotation_enabled": True,
        "m3_12_source_bootstrap_required": True,
        "firewall_admin_source_cidrs": admin,
        "backup_node_name": review["backupNodeName"],
        "backup_repository": handoff["repository"],
        "backup_spaces_region": handoff["backupRegion"],
        "caddy_origin_pull_ca_paths": [str(path) for path in ca],
        "caddy_origin_pull_enforcement_enabled": True,
        "static_operator_public_key": review["operatorPublicKey"],
        "static_operator_principal": review["operatorPrincipal"],
        "caddy_cloudflare_api_token": credential("CADDY_CLOUDFLARE_API_TOKEN"),
        "backup_restic_password": credential("RESTIC_PASSWORD"),
        "backup_spaces_access_key_id": credential("SPACES_BACKUP_ACCESS_KEY_ID"),
        "backup_spaces_secret_access_key": credential("SPACES_BACKUP_SECRET_ACCESS_KEY"),
        "static_host_agent_archive_configuration": {
            "format": "lowerduckpond-archive-configuration-v1",
            "region": handoff["archiveRegion"],
            "bucket": handoff["archiveBucket"],
            "accessKeyId": credential("SPACES_ARCHIVE_ACCESS_KEY_ID"),
            "secretAccessKey": credential("SPACES_ARCHIVE_SECRET_ACCESS_KEY"),
        },
    }


def run(  # noqa: PLR0913 - separately reviewed paths
    attempt: Attempt,
    review_sha256: str,
    identity: Path,
    artifact: Path,
    ca: list[Path],
    *,
    bundle: Path,
) -> None:
    with attempt.lock("droplet-journey.lock", blocking=False):
        review, inputs, endpoint = _inputs(attempt, review_sha256, identity)
        scope, action = inputs.open(frozenset({"dark-stage"}))
        require(
            _digest(artifact) == scope["candidate"]["hostAgentSha256"]
            and len(ca) in (1, 2)
            and [_digest(path) for path in ca] == review["originPullCaSha256"],
            "source-operator-artifact-or-trust-changed",
        )
        marker = f"native-submitted-{digest(action)}.json"
        require(
            not os.path.lexists(attempt.directory / marker)
            and "dark-stage" not in committed_dispatches(attempt, scope),
            "source-operator-original-result-needs-reconciliation",
        )
        require(review["format"] == LOCAL_FORMAT, "source-installer-review-required")
        installer = Installer(
            reviewed(bundle, review["installerBundleSha256"], artifact, ca),
            review["originPullCaSha256"],
        )
        credentials = {name: os.environ.get(name, "") for name in CREDENTIALS}
        require(all(credentials.values()), "source-operator-scoped-credentials-missing")
        repeat = None
        with TemporaryDirectory(prefix="m312-source-", dir=attempt.directory) as work:
            directory = Path(work)
            _require_controller_plugins(directory)
            handoff = prepare_source_bootstrap(
                inputs, endpoint, encode(review["sitePolicy"]), bounded_command
            )
            host = scope["resources"]["hosts"]["source"]
            variables = _variables(review, handoff, artifact, ca, host["adminCidrs"])
            evidence = {
                "format": "lowerduckpond-m3-12-source-converge-evidence-v1",
                "reviewSha256": review_sha256,
                "installerBundleSha256": installer.digest,
                "intentSha256": digest(action),
                "handoffSha256": digest(handoff),
                "sourceTargetSha256": digest(host["target"]),
                "stateKey": host["stateKey"],
                "sourceStateSha256": host["target"]["stateSha256"],
                "artifactSha256": handoff["artifactSha256"],
                "playbookSha256": _digest(CONFIG / "playbooks/site.yml"),
            }
            known_hosts = _site_inputs(directory, endpoint)
            publish(attempt.directory, "source-converge-original.json", evidence)
            publish(attempt.directory, marker, {"intentSha256": digest(action)})
            with _owner(endpoint, known_hosts, handoff) as owner:
                lease_sha = sha256(owner[0].encode()).hexdigest()
                convergence = _run_site(
                    directory,
                    endpoint,
                    owner,
                    variables,
                    digest(evidence),
                    installer=installer,
                    credentials=credentials,
                )
                if scope["format"] == PAIRED_ALLOCATION:
                    original = {
                        "format": "lowerduckpond-m3-12-source-repeat-evidence-v1",
                        "convergenceSha256": digest(evidence),
                        "convergenceRecapSha256": convergence["recapSha256"],
                        "leaseSha256": lease_sha,
                    }
                    publish(attempt.directory, "source-repeat-original.json", original)
                    repeated = _run_site(
                        directory,
                        endpoint,
                        owner,
                        variables,
                        digest(original),
                        installer=installer,
                        credentials=credentials,
                        idempotent=True,
                    )
                    repeat = {**original, **repeated}
        observed = inspect_host(inputs, endpoint, bounded_command)
        require(
            observed["bootSha256"] == handoff["bootSha256"]
            and observed["state"]
            == {
                "artifactSha256": handoff["artifactSha256"],
                "publication": "dark",
                "launchPresent": False,
            },
            "source-operator-final-observation-changed",
        )
        publish(
            attempt.directory,
            "source-converge-result.json",
            {
                **evidence,
                **convergence,
                "leaseSha256": lease_sha,
                "observation": observed,
                "ownerReleased": True,
            },
        )
        if repeat is not None:
            publish(
                attempt.directory,
                "source-repeat-result.json",
                {**repeat, "observation": observed, "ownerReleased": True},
            )


def _completed_recap(
    retained: DurableDirectory, stage: str, observed: Document
) -> tuple[Document, Document]:
    original = decode_json_object(_read(retained, f"source-{stage}-original.json"))
    result = decode_json_object(_read(retained, f"source-{stage}-result.json"))
    raw = _read(retained, f"source-{stage}-recap.json")
    counters = validate_recap(
        raw, digest(original), idempotent=stage == "repeat", expected_host=HOST
    )
    require(
        result["recapSha256"] == sha256(raw).hexdigest()
        and result["counters"] == counters
        and result["ownerReleased"] is True
        and result["observation"] == observed
        and all(result.get(key) == value for key, value in original.items()),
        "source-launch-pair-result-changed",
    )
    return original, result


def _reviewed_dark_pair(
    inputs: AdapterInputs, endpoint: Endpoint, source_review_sha256: str
) -> tuple[Document, Document, Document]:
    scope, _ = inputs.open(frozenset({"dark-stage"}))
    require(scope["format"] == PAIRED_ALLOCATION, "source-launch-requires-paired-allocation")
    observed = inspect_host(inputs, endpoint, bounded_command)
    return _dark_originals(inputs, source_review_sha256, observed)


def _dark_originals(
    inputs: AdapterInputs, source_review_sha256: str, observed: Document
) -> tuple[Document, Document, Document]:
    scope, action = inputs.open(frozenset({"dark-stage"}))
    candidate = scope["candidate"]["hostAgentSha256"]
    require(
        observed["state"]
        == {"artifactSha256": candidate, "publication": "dark", "launchPresent": False},
        "source-launch-pair-host-changed",
    )
    with DurableDirectory.open(
        inputs.attempt.directory, expected_owner=os.geteuid(), expected_directory_mode=0o700
    ) as retained:
        convergence, first = _completed_recap(retained, "converge", observed)
        repeat, second = _completed_recap(retained, "repeat", observed)
    require(
        convergence["reviewSha256"] == source_review_sha256
        and convergence["intentSha256"] == digest(action)
        and convergence["sourceTargetSha256"]
        == digest(scope["resources"]["hosts"]["source"]["target"])
        and convergence["artifactSha256"] == candidate
        and repeat["convergenceSha256"] == digest(convergence)
        and repeat["convergenceRecapSha256"] == first["recapSha256"]
        and repeat["leaseSha256"] == first["leaseSha256"]
        and instant(first["startedAt"])
        <= instant(first["finishedAt"])
        <= instant(second["startedAt"])
        <= instant(second["finishedAt"]),
        "source-launch-pair-binding-changed",
    )
    return scope, first, second


def prepare_resume_handoff(attempt: Attempt, source_review_sha256: str, identity: Path) -> Document:
    """Prepare a private review of the completed pair for the fixed resumed owner."""
    with attempt.lock("droplet-journey.lock", blocking=False):
        _, inputs, endpoint = _inputs(attempt, source_review_sha256, identity)
        _, first, second = _reviewed_dark_pair(inputs, endpoint, source_review_sha256)
        record = {
            "format": RESUME_FORMAT,
            "artifactSha256": first["artifactSha256"],
            "bootSha256": first["observation"]["bootSha256"],
            "darkPairSha256": digest({"darkStage": digest(first), "darkRepeat": digest(second)}),
            "handoffSha256": first["handoffSha256"],
            "previousLeaseSha256": first["leaseSha256"],
            "sourceTargetSha256": first["sourceTargetSha256"],
        }
        name = f"source-resume-{digest(record)}.json"
        try:
            publish(attempt.directory, name, record)
        except FileExistsError:
            require(read(attempt.directory, name) == record, "source-resume-approval-changed")
        return record


def prepare_launch_handoff(
    attempt: Attempt, source_review_sha256: str, identity: Path, launch_review_sha256: str
) -> Document:
    """Assemble a local packet. Native custody still authenticates and applies it."""
    with attempt.lock("droplet-journey.lock", blocking=False):
        _, inputs, endpoint = _inputs(attempt, source_review_sha256, identity)
        scope, first, second = _reviewed_dark_pair(inputs, endpoint, source_review_sha256)
        candidate = scope["candidate"]
        target = scope["resources"]["hosts"]["source"]["target"]
        with DurableDirectory.open(
            attempt.directory, expected_owner=os.geteuid(), expected_directory_mode=0o700
        ) as retained:
            raw = _read(retained, "source-launch-review.json")
            review: Document = decode_json_object(raw)
            reviewed_receipts = review.get("prerequisites")
            require(
                sha256(raw).hexdigest() == launch_review_sha256
                and encode(review) == raw
                and set(review)
                == {"platform", "leaseSha256", "preparedAt", "prerequisites", "darkPairSha256"}
                and isinstance(reviewed_receipts, dict)
                and set(reviewed_receipts) == {"component", "transportBootstrap", "targetSafety"}
                and all(
                    isinstance(key, str) and re.fullmatch(r"[0-9a-f]{64}", key)
                    for key in reviewed_receipts.values()
                ),
                "source-launch-review-changed",
            )
            assert isinstance(reviewed_receipts, dict)  # noqa: S101 - validated above
            require(
                review["darkPairSha256"]
                == digest({"darkStage": digest(first), "darkRepeat": digest(second)}),
                "source-launch-pair-binding-changed",
            )
            originals = {}
            for key in reviewed_receipts.values():
                name = f"evidence-{key}.json"
                record = decode(_read(retained, name), "receipt")
                require(digest(record) == key, "source-launch-reviewed-receipt-changed")
                observation = _read(retained, f"evidence-{record['observationSha256']}.json")
                require(
                    sha256(observation).hexdigest() == record["observationSha256"],
                    "source-launch-reviewed-observation-changed",
                )
                originals[key] = record

        binding = {
            "targetKind": target["targetKind"],
            "purpose": target["purpose"],
            "runId": scope["runId"],
            "targetSha256": digest(target),
            "candidateSha256": digest(candidate),
            "platformSha256": digest(review["platform"]),
        }
        prerequisites = dict(reviewed_receipts)
        for key, kind, result in (
            ("darkStage", "dark-stage", first),
            ("darkRepeat", "dark-repeat", second),
        ):
            receipt = {
                "format": "lowerduckpond-m3-12-receipt-v1",
                "binding": binding,
                "kind": kind,
                "invocationId": scope["invocationId"],
                "startedAt": result["startedAt"],
                "finishedAt": result["finishedAt"],
                "oldestSupportingAt": result["startedAt"],
                "observationSha256": digest(result),
                "outcome": "passed",
            }
            prerequisites[key] = digest(receipt)
            originals[prerequisites[key]] = receipt
        admission = decode(
            encode(
                {
                    "format": "lowerduckpond-m3-12-admission-v1",
                    "binding": binding,
                    "target": target,
                    "candidate": candidate,
                    "platform": review["platform"],
                    "invocationId": scope["invocationId"],
                    "authoritySha256": target["enrollmentSha256"],
                    "leaseSha256": review["leaseSha256"],
                    "preparedAt": review["preparedAt"],
                    "prerequisites": prerequisites,
                }
            ),
            "admission",
        )
        _prerequisites(admission, Evidence({key: encode(row) for key, row in originals.items()}))
        marker = decode(
            encode(
                {
                    "format": "lowerduckpond-m3-12-droplet-launch-attempt-v1",
                    "binding": binding,
                    "invocationId": scope["invocationId"],
                    "leaseSha256": admission["leaseSha256"],
                }
            ),
            "droplet-launch-attempt",
        )
        packet = {"admission": admission, "attempt": marker, "receipts": originals}
        filename = f"source-launch-handoff-{digest(packet)}.json"
        try:
            publish(attempt.directory, filename, packet)
        except FileExistsError:
            require(read(attempt.directory, filename) == packet, "source-launch-handoff-changed")
        return packet


def run_enabled(  # noqa: PLR0913 - same private inputs as dark Source
    attempt: Attempt,
    review_sha256: str,
    identity: Path,
    artifact: Path,
    ca: list[Path],
    *,
    bundle: Path,
    phase: str,
) -> None:
    """Require a committed launch and the current enabled intent on the same closed Source."""
    require(phase in {"enabled-converge", "enabled-repeat"}, "installer-enabled-stage-invalid")
    directory = attempt.directory
    with attempt.lock("droplet-journey.lock", blocking=False):
        review, original, endpoint = _inputs(attempt, review_sha256, identity)
        inputs = replace(original, intent=encode(read(directory, f"journey-{phase}-intent.json")))
        scope, action = inputs.open(frozenset({phase}))
        candidate = scope["candidate"]["hostAgentSha256"]
        require(
            scope["format"] == PAIRED_ALLOCATION
            and phase not in committed_dispatches(attempt, scope)
            and review["format"] == LOCAL_FORMAT
            and _digest(artifact) == candidate
            and [_digest(path) for path in ca] == review["originPullCaSha256"],
            "installer-enabled-scope-changed",
        )
        installer = Installer(
            reviewed(bundle, review["installerBundleSha256"], artifact, ca),
            review["originPullCaSha256"],
            "enabled-convergence",
        )
        before = inspect_host(inputs, endpoint, bounded_command)
        prior = read(directory, "source-converge-result.json")
        dark = prior["observation"]
        repeat = phase == "enabled-repeat"
        require(
            before
            == {
                **dark,
                "state": {
                    "artifactSha256": candidate,
                    "launchPresent": True,
                    "publication": "enabled" if repeat else "dark",
                },
            },
            "installer-enabled-target-changed",
        )
        _, first, _ = _dark_originals(original, review_sha256, dark)
        restic = storage_target(scope, action, "source", "restic")
        archive = storage_target(scope, action, "source", "archive")
        handoff = {
            "artifactSha256": candidate,
            "repository": restic.repository,
            "backupRegion": restic.region,
            "archiveBucket": archive.bucket,
            "archiveRegion": archive.region,
        }
        variables = _variables(
            review, handoff, artifact, ca, scope["resources"]["hosts"]["source"]["adminCidrs"]
        )
        variables["static_publication_enabled"] = True
        credentials = {name: os.environ.get(name, "") for name in CREDENTIALS}
        require(all(credentials.values()), "source-operator-scoped-credentials-missing")
        evidence = {
            "intentSha256": digest(action),
            "reviewSha256": review_sha256,
            "beforeSha256": digest(before),
            "handoffSha256": first["handoffSha256"],
            "installerBundleSha256": installer.digest,
        }
        with TemporaryDirectory(dir=directory) as work:
            site = Path(work)
            known = _site_inputs(site, endpoint)
            command = source_command(candidate, "enabled-owner", first["handoffSha256"])
            publish(directory, f"native-submitted-{digest(action)}.json", evidence)
            with _session(endpoint, known, command, b"") as (owner, _):
                recap = _run_site(
                    site,
                    endpoint,
                    owner,
                    variables,
                    digest(evidence),
                    installer=installer,
                    credentials=credentials,
                    idempotent=repeat,
                )
        after = inspect_host(inputs, endpoint, bounded_command)
        require(
            after == {**before, "state": {**before["state"], "publication": "enabled"}},
            "installer-enabled-observation-changed",
        )
        publish(
            directory,
            f"source-{phase}-result.json",
            {**evidence, **recap, "observation": after, "ownerReleased": True},
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("attempt", type=Path)
    parser.add_argument("--review-sha256", required=True)
    parser.add_argument("--identity-file", required=True, type=Path)
    parser.add_argument("--artifact", required=True, type=Path)
    parser.add_argument("--ca", action="append", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--installer-bundle", type=Path)
    mode.add_argument("--prepare-launch-review")
    mode.add_argument("--prepare-resume", action="store_true")
    parser.add_argument("--enabled-phase", choices=("enabled-converge", "enabled-repeat"))
    args = parser.parse_args()
    if args.enabled_phase and not args.installer_bundle:
        parser.error("--enabled-phase requires --installer-bundle")
    try:
        attempt = Attempt(args.attempt.absolute())
        if args.enabled_phase:
            run_enabled(
                attempt,
                args.review_sha256,
                args.identity_file,
                args.artifact,
                args.ca,
                bundle=args.installer_bundle,
                phase=args.enabled_phase,
            )
        elif args.prepare_resume:
            print(digest(prepare_resume_handoff(attempt, args.review_sha256, args.identity_file)))
        elif args.prepare_launch_review:
            packet = prepare_launch_handoff(
                attempt, args.review_sha256, args.identity_file, args.prepare_launch_review
            )
            print(digest(packet))
        else:
            run(
                attempt,
                args.review_sha256,
                args.identity_file,
                args.artifact,
                args.ca,
                bundle=args.installer_bundle,
            )
    except ValidationError as error:
        parser.exit(
            2, f"Disposable source converge refused ({error}). Inspect the private attempt.\n"
        )
    except OSError, RuntimeError, ValueError, KeyError, TypeError, zipfile.BadZipFile:
        parser.exit(
            2, "Disposable source converge refused or incomplete. Inspect the private attempt.\n"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
