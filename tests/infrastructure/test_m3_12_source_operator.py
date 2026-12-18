"""Exercise the one-target source command and both sides of its action lease."""

from __future__ import annotations

import io
import json
import os
import runpy
import signal
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import IO

import pytest
import yaml  # type: ignore[import-untyped]
from ansible.template import Templar, trust_as_template  # type: ignore[import-untyped]
from lowerduckpond_static_host_agent import droplet_enrollment, source_bootstrap

from infrastructure.test_m3_7_production_gate import _certificate_fixture
from infrastructure.test_m3_12_contracts import enroll
from infrastructure.test_m3_12_droplet_adapters import Captures, adapter, endpoint
from infrastructure.test_m3_12_droplet_journey import fixture as fixture  # noqa: PLC0414
from infrastructure.test_m3_12_droplet_journey import paired_scope, proof
from infrastructure.test_m3_12_droplet_journey import records as records  # noqa: PLC0414
from infrastructure.test_m3_12_source_bootstrap import handoff as handoff  # noqa: PLC0414
from scripts import m3_11_production_lease as lease
from scripts import m3_12_droplet_action as action
from scripts import m3_12_droplet_observe as probe
from scripts import m3_12_installer_bundle as bundle
from scripts import m3_12_source_local as local
from scripts import m3_12_source_operator as operator
from scripts.m3_12_contracts import (
    DISPOSABLE,
    Document,
    Evidence,
    ValidationError,
    _prerequisites,
    digest,
    encode,
)
from scripts.m3_12_diagnostic_store import Attempt, publish, read
from scripts.m3_12_disposable_routing import POLICY_FORMAT
from scripts.m3_12_droplet_native import REPOSITORY
from scripts.m3_12_droplet_scope import ReviewedJourney
from scripts.m3_12_droplet_ssh import Endpoint
from scripts.m3_12_successor import stage_configuration

OPERATOR_REFUSED = 2


def test_stale_lease_and_swapped_host_refuse_before_the_first_action(
    handoff: tuple[Document, Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    document, authority, _ = handoff
    owner = os.geteuid()
    artifact = document["artifactSha256"]
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    path = runtime / "lease"
    path.mkdir(mode=0o700)
    cgroup = tmp_path / "cgroup"
    cgroup.write_text(f"0::/system.slice/{action.UNIT}\n")
    monkeypatch.setattr(action, "CGROUP", cgroup)
    monkeypatch.setattr(action, "LEASE", path)
    calls = []

    def shell(command: list[str]) -> int:
        calls.append(command)
        return 0

    monkeypatch.setattr(subprocess, "call", shell)
    source_bootstrap.receive(encode(document), artifact, owner=owner)
    with lease.controller(path, owner=owner, drain=lambda: None) as token:
        receipt = runtime.joinpath(*action._lease_record(token))
        receipt.write_bytes(encode({"handoffSha256": digest(document)}))
        receipt.chmod(0o600)
        payload = stage_configuration("dark-staging", artifact)
        with lease.action(path, owner=owner, token=token):
            monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(encode(payload))))
            assert action.dispatch(artifact, "gate", [token], owner=owner) == 0
            payload["publication_enabled"] = True
            monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(encode(payload))))
            with pytest.raises(ValidationError, match="droplet-source-stage-inputs-changed"):
                action.dispatch(artifact, "gate", [token], owner=owner)
        assert action.dispatch(artifact, "action", [token, "site-first-task"], owner=owner) == 0
        with monkeypatch.context() as swapped:
            enrollment = document["enrollment"][droplet_enrollment.ENROLLMENT]
            seen = {
                key: enrollment[key]
                for key in ("hostKeySha256", "machineSha256", "systemUuidSha256")
            }
            seen["machineSha256"] = proof("foreign host")
            swapped.setattr(droplet_enrollment, "host_identity", lambda _: seen)
            with pytest.raises(ValidationError, match="droplet-enrollment-changed"):
                action.dispatch(artifact, "action", [token, "wrong-host-task"], owner=owner)
    with pytest.raises(ValueError, match="controller was superseded"):
        action.dispatch(artifact, "action", [token, "stale-lease-task"], owner=owner)
    assert calls == [["/bin/sh", "-c", "site-first-task"]]
    assert (authority / "source-bootstrap.json").read_bytes() == encode(document)


def test_staged_owner_reopens_the_handoff_only_after_drain(
    handoff: tuple[Document, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    document, authority, _ = handoff
    owner = os.geteuid()
    artifact = document["artifactSha256"]
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    lease_path = runtime / "lease"
    lease_path.mkdir(mode=0o700)
    monkeypatch.setattr(action, "LEASE", lease_path)
    drained = []
    monkeypatch.setattr(action, "drain_unit", lambda unit, _path: drained.append(unit))
    raw = encode(document)
    source_bootstrap.receive(raw, artifact, owner=owner)
    expected_nft = source_bootstrap._command

    def running(*args: str) -> str:
        assert args[0] == "/usr/sbin/nft", "The resumed owner must leave Caddy running"
        return expected_nft(*args)

    monkeypatch.setattr(source_bootstrap, "_command", running)
    monkeypatch.setattr(source_bootstrap, "selected_artifact", lambda _owner: artifact)
    monkeypatch.setattr(source_bootstrap, "require_dark_health", lambda: None)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"release\n")))
    target = document["enrollment"][droplet_enrollment.TARGET]
    with lease.controller(lease_path, owner=owner, drain=lambda: None) as previous:
        filename = action._lease_record(previous)[0]
        original = runtime / filename
        original.write_bytes(encode({"handoffSha256": digest(document)}))
        original.chmod(0o600)
        review = {
            "format": action.RESUME_FORMAT,
            "artifactSha256": artifact,
            "bootSha256": document["bootSha256"],
            "darkPairSha256": proof("verified dark pair"),
            "handoffSha256": digest(document),
            "previousLeaseSha256": filename.removesuffix(".json").removeprefix("source-action-"),
            "sourceTargetSha256": digest(target),
        }
        protected = authority / f"source-resume-{digest(review)}.json"
        protected.write_bytes(encode(review))
        protected.chmod(0o600)
        with pytest.raises(BlockingIOError):
            action.dispatch(artifact, "resume-owner", [digest(review)], owner=owner)
    assert drained == []
    assert capsys.readouterr().out == ""
    with monkeypatch.context() as changed:
        changed.setattr(source_bootstrap, "boot_sha256", lambda _owner: proof("foreign boot"))
        with pytest.raises(ValidationError, match="droplet-source-bootstrap-target-changed"):
            action.dispatch(artifact, "resume-owner", [digest(review)], owner=owner)
    with monkeypatch.context() as changed:
        changed.setattr(source_bootstrap, "_command", lambda *_args: "{}")
        with pytest.raises(ValidationError, match="droplet-source-ingress-open"):
            action.dispatch(artifact, "resume-owner", [digest(review)], owner=owner)
    assert action.dispatch(artifact, "resume-owner", [digest(review)], owner=owner) == 0
    assert drained == [action.UNIT, action.UNIT]
    current = capsys.readouterr().out.strip()
    assert current != previous and len(current) == len(previous)
    for ended in (previous, current):
        with (
            pytest.raises(ValueError, match="controller was superseded"),
            lease.action(lease_path, owner=owner, token=ended),
        ):
            pytest.fail("A released owner retained action authority")
    assert (authority / "source-bootstrap.json").read_bytes() == raw


@pytest.fixture(scope="module")
def public_ca(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _certificate_fixture(tmp_path_factory.mktemp("ca"))[0]


@pytest.fixture
def reviewed_command(
    public_ca: Path,
    fixture: tuple[Attempt, Document, ReviewedJourney],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> tuple[Attempt, Document]:
    attempt, scope, original = fixture
    if getattr(request, "param", False):
        scope = paired_scope(scope)
    artifact = tmp_path / "candidate.tar"
    artifact.write_bytes(b"test artifact")
    ca = public_ca
    archive = tmp_path / "reviewed.zip"
    monkeypatch.setattr(bundle, "_runtime", lambda work: work)
    bundle.build(archive, artifact, [ca])
    scope["candidate"]["hostAgentSha256"] = operator._digest(artifact)
    policy = {
        "format": POLICY_FORMAT,
        "runId": scope["runId"],
        "invocationId": scope["invocationId"],
        "platform": scope["resources"]["edge"]["platform"]["source"]["name"],
        "tenantScope": scope["resources"]["edge"]["tenant"]["source"]["name"],
        "tenants": [],
    }
    scope["sitePolicySha256"] = digest(policy)
    updated = replace(
        original,
        manifest_sha256=digest(scope),
        site_policy_sha256=digest(policy),
        candidate=encode(scope["candidate"]),
        observed_resources=encode(scope["resources"]),
    )
    adapter((attempt, scope, updated), "dark-stage")
    source = endpoint(tmp_path, scope, "source")
    review = {
        "format": operator.LOCAL_FORMAT,
        "installerBundleSha256": operator._digest(archive),
        "manifestSha256": updated.manifest_sha256,
        "predecessor": [
            {"name": name, "raw": raw.decode("ascii")} for name, raw in updated.predecessor_records
        ],
        "predecessorBootstrapSha256": updated.predecessor_bootstrap_sha256,
        "sitePolicy": policy,
        "sitePolicySha256": updated.site_policy_sha256,
        "candidate": scope["candidate"],
        "observedResources": scope["resources"],
        "productionExclusions": json.loads(updated.production_exclusions),
        "hostPublicKey": source.host_public_key.decode("ascii"),
        "originPullCaSha256": [operator._digest(ca)],
        "backupNodeName": "fixture-source",
        "operatorPublicKey": "synthetic",
        "operatorPrincipal": "fixture",
    }
    publish(attempt.directory, "source-operator.json", review)
    host = scope["resources"]["hosts"]["source"]

    observed_state = {"artifactSha256": None, "launchPresent": False, "publication": "dark"}

    def probe(args: list[str], **_options: object) -> bytes:
        assert "StrictHostKeyChecking=yes" in args and args[-2].endswith(source.provider.ipv4)
        return encode(
            {
                "format": "lowerduckpond-m3-12-droplet-observation-v1",
                "metadata": {"dropletId": source.provider.droplet_id, "ipv4": source.provider.ipv4},
                "hostIdentity": {
                    key: host["enrollment"][key]
                    for key in ("hostKeySha256", "machineSha256", "systemUuidSha256")
                },
                "bootSha256": proof("operator boot"),
                "state": observed_state,
            }
        )

    @contextmanager
    def owner(
        bound: Endpoint, known_hosts: Path, sealed: Document
    ) -> Iterator[tuple[str, IO[bytes]]]:
        assert bound == source and known_hosts.is_file()
        assert sealed["artifactSha256"] == scope["candidate"]["hostAgentSha256"]
        assert sealed["routing"]["sourceTargetSha256"] == digest(host["target"])
        yield "1" * 64, io.BytesIO()
        observed_state["artifactSha256"] = sealed["artifactSha256"]

    monkeypatch.setattr(operator, "_owner", owner)
    monkeypatch.setattr(operator, "bounded_command", probe)
    for name in operator.CREDENTIALS:
        monkeypatch.setenv(name, "synthetic-per-scope-input")
    monkeypatch.setenv("ANSIBLE_SKIP_TAGS", "source-preflight")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "source-operator",
            str(attempt.directory),
            "--review-sha256",
            digest(review),
            "--identity-file",
            str(source.identity_file),
            "--artifact",
            str(artifact),
            "--ca",
            str(ca),
            "--installer-bundle",
            str(archive),
        ],
    )
    return attempt, host


@pytest.fixture
def local_play(monkeypatch: pytest.MonkeyPatch) -> None:
    # Reuse the installed runner's real play invocation, inventory and callback.
    # Replace only the remote transport and its stdin supervisor for these tiny plays.
    def execute(
        _installer: operator.Installer,
        endpoint: Endpoint,
        _known_hosts: Path,
        request: Document,
        credentials: dict[str, str],
        _owner: IO[bytes],
        **_kwargs: object,
    ) -> Document:
        with TemporaryDirectory() as work:
            root = Path(work)
            (root / "config").mkdir()
            (root / "config/ansible").symlink_to(operator.CONFIG)
            monkeypatch.setattr(local, "WORK", root)
            request = json.loads(encode(request))
            request.update(ipv4=endpoint.provider.ipv4, trust=["fixture"], phase=_installer.phase)
            code = local._play(
                request["variables"]["static_host_agent_artifact_sha256"], request, credentials
            )
            response: Document = {"returnCode": code}
            for name in ("progress", "recap"):
                path = root / f"{name}.json"
                if path.exists():
                    response[name] = path.read_text()
                    if name == "progress":
                        _kwargs["observe"](response[name])
            return response

    monkeypatch.setattr(operator.Installer, "execute", execute)
    monkeypatch.setattr(local, "_supervise", lambda child: child.wait())


def fixture_ssh(path: Path, *, interrupt: bool) -> None:
    # Only the direct ansible-playbook child of this pytest process may receive a signal.
    signal_controller = f"""
pid = os.getppid()
while pid > 1:
    stat = Path(f"/proc/{{pid}}/stat").read_text().rsplit(")", 1)[1].split()
    parent = int(stat[1])
    if parent == {os.getpid()}:
        argv = Path(f"/proc/{{pid}}/cmdline").read_bytes().split(bytes([0]))
        assert argv[:4] == [os.fsencode({sys.executable!r}), b"-I", b"-B", b"-c"]
        assert argv[4] == {local.ENTRY.encode()!r}
        os.kill(pid, signal.SIGTERM)
        break
    pid = parent
else:
    raise AssertionError("fixture controller missing")
"""
    path.write_text(
        f"#!{sys.executable}\nimport os, signal, sys\nfrom pathlib import Path\n"
        + (signal_controller if interrupt else "")
        + "print('synthetic-per-scope-input', file=sys.stderr)\nsys.exit(255)\n"
    )
    path.chmod(0o700)


@pytest.mark.parametrize(
    "case",
    [
        "failed",
        "unreachable",
        "interrupted",
        "dynamic",
        "rescued",
        "ignored",
        "ordered",
        "syntax",
        "ok",
    ],
)
@pytest.mark.usefixtures("local_play")
def test_real_ansible_operator_receipt_after_work_directory_cleanup(  # noqa: PLR0915 - exercise the full CLI
    reviewed_command: tuple[Attempt, Document],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    attempt, _ = reviewed_command
    config = tmp_path / "ansible"
    books = config / "playbooks"
    books.mkdir(parents=True)
    for name in ("ansible.cfg", "plugins"):
        (config / name).symlink_to(operator.CONFIG / name)
    canary = b"synthetic-per-scope-input"
    dynamic = "{{ lookup('ansible.builtin.env', 'RESTIC_PASSWORD') }}"
    check_canary = {
        "name": dynamic,
        "ansible.builtin.assert": {
            "that": [
                "lookup('ansible.builtin.env', 'RESTIC_PASSWORD') == 'synthetic-per-scope-input'"
            ],
            "success_msg": dynamic,
        },
    }
    tasks: list[Document] = [check_canary]
    expected_source = "unknown"
    expected_line = 0
    guard = "config/ansible/tasks/m3-11-production-guard.yml"
    if case == "ordered":
        tasks.extend(
            [
                {"ansible.builtin.fail": {"msg": dynamic}, "ignore_errors": True},
                {"ansible.builtin.ping": {}, "ignore_unreachable": True},
            ]
        )
    if case in {"failed", "rescued", "ordered", "unreachable", "interrupted"}:
        expected_source = (
            "config/ansible/roles/static_operator/tasks/main.yml"
            if case in {"failed", "rescued", "ordered"}
            else guard
        )
        source = REPOSITORY / expected_source
        expected_line = next(
            i
            for i, line in enumerate(source.read_text().splitlines(), 1)
            if line.startswith("- name:")
        )
        included = {"ansible.builtin.import_tasks": str(source)}
        tasks.append(
            {"block": [included], "rescue": [check_canary]}
            if case in {"rescued", "ordered"}
            else included
        )
    if case in {"dynamic", "ignored", "ordered"}:
        tasks.append(
            {
                "name": dynamic,
                "ansible.builtin.fail": {"msg": dynamic},
                "ignore_errors": case != "dynamic",
            }
        )

    if case == "ordered":
        tasks.append({"ansible.builtin.import_tasks": str(REPOSITORY / guard)})

    fake_ssh = tmp_path / "fixture-ssh"
    fixture_ssh(fake_ssh, interrupt=case == "interrupted")
    play = {
        "hosts": operator.HOST,
        "gather_facts": False,
        "vars": {
            "ansible_connection": "ssh",
            "ansible_ssh_executable": str(fake_ssh),
            "static_operator_user": "{{ undef(lookup('ansible.builtin.env', 'RESTIC_PASSWORD')) }}",
        },
        "tasks": tasks,
    }
    (books / "site.yml").write_text("[invalid" if case == "syntax" else json.dumps([play]))
    monkeypatch.setattr(operator, "CONFIG", config)
    if case == "ok":
        assert operator.main() == 0
        assert read(attempt.directory, "source-converge-result.json")["counters"]["ok"] == 1
        assert not (attempt.directory / "source-site-failure.json").exists()
    else:
        with pytest.raises(SystemExit) as error:
            operator.main()
        assert error.value.code == OPERATOR_REFUSED
        failure = read(attempt.directory, "source-site-failure.json")
        assert failure["contextSha256"] == digest(
            read(attempt.directory, "source-converge-original.json")
        )
        location = {"source": expected_source, "line": expected_line}
        last_started = location
        if case == "rescued":
            last_started = {"source": "unknown", "line": 0}
        if case == "ordered":
            last_started = {"source": guard, "line": 2}
        assert failure["lastStarted"] == (None if case == "syntax" else last_started)
        reported = {
            "failed": ("failed", 2),
            "dynamic": ("failed", 2),
            "unreachable": ("unreachable", 4),
            "rescued": ("failed", 0),
            "ordered": ("failed", 4),
        }
        if case in reported:
            outcome, status = reported[case]
            assert failure["firstReportedFailure"] == {**location, "outcome": outcome}
            assert failure["returnCode"] == status
        else:
            assert failure["firstReportedFailure"] is None
            assert (failure["returnCode"] == 0) == (case == "ignored")
            if case == "interrupted":
                assert failure["returnCode"] == -signal.SIGTERM
        assert not (attempt.directory / "source-converge-result.json").exists()
        assert set(failure) == {
            "contextSha256",
            "returnCode",
            "lastStarted",
            "firstReportedFailure",
        }
    assert not list(attempt.directory.glob("m312-source-*"))
    assert not (attempt.directory / "source-site-tasks.json").exists()
    assert all(canary not in path.read_bytes() for path in attempt.directory.glob("*.json"))


def _assert_missing_dependency_preserves_intent(
    attempt: Attempt,
    config: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    broken = tmp_path / "missing-controller-dependency"
    (broken / "plugins/connection").mkdir(parents=True)
    (broken / "ansible.cfg").symlink_to(config / "ansible.cfg")
    (broken / "plugins/callback").symlink_to(config / "plugins/callback")
    (broken / "plugins/connection/ldp_m3_12_local.py").write_text(
        "import deliberately_absent_source_controller_dependency\n"
    )
    intent = (attempt.directory / "journey-dark-stage-intent.json").read_bytes()

    def no_guest_read(*_args: object, **_kwargs: object) -> Document:
        pytest.fail("missing local plugin reached the guest")

    with monkeypatch.context() as unavailable:
        unavailable.setattr(operator, "CONFIG", broken)
        unavailable.setattr(operator, "prepare_source_bootstrap", no_guest_read)
        with pytest.raises(SystemExit) as error:
            operator.main()
        assert error.value.code == OPERATOR_REFUSED
    assert "source-operator-ansible-plugins-unavailable" in capsys.readouterr().err
    assert (attempt.directory / "journey-dark-stage-intent.json").read_bytes() == intent
    assert not list(attempt.directory.glob("native-submitted-*.json"))
    assert not (attempt.directory / "source-converge-original.json").exists()


@pytest.mark.parametrize("reviewed_command", [True], indirect=True)
@pytest.mark.parametrize("repeat_changes", (False, True))
@pytest.mark.usefixtures("local_play")
def test_paired_source_retains_both_real_recaps_from_one_owner(
    reviewed_command: tuple[Attempt, Document],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    repeat_changes: bool,
) -> None:
    attempt, _ = reviewed_command
    config = tmp_path / "ansible"
    books = config / "playbooks"
    books.mkdir(parents=True)
    for name in ("ansible.cfg", "plugins"):
        (config / name).symlink_to(operator.CONFIG / name)
    (books / "site.yml").write_text(
        json.dumps(
            [
                {
                    "hosts": operator.HOST,
                    "gather_facts": False,
                    "vars": {
                        "ansible_connection": "local",
                        "ansible_python_interpreter": sys.executable,
                    },
                    "tasks": [
                        {
                            "name": "Converge one synthetic marker",
                            "ansible.builtin.copy": {
                                "content": "fixture",
                                "dest": str(tmp_path / "marker"),
                            },
                        },
                        {
                            "name": "Exercise non-idempotent convergence refusal",
                            "ansible.builtin.command": "/usr/bin/true",
                            "changed_when": repeat_changes,
                        },
                    ],
                }
            ]
        )
    )
    monkeypatch.setattr(operator, "CONFIG", config)
    previous_owner = operator._owner
    owner_acquisitions = 0

    @contextmanager
    def observed_owner(
        endpoint: Endpoint, known_hosts: Path, handoff: Document
    ) -> Iterator[tuple[str, IO[bytes]]]:
        nonlocal owner_acquisitions
        owner_acquisitions += 1
        with previous_owner(endpoint, known_hosts, handoff) as token:
            yield token

    monkeypatch.setattr(operator, "_owner", observed_owner)
    if not repeat_changes:
        _assert_missing_dependency_preserves_intent(attempt, config, tmp_path, monkeypatch, capsys)
        assert owner_acquisitions == 0
    if repeat_changes:
        with pytest.raises(SystemExit) as error:
            operator.main()
        assert error.value.code == OPERATOR_REFUSED
        assert not (attempt.directory / "source-repeat-result.json").exists()
        assert not (attempt.directory / "source-converge-result.json").exists()
        assert read(attempt.directory, "source-site-failure.json")["returnCode"] == 0
    else:
        assert operator.main() == 0
        first = read(attempt.directory, "source-converge-result.json")
        repeat = read(attempt.directory, "source-repeat-result.json")
        assert first["installerBundleSha256"] == operator._digest(Path(sys.argv[-1]))
        assert repeat["leaseSha256"] == first["leaseSha256"]
        assert repeat["convergenceRecapSha256"] == first["recapSha256"]
        assert repeat["recapSha256"] == digest(read(attempt.directory, "source-repeat-recap.json"))
        _check_launch_handoff(attempt, first, repeat, monkeypatch, capsys)
        _check_enabled(attempt, first, monkeypatch)
    first_raw = read(attempt.directory, "source-converge-recap.json")
    repeated_raw = read(attempt.directory, "source-repeat-recap.json")
    assert first_raw["context_sha256"] != repeated_raw["context_sha256"]
    assert first_raw["hosts"][operator.HOST]["changed"] > 0
    assert (repeated_raw["hosts"][operator.HOST]["changed"] > 0) == repeat_changes
    assert owner_acquisitions == 1
    assert not list(attempt.directory.glob("m312-source-*"))


def _check_enabled(attempt: Attempt, first: Document, monkeypatch: pytest.MonkeyPatch) -> None:
    argv = sys.argv
    _, original, _ = operator._inputs(attempt, argv[3], Path(argv[5]))
    scope = read(attempt.directory, "journey-allocation.json")
    runner = Captures(attempt, scope)
    runner.submitted_intents.add(digest(json.loads(original.intent)))
    observation = json.loads(encode(first["observation"]))
    observation["state"]["launchPresent"] = True

    @contextmanager
    def owner(
        _endpoint: Endpoint, _pin: Path, command: str, _raw: bytes
    ) -> Iterator[tuple[tuple[str, IO[bytes]], None]]:
        assert "enabled-owner" in command and first["handoffSha256"] in command
        yield ("2" * 64, io.BytesIO()), None
        observation["state"]["publication"] = "enabled"

    with monkeypatch.context() as enabled:
        enabled.setattr(operator, "_session", owner)
        enabled.setattr(operator, "bounded_command", lambda *_args, **_kwargs: encode(observation))
        for phase in ("enabled-converge", "enabled-repeat"):
            adapter((attempt, scope, original.reviewed), phase, runner)
            enabled.setattr(sys, "argv", [*argv, "--enabled-phase", phase])
            assert operator.main() == 0
            result = read(attempt.directory, f"source-{phase}-result.json")
            assert result["observation"] == observation and result["ownerReleased"]
            assert result["counters"]["changed"] == 0


def _check_launch_handoff(
    attempt: Attempt,
    first: Document,
    repeat: Document,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    scope = read(attempt.directory, "journey-allocation.json")
    expected, _, _ = enroll(DISPOSABLE)
    platform = expected["platform"]
    target = scope["resources"]["hosts"]["source"]["target"]
    binding = {
        "targetKind": DISPOSABLE,
        "purpose": target["purpose"],
        "runId": scope["runId"],
        "targetSha256": digest(target),
        "candidateSha256": digest(scope["candidate"]),
        "platformSha256": digest(platform),
    }
    sources = {}
    for slot, kind, time, observed in (
        ("component", "component", first["startedAt"], {"candidate": scope["candidate"]}),
        ("transportBootstrap", "transport-bootstrap", first["startedAt"], {"target": target}),
        ("targetSafety", "target-safety", repeat["finishedAt"], repeat["observation"]),
    ):
        publish(attempt.directory, f"evidence-{digest(observed)}.json", observed)
        row = {
            "format": "lowerduckpond-m3-12-receipt-v1",
            "binding": binding,
            "invocationId": scope["invocationId"],
            "kind": kind,
            "startedAt": time,
            "finishedAt": time,
            "oldestSupportingAt": time,
            "observationSha256": digest(observed),
            "outcome": "passed",
        }
        sources[slot] = digest(row)
        publish(attempt.directory, f"evidence-{digest(row)}.json", row)
    reviewed = {
        "platform": platform,
        "leaseSha256": proof("next native lease"),
        "preparedAt": repeat["finishedAt"],
        "prerequisites": sources,
        "darkPairSha256": digest({"darkStage": digest(first), "darkRepeat": digest(repeat)}),
    }
    publish(attempt.directory, "source-launch-review.json", reviewed)
    source_review = sys.argv[sys.argv.index("--review-sha256") + 1]
    identity = Path(sys.argv[sys.argv.index("--identity-file") + 1])
    resume = operator.prepare_resume_handoff(attempt, source_review, identity)
    assert resume["previousLeaseSha256"] == first["leaseSha256"]
    assert resume["darkPairSha256"] == reviewed["darkPairSha256"]
    with monkeypatch.context() as command:
        command.setattr(sys, "argv", [*sys.argv[:-2], "--prepare-launch-review", digest(reviewed)])
        assert operator.main() == 0
    key = capsys.readouterr().out.strip()
    packet = read(attempt.directory, f"source-launch-handoff-{key}.json")
    assert key == digest(packet)
    evidence = Evidence({key: encode(row) for key, row in packet["receipts"].items()})
    _prerequisites(packet["admission"], evidence)
    assert packet["attempt"]["leaseSha256"] == reviewed["leaseSha256"]
    for slot, outcome in (("darkStage", first), ("darkRepeat", repeat)):
        result = evidence.read(packet["admission"]["prerequisites"][slot], "receipt")
        assert result["observationSha256"] == digest(outcome)
    assert (
        operator.prepare_launch_handoff(attempt, source_review, identity, digest(reviewed))
        == packet
    )
    recap = attempt.directory / "source-repeat-recap.json"
    original = recap.read_bytes()
    corrupted = read(attempt.directory, recap.name)
    corrupted["hosts"][operator.HOST]["changed"] = 1
    try:
        recap.write_bytes(encode(corrupted))
        with pytest.raises(ValueError, match="second pass was not idempotent"):
            operator.prepare_launch_handoff(attempt, source_review, identity, digest(reviewed))
    finally:
        recap.write_bytes(original)


def test_reviewed_installer_cannot_downgrade_or_replay(
    reviewed_command: tuple[Attempt, Document], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from scripts import m3_12_installer_transport as transport  # noqa: PLC0415

    attempt, host = reviewed_command
    review = read(attempt.directory, "source-operator.json")
    archive = tmp_path / "reviewed.zip"
    original = archive.read_bytes()
    del sys.argv[-2:]
    with pytest.raises(SystemExit):
        operator.main()
    sys.argv.extend(["--installer-bundle", str(archive)])
    archive.write_bytes(original + b"changed")
    with pytest.raises(SystemExit):
        operator.main()
    assert not list(attempt.directory.glob("native-submitted-*"))
    archive.write_bytes(original)

    shim = tmp_path / "installer"
    shim.write_text(
        f"#!{sys.executable}\n"
        """import hashlib, json, sys
stream = sys.stdin.buffer
request = json.loads(stream.readline())
bundle = stream.read(request["size"])
digest = hashlib.sha256(bundle).hexdigest()
assert digest in sys.argv[-1] and 'systemd-run' in sys.argv[-1]
assert 'synthetic-per-scope-input' not in str(sys.argv)
assert request['variables']['static_publication_enabled'] is False
assert request['token'] == '1' * 64
print(digest, flush=True)
credentials = json.loads(stream.readline())
assert len(credentials) == 6 and set(credentials.values()) == {'synthetic-per-scope-input'}
counters = dict(ok=3, changed=1, failures=0, unreachable=0, ignored=0, rescued=0, skipped=1)
def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')) + '\\n'
recap = encode(dict(format='lowerduckpond-m3-11-playbook-recap-v1',
                    context_sha256=request['context'], hosts={'m312-source': counters}))
sys.stdout.write(encode(dict(returnCode=0, bundleSha256=digest, recap=recap)))
"""
    )
    shim.chmod(0o700)
    monkeypatch.setattr(
        transport, "_arguments", lambda *args: [str(shim), *operator._arguments(*args)[1:]]
    )
    assert operator.main() == 0
    result = read(attempt.directory, "source-converge-result.json")
    assert result["sourceTargetSha256"] == digest(host["target"])
    assert result["stateKey"] == host["stateKey"]
    assert result["installerBundleSha256"] == review["installerBundleSha256"]
    assert result["recapSha256"] == operator._digest(
        attempt.directory / "source-converge-recap.json"
    )
    assert result["ownerReleased"] and result["counters"]["ok"] > 0
    assert b"synthetic-per-scope-input" not in encode(result)
    with pytest.raises(SystemExit):
        operator.main()


def test_installer_refuses_guest_tampering_before_extraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import zipfile  # noqa: PLC0415

    monkeypatch.setattr(local, "WORK", tmp_path)
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as archive:
        archive.writestr("../escape", b"unsafe")
    raw = packed.getvalue()
    with pytest.raises(ValidationError, match="digest-changed"):
        local._unpack(raw, proof("different bundle"), proof("artifact"), [])
    with pytest.raises(ValidationError, match="unsafe-member"):
        local._unpack(raw, operator.sha256(raw).hexdigest(), proof("artifact"), [])
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "phase,source,invalid_restore",
    [
        ("dark-staging", True, None),
        ("enabled-convergence", True, None),
        ("fresh", False, None),
        ("witness", False, None),
        ("portable-import", False, None),
        ("capacity-overlap", False, None),
        ("restore", False, None),
        ("restore", False, "origin-pull-disabled"),
        ("restore", False, "web-override"),
        ("restore", False, "network-override"),
    ],
)
def test_installer_preserves_the_ordinary_restore_firewall_behind_the_native_gate(
    phase: str,
    source: bool,
    invalid_restore: str | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(local, "WORK", tmp_path)
    (tmp_path / "origin-0.pem").write_text("fixture certificate")
    variables: Document = {
        "static_publication_enabled": phase == "enabled-convergence"
        or phase in local.PRIVATE_DRILLS,
        "host_recovery_bootstrap_enabled": phase == "restore",
        "caddy_origin_pull_enforcement_enabled": invalid_restore != "origin-pull-disabled",
        "firewall_admin_source_cidrs": ["192.0.2.10/32"],
    }
    if invalid_restore == "web-override":
        variables["firewall_web_source_cidrs"] = []
    if invalid_restore == "network-override":
        variables["cloudflare_ipv4_cidrs"] = ["0.0.0.0/0"]
    request: Document = {
        "phase": phase,
        "ipv4": "192.0.2.20",
        "variables": variables,
        "token": "fixture",
        "context": proof("context"),
        "trust": [proof("certificate")],
        "delivery": {"target.json": "{}\n"},
    }
    calls = []

    @contextmanager
    def launch(argv: list[str], **_kwargs: object) -> Iterator[object]:
        calls.append(argv[-1])
        yield object()

    monkeypatch.setattr(subprocess, "Popen", launch)
    monkeypatch.setattr(local, "_supervise", lambda _: 0)
    if invalid_restore:
        with pytest.raises(ValidationError, match="installer-restore-firewall"):
            local._play(proof("artifact"), request, {})
        assert not calls
        return

    assert local._play(proof("artifact"), request, {}) == 0
    assert calls == [str(tmp_path / "config/ansible/playbooks/site.yml")]
    projected = json.loads((tmp_path / "variables.json").read_bytes())
    assert projected.get("m3_12_pristine_install", False) is (not source)
    assert projected["host_recovery_bootstrap_enabled"] is (phase == "restore")

    # Resolve the actual site's ordinary firewall projection with Ansible's
    # template engine, honoring the installer's extra-var precedence.
    site = yaml.safe_load((REPOSITORY / "config/ansible/playbooks/site.yml").read_text())[0]
    networks = json.loads((REPOSITORY / "platform/cloudflare-networks.json").read_bytes())
    expected = [
        cidr
        for name in (
            "cloudflare_ipv4_cidrs",
            "cloudflare_ipv6_cidrs",
            "retiring_ipv4_cidrs",
            "retiring_ipv6_cidrs",
        )
        for cidr in networks[name]
    ]
    if "firewall_web_source_cidrs" not in projected:
        projected["firewall_web_source_cidrs"] = Templar(
            variables={**networks, **projected, "m3_12_source_bootstrap_active": source}
        ).template(trust_as_template(site["vars"]["firewall_web_source_cidrs"]))
    assert set(projected["firewall_web_source_cidrs"]) == (
        set(expected) if phase == "restore" else set()
    )


def test_installer_eof_kills_the_play_and_drains_the_fixed_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:

    drained = []
    monkeypatch.setattr(local, "WORK", tmp_path)
    monkeypatch.setattr(action, "drain_unit", lambda *args: drained.append(args))
    reader, writer = os.pipe()
    os.close(writer)
    with (
        os.fdopen(reader, "rb") as stream,
        subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"]) as child,
    ):
        monkeypatch.setattr(sys, "stdin", stream)
        with pytest.raises(ValidationError, match="disconnected"):
            local._supervise(child)
        assert child.wait(timeout=2) == -signal.SIGKILL
        action._installer_control()
    assert drained == [(action.UNIT, action.CGROUP_EVENTS)]


def test_rootless_module_shell_starts_outside_private_installer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A second rootless Podman command must re-enter its cwd after setns.
    (tmp_path / "token").write_text("fixture")
    monkeypatch.setattr(local, "WORK", tmp_path)
    monkeypatch.setattr(local, "guarded", lambda *_: nullcontext())
    monkeypatch.setenv("LDP_M3_12_SOURCE_ARTIFACT", proof("agent"))
    monkeypatch.setenv("LDP_M3_12_INSTALL_PHASE", "witness")
    monkeypatch.setenv("RESTIC_PASSWORD", proof("runtime"))
    module = runpy.run_path(str(operator.CONFIG / "plugins/connection/ldp_m3_12_local.py"))
    connection = module["Connection"]

    def shell(self: object, *_args: object) -> tuple[int, bytes, bytes]:
        assert getattr(self, "cwd", None) == "/"
        assert "RESTIC_PASSWORD" not in os.environ
        return 0, b"", b""

    monkeypatch.setattr(module["local"].Connection, "exec_command", shell)
    instance = object.__new__(connection)
    instance.cwd = str(tmp_path)
    assert instance.exec_command("podman network exists lowerduckpond-tenants")[0] == 0
    assert os.environ["RESTIC_PASSWORD"] == proof("runtime")


def test_private_drill_requires_dark_entry_and_continuous_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = proof("selected")
    launch = tmp_path / "launch.json"
    monkeypatch.setattr(probe, "LAUNCH", launch)
    monkeypatch.setattr(probe, "selected_artifact", lambda _: artifact)
    monkeypatch.setattr(probe, "publication_state", lambda _: "dark")
    original = source_bootstrap._require_closed_ingress
    fences = []
    monkeypatch.setattr(source_bootstrap, "_require_closed_ingress", lambda: fences.append(True))
    local._private_target(artifact, initial=True)
    monkeypatch.setattr(probe, "publication_state", lambda _: "enabled")
    with pytest.raises(ValidationError, match="private-target-changed"):
        local._private_target(artifact, initial=True)
    local._private_target(artifact, initial=False)
    assert fences == [True, True]
    with pytest.raises(ValidationError, match="private-target-changed"):
        local._private_target(proof("other"), initial=False)
    launch.touch()
    with pytest.raises(ValidationError, match="private-target-changed"):
        local._private_target(artifact, initial=False)
    launch.unlink()
    monkeypatch.setattr(source_bootstrap, "_require_closed_ingress", original)
    monkeypatch.setattr(source_bootstrap, "_command", lambda *_: '{"nftables":[]}')
    with pytest.raises(ValueError, match="ingress-open"):
        local._private_target(artifact, initial=False)
