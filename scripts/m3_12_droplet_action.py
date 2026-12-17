"""One fixed action unit for a fenced disposable source."""

from __future__ import annotations

import fcntl
import os
import re
import select
import subprocess
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path

from lowerduckpond_static_contracts import decode_json_object
from lowerduckpond_static_host_agent import installed_routing, source_bootstrap
from lowerduckpond_static_host_agent.droplet_enrollment import TARGET
from lowerduckpond_static_host_agent.durable import DurableDirectory
from lowerduckpond_static_host_agent.host_restore_paths import private_directory
from lowerduckpond_static_host_agent.installed_routing import SOURCE_BOOTSTRAP

from scripts import m3_11_production_initialize as locks
from scripts import m3_11_production_lease as lease
from scripts import m3_12_droplet_ingress as ingress
from scripts.m3_12_contracts import MAX_RECORD_BYTES, Document, decode, digest, encode, require
from scripts.m3_12_droplet import LEASE, launch
from scripts.m3_12_native import drain_unit
from scripts.m3_12_successor import stage_configuration

UNIT = "lowerduckpond-m3-12-droplet-action.service"
CGROUP = Path("/proc/self/cgroup")
ACTION_ARGUMENTS = 2
CGROUP_EVENTS = Path("/sys/fs/cgroup/system.slice") / UNIT / "cgroup.events"
RESUME_FORMAT = "lowerduckpond-m3-12-source-resume-v1"
RESUME_DIGESTS = {
    "artifactSha256",
    "bootSha256",
    "darkPairSha256",
    "handoffSha256",
    "previousLeaseSha256",
    "sourceTargetSha256",
}


def _lease_record(token: str) -> tuple[str]:
    return (f"source-action-{sha256(token.encode()).hexdigest()}.json",)


def _installer_control() -> None:
    from scripts.m3_12_source_local import SILENCE  # noqa: PLC0415 - installed dispatch

    try:
        while select.select([sys.stdin], [], [], SILENCE)[0]:
            control = os.read(sys.stdin.fileno(), 1)
            if not control:
                return
            require(control == b".", "droplet-source-owner-control-invalid")
        raise ValueError("disposable installer controller disconnected")
    finally:
        # Stop even a hung action before controller() waits for its action lock.
        drain_unit(UNIT, CGROUP_EVENTS)


def _owner(artifact: str, raw: bytes, *, owner: int = 0, installer: bool = False) -> None:
    document, routing = source_bootstrap._document(raw)
    require(document["artifactSha256"] == artifact, "droplet-source-lease-artifact-changed")
    # Refuse before writing any action authority if host/boot/fence are wrong.
    source_bootstrap.require_delivery(document, routing, artifact, owner=owner)
    private_directory(LEASE.parent, owner=owner)
    private_directory(LEASE, owner=owner)
    with _hold_owner(
        lambda: source_bootstrap.receive(raw, artifact, owner=owner), owner=owner
    ) as token:
        if installer:
            print(token, flush=True)
            _installer_control()
        else:
            _serve(token)


@contextmanager
def _hold_owner(verified_handoff: Callable[[], str], *, owner: int) -> Iterator[str]:
    with lease.controller(
        LEASE, owner=owner, drain=lambda: drain_unit(UNIT, CGROUP_EVENTS)
    ) as token:
        received = verified_handoff()
        with DurableDirectory.open(
            LEASE.parent, expected_owner=owner, expected_directory_mode=0o700
        ) as runtime:
            runtime.create_immutable(_lease_record(token), encode({"handoffSha256": received}))
        yield token


def _serve(token: str) -> None:
    print(token, flush=True)
    require(
        sys.stdin.buffer.read(8) in {b"", b"release\n"},
        "droplet-source-owner-control-invalid",
    )


@contextmanager
def resumed_owner(artifact: str, reviewed: str, *, owner: int) -> Iterator[str]:
    require(re.fullmatch(r"[0-9a-f]{64}", reviewed) is not None, "droplet-source-resume-review")

    def verify_staged() -> str:
        with DurableDirectory.open(
            installed_routing.AUTHORITY, expected_owner=owner, expected_directory_mode=0o700
        ) as source:
            approval = source_bootstrap._read(source, f"source-resume-{reviewed}.json", owner)
            raw = source_bootstrap._read(source, SOURCE_BOOTSTRAP, owner)
        review: Document = decode_json_object(approval)
        handoff_sha = sha256(raw).hexdigest()
        require(
            sha256(approval).hexdigest() == reviewed
            and encode(review) == approval
            and review.keys() == {"format", *RESUME_DIGESTS}
            and review["format"] == RESUME_FORMAT
            and all(
                isinstance(review[key], str) and re.fullmatch(r"[0-9a-f]{64}", review[key])
                for key in RESUME_DIGESTS
            )
            and review["artifactSha256"] == artifact
            and review["handoffSha256"] == handoff_sha,
            "droplet-source-resume-review",
        )
        with DurableDirectory.open(
            LEASE.parent, expected_owner=owner, expected_directory_mode=0o700
        ) as runtime:
            require(
                source_bootstrap._read(
                    runtime, f"source-action-{review['previousLeaseSha256']}.json", owner
                )
                == encode({"handoffSha256": handoff_sha}),
                "droplet-source-resume-previous-lease-changed",
            )
        handoff = source_bootstrap.require_staged_source(raw, artifact, owner=owner)
        require(
            handoff["bootSha256"] == review["bootSha256"]
            and digest(handoff["enrollment"][TARGET]) == review["sourceTargetSha256"],
            "droplet-source-resume-target-changed",
        )
        return handoff_sha

    # The surrounding controller drains or refuses the old owner. Reopen the
    # approval and live state under the new owner before exposing a token.
    verify_staged()
    with _hold_owner(verify_staged, owner=owner) as token:
        yield token


def require_current(artifact: str, token: str, *, owner: int = 0, launching: bool = False) -> str:
    lease.require_action(LEASE, owner=owner, token=token)
    with (
        DurableDirectory.open(
            LEASE.parent, expected_owner=owner, expected_directory_mode=0o700
        ) as runtime,
        DurableDirectory.open(
            installed_routing.AUTHORITY, expected_owner=owner, expected_directory_mode=0o700
        ) as protected,
    ):
        raw = protected.read_regular(
            (SOURCE_BOOTSTRAP,),
            expected_owner=owner,
            expected_mode=0o600,
            maximum_bytes=MAX_RECORD_BYTES,
        )
        expected = encode({"handoffSha256": sha256(raw).hexdigest()})
        require(
            runtime.read_regular(
                _lease_record(token),
                expected_owner=owner,
                expected_mode=0o600,
                maximum_bytes=len(expected),
            )
            == expected,
            "droplet-source-lease-handoff-changed",
        )
        document = decode_json_object(raw)
        # A partial launch is insufficient. The enabled check reopens the full
        # native launch chain and still requires the closed guest fence.
        enabled = not launching and os.path.lexists(source_bootstrap.LAUNCH)
        source_bootstrap.verify(
            {key: document[key] for key in source_bootstrap.INPUTS},
            artifact,
            publication_enabled=enabled,
            owner=owner,
        )
        return "enabled-convergence" if enabled else "dark-staging"


def dispatch(artifact: str, operation: str, arguments: list[str], *, owner: int = 0) -> int:  # noqa: PLR0911
    require(os.geteuid() == owner, "droplet-source-root-required")
    if operation in {"owner", "install-owner"} and not arguments:
        raw = sys.stdin.buffer.readline(MAX_RECORD_BYTES + 1)
        require(len(raw) <= MAX_RECORD_BYTES, "droplet-source-handoff-too-large")
        _owner(artifact, raw, owner=owner, installer=operation == "install-owner")
        if operation == "install-owner":
            from scripts.m3_12_source_local import WORK  # noqa: PLC0415

            require(not os.path.lexists(WORK), "source-installer-cleanup-incomplete")
        return 0
    if operation == "enabled-owner" and len(arguments) == 1:

        def launched() -> str:
            with DurableDirectory.open(
                installed_routing.AUTHORITY, expected_owner=owner, expected_directory_mode=0o700
            ) as source:
                raw = source_bootstrap._read(source, SOURCE_BOOTSTRAP, owner)
            document, _ = source_bootstrap._document(raw)
            require(sha256(raw).hexdigest() == arguments[0], "installer-enabled-handoff-changed")
            source_bootstrap.verify(
                {key: document[key] for key in source_bootstrap.INPUTS},
                artifact,
                publication_enabled=True,
                owner=owner,
            )
            return arguments[0]

        launched()
        with _hold_owner(launched, owner=owner) as token:
            print(token, flush=True)
            _installer_control()
        return 0
    if operation == "resume-owner" and len(arguments) == 1:
        with resumed_owner(artifact, arguments[0], owner=owner) as token:
            _serve(token)
        return 0
    if operation == "release-ingress" and len(arguments) == 1:
        # Operates on this boot after any prior owner has drained. Never lend the
        # temporary token to another action. Source fencing takes selection EX.
        ingress.require_review(artifact, arguments[0], owner=owner)
        private_directory(LEASE.parent, owner=owner)
        private_directory(LEASE, owner=owner)
        with (
            lease.controller(
                LEASE, owner=owner, drain=lambda: drain_unit(UNIT, CGROUP_EVENTS)
            ) as token,
            lease.action(LEASE, owner=owner, token=token),
            locks._lock(locks.SELECTION_LOCK, fcntl.LOCK_SH | fcntl.LOCK_NB, owner),
        ):
            closed_sha = ingress.require_review(artifact, arguments[0], owner=owner)
            print(ingress.release_policy(closed_sha))
        return 0
    require(
        CGROUP.read_text(encoding="ascii") == f"0::/system.slice/{UNIT}\n",
        "droplet-source-outside-action",
    )
    if operation == "launch" and len(arguments) == 1:
        raw = sys.stdin.buffer.read(MAX_RECORD_BYTES + 1)
        admission = decode(raw, "admission")
        require(
            admission["candidate"]["hostAgentSha256"] == artifact,
            "droplet-source-launch-artifact-changed",
        )

        # The native initializer holds the action lock itself, including on retry.
        def verify_closed_source() -> None:
            require_current(artifact, arguments[0], owner=owner, launching=True)

        sys.stdout.buffer.write(
            encode(launch(arguments[0], raw, owner=owner, require_source=verify_closed_source))
        )
        return 0
    if operation == "gate" and len(arguments) == 1:
        phase = require_current(artifact, arguments[0], owner=owner)
        request = decode_json_object(sys.stdin.buffer.read(MAX_RECORD_BYTES + 1))
        require(
            encode(request) == encode(stage_configuration(phase, artifact)),
            "droplet-source-stage-inputs-changed",
        )
        print(phase)
        return 0
    require(
        operation == "action" and len(arguments) == ACTION_ARGUMENTS,
        "droplet-source-action-invalid",
    )
    token, command = arguments
    require(bool(command) and "\0" not in command, "droplet-source-action-invalid")
    with lease.action(LEASE, owner=owner, token=token):
        require_current(artifact, token, owner=owner)
        return subprocess.call(["/bin/sh", "-c", command])  # noqa: S603 - leased Ansible action
