from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import runpy
import stat
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

FILES = Path(__file__).parents[2] / "config/ansible/roles/static_host_agent/files"
INSTALLER = FILES / "install-static-host-agent-artifact"
APP_PATH = "site-packages/lowerduckpond_static_host_agent/deployment_handler.py"
HOST_PATH = "site-packages/lowerduckpond_static_host_agent/entrypoints.py"
BEFORE = "a" * 64
HOST = "b" * 64
OTHER = "c" * 64
BACKUP = "lowerduckpond-backup.timer"
ARCHIVE = "lowerduckpond-archive-cleanup.socket"
CONTENT = b"approved stable tenant response\n"
REFUSED = 2
PRIVATE_DIRECTORY = 0o700


class Interruption(BaseException):
    """End the controller before it can compensate, as on a lost systemd process."""


def release_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "host_app_release_test", FILES / "host_app_release.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Trial:
    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.release = release_module()
        self.monkeypatch = monkeypatch
        self.root = root / "control"
        self.lib = root / "libexec"
        self.install = root / "app"
        self.state = root / "state"
        self.caddy = root / "caddy"
        for path in (self.root, self.lib, self.install, self.state / "intents", self.caddy):
            path.mkdir(parents=True, mode=0o700)
        self.archive = self.root / "candidate.tar"
        self.archive.write_bytes(b"exact reviewed successor archive")
        self.after = self.release.digest(self.archive.read_bytes())
        self.host_pin = HOST
        self.publication = b"enabled\n"
        self.triggers = {BACKUP: "active", ARCHIVE: "inactive"}
        self.effects: list[tuple[str, ...]] = []
        self.before_command: Callable[[tuple[str, ...]], None] | None = None
        self.selector = self.install / "current"
        self.pending = self.root / "pending.json"
        self.paused = self.root / "writers-paused"
        self.closed = self.root / "intake-closed"
        self.generation = self.caddy / "active"
        self.approval = self.root / "approval.json"
        self.generation.write_bytes(b"original activated generation\n")
        self.generation.chmod(0o640)
        self.release.atomic_write(self.root / "enabled", b"app-release-v1\n")
        self.release.atomic_write(self.root / "canonical-decoder", b"canonical decoder\n")
        self.release.atomic_write(
            self.lib / "static-request-decoder", b"canonical decoder\n", mode=0o755
        )
        self.release.atomic_write(self.lib / INSTALLER.name, b"test launcher\n", mode=0o755)
        for artifact in (BEFORE, HOST, self.after):
            self.write_manifest(artifact, changed=artifact == self.after)
        self.selector.symlink_to(self.install / BEFORE, target_is_directory=True)
        probe = {
            "address": "127.0.0.1",
            "ca": None,
            "cert": None,
            "key": None,
            "hostname": "baseline.example.test",
            "path": "/",
            "sha256": self.release.digest(CONTENT),
        }
        self.release.atomic_write(self.root / "probe.json", self.release.canonical(probe))
        self.write_approval()
        self.write_checkers()
        for unit, commands in self.release.CADDY_COMMANDS.items():
            self.release.atomic_write(self.caddy / unit, b"[Service]\n", mode=0o644)
            for tool in commands.values():
                self.release.atomic_write(self.lib / tool, f"fixture {tool}\n".encode(), mode=0o755)
        repository = root / "repository.lock"
        selection = self.install / "selection.lock"
        for lock in (repository, selection, self.root / "controller.lock"):
            lock.touch(mode=0o600)
        replacements = {
            "ROOT": self.root,
            "LIB": self.lib,
            "INSTALL": self.install,
            "STATE": self.state,
            "CADDY": self.caddy,
            "REPOSITORY": repository,
            "SELECTION": selection,
            "protected_directory": Trial.protected_directory,
            "file_bytes": Trial.file_bytes,
            "held_lock": Trial.held_lock,
            "selected": self.selected,
            "verify_writer_fences": lambda: None,
            "command": self.command,
            "property_value": self.property_value,
            "service_action": lambda: True,
            "active_reference": lambda: self.release.digest(self.generation.read_bytes()),
            "launch_state": lambda: {"prior-launch": "unchanged"},
            "run_path": self.installer_program,
        }
        for name, value in replacements.items():
            monkeypatch.setattr(self.release, name, value)
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(os, "getegid", lambda: 0)

    @staticmethod
    def protected_directory(path: Path, *, private: bool = False) -> None:
        assert path.is_absolute() and path.is_dir() and not path.is_symlink()
        assert not private or stat.S_IMODE(path.stat().st_mode) == PRIVATE_DIRECTORY

    @staticmethod
    def file_bytes(path: Path, mode: int, limit: int = 1024 * 1024) -> bytes:
        assert path.is_absolute() and path.is_file() and not path.is_symlink()
        assert stat.S_IMODE(path.stat().st_mode) == mode
        raw = path.read_bytes()
        assert 0 < len(raw) <= limit
        return raw

    @staticmethod
    @contextmanager
    def held_lock(path: Path, *, mode: int = fcntl.LOCK_EX) -> Iterator[int]:
        with path.open("rb") as lock:
            fcntl.flock(lock, mode | fcntl.LOCK_NB)
            yield lock.fileno()

    def selected(self) -> str:
        link = self.selector.readlink()
        assert link.parent == self.install and link.is_dir()
        return link.name

    def write_manifest(self, artifact: str, *, changed: bool = False, drift: str = "") -> None:
        root = self.install / artifact
        root.mkdir(exist_ok=True)
        paths = {APP_PATH: "1" * 64 if changed else "0" * 64, HOST_PATH: "3" * 64}
        if drift == "interface":
            paths[HOST_PATH] = "4" * 64
        if drift == "inventory":
            del paths[HOST_PATH]
        self.release.atomic_write(
            root / "artifact-manifest.json",
            self.release.canonical(
                {
                    "python": "3.13" if drift == "python" else "3.14",
                    "uv_lock_sha256": "5" * 64 if drift == "dependencies" else "6" * 64,
                    "files": [
                        {"path": path, "sha256": digest, "mode": "0444", "size": 1}
                        for path, digest in paths.items()
                    ],
                }
            ),
            mode=0o444,
        )

    def write_approval(self) -> None:
        self.release.atomic_write(
            self.approval,
            self.release.canonical(
                {
                    "format": self.release.APPROVAL_FORMAT,
                    "mode": "routine",
                    "current": BEFORE,
                    "target": self.after,
                    "caddyArtifact": HOST,
                    "hostIdentitySha256": self.release.digest(Path("/etc/machine-id").read_bytes()),
                    "probeSha256": self.release.digest((self.root / "probe.json").read_bytes()),
                }
            ),
        )

    def write_checkers(self) -> None:
        for tool, mode in self.release.CHECKERS.items():
            command = (
                f"exec {self.lib / 'bootstrap-caddy-generation'} {self.host_pin} {mode} "
                f"--origin-pull-required {self.caddy / 'binary'} {'7' * 64} "
                f"{self.caddy / 'environment'} {self.caddy / 'origin-ca.pem'}\n"
            )
            self.release.atomic_write(self.lib / tool, command.encode(), mode=0o755)

    def property_value(self, unit: str, key: str) -> str:
        if unit in self.release.TRIGGERS:
            if key == "LoadState":
                return "loaded" if unit in self.triggers else "not-found"
            assert key == "ActiveState"
            return self.triggers[unit]
        if key in self.release.CADDY_COMMANDS[unit]:
            tool = self.release.CADDY_COMMANDS[unit][key]
            result = f"{{ argv[]={self.lib / tool} {self.host_pin} ; }}"
            if key == "ExecStartPre":
                result += f"{{ argv[]={self.lib / 'host-restore-gate'} --caddy ; }}"
            return result
        return {
            "NeedDaemonReload": "no",
            "FragmentPath": str(self.caddy / unit),
            "DropInPaths": "",
            "ActiveState": "active",
        }[key]

    def installer_program(self, filename: str) -> dict:
        assert filename == str(self.lib / INSTALLER.name)
        stock = runpy.run_path(str(INSTALLER))

        def select(install: Path, target: Path, state: Path, descriptor: int) -> None:
            assert self.closed.is_file() and self.paused.is_file() and self.pending.is_file()
            if stock["select_destination_locked"](install, target, state, descriptor):
                self.effects.append(("select", target.name))

        return {"select_destination_locked": select}

    def systemctl(self, action: str, unit: str) -> bytes:
        assert action in {"stop", "start", "restart"}
        phase = json.loads(self.pending.read_bytes())["phase"]
        self.effects.append((action, unit, phase))
        if unit in self.triggers:
            if action == "start":
                assert phase == "resuming" and not self.paused.exists() and self.closed.exists()
            self.triggers[unit] = "active" if action == "start" else "inactive"
        else:
            assert unit == "caddy.service" and self.paused.is_file()
        return b""

    def command(self, *argv: str, timeout: int = 60) -> bytes:
        assert timeout > 0
        if self.before_command is not None:
            self.before_command(argv)
        if argv[0] == self.release.SYSTEMCTL:
            return self.systemctl(*argv[1:])
        name = Path(argv[0]).name
        if name == INSTALLER.name:
            assert argv[-1] == "--stage-only"
            assert self.release.digest(Path(argv[1]).read_bytes()) == argv[2]
            self.effects.append(("stage", argv[2]))
        elif name == "verify-static-host-agent-artifact":
            assert Path(argv[1]).parent == self.install
        elif name == "bootstrap-caddy-generation":
            assert argv[1] in {self.host_pin, self.selected()}
            return b"current\n"
        elif name == "python3":
            assert argv[1:4] == ("-I", "-B", "-c")
            if argv[4] == self.release._CLAIM_CHECK:
                assert Path(argv[5]).parent.name == self.selected()
                assert Path(argv[6]) == self.state
            else:
                assert argv[4] == self.release._LOADED_CHECK
                assert argv[5] == str(self.install / self.host_pin / "site-packages")
        elif name == "host-restore-gate":
            assert argv[1:] == ("--ordinary",)
        elif name == "static-publication-gate":
            assert argv[1:] == ("release-readback",)
            return self.publication
        elif name == "curl":
            assert argv[-1] == "https://baseline.example.test/"
            assert "baseline.example.test:443:127.0.0.1" in argv
            return CONTENT
        else:
            pytest.fail(f"unexpected host command: {name}")
        return b""

    def cli(self, *argv: str) -> int:
        self.monkeypatch.setattr(sys, "argv", ["host-app-release", *argv])
        return self.release.main()

    def plan(self, *, proposed: str | None = None) -> int:
        return self.cli(
            "plan",
            "--archive",
            str(self.archive),
            "--sha256",
            proposed or self.after,
            "--expect-current",
            BEFORE,
            "--approval",
            str(self.approval),
            "--approval-sha256",
            self.release.digest(self.approval.read_bytes()),
        )

    def plan_result(self, output: pytest.CaptureFixture[str]) -> dict:
        assert self.plan() == 0
        return json.loads(output.readouterr().out)


@pytest.fixture
def trial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Trial:
    return Trial(tmp_path, monkeypatch)


@pytest.mark.parametrize("verb", ["plan", "apply"])
@pytest.mark.parametrize(
    ("drift", "reason"),
    [
        ("dependencies", "dependencies-require-full-path"),
        ("python", "python-target-requires-full-path"),
        ("inventory", "installed-inventory-requires-full-path"),
        ("interface", "installed-interface-requires-full-path"),
    ],
)
def test_release_refuses_changes_outside_routine_profile(
    trial: Trial,
    capsys: pytest.CaptureFixture[str],
    verb: str,
    drift: str,
    reason: str,
) -> None:
    plan = trial.plan_result(capsys) if verb == "apply" else None
    trial.write_manifest(trial.after, drift=drift)
    result = trial.cli("apply", "--plan-sha256", plan["planSha256"]) if plan else trial.plan()
    assert result == REFUSED
    assert reason in capsys.readouterr().err
    assert trial.selected() == BEFORE and not trial.pending.exists()


def test_plan_refuses_a_candidate_outside_reviewed_pair(
    trial: Trial,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert trial.plan(proposed=OTHER) == REFUSED
    assert "reviewed-release-pair-changed" in capsys.readouterr().err
    assert not trial.effects


def test_apply_refuses_modified_protected_plan(
    trial: Trial,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key = trial.plan_result(capsys)["planSha256"]
    name = f"plan-{key}.json"
    plan = trial.release.record(name)
    plan["approval"]["target"] = OTHER
    trial.release.save(name, plan)
    assert trial.cli("apply", "--plan-sha256", key) == REFUSED
    assert "protected-release-plan-changed" in capsys.readouterr().err
    assert not trial.pending.exists()
    assert trial.selected() == BEFORE


def test_apply_refuses_when_effective_caddy_pin_changes(
    trial: Trial,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key = trial.plan_result(capsys)["planSha256"]
    trial.host_pin = OTHER
    assert trial.cli("apply", "--plan-sha256", key) == REFUSED
    assert "effective-caddy-pin-changed" in capsys.readouterr().err
    assert trial.selected() == BEFORE and not trial.pending.exists()


def test_apply_refuses_changed_publication_policy(
    trial: Trial,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key = trial.plan_result(capsys)["planSha256"]
    trial.publication = b"closed\n"
    assert trial.cli("apply", "--plan-sha256", key) == REFUSED
    assert "publication-authority-changed" in capsys.readouterr().err
    assert trial.selected() == BEFORE and not trial.pending.exists()


def test_apply_drains_and_refuses_an_active_lifecycle_intent(
    trial: Trial,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key = trial.plan_result(capsys)["planSha256"]
    intent = trial.state / "intents" / "in-progress.json"
    intent.write_bytes(b"authorized lifecycle intent\n")
    assert trial.cli("apply", "--plan-sha256", key) == REFUSED
    assert "app-release-restored" in capsys.readouterr().err
    assert trial.selected() == BEFORE and intent.is_file()
    assert not trial.pending.exists()


def test_selection_is_rechecked_inside_reservation_lock(
    trial: Trial,
    capsys: pytest.CaptureFixture[str],
) -> None:
    plan = trial.plan_result(capsys)
    held_lock = trial.release.held_lock

    @contextmanager
    def change_before_shared_lock(path: Path, *, mode: int = fcntl.LOCK_EX) -> Iterator[int]:
        if path == trial.release.SELECTION and mode == fcntl.LOCK_SH:
            trial.selector.unlink()
            trial.selector.symlink_to(trial.install / trial.after)
        with held_lock(path, mode=mode) as fd:
            yield fd

    trial.monkeypatch.setattr(trial.release, "held_lock", change_before_shared_lock)
    assert trial.cli("apply", "--plan-sha256", plan["planSha256"]) == REFUSED
    assert "release-source-changed-before-reservation" in capsys.readouterr().err
    assert trial.selected() == trial.after
    assert not trial.pending.exists()
    assert not trial.paused.exists()


def test_enrolled_launcher_holds_configuration_interlock(trial: Trial) -> None:
    """Exercise the fixed launcher branch used by the native owner command."""
    native = runpy.run_path(str(FILES / "m3-12-successor-action"))["main"]
    environment = native.__globals__
    previous_path = os.path.lexists
    trial.monkeypatch.setattr(
        os.path,
        "lexists",
        lambda path: (
            str(path) not in {"/.dockerenv"}
            and (str(path) == "/var/lib/lowerduckpond/app-release/enabled" or previous_path(path))
        ),
    )
    trial.monkeypatch.setattr(os, "geteuid", lambda: 0)
    trial.monkeypatch.setattr(sys, "argv", ["m3-12-successor-action", "owner"])
    trial.monkeypatch.setattr(sys, "path", list(sys.path))
    trial.monkeypatch.setitem(sys.modules, "host_app_release", trial.release)
    trial.monkeypatch.setitem(environment, "INSTALL", trial.install)
    trial.monkeypatch.setitem(environment, "VERIFIER", str(trial.lib / "verifier"))
    trial.monkeypatch.setitem(
        environment,
        "open_protected_directory",
        lambda _: os.open(trial.root, os.O_RDONLY | os.O_DIRECTORY),
    )
    trial.monkeypatch.setitem(
        environment,
        "read_protected",
        lambda *_: json.dumps({"hostAgentSha256": BEFORE}).encode(),
    )
    trial.monkeypatch.setitem(
        environment,
        "subprocess",
        SimpleNamespace(run=lambda *_, **__: SimpleNamespace(returncode=0), DEVNULL=-3),
    )

    def inside_native_owner() -> int:
        with pytest.raises(BlockingIOError), trial.held_lock(trial.root / "controller.lock"):
            pytest.fail("native owner did not hold the release configuration lock")
        return 0

    trial.monkeypatch.setitem(environment, "load_verified_action", lambda _: inside_native_owner)
    assert native() == 0
    trial.pending.write_bytes(b"{}\n")
    assert native() == REFUSED


def test_candidate_health_failure_recovers_prior_without_reapplying(
    trial: Trial,
    capsys: pytest.CaptureFixture[str],
) -> None:
    plan = trial.plan_result(capsys)

    def fail_candidate_health(argv: tuple[str, ...]) -> None:
        if Path(argv[0]).name == "curl" and trial.selected() == trial.after:
            raise trial.release.ReleaseError("candidate-https-failed")

    trial.before_command = fail_candidate_health
    args = ("apply", "--plan-sha256", plan["planSha256"])
    assert trial.cli(*args) == REFUSED
    assert "candidate-https-failed" in capsys.readouterr().err
    assert trial.selected() == BEFORE
    assert trial.cli(*args) == 0
    assert json.loads(capsys.readouterr().out)["outcome"] == "restored"
    assert trial.selected() == BEFORE
    assert not trial.pending.exists()


def test_apply_receipt_and_rollback_preserve_current_tenant_effects(
    trial: Trial,
    capsys: pytest.CaptureFixture[str],
) -> None:
    plan = trial.plan_result(capsys)
    args = ("apply", "--plan-sha256", plan["planSha256"])
    assert trial.cli(*args) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["outcome"] == "committed" and first["current"] == trial.after
    assert trial.triggers == {BACKUP: "active", ARCHIVE: "inactive"}
    assert ("start", BACKUP, "resuming") in trial.effects
    assert not any(event[:2] == ("start", ARCHIVE) for event in trial.effects)
    effects = trial.effects.copy()
    assert trial.cli(*args) == 0
    assert json.loads(capsys.readouterr().out) == first
    assert trial.effects == effects
    committed = trial.state / "committed-deploy.json"
    committed.write_bytes(b"durable B result and audit evidence\n")
    trial.generation.write_bytes(b"B deployed and renamed generation\n")
    assert trial.cli("rollback", "--expect-current", trial.after) == 0
    assert json.loads(capsys.readouterr().out)["current"] == BEFORE
    assert committed.read_bytes() == b"durable B result and audit evidence\n"
    assert trial.generation.read_bytes() == b"B deployed and renamed generation\n"
    assert not any(event[0] == "restart" for event in trial.effects)


def test_recover_reverts_an_uncommitted_selection(
    trial: Trial,
    capsys: pytest.CaptureFixture[str],
) -> None:
    plan = trial.plan_result(capsys)

    def lose_controller(argv: tuple[str, ...]) -> None:
        if Path(argv[0]).name == "bootstrap-caddy-generation" and trial.selected() == trial.after:
            raise Interruption

    trial.before_command = lose_controller
    with pytest.raises(Interruption):
        trial.cli("apply", "--plan-sha256", plan["planSha256"])
    assert trial.release.record("pending.json")["phase"] == "uncommitted"
    assert trial.selected() == trial.after and trial.closed.exists() and trial.paused.exists()
    trial.before_command = None
    args = ("recover", "--transaction", plan["transaction"])
    assert trial.cli(*args) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["outcome"] == "restored" and first["current"] == BEFORE
    assert trial.triggers == {BACKUP: "active", ARCHIVE: "inactive"}
    assert not (trial.pending.exists() or trial.closed.exists() or trial.paused.exists())
    effects = trial.effects.copy()
    assert trial.cli(*args) == 0
    assert json.loads(capsys.readouterr().out) == first
    assert trial.effects == effects


@pytest.mark.parametrize("phase", ["committed", "resuming"])
def test_recovery_finishes_a_committed_release_without_selecting_twice(
    trial: Trial,
    capsys: pytest.CaptureFixture[str],
    phase: str,
) -> None:
    plan = trial.plan_result(capsys)

    save = trial.release.save
    remove = trial.release.remove

    def lose_after_commit(name: str, pending: dict) -> None:
        save(name, pending)
        if name == "pending.json" and pending["phase"] == "committed":
            raise Interruption

    def lose_after_opening_writers(path: Path) -> None:
        remove(path)
        if path == trial.paused:
            raise Interruption

    if phase == "committed":
        trial.monkeypatch.setattr(trial.release, "save", lose_after_commit)
    else:
        trial.monkeypatch.setattr(trial.release, "remove", lose_after_opening_writers)
    args = ("apply", "--plan-sha256", plan["planSha256"])
    with pytest.raises(Interruption):
        trial.cli(*args)
    pending = trial.release.record("pending.json")
    assert pending["phase"] == phase
    assert trial.selected() == trial.after and trial.closed.exists()
    assert trial.paused.exists() == (phase == "committed")
    if phase == "resuming":
        # Work that became runnable after clearing the paused marker can commit even
        # if the controller has yet to write the final result and reopen intake.
        trial.generation.write_bytes(b"generation committed after writer resume\n")
    generation = trial.generation.read_bytes()
    trial.monkeypatch.setattr(trial.release, "save", save)
    trial.monkeypatch.setattr(trial.release, "remove", remove)
    assert trial.cli("recover", "--transaction", plan["transaction"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["outcome"] == "committed" and receipt["current"] == trial.after
    assert trial.triggers == {BACKUP: "active", ARCHIVE: "inactive"}
    assert trial.cli(*args) == 0
    assert json.loads(capsys.readouterr().out) == receipt
    assert not (trial.pending.exists() or trial.closed.exists() or trial.paused.exists())
    assert trial.generation.read_bytes() == generation
    assert [event for event in trial.effects if event[0] == "select"] == [("select", trial.after)]
