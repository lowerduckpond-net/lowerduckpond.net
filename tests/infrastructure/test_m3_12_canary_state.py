"""Verify only the nominated encrypted state can be read."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from scripts import m3_12_canary_state as state
from scripts.m3_12_contracts import ValidationError


@pytest.mark.parametrize("fault", ["none", "wrong-bucket", "missing-input", "init", "pull"])
def test_state_runs_only_fixed_private_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    tofu = tmp_path / "tofu"
    tofu.touch()
    env = {
        "OPENTOFU_STATE_BUCKET": "wrong" if fault == "wrong-bucket" else state.BUCKET,
        "SPACES_REGION": state.REGION,
        "AWS_SESSION_TOKEN": "must-not-propagate",
        "AWS_ENDPOINT_URL": "https://elsewhere.invalid",
        "TF_CLI_ARGS_state": "must-not-propagate",
        **{key: f"fixture-{i}" for i, key in enumerate(state.CREDENTIAL_ENV.values())},
    }
    if fault == "missing-input":
        del env["OPENTOFU_ENCRYPTION_PASSPHRASE"]
    calls: list[str] = []
    dirs: list[Path] = []

    def run(
        argv: list[str], *, env: dict[str, str], **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        assert argv[0] == str(tofu)
        work = Path(argv[1].removeprefix("-chdir="))
        dirs.append(work)
        assert "enforced = true" in (work / "read.tf").read_text()
        assert not {"AWS_SESSION_TOKEN", "AWS_ENDPOINT_URL", "TF_CLI_ARGS_state"}.intersection(env)
        assert kwargs["stderr"] == subprocess.DEVNULL
        assert env["TF_DATA_DIR"] == str(work / "data")
        calls.append(argv[2])
        if argv[2] == "init":
            assert tuple(argv[2:]) == state.INIT
            assert kwargs["stdout"] == subprocess.DEVNULL
        else:
            assert argv[2:] == ["state", "pull"]
            assert kwargs["stdout"] == subprocess.PIPE
        return subprocess.CompletedProcess(
            argv,
            int(
                (fault == "init" and argv[2] == "init") or (fault == "pull" and argv[2] == "state")
            ),
            stdout=b"fixture-state",
        )

    def project(raw: bytes, *, expected_lineage: str) -> dict[str, object]:
        assert raw == b"fixture-state" and expected_lineage == "fixture-lineage"
        return {"sanitized": True}

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(state, "project_production_state", project)
    if fault == "none":
        assert state.read_state(tofu, env, lineage="fixture-lineage") == {"sanitized": True}
    else:
        with pytest.raises(ValidationError, match="canary-state-reader-"):
            state.read_state(tofu, env, lineage="fixture-lineage")
    expected = {
        "none": ["init", "state"],
        "wrong-bucket": [],
        "missing-input": [],
        "init": ["init"],
        "pull": ["init", "state"],
    }
    assert calls == expected[fault]
    assert all(not path.exists() for path in dirs)
