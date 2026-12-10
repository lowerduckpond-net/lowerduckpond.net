from __future__ import annotations

import fcntl
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from lowerduckpond_static_contracts import canonical_json_bytes
from lowerduckpond_static_host_agent import RequestDecodeError, SubprocessRequestDecoder

_ROOT = Path(__file__).parents[3]
_FIXTURE_ROOT = _ROOT / "tests/static-publication/fixtures/accepted"


def _helper(tmp_path: Path, body: str) -> Path:
    executable = tmp_path / "decoder"
    executable.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    executable.chmod(0o700)
    return executable


def test_subprocess_decoder_returns_only_canonical_request(tmp_path: Path) -> None:
    helper = _helper(
        tmp_path,
        "from lowerduckpond_static_host_agent import decoder_main; "
        "raise SystemExit(decoder_main())",
    )
    request = json.loads((_FIXTURE_ROOT / "operation-request.json").read_text(encoding="utf-8"))
    raw = json.dumps(request, indent=2).encode()

    canonical, decoded = SubprocessRequestDecoder(helper).decode(raw)

    assert canonical == canonical_json_bytes(request)
    assert decoded == request


@pytest.mark.parametrize(
    "raw",
    [
        b'{"apiVersion":"hosting.lowerduckpond.net/v1alpha1","kind":"OperationRequest",'
        b'"operation":"create","correlationId":"0198d17f-6f4a-7000-8000-000000000001",'
        b'"slug":"duck-repair","slug":"other","quotas":{"storageMiB":100,"entries":5000}}',
        (_FIXTURE_ROOT / "site.json").read_bytes(),
    ],
)
def test_subprocess_decoder_rejects_duplicate_keys_and_standalone_manifest(
    raw: bytes,
    tmp_path: Path,
) -> None:
    helper = _helper(
        tmp_path,
        "from lowerduckpond_static_host_agent import decoder_main; "
        "raise SystemExit(decoder_main())",
    )

    with pytest.raises(RequestDecodeError, match="request_invalid"):
        SubprocessRequestDecoder(helper).decode(raw)


def test_subprocess_decoder_rejects_unbounded_or_noncanonical_helper_output(
    tmp_path: Path,
) -> None:
    helper = _helper(tmp_path, 'import os; os.write(1, b"x" * 20000)')

    with pytest.raises(RequestDecodeError, match="request_decoder_failed"):
        SubprocessRequestDecoder(helper).decode(b"{}")


def test_subprocess_decoder_receives_no_ambient_environment(tmp_path: Path) -> None:
    helper = _helper(
        tmp_path,
        "import os; from lowerduckpond_static_host_agent import decoder_main; "
        "raise SystemExit(77 if 'M3_DECODER_SENTINEL' in os.environ else decoder_main())",
    )
    raw = (_FIXTURE_ROOT / "operation-request.json").read_bytes()
    os.environ["M3_DECODER_SENTINEL"] = "ambient-value"
    try:
        canonical, _ = SubprocessRequestDecoder(helper).decode(raw)
    finally:
        del os.environ["M3_DECODER_SENTINEL"]

    assert canonical == canonical_json_bytes(json.loads(raw))


def test_installed_launcher_decodes_under_selection_lock_and_cpu_limit(tmp_path: Path) -> None:
    site = tmp_path / "release" / "site-packages"
    package = site / "lowerduckpond_static_host_agent"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(
        'raise RuntimeError("full host-agent import in decoder child")\n', encoding="utf-8"
    )
    shutil.copyfile(
        _ROOT / "packages/static-host-agent/src/lowerduckpond_static_host_agent/request_decoder.py",
        package / "request_decoder.py",
    )
    current = tmp_path / "current"
    current.symlink_to(site.parent, target_is_directory=True)
    selection_lock = tmp_path / "selection.lock"
    selection_lock.touch(mode=0o600)
    launcher = (
        _ROOT / "config/ansible/roles/static_operator/files/static-request-decoder"
    ).read_text(encoding="utf-8")
    # Bind the production launcher to a temporary, test-user-owned release.
    executable = tmp_path / "static-request-decoder"
    executable.write_text(
        launcher.replace("/usr/bin/python3", sys.executable)
        .replace(
            "/opt/lowerduckpond/static-host-agent/current/site-packages", str(current / site.name)
        )
        .replace("/opt/lowerduckpond/static-host-agent/selection.lock", str(selection_lock))
        .replace("metadata.st_uid != 0", "metadata.st_uid != os.geteuid()")
        .replace("metadata.st_gid != 0", "metadata.st_gid != os.getegid()"),
        encoding="utf-8",
    )
    executable.chmod(0o700)

    raw = (_FIXTURE_ROOT / "operation-request.json").read_bytes()
    with subprocess.Popen(  # noqa: S603 - local test launcher under a temporary release
        [str(executable)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={},
    ) as process:
        try:
            limits = Path(f"/proc/{process.pid}/limits")
            deadline = time.monotonic() + 10
            while not any(
                line.split() == ["Max", "cpu", "time", "5", "5", "seconds"]
                for line in limits.read_text(encoding="ascii").splitlines()
            ):
                assert process.poll() is None and time.monotonic() < deadline
                time.sleep(0.01)
            with selection_lock.open("rb") as lock, pytest.raises(BlockingIOError):
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            stdout, stderr = process.communicate(input=raw, timeout=15)
        finally:
            if process.poll() is None:
                process.kill()
    assert process.returncode == 0
    assert stdout == canonical_json_bytes(json.loads(raw))
    assert stderr == b""

    invalid = subprocess.run(  # noqa: S603 - same fixed local test launcher
        [str(executable)],
        input=b'{"invalid":"do-not-echo"}',
        capture_output=True,
        timeout=15,
        env={},
        check=False,
    )
    assert (invalid.returncode, invalid.stdout, invalid.stderr) == (65, b"", b"request_invalid\n")
