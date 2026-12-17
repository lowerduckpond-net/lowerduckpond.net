"""Build and check the reviewed offline installer for disposable Source."""

from __future__ import annotations

import argparse
import io
import os
import subprocess
import tomllib
import zipfile
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from scripts.m3_12_contracts import require
from scripts.m3_12_source_local import MAX_BUNDLE, check_members

ROOT = Path(__file__).resolve().parents[1]
MAX_CA_BYTES = 65536
# Only ansible-core and its Linux runtime dependency closure. The site uses builtins.
RUNTIME = {
    "ansible-core",
    "cffi",
    "cryptography",
    "jinja2",
    "markupsafe",
    "packaging",
    "pycparser",
    "pyyaml",
    "resolvelib",
}
SOURCES = (
    "uv.lock",
    "platform/versions.yml",
    "platform/cloudflare-networks.json",
    "config/ansible/ansible.cfg",
    "config/ansible/playbooks/site.yml",
    "config/ansible/tasks",
    "config/ansible/roles",
    "config/ansible/plugins/callback/ldp_m3_11_receipt.py",
    "config/ansible/plugins/callback/ldp_m3_12_source.py",
    "config/ansible/plugins/connection/ldp_m3_12_local.py",
)


def _sources(artifact: Path, ca: list[Path]) -> dict[str, Path]:
    names = (
        subprocess.check_output(  # noqa: S603 - fixed tracked paths only
            ["/usr/bin/git", "ls-files", "-z", "--", *SOURCES], cwd=ROOT
        )
        .decode()
        .split("\0")
    )
    files = {name: ROOT / name for name in names if name}
    require(
        "config/ansible/plugins/connection/ldp_m3_12_local.py" in files,
        "source-installer-plugin-missing",
    )
    require(len(ca) in (1, 2), "source-installer-ca-count")
    files["candidate.tar"] = artifact
    files.update({f"origin-{i}.pem": path for i, path in enumerate(ca)})
    require(
        all(p.resolve(strict=True) == p and p.is_file() for p in files.values()),
        "source-installer-unsafe-input",
    )
    # A trust file with appended private material must never enter the bundle.
    for path in ca:
        require(0 < path.stat().st_size <= MAX_CA_BYTES, "source-installer-invalid-ca")
        pem = path.read_bytes().replace(b"\r\n", b"\n")
        certificate = x509.load_pem_x509_certificate(pem)
        require(
            certificate.public_bytes(Encoding.PEM).strip() == pem.strip(),
            "source-installer-invalid-ca",
        )
    return files


def _runtime(directory: Path) -> Path:
    packages = tomllib.loads((ROOT / "uv.lock").read_text())["package"]
    pins = {
        p["name"]: p["version"] + "".join(" --hash=" + w["hash"] for w in p["wheels"])
        for p in packages
        if p["name"] in RUNTIME
    }
    require(set(pins) == RUNTIME, "source-installer-lock-incomplete")
    lock = directory / "requirements.txt"
    lock.write_text("".join(f"{name}=={pin}\n" for name, pin in pins.items()))
    target = directory / "lib"
    subprocess.run(  # noqa: S603 - same locked Linux wheel target as build-static-host-agent
        [  # noqa: S607 - same uv as build-static-host-agent
            "uv",
            "pip",
            "install",
            "--quiet",
            "--target",
            str(target),
            "--requirements",
            str(lock),
            "--require-hashes",
            "--no-deps",
            "--only-binary",
            ":all:",
            "--link-mode",
            "copy",
            "--python",
            "/usr/bin/python3",
            "--python-version",
            "3.14",
            "--python-platform",
            "x86_64-manylinux_2_39",
        ],
        check=True,
    )
    return target


def build(output: Path, artifact: Path, ca: list[Path]) -> None:
    files = _sources(artifact, ca)
    with TemporaryDirectory() as work:
        runtime = _runtime(Path(work))
        for path in runtime.rglob("*"):
            relative = path.relative_to(runtime)
            if path.is_file() and relative.parts[0] != "bin" and path.name != "uv_cache.json":
                files[f"lib/{relative}"] = path
        with zipfile.ZipFile(output, "x") as archive:
            for name, path in sorted(files.items()):
                archive.writestr(zipfile.ZipInfo(name), path.read_bytes(), zipfile.ZIP_DEFLATED)
            check_members(archive)
    require(output.stat().st_size <= MAX_BUNDLE, "source-installer-too-large")


def reviewed(path: Path, expected: str, artifact: Path, ca: list[Path]) -> bytes:
    require(path.resolve(strict=True) == path and path.is_file(), "source-installer-unsafe-input")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BUNDLE + 1)
    require(
        len(raw) <= MAX_BUNDLE and sha256(raw).hexdigest() == expected,
        "source-installer-digest-changed",
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        check_members(archive)
        files = _sources(artifact, ca)
        require(
            {n for n in archive.namelist() if not n.startswith("lib/")} == set(files)
            and all(archive.read(n) == p.read_bytes() for n, p in files.items()),
            "source-installer-inputs-changed",
        )
    return raw


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", required=True, type=Path)
    parser.add_argument("--ca", action="append", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    build(args.output, args.artifact, args.ca)
    print(sha256(args.output.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
