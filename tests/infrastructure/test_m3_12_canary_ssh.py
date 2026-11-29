"""Exercise the fixed pinned production observation without opening a remote session."""

import base64
import socket
from hashlib import sha256
from pathlib import Path

import pytest

from scripts import m3_12_canary_ssh as ssh
from scripts.m3_12_contracts import CANARY_DROPLET, ValidationError, encode, instant
from scripts.m3_12_droplet_observe import ED25519_WIRE_HEADER, FORMAT
from scripts.m3_12_droplet_ssh import PROBE, REMOTE_PROBE

from .test_m3_12_contracts import proof


@pytest.mark.parametrize("fault", ["none", "pin", "other-guest"])
def test_production_ssh_uses_only_the_pinned_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    tmp_path.chmod(0o700)
    key = ED25519_WIRE_HEADER + b"P" * 32
    digest = sha256(key).hexdigest()
    pin = tmp_path / "known_hosts"
    pin.write_bytes(b"lowerduckpond.net ssh-ed25519 " + base64.b64encode(key) + b"\n")
    pin.chmod(0o600)
    identity = tmp_path / "identity"
    identity.write_text("fixture")
    identity.chmod(0o600)
    signer_path = tmp_path / "signer"
    observed = {
        "format": FORMAT,
        "metadata": {
            "dropletId": CANARY_DROPLET if fault != "other-guest" else 1,
            "ipv4": "192.0.2.3",
        },
        "hostIdentity": {
            "hostKeySha256": digest,
            "machineSha256": proof("machine"),
            "systemUuidSha256": proof("uuid"),
        },
        "bootSha256": proof("boot"),
        "state": {
            "artifactSha256": proof("artifact"),
            "launchPresent": False,
            "publication": "dark",
        },
    }

    def run(argv: list[str], **kwargs: object) -> bytes:
        assert fault != "pin"
        assert argv[-3:] == ["--", f"ldp-admin@{ssh.ADDRESS}", REMOTE_PROBE]
        assert "-F" in argv and "StrictHostKeyChecking=yes" in argv and "ForwardAgent=no" in argv
        assert f"IdentityAgent={signer_path}" in argv
        assert kwargs["stdin"] == PROBE.read_bytes()
        return encode(observed)

    monkeypatch.setattr(ssh, "bounded_command", run)
    with socket.socket(socket.AF_UNIX) as signer:
        signer.bind(str(signer_path))
        signer_path.chmod(0o600)
        target = ssh.ProductionSSH(
            pin, identity, signer_path, digest if fault != "pin" else proof("other")
        )
        if fault == "none":
            when, result = target.read()
            assert instant(when).tzinfo is not None and result == observed
        else:
            with pytest.raises(ValidationError, match="canary-ssh-"):
                target.read()
