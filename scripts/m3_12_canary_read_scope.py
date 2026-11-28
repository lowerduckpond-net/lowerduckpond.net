"""Collect only the immutable identity of the approved canary target; no launch authority."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from scripts.m3_12_canary_inventory import ProductionScope, collect_verified_scope
from scripts.m3_12_canary_ssh import ADDRESS, ProductionSSH
from scripts.m3_12_canary_state import BUCKET, CREDENTIAL_ENV, REGION, read_state
from scripts.m3_12_contracts import ValidationError, encode, require

if TYPE_CHECKING:
    from collections.abc import Mapping

    from scripts.m3_12_contracts import Document

PROJECT = "2d1c1a69-d3dd-4eca-bb3f-cea6a9d7f158"
STATE_LINEAGE = "d1d1dd79-2e77-8451-68dc-5b4a8721b488"
PREDECESSOR_ARTIFACT = "0ab87568af4fdc031b1e1c7861a61b3953de3297003dab15740088de892f4f60"
BACKUP = "lowerduckpond-net-production-backups-791b4b7e"
ARCHIVE = "lowerduckpond-net-production-tenant-archives-4f3e6b91"


def require_reader_inputs(environment: Mapping[str, str]) -> None:
    require(
        bool(environment.get("DIGITALOCEAN_TOKEN", "").strip()),
        "canary-scope-provider-reader-input-missing",
    )
    require(
        environment.get("OPENTOFU_STATE_BUCKET") == BUCKET
        and environment.get("SPACES_REGION") == REGION
        and all(environment.get(key) for key in CREDENTIAL_ENV.values()),
        "canary-scope-state-reader-input-missing",
    )


def read_scope(
    ssh: ProductionSSH, tofu: Path, team: str, environment: Mapping[str, str]
) -> Document:
    require_reader_inputs(environment)
    token = environment["DIGITALOCEAN_TOKEN"]
    target = ProductionScope(
        PROJECT,
        ADDRESS,
        team,
        ssh.expected_pin,
        {"name": BACKUP, "region": "nyc3"},
        {"name": ARCHIVE, "region": "nyc3"},
    )

    def dark_guest() -> tuple[str, Document]:
        when, guest = ssh.read()
        require(
            guest["state"]
            == {
                "artifactSha256": PREDECESSOR_ARTIFACT,
                "launchPresent": False,
                "publication": "dark",
            },
            "canary-scope-predecessor-not-dark",
        )
        return when, guest

    return collect_verified_scope(
        token,
        target,
        read_state=lambda: read_state(tofu, environment, lineage=STATE_LINEAGE),
        observe_pinned_guest=dark_guest,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--team", required=True)
    parser.add_argument("--tofu", type=Path, required=True)
    parser.add_argument("--known-hosts", type=Path, required=True)
    parser.add_argument("--host-key-sha256", required=True)
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        transport = ProductionSSH(
            args.known_hosts, args.identity, args.signer, args.host_key_sha256
        )
        result = read_scope(transport, args.tofu, args.team, os.environ)
    except ValidationError as error:
        code = str(error)
        safe = (
            code
            if code
            in {
                "canary-scope-provider-reader-input-missing",
                "canary-scope-state-reader-input-missing",
                "canary-scope-predecessor-not-dark",
            }
            else "canary-scope-validation-refused"
        )
        print(safe, file=sys.stderr)
        return 2
    except OSError, ValueError, RuntimeError, TypeError, KeyError, IndexError:
        # No provider errors, credential values or decrypted state on either stream.
        print("Production canary scope observation refused; no state was changed.", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(encode(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
