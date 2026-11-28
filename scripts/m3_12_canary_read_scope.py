"""Collect only the immutable identity of the approved canary target; no launch authority."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from scripts.check_cloudflare_networks import (
    COMMIT_PATTERN,
    DEFAULT_REPOSITORY,
    DEFAULT_SNAPSHOT,
    GIT_EXECUTABLE,
    compare_snapshot,
    load_snapshot,
)
from scripts.m3_12_canary_inventory import ProductionScope, ReviewedFirewall, collect_verified_scope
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
    ssh: ProductionSSH,
    tofu: Path,
    team: str,
    environment: Mapping[str, str],
    *,
    reviewed_firewall: ReviewedFirewall | None = None,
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
        reviewed_firewall=reviewed_firewall,
    )


def require_reviewed_snapshot(snapshot: Path, reviewed_ref: str) -> None:
    require(COMMIT_PATTERN.fullmatch(reviewed_ref) is not None, "canary-scope-review-ref-invalid")
    relative = snapshot.resolve().relative_to(DEFAULT_REPOSITORY.resolve()).as_posix()
    checked = subprocess.run(  # noqa: S603 - fixed Git command and validated exact object ID.
        [GIT_EXECUTABLE, "-C", str(DEFAULT_REPOSITORY), "show", f"{reviewed_ref}:{relative}"],
        capture_output=True,
        check=False,
    )
    require(
        checked.returncode == 0 and checked.stdout == snapshot.read_bytes(),
        "canary-scope-cloudflare-snapshot-not-reviewed",
    )


def reviewed_firewall_policy(
    admin: list[str], *, reviewed_ref: str, snapshot: Path = DEFAULT_SNAPSHOT
) -> ReviewedFirewall:
    require_reviewed_snapshot(snapshot, reviewed_ref)
    cloudflare = load_snapshot(snapshot)
    compare_snapshot(snapshot, reviewed_ref=reviewed_ref)
    require(load_snapshot(snapshot) == cloudflare, "canary-scope-cloudflare-snapshot-changed")
    require_reviewed_snapshot(snapshot, reviewed_ref)
    return ReviewedFirewall(
        tuple(admin),
        tuple(
            sorted(
                cloudflare.active_ipv4
                | cloudflare.active_ipv6
                | cloudflare.retiring_ipv4
                | cloudflare.retiring_ipv6
            )
        ),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--team", required=True)
    parser.add_argument("--tofu", type=Path, required=True)
    parser.add_argument("--known-hosts", type=Path, required=True)
    parser.add_argument("--host-key-sha256", required=True)
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument(
        "--reviewed-admin-cidr",
        action="append",
        help="Expected production SSH CIDR from the independently reviewed deployment inputs",
    )
    parser.add_argument(
        "--reviewed-ref", help="Exact reviewed main revision for the Cloudflare snapshot"
    )
    args = parser.parse_args(argv)
    if bool(args.reviewed_admin_cidr) != bool(args.reviewed_ref):
        parser.error("provide both --reviewed-admin-cidr and --reviewed-ref, or neither")
    try:
        transport = ProductionSSH(
            args.known_hosts, args.identity, args.signer, args.host_key_sha256
        )
        policy = (
            reviewed_firewall_policy(args.reviewed_admin_cidr, reviewed_ref=args.reviewed_ref)
            if args.reviewed_admin_cidr
            else None
        )
        result = read_scope(transport, args.tofu, args.team, os.environ, reviewed_firewall=policy)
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
