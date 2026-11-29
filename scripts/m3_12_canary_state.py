"""Read the existing encrypted production state without applying or retaining it."""

from __future__ import annotations

import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

from scripts.m3_12_canary_inventory import PRODUCTION_BACKEND, project_production_state
from scripts.m3_12_contracts import require

if TYPE_CHECKING:
    from collections.abc import Mapping

    from scripts.m3_12_contracts import Document


CONFIG = """variable "state_encryption_passphrase" {
  type      = string
  sensitive = true
}
terraform {
  required_version = "= 1.12.6"
  backend "s3" {}
  encryption {
    key_provider "pbkdf2" "state_and_plan" {
      passphrase = var.state_encryption_passphrase
    }
    method "aes_gcm" "state_and_plan" {
      keys = key_provider.pbkdf2.state_and_plan
    }
    state {
      method   = method.aes_gcm.state_and_plan
      enforced = true
    }
  }
}
"""
CREDENTIAL_ENV = {
    "AWS_ACCESS_KEY_ID": "OPENTOFU_STATE_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY": "OPENTOFU_STATE_SECRET_ACCESS_KEY",
    "TF_VAR_state_encryption_passphrase": "OPENTOFU_ENCRYPTION_PASSPHRASE",
}
BUCKET, KEY = PRODUCTION_BACKEND.split("/", 1)
REGION = "nyc3"
INIT = (
    "init",
    "-input=false",
    "-reconfigure",
    "-no-color",
    f"-backend-config=bucket={BUCKET}",
    f"-backend-config=key={KEY}",
    "-backend-config=region=us-east-1",
    f'-backend-config=endpoints={{s3="https://{REGION}.digitaloceanspaces.com"}}',
    "-backend-config=skip_credentials_validation=true",
    "-backend-config=skip_requesting_account_id=true",
    "-backend-config=skip_metadata_api_check=true",
    "-backend-config=skip_region_validation=true",
    "-backend-config=skip_s3_checksum=true",
    "-backend-config=use_lockfile=false",
)


def read_state(tofu: Path, environment: Mapping[str, str], *, lineage: str) -> Document:
    """Use the approved reader's exact backend and emit only its safe projection."""
    require(
        tofu.is_absolute() and tofu.resolve(strict=True) == tofu and tofu.is_file(),
        "canary-state-reader-invalid",
    )
    require(
        environment.get("OPENTOFU_STATE_BUCKET") == BUCKET
        and environment.get("SPACES_REGION") == REGION
        and all(environment.get(key) for key in CREDENTIAL_ENV.values()),
        "canary-state-reader-input-missing",
    )
    with TemporaryDirectory(prefix="ldp-canary-state-") as temporary:
        work = Path(temporary)
        (work / "read.tf").write_text(CONFIG, encoding="utf-8")
        isolated = {
            **{name: environment[key] for name, key in CREDENTIAL_ENV.items()},
            "AWS_CONFIG_FILE": "/dev/null",
            "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
            "AWS_EC2_METADATA_DISABLED": "true",
            "TF_CLI_CONFIG_FILE": "/dev/null",
            "TF_DATA_DIR": str(work / "data"),
            "TF_IN_AUTOMATION": "1",
            "HOME": temporary,
            "PATH": "/usr/bin:/bin",
        }
        prefix = [str(tofu), f"-chdir={work}"]
        initialized = subprocess.run(  # noqa: S603 - trusted reader and fixed read-only arguments
            [*prefix, *INIT],
            env=isolated,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        require(initialized.returncode == 0, "canary-state-reader-init-failed")
        pulled = subprocess.run(  # noqa: S603 - fixed state pull; raw output stays private
            [*prefix, "state", "pull"],
            env=isolated,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        require(pulled.returncode == 0, "canary-state-reader-pull-failed")
        return project_production_state(pulled.stdout, expected_lineage=lineage)
