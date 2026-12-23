set shell := ["bash", "-euo", "pipefail", "-c"]

# List the available project commands.
default:
    @just --list

# Install locked dependencies and local Git hooks.
setup: _sync
    uv run pre-commit install --install-hooks

# Synchronize every workspace package from the committed lockfile.
[private]
_sync:
    uv sync --all-packages --all-groups --frozen

# Apply repository formatters.
format: _sync
    uv run ruff format .
    uv run ruff check --fix .
    tofu fmt -recursive infra/opentofu


# Check the locked workspace, focused component tests, hooks, and workflows.
check: check-compatibility check-pre-commit check-actions

check-compatibility: _sync
    uv lock --check
    uv run --no-sync pytest -q packages/static-contracts/tests packages/static-domain/tests services/control-plane/tests services/provisioner/tests tools/static-operator/tests packages/static-host-agent/tests/test_backup_descriptor.py packages/static-host-agent/tests/test_host_restore_inputs.py packages/static-host-agent/tests/test_caddy_routes.py tests/infrastructure/test_check_cloudflare_networks.py

# Check repository file hygiene and smoke-test the pinned hooks.
check-pre-commit: _sync
    git ls-files --cached --others --exclude-standard -z | xargs -0 uv run --no-sync pre-commit run --show-diff-on-failure --files

# Run component regressions without external storage.
check-python: check-python-static
    uv run --no-sync pytest -m 'not minio'

check-python-static: _sync
    uv run --no-sync ruff format --check .
    uv run --no-sync ruff check .
    uv run --no-sync mypy

# Initialize provider schemas and validate locally, with no state backend.
check-opentofu:
    #!/usr/bin/env bash
    set -euo pipefail
    tofu fmt -check -recursive infra/opentofu
    validation_dir="$(mktemp -d)"
    trap 'find "$validation_dir" -depth -delete' EXIT
    export TF_VAR_state_encryption_passphrase=ci-only-example-passphrase-0000000000
    for root in infra/opentofu/bootstrap-state infra/opentofu/environments/*; do
        export TF_DATA_DIR="$validation_dir/${root##*/}"
        tofu -chdir="$root" init -backend=false -input=false -lockfile=readonly -no-color
        tofu -chdir="$root" validate -no-color
    done

# Compare the reviewed Cloudflare snapshot with the published ranges.
check-cloudflare-networks: _sync
    uv run python scripts/check_cloudflare_networks.py

# Submit a static publication operation from a trusted workstation.
static-operator *arguments: _sync
    uv run ldp-static-operator {{ arguments }}

# Run or inspect an owned M3.12 local recovery diagnostic.
[positional-arguments]
m3-12 action *arguments:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "$1" != run && -x .venv/bin/python ]]; then
        exec .venv/bin/python -B -m scripts.m3_12_diagnostics "$@"
    fi
    exec python3 -B -m scripts.m3_12_diagnostics "$@"

# Retire an owned, inactive local diagnostic fixture.
retire-archive-fixture directory: _sync
    uv run python -m scripts.qualification_retirement {{quote(directory)}}

# Read only the production dark-host starting conditions.
preflight-m3-dark-host-production: _sync
    scripts/preflight-m3-dark-host-production

# Read only the production operator and dark-host state.
preflight-m3-6-production: _sync
    scripts/preflight-m3-6-production

# Read only the accepted M3.10 production starting conditions.
preflight-m3-10-production: _sync
    scripts/preflight-m3-10-production

# Read only the accepted M3.11 production starting conditions.
preflight-m3-11-production: _sync
    scripts/preflight-m3-11-production

# Read only the production public-edge starting conditions.
preflight-m3-7-production: _sync
    scripts/preflight-m3-7-production

# Verify the production reserved namespace.
check-m3-7-production-reserved-namespace: _sync
    uv run python scripts/check_m3_7_reserved_namespace.py

# Run the authorized production convergence.
configure-production: _sync
    scripts/configure-production

# Load the isolated production environment.
production-shell *arguments:
    scripts/production-environment-shell {{ arguments }}

# Validate GitHub Actions workflow syntax and expressions.
check-actions:
    actionlint

# Scan Git history and working files for credentials.
check-secrets:
    gitleaks git --redact --no-banner --verbose .
    gitleaks dir --redact --no-banner --verbose .
