# Contributing

Lower Duck Pond Hosting welcomes infrastructure, application, documentation,
testing, security, and operations contributions.

## Planning and documentation

Use the [LDP project in Linear](https://linear.app/treyturner/project/ldp-d761989bb710)
for proposals, milestones, dependencies, blockers and progress. Search for an
existing issue before creating one. Link the relevant PR and record acceptance
there. Keep secrets, raw logs and private operational details out of issues.

Keep accepted decisions, requirements, protocols, runbooks and version-specific
release evidence in Git. Some historical plans are inputs to preserved recovery code.
Check callers and anchors before changing them. See the
[roadmap index](docs/roadmap.md) for historical sources.

## Development workflow

Prerequisites are Git and [mise](https://mise.jdx.dev/) 2026.7.14 or newer. From
a fresh clone:

```console
mise install
just setup
```

Use `just --list` for local commands. Before opening a pull request, run
`just check` and describe any other regressions you exercised. This runs the
locked dependency and component checks, configured pre-commit hooks, and
workflow lint. For OpenTofu changes, run `just check-opentofu` as well. It
validates provider schemas offline from the state backend. Gate runs these
checks on pull requests targeting `main` and on pushes to `main`. Analyze Python
runs CodeQL on the same events.

Run a focused component regression by selecting its test file:

```console
uv run --frozen pytest packages/static-host-agent/tests/test_archive_cleanup_contention.py -q
```

Append `::test_name` to select one test. `just check-python` runs broader
local component, lint, and type checks. Use an ADR for architecture changes.
Store deployment closeouts under `docs/records/` with their original source
and evidence.

## Repository safety

Never commit:

- credentials, private keys, access tokens, or recovery codes;
- OpenTofu state or saved production plans;
- production inventory, logs, backup metadata, or abuse reports;
- tenant content, contact information, or other private user data.

Use clearly fake values in examples. If a secret is committed, rotate it before
attempting to remove it from history and report the incident privately.

## Community identity

This project serves a role-playing community. Do not reveal or attempt to link a
participant's fictional identity to a real-world identity. Contributors control
how they identify themselves publicly, subject to GitHub's terms.

## Licensing

By submitting a contribution, you agree that it may be distributed under the
Apache License 2.0. No contributor license agreement is required.
