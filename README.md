# Lower Duck Pond Hosting

Lower Duck Pond Hosting is a free, community-scale web host for participants in
the `r/HaveWeMet` role-playing community. It is intended for small, handmade
sites belonging to fictional residents, businesses, clubs, campaigns, and civic
departments.

Lower Duck Pond is dormant and its DigitalOcean infrastructure was retired on
December 18, 2026. The code is maintained for dependency compatibility. The
operator retains the encrypted retirement archive offline. The
[pre-cleanup revision](https://github.com/lowerduckpond-net/lowerduckpond.net/blob/0562119ec0f013954f7e95e34566d34f93be7ed9/README.md) contains the original
qualification tools and production workflow for historical recovery.

## Local development

1. Install [mise](https://mise.jdx.dev/) 2026.7.14 or newer.
2. Install the pinned project tools with `mise install`.
3. Prepare the locked development environment with `just setup`.
4. Run the dependency compatibility checks with `just check`.
   For OpenTofu changes, also run `just check-opentofu`.

## Repository map

- [`docs/architecture.md`](docs/architecture.md) describes the product vision,
  security boundaries, and scaling path.
- [Roadmap and historical references](docs/roadmap.md)
- [`docs/adr/`](docs/adr/) records accepted architecture decisions.
- [`docs/threat-model/`](docs/threat-model/) records attacker assumptions,
  security invariants, and required security evidence.
- `services/control-plane/` contains the public FastAPI application boundary.
- `services/provisioner/` contains the separately executable provisioner
  boundary.
- `infra/opentofu/` and `config/ansible/` contain infrastructure and host
  configuration foundations.
- [`docs/operations/infrastructure.md`](docs/operations/infrastructure.md)
  describes the retained infrastructure and archived operating procedures.
- [`docs/operations/host-configuration.md`](docs/operations/host-configuration.md)
  describes protected host convergence, backup recovery checks, and runtime
  credential boundaries.

Trusted platform services use `lowerduckpond.net`; untrusted tenant aliases and
immutable content origins use `lowerduckpond.com`. A future platform-owned
reference site will live in a separate repository and use the same ordinary
tenant interface as resident sites.

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md) before proposing a change. Please report
security problems privately according to [`SECURITY.md`](SECURITY.md); do not put
credentials, tenant information, or vulnerability details in a public issue.

Original project code is licensed under the [Apache License 2.0](LICENSE).
