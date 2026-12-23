# Infrastructure operations

Lower Duck Pond's DigitalOcean resources were retired on December 18, 2026.
The operator retains the encrypted backup and state archive offline.

The OpenTofu source remains under [`infra/opentofu`](../../infra/opentofu).
`just check-opentofu` initializes providers with the state backend disabled
and validates each root. Gate runs it for OpenTofu and reviewed Cloudflare
network input changes.

The [pre-cleanup infrastructure runbook](https://github.com/lowerduckpond-net/lowerduckpond.net/blob/0562119ec0f013954f7e95e34566d34f93be7ed9/docs/operations/infrastructure.md)
records the state bootstrap, exact-plan safeguards, edge transition ordering,
and credential boundaries. The former GitHub production plan and apply jobs
have been retired. Any future infrastructure recovery or deployment requires
its own reviewed operating procedure. See [host configuration](host-configuration.md)
and [backup and recovery](m3-11-backup-recovery.md) for the preserved host
procedures.
