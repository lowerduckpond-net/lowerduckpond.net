# Host configuration operations

Milestone 2 configuration runs from the trusted operator workstation. The
DigitalOcean Cloud Firewall admits SSH only from the administrative CIDR, so a
GitHub-hosted runner must not be given temporary public SSH access. The
administrative private key also remains outside GitHub.

## Credential boundaries

Prepare these values in a trusted shell; do not write them to the repository or
paste them into chat:

- `ANSIBLE_PRIVATE_KEY_FILE`: the local path to the backed-up, passphrase-
  protected `lowerduckpond.net-admin` private key. Load it into `ssh-agent`
  before the run.
- `ADMIN_SOURCE_CIDRS_JSON`: the same JSON CIDR list used by OpenTofu.
- `CADDY_CLOUDFLARE_API_TOKEN`: the dedicated, non-expiring account-owned
  token restricted to `lowerduckpond.net` and `lowerduckpond.com` with only
  Zone Read and DNS Edit. The current `.net`-only token must be replaced before
  Milestone 3 configures the tenant zone.
- `CADDY_ORIGIN_PULL_ENFORCEMENT_ENABLED`: exactly `false` while the public
  edge and zone-level origin-pull leaves are staged, then exactly `true` only
  after both zones are proxied and verified. The latter selects required
  client-certificate verification and the reviewed Cloudflare-only host
  firewall in one convergence.
- `RESTIC_PASSWORD`: a new high-entropy value of at least 32 characters,
  backed up separately from DigitalOcean. Restic cannot recover repository
  data without it.
- `OPENTOFU_STATE_ACCESS_KEY_ID` and
  `OPENTOFU_STATE_SECRET_ACCESS_KEY`: the bucket-scoped production-state key.
  Recover these from the encrypted bootstrap state held in operator custody if
  they were originally copied only to GitHub environment secrets.
- `OPENTOFU_ENCRYPTION_PASSPHRASE`: the production state passphrase, not the
  bootstrap passphrase.
- `OPENTOFU_STATE_BUCKET` and `SPACES_REGION` (`nyc3`).
- `STATIC_OPERATOR_PUBLIC_KEY` and `STATIC_OPERATOR_PRINCIPAL`: beginning with
  M3.6, the public half of the separately backed-up dedicated Ed25519 operator
  key and its stable audit principal. The private key never enters the
  repository, Ansible variables, or the production host.

The runner reads the backup bucket name and its bucket-scoped runtime key
directly from encrypted production state. Those values remain in child-process
environment only. The Caddy token is installed as a root-owned, Caddy-readable
environment file; the Restic password and Spaces key are installed in a
root-only backup environment file.

The Caddy token intentionally has no expiry because unattended DNS-01 renewal
is an availability dependency. Rotate it annually by issuing an overlapping
replacement, rerunning configuration with the replacement, confirming an ACME
operation, and then revoking the old token.

To avoid reconstructing the export sequence from this runbook, open a dedicated
child shell from the repository root:

```console
just production-shell
```

The helper preserves values already exported in the calling shell and prompts
only for missing contract fields. Secret prompts do not echo. It accepts one or
two origin-pull CA paths and reads the static operator public key from a bounded
regular file. The resulting environment exists only in the child shell: type
`exit` to discard it, and an interrupt while entering values cannot partially
modify the calling shell. The child disables its history file, but its process
environment still contains credentials; use it only on the trusted workstation
and do not start unrelated programs from it.

This helper deliberately collects values rather than deciding whether they are
valid production credentials. The milestone preflights, OpenTofu, and Ansible
remain the authoritative consumers and validate the inputs before mutation. A
single command can run in the same isolated environment without opening an
interactive shell:

```console
scripts/production-environment-shell -- just preflight-m3-7-production
```

For the existing private `.env` workflow, install the maintained file-based
launcher once from the repository:

```bash
install -d -m 700 "$HOME/.config/lowerduckpond.net"
install -m 700 scripts/production-file-environment-shell \
  "$HOME/.config/lowerduckpond.net/production-shell"
"$HOME/.config/lowerduckpond.net/production-shell" --check
```

It loads `~/.config/lowerduckpond.net/m3-10.env` by default, or the absolute path
in `LDP_PRODUCTION_ENV_FILE`. The file must be outside the checkout, owned by the
operator, mode 600 or 400, with its containing directory mode 700. Set
`LDP_PRODUCTION_REPOSITORY` if the checkout is not `~/dev/lowerduckpond.net`.
Existing environment-file contents and SSH agent access are preserved. After
replacing an older launcher, leave the old production shell and launch the
updated one normally. `-- command ...` also supports a single child command.

Every invocation uses a new private `DOCKER_CONFIG` containing exactly `{}` and
removes it when the shell or command exits. Both the Docker CLI and the pinned
Python Docker SDK therefore avoid the Windows `docker-credential-desktop.exe`
helper, without editing the operator's ordinary Docker configuration. The empty
object also avoids the pinned SDK's legacy interpretation of `{"auths": {}}`.
Registry access in this shell is anonymous unless credentials are explicitly
added during that invocation. An explicit local Unix `DOCKER_HOST` is preserved;
otherwise the launcher uses `unix:///var/run/docker.sock`. Desktop contexts and
Docker TLS overrides are removed. `--check` validates the environment and
temporary configuration without contacting Docker or any provider.

## M3.5 dark-host starting gate

M3.5 changes ownership and backup scope but intentionally cannot publish a
tenant. From clean, current `main`, with the administrative key loaded and
`ANSIBLE_PRIVATE_KEY_FILE` set, use the supported x86-64 Linux trusted
workstation and run the read-only gate first:

```console
just preflight-m3-dark-host-production
```

It fetches `origin/main`, refuses any branch or working-tree drift, builds the
locked Linux x86-64/Python 3.14 host-agent artifact twice and requires
byte-identical output, verifies it with the pinned Python 3.14 runtime, and then
reads the production host to prove its architecture,
the absence of tenant history from the retired Milestone 2 directories (while
recognizing only byte-identical Ubuntu skeleton files and the exact empty
cloud-init locale marker in the old provisioner home), zero tenant route
inputs, active Caddy service, and the existing HTTPS fixture. It makes no
production change. Record the reported artifact SHA-256 and stop here until
the live convergence is explicitly authorized.

The subsequent `just configure-production` repeats this preflight before its
first mutation. Its first converge installs that exact artifact beneath its
SHA-256, atomically selects it, removes only proven-empty retired directories,
creates the root-owned static state and release layout, and installs a disabled
issuance gate plus an inert worker unit with a private 64-MiB/4,096-inode
workspace. Caddy contains no tenant import, and both job issuance and any
tenant-bearing Caddy candidate fail closed while
`static_publication_enabled` is false.

Configuration rollback is forward-only across this ownership migration. Keep
the current M3.5 Ansible roles, reproduce a preceding reviewed M3.5 artifact in
a separate clean x86-64 Linux worktree, and require its digest to equal the
SHA-256 recorded for that convergence. Then select it with the current roles:

```console
M3_DARK_HOST_ROLLBACK_ARTIFACT_PATH=/absolute/path/to/static-host-agent.tar \
M3_DARK_HOST_ROLLBACK_ARTIFACT_SHA256=<recorded-sha256> \
just configure-production
```

The command rejects a missing, relative, linked, partially specified, or
digest-mismatched artifact before convergence. The first M3.5 convergence has
no preceding host-agent artifact, so a failure remains dark and is repaired by
a reviewed forward fix; do not reconverge M3.4. In every case, retain the
root-owned state layout and do not recreate the retired provisioner-writable
home or job, manifest, or audit trees.

## First convergence

Before connecting, independently verify the current SSH host fingerprint from
the DigitalOcean console:

```console
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Compare it with a local `ssh-keyscan lowerduckpond.net`, then add only the
verified key to the operator's `known_hosts`. Never work around a mismatch by
disabling host-key checking.

Load the administrative key, export the values above, and run:

```console
ssh-add "$ANSIBLE_PRIVATE_KEY_FILE"
just configure-production
```

The command performs a read-only OpenTofu state initialization and output
read; it never plans or applies infrastructure. The wrapper validates the
exact machine-readable Ansible inventory in
encrypted production state and connects to its reserved origin IPv4 address.
SSH still verifies that address against the independently pinned
`lowerduckpond.net` host-key identity. This keeps convergence available after
the public DNS records are proxied without weakening host-key checking or
requiring an operator-maintained address override. It then:

1. converges the hosting node;
2. converges it again and requires `changed=0`;
3. validates public listeners, Caddy, rootless Podman, MariaDB, timers, and the
   Restic repository; and
4. restores the latest snapshot into a temporary directory and verifies the
   known static fixture before deleting the temporary copy.

The initial converge places the first encrypted backup under
`backups/lowerduckpond-production-01` in the existing production bucket.

The first M3.5 production convergence completed on 2026-08-30 from source
revision `73c76254cf3aba05c3b7ecf70a01a2cd8e158d44` with pinned host-agent
artifact SHA-256
`3709daa0fd2465a73ae6b0c7dd0d6137cf0ec747e11e5e670df084113265d43b`.
The guarded runner passed its repeated preflight, idempotent second converge,
production acceptance, backup, and disposable restore. Static publication
remained disabled.

## M3.6 authenticated-execution starting gate

M3.6 installs a separate SSH identity for routine static operations and the
bounded systemd handoff that consumes its opaque authorization jobs. It still
cannot publish a tenant: production inventory keeps
`static_publication_enabled: false`, the forced command checks that flag before
reading a request, and every lifecycle handler remains mutation-free until its
later phase.

Before the live converge, create a dedicated passphrase-protected Ed25519 key
on the trusted workstation. Do not reuse the administrative key. Back up the
private key and its passphrase separately before proceeding; only the public
half is supplied to Ansible. Choose one stable audit principal that matches
`[A-Za-z0-9][A-Za-z0-9._@-]{0,127}` and does not change merely because the key
is later rotated. For example:

```console
operator_key="$HOME/private/lowerduckpond.net/static-operator"
install -d -m 0700 -- "$(dirname "$operator_key")"
ssh-keygen -t ed25519 -a 100 \
  -C 'lowerduckpond.net-static-operator' \
  -f "$operator_key"

export STATIC_OPERATOR_PUBLIC_KEY="$(<"${operator_key}.pub")"
export STATIC_OPERATOR_PRINCIPAL='production-static-operator'
```

The example path and role-based principal are suggestions, not protocol
requirements. Prefer a non-personal role alias so audit identity does not
unnecessarily disclose an operator's real-world identity.
After independently confirming the private-key backup, load the administrative
identity and run the read-only gate from clean, current `main`:

```console
export ANSIBLE_PRIVATE_KEY_FILE=/absolute/path/to/lowerduckpond.net-admin
ssh-add "$ANSIBLE_PRIVATE_KEY_FILE"
just preflight-m3-6-production
```

The gate rejects a missing, linked, malformed, non-Ed25519, or reused operator
identity and an invalid principal. It then repeats the M3.5 reproducible-build,
installed-artifact, SSH-host-key, Caddy, and local-HTTPS proofs. Its additional
remote checks require the exact disabled publication configuration and status,
the selected artifact to be the recorded live production identity, the recorded
M3.5 rollback identity, or the exact current reproducible candidate (so an
interrupted converge remains repairable),
exact and empty platform, tenant, authorization, intent, intake, export, audit,
release, and Caddy-generation inventories; the exact authoritative-state and
authorization parent inventories; zero to four safely materialized protected
lock inodes with no unknown lock name; and no instantiated static worker. The
zero-lock M3.5 starting state and safe subsets left by an interrupted M3.6
converge are accepted. The command only reads local and production state.

Stop after the successful preflight until production convergence is explicitly
authorized. The subsequent `just configure-production` repeats this M3.6 gate,
then follows the existing two-converge, zero-change, acceptance, backup, and
disposable-restore sequence. It installs the public operator identity and
principal, never the private key. Publication remains disabled throughout.

The M3.6 production convergence completed on 2026-08-30 from source revision
`5c14355babbf6aab27db7c976b99f1ffe22e9c49` with pinned host-agent artifact
SHA-256
`ed1c2a95f1aa7b17dcd949c0efb5f815af59e6fae46e0edf3a1f08e3ea4da357`.
The guarded runner passed its repeated preflight, idempotent second converge,
production acceptance, backup, and disposable restore. A dedicated-key SSH
probe returned status 78 and `publication_disabled` from the installed forced
command. The private key and passphrase were separately backed up, the stable
audit principal is `production-static-operator`, authoritative state remained
empty, and publication remained disabled.

## M3.7 public-edge starting gate

M3.7 keeps publication disabled while installing complete Caddy generations
and adopting the reviewed two-zone Cloudflare edge in fail-safe stages. Follow
[`m3-public-edge-rollout.md`](m3-public-edge-rollout.md) to prepare the external
production CA and leaves, verify the protected workflow inputs, and run `just
preflight-m3-7-production`. That command composes this M3.6 host proof with
read-only production-state, Cloudflare, certificate, DNS, and GitHub
environment checks. It performs no host or edge mutation.

Stop after that gate until the first enforcement-disabled host convergence is
explicitly authorized. The later proxied, host-enforced, and firewall-enforced
boundaries each retain their own review and authorization requirement.

## Routine operations

After reviewed configuration changes merge, repeat `just
configure-production`. The runner validates the recorded completed installation
or, when no completion record exists, applies the strict first-installation
gates. Ansible validates a candidate Caddyfile before its
atomic rename, and systemd validates the live configuration before every
reload.

Successful convergence records the exact accepted source and artifact on the
host. Later candidates validate that recorded predecessor rather than adding
another milestone-specific digest to the runner. Keep the closeout documentation
as deployment provenance; updating it does not itself require reconvergence.
Record closeout-only changes in `docs/records/`. Under
[ADR 0029](../adr/0029-bind-qualification-to-inputs-and-live-observations.md), an
equivalent completed installation retains its original provenance while live
checks repeat. Other changed inputs require matching qualification evidence.
The first-installation and legacy rollback preflights retain their explicit historical artifact pins.

The current production identity, selected by the 2026-09-18 M3.10 convergence
from source revision `22147a64e9b39e7965201cf2d96e07aeaa6d3ca1`, is
`a7ae4afe77c1fe9077ae58c8750a33518b26f7c5dc42485626b1ef22cd192800`.
The guarded runner passed its repeated preflight, idempotent second converge,
host acceptance, encrypted-backup verification, and disposable restore. The
operator reported the final acceptance recap as `ok=20`, `changed=0`,
`unreachable=0`, and `failed=0`, followed by runner exit status `0`. Acceptance
verified the selected artifact; the runner then recorded the exact source and
artifact in its root-owned M3.10 completion marker. Publication remained disabled.
The [M3.10 checkpoint](../threat-model/m3-10-evidence.md#production-checkpoint-2026-09-18)
retains the live qualification report and release evidence. Subsequent
configuration must follow the
[completed-candidate rules](m3-10-convergence-preparation.md#closing-the-starting-gate),
including the versioned input and freshness policy. The historical v1 report
retains its exact-source/24-hour rule and is not promoted to the new format.

The convergence command's internal preflight can also recover an interrupted
immutable-Caddy bootstrap. This recovery mode accepts only a loaded service
with exact `failed`/`failed`/`exit-code` active, substate, and result values,
an exact quiescent `failed`/`failed`/`start-limit-hit` Caddy-recovery unit, and
no queued systemd job for either service. It then still validates the complete
dark-host, publication, generation, intent, and lock contracts before the first
mutation. The standalone M3.5, M3.6, and M3.7 preflight commands continue to
require active Caddy. Their local HTTPS probe requires either the fixture
response used before authenticated origin pulls were enforced or the exact TLS
client-certificate alert expected afterward; every other connection failure is
fatal. The M3.6 gate then validates the selected immutable generation and its
configured origin-pull mode. It accepts the authoritative checker's `current`
success response and the older platform-only checker's `unchanged` response;
both require an empty startup-intent inventory. A `pending` response still
requires the durable startup intent, and changed, unknown, or failed checks
remain fatal. A recovery bootstrap resets only the Caddy and
Caddy-recovery failed states and start-rate counters before attempting the
reviewed service.

Milestone 2 grants the provisioner no sudo capability and no access to Caddy's
configuration, admin socket, or empty root-owned route import directory. Tenant
publication begins in Milestone 3, where archive validation, immutable content
releases, and root-owned Caddy routes will be activated through one privileged
contract. Keeping content and route activation together prevents a validated
route from later following a provisioner-controlled link outside its tenant
release.

Useful host-side checks are:

```console
sudo systemctl status caddy mariadb prometheus-node-exporter
sudo systemctl list-timers 'lowerduckpond-*'
sudo journalctl --unit lowerduckpond-backup.service
sudo journalctl --unit lowerduckpond-health.service
sudo /usr/local/libexec/lowerduckpond/restic-check
```

The node exporter listens only on `127.0.0.1:9100`. Milestone 2 records Caddy,
database, rootless-runtime, scheduled-backup, and weekly-retention health as
Prometheus textfile metrics and in journald. Every Restic repository operation
takes the shared host lock in the root-only backup working directory before
loading the active backup configuration. Snapshot discovery, retention, and
restore select only snapshots tagged `scheduled`. Convergence and integration
tests run the initial jobs through their hardened systemd units so the scheduled
execution boundary is exercised before deployment. A central collector,
dashboards, and routed alerts belong with the control-plane observability work
rather than consuming the small development Droplet now.

Scheduled snapshots contain:

- immutable site releases and the platform fixture under `/srv/lowerduckpond`;
- Caddy state under `/var/lib/caddy`;
- authoritative static platform, tenant, authorization, intent, audit, and lock
  state under `/var/lib/lowerduckpond/static`; and
- a staged, compressed dump of all MariaDB databases.

The static intake and authenticated-delivery export spool are explicitly
excluded. Caddy runtime generations and its secret environment are also
excluded and are not backup sources. Every scheduled snapshot carries the
active backup-scope tag, so convergence creates and restores from a new
snapshot when the authoritative source or exclusion set changes rather than
mistaking an older Milestone 2 snapshot for current evidence.

The M3.6 trusted-workstation client is available as `just static-operator` and
requires explicit `--host`, `--identity`, and `--request` arguments, plus
`--artifact` for deploy/import and `--export` for an export destination. It
rejects an exposed private-key file, noncanonical or oversized request,
artifact mismatch, response/request mismatch, unframed response, and export
length or digest mismatch. The private key remains outside this repository.
The final M3.6 implementation replaces the initial denial adapter with a fixed
root entry point, but production continues to reject independently of request
bytes while `static_publication_enabled` is false. The separately authorized
M3.6 convergence installed that implementation while retaining the disabled
flag. The client cannot allocate a job while the flag remains false. M3.8
provides create, deploy, rollback, suspension, resume, rename, and reconciliation
handlers in the enabled fixtures. M3.9 adds export for active and suspended
tenants: the host verifies a shared-lock snapshot, builds the portable bundle
from its sealed private copy, and binds delivery to the authenticated job.
An exact retry returns the established immutable result. The bundle remains
downloadable until acknowledgement or 24 hours after job acceptance; retries
never reset that deadline. After retirement, the response has no bundle payload
and the client returns the result without creating a destination file. A source
change before export commitment aborts that attempt without changing tenant
state. The single completed-download slot blocks another export while occupied.

After verifying the bundle digest and length, syncing the local file, and
committing its destination without replacement, the client sends a separate
authenticated acknowledgement frame. This fixed 56-byte binary receipt binds
the job UUID, SHA-256, and size; the server requires the original job operator
and exact EOF. Root first syncs the job retirement marker, then removes the
spool file. A lost acknowledgement preserves the local download and the host
copy expires through reconciliation. An interrupted retirement resumes from
that marker without rewriting the result or rebuilding an export. Delivery
holds the export lock until its descriptor closes and stops at the fixed
retention deadline. The existing one-minute reconciliation timer removes
abandoned snapshots and expired completed exports; a new export also runs
that cleanup before admission. Archived export remains gated on M3.10
remote-version validation.

Portable import accepts one caller-held bundle for an existing undeployed
target. Root independently validates its content and source manifest, binds
that provenance before dispatch, and creates a new deployment through the
ordinary prepare, publish, activate, and recovery transaction. Only the content
subtree becomes a release. The target keeps its ID, canonical origin, slug,
runtime, and quotas, and root changes its lifecycle to active. The source
manifest and checksum are retained as provenance in the deployment record;
they confer no target settings or authority. Before creating an intent, root
compares the measured candidate bytes and entries with current target quotas.
Excess returns `capacity_exceeded` and removes private staging without changing
the target or Caddy. The same staging check applies to ordinary deployment.
Import accepts active, suspended, or archived source manifests and consumes
intake only after the terminal result is validated.

The disposable `just check-ansible-m3-8` matrix includes independent checks for
M3.9 full-size export/import, acknowledgement and expiry, capture versus
mutation, and the cross-feature reboot journey. Its [evidence map](../threat-model/m3-9-evidence.md)
identifies the corresponding capacity, interruption, and recovery checks.

Startup recovery starts at most two committed jobs per pass beneath one
aggregate 512-MiB/64-task slice. Successful worker completion triggers the next
pass; failures fall back to a running one-minute timer, which also safely
resumes interrupted or coalesced handoffs without a zero-delay retry loop. A
root-owned, atomically replaced recovery cursor rotates each pass through the
sorted pending inventory, so a persistently failing prefix cannot consume every
batch or starve later stranded jobs. The cursor advances before non-blocking
handoff; a lost handoff therefore defers that job only until the bounded queue
wraps rather than pinning recovery to it.

The archive-export network helper has a separate 256-MiB memory ceiling, with
swap disabled. This allows headroom for Python/TLS overhead and charged file
cache during full-size restores; the earlier 128-MiB ceiling could terminate
valid restores. Socket activation permits one fixed export service instance,
and bundle work holds the exclusive host export lock. The increase therefore
adds at most 128 MiB to this helper's allowance, without reserving that memory
or multiplying the allowance by the tenant count. Construction and cleanup
helpers retain their separate 128-MiB ceilings. These network helpers are
outside the workers' 512-MiB slice; that slice is not a whole-host budget.
Backup jobs have a separate 512-MiB ceiling and audit jobs have 256 MiB each.
Their limits, alongside Caddy, MariaDB and the operating system, still need
whole-host capacity qualification. The initial 2-GiB host and planned 4-GiB
production class are described in [ADR 0015](../adr/0015-start-small-and-preserve-resize-reversibility.md);
configured ceilings alone do not prove available headroom. The full-size
archive case checks successful restore through the installed export service
with its 256-MiB ceiling, zero swap and unchanged CPU bounds.

Each worker begins as `ldp-provisioner` and crosses exactly the installed
UUID-only sudo rule into the root-owned executor. Its no-new-privileges
exception exists only for that transition; its capability bounding set retains
only `CAP_CHOWN`, `CAP_SETUID`, and `CAP_SETGID`; none is ambient. `CAP_CHOWN`
lets the root-owned executor assign only its newly created immutable Caddy
generation and validation artifacts to the `caddy` identity within the unit's
narrow writable mounts. The remaining unit sandbox stays in force.
Command-specific sudo policy disables Ubuntu's default pseudo-terminal
allocation only for the fixed executor, so the worker keeps its PTY devices
masked. The worker permits process creation, pipes, resource-limit
inspection/setup, and local sockets because `sudo` and PAM require them to spawn
the fixed executor. Its private network namespace permits only `AF_UNIX`, its
capability set cannot raise hard resource limits, and each transient Caddy
validator scope explicitly joins the worker slice so the shared slice and
per-unit cgroup/rlimit ceilings bound all descendants. The root reconciler also
retains only `AF_UNIX` socket access for its non-blocking systemd handoff inside
a private network namespace. Untrusted
archive helpers keep their own no-new-privileges and no-child-process policy.
Startup repair snapshots authorization state only after
it owns the intake lock, so an upload committed while repair waits cannot be
mistaken for abandoned bytes. Exact retries resolve against the original
immutable source binding and discard redundant terminal-job uploads
immediately. Stray intake bytes never create authority.

The current retention policy keeps 7 daily, 5 weekly, and 12 monthly scheduled
snapshots. A change to any of those counts invalidates the prior maintenance
evidence and causes convergence to apply the new policy immediately.

Milestone 3 audit rotation adds root-created snapshots tagged
`lowerduckpond-audit-archive`. Those snapshots are not members of the ordinary
7/5/12 retention sets and must be preserved by `forget` and `prune` until a
later explicit audit-retention policy authorizes their removal. Rotation may
delete a local audit segment only after restoring and verifying its protected
snapshot and durably indexing that snapshot; backup maintenance and recovery
must enumerate and verify the protected archive chain.

The root-only backup environment is activated with one atomic rename and carries
the repository, node name, retention policy, credentials, and separate backup
and maintenance status fingerprints together. A scheduled job therefore sees
either the complete old configuration or the complete new one. Changing the
repository or node cannot reuse old local success evidence, while changing any
retention input invalidates only maintenance evidence. Convergence recovers
backup status only from matching scheduled snapshots and immediately runs
retention for a new repository, node, or policy scope before health can become
green. Local repositories are also added explicitly to the backup services'
otherwise narrow writable-path sandbox.
Paths below `/home`, `/root`, and `/run/user` are rejected because the service
sandbox deliberately hides those trees with `ProtectHome=true`. A local
repository must be a dedicated, root-owned `0700` directory; convergence refuses
to change the attributes of an existing path. Its canonical path must also be
disjoint from every backed-up directory—it can be neither an ancestor nor a
descendant—so it cannot disrupt a service tree or ingest repository files that
Restic is writing.

The exact Caddy build inputs and the supported Ubuntu package ranges live in
`platform/versions.yml`. Ansible installs distribution packages normally so
security updates remain available, then refuses to converge when MariaDB,
Podman, or Restic falls outside the acceptance-tested range. Widening a range
therefore requires a reviewed change and a complete Molecule run.
