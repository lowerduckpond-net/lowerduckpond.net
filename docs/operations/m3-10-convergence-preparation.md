# M3.10 convergence preparation

Status: live qualification, the starting gate, and production convergence
completed on 2026-09-18 for source `22147a64e9b39e7965201cf2d96e07aeaa6d3ca1`
and artifact
`a7ae4afe77c1fe9077ae58c8750a33518b26f7c5dc42485626b1ef22cd192800`.
The [production checkpoint](../threat-model/m3-10-evidence.md#production-checkpoint-2026-09-18)
records the sanitized evidence, passing acceptance, and successful runner exit.
Publication remains `static_publication_enabled: false`; the
[implementation plan](../plans/milestone-3.10.md) defines the completed scope.

The first-installation workflow below retains its exact preceding M3.9 host
requirement. It is not a post-convergence health check. The guarded runner uses
its completed-host path for a validated previous installation with a valid
completion record. The recorded qualification is historical evidence for that
release; a later source revision still needs the evidence required by the
current policy.

## Secure-workstation workflow

M3.11 also supports the explicitly approved dedicated Docker-host
[unattended qualification path](https://github.com/lowerduckpond-net/lowerduckpond.net/blob/0562119ec0f013954f7e95e34566d34f93be7ed9/docs/operations/m3-11-backup-recovery.md#unattended-qualification-on-the-dedicated-docker-host).
Its short isolated production check and separately provisioned fixture inputs do
not change this production deployment workflow or relax the production Caddy
token's non-expiring exact policy. The managed wrapper rejects incomplete or
ambiguous temporary inputs instead of replacing them from production state.

Production credentials remain on the operator's secure workstation. They are
not supplied to the coder workspace. The coder task implements the tooling,
completes local qualification, opens the dependent PRs, and iterates review.
The operator runs the live steps below and returns sanitized evidence.

### Qualifying a successor after completed M3.10

After the successor's required reviews and CI pass and its code is merged,
synchronize clean `main` and open the secure environment described below.
Run the complete disposable-host qualification:

```bash
just m3-10-spaces-qualification
```

This command uses live Spaces with the existing empty-bucket starting condition
and produces the candidate's sanitized report and checksum. It does not connect
to or change the production host. Return `qualification.json` and
`qualification.sha256` from its printed private run directory.

The standalone `preflight-m3-10-production` is for first installation and requires
the M3.9 predecessor; omit it for a completed M3.10 host. When successor convergence
is separately authorized, `configure-production` performs its completed-host
and fresh provider checks before any host mutation. Qualification alone does
not deploy the successor.

### First-installation preparation

After the dependent reviews are accepted and merged, synchronize a clean `main`
on the supported x86-64 Linux secure workstation. Use a local Unix-socket Docker
daemon for the disposable installed-host qualification. The live wrapper refuses
a remote Docker daemon and existing qualification containers before reading
production state or installing a credential.

Open the existing production environment with the additional read-only gate
inputs enabled:

```bash
scripts/production-environment-shell --m3-10
```

Existing exported values are retained; missing secret inputs use hidden prompts.
The ordinary host inputs remain documented in
[host configuration](host-configuration.md#credential-boundaries). M3.10 also
uses these existing infrastructure inputs:

| Input | Purpose |
| --- | --- |
| `OPENTOFU_STATE_ACCESS_KEY_ID`, `OPENTOFU_STATE_SECRET_ACCESS_KEY`, `OPENTOFU_STATE_BUCKET`, `SPACES_REGION`, `OPENTOFU_ENCRYPTION_PASSPHRASE` | Read and decrypt existing production state. |
| `SPACES_ACCESS_KEY_ID`, `SPACES_SECRET_ACCESS_KEY` | Existing workstation Spaces operator key for read-only bucket ACL, policy, and lifecycle inspection. |
| `CLOUDFLARE_API_TOKEN` | Existing account-owned `production-edge-opentofu` token for current edge policy checks. |
| `M3_10_TOKEN_AUDIT_TOKEN` | Temporary account-owned token with only Account API Tokens Read on the production account, a 90-day token expiring within 91 days from now (one day of date-picker allowance). |
| `M3_10_PAGE_RULES_TOKEN` | Separate workstation user-owned token with only Page Rules Read on both production zones; a 30-day expiry is the default, with expiry within 91 days from now permitted. |
| `CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_TENANT_ZONE_ID` | Exact production zone identities. |
| `CLOUDFLARE_ORIGIN_PULL_CERTIFICATE_ID`, `CLOUDFLARE_TENANT_ORIGIN_PULL_CERTIFICATE_ID` | Exact accepted active origin-pull leaves. |

Fresh M3.11 qualification also requires at least 12 hours remaining on both
temporary tokens at startup; see the [M3.11 runbook](https://github.com/lowerduckpond-net/lowerduckpond.net/blob/0562119ec0f013954f7e95e34566d34f93be7ed9/docs/operations/m3-11-backup-recovery.md#combined-live-qualification).
Rolling a token with an old issue/start date remains supported. This minimum
does not apply to ordinary M3.10 checks or restart during an in-progress run.

The separate archive and backup runtime keys are derived from encrypted state
inside the wrapper process; do not copy them into inventory or artifact files.
Use the existing state passphrase. No new passphrase or credential storage
convention is needed. Bucket-configuration reads use the existing operator key:
[DigitalOcean distinguishes those permissions from limited object access](https://docs.digitalocean.com/reference/api/spaces/).
An access-denied response never proves that a policy is absent.
The gate authenticates separately with `CADDY_CLOUDFLARE_API_TOKEN`, checks both
zone identities, and uses the temporary audit token to read its current policy.
The runtime token must be active, non-expiring, and grant exactly Zone Read and
DNS Write on both reviewed zones. The audit token follows the existing
[token-audit procedure](m3-public-edge-rollout.md#configure-the-protected-workflow-inputs);
name it for M3.10 and its creation date. Keep it on the secure workstation,
never install or back it up, and revoke it after the final provider check.
The edge, Caddy, and audit credentials use account-token verification endpoints;
their `cfat_` prefixes are passed unchanged. Their ownership is proved by the
account API, including for legacy account tokens without the new prefix.

Temporary token expiry is measured from the current check time. Rolled tokens
may retain an old original issue/start date; there is no maximum token age or
issue-to-expiry interval. The audit and Page Rules bounds are both 91 days from now, permitting a
90-day selection with one extra day for Cloudflare's date-based expiry selection.
The separate M3.7 audit-token path retains its eight-day bound. Expired
tokens, inactive tokens, and future issue/start dates remain invalid.

[Cloudflare's account-token compatibility matrix](https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/#compatibility-matrix)
currently excludes Page Rules. A Page Rules Read grant on an account token cannot
resolve that incompatibility. Create a separate user-owned token in your profile's
API token settings, named `workstation-page-rules` with its creation date. Give it
only **App Security → Page Rules → Read**, limited to `lowerduckpond.net` and
`lowerduckpond.com`. Set its expiry to 30 days by default; up to 91 days from now
is allowed. The gate requires it to be active, already valid, and expiring within
the next 91 days. It verifies this credential through `/user/tokens/verify` and confines
its remaining requests to the two exact Page Rules inventories. It does not
inspect or claim to audit the user token's full permission policy; configure the
single grant above when creating it.

Before Page Rules token verification, the gate checks that `CLOUDFLARE_ZONE_ID`
(`lowerduckpond.net`) and `CLOUDFLARE_TENANT_ZONE_ID` (`lowerduckpond.com`) contain
two distinct 32-character lowercase hexadecimal zone IDs. A failure here
reports local environment configuration, before evaluating the user token.

This user token remains a workstation verification input for preflight, live
qualification, and later production configuration sessions. The scripts do not
persist it, install it on the host, or place it in state, inventory, backups, or
GitHub secrets. Revoke it when no longer needed. A rolled token is accepted when
its current expiry and active status pass, even with its original start date.
Keep Caddy and the edge and audit credentials account-owned. The edge token
retains its six existing OpenTofu edit grants plus
**Developer Platform → Workers Routes → Read** on the two zones. It does not need
Page Rules Read or Zone Read for M3.10.

Origin-pull trust accepts one or two distinct absolute public CA paths, supporting
the existing phased CA rotation. Every supplied CA must pass the certificate
policy; each active leaf must chain to a validated anchor in that set.

Cloudflare may retain historical hostname-level origin-pull associations after
invalidation. The gate accepts records with an explicit `enabled: null` and a
settled association status (`active` or `deleted`); these do not require cleanup.
Both `enabled: true` and `enabled: false` remain forbidden overrides: Cloudflare
[documents that false suppresses the zone-level client certificate, while null
invalidates the association](https://developers.cloudflare.com/api/resources/origin_tls_client_auth/subresources/hostnames/methods/update/).
Missing or malformed fields and pending, failed, or unknown association states
fail the gate. Certificate status is separate from association status.

Run these commands in that secure shell:

```bash
just preflight-m3-10-production
just m3-10-spaces-qualification
just preflight-m3-10-production
```

The read-only preflight retains the existing verified-host, operator-identity,
reproducible-build, artifact-manifest, disabled-publication, and empty-history
checks. It additionally requires the exact preceding M3.9 artifact, no partial
M3.10 installation or pending Caddy work, enforced origin pulls, the complete
active host firewall, both current Cloudflare edge policies, and a private,
versioned archive bucket with no bucket policy, lifecycle configuration,
objects, historical versions, delete markers, or multipart uploads. Unknown
inventory fails the gate and grants no cleanup authority.

The live qualification first checks the entire empty archive bucket, then runs
mutual archive/backup denial and exact-version storage acceptance.
Each key must be denied both current-key deletion and exact-version deletion in
the other bucket, using only objects created by that qualification run.
The same boundary checks bucket metadata, current and versioned reads/listings,
and multipart listing, creation, and abort. Each owner opens a disposable upload
so foreign abort denial is tested against a real upload; the owner verifies it
survives, then aborts it. Cleanup remains confined to the run's probe prefixes.
It installs the candidate on a disposable local systemd host and runs the existing full
M3.8–M3.10 lifecycle, races, emergency recovery, reboot, and quarantine matrix
against real Spaces using the packaged private services. New installed probes
exercise the complete service policy: only the archive network boundary can
read its credential, while ordinary accounts, the worker, the reconciler, and
backup units cannot. Production host state and publication are unchanged.

The live run is deliberately paced by the production admission limit and can
take several hours. It creates and retires its own archive objects and storage
qualification prefixes. It requires an entirely empty archive bucket before
starting; never empty a populated bucket to satisfy that guard. A separately
reviewed workflow is required after production tenant archival begins.

Evidence is retained beneath
`${XDG_DATA_HOME:-$HOME/.local/share}/lowerduckpond.net/m3-10`, or the private
`M3_10_EVIDENCE_ROOT` override. Only a successful installed run, independent final
whole-bucket absence check, artifact match, and completed container destruction
produce `qualification.json` and `qualification.sha256`. Return those two
sanitized files and the final preflight success lines. Phase logs, state,
credentials, and diagnostic inventories stay on the secure workstation.

If a phase fails, no passing report is created and the disposable host is
preserved. Its intents and tenant records may still own remote bytes. Diagnose
and resume the exact failed lifecycle group in that retained Molecule
environment, using the same source and ordinary recovery authority. Do not run
a fresh-baseline qualification or destroy the host until recovery proves the
archive bucket empty. Never remove journals, quarantine, or provider objects
to force a successful run. Record the failed stage and sanitized error for
review; private phase logs support workstation-side diagnosis.

Archive service failures retain their `archive_<operation>_service_failed`
prefix and add a fixed `category` in the service journal. Categories distinguish
provider connection/read timeouts, rejected provider responses, archive
configuration, archive/state validation, and local transport or filesystem
failures. Rejected responses
include only allowlisted operation/code labels and a bounded HTTP status;
unknown values become `other`. Exception text, request headers, credentials,
bucket names, and object keys are never logged by this diagnostic. These labels
help diagnose a retained fixture; they do not authorize a new upload or cleanup,
and a subsequent successful worker exit can represent a validated rollback.

## Closing the starting gate

The workstation's Cloudflare token must also permit `Workers Routes Read` for
both zones. The gate requires an empty
[Workers-route inventory](https://developers.cloudflare.com/api/resources/workers/subresources/routes/methods/list/)
for each zone, independently of the Rulesets inventory. The separate user token
must prove empty
[legacy Page Rules](https://developers.cloudflare.com/api/resources/page_rules/methods/list/)
in both zones using only Page Rules Read. An unavailable or nonempty inventory fails the check before
host changes. The firewall proof compares the committed active CIDRs with both
current Cloudflare network lists before inspecting the host. Provider drift or
an unavailable list fails closed; reviewed retiring ranges retain their existing
provenance checks, and the live check never replaces the committed snapshot.
Cloudflare request failures report a sanitized endpoint template and HTTP status,
or a network/TLS error category. Return that line for diagnosis; it excludes
credential values, raw response bodies, queries, and account/zone/token IDs.

Record the accepted PRs and required CI, merged source, reproducible artifact,
live report checksum, final read-only preflight, and confirmation that the
dedicated archive credential is retained in the established independent
workstation backup. New v2 reports bind the original source and artifact, the
[qualification input fingerprint](../adr/0029-bind-qualification-to-inputs-and-live-observations.md),
and the exact Spaces region/bucket pair. A later record-only descendant may
consume the original report when those inputs remain equal. All other changed
inputs require new qualification. Before accepting a new installation, the
oldest evidence must be within seven days. Existing v1 reports retain their
exact-source and 24-hour rule; do not relabel them.

Packaging still requires every input proof from the preceding 24 hours and the
original final-proof chronology. Packaging interrupted or stale work cannot
refresh its age. Future-dated or incomplete reports fail. Revocations in
`scripts/qualification-revocations.json` override age and input equivalence.
The new workflow requires full secure-workstation qualification before release
use; collect that with the final sustainability harness. The prior completed
M3.10 deployment remains valid and needs no repeat merely to record this change.

The guarded configuration runner also exercises the freshly loaded archive and
backup runtime keys before its first host mutation. This bounded storage check
proves versioned write/read/delete and mutual bucket denial with the exact keys
about to be installed, including after key rotation or routine reconfiguration.
First convergence retains the whole-bucket-empty guard. A previously completed
host uses only a new probe prefix, preserving existing tenant
versions and delete markers. This scoped check cannot
produce the full empty-baseline qualification report. Every completed-candidate
run also rechecks bucket privacy, versioning, absence of policy/lifecycle rules,
whole-bucket absence of incomplete multipart uploads, both enforced edge zones,
and the complete live host firewall. These read-only
checks allow only the exact archive versions bound to validated host records.
A private snapshot from the current host check binds the source and artifact;
remote versions, sizes, and markers must match it before and after per-version
ACL reads. Each retained object's ACL must grant full control only to the bucket
owner. Unknown, missing, public, or foreign state fails without cleanup. These
checks run before the credential probe or host mutation.
It supplements the full installed qualification. A failure stops configuration
and retains diagnostics in the private directory printed by the runner.

Stop here for the requested convergence starting gate. When production
convergence is separately requested, retain these non-secret gate inputs in the
secure shell and use the existing guarded runner:

```bash
export M3_10_QUALIFICATION_REPORT=/absolute/private/run/qualification.json
# Set only after confirming the established credential backup is complete.
export M3_10_ARCHIVE_CREDENTIAL_BACKUP_CONFIRMED=true
just configure-production
```

For changed qualification inputs, artifact, or storage target, the runner
validates a matching report against the built artifact and clean current source.
Before choosing a host preflight,
the runner reads the root-owned completion record and verifies its selected
artifact. The recorded source must be available in the candidate's Git ancestry;
an unavailable or unrelated source requires investigation. Missing completion
retains the strict first-installation gates, including the exact M3.9 predecessor.
Malformed records, untrusted metadata, SSH errors, and selection drift stop the
runner rather than falling back to first installation. A completed host instead
checks operator identity, reproducible builds,
the pinned installed artifact, authoritative Caddy state, and bounded permanent
authorization and audit history. Jobs must have matching terminal results and
complete job/correlation pairs. Terminal results must match their exact audit
correlation, digest, status, and authority, retaining the runtime's legacy-failure
exception. Administrator results retain their separately audited authority. Tenant records and history are retained;
unfinished work, interrupted publication files, quarantine, or active lifecycle
workers fail the check without cleanup. A completed installation with identical
qualification inputs, artifact, and recorded storage target can skip candidate
qualification, retaining its original accepted source. A legacy completion
record lacks target provenance and cannot authorize that reuse. Record-only
changes do not trigger deployment; other source changes remain inputs by default.
The provider snapshot binds the previous installation's identity; the report
binds the incoming candidate. Same-artifact convergence passes an explicit
boolean to both Ansible converges to permit retained tenant history while
publication remains closed. Artifact replacement requires empty authoritative
history, platform state, Caddy routes, and releases, with no emergency state;
it does not authorize migration of tenant history. While tenant inventory remains,
Caddy preserves the selected generation, keeps the same immutable input guards
used during tenant publication, and skips platform-only bootstrap. Completed
hosts with no tenant inventory retain the platform-only bootstrap workflow,
including adding overlapping origin-pull trust and retiring the old CA. Tenant
generation input migration remains subject to the existing publication guard.
Completion is recorded for the qualified source, artifact, and storage target
only after convergence, idempotence, and host acceptance pass. Equivalent
reconfiguration retains the original accepted source. Selection alone is
insufficient. Initial convergence and legacy rollback retain the empty-history guard. Each
attempt clears prior completion before Ansible; interrupted attempts must pass
the full gate again. Its strict preceding-host inventory refuses partial M3.10
installations, which require investigation and a reviewed recovery rather than
automatic authorization to retry. The explicit reviewed rollback workflow
clears completion, supplies empty archive configuration to withdraw its credential,
and retains its existing checks. After an actual convergence, record its identity
and acceptance in `docs/records/` with the original sanitized report. Keep
requirements/runbooks separate from closeout-only commits. Historical first-install
and rollback pins do not advance merely to record a completed deployment.

The wrapper also writes allowlisted `timing.json` and `timing.txt` diagnostics,
including after ordinary failures. These may be shared separately; raw logs and
intermediate timing files stay private. Timings grant no qualification or cleanup
authority. Failed runs also produce a separate allowlisted `failure.json`; the
[qualification diagnostics](https://github.com/lowerduckpond-net/lowerduckpond.net/blob/0562119ec0f013954f7e95e34566d34f93be7ed9/docs/operations/qualification-diagnostics.md#collecting-a-failure)
command collects a fresh observation of a retained run without retrying it.

## Installed credential boundary

The implementation uses `/etc/lowerduckpond/archive/credentials.json` inside a
root-owned `0700` directory, with the file at `0600`. The production convergence
wrapper derives its dedicated archive values from encrypted OpenTofu outputs,
separately from the backup key, and passes them to Ansible through environment
lookups. Credential installation suppresses task logging and diffs. This is the
host runtime credential location; the workstation source remains unchanged.
Before publishing a credential, the role creates the private socket directory,
loads archive isolation for backup services and the ordinary reconciler, and
drains invocations started under older unit policy. Creating the directory first
ensures the mask covers sockets created after an ordinary process starts.
Withdrawing configuration closes activation sockets and the emergency timer,
removes the credential file, and stops archive instances and managed emergency
recovery that may already hold the key in memory.
The same drain runs after an interrupted withdrawal that already removed the
file. Compatible sockets can reopen afterward; new instances require the
credential file and cannot acquire withdrawn authority.

The read, construction, and cleanup services receive that configuration through
separate root-only sockets under `/run/lowerduckpond-archive`. The parser worker
sees those sockets while retaining its network isolation and cannot see the
credential file. Backup and maintenance units hide the credential directory
and archive sockets. Before publishing the credential, installation loads that
isolation for future backup invocations and stops any invocation that could
still have the previous mount namespace. Retrying an interrupted first
installation repeats this drain while the credential remains absent.
Each service derives the permitted object operation from
its durable job, source binding, and journal; requests cannot supply credentials
or arbitrary storage locations.

Each socket activates one fixed service instance, which accepts one connection
from a bounded backlog and exits after serving it. The next request remains
queued until that instance finishes, including any teardown after its reply.
This avoids `Accept=yes`/`MaxConnections=1` dropping a follow-up verification
request while the previous helper is still exiting. Socket changes are
restarted during convergence so the running activation policy matches disk.

The full installed-unit policy is tested, including filesystem isolation,
credential denial, descriptor lifetime, and the root emergency recovery service.
Record the final artifact and installed lifecycle results in the evidence map;
earlier component or service-only results do not prove the final milestone.

## Emergency deletion and recovery

The administrator-only command is installed root-owned at mode `0700` and has
no provisioner sudo entry. Invoke it from the established `ldp-admin` session:

```bash
sudo /usr/local/libexec/lowerduckpond/emergency-delete-tenant \
  --tenant TENANT_UUID --correlation NEW_UUID_V7 --reason 'Operator reason'
```

Use the same tenant, correlation, and reason to replay an interrupted command.
The command writes distinct administrator authority before changing routes or
removing state, then preserves a permanent audited tombstone/result. It never
creates an ordinary authorization job. The
`lowerduckpond-static-emergency-reconcile.timer` starts bounded root recovery
at boot and periodically; the service can also be started by the administrator.
A failed integrity or remote-absence proof preserves recovery evidence. Inspect
the service result and sanitized journal before retrying; do not remove intents,
quarantine, tenant records, or provider objects manually to force success.

Ordinary archive/restore/delete jobs recover through the existing static
reconciler. Archive rollback retains the exact preceding active or suspended
state. After committed restore/delete, remote retirement must finish and prove
absence before an execution is validated. A still-bound version is preserved.

Do not run production convergence merely to supply credentials for development
checks. The implementation and evidence gates below must be complete first.

## Evidence required before convergence

The recorded preceding production artifact, selected by the 2026-09-12 M3.9
convergence, has SHA-256
`4e32c4a88d729b371b8cd5da96e5fedbc9f30266acb0984599c1d645939bef85`.
Verify that exact selection and its complete artifact manifest during the
read-only preflight. This recorded identity is not a fresh observation of the
production host. Reconcile any later reviewed production change before using
the starting gate; do not widen the accepted identities to bypass drift.

1. Complete the implementation and its local and disposable installed-host
   acceptance matrix. Cover active and suspended archival, exact archived
   export, fresh-deployment restore, rearchive, ordinary and never-deployed
   deletion, emergency deletion, interrupted workers, autonomous recovery,
   quarantine, and the deferred M3.8/M3.9 races. Preserve the existing parser
   sandbox and qualify network-service lock and descriptor ownership.
2. Record the reviewed merged source and a reproducible artifact digest.
   Keep the development artifact in the component evidence distinguishable
   from that release. Production preparation requires clean, current `main`.
3. Read-only host checks must prove the verified host identity, the exact
   preceding artifact recorded in [routine operations](host-configuration.md#routine-operations),
   disabled publication, empty tenant/deployment/history/intent state, and
   unchanged Caddy, origin-pull, and edge controls. Add M3.10-specific checks to
   the guarded workflow; the old milestone gates alone do not prove archive
   readiness.
4. Read-only storage checks must prove the dedicated archive bucket is private,
   versioning is enabled, and no lifecycle expiration policy exists. Account
   every managed version and marker, confirm there are no incomplete multipart
   uploads, and reconcile all intents and quarantine before admission. Unknown
   or ambiguous inventory is a failed gate, not permission to purge it.
5. Complete the live expendable-prefix qualification and mutual archive/backup
   credential denial. Prove installed credential access is confined to the
   dedicated root-owned network boundary and unavailable to the ordinary
   service accounts. Retain the credential in the established workstation
   backup workflow.
6. Assemble a dated gate record linking those results, the exact source and
   artifact, and recovery instructions. State every outstanding condition.
   Stop at the convergence starting gate requested for M3.10; host convergence
   and production publication enablement are later actions.

Do not retire remote bytes merely because a result or journal exists. Preserve
every still-bound version; resolve related lifecycle transactions before remote
cleanup. Exact-key, version-aware absence is required before removing retirement
evidence or releasing its charge. A failed proof retains evidence and closes
archive admission. These rules apply during rollback and recovery as well as
the ordinary path.
