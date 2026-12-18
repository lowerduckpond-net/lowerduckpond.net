# M3.12 disposable host preparation

P4 prepares a source, an independent cold restore destination, and a separate
fresh host. Their roles use distinct state keys, provider identities, and
SSH pins. This workflow depends on independently approved provider captures
and has no routine for applying a plan or obtaining credentials.

## Allocation and transport

The [initial plan guard](../../scripts/m3_12_droplet_plan.py) checks the
reviewed saved-plan JSON. The [readback adapter](../../scripts/m3_12_droplet_provider.py)
reopens the [original plan evidence](../../scripts/m3_12_droplet_plan_evidence.py)
bound to the reviewed producing configuration, its exact encrypted saved plan,
the OpenTofu decode of that plan, and the reviewed cloud-init bytes. It also
takes the exact state digest, the approved per-role state key, and an
independent provider projection.
The plan and state carry the SHA-256 digest of the cloud-init bytes. The
independently approved SHA-256 identifies those bytes, and the provider's
SHA-1 value checks consistency with its planned user data.
That projection contains the active Droplet's identity and size, its exact
project membership, and its one attached firewall with settled reviewed
rules. For the pinned DigitalOcean provider, a no-volume create can leave
`volume_ids` computed when the configuration omits it. Before enrollment,
both reviewed OpenTofu state and an independent authenticated
`GET /v2/droplets/{id}` of the exact Droplet must report `volume_ids: []`.
Keep the field from the direct response in the provider projection so a
missing, null, malformed, or nonempty value fails validation. Capture rule
lists only after the provider confirms there are no pending changes.
The adapter checks these facts against state and the
production exclusions before it constructs an allocation. A separately
authenticated provisioning channel must supply the host's Ed25519 key.

Keep the controller attempt private. The controller opens the approved
numeric address using only the supplied host key and client identity.
The fresh and restore handoffs produce one-host inventories for the native
site playbook, a private known-hosts file, and fixed dark stage variables.
The restore handoff also pins the exact original artifact, native restore
ID, and scoped delivery directory. The operator supplies reviewed site
inputs separately, including the original backup node name and repository.

## Reviewed allocation and journey runner

The [allocation checker](../../scripts/m3_12_droplet_scope.py) takes a
canonical `droplet-journey-allocation` manifest and a separate
`ReviewedJourney` from trusted custody. The review supplies the approved
manifest digest, complete original M3.11 journal, reviewed historical
bootstrap and site policy digests, exact candidate record, independent
resource readback, and production exclusions. Keep credential bytes in
their existing independent custody. The manifest is bound to the exact
controller attempt. It contains only the closed non-secret scope.

| Resource | Binding |
| --- | --- |
| Source, restore and fresh host | Role-specific state key, enrolled target, SSH fingerprint, address, and reviewed admin CIDRs. Each host and its state/lease identities are distinct. |
| Platform and tenant edge | Two separately owned disposable zones on distinct registrable domains, each with a source name scope and a disjoint fresh name scope, and exact primary and replacement certificate IDs. The scopes cover the reviewed names and their descendants. Restore uses the source scope only after the original source is fenced. |
| Restic and archive | Exact Spaces region, bucket and prefix. Restic and archive buckets are distinct, and fresh uses a separate pair. Restore reads the exact source resources. Cleanup remains subject to the original ownership and retirement rules. |

Verify the host facts through the existing plan/readback and pinned SSH
adapters. The independent edge readback must bind the actual owned zone
names, registrable domains and certificate associations. The independent storage readback
must bind the actual bucket and prefix, including archive inventory scope.
The runner refuses missing review inputs, stale or substituted scope, and
overlap with the supplied production exclusions before making any adapter call.

`run_journey(attempt, allocation_bytes, reviewed, driver)` runs the
[fixed phase sequence](../../scripts/m3_12_droplet_journey.py) through a
driver supplied by the caller. An adapter's `submit` uses the original
scope, native lease and exact named phase. Its separate `readback` reports
the independently observed outcome and digests of the original evidence.
The runner checks the receipt against the durable intent and required phase
evidence. There is no command or adapter selection in the manifest.

A lost caller leaves a pending intent. Reopen the same attempt for readback;
dependent steps remain blocked while independent eligible steps can proceed.
For a phase with a recorded no-effect result, an explicit
`retry_not_applied=PHASE` requires fresh no-effect readback and records a new
dispatch linked to the first. Original intents, failures and receipts are
retained. Teardown depends on independently reopened original evidence.
Sequence completion describes the adapter workflow only. It supplies no
real-host or production qualification receipt.

Before any teardown submission, the caller reviews the exact destroy plan
for each enrolled host. The [teardown adapter](../../scripts/m3_12_droplet_teardown.py)
reopens the original cleanup authority and reconciles independent host, DNS,
storage, and grant readbacks. Missing original evidence blocks closeout.

The restore reboot is two ordered phases. The reboot first records a
changed destination boot while the source and destination ingress are both
closed. Reopening ingress is a separate phase, so a lost reboot response
can be reconciled before any delivery or restart of recovery. The caller
rechecks both pinned endpoints and supplies that receipt under the native
recovery lease. The installed receiver rechecks the locally enrolled role,
original fence, and closed local gate before writing the first immutable
receipt for the current boot.
Earlier offline attempts lack the new receipts and need a fresh fixture
attempt to exercise this sequence.

## Paired restore and separately enrolled drills

The optional `lowerduckpond-m3-12-droplet-pair-allocation-v1` format enrolls
exactly Source and Restore. Use the same reviewed predecessor, resource
readback, state and SSH bindings as the three-role allocation. Omit Fresh's
host, edge subjects, and storage. The original format retains all three roles
and its original dependencies.

For tenants created during the pair, review a
`lowerduckpond-m3-12-paired-routing-policy-v1` site policy with `runId`,
`invocationId`, `platform`, `tenantScope`, and `tenantSlugs`. Supply exactly two
distinct slugs in sorted order. The native create operation supplies each tenant
ID. Source and Restore derive the same disposable hostname from that ID and
the reviewed slug. Supply the approved slug as `tenant_slug` to the browser
helpers. The existing explicit tenant-ID policy remains available.

Enroll Source with a native lineage already initialized for the exact
run-owned Restic bucket and repository. The paired Source handoff checks the
local genesis and lineage against that locator before retaining the projection.
A copied predecessor cannot change repositories while retaining its old
lineage. The teardown seal requires evidence that the run-owned Restic target
is absent, and its inventory includes all bucket objects and versions. Keep
repositories with historical backups outside that target.

Keep the real public edge test in the paired attempt. Deploy synthetic tenant
content, verify the approved Cloudflare and TLS path, and capture the response
with `fresh_source_response` against the exact candidate. Back up those
tenants, close and verify the native Source fence, then restore the original
snapshot on the separately enrolled Restore. After Restore's reboot, use
`fresh_restored_response` with the exact recorded body digest and retain both
native request observations. Re-read the Source with `observe_fence` after the
restored response and retain `sourceStillFenced`. Reconcile only the two
original plans and their external obligations with `reconcile_teardown`.

Use a separate state key and enrollment for each independent drill. Retain
one `receipt` of the corresponding kind and one `teardown` receipt under
that run, candidate, scope, and invocation. Review all independently
observed provider and storage cleanup before signing off on teardown. Its
observation is the result of `reconcile_initial_retirement`.

| Receipt kind | Originals and scope of the claim |
| --- | --- |
| `fresh-reboot` | Enroll with `prepare_fresh`. Retain the pristine observation and exact dark guest and `inspect_fresh_dark` originals before and after reboot. The operation observation names the two dark receipts by `beforeSha256` and `afterSha256`. Confirm ingress stayed closed. |
| `portable-import` | On an isolated installed host, submit through the forced operator command and retain the exact selected guest observation, successful export, separate undeployed create, import request and result, and matching original and imported response body digests. Verify actual content and target policy over the host's trusted private TLS path. This covers portability between tenant identities on one host. |
| `capacity-overlap` | Use `inspect_capacity` during actual in-scope backup and worker activity. Retain the native samples by `firstSampleSha256` and `lastSampleSha256`, both units' same-boot monotonic intervals in `backupUsec` and `workersUsec`, and the independently reviewed memory, disk, and inode minima in `reserves` (`memoryBytes`, `diskBytes`, `inodes`). Review actual workload completion and reserve evidence. An idle sample does not qualify. |

Import records use the `guestObservationSha256`, `exportResultSha256`,
`createResultSha256`, `importRequestSha256`, `importResultSha256`,
`sourceBodySha256`, and `importedBodySha256` keys. None of the separate drills
supplies the paired public-edge, original snapshot, or source-fence proof.
The runner still takes explicit scoped operations and independent readbacks.
It supplies no default live executor and creates no provider resources.

### Package the approved observations

Keep the retained `journey-*` phase records in the paired private attempt.
Retain the independently verified documents as `evidence-<sha256>.json`
files, including the allocation's production exclusions, the native source
admission/launch chain, and the observations referenced by every committed
phase. Use canonical record digests and mode 0600. Pair readbacks use the
existing phase evidence labels. In particular, `originalBackup` identifies the
full `snapshotId` from the original native backup and `closedBoot` is the
native cutover record for the new Restore boot.

In `qualification-review.json`, pin `allocationSha256`, `admissionSha256`,
and `launchReceiptSha256`. The `pairedReceipts` map references the original
source-bound `functional`, `accounting`, and `teardown` receipts and their
actual observation windows. For each receipt, the observation digest binds
a map of phase name to its committed evidence digests. Functional covers the
phases through Restore's post-reboot readback, accounting covers
`retain-originals`, and teardown covers `teardown`. The `drills` map binds
each receipt kind above to the original `hostSha256` (the same reviewed host
record shape as the allocation), `resultSha256`, and `teardownSha256`.

Review the complete selection, including original windows, exact workload,
scope, and cleanup, independently of packaging. Run the read-only evidence
checks and append the resulting standard v1 seal and report locally with

```bash
uv run --frozen python -m scripts.m3_12_qualification_seal \
  "$PRIVATE_PAIR_ATTEMPT" --review-sha256 "$INDEPENDENTLY_REVIEWED_SHA256"
```

The printed digest identifies the report. The report retains the pair's
original functional and accounting receipts. Its final teardown receipt
binds the review of the pair and all independent runs. A repeat reuses the
original packaging time and never extends evidence freshness. The production consumer
still requires the original authorized evidence store and applies its
unchanged launch validation. Keep the three-role path available until the
paired and separate drill observations pass on actual qualification hosts.

## Native adapter checks

The [native boundary](../../scripts/m3_12_droplet_native.py) reopens the
approved allocation and exact persisted phase intent before preparing
a command. SSH reads use the same explicit host key and independently
recheck the full enrolled guest identity. Restore readback opens the protected
delivery through the existing destination adapter and requires its original
target before reading either native command result.

The Ansible preview reopens the one-host inventory, known-hosts file, and
dark stage file under the original handoff digests. It rederives the stage
from the authorized artifact or protected restore policy. The command
selects only the owned host and uses `site.yml --list-hosts`.

For the paired cold install, prepare the sealed delivery and Restore handoff
with `prepare_cold_restore`, `stage_restore_delivery` and
`prepare_install_handoff`. Retain the original backup at
`evidence-<originalBackup digest>.json` and the committed `backup-fence`
result referenced by the pending `cold-install` intent. Use a verified
SSH-only provider fence on Restore and retain the Source fence.

```bash
uv run --frozen --no-sync python -m scripts.m3_12_cold_restore_operator \
  "$PRIVATE_ATTEMPT" --source-review-sha256 "$REVIEWED_SOURCE_SHA256" \
  --identity-file "$DISPOSABLE_SSH_IDENTITY" \
  --restore-host-key "$PINNED_RESTORE_HOST_KEY_FILE" --artifact "$REVIEWED_ARTIFACT" \
  --installer-bundle "$PRIVATE_ATTEMPT/installer.zip"
```

Supply the separately approved Restore runtime credentials through the
`LDP_RESTORE_*` environment variables in the entry point. The command
reopens the exact backup, sealed Source fence, current Source fence
readback and enrolled cold Restore before running the native `site.yml`
locally on Restore. Use the reviewed Source bundle and original CA files.
The controller stages only the verified target, fence, and publication
records in the private runtime. Delegated preflight uses the temporary
digest-checked agent on Restore. The Source fence is checked again
after the play, and successful readback requires protected delivery,
closed Restore ingress, stopped Caddy and an absent certificate store.
The phase ends before invoking snapshot materialization. Reconcile a
submitted attempt using its immutable submission, recap or failure location,
exit and independent readback records before considering any new dispatch.

### A single non-launching installer check

Use [the witness](../../scripts/m3_12_installer_witness.py) from the
qualification controller outside the journey. Witness receipts confer no
Source, launch, Fresh acceptance or Restore authority. Keep the existing
plan, budget, TTL and teardown controls.

1. Build the host agent and installer bundle twice from the same clean
   revision as described below. Compare both hashes. Use
   `m3_12_installer_bundle.reviewed` with the pinned digest, archive
   and ordered public CA files. Construct `Installer(raw, ca_digests, "witness")`.
2. Reopen the one-host saved plan, project, SSH-only firewall, encrypted
   state and production exclusions. Use the independently bound Source-role
   allocation for the pinned `Endpoint`. Require a clean OS, no predecessor
   or selector, and a reviewed destroy plan for this run.
3. Fence web ingress and Caddy egress before staging synthetic origin TLS,
   the verified Caddy binary and an isolated archive. Supply local Restic
   storage and fixture-only credentials via the six standard lookups.
   Disable publication and recovery bootstrap. Keep web CIDRs empty.
4. Call `run(private_directory, endpoint, exclusions, artifact, installer,
   variables, credentials)`. The real site play runs twice under one owner.
   Only the first pass may change the host. Check both raw recaps,
   selected manifest, boot, gate, listeners, TLS and provider state separately.
5. In a new private directory call the same function with
   `repeat_only=True`. Interrupt the controller during a read-only task.
   Require no success result, a revoked lease, an empty action cgroup and
   absent bootstrap and runtime directories. Reopen the same binding,
   check state and run another zero-change repeat with a new owner.
6. Destroy only the reviewed resources. Verify absence for both provider
   IDs, original project membership and an empty same-lineage state.

For independent Fresh use `prepare_fresh` first, then
`run_fresh(attempt, endpoint, exclusions, artifact, installer,
variables=variables, credentials=credentials)` with phase `fresh` and
the separately approved Fresh profile and storage credentials. This reopens
the sealed one-host handoff, installs the exact candidate and calls
`inspect_fresh_dark`. Use a new Restic repository for this one-shot install.
The controller retains the namespace in `fresh-install-submitted.json` before
dispatch. After Restic initialization the leased Fresh play creates that
namespace on empty history and publishes the repository lineage through
the installed backup identity command. Only then can audit protection start.
Retain the original `droplet-fresh-observation.json` wrapper referenced by
both dark observations. Its embedded pristine guest must match the first
boot. The drill controller still owns reboot and acceptance.

For each independent workload, start with a **new** SSH-only Fresh enrollment,
state key and attempt at the same exact candidate. Before the install, apply
the reviewed [web drop](../../config/ansible/roles/host_recovery/files/restore-gate.nft)
with `nft --file` alongside the fixture's egress and UDP fences. Do not create
a restore marker. Independently verify the provider firewall, synthetic origin
trust, local Restic repository and isolated archive as for the Fresh drill.

Pass `private_drill="portable-import"` or `private_drill="capacity-overlap"`
to `run_fresh` with the same dark inputs. This records the single purpose
before installation. After the dark readback the controller takes a new lease
for the same host, boot, bundle and inputs, changing only the publication flag.
The guest rechecks the exact kernel drop on each action. The ordinary site
play verifies the existing repository and opens job issuance at the end.
No launch or ingress release is issued. The default Fresh path stops dark.

Recheck provider isolation and private TLS independently. Use the retained
guest observation from `private-drill-result.json` and collect the workload
originals above through the forced operator command. The install result alone
proves neither workload. On interruption, treat issuance as possibly open,
keep all fences in place and retire the original allocation. Do not retry by
editing the gate or reusing the host for another drill.

The [edge adapter](../../scripts/m3_12_droplet_edge.py) builds exact browser
origins, apex and wildcard subjects, and origin-pull identity inputs from
the manifest and original functional tenant fixture. Independent readback
must match both approved zone IDs and names, strict SSL, Always Online off,
proxied origin addresses and the expected certificate generation. The existing
browser assertions accept the prepared disposable scopes. Their historical
entry point keeps its existing host set.

The [storage adapter](../../scripts/m3_12_droplet_storage.py) derives the
regional HTTPS endpoint and exact bucket from the verified manifest. Restore
maps to the original source resources. The Restic locator uses the reviewed
prefix. The archive namespace is the native `archives/` prefix in a dedicated
bucket. Full-bucket inventory retains evidence of foreign names, versions,
delete markers and uploads. Restore rereads the original archive authority
and uses the native exact-version verifier. The injected client must be a
reader for that exact scoped bucket.

## Source bootstrap handoff

At `dark-stage` the existing driver prepares the exact source projection and
sends the non-secret handoff using the pinned host key. It binds the accepted
predecessor, candidate, current boot, original enrollment, and exact Restic
and archive locators. The receiver uses the staged, verified host-agent
artifact. It reopens the local identity and predecessor, and requires a dark
publication gate, stopped and runtime-masked Caddy, and the exact existing
kernel web drop before retaining any authority. An interrupted delivery keeps its marker and
cannot fall back to canonical Caddy subjects. A missing or uncertain receipt
does not authorize the converge.

The normal `site.yml` checks the handoff before running any roles. It compares
its effective storage inputs to the protected receipt and reopens the
projection, enrolled role and kernel fence. Dark convergence also verifies
the original boot and dark publication file. Enabled converge and repeat
instead require the complete native launch chain, its original local source
binding, the selected candidate and no rollback fence. The original handoff
remains required even if its receipt is missing from a host enrolled as the
source. Both branches keep ordinary web ingress closed. The check retains
no credentials. The operator supplies the scoped credentials from their
existing custody.

This handoff does not supply a real provider executor, perform the historical
M3.11 bootstrap or stop/fence the source. It does not change the native
production lease check. A live source converge from the accepted M3.11
journal still requires an operator path that admits a disposable successor
lease and exact stage. The launch check is a prerequisite for enabled
configuration under that authority. Source web ingress still needs its own
reviewed release operation. The restore-side release applies to the fenced
destination and cannot release the source. Real source start, edge, restore
and cleanup remain separate proof boundaries.

## Leased source operator command

The command below consumes the reviewed source packet and a pending
`dark-stage` intent. Keep the complete accepted predecessor and its original
observations in the attempt. Prepare the scoped Droplet, verified staged
artifact, current boot identity, stopped and runtime-masked Caddy, and the
exact kernel web drop before admission. Use the local installer for a new
disposable Source rehearsal.
Build the bundle in a private directory from the reviewed checkout after
synchronizing the locked workspace. The builder resolves hash-pinned Linux
wheels on the controller. The guest needs no package index or Git access
for the Ansible runtime. The site roles still perform their normal work.

```bash
uv run --frozen --no-sync python -m scripts.m3_12_installer_bundle \
  --artifact "$REVIEWED_ARTIFACT" --ca "$REVIEWED_ORIGIN_PULL_CA" \
  --output "$PRIVATE_ATTEMPT/installer.zip"
```

Independently verify the printed SHA-256 against a second build from the
same approved inputs. Bind it as `installerBundleSha256` in the packet
before reviewing the whole packet. Keep the same artifact and CA order
for both commands.

A paired allocation runs both passes under the same owner with separate
short-lived units and a fresh verification of the same bundle on each
pass. A legacy three-host allocation runs the first pass only.

```bash
uv run --frozen --no-sync python -m scripts.m3_12_source_operator \
  "$PRIVATE_ATTEMPT" --review-sha256 "$INDEPENDENTLY_REVIEWED_SHA256" \
  --identity-file "$DISPOSABLE_SSH_IDENTITY" --artifact "$REVIEWED_ARTIFACT" \
  --ca "$REVIEWED_ORIGIN_PULL_CA" --installer-bundle "$PRIVATE_ATTEMPT/installer.zip"
```

After the independent launch receipt commits and the journey opens the
matching intent, run the same Source command with
`--enabled-phase enabled-converge`. After committing that phase and
opening the next intent, run with `--enabled-phase enabled-repeat`.
Each reopens the original dark pair, selected artifact and protected
launch chain under a new lease. The guest web fence stays closed.
The repeat requires zero changes. Neither command issues a launch
or opens provider ingress.

Supply a second `--ca` only if its digest was reviewed in the ordered CA
list. `source-operator.json` is a canonical mode-0600 file in the private
attempt. It contains the format `lowerduckpond-m3-12-source-operator-local-v1`,
`installerBundleSha256`,
`manifestSha256`, the exact `predecessor` records as ordered `name` and
ASCII `raw` pairs, `predecessorBootstrapSha256`, the `sitePolicy` and
`sitePolicySha256`, `candidate`, `observedResources`,
`productionExclusions`, the independently verified Ed25519
`hostPublicKey`, ordered `originPullCaSha256`, original
`backupNodeName`, `operatorPublicKey` and `operatorPrincipal`.
It contains no credentials. Review the file's whole digest independently
of the command. Supply the already approved per-scope runtime credentials
through the six environment variables declared in the operator module.
The repository and archive bucket come from the reviewed manifest.

The remote owner takes the existing native lease primitive in the separate
disposable lease domain and delivers the exact handoff before issuing a
token. Each pass uses a new pinned SSH stream to transfer the bundle to the
fixed disposable systemd action unit. The verified staged agent checks
the lease, bundle, candidate and CA digests before acknowledging readiness.
Only then does the controller send the six scoped values on stdin. Keep
the SSH private key, provider and DNS administration credentials, state,
independent network checks and authorization records on the controller.

The guest runs the unchanged `site.yml` with only `m312-source` selected.
The artifact and public CA checks delegated to localhost now inspect
verified guest copies. Both inventory entries use `ldp_m3_12_local`. Each command and
transfer takes the native action lock and rechecks the lease, handoff,
predecessor, current boot, dark publication and closed ingress. The
recovery bootstrap stays disabled. Production connections are unchanged.

The controller maintains both streams while the play runs. EOF or 90
seconds of silence ends the play. The owner drains the unit before
release and verifies that the private runtime directory is gone.
The unit owns the unpacked runtime, token, inputs and Ansible scratch.
A local review cannot be submitted without its bundle or fall back to
per-task SSH. The earlier `lowerduckpond-m3-12-source-operator-v1` packet
remains readable for retained handoffs but cannot start a new converge.
Never switch paths to retry a submitted intent.

The paired allocation requires separate, independently enrolled Source and
Restore targets even when only Source will execute. A standalone installer
drill with one Droplet needs its own reviewed scope before provisioning.
Never duplicate a host record or supply an invented Restore identity to
satisfy the paired allocation. A standalone drill cannot issue paired
launch evidence.

The controller records the original scope, dispatch, state key, artifact and
handoff digests before dispatch. It retains each raw private single-host
recap before checking the command result and recap counters. The paired
repeat has its own context bound to the first recap and the owner lease
digest. Success requires a validated recap for each requested pass, owner
release and a pinned SSH readback of the same boot and selected artifact
with dark publication and no launch. Reconcile the retained original
record and submission marker after interruption. Preserve both authenticated
role-state snapshots for independent teardown.

The fixed guest launcher exposes native `launch` in the disposable action
unit. The command requires the protected attempt and original admission
evidence for the live lease. The native initializer owns the action lock.
The source gate admits enabled convergence only after verifying the native
launch chain with web ingress still closed. The source operator itself
ends at the dark result. Its `--prepare-launch-review SHA256` option reopens the
two timed recaps and pinned Source readback, then prepares an off-host
`source-launch-handoff-<sha256>.json` containing the admission, attempt binding
and prerequisite receipts. Supply an independently reviewed mode-0600
`source-launch-review.json` binding the two result digests, platform, native
lease, preparation time and component, transport and target-safety receipts
with their original observations. Preparing the packet cannot acquire a guest
lease or publish host authority. Authenticated delivery and a live native
check still gate launch. Enabled convergence and Source ingress release are
separate operations.

The two raw records are `source-converge-recap.json` and
`source-repeat-recap.json`. A changed repeat leaves both raw records
and neither success result. An interrupted stream may leave
only the submission and progress records. A return code of `-1` means
the controller received no terminal installer status. Independently
check the action cgroup, runtime directory, lease, pinned host identity,
boot, selected artifact, publication and ingress before reconciliation.
The `--prepare-resume` option requires a completed, validated pair. It
cannot resume a partial play or override a submission marker.

If Ansible exits unsuccessfully or its recap is rejected, read
`source-site-failure.json` in the private attempt. It records the actual
Ansible return code and the last task started in `lastStarted`.
`firstReportedFailure` records the first non-ignored failed or unreachable
event. Ansible may rescue that event and continue to a later task. Each
task identity uses an allowlisted source file and line. A missing event
is null. If the controller stops before recording the exit,
`source-site-tasks.json` retains the latest callback observation.

## Restore delivery and readback

Cold preparation binds trusted policy and the original source fence to both
enrolled hosts. For a launched snapshot, retain the original source
admission, launch intent, and launch receipt in the reviewed input custody.
The controller stages only the native policy, fence, original CA, destination
enrollment, production exclusions, and any original source launch chain.
Exact replay keeps the original protected bytes.

The native role closes recovery ingress before installing the publication
view. A retained file must already have the expected bytes, owner and mode.
The role rereads the delivered digests using the verified installed artifact
and the destination's actual enrollment. The native coordinator requires
that proof before working on a scoped restore. The controller can also
join the fixed native delivery and status readbacks across the same pinned
host and boot. The resulting observation stays private and carries no
qualification or publication authority by itself.

## Installed destination witness

The existing `restore-reconstruction` group already runs a fenced source
and a distinct cold destination through real Ansible, Restic, systemd and
installed archive reconciliation on the owned Docker and MinIO fixture.
It checks closed ingress from a peer before recovery, exact restored state
and archive readback, and completed recovery after a destination restart.

The [installed destination test](../../config/ansible/molecule/m3_8/tests/test_restore_reconstruction.py)
also passes an internally consistent copied Droplet bundle to the actual
verified installed artifact. The native workstation-style record checks
accept the bundle and the destination readback rejects its Docker identity.
This probe uses a private disposable path and leaves the real restore
policy, fence and publication view untouched. The test rechecks closed
ingress, then finishes the existing restore journey.

A positive Droplet delivery, launch, activation, or reboot receipt requires
a real independently enrolled host. The installed fixture continues to
produce evidence for native restore behavior and rejection of copied
authority. Its container restart and MinIO observations occupy installed
proof slots only.

## Original observations and interrupted preparation

The controller keeps the first source and destination observations and their
scope immutable. If the SSH caller loses the result while preparing the pair,
repeat the read-only preparation using the same attempt, endpoints and
exclusions. The controller rechecks the original host identity and installation
state. A changed boot can be recorded separately when those checks agree.
A changed host or installation state requires investigation before continuing.

Later boot, dark install and restore readbacks retain the original closed guest
record under its content digest. The private install handoff receipt also binds
the inventory, stage variables and known-hosts file to the original target.
A successful readback records only what the host reported at that point. Recover
a lost Ansible or native action result from the original task or journal before
submitting another mutation.

## Capacity samples

The controller's `inspect_capacity` operation samples an enrolled host through
the same pinned SSH endpoint. Each private sample binds the original target,
realized platform and selected artifact, boot identity and monotonic interval.
It records memory headroom, swap and OOM counters, CPU pressure, the ordinary
block and inode view excluding root reserve, and readable cgroup counters and
limits. Absent service cgroups and unavailable optional counters remain null.
Cgroup memory peaks include kernel-accounted memory such as file cache.

Take allocation samples separately from the faster point reads. The allocation
sample walks the release filesystem to count blocks and inodes with each
hard-linked inode counted once. Use these reads at workload boundaries so the
tree scan does not dominate the overlapping workload. Qualification still needs
a correlated measurement of the approved overlapping workload, process RSS,
enforced worker and parser limits, and actual block and inode reserve outcomes.

## Initial allocation teardown review

The [retirement guard](../../scripts/m3_12_droplet_cleanup.py) captures the
original review, state and independent provider facts for one initial host.
It checks an independently reviewed destroy-plan digest and role-specific
state key, matches the original resource bytes, and accepts only deletion
of that exact Droplet, attached firewall and project membership. A changed
allocation or additional resource needs a new reviewed disposition.

If a caller loses the result, retain the original allocation and plan
and reconcile the exact state key and provider identities. The offline
reconciler requires the observed state digest and independent absence of
the Droplet, firewall and project membership before it records absence.
Any surviving or unverified observation remains unresolved. This covers the
initial host allocation. Edge, DNS, archived objects, credentials, and
their own teardown evidence remain separate obligations.

OpenTofu 1.12.6 renders an empty role as a compact JSON object containing
only the display format. Retain that exact display with a separate
authenticated state observation for the same key. The observation records
the state version from the decoded encrypted snapshot, the original and final
ciphertext digests, and advancing serials on the original lineage. The
original display digest binds the prior snapshot to the reviewed allocation.
The independent provider readback binds the observation digest and still
requires absence of the exact Droplet, firewall, and membership. The
[compact-state adapter](../../scripts/m3_12_droplet_empty_state.py) retains
these fields without adding a version to the display or retaining raw state
and variable check details.

The [journey teardown adapter](../../scripts/m3_12_droplet_teardown.py)
reopens the scope and cleanup authority retained with the original evidence
before accepting a per-host destroy plan. Its reconciliation joins the three
native host absence proofs with independent DNS, storage and original grant
observations. The native fixture driver binds the original observations to the
committed result and revalidates them on restart. It retains only the exact
allowlisted empty state, scoped provider readback, and external identity and
evidence digests. Unverified or surviving resources stay unresolved. A designated
archive retention requires the original custody evidence, even if the
corresponding bucket is now absent. The adapter verifies observations and
prepares no provider deletions.

## Evidence still required

The component tests exercise pinned client configuration, deterministic
staging, state and provider substitutions, native readback, and activation
gates. The remaining real-host journey needs authenticated provider captures,
protected host-key provisioning, an accepted M3.11 source with its exact
bootstrap inputs, and separately owned restore and fresh targets.

The dependency runner and adapter boundaries are exercised offline.
[ADR 0023](../adr/0023-separate-reusable-slugs-from-tenant-origins.md#disposable-qualification-exception)
permits one disposable HTTPS presentation for each specifically enrolled
test tenant. The reviewed site policy pins the exact derived origins and
the two owned domain scopes. The native renderer projects only HTTP matchers,
redirect targets, logging names and TLS subjects. It retains the original
logical route-state digest separately from the projected generation digest.

The source and cold destination must reopen the same allocation and
presentation. The controller seals the cutover only after it verifies
the original restore fence and observes the exact native drop rule on both
pinned boots and inactive source Caddy. It refuses future source projection
and requires the matching cutover before preparing the destination payload.
After reboot, the restore coordinator keeps ingress fenced while starting and
verifying the selected Caddy runtime against the current tenant routes. It can
recover a failed systemd unit once for that boot after cutover verification.
Startup or verification failure leaves ingress closed and activation pending.
The browser proof distinguishes retained local storage from a new TLS
request. The pinned SSH probe correlates its unique marker to one Caddy
access entry in the restored host's current boot. Only the proof fields
leave the guest. Raw journal entries and request headers stay on the host.

The installed Caddy runtime reads only the nonsecret projection in
`/etc/caddy/disposable-routing.json` (root-owned and read-only to Caddy).
The privileged start hooks compare it to the protected role and locally
reobserved enrollment. Cold restore builds that file from its reviewed
destination policy and independently verifies the original projected source
generation. TLS verification uses the reviewed disposable subjects. Ordinary
installs have no projection file and follow the existing canonical path.

Recovery requires the original source fence and an immutable cutover
receipt for the destination's current boot before starting Caddy or
opening public ingress. After reboot, the installed gate closes ingress
when the prior boot's receipt no longer applies. Renew the receipt only
after pinned readback of the fenced source and the still-closed destination
kernel rule. Retain old receipts and resume the completed destination
recovery to clear the gate through the existing activation path. Native
status reports activation pending while either the current receipt is
unverified or the kernel gate remains installed.

Native provider apply is still refused. The local fixtures exercise actual
generation selection, recovery admission and the installed boot script with
synthetic host identities and firewall calls. The qualification root presently
owns only the initial host resources.

The real-host sequence remains to be proven from the accepted predecessor
through upgrade, interruption and reboot, the full lifecycle and actual
Spaces access, and a separate cold restore with exact archive versions,
closed ingress and original evidence retained before teardown. The independent
fresh installation needs its own receipts. Provider operations and edge and
storage exercises require reviewed disposable authorization.
