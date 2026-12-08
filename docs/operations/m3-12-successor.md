# M3.12 successor rollout

`just m3-12 prepare PATH` reads a pinned production successor proposal and
its phase views from a private journal without applying it.

The successor uses the original accepted M3.11 record chain as a predecessor.
Keep that chain and its selected namespace intact. The new transaction binds
its own lease, reviewed candidate and configuration for each authorized phase.

## One-time production canary

Trey authorized a two-tenant canary on production Droplet `593949487` in
decision `Sentinel_c1a03d66ef1c819188af86d6dbc24b64`. The reserved
transaction is `01a21d1c-672f-7111-83be-f9a37c3bc632`. Keep its original
journal through interruption and rollback. Customer admission stays closed.

Before preparing that transaction, an independent reviewer must reopen the
candidate revision and archive, production target and state, accepted M3.11
chain, and original proposal. Bind those identities in a canonical
`first-canary-decision` from the M3.12 schema. Record the production machine,
DMI and SSH public key digests, dedicated operator principal, the two exact
synthetic create requests and their reserved rename slug. Retain the risk list
from the schema. Use the decision's canonical SHA-256 as the transaction's
`authorizationSha256` and retain its bytes as `evidence-<sha256>.json` in the
protected successor journal. `just m3-12 prepare PATH` reopens the decision for
review. A preview grants no lease.

Use the original action lease and a `lowerduckpond-m3-12-first-canary-invocation-v1`
invocation with the transaction, invocation, lease and current preflight
identities. Supply a `first-canary-admission` with that decision and all nine
direct production receipts. The native launch action compares the committed
post-dark-repeat backup verification, including the separately fenced restore,
before creating the launch. Enabled convergence installs the isolated worker
view. Rollback and reactivation use the existing history-aware controller.

For follow-up jobs resolve the tenant ID from its original successful create.
Bind the exact canonical request, including any artifact, in the protected
`canary-job-<correlationId>.json` for that job. Its four fields are `format`
(`lowerduckpond-m3-12-first-canary-job-v1`), `authoritySha256`,
`createCorrelationId` and `requestSha256`. Use the ordinary forced-command
operator and retain its original correlation and result. After both tenants
are retired and all jobs and owned archive versions are accounted for, close
issuance by sealing `canary-closed` in the original successor journal. Keep
the launch, authorization, audit and rollback history. Customer opening requires
a separate decision and implementation review.

The installed `successor-rollout` case builds the accepted M3.11 source from
Git and uses the existing corrected bootstrap harness to complete the dark
rollout on the owned fixture. The case retains
its original journal. The case then stages and repeats the new candidate
dark, initializes the existing root-owned launch record and verifies its exact
retry, and converges and repeats enabled. It exercises physical rollback and
same-policy reactivation through the native Caddy selector and issuance gate.
It interrupts the owned action after selector handoff, checks that issuance
stays closed, and reconciles the original rollback under a fresh lease.
After an actual fixture reboot it checks
issuance and reads the original launch bytes from a new native Restic backup.
Each converge uses the verified SSH
transport to the same owned Docker fixture. The installed admission has no
authority for a Droplet or production host.

The hosted successor uses the 90-minute runner resource tier shared with
`production-rollout`. In the same CI run, the production rollout completed in
40 minutes 42 seconds, and the successor reached its former 45-minute ceiling
inside the before-reboot witness. Two measured converge/idempotence phases on
that runner took about six minutes together. The successor adds two such
pairs, launch and rollback checks, reboot, and Restic readback after the
predecessor flow. The runner ceiling leaves room for that work and fixture
accounting. It does not participate in any readiness or acceptance decision.
[Measured CI run](https://github.com/lowerduckpond-net/lowerduckpond.net/actions/runs/44925792356)

The installed diagnostics include `m3-12-successor-progress/*.json` with fixed
stage names, timestamps, and started or completed status. A started record
without completion identifies the last observed operation and leaves its
result unresolved. The files contain no command output or credentials and
carry no qualification authority.

The initializer uses the canonical pre-enablement admission, same original
intent, and existing descriptor-relative publication primitives. Publication
on a successor requires the independently reopened launch and namespace.
Restoration of successor launch authority requires its original admission,
intent and receipt as well as the backed-up record. The installed workflow and
local contract vectors confer no provider, production or restore authority.

The native production entry point is `m3-12-successor-action`. It reads the
root-owned proposal and verifies the staged candidate before importing any
candidate code. The installer can stage a verified artifact with
`--stage-only` while preserving the existing selector. Ansible uses
`ldp_m3_12` only for a host with the native transaction. Its SSH and piped
commands remain inside the distinct, descendant-tracked successor action unit.
The original M3.11 journal and its legacy connection stay separate.

The native action consumes a protected enrollment, proposal, current
invocation and independently observed readback. The current invocation must
bind the current lease and production preflight. The `start` and `reconcile`
operations consume exact phase readback. `launch` also requires the original
committed final-backup verification observation, exact pre-enablement
admission and its nested complete-disposable proof. The provider and live
evidence producers belong to later slices and are required before this path
can act on a real target.

`rollback` requires a scoped decision at the original journal head.
`resume-rollback` reconciles that same decision under a fresh verified
invocation. Rollback fences issuance under the ordered publication and
tenant-state locks, preserves intent and launch bytes, and confirms the
compatible original Caddy generation before completing. Reactivation
requires the completed dark effect and a fresh same-policy decision.
The fence remains until native readback succeeds, including across caller
loss. Tenant history, retained lifecycle work, or an unrelated active
generation closes the rollback path.

## Interrupted first dark-staging pass

The pending dark recovery launcher is separately reviewed and staged. It uses
the exact original transaction and candidate archive, the ordinary native
owner, and the same descendant-tracked action unit. The recovery lease can
bind one exact pending `dark-staging` head after the predecessor has drained
and its verified artifact is still selected. A durable binding belongs to one
fresh invocation and owner. If that owner is lost after binding, retain the
pending head and get a new recovery decision.

Review the original transaction, target, candidate, platform, pending phase
receipt and configuration, current boot, recovery package, and the measured
partial effect together. The partial-effect JSON records the protected
`/usr/local/libexec/lowerduckpond/host-restore-gate` and
`/etc/systemd/system/lowerduckpond-restore-gate.service` in that order. Each
entry pins its path, numeric mode, SHA-256 and decimal nanosecond mtime string.
Keep the canonical partial-effect and approval records as root-owned `0600`
`evidence-<sha256>.json` files. Use
`lowerduckpond-m3-12-dark-recovery-partial-effect-v1` and
`lowerduckpond-m3-12-canary-dark-recovery-approval-v1`, respectively. The
approval fields are defined by `reviewed_pending` in the recovery package.

The fixed `m3-12-canary-dark-recovery` launcher reads the approved package from
the protected journal's `recovery-packages/<package-sha256>.py`. The directory
is root-owned `0700` and the package is root-owned `0600`. The launcher
authenticates those bytes and verifies the pinned candidate before importing its
native controller. Use the original owner operation and pass the independently
reviewed approval SHA-256 with each recovery action. The new owner must remain
live through the ordinary dark repeat, native backup and inert restore proof,
and any later launch checks.

`observe` returns native leased guest readback with the recovery binding
inputs. Use that readback with the existing invocation-packet preparation and
independently reviewed current policy. `bind` reopens the resulting receipt by
its reviewed digest and reobserves the guest before publishing the new
invocation and binding. In a missing-pin recovery, `pin-predecessor` consumes
the digest of a protected review that binds this recovery approval and exact
pending transaction and head to the independently measured platform-only Caddy
generation and manifest. It verifies the selected and loaded generation and
writes the native predecessor pin once under the action lease. `pending`,
transport `action` and nested `gate` reopen the binding and pin review against
the same head. `finish` requires the separate
recovery recap context, the recorded configuration gate, drained descendants,
and fresh readback of the selected candidate, dark health, backup configuration
and absence of tenant or launch effects. It appends the dark-stage commit
after the original pending receipt. Use the ordinary dispatcher for later
phases under the same owner. Customer admission stays closed.

The controller saves the timed recap locally. When the resulting recovery
commit needs to feed first-canary admission, pass the existing canonical
approval bytes as `RecoveryPass.reviewed_approval`. The controller verifies
their digest and pending head and sends a timed recap only to the exact
timed-capable package pinned in that approval. Legacy recovery packages
receive a raw recap. Their commits lack the durable play interval required
by `first-canary-retain-recovered-dark-stage`.

The offline native qualification runner is
`tests/infrastructure/qualify_m3_12_canary_recovery_vm.sh`. It takes the
locked base candidate archive, an Ubuntu 26.04 QCOW2 image, and the
emulator's `usr` directory. Set `M312_FIXTURE_CADDY` to the retained offline
Caddy binary. The runner verifies its digest before boot. It uses the
repository's locked `.venv` and retains each run's console log under
`.artifacts/m312-native-recovery/`. The guest has no network adapter. It uses
fixture provider and repository observations, a real Caddy service for the
rollback-pin and rollback checks, and an actual Ansible recap from a scoped
play under the installed native systemd action and owner.

## Disposable Droplet admission

The P4 enrollment producer compares the reviewed OpenTofu allocation with
independent provider readback, guest metadata, and the pinned Ed25519 SSH
identity. It derives a `disposable-droplet` target and a separate enrollment
that binds the run, selected allocation, protected production exclusions,
machine ID, system UUID, and SSH public-key digest. The root adapter consumes
these canonical records, along with a protected launch-attempt record for the
current lease. It checks the connected Droplet's public IPv4 and ID before
passing the original admission to the common launch writer.

After launch, publication reopens the immutable launch chain and checks the
same local host identity without querying the network from a sandboxed
worker. An active controller is required for launch. The already committed
publication record survives controller release. Conflicting local production
or installed authority, revocation, or changed host facts close this path.

The component fixtures exercise this boundary with simulated provider
observations and a real local lease and launch record. The controller must
still establish the provider and SSH observations, distribute the protected
records, and prove the required read-only identity and authority view inside
the real worker sandbox. These fixtures confer no real-provider authority.

The Droplet worker and emergency reconciler mount the dedicated protected
`droplet-publication` directory and three local identity files read-only.
Systemd also passes an enrolled worker the current boot ID as a single read-only
unit credential. A completed projected restore needs that identity to reopen
its exact cutover receipt. The worker retains its restricted proc view.
The private controller attempt and prerequisite receipts stay in the parent
outside both service views. Revocation and the publication fence belong in
the dedicated directory so a worker sees changes through the existing mount.
Standalone installed Docker and production successor layouts keep their
existing selection path.

On a verified local Docker daemon with a cached Ubuntu 26.04 Molecule systemd
image, run the offline worker witness with
`uv run --frozen python -m scripts.check_m3_12_worker_view IMAGE`. It builds
and verifies the locked artifact, renders the actual worker unit, and runs
the installed gate after the unit's normal sudo transition. The guest has no
network or host binds. The witness checks a valid identity, missing and
mismatched identity, revocation, read-only mount flags, and exclusion of the
controller directory and SSH private key. Its Droplet facts are synthetic.
The witness queries the booted systemd manager on its private connection.
Each start must produce a fresh test-only stop receipt after the sandbox
checks reach the gate. The receipt records the actual worker exit even if
systemd has already unloaded the unit. Identity and revocation cases must
report the launch-authority denial from the gate.

### Pinned SSH preparation

The P4 controller accepts two independently reobserved allocations and the
Ed25519 host keys from their authenticated provisioning chain. It records
the exact source and restore scopes in the private attempt before connecting.
Each read uses a fresh SSH connection to the approved numeric IPv4 address,
a private single-host key file, and the caller's approved client identity.
The transport disables forwarding and reuse of prior SSH sessions.

The controller runs a fixed standard-library probe over SSH stdin. This
lets the cold restore target report metadata, local identity digests, boot
identity, and selected state before installing the candidate. Both roles
must match their original provider allocation and SSH pin. Preparation
requires an independent restore host with no selected artifact, no launch
record, and publication absent or dark. The controller seals each role's
observation separately so a later transfer failure preserves the first
receipt. Repeated preparation compares the retained originals.

Boot inspection reopens the same approved role and preserves the original
preparation. A changed boot digest on the same host is an observation.
A full reboot assertion still needs the approved operation and service
readback. Provider provisioning, protected enrollment delivery, paired
restore, and ingress verification remain separate controller phases.

For cold restore, the controller reads the protected input directory through
the native bootstrap preflight. It verifies the canonical recovery policy,
the original source fencing receipt and the original origin-pull CA digests.
The machine identities must match the independently observed source and
restore hosts. The controller retains the exact snapshot and input digests
separately from the successful same-host cold readback. The restore journey
still needs repository and archive reads, live fence and ingress verification,
and materialization.

Native reconstruction preserves the original launch and namespace. The
source launch receipt retains its source target binding even when all
original bytes are recovered on the destination. For a launched snapshot,
keep `source-admission.json`, `source-launch-intent.json` and
`source-launch-receipt.json` beside the protected recovery inputs. The
controller validates the original launch chain against the source enrollment,
snapshot policy and namespace. After cold destination readback, it seals
`droplet-restore-target.json` as the native target policy. Its versioned
`dropletRestore` scope binds the source and destination targets and original
launch receipt. The native journal retains that scope alongside the exact
snapshot, source fence and policy. A dark snapshot has no launch receipt
and can only recover with publication disabled.

The destination reads its own root-owned enrollment and the source's original
admission, intent and receipt in the publication view. The native coordinator
rechecks the completed journal, original launch and namespace, destination
identity and selected artifact before setting publication and committing
admission. Ingress cleanup and boot reopen the same proof. The publication
gate requires completed destination admission for the restored source receipt.
The source receipt and restored launch bytes keep their original identity.
The [disposable preparation guide](m3-12-qualification.md) describes protected
delivery and readback through the native role. The installed destination
journey still needs real-host evidence.

Fresh installation uses a separate attempt and pins the reviewed artifact
digest before connecting. The controller requires publication configuration,
artifact selection, and durable launch to be absent before recording the
fresh role. Dark readback verifies the selected content address, dark
publication and absence of launch on the same host and records its boot ID
digest. The installed journey still needs artifact integrity, service health
and real reboot and activation evidence.

Normal CI runs the worker service witness in a separate GitHub-hosted job
when installed selection includes successor rollout. The job builds the
Ubuntu 26.04 systemd fixture and runs the worker with the guest network
disabled. CI synchronizes all locked workspace packages before starting the
witness. The Ansible aggregate requires it alongside the other
selected checks. The witness uses synthetic Droplet identity inputs.

### Owner loss after recovery bind and pin

An owner loss after bind and pin can use one independently reviewed successor
claim. The new approval uses the recovery approval format and adds a
`successor` object. Construct it from authenticated readback with
`successor_anchor`. It binds the original head claim, approval, preflight,
invocation and lease, and the exact original pin and review link. The outer
approval also binds the unchanged transaction and pending head, the newly
reviewed package, current boot and measured partial effects. Retain the
original package, approval, invocation, binding, pin and review link.
Stage the reviewed successor package under its own digest.

Use the existing native owner and action unit. Owner acquisition fences the
previous token and drains the old action cgroup. Under the new owner, obtain
fresh independent policy and leased readback, review the exact new preflight,
then bind. The guest checks the original pin against running Caddy before
claiming the successor slot. It appends only
`dark-recovery-successor-<pending-head>.json` for the new binding and refuses
a different claimant. The successor uses the existing pin and a new
binding-derived gate and recap. An identical same-owner binding retry is
idempotent. Preserve every claim when renewing authority. A replacement
decision names the current tip in `replacesBindingSha256`.

If dark staging is still pending after the exact enrolled successor was
selected, use the reviewed candidate-selected recovery package. The replacement
approval includes `selectedCandidate` with `artifactSha256` and a finite
`activeCustodySeconds`. The new owner must measure the original loaded generation
and pin, absence of a Caddy startup intent, protected partial effects, exact
selected artifact and unchanged repository before bind. The original intent
still records the predecessor selector as measured when that intent started.

Run the guarded full play against the existing pending phase. Ansible checks
the earlier roles against the installed state and provides a fresh recap under
the replacement owner. Starting at an individual Caddy task would skip the
configuration guard, role dependencies and registered values. Keep the real
recap and original journal history. Continue with the same owner through the
zero-change repeat, final backup and scratch restore, one launch, enabled
convergence and repeat, and synthetic tenant closure.

#### Hold the replacement native owner independently of the client

Use the reviewed, installed `m3-12-recovery-owner` launcher on the guest.
It wraps the existing native `owner` protocol and holds its control pipe
inside a dedicated transient systemd service. The original bind-and-pin
stager does not cover this launcher and must not be rerun after pinning.
Stage the reviewed launcher and fixed stager from the protected operator
packet, then run the stager through the existing pinned administrative
route. The stager verifies the original installed candidate and its
enrollment, checks the launcher digest, and installs root-owned mode 0755
bytes without replacing a conflicting file. This does not start an owner.

```sh
sudo -n /usr/bin/python3 -I -B "$REVIEWED_OWNER_STAGER" \
  3ce7c11db1aa07f6d8cd226de727f36b930d54ec6821176961982d4fa125d83a \
  "$REVIEWED_OWNER_LAUNCHER"
```

The stager source is `scripts/stage-m3-12-recovery-owner`. An independently
reviewed decision must provide the maximum active custody interval. Use
the interval justified by the remaining evidence validity and recovery
scope. This is a bound on unattended authority, with no readiness or
playbook timeout. A reconnect never extends it.

The production owner expired after four hours while dark staging was still
running. That attempt measures an incomplete dark pass. In the completed
disposable run, the dark repeat, enabled convergence and enabled repeat took
about 2h22m, 2h48m and 3h respectively. Twice their combined duration is
about 16h20m. For the selected-candidate continuation, a proposed 28h custody
interval includes that headroom plus allowances of 8h for guarded dark staging,
1h for final backup and scratch restore, 30m for activation and one launch, and
2h for both synthetic tenants and closure. Those allowances are planning
estimates. Review the exact interval against the current evidence lifetime and
remaining phases. Release the owner when the work completes or a gate fails.

Use the independently reviewed interval in `RuntimeMaxSec` and verify the same
interval in the controller's owner readback. For a selected-candidate recovery,
set `activeCustodySeconds` to the equivalent value in seconds. The package
checks the active unit's interval at staging and leased readback before bind.

```sh
sudo -n /usr/bin/systemd-run --quiet --collect \
  --unit=lowerduckpond-m3-12-recovery-owner.service \
  --property=Type=notify --property=NotifyAccess=main \
  --property=ExitType=cgroup --property=KillMode=process --property=Restart=no \
  --property=TimeoutStartSec=infinity --property=TimeoutStopSec=infinity \
  --property=RuntimeMaxSec="$REVIEWED_ACTIVE_CUSTODY_INTERVAL" \
  --property=RuntimeDirectory=lowerduckpond-m3-12-recovery-owner \
  --property=RuntimeDirectoryMode=0700 --property=UMask=0077 \
  /usr/local/libexec/lowerduckpond/m3-12-recovery-owner
```

Wait for the service to be active. Only then use the root-only mode-0600
`/run/lowerduckpond-m3-12-recovery-owner/token` through the approved native
controller. Keep the token out of logs, receipts and terminal output.
Record the reviewed decision and active interval, systemd invocation ID,
and lease digest in the protected evidence. On client reconnect, verify
that same service invocation and lease before any further action.

Explicit release is
`sudo -n /usr/bin/systemctl stop lowerduckpond-m3-12-recovery-owner.service`.
Both stop and the guest-local runtime limit close the native control pipe.
Native release fences the token and drains the fixed action cgroup. Let
that drain finish and verify owner absence and a drained action before
recording release. The runtime limit starts the release procedure. An
already-running guarded action can finish before the native lock allows
revocation.

`KillMode=process` intentionally lets the native child handle EOF even if
the supervisor dies. `ExitType=cgroup` tracks the child through that cleanup
and systemd removes the private runtime directory when the service ends.
There is no restart, automatic reacquisition, or boot enablement. If
release cannot be verified, preserve the first failure and independently
read back guest owner and action state before any further action. Never
restart this unit to recover a bound lease.

#### Publish successor inputs and the final-backup start readback

Use the separately reviewed fixed `scripts/m3-12-recovery-custody` helper
inside the existing root native action unit, under the verified replacement
owner. Supply the exact enrolled artifact digest and a protected copy of
the recovery package bound to this successor approval. The helper verifies
the installed artifact and exact package before loading the native checks. Use the
approved protected controller route for all inputs and keep the token out
of terminal output and receipts.

* `stage <artifact> <package-path> <held-token> <approval-sha256>` consumes
  the canonical, independently reviewed successor approval on stdin. It
  reopens the original binding, preflight and original pin link, checks
  current effects and loaded Caddy, then publishes only the digest-named
  package and approval. This works with the original pin present.
* Take a fresh leased observation and independently review the exact
  invocation packet produced by the existing compiler.
  `packet <artifact> <package-path> <held-token> <approval-sha256>
  <reviewed-source-directory> <receipt-sha256>` reopens and checks that
  packet against native readback and copies its two files without
  replacement to the exact lease directory. Continue with native
  `bind`, then the normal successor gate and finish. This helper does
  not bind the packet itself.
* After the verified same-owner dark-repeat commit, run
  `backup-readback <artifact> <package-path> <held-token>`. It checks
  the drained action, same invocation and lease, fresh authority, dark
  and empty tenant/launch state, selected artifact and protected backup
  configuration. It publishes the measured evidence and
  `phase-readback.json` without replacement. Use ordinary native
  `start` for final-backup-verification. Only
  `first-canary-final-backup` can verify and commit the exact captured
  snapshot and inert restore. The readback alone is no backup or restore
  proof.

#### Continue the enrolled canary after recovered dark staging

The enrolled archive can retain a raw recap and verify its final backup. Its
ordinary dispatcher predates the later activation and admission producers.
For this archive only, the reviewed custody helper supports
`post-dark <artifact> <recovery-package> <held-token> <reviewed-directory> <operation>`
in the same action unit. It reopens the reviewed approval, timed dark-stage
completion and preflight, verifies that the same invocation and lease still own the enrolled
artifact, and checks the exact main source digests before loading the reviewed
implementation. Keep the installed archive, journal, and rollback target in
place.

The protected review directory holds the custody helper, the timed recovery
package and the exact `scripts/m3_12_native.py` and
`scripts/m3_12_canary_recap.py` files from commit
`4fc48aa98a84825cc6cb7b05593560c11a489ebd`. The native loader verifies the latter
two files as root-owned mode `0600`. Obtain those bytes from the pinned commit
even if later controller source has changed. Do not put a new archive or newer
modules into the installed candidate.

After recovery `bind` and before the dark play, run the reviewed custody helper
as `entry-receipts <artifact> <recovery-package> <held-token> <reviewed-directory>`
in the same action unit. Include the original `proposal.json` in the protected
review directory with mode `0600`. The helper reopens the bound recovery
preflight and pending lease. It preserves the original observation times for
the installed component and transport/bootstrap checks, the accepted
predecessor, and the exact successor proposal and lease. Save the four returned
receipt digests. The component readback covers the enrolled artifact on the
bound host. Retain CI and component regression results separately.

Retain the recovered dark-stage receipt with
`first-canary-retain-recovered-dark-stage`. Start dark repeat through custody
and use the reviewed playbook controller with `DarkPass.post_dark_directory`
pointing at the approved guest directory. Its ordinary Ansible action and gate
still use the enrolled dispatcher, while the repeat's pending and timed finish
go through custody. After the zero-change repeat, use custody `start` to record
the final backup intent. Run `first-canary-final-backup` through the enrolled
dispatcher. Under the same owner, custody `start` and `reconcile` record measured
activation preparation with the intact rollback pin and exact sealed backup.

After activation preparation commits, run custody
`first-canary-retain-target-safety`. It measures the same lease and boot, dark
health, empty tenant work, selected artifact, intact rollback pin and absence
of launch effects. It links this measurement to the bound live preflight and
returns the target-safety receipt digest. The reviewed
`first-canary-prepare-admission` command takes the four entry digests, both dark
digests and this target-safety digest on stdin. It also reopens the bound live
preflight and committed backup.
Once the complete admission is verified, custody accepts the native launch
`start`, `launch`, and `reconcile` commands. Reconcile the original durable
receipt if the launch acknowledgement is lost. Keep the native action owner
until the relevant gate is complete.

After durable launch commits, custody `start` records the enabled-convergence
intent. Use `m3_12_canary_playbook.complete_pending` with the same lease and
`DarkPass(..., post_dark_directory=..., enabled=True)`. The controller reads the
protected pending intent with `first-canary-pending-enabled`, runs the enabled
play through the enrolled connection and gate, then submits the original timed
recap to `first-canary-finish-enabled`. Start and complete the enabled repeat in
the same way. The host compares the existing launch, worker projection and
rollback pin and requires a current publication and health readback. The repeat
also requires zero changes. Keep the controller evidence for both passes.

Run custody `first-canary-start-jobs` before submitting the two approved
synthetic creates. Use the ordinary operator and per-request protected grants
for one deploy, archive and delete of each returned tenant ID. Verify the
published synthetic content while it is present and preserve that evidence.

Run `first-canary-close-issuance` under the same owner after both deletes. It
checks the exact creates, their follow-up grants, terminal jobs and audit
records. The installed archive cleanup service rechecks both retired keys.
The action then reopens the results and verifies empty tenant, lifecycle,
route, release and staging state under the issuer's lock before storing the
write-once `canary-closed` accounting receipt. A retry reopens the same seal and
compares the protected state without repeating the archival readback. The seal
retains the original launch and rollback pin and ends synthetic issuance.
Customer acceptance stays closed.

A refused or interrupted write leaves any completed immutable publication
in place. Preserve the first failure and inspect the protected records.
Byte-identical replay before a claim can reuse those bytes. Stop on a
conflict. No recovery operation here changes admission or launches.
