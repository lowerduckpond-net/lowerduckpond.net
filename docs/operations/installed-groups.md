# Independent installed checks

Use `just check-installed-group CASE` after `just setup`. Each case creates a
fresh owned systemd host and MinIO service, installs the same artifact as the
complete qualification, and checks idempotence on its source configuration. Production
admission and service resource limits remain unchanged. The controller must
reach the fixture's published SSH port. Run parallel cases on separate runners;
the fixtures share a host kernel's loop-device pool even with distinct names.
Molecule pipelines Ansible modules through its Docker connection to reduce
per-task transfer overhead.

Normally a Unix Docker socket and the controller share loopback. If the socket
is forwarded to a Docker daemon in a different network namespace, independently
verify the daemon address and the source address observed by a disposable guest
through a published port. For a run-owned local MinIO fixture only, set
`LDP_QUALIFICATION_UNIX_PEER_ADDRESS` to that verified numeric daemon address.
The fixture derives a single-host source CIDR from the route to that address and
refuses a changed source or peer during later port refresh. Confirm the routed
source equals the guest-observed source; if it does not, do not run the journey
with this option. It does not apply to managed or live Spaces qualification and
does not modify Docker or host firewall settings.

The local MinIO fixture builds from fixed server and client commits with a pinned
Go compiler. Its image tag and build receipt bind the complete
[recipe](../../config/ansible/molecule/m3_8/Dockerfile.minio.j2). Matching local
builds are reused; an unrelated image at that tag is rejected. CI runs the
archive-storage checks first and shares the tested image within that workflow
run, so installed groups do not each compile it. This replaces the retired
upstream binary image without changing the fixture's server or client revision.

The four reconstruction cases and `failed-retirement` also create a second
fresh destination and a run-owned ACME service after fencing the source. Their private provider mappings
survive destination restart; they do not contact the public ACME or DNS API.
Recovery also drains and gates the periodic health reader: its read-only audit
inspection holds the tenant-state lock and can otherwise race installed archive
verification. Completion restores its timer alongside the ordinary schedules.
The native fixture normally waits at most five minutes for each requested restore phase, using
one fixed deadline and stopping immediately if the restore unit fails. The
combined two-segment restore exceeded the former three-minute observation
window; five minutes provides at least 1.5 times that observed interval.
Completion still requires cleared activation state. This harness deadline does
not extend the production coordinator's 30-minute limit or any CI job ceiling.
The final completion wait in `restore-tls-bootstrap`, after repairing its DNS
and ACME faults, instead observes the existing coordinator ceiling plus 30
seconds for shutdown/reporting. The deliberately failed issuance retains
Caddy's retry backoff. PR #189 CI exhausted the shorter observer while recovery
was still active at `installed`; that is not evidence the service had exhausted
its own deadline. Service failure still stops the observer immediately, and
completion still requires verified TLS and cleared activation state. The test
does not restart Caddy, reset its attempts or change production limits.
Combined reconstruction carries populated source history. The live path uses
the history retained by its live verify play. The independent case creates
its own earlier tenant. Both observe the existing 30-minute coordinator
ceiling plus 30 seconds for shutdown/status reporting, with the same immediate
failure detection and activation checks. This keeps a five-minute observer from hiding a later service
failure. It does not increase any production service limit or retry the service.
The live provider-fault observer uses that same ceiling while installed-state
verification precedes Caddy startup. Once Caddy first reports ready, at most
120 seconds remain to observe the injected provider denial, within the original
ceiling. Further readiness observations never refresh either bound. Both the
denial and running Caddy are required; coordinator failure stops the wait unless
both have already been observed. Native fixtures retain their total 120-second
provider-fault observation window.

Combined reconstruction also exercises the public-CA ingress probe locally:
the owned controlled-CA peer uses the reviewed Cloudflare test source address
to prove blocked ingress during recovery and reachable ingress after completion.
Only the fixed address setup receives `CAP_NET_ADMIN`; the CA process keeps its
ordinary container capabilities. This covers probe plumbing without contacting
public providers, and works on retained fixtures as well as new containers.

The [fixed registry](../../scripts/qualification_groups.py) declares every test
and parameter. It accepts no arbitrary test selector. The [reviewed selection policy](installed-selection.md) chooses required groups.
Scheduled and manual workflows require all groups. `just check-ansible-m3-8`
runs those groups locally. A group receipt provides installed diagnostic
evidence only.

The independent combined reconstruction case creates a tenant and two releases
through ordinary operator requests before enabling recovery on the source. Its
backup includes that tenant and the four recovery states. After restoring and
restarting the independent destination, it checks the prior tenant's exact
manifest, trusted HTTPS body and alias, historical job result, and protected
audit prefix before retirement. Exact completion and independent paired
accounting remain prerequisites to teardown.

| Case | Preserved installed assertions and independent setup |
| --- | --- |
| `failed-retirement` | Fresh active/archived history, a protected audit snapshot and unresolved intake/export; deliberately failed private archive helper leaves the destination validated and gated. Uses the production retirement transaction with separate real MinIO archive/operator principals, rejects a foreign object and wrong approval digest, retires exact versions, and proves original failure/job/result/audit/protected-backup bytes unchanged before local disposal. It makes no ordinary successful-accounting claim. Cloudflare and Spaces-specific bindings have component coverage and remain live operator gates. |
| `production-rollout` | Reapplies preceding main `69859cbb` with recovery/rotation disabled to an empty owned host. Pauses the fixture's reconciliation timers and drains their services for the unchanged predecessor integrity check, then restarts the timers before the actual production bootstrap, four site converges, bounded backup/private restore and acceptance over verified administrator SSH. New controllers recover after namespace initialization and after retaining backup proof before acknowledgement; completed inspection preserves original records/capture. Uses a local disposable Restic repository and synthetic qualification binding; cannot qualify a live rollout. |
| `successor-rollout` | Accepted M3.11 predecessor, owned dark successor convergence, durable launch and enabled repeat. |
| `restore-reconstruction` | Own fenced source plus second fresh Ubuntu/ext4 destination; full-ID Restic restore, four tenant states, protected audit prefix/local tail, excluded upload/export decisions, exact archive proof, cold Caddy generation, immutable result replay and reboot. |
| `combined-reconstruction` | A populated source and independent destination combine actual backup/mutation contention, excluded secret canaries, two full protected audit segments, lost snapshot response and index interruption, aged ordinary retention with interrupted forget/prune, interrupted reconstruction, reboot and historical-result replay. Local controlled-CA/MinIO evidence only; live Spaces and public-CA qualification remain separate. |
| `restore-negative` | Own source/destination; invalid target/source bindings, unknown later object, denied/corrupted exact-version downloads, rehashed audit fork, mixed roots, corrupt trusted environment/retained content and retired exact VersionId. Gated failure, unchanged installed roots and independent remote absence are mandatory. |
| `restore-tls-bootstrap` | Empty certificate storage, native DNS-01 issuance through pinned Pebble, actual DNS/CA rejection, process health insufficient for readiness, interrupted coordinator and destination restart with durable ingress gating. |
| `audit-rotation` | Own explicit lineage and combined publication/coherent-backup/rotation activation; two production-size closed segments. Hard exits after prepare, lost snapshot reply, witness/index/head publication and unlink; actual reboot, fresh remote proof and bounded service completion. Exact create/delete replays, subsequent mutation, unchanged ordinary snapshots, protected counts, privilege/resource limits and final accounting. |
| `audit-protection` | Own explicitly initialized empty lineage; publication and coherent backup activate together before supported tenant creation. Production-size closed audit segment, real ancient Restic copies and orphan adoption, exact index/witness and historical lookup, missing/corrupt/retagged protected evidence refusal before ordinary removal, journaled forget interruption and fixed-ID resume, service limits and credential-free health. Rotation and local removal remain disabled. |
| `backup-identity` | Fresh supported tenant history; real Restic config/full snapshot IDs and restore, permanent repository genesis before local commit, refusal after both local identity records are lost, retention exclusion, audit-prefix verification, repository/selection/state lock exclusion, wrong repository identity and root-only command boundaries. |
| `backup-coherence` | Own active/suspended/archived/undeployed tenants; explicit migration over existing history and idempotence, installed service failure/health and privilege bounds, real Restic capture/descriptor readback/restore/tree measurement, Caddy restart and guarded Ansible file writes; exclusion canaries. |
| `backup-mutation-overlap` | Own source and import target with empty-lineage initialization; real Restic capture/restore/tree measurement versus create/deploy/import/rollback/rename/suspend/resume/archive/restore/delete/export/emergency/reconcile, authorization repair and retained-release cleanup. |
| `core` | Creates its tenants; lifecycle results, exact retries, isolation, routing, rename, and deployment history. Configuration guards move to the two cases below. |
| `configuration-publication` | Creates an active tenant; publication-disable and operator-boundary drift refusal, restoration, unchanged tenant and routes. |
| `configuration-generation` | Creates an active tenant; unchanged reapplication and generation-input drift refusal/restoration, unchanged tenant and routes. |
| `export-roundtrip` | Creates a 100-MiB/5,000-file source; active/suspended export, deterministic repeated capture, retired replay, import quotas and provenance. |
| `export-recovery` | Creates its own tenants; unacknowledged stream, retry/conflict/expiry, capture exclusion against mutation and release cleanup. |
| `archive-cycles` | Creates its own source; repeated archive/restore, archived export/import, capture exclusion, Caddy recovery, configuration overlap, exact replay and deletion. |
| `full-size-archive` | Creates, deploys and suspends a fresh 100-MiB/5,000-file source; installed archive/restore resource limits, exact restored content and cleanup. |
| `deletion-quarantine` | Creates its own tenants; ordinary/emergency deletion, exact archived-version recovery, and quarantine recovery after journal removal. |
| `transport-recovery` | Fresh supported tenant; authenticated admission/transport faults, artifact binding, Caddy recovery, contested admitted jobs and reconciliation. |
| `overlap-deployment` | Fresh active tenant; configuration overlap with deploy, rollback and suspend. |
| `overlap-routing` | Fresh suspended tenant; configuration overlap with resume, rename and reconcile. |
| `credentials` | Installed service identities, TLS, denied cross-service storage credentials, namespace masks, credential withdrawal/draining and legacy selection. Actual construction, cleanup and export helper sandboxes can write bounded, redacted diagnostics. |
| `reboot-journey` | A 100-MiB/5,000-file site through supported create/deploy/export/import/archive/restore/rename/suspend, exact durable snapshot, actual reboot and startup reconciliation, restored routes/content, exact replay and a new admitted operation. Activates backup recovery and audit rotation on the populated source and verifies convergence preserves tenant state and publication. |

Core, archive and transport retain their original test entry points for the
live Spaces verifier. The
independent archive cycles omit only the large source inherited from export;
`full-size-archive` covers that path with fresh supported setup. Configuration
and overlap assertions moved out of independent core/transport cases remain
explicitly required in the cases listed above. The reboot case preserves the
existing PID-1, reconciliation-invocation, durable-tree and route observations;
interrupted-operation fault injection remains in the transport/archive cases.
After restart, the harness rediscovers Docker's assigned SSH port while requiring
the recorded source and peer addresses to remain unchanged. It also restores the
captured disposable MinIO host mapping that Docker removes from `/etc/hosts`.
Neither restoration reapplies the production configuration.

Each stage must collect exactly its declared tests, in order, and pass setup,
call and teardown for every test. A skip, expected failure, missing test,
collection failure, or zero exit with incomplete execution produces no passing
stage receipt. Both reboot cases need before/after receipts. Except for the
explicit failure-retention case below, every final stage also runs the existing
artifact-integrity and archive-accounting check,
or the paired reconstruction accounting check for restore groups. Those groups
retain the source fence and independently bind the destination and controlled
ACME service to recorded container IDs. The negative case must remain blocked
with unchanged installed roots; it never supplies a completed-restore receipt.
Reconstruction groups check source idempotence after enabling publication and
recovery (and rotation for `restore-reconstruction`, `combined-reconstruction`
and `failed-retirement`),
instead of repeating the initial dark-source configuration. They still run two full Ansible convergences:
activation, then a zero-change reapply. Only that successful reapply writes the
required receipt, bound to the run, source container, image, artifact and enabled
features. Missing or mismatched receipts prevent completion and retirement.
Successful reconstruction must finish ordinary destination accounting and all
DNS challenge cleanup. The ordinary two-resource retirement command refuses a
retained reconstruction fixture rather than orphaning its extra resources.
Paired retirement durably records both container identities, artifact and boot
incarnations before stopping either container. It stops both before removing
either and journals each removal. Repeating that transaction under the run
lease can finish after a lost stop/remove reply without requiring accounting
from an already removed destination; changed ownership or a restart refuses
continuation. Source fencing is freshly checked before each mutation.
If Docker or the controller interrupts a started paired retirement, finish that
existing transaction with:

```sh
uv run python -m scripts.qualification_restore_removal /absolute/private/run-directory
```

This requires `restore/removal.json` and acquires the original run lease. It
finishes only the authorized destination/ACME removal; the source and storage
remain retained, and the original failed diagnostic result remains unchanged.
Before teardown, the controller obtains fresh validated local accounting bound
to the run's artifact, independent root-identity whole-bucket absence for both
MinIO buckets, then rechecks container identities and local accounting.

The printed private run directory contains readable phase logs, stage receipts,
and the [timing and failure diagnostics](qualification-diagnostics.md).
For the local Unix-socket MinIO fixture, the launcher captures failure diagnostics
before disposing of the run-owned containers on either success or failure. It
checks the original daemon, run label, fixed resource names and recorded identities,
including the separately owned native retirement test's auxiliary MinIO fixture,
and journals exact-ID removal. It also removes the run's private `fixture/` inputs
and the fixed local retirement disk-image copies, while preserving reports,
receipts and phase logs. Disposal is diagnostic housekeeping: it does not turn a
failed run into a pass or establish production accounting. Live Spaces and provider resources
continue to use their separate retirement, accounting and authorization rules.

To retain a local fixture temporarily for debugging, explicitly supply a future
ISO 8601 timestamp with a timezone, for example:

```sh
uv run python scripts/qualification_local.py --create-only --retain-until 2030-01-01T18:00:00Z
```

The timestamp is an example; choose the actual end of the debugging session.
For a failed local case, add `--retain-until` to its invocation. The launcher
records the expiry and starts a local watcher that waits for the run lease before
disposal. Hold that lease during supported interactive work. The watcher is
best-effort: a machine or controller shutdown can stop it. If it cannot finish,
inspect `disposable-retention-error.json` and run the following after the expiry:

```sh
uv run python -m scripts.qualification_disposable_cleanup /absolute/private/run-directory
```

On an interrupted run that did not finish capturing diagnostics, first verify
that its controller and children have stopped; then capture and dispose under
the original run and operation locks with:

```sh
uv run python -m scripts.qualification_disposable_cleanup --capture-interrupted /absolute/private/run-directory
```

An active lease, changed daemon or identity, unexpected owned container, missing
diagnostic evidence, or an unavailable Docker daemon stops disposal and leaves
the original failure intact. Inspect the private records and retry the same local
cleanup after resolving the cause. Forced termination can require that recovery;
the watcher cannot guarantee cleanup after the machine itself stops.
For ordinary groups, `case.json` appears only after all required tests, fresh
accounting and teardown succeed. The fixed failure-retention exception is
described below. Each result is diagnostic evidence; the production qualification validator
rejects it. The complete secure-workstation Spaces workflow retains its fixed
verifier and receives no group-selection option.

For `full-size-archive`, `case.json` also retains the validated installed receipt:
the run identity, artifact and content hashes, entry count, and byte count.
These allowlisted fields travel with the uploaded diagnostic result; private
fixture logs and content do not.

The engineering target is 30 minutes per case **including setup**. Runtime is
not yet demonstrated for this grouping. Record actual setup, execution, pacing,
configuration, wall time and total runner minutes from normal validation before
claiming the target. A matrix can lower wall time while increasing runner cost.
`just check` remains the full local entry point; it does not silently substitute
these groups for complete qualification.

CI execution ceilings allow at least 1.5 times the typical observed duration,
including setup. The operator-authorized P6b adjustment is recorded in the
[M3.11 plan](../plans/milestone-3.11.md):

| Installed case | CI ceiling |
| --- | --- |
| `combined-reconstruction` | 90 minutes, provisional pending a complete measured run. |
| `production-rollout` | 90 minutes, provisional pending its first complete CI measurement. |
| `failed-retirement` | 90 minutes, provisional pending its first complete CI measurement. |
| `audit-protection` | 75 minutes, allowing the observed slow setup plus the remaining idempotence and verification. |
| `core`, `archive-cycles`, `backup-mutation-overlap`, `restore-reconstruction`, `restore-tls-bootstrap`, `restore-negative` | 60 minutes. |
| Other installed cases | 45 minutes. |

The separate baseline Ansible job allows 45 minutes. The
[PR 192 setup-budget correction](qualification-diagnostics.md#setup-budget-correction)
records why the baseline, audit-protection and negative-restore windows needed
increases. These execution ceilings accommodate measured setup variation; they
do not establish a package-install performance fix or accept an engineering
target overrun.

The combined case preserves one source/destination history through mutation,
two full protected rotations, interrupted reconstruction, reboot, replay,
retirement, accounting, and teardown. Those dependent phases cannot become
independent fixtures without losing the combined proof. Its initial ceiling
allows 1.5 times a conservative 60-minute execution window; the interrupted
45-minute run does not establish a successful duration. Measure the complete
window through normal validation and retain at least 1.5 times the typical
observed runtime when reviewing the ceiling.

The rollout case retains one host and original phase chain through each
controller departure. Its four site passes and predecessor/bootstrap setup
cannot use independent fixtures. The initial ceiling provides 1.5 times a
conservative 60-minute window while measuring the full installed case; it is
not a claim of a measured passing duration or acceptance of a target overrun.
The case needs the pinned predecessor commit in local Git history, as supplied
by CI's full checkout. Failed runs keep their original diagnostics; their local
disposable fixtures are removed after capture unless explicit timed debugging was
requested.

The first clean local rollout case completed in 44.22 minutes including setup,
with original evidence, repeated completed inspection and owned teardown all
verified. That controller reported 32 visible CPUs; this is not a four-CPU CI
timing result. The [P6c timing amendment](../plans/milestone-3.11.md#p6c-timing-acceptance-proposal)
records this and the existing groups' target overruns for explicit review before
milestone closeout. Their higher execution ceilings do not themselves accept
those overruns.

These ceilings do not establish compliance with the 30-minute engineering
target. Production service limits, admission pacing, assertions, required
completion receipts, and the 330-minute CI complete-journey ceiling remain
unchanged. The separate secure-workstation Spaces journey uses the provisional
600-minute [live deadline amendment](../plans/milestone-3.11.md#live-qualification-deadline-amendment).
A higher ceiling does not lengthen a successfully completed job.

The original combined backup case passed in [CI run 35563599873](https://github.com/lowerduckpond-net/lowerduckpond.net/actions/runs/35563599873)
but took 39.35 minutes including setup, exceeding the target. Its timing report
recorded 13.91 minutes of admission pacing across 31 spans and 8.48 minutes across
three Ansible reapplications. These categories overlap other measurements and
must not be summed. The two independent backup cases preserve its assertions
while separating configuration work from mutation contention. Measure their
fresh runs before claiming either meets the target; the original report remains
evidence of the combined case's cost.

The first protected-audit implementation passed all 17 groups in
[CI run 35648859891](https://github.com/lowerduckpond-net/lowerduckpond.net/actions/runs/35648859891).
Audit protection took 31.80 minutes including setup, with two full Ansible
reapplications taking 391.97 seconds. Its fixture now initializes the supported
empty lineage and activates publication plus coherent backup together before
creating the supported tenant, removing one setup convergence. Nonempty-lineage
migration remains covered by `backup-coherence`. The full-size history, failure
injections, maintenance recovery and accounting assertions remain in this case.
Measure the revised case before claiming the runtime target.

That run's `archive-cycles` took 30.48 minutes, also above the target; the prior
run measured 29.79 minutes. Preserve both original reports and keep this timing
issue open through the next required matrix. A later passing measurement must
not relabel the overrun or imply a budget exception was approved. Resolve any
remaining budget gap through fixture separation or explicit review before
milestone closeout; production pacing and timeouts cannot be relaxed.

The fixture follow-up [PR #168](https://github.com/lowerduckpond-net/lowerduckpond.net/pull/168)
passed all 17 groups in [CI run 35654060891](https://github.com/lowerduckpond-net/lowerduckpond.net/actions/runs/35654060891)
at head `ecb6a736add8127cbb0fe13901f68f6a5421011c`. Audit protection took
27.94 minutes including setup, with one 212.47-second reapplication. Archive
cycles took 29.68 minutes; backup mutation overlap took 29.78 and core 29.92.
Every group met the target on that run, with narrow margins in those cases.
These measurements preserve the earlier overruns as separate results. The new
eighteenth `audit-rotation` case still needs its own installed timing; the
component full-size measurement cannot substitute for it.

## Failed-fixture retirement case

`failed-retirement` is an independent fixed case; it does not weaken the complete
successful journey or another group's cleanup gate. It uses a real failed
coordinator with both ingress gates closed, not a fabricated completed journal.
Its disposable Restic repository contains the real protected backup history;
its real MinIO service supplies archive versions through separate principals.
The native adapter substitutes these local boundaries only for this declared
test. The operator command has no MinIO/backend override. Like the other
reconstruction cases, it requires the activated source's zero-change reapply
receipt; it omits the redundant initial dark-source idempotence pass.

After exact pytest setup/call/teardown completion, the controller requires the
bound retirement receipt and original stopped container IDs. It captures the
failed-state and archive-only evidence, then disposes the local fixture. Its
diagnostic `case.json` records `local_accounting: failed-state-observed`,
`independent_storage_absence: archives-only-passed`, and `destroy: passed` only
after disposal completes. CI accepts that disposition only for this case and
rejects ordinary successful-accounting fields in its place. The private original
receipts and hashes remain diagnostic evidence. Local fixture disposal does not
authorize deletion of live resources or rewrite the failed retirement transaction.

The provisional CI ceiling is 90 minutes, providing 1.5 times a conservative
60-minute setup/restore/preservation window while obtaining normal complete
measurements. The 30-minute engineering target and production service deadlines
remain unchanged. This case supplies local diagnostic evidence only; it cannot
establish live Spaces deletion or qualify a production rollout.
The first completed local diagnostic took 37.15 minutes, including an extra
initial idempotence pass already in flight before the final registry change.
The [timing record](../plans/milestone-3.11.md#7-qualification-ci-and-evidence)
preserves that full duration and its attribution limits; the engineering target
has not been met by a measured complete run.
