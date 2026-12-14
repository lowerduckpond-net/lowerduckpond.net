# Compatible static host-agent releases

This path promotes compatible application code on an already configured host.
It leaves both Caddy startup units, their recovery and verification commands,
the restore boundary, and the active generation under their existing authority.
A promotion temporarily closes operator intake. Tenant HTTPS stays on the loaded
generation. The one-time reconciled bridge includes an ordinary Caddy restart.

## Select the release path

Review an exact source and destination artifact pair and its effects on
authorized claims, results, audits, release trees and Caddy generations. The
fixed command checks the installed inventory, Python target and dependency lock
and accepts changes only in its named deployment, routing, and decoder modules.
Changes there still require exact-pair evidence that the old application can
read, reconcile and continue the new application's work. The once-only bridge
accepts the exact enrolled and reconciled artifacts and the verified legacy
decoder. Normal updates use the canonical decoder.

Host, provider, dependency, privilege, Caddy startup/rendering contract,
and schema changes require a separately reviewed full deployment. Use
`configure-production` where its existing host and history checks admit the
change. On the production host after first-canary closeout, an incompatible
change requires a supported native successor for that retained authority.
The old run's controller still binds to its original transaction and
candidate. Returning the app selector to that candidate preserves the
authority and the existing issuance seal.

## Bootstrap fixed support once

Build the fixed bootstrap bundle with
`scripts/release-static-host-agent bundle --output DIRECTORY`. Record its
manifest hash in the review. The bundle and `scripts/stage-static-app-release`
are reviewed host inputs. Through the pinned administrative route, stage
only those inputs in a private root-owned directory on the existing host.
Use the independently checked machine-ID digest and existing selected artifact.

```text
sudo /usr/bin/python3 -I -B STAGER --bundle DIRECTORY \
  --manifest-sha256 REVIEWED_DIGEST --expect-current CURRENT_ARTIFACT \
  --host-sha256 REVIEWED_GUEST_DIGEST
```

The stager checks the native owner and action drain, the installed artifact,
the protected restore gate and unchanged relevant launcher preimages before
installing the release helper and writer fences. Promotion requires the
effective Caddy unit fragments and drop-ins to be root-owned regular files
with mode `0644`. The alternate one-host Ansible
entry point is `config/ansible/playbooks/bootstrap-app-release.yml`. It takes
the same five scope inputs via the `static_host_agent_app_release_*` variables
defined in the role. It uses no production provider audits. Bootstrap and an
app promotion are distinct effects.

On an already bootstrapped standalone host, a full configuration caller
holds `host-app-release full-owner` over a dedicated administrative SSH stream
and passes its token privately via `LDP_APP_RELEASE_FULL_TOKEN` to the real
`site.yml` invocation. Send `release\n` to that owner only after the full play
and its remote processes have settled. EOF leaves the reservation in place.
After an independently verified reboot, `full-owner --recover-after-boot`
can take over that reservation and finish full convergence. It verifies that
the recorded boot ended before admitting a replacement owner.
On an enrolled native host the original leased controller takes the same
configuration interlock as part of its guarded owner entry point.

## Plan and apply

Build the candidate with
`scripts/release-static-host-agent build --output ARCHIVE.tar` from a clean
reviewed checkout. Use separate private root-owned directories for uploaded
inputs and fixed state. The root-only `/var/lib/lowerduckpond/app-release/probe.json`
documents the already authorized HTTPS hostname, path and expected body
SHA-256. Set `address` to a reviewed IP or null. Set `ca`, `cert` and `key`
to trusted absolute paths or null. Client credentials are accepted only for a
loopback origin probe. The checker verifies TLS and the body.

A mode-0600 approval JSON contains `format` with value
`lowerduckpond-app-release-approval-v1`, `mode` (`routine` or `bridge`),
`hostIdentitySha256`, `current`, `target`, `caddyArtifact`, and
`probeSha256`. Obtain the approval file digest from the reviewed release.
Plan is read-only to live selection and intake. It installs the candidate
into the verified immutable artifact cache using the stock staging mode.

```text
sudo /usr/local/libexec/lowerduckpond/host-app-release plan \
  --archive ARCHIVE.tar --sha256 TARGET --expect-current CURRENT \
  --approval APPROVAL.json --approval-sha256 APPROVAL_DIGEST
sudo /usr/local/libexec/lowerduckpond/host-app-release apply --plan-sha256 PLAN
```

The fixed action owns configuration until the transition settles. Do not stop
a waiting operator's worker. The intake fence refuses new streams while older
sessions can finish through their existing locks. Drained and unclaimed
authorizations keep their original correlation and bytes. Temporary maintenance
refusals are transport failures. Retry the same request, even if the first
client saw no acceptance response.

The writer fence takes effect after the existing repository and selection locks
drain. The action records the original timer and socket state, switches under
selection EX, then drops those locks before any systemd call or health check.
It verifies both H and the selected app against Caddy, the restore gate,
the original launch authority, and trusted HTTPS. It commits the chosen app
before any writers or timer catch-up can resume.

## Recover or roll back

Use `host-app-release status` for the selected app and pending status.
An interrupted command retains its transaction and fences. Inspect the action
service's journal for the transaction ID and run:

```text
sudo /usr/local/libexec/lowerduckpond/host-app-release recover --transaction ID
sudo /usr/local/libexec/lowerduckpond/host-app-release rollback --expect-current CURRENT
```

An uncommitted transition restores the previous coherent selection and decoder.
A committed transition completes trigger restoration against its chosen app.
Once the durable resume phase exists, recovery never changes the generation
or selector, even if newly resumed work has already committed. A mismatch or
failed recovery keeps the relevant fence in place. Correct the reported
condition and recover the same transaction.

Explicit rollback uses the same writer drain and validates the older app
against the latest committed state and latest Caddy generation. Tenant content,
job results and audit records survive the reversal. Keep H and the verified
rollback artifact available. Restoring tenant state or changing the existing
launch policy requires its own reviewed procedure.
