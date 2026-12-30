# GitHub updates from WebUI

## Flow

WebUI starts each page load with `MagiTrickle/mt-c/releases?per_page=2`.
Stable stops at the first page containing a published stable release. Dev
looks for a published prerelease. Only a missing channel triggers another
request, ending at a short or empty page or 100 records. Both clients ask
for 2, 2, 4, 8, 16, 32, 32 and 4 records at most, using the corresponding
GitHub page numbers to avoid rereading the start of a fixed list. These
requests transfer metadata. Only an installation downloads package files.

Within the pages needed for each channel, publication time decides. Stable
excludes prereleases. Dev includes both, so a newer stable release still
wins over an older beta. A tie keeps the first entry. Asset timestamps are
ignored. This relies on the order GitHub returns for discovery. A publication
farther down the list cannot displace a candidate after the search stops.

The tab retains channel choices and the next offset in memory. Opening the
popup or switching to an already resolved channel reuses the result. Switching
to an unresolved channel continues from the next page. Reloading or explicitly
retrying starts fresh. Concurrent checks share a request. GitHub rate limits
trigger backoff and failed checks never report "Up to date". The browser
allows 60 seconds for a search and sends no router tokens to GitHub.
Actions-only artifacts are not updates.

Each client reads each array incrementally. The 4 MiB limit applies to
**one release object**, including its assets. A page can be larger. A
truncated or malformed page, excess entry or oversized object invalidates
that search even if an earlier record matched. The daemon requests compression
when supported and checks decompressed data within one 180-second deadline.

On Update, **the existing daemon** prepares the package on a background thread.
It independently searches from the first two entries and verifies release ID/tag,
newer version/revision, exact build/firmware target, official download URL, size
and SHA-256 over HTTPS. It also requires exactly one `<package>.manifest` and
one `<package>.manifest.sig`. The deterministic manifest binds the project,
stable/preview channel, canonical version and revision, platform, firmware,
compiled target, package architecture and format, exact asset name, complete
size and SHA-256. The daemon checks both companions' GitHub metadata, verifies
the manifest signature with `openssl dgst -sha256 -verify` and its pinned
MagiTrickle release key, then requires a byte-for-byte match with locally
reconstructed device/release expectations before downloading the package.
There is no unsigned fallback. A failed installation can explicitly retry the same
version only when its tag and release ID match the saved failed attempt;
downgrades remain forbidden. It saves the current configuration before preparation.
In startup recovery there is no running application graph to save, so the
existing configuration file is used unchanged.
No download or package-manager wait runs in the DNS/HTTP event loop.

Once verified, a detached **shell command** uses **`/opt/bin/sh` on Entware**
and **`/bin/sh` on OpenWrt** to invoke the configured `opkg install` or
`apk --keys-dir <MagiTrickle release keys> add`. The APK manager therefore
checks its embedded signature against the same pinned release key. This key
directory is private to MagiTrickle's update command; the project key is not
installed into apk's system-wide `/etc/apk/keys` trust store. `--keys-dir`
replaces apk's normal key set for this transaction, so the updater trusts only
the local MagiTrickle package; its declared dependencies must already be
installed by the package/feed installation path. Signed manifests authenticate
both package formats before handoff. On success the shell normally restarts
the existing init service. On Keenetic the package's own postinst may already
have restarted it. If the one running PID changed and now executes the
installed binary, the shell calls `start` to check routing readiness without
interrupting DNS a second time. A failed check still fails the update.
The shell removes its private temporary package. On failure, if the
`magitrickled` process has disappeared, it makes one best-effort `start` through
the same init script while preserving the original installation failure. It
does not restart a daemon which is still running. There is no `mt-c-updater`
binary, alternate daemon mode, or second running `magitrickled`. Existing Entware
`rc.func` and OpenWrt `procd` service scripts are unchanged. The shell command is
fixed; URLs, commands and package paths cannot be supplied by the browser.

Capability checks and execution use the same platform-selected `INSTALL_SHELL`.
Entware deliberately has **no fallback to `/bin/sh`**: on the reported Keenetic,
that firmware entry point loses the positional arguments after `-c`, including
the paths needed for installation and cleanup. A missing/non-executable
`/opt/bin/sh` makes installation unavailable; failure to exec it aborts the
handoff rather than trying the firmware shell. This is the 2026-10-20 amendment
to D-75, not a change to OpenWrt's shell or the installation/status protocol.
The fixed platform `openssl` utility and root-owned packaged release key are
also capability requirements; their absence fails closed before an update is
accepted. `openssl-util` is a declared package dependency on every target.

The shell starts a package manager only after a startup handshake completes.
Its stdin/stdout/stderr and inherited descriptors do not depend on the daemon.
The update lock stays in the system shell, not in package scripts or the restarted
daemon. Stopping the original daemon/process group therefore does not cancel a
live package transaction. Preparation is canceled/joined on daemon shutdown;
a transaction already handed off is never killed or automatically repeated.

## State and diagnostics

Preparation status and errors remain in memory. Immediately before handing a
verified package to the shell, the daemon records the **last attempt only** in
the existing root-only `<state-dir>/update` directory. `attempt` contains the
job ID, tag and release ID; `result` contains the install/restart phase and exit
code; `output` contains the last **8192 bytes** of combined package-manager and
service-restart output. Temporary files are renamed before the shell releases
the update lock. A new handoff replaces the previous result. There is no
unbounded log, result history, extra executable or package backup.

The restarted daemon reads this result and WebUI displays a failed operation,
its exit code and diagnostic text even after a page reload. Invalid UTF-8 and
terminal control bytes are sanitized before JSON serialization; diagnostics are
rendered as plain text. Output is also copied to the system console. A nonzero
restart result is a failure even if the package manager itself returned zero.
A recorded attempt without a completion record and with a free lock is
`interrupted`; it is never automatically resumed or retried.

If the daemon can load its configuration but cannot start routing, it keeps
the existing WebUI, authentication, General settings and update API available
in the same process. The settings operation reports the original startup
error; update status reports recovery as a failure. Model/DNS routing readiness
is not advertised. Correcting the dependency and applying General settings or
restarting the service can restore the normal runtime. This does not recover an
unexecutable binary, an unreadable/invalid configuration, or an unavailable HTTP
listener. Existing package conffile handling preserves settings; there is no
automatic binary rollback or power-loss recovery transaction.

For affected older Entware builds, see [Entware update recovery](entware-update-recovery.md).
They need a one-time installation of a **fixed build** through the package
manager; reinstalling the unpatched 0.8.5 release does not repair its updater.
Do not replace the firmware's `/bin/sh` as a workaround.

### Legacy bootstrap and key rotation

Version 0.9.3 still requests up to 100 entries at once and limits the **entire**
response. Its browser counts JavaScript string units and its daemon checks
4 MiB of bytes independently. Before the first rollout, check the size of the
public response with the full set of packages, manifests and signatures.
While it fits, the installed WebUI can initiate the transition. Reload the
page after upgrading to load the new client. A 0.9.3 router that already sees
an oversized list needs a one-time installation through a trusted package
channel. Updating the browser alone or compressing the response cannot change
the old daemon's limit. Do not remove signatures to make the list fit.

An already deployed daemon which predates manifest verification cannot safely
bootstrap this boundary through mutable GitHub release metadata: it cannot
authenticate the new manifest or trust root. Administrators must install the
first signature-aware package through a trusted out-of-band path, such as a
vendor-signed package feed or a package copied over an authenticated management
channel after its digest and signer are checked against independently obtained
release information. Merely clicking Update in the legacy WebUI is not that
bootstrap. The emulator retains a clearly labelled compatibility transition to
prove old-package migration mechanics, then provisions only its disposable test
guest's ephemeral key out of band before requiring a real signed-to-signed update.

Protect `magitrickle.pem` as root-owned package content and restrict its
replacement to the release-signing administration boundary, kept separate from
release publication access.
Rotate it in two releases: publish a transition package whose manifest and APK
are signed by the old key and whose payload installs the new public key, require
devices to reach that version, then sign subsequent manifests/APKs only with the
new key. Keep the old private key available only for a bounded rollback window;
never publish an unsigned key replacement or add the project key to global APK
trust. Devices which miss the transition need the trusted out-of-band bootstrap.

`<state-dir>/update/lock` keeps its existing `flock` serialization path, including
an upgrade launched by an older updater. Obsolete `request.json`, `status.json`,
`install.log` and backup files are not used. `/tmp/mt-c-update-*` holds one private
package while it downloads and installs. Before handoff, every preparation
failure or graceful shutdown removes the partial/verified package and its
directory. After handoff, the shell's exit cleanup removes both after success,
package-manager failure or restart failure. Repeated failed Update attempts do
not keep old IPK/APK files; only the bounded last result described above remains.
Forced termination before handoff or of the installer itself, or power loss,
can prevent that cleanup; there is no automatic scavenger for those leftovers.
Old binaries omitted from a new package are removed by the package manager.

On mt-c the WebUI allows up to 10 minutes for the single install request.
The daemon saves the active configuration before returning HTTP 202.
After a lost response, the page checks status with GET. While the service
is restarting, the first failed status request starts a 35-minute reconnect
window. A reply showing an active job resets the window. This covers older
installers that can restart the service twice. After 20 seconds the page
can warn that the version is unconfirmed while it keeps checking. After the
window expires, use **Check for updates** to read the status and version
before deciding whether to retry. A browser timeout alone cannot cancel a
transaction on the router.

WebUI retains the expected tag, version and revision in **per-tab session storage**.
After restart, it waits for the installer lock
to be released, checks the saved result and reads the running daemon's version.
`failed` and `interrupted` take precedence over a matching version. An unchanged
version is not success. Transport failures retry only GETs, never POST. An
explicit retry uses the normal package-manager install command; it does not force
reinstallation or promise to replace files of an already configured package.

The first upgrade launched by an older updater cannot retroactively capture
that updater's package-manager output or add its missing recovery start. The
new daemon still reports startup recovery as a failure even when no saved
attempt exists. Without a result and
with healthy routing, a matching expected version confirms only the running
version. An already-loaded old WebUI may need a manual page reload, especially
to understand a startup-recovery failure without an update job ID.

## API (D-74, amended by D-75)

- `GET /api/v1/system/update`: local `installed_version`, `installed_revision`,
  `asset_suffix`, `can_install`, `reason`; no GitHub request.
- `GET /api/v1/system/update/status`: in-memory preparation stages `queued`,
  `checking`, `downloading`, `verifying`, then `installing`; persisted terminal
  stages `succeeded`, `failed` or `interrupted`, with `job_id`, `tag`, target
  version/revision and optional `error`, `exit_code` (0–255), `output` (at most
  8192 UTF-8 bytes). Without an attempt it returns `{"stage":"idle"}` unless
  the daemon is in recovery, which returns `failed` and a recovery error.
  A freshly restarted daemon while the installer holds the lock returns
  `{"stage":"installing","external":true}` **without** a job ID. A free lock is
  `idle` for a legacy installer without a result, not proof of successful
  installation. Lock access, unreadable/corrupt result and allocation errors: 500.
- `POST /api/v1/system/update/install`: exactly
  `{"tag":"0.9.0","release_id":123,"preview":false}`. 202 with `job_id` and
  `stage:"queued"` acknowledges an accepted preparation thread, not successful
  download/exec/install. Bad/non-newer input, except a matching failed retry: 400;
  unsupported target or unavailable installer:
  403; another job: 409; config save/lock/allocation/thread creation failure: 500.

Both GET routes return `Cache-Control: no-store`. No separate root-user
JWT is required for an update; the existing WebUI authentication policy applies.
The daemon still needs root privileges to run the package manager. Existing
HTTP auth middleware may return 401. Errors retain `{"error":"..."}`.
Numeric two-to-four-component tags and package revisions are compared numerically;
installed `~git...` and APK `_pre...` versions sort before their matching release.
Unknown formats, unavailable exact targets, missing digests and downgrades fail closed.
Missing, ambiguous, malformed, relabelled, wrong-target or invalid signed manifests
and manifest signatures fail closed too.

## Tests and device checks

C release tests cover versions/channels/assets; subprocess tests use **synthetic**
manager/init scripts to verify parent process-group death, inherited-fd isolation,
exclusive locking, bounded diagnostic capture, restart failures, cleanup and no
restart of a live daemon on manager failure. A stopped daemon receives one
best-effort start without losing the original failure code. They never install
a real package. Repeated install/restart failures reuse one result directory and
assert that each package, download directory and temporary result/output file is
gone, while the saved job and output contain only the newest attempt. Separate
Entware/OpenWrt variants verify platform-specific shell
selection. The Entware variant rejects the firmware `/bin/sh` path and tests
both an unavailable shell during capability checks and its disappearance before
exec, without falling back. The synthetic handoff suite still checks argument
passing, locking, daemon death, restart and cleanup for both platforms. It also
requires APK handoff to use the pinned keys directory and contains no
`--allow-untrusted` path. Release metadata tests require one exact manifest and
signature asset and reject missing, duplicated or foreign-URL companions.
Packaging tests assert absence of the old updater from IPK/APK payloads.
Bun mock routes cover both older volatile status and saved terminal results.
Frontend unit/Playwright tests cover failed opkg/apk installs, replaced binaries
with a failed transaction, reload, explicit retry, escaped diagnostics, polling
timeouts and recovery settings on desktop/mobile widths. Backend lifecycle tests
use real HTTP/DNS sockets with narrow privileged-operation fakes to verify
startup recovery, authentication, unchanged configuration and restoration.

The two OpenWrt router-emulator CI targets use a real previous GitHub release
with an exact firmware/architecture/format match. After verifying the published
package digest, the harness installs it with the guest package manager.
Playwright clicks Update in the installed WebUI. The SDK-built bootstrap
`999.999.998` is the last of 100 release entries. This first list uses compact
unsigned historical descriptors so that 0.9.3 can process it. The selected
release has packages, manifests and signatures. Legacy daemons only fetch the
package. This compatibility check cannot establish trust in the first
upgrade. A signature-aware baseline must also fetch both companions.
The harness provisions the disposable guest with a test public key and drives
the installed WebUI in Chromium to update to a second SDK build, `999.999.999`,
signed with the matching ephemeral key. This time every one of the 100 releases
has the complete package matrix and both companions per package. Browser and
daemon must each follow the same eight pages to the only stable entry at
position 100. At least one page must exceed 4 MiB. The next scenario has
an immediate stable match and must use only the two-entry endpoint.
Only the selected target's files are real downloads. Tampered, missing,
duplicate and wrong-key signatures, relabelled identities, wrong targets and
missing manifest metadata must fail before package download, attempt
persistence or manager launch. All builds use the
fixed YAML format version `MT_CONFIG_VERSION` (`0.8.8`), independent of release
identity; the YAML loader is unchanged (D-99). Normal CI artifacts keep their
original application version. A disposable HTTPS fixture advertises this candidate;
production HTTPS, target, size and digest checks remain active. A later fixture
release has a deliberately invalid archive with a valid digest to exercise the
real opkg/apk error path, then repeats the failed update with a new job ID. After
each completed attempt, a guest filesystem check requires the downloaded package
and its private directory to be gone; the harness does not delete them. A further
valid test package fails in its install
hooks after stopping the daemon, proving that the installer itself restores
administrative access and retains the hook error. APK continues after a failed
pre-upgrade hook, so its fixture also fails the post-upgrade hook and preserves
the candidate's payload bytes; it does not assert package-database rollback.
Only inside the disposable guest, a separate fault-injection test temporarily
hides `iptables-save` to reproduce command-not-found startup failure. It checks
administrative access, restores the command, and then runs the existing IPv4/IPv6
routing checks. Normal package updates do not perform this fault injection. See
[router emulator runtime](c-rewrite/router-emulator-runtime.md).

The OpenWrt emulators exercise their real package and service managers; they do
not emulate Keenetic firmware. Before production rollout, also verify the first
migration, conffile preservation and failure recovery on an affected Entware/
Keenetic device. These checks do not guarantee recovery from power loss.
