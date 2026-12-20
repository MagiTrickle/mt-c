# Keenetic RCI access tokens

Prepared for [issue #89](https://github.com/MagiTrickle/mt-c/issues/89).
Research updated: 2026-12-20 (Europe/Moscow). This is a compatibility patch;
firmware settings and access protection are never changed by it.

## Firmware status and documented protocol

The official [Main release notes for Hopper KN-3810][main] list KeeneticOS
5.2.2 dated 2026-12-17. The earlier [Preview release notes for Sprinter SE
KN-3712][preview] list 5.2.2 (2026-12-14), 5.2.1 (2026-12-08), and 5.2.0
(2026-12-02). The checked Main page therefore now confirms the 5.2 release
series in that channel; availability remains model-specific.

The official [Access Tokens guide][tokens] documents a bearer credential in
the `X-NDMA-TKN` HTTP header. An administrator creates it under **Management
→ Users and Access → Access Tokens → Add token**, with a description such as
`mt-c`. The value is shown once. Deleting that entry revokes access.

A [moderator's example in the official Keenetic community][cli] also documents
this router CLI command:

```text
authentication token generate mt-c
```

It returns `id` and `value`; the latter is the secret. The example applies
`X-NDMA-TKN` to `http://127.0.0.1:79/rci/`. This transport does not run that
command, generate tokens automatically, scrape a web session, or request an
administrator password. Do not put a real value in an issue, chat, command
argument, source file, shell history or debug trace.

Issue #89 reports 401 responses with protection enabled and disruption to
other loopback clients. The precise shared-blocking behavior is a reporter's
observation, not a universal firmware contract independently reproduced here.
In that 5.2.1 discussion, the community moderator also noted that
unauthenticated port 79 access still worked. Therefore this patch uses an
explicitly provisioned token rather than guessing capabilities from a version
number or probing a protected router anonymously.

5.2.1 fixes user-created tokens disappearing after reboot (NDM-4926, in the
Preview notes). That matters when validating a real device; it is not a reason
to mint a replacement automatically whenever an HTTP request fails.

## Configure the daemon

For an Entware `_kn` package, place **only the token value** in:

```text
/opt/var/lib/magitrickle/keenetic-rci.token
```

Use a private editor or secret provisioning mechanism on the device. The file
must be a regular file owned by the daemon's effective user (normally root),
with mode **0600** or **0400**. Keep its parent directory private as well. A
single final LF or CRLF is accepted. Empty files, embedded whitespace/control
characters, NUL, non-ASCII bytes, symbolic links, special files and values over
4096 bytes are rejected before a network request. The 4096-byte cap is this
client's defensive limit, not a claimed Keenetic token-format specification.

For example, after creating the file privately, its permissions can be set
without putting a credential in a command:

```sh
chmod 600 /opt/var/lib/magitrickle/keenetic-rci.token
```

The default is `MT_APP_STATE_DIR/keenetic-rci.token`, using the existing
platform state-directory definition. An optional environment variable selects
a **required file**, and contains a path, not a token:

```sh
export MT_KN_RCI_TOKEN_FILE=/opt/var/lib/magitrickle/keenetic-rci.token
```

Configure that variable in the daemon's service environment if strict
credential presence must survive a restart. Exporting it in an unrelated
interactive shell does not change an already-running service. No new YAML
setting, API field, administrator password or command-line secret is needed.

### Compatibility and closed failure

| Situation | Behavior |
| --- | --- |
| Default file absent, no credential previously observed in this process | Existing unauthenticated operation remains available for older firmware |
| Explicit file path is empty, missing or unreadable | Local error; no HTTP request |
| Existing file is malformed, unsafe or inaccessible | Local error; no anonymous retry |
| A previously observed file disappears | Local error; no anonymous downgrade in that process |
| Token file replaced with a different valid value | Next request uses the new token; restart unnecessary |
| HTTP 401 | Return an upstream error and suppress subsequent requests using the same credential |
| HTTP 403 | Return an upstream error and suppress that credential + exact URL + method only |

The legacy exception is intentionally limited to an absent **implicit default**
at startup. It cannot detect a new protected installation before receiving an
HTTP refusal. Provision a token before starting on protected firmware, and
use the explicit file-path setting when loss of the file must also fail closed
after a daemon restart. The patch does not disable firmware protection.

### Rotation and recovery

Write the replacement into another owner-only regular file in the same private
directory, then rename it over the token file. Atomic rename avoids a partially
written value or a delete/create gap. The file is reopened for every request;
the daemon never caches the plaintext token between requests. Revoke the old
token in Keenetic after the new one is installed.

401 and 403 suppression is shared by all RCI callers. It stores the last eight
distinct refusal keys as SHA-256 fingerprints under a short mutex, without
holding that mutex during I/O. Identical simultaneous refusals do not consume
additional slots. A late refusal for the old token cannot suppress a different
new token. Already-running requests can still complete, and old keys can be
evicted, so this is bounded suppression, not a guarantee of exactly one failed
request per credential for the lifetime of the process.

A repaired permission or temporary router lockout may still leave the same
credential/scope suppressed. After repairing the actual cause, either install
a new token or restart the daemon. Rewriting the same value or touching the
file does not clear its fingerprint. A 403 is not labeled as an expired token.
No request is automatically repeated with or without credentials inside the
transport, including the read-only POST batch.

## Transport and compatibility boundaries

All production requests already share `mt_kn_rci_request()`:

| Caller | Request |
| --- | --- |
| Interface inventory | `GET /rci/show/interface` |
| System-name lookup | `POST /rci/` with the existing positional JSON batch |
| Policy inventory | `GET /rci/show/ip/policy` |
| DNS client names | `GET /rci/show/ip/hotspot` |
| Neighbour metadata | `GET /rci/show/ip/neighbour` |

The header is attached for both methods. Request bodies, content type, JSON
decoders, output ownership and normal caller behavior remain unchanged.
Only the literal `http://127.0.0.1:79/` origin may receive a credential; foreign
hosts, alternative loopback names/ports, userinfo and lookalike hosts fail
locally. Proxies and redirects remain disabled. The existing 500 ms connection
and 2 s total HTTP deadlines, cancellation and caller-supplied response limits
remain in force.

HTTP 401/403 still return `MT_ERR_UPSTREAM`; a body-size/cancellation failure
keeps its existing error priority but still records a known refusal status.
Local file errors are distinct from HTTP errors. Failed responses are never
returned as an empty successful inventory. The existing policy code retains
the last validated resolution and the interface worker retains known NDM
state; the patch does not widen routing scope.

The transport logs only a fixed diagnostic and status/suppression scope for a
new refusal, never the value, fingerprint, filename, headers or response body.
Owned temporary token/header buffers and discarded response bytes are cleared
before release. This does not claim control over all internal libcurl copies,
OS page cache or privileged process-memory inspection.

The implementation is C11/POSIX.1-2008 and uses the existing libcurl, SHA-256
and pthread dependencies. Generic Entware/OpenWrt builds do not compile the
Keenetic module. Host test binaries are not router deployment packages.

## Reproduce the tests

With the normal host development dependencies installed:

```sh
cd src/backend-c
make -j4 BUILD=rci-auth-kn ENTWARE_KN=1 CFLAGS_EXTRA=-Werror all
make -j4 BUILD=rci-auth-kn ENTWARE_KN=1 CFLAGS_EXTRA=-Werror \
  build/rci-auth-kn/tests/test_keenetic_rci \
  build/rci-auth-kn/tests/test_dns_keenetic \
  build/rci-auth-kn/tests/test_keenetic_ifstate_rci
build/rci-auth-kn/tests/test_keenetic_rci
build/rci-auth-kn/tests/test_dns_keenetic
build/rci-auth-kn/tests/test_keenetic_ifstate_rci
```

The authentication suite exercises actual libcurl against ephemeral loopback
HTTP fixtures. Only the connection target is redirected by a test-local linker
wrapper; production URLs and HTTP headers are real. No router, real credential,
privileged port or security-setting change is needed. Assertions never print
captured credentials, including the synthetic fixtures.

Run the same targets in a separate build directory with
`OPT='-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer'` and
`LDFLAGS='-fsanitize=address,undefined'` for ASan/UBSan. Run the full `make test`
and generic build in an environment permitting the repository's existing
netlink tests. Use the actual Entware toolchain/sysroot for router binaries.

Live-device acceptance remains separate: correct header acceptance on the
target firmware, rotation/revocation, restart persistence, and unaffected
coexisting local services must be checked with the owner's device. The local
test suite cannot prove firmware-specific lockout behavior or target ABI.

[tokens]: https://support.keenetic.com/hopper/kn-3811/en/145107-access-tokens.html
[preview]: https://support.keenetic.com/sprinter-se/kn-3712/en/35833-latest-preview-release.html
[main]: https://support.keenetic.com/hopper/kn-3810/en/12887-latest-main-release.html
[cli]: https://forum.keenetic.ru/topic/31748-521-cli-пропала-возможность-читать-startup-config-файл-в-текстовом-виде/?comment=261216&do=findComment
