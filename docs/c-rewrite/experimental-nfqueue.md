# Experimental DNS observation with NFQUEUE

NFQUEUE is an explicit alternative to the existing DNS proxy. The default stays
`proxy`, including for existing YAML files and all supported packaging targets.
This change reuses libmnl and the C DNS cache/matching/ipset pipeline. It does not
introduce libnetfilter_queue or the upstream Go routing engine.

## Enable and return to the proxy

The General settings tab exposes **DNS processing mode** and **Queue number**.
Changing either uses the existing acknowledged settings operation and runtime
restart. A failed startup or persistence operation attempts to reconstruct the
previous runtime; the API distinguishes a successful rollback from
`rollback_failed`. The UI retains a failed draft for an explicit retry.

The equivalent YAML overlay is:

```yaml
app:
  dnsProxy:
    mode: nfqueue
    nfqueue:
      queueNum: 3553
```

Queue numbers are integers from 0 to 65535; 0 is valid. The default is 3553.
Choose an unused number: a queue owned by another process is an activation
error. The daemon never unbinds another process's protocol-family listener.
Reserve that queue for mt-c's DNS rules; do not send unrelated traffic to it.
The packet parser relies on those rules to identify DNS replies, including
replies whose source port has been changed by a redirect.
To return to normal DNS proxy operation, select **DNS proxy** or set:

```yaml
app:
  dnsProxy:
    mode: proxy
```

A manually edited YAML mode/queue requires a service restart. Historical SIGHUP
and portable-import behavior does not become a transport restart implicitly.
Existing proxy listen/upstream addresses, limits, and PTR/AAAA options are kept
for the next switch back. NFQUEUE does not resolve or contact the configured
upstream and does not bind the proxy's UDP or TCP port.

A default proxy configuration saves with its previous YAML shape. Nondefault
mode/queue values are included in YAML and the existing full configuration JSON
snapshot. The General settings projection always returns `dnsProxy.mode` and
`dnsProxy.nfqueue.queueNum`. Older API callers may omit either added field on PUT;
the corresponding current value is retained. Unknown modes, malformed objects,
null values, duplicate keys and out-of-range queue numbers are rejected.

## What the observer learns

The managed `<chainPrefix>DNSQ` chain observes **UDP and TCP DNS responses** in
`mangle POSTROUTING` for each enabled IP family. Its rules select source port 53
and, when supported, conntrack's reply direction with original destination
port 53 (`--ctdir REPLY --ctorigdstport 53`). The latter also selects replies
after a router redirects a client's port-53 query to a local resolver on another
port, such as Keenetic's 41100, before reverse NAT restores source port 53.
There is no hardcoded special treatment of port 41100.

Every egress except `lo` is eligible, including guest networks, VPN clients and
forwarded answers from an external DNS server. The proxy's `link` list does not
restrict this mode.
Router lookups delivered locally and loopback resolver-to-resolver exchanges do
not reach this observer. Existing routing rules and Keenetic policy guards keep
their routing scope; observation itself does not assign routes to other clients.

Validated A, AAAA and CNAME Answer records enter the same cache and matching
pipeline before the original packet receives `NF_ACCEPT`. The original bytes,
checksums, IDs and DNS sections are not rewritten. If enabled, DNS history records
observed response questions at response time, not every client query or DNS
request latency.

The following remain specific to proxy mode: redirecting client port-53 queries,
fake PTR responses, AAAA filtering, the configured upstream, listener, timeouts,
concurrency limit and idle connection pool. NFQUEUE does not observe encrypted
DNS (DoH/DoT) or reassemble IP fragments. Malformed, truncated, unsupported or
fragmented packets are accepted unchanged without entering the learning
pipeline. Kernel reassembly before the queue can make a complete IP packet
observable. Queries originally addressed to a nonstandard DNS port are outside
the managed rules' scope.

### TCP observation limits

TCP observation starts at an observed server SYN+ACK, which establishes the
first DNS length-prefix boundary. The observer assembles split two-byte length
prefixes and messages, handles multiple messages in one connection and ignores
retransmitted bytes. It never delays a packet to wait for the rest of a message:
learning runs when a complete DNS response is available, before accepting the
packet that completes it. Existing connections whose handshake predates
activation are not guessed from arbitrary payload bytes.

State is bounded to 64 server-to-client flows and 256 KiB of total message
buffers, allocated only as needed. One DNS message may contain up to 65,535
bytes. Completed flows retain their small tuple/sequence state for idle pooled
connections; starting a new flow can evict the least recently used slot.
An incomplete frame idle for 30 seconds is discarded on the next TCP packet;
there is no separate timer, and retained buffers remain within the global cap.
A sequence gap, conflicting buffered retransmission, invalid framing, known
receive loss, incomplete capture or exhausted allocation budget stops
observation of that stream until a new handshake. Out-of-order segments are
therefore passed through without speculative reassembly. FIN/RST and observer
shutdown release the associated state. These limits affect learning, never the
ACCEPT verdict or the original TCP bytes.

## Kernel and firewall prerequisites

Runtime activation conservatively requires **Linux 3.10 or newer**,
`CAP_NET_ADMIN`, `nfnetlink_queue`, a usable NFQUEUE target/userspace extension,
and `--queue-bypass` support. The queue must acknowledge fail-open and GSO flags.
The daemon does not modify packets, so it accepts checksum-offloaded packets
without treating unfinished checksums as corruption. Builds for older supported
kernels still work in the default proxy mode; enabling NFQUEUE there fails
explicitly. There is no automatic mode selection or silent fallback.

If rule installation explicitly reports an unavailable `conntrack` match or
unsupported `--ctdir`/`--ctorigdstport` option, mt-c logs a warning and retries
that IP family with UDP/TCP source-port-53 rules. The chosen rule set survives
firmware reconciliation. In this compatibility mode replies from a redirected
nonstandard source port remain unobserved. Permission, policy, unrelated
extension and generic restore errors are not treated as proof of missing
conntrack support and still fail activation. A firmware that reports only a
generic error cannot be safely detected this way.
An unsupported conntrack revision-0 warning also permits this retry when the
reported failed line is exactly mt-c's optional original-port DNS rule; a
warning alone or a failure reported only at `COMMIT` does not.

On OpenWrt, install the optional `iptables-mod-nfqueue` package matching the
running firmware. Its package definition depends on `kmod-nfnetlink-queue` and
`kmod-ipt-nfqueue`. On nft-based systems, the kernel must also support the nft
queue expression used by iptables-nft. Entware cannot supply an arbitrary router
kernel module: the firmware must provide compatible support. No new mandatory
package dependency is imposed on default proxy users.

The enabled family's `mangle POSTROUTING` chain must already exist and have
**ACCEPT policy**. Other firewall rules retain their relative order. The observer
jump is kept at the end on every reconciliation, including when a firmware
rewrite appends new rules. This matters because an NFQUEUE `NF_ACCEPT` verdict
continues at the next netfilter hook, not the next rule in the same iptables
chain. The compiler checks the policy in the same snapshot used to build its
restore transaction and rejects a different policy before emitting it.
If a later reconciliation detects a changed policy while the observer is active,
it also stops the daemon: the committer is joined, the observer rules are removed,
and only then is the queue drained and closed. Closing the queue alone would be
insufficient because `--queue-bypass` also skips the remainder of that hook.

External firewall owners must preserve that requirement and trigger the existing
netfilter rebuild after changes. There is no cross-process transaction with
arbitrary firewall writers: an external policy/rule change can race between
snapshot and commit or introduce rules after the observer before reconciliation.
Do not enable this experiment where another firewall controller requires a DROP
policy or independently relies on terminal POSTROUTING rules.

## Failure and lifetime guarantees

The listener binds and configures successfully before the daemon installs the
queue rules. A normal stop removes the rules first, then drains already received
packets with ACCEPT verdicts, then closes the queue. Firmware reconciliation
includes the queue chain in the existing desired graph. Switching to proxy mode
removes the queue rules and restores the normal DNS remap.

The kernel queue is bounded at 1024 packets. Reaching that queue limit uses
fail-open; absence of a listener uses `--queue-bypass`. These mechanisms allow
subsequent responses through but can miss learning opportunities. Exhausting the
netlink socket receive buffer is a separate failure: older supported kernels,
including Linux 3.10, can drop those responses even with fail-open enabled. A
receive overflow is logged and counted; no lossless-overload guarantee is made.
A stalled userspace listener can still delay packets already queued. SIGKILL, a
fatal netlink error, or an unsuccessful shutdown drain may lose packets already
waiting in the kernel; bypass is not a guarantee of zero packet loss during a
crash.

Every received identifiable packet is issued an ACCEPT verdict, including
unsupported DNS payloads. Verdict backpressure has a bounded retry queue and a
one-second timeout. Fatal errors close the listener and stop the daemon with an
error instead of reporting a healthy but inactive observer. A graceful drain is
bounded as well. Optional query-history failures remain independent of DNS
forwarding. Configuration application retains the existing best-effort rollback
contract; it does not promise atomicity across listeners and all kernel tables.

## Verification and performance scope

- `test_dnsqueue`: Linux version/ACK validation, IPv4/IPv6 and extension headers,
  redirected UDP replies, TCP framing/segmentation/retransmission/state limits,
  unaligned network byte order, malformed/unsupported/truncated packets,
  callback-before-verdict ordering, exactly one successful verdict per packet,
  receive overflow, verdict backpressure/timeouts, and graceful drain.
- `test_dns_queue_rules`: UDP/TCP source/original-port, bypass and loopback rules,
  per-family conntrack compatibility and unrelated-error handling,
  configured names and queue 0/65535, terminal ordering after foreign rules,
  duplicate removal, DROP-policy rejection, active-policy-change notification,
  startup cleanup and firmware rebuild.
- `test_settings` and `test_yamlio`: real daemon lifecycle/HTTP/proxy sockets with
  narrow privileged-transport fakes; config roundtrips, old clients, no NFQUEUE
  upstream lookup/listener, live settings, switching back, failed startup and
  persistence rollback, retry, dormant legacy port 0 and ordered teardown after
  a detected policy change.
- Browser tests: mode/queue validation and payload, reload, retained proxy options,
  failed application/retry, English/Russian desktop and mobile layouts. API mocks
  in these tests do not establish kernel behavior.
- `tests/kernel/dnsqueue.py` with the production `dnsqueue-peer` helper: isolated
  router/client/external-server namespaces, actual IPv4/IPv6 UDP/TCP and netlink,
  port-53 queries redirected to 41100, DNS pipeline and ipset learning, unchanged
  bytes, firewall ordering/reconciliation, loopback exclusion, graceful
  stop, queue pressure, process death and active-policy-change cleanup. The
  existing netfilter CI runs both iptables-legacy and iptables-nft.
  Ordinary cases use the production queue limit of 1024. The pressure case
  changes only the test helper's outgoing queue-limit attribute to 32 and checks
  the kernel queue count with no socket drops before its probe. This isolates
  queue-limit fail-open from netlink/client receive-buffer loss; the production
  runtime limit and all flags, ACKs and verdicts are unchanged.

The development container forbids NETLINK_NETFILTER even inside a user/network
namespace, so it cannot produce local real-kernel evidence. CI kernel tests and
on-device checks are separate from transport fakes. This MR makes no throughput,
latency or memory advantage claim. Comparable proxy/NFQUEUE measurements on the
same router, resolver, packet corpus and rule set remain necessary before any
change to the default mode.

## References

- [Upstream NFQUEUE introduction](https://github.com/MagiTrickle/MagiTrickle/commit/5cd56b9241187f4f4399661c3eac721370ce4c3c)
- [Upstream all-egress/loopback correction](https://github.com/MagiTrickle/MagiTrickle/commit/657a872027328a4cfd8f21c43148c9f30016cdc5)
- [Redirected-query matching in upstream Go](https://github.com/MagiTrickle/MagiTrickle/commit/60011ab099e3488f0c1c30c188d3a2eeb94335f2)
- [mt-c issue #98](https://github.com/MagiTrickle/mt-c/issues/98)
- [OpenWrt NFQUEUE package definition](https://github.com/openwrt/openwrt/blob/main/package/network/utils/iptables/Makefile)
