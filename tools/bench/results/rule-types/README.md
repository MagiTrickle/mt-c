# Editable group and subscription rules

Use a disposable emulator. The guest template enables an unauthenticated
API and configures a blackhole route. The subscription source is loopback.
No public sites are queried. All fixtures use ordinary per-row IDs and no
compiled lists.

| Fixture | Group rule | Typed subscription | mixed | no-namespace |
| --- | --- | --- | ---: | ---: |
| domain | exact host | DOMAIN | 50% | 60% |
| namespace | host and subdomains | DOMAIN-SUFFIX | 25% | 0% |
| wildcard | `*.host` | DOMAIN-WILDCARD | 10% | 12% |
| keyword | `*literal*` | DOMAIN-KEYWORD | 5% | 10% |
| regex | anchored PCRE2 pattern | DOMAIN-REGEX | 1% | 1% |
| subnet | IPv4 /29 | IP-CIDR | 6% | 10% |
| subnet6 | IPv6 /64 | IP-CIDR6 | 3% | 5% |
| glob | `sv?-*.host` | DOMAIN-WILDCARD | 0% | 2% |

The ratios are synthetic. The generator repeats each mix every 100
rows. A single-type fixture uses 100% of the indicated pattern. Use a
multiple of 100 for mixed groups. Adding `--first 1` to each command
removes the first rule of each kind and appends a different one of the
same kind. The remaining sources keep their IDs. Subscriptions fetched
from the HTTP source receive IDs from the daemon.

## Local checks

Run from the repository root. The C program accepts a regular file for
the normal streaming YAML loader. Piping into a non-seekable file can
select a different parser. Use a fresh directory for these files.

```sh
make -C src/backend-c CFLAGS_EXTRA=-Werror bench_rule_types
python3 -B tools/bench/tests/test_rule_types.py
work=$(mktemp -d)
fixture=tools/bench/rule_types.py
bench=src/backend-c/build/host/bench-rule-types
python3 -B "$fixture" group mixed 100000 > "$work/input"
python3 -B "$fixture" cases mixed 100000 > "$work/cases"
"$bench" "$work/input" "$work/cases" "$work/yaml"
printf 'configVersion: 0.8.8\n' | gzip -c > "$work/gzip"
"$bench" "$work/yaml" "$work/cases" "$work/gzip"
"$bench" "$work/gzip" "$work/cases"
gzip -dc "$work/gzip" | cmp "$work/yaml" -
```

Repeat with `subscription` instead of `group` to load a cached typed
subscription. Use `feed` to produce the HTTP response and `subscription
mixed 0` for the empty initial subscription. The generator can exceed
the supported fetch or gzip limits for host sizing. A subscription fetch
is limited to 100,000 rows and 8 MiB. The limit on compressed configuration
is 64 MiB after decompression.

The C harness loads the configuration, retains it while building a DNS
snapshot, then checks the exact ID returned on hits and the absence of an
ID on misses. Process CPU times use nanoseconds. Hit and miss times sum
the corresponding queries, including clock overhead. `VmHWM` is read after
load and again after lookups, before any optional save. Neither measurement
includes the kernel sets, routing, simultaneous reload or an HTTP response.
Static networks bypass the DNS matcher. The five unrelated DNS probes for
a pure subnet fixture only verify that property.

Set `QUERY_REPEATS=N` to test each name N times in succession before
moving to the next name. Divide `hit_ns` or `miss_ns` by its count and
the number of repetitions to obtain a per-query mean. Markers on standard
error delimit the query loop. Set `BENCH_RESPONSE=1` for one complete
group GET or manual subscription sync JSON response. This includes the
active matcher and the final string. The byte count, CRC32 and additional
high-water measurement describe the encoded response before the transport.
The load and query peaks exclude that optional step.

## Router checks

Build [the DNS probe](../namespace-list-2m/README.md) for the guest.
Copy the cases file to the guest. The program accepts
`probe-dns PHASE --cases FILE`. Choose a fresh phase number from 1 to 254.
It tests actual IPv4 and IPv6 addresses with `ipset test` before sending
DNS requests. The static probes check network starts, interior addresses,
last addresses and a missing network. DNS requests include exact names,
subdomains and similar names that should miss. The loopback DNS upstream
answers with a different IPv4 address per query. Verify the DNS answer
and the resulting set membership over UDP and TCP. The optional
`--selftest` bypasses the daemon and kernel, and checks only the DNS fixture.

## Isolating the memory needed for the group and matcher

A complete two-million-row input file exceeds the decoded gzip limit
on these fixtures. To measure the in-memory stages independently, create
the first 100 rows and the query file for the desired final count. Copy
them and the matching target build of `bench-rule-types` to an idle
disposable guest. Use a separate process with a conservative address
space limit. For example, on the host run

```sh
python3 -B tools/bench/rule_types.py group no-namespace 100 > seed
python3 -B tools/bench/rule_types.py cases no-namespace 2000000 > cases
```

In a guest with enough headroom for a 48 MiB test process, run

```sh
(ulimit -v 49152 && BENCH_GROUP_ROWS=2000000 ./bench-rule-types seed cases)
```

Use the unshifted seed and a multiple of 100. The helper expands it in
RAM using the same editable row constructor, the same IDs and the same
source strings. The fixture tests compare the serialized YAML byte for
byte with the full file and check the response size and checksum. The
`load_ns` field includes generation. Exit code 3 reports where row
allocation failed and 4 reports snapshot construction failure. These
limits apply to virtual memory including libraries. Peak RSS can be
lower, particularly if the next large allocation failed.

This isolates one group and its DNS matcher. It does not read the full
YAML, process an HTTP upload, build kernel sets, save a new configuration
or retain a second generation. A successful result here alone cannot
establish that a router can run that configuration.
