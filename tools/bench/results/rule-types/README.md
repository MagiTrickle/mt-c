# Editable group and subscription rules

Use a disposable emulator. The guest template enables an unauthenticated
API and configures a blackhole route. The subscription source is loopback.
No public sites are queried. All fixtures use ordinary per-row IDs and no
compiled lists.

| Fixture | Group rule | Typed subscription | Share in mixed |
| --- | --- | --- | ---: |
| domain | exact host | DOMAIN | 50% |
| namespace | host and subdomains | DOMAIN-SUFFIX | 25% |
| wildcard | `*.host` | DOMAIN-WILDCARD | 10% |
| keyword | `*literal*` | DOMAIN-KEYWORD | 5% |
| regex | anchored PCRE2 pattern | DOMAIN-REGEX | 1% |
| subnet | IPv4 /29 | IP-CIDR | 6% |
| subnet6 | IPv6 /64 | IP-CIDR6 | 3% |

The ratios are one synthetic workload. The generator repeats this mix
every 100 rows. A single-type fixture uses 100% of the indicated pattern.
Use a multiple of 100 for mixed groups. Adding `--first 1` to each command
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
