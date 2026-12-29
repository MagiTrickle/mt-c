# Editable group and subscription rules

Use a disposable emulator. The guest template enables an unauthenticated
API and configures a blackhole route. The subscription source is loopback.
No public sites are queried. The first set of fixtures uses ordinary
per-row IDs. The last experiment combines exact-name files with editable
rows to measure the cost of a configuration that actually fits on flash.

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

## Host measurements

The CSV files record Linux x86-64 process CPU times and peak RSS. The
machine was shared with the emulators. All times in the tables are
medians of per-run means on the supplied query sets. These are isolated
matcher measurements. They cannot predict DNS packet latency on a router.
The host used regular seekable inputs, including Linux memory-backed files
for very large generated YAML. The backing store is outside the process RSS.

[host-memory.csv](host-memory.csv) contains one run for each size and
collection. The initial implementation used separately allocated fields
and a linear scan for masks. The packed build uses one allocation per
editable group row, the indexed patterns and incremental JSON construction.
The two input columns measure the generated YAML and gzip at level 1.
The saved columns measure the daemon's canonical YAML and its level 1
gzip output where available. The two representations differ. A blank
cell means the measurement was omitted. The 2M runs use plain YAML.

[response-memory.csv](response-memory.csv) isolates full response creation.
Each variant returned identical byte counts and CRC32s for the same input.
All three used the faster matcher. The middle variant serializes each row
before constructing the response string. The last one also packs group
fields. Subscription storage was already compact. At 100,000 mixed rules
the median peak including the final JSON over three runs was

| Collection | Original JSON tree, KiB | Per-row JSON, KiB | Packed fields too, KiB |
| --- | ---: | ---: | ---: |
| Group | 87,208 | 46,800 | 40,540 |
| Subscription | 76,448 | 43,376 | 43,392 |

The encoder still needs the complete HTTP body. Concurrent requests,
kernel sets, an old snapshot during reload and the WebUI have separate
costs. The peak reported here covers one process and one response.

### Pattern performance

[host-timings.csv](host-timings.csv) compares the original scan with the
suffix and keyword tables and PCRE2 minimum-length check (`min`). Each
entry below is the median of five runs of 100,000 rules in microseconds
per negative query. Hits and misses are reported separately in the CSV.
The generators deliberately include several short negative queries.
The PCRE2 shortcut only helps if a name cannot reach the minimum length
of the expression. Regex evaluation remains expensive for longer names.

| Shape | Group before | Group after | Subscription before | Subscription after |
| --- | ---: | ---: | ---: | ---: |
| wildcard | 1,458.33 | 0.35 | 1,044.85 | 0.20 |
| keyword | 4,868.89 | 1.22 | 5,692.77 | 0.84 |
| mixed | 1,061.25 | 62.85 | 830.34 | 49.61 |
| regex | 29,818.18 | 22,014.88 | 30,369.86 | 10,803.45 |

[host-thresholds.csv](host-thresholds.csv) has three rounds each at
100 and 10,000 rows. Variants 16, 64 and 256 leave that many patterns on
the initial scan before indexing simple literals. [host-regex.csv](host-regex.csv)
separates the minimum-length optimization from the variant with threshold
16. Repetition counts vary by cost. Each ID check is still performed.

[host-globs.csv](host-globs.csv) explores patterns with internal stars and
question marks. Here `old` already includes the simple literal tables.
These prototypes tested hashing a mandatory literal tail to select
candidates for full wildcard matching. The entries below give tail lengths
in bytes and bucket counts per length.

| Trial | Variants |
| --- | --- |
| times | chain 12/1024, large 12/4096, wide 16/4096, short 8/4096 |
| times-two | two 6+12/1024, full 6+16/4096, six 6/1024, pair 6+12/4096, four 6+16/1024 |
| majestic | Same pair variant, with domain names from the [Majestic Million sample](../namespace-storage/README.md) |

The selected pair variant checks a 12-byte tail when possible and falls
back to six bytes. The prototypes enabled the index at 512 scanned
patterns. The production threshold is 1,024 to reduce overhead on small
groups. The table stores candidates in original order. Hash collisions,
a short literal suffix shared by many patterns or patterns without any
literal tail can still require long scans.

At 100,000 group entries, the second trial reduced the median negative
lookup from 4,767 to 1.79 µs for all globs and from 264 to 74.7 µs for
the mix without namespace rules. For the Majestic experiment use the
first 100,000 normalized names in input order. Create one `sv?-*.NAME`
mask per row. Probe every 3,077th name from index zero and the last
name, skipping labels longer than 239 bytes in total. Check `svc-.NAME`
against the earliest matching row, then `sv12-.NAME` and
`svc-.NAME.invalid` for misses. Over three trials, the median negative
lookup went from 8,920 to 6.35 µs. The names come from a public list.
The patterns and the traffic are synthetic.

[host-lengths.csv](host-lengths.csv) tests a corner case where long
suffixes and a short keyword share a matcher. Prefix each fixture with
16 masks of the form `*.naN.test` for N from 0 to 15. For the mixed
fixture append 64 masks with a leading star followed by 1 through 64
copies of `b`, then `*z*`. For suffix-only drop that keyword. For
keyword-only add a trailing star to every run of `b`. The basic fixture
uses 64 `*.bN.test` suffixes and the same keyword. For subscriptions
prefix each source with `DOMAIN-WILDCARD,`.

Probe a negative name with 31 copies of `a` or four labels of 63, 63, 63
and 61 copies separated by dots. Also verify the ID for `a.na0.test`
and, where applicable, the same negative name with the first byte
replaced by `z`. The median negative lookup over five trials on the
253-byte mixed fixture fell from 283 to 12 µs for a group and from
321 to 10 µs for a subscription. Separate length masks let only the
first pass consider the long suffixes. The shorter walks only need to
look for a single-byte keyword. Individual timings varied under load.
No general speedup is implied for tables containing one type of pattern.

## Combining exact names with editable rules

This fixture uses no namespace or namespace-list rules. It combines
1,950,000 case-sensitive exact names with 15,000 simple wildcards,
10,000 keyword masks, 5,000 general globs, 2,000 regexes, 12,000 IPv4
networks and 6,000 IPv6 networks. Each of the eight files has one ID.
The 50,000 remaining rows have individual IDs. A hit on an exact name
does not cover its subdomains. A deployment that needs an ID or exception
per name must keep the corresponding rows editable.

Run the compiler on a workstation. Retain the output directories and their
boundary files there. This example generates two versions in a new directory.

```sh
work=$(mktemp -d)
fixture=tools/bench/mixed_domain_list.py
compiler=tools/compile_namespace.py
make -C src/backend-c CFLAGS_EXTRA=-Werror bench_namespace_list bench_rule_types
for i in 0 1; do
  python3 -B "$fixture" names --first "$i" > "$work/names"
  if [ "$i" = 0 ]; then
    python3 -B "$compiler" --compact --exact --parts 8 "$work/names" "$work/v0"
    set --
  else
    python3 -B "$compiler" --compact --exact --previous "$work/v0" "$work/names" "$work/v1"
    set -- --previous "$work/v0"
  fi
  python3 -B "$fixture" group --directory "$work/v$i" --first "$i" "$@" > "$work/group$i"
  python3 -B "$fixture" cases --directory "$work/v$i" --first "$i" > "$work/cases$i"
  EXACT=1 COUNT=1950000 src/backend-c/build/host/bench-namespace-list \
    check-parts "$i" "$work/v$i"/part*.mtn
done
```

With this input the initial eight files occupy 11,737,357 bytes and
their index payloads with page offsets need 22,424,804 bytes. Each
version passes 1,950,000 positive checks, the same number of wrong-case
checks and 19,500 subdomain checks. Shifting the window changes two
files. Stage `v1/part01.mtn` and `v1/part02.mtn` as `bpart01.mtn` and
`bpart02.mtn` alongside the original files in the router's lists directory.
The new group refers to those names and six original files. The two new
files require 2,934,087 bytes of staging space and an extra 5,606,492
bytes of index memory during reload. Keep the previous configuration
and files until the new version is active. See the [installation and
rollback procedure](../../../../docs/namespace-lists.md).

### Updating a subscription alongside exact files

A second fixture puts the same 1,950,000 exact names in group
`87654321` and the other 50,000 rows in subscription `12345678`.
Keep the original eight files fixed during a feed update. The two
collections have separate kernel sets. The feed uses the existing
loopback HTTP fixture and needs no external DNS or subscription server.

```sh
python3 -B "$fixture" subscription --directory "$work/v0" > "$work/subscription"
python3 -B "$fixture" list-cases --directory "$work/v0" > "$work/list-cases"
for i in 0 1; do
  python3 -B "$fixture" feed --first "$i" > "$work/feed$i"
  python3 -B "$fixture" feed-cases --first "$i" > "$work/feed-cases$i"
done
```

On a disposable guest, start with the empty subscription, serve `feed0`
at `http://127.0.0.1:39588/list` and POST `{}` to
`/api/v1/subscriptions/12345678/sync`. Use a fresh phase address range
for each probe. Run `namespaceprobe 249 --cases feed-cases0` and
`MT_GROUP_ID=87654321 namespaceprobe 250 --cases list-cases`. Serve
`feed1` and sync again. Use `feed-cases1` and `list-cases` for phases
251 and 252, then repeat after restart with phases 253 and 254.
Check both sets for addresses leaked from the other collection and
compare all returned rule IDs to the saved YAML. Six source records
change between feeds. The other 49,994 must retain their IDs.

### A deliberately repetitive upper bound

Keep the same two 50,000-row feeds and replace the exact group with
one file containing 99,950,000 names such as `h00000000.bench.test`.
This tests a logical count of 100 million without any namespaces. The
numbered labels share nearly all page data. The
[storage measurements](../namespace-storage/README.md) show how adding
variety to the input changes the space required.

Use the workstation build and variables above with no `DIVERSE` or
`SCATTER` environment setting. Pipe names in reverse-byte sort order
to avoid staging a text file.

```sh
(
  set -eu
  export EXACT=uniform COUNT=99950000
  probe=src/backend-c/build/host/bench-namespace-list
  "$probe" sorted |
    python3 -B "$compiler" --presorted --compact --exact /dev/stdin "$work/uniform.mtn"
  "$probe" check "$work/uniform.mtn"
)
python3 -B "$fixture" uniform > "$work/uniform.yaml"
python3 -B "$fixture" uniform-cases > "$work/uniform-cases"
```

The standalone check requires every exact name to match, every
capitalized spelling to miss and every hundredth name with an extra
label to miss. For the live test, install `uniform.mtn` under `lists/`
beside the configuration. Use the same feed update and restart as above.
Use phases 31, 33 and 35 for the feed, then 32, 34 and 36 for the exact
group with `MT_GROUP_ID=87654321` and `--cases uniform-cases`. These
216 DNS samples per phase include page boundaries and both ends of the
range. They are separate from the exhaustive matcher check.
