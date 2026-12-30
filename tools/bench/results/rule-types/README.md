# Editable group and subscription rules

Use a disposable emulator. The guest template enables an unauthenticated
API and configures a blackhole route. The subscription source is loopback.
No public sites are queried. The first set of fixtures uses ordinary
per-row IDs. The last experiment combines exact-name files with editable
rows to measure the cost of a configuration that actually fits on flash.

| Fixture | Group rule | Typed subscription | mixed | no-namespace | router |
| --- | --- | --- | ---: | ---: | ---: |
| domain | exact host | DOMAIN | 50% | 60% | 78% |
| namespace | host and subdomains | DOMAIN-SUFFIX | 25% | 0% | 0% |
| wildcard | `*.host` | DOMAIN-WILDCARD | 10% | 12% | 8% |
| keyword | `*literal*` | DOMAIN-KEYWORD | 5% | 10% | 8% |
| regex | anchored PCRE2 pattern | DOMAIN-REGEX | 1% | 1% | 1% |
| subnet | IPv4 /29 | IP-CIDR | 6% | 10% | 2% |
| subnet6 | IPv6 /64 | IP-CIDR6 | 3% | 5% | 1% |
| glob | `sv?-*.host` | DOMAIN-WILDCARD | 0% | 2% | 2% |

The ratios are synthetic. The generator repeats each mix every 100
rows. A single-type fixture uses 100% of the indicated pattern. Use a
multiple of 100 for mixed groups. Adding `--first 1` to each command
removes the first rule of each kind and appends a different one of the
same kind. The remaining sources keep their IDs. Subscriptions fetched
from the HTTP source receive IDs from the daemon.

## Local checks

Run from the repository root. The C program accepts a regular file for
the normal streaming configuration loader. Piping into a non-seekable file can
select a different parser. Use a fresh directory for these files.

```sh
make -C src/backend-c CFLAGS_EXTRA=-Werror all bench_rule_types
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

For remote timing, set `BENCH_IO=sync` and run the guest process with a
pipe for standard input. Read standard error line by line. On each
`begin load`, `begin queries` or `begin save` line, sample the host clocks
and flush one newline to the process. Take the second sample when the
matching `end` line arrives. The query markers require `QUERY_REPEATS`
and the save markers require a destination path. A missing acknowledgement
fails the run. This handshake keeps SSH from delivering both timestamps
together and includes a transport round trip. Check an empty round trip
and use longer trials for short operations. `BENCH_IO=1` still works for
local runs without acknowledgements.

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

A complete two-million-row YAML input exceeds the decoded gzip limit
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

### Two million editable rows on the host

Peaks include the group model and a DNS snapshot. Numbers are MiB, rounded
to one decimal place. The packed run used the implementation through
`1724771`, before the additional regex filter. Both builds read the full
plain YAML. Neither run included kernel state.

| Workload | YAML | gzip input | Initial peak | Packed peak |
| --- | ---: | ---: | ---: | ---: |
| No namespace | 164.4 | 31.9 | 407.4 | 277.8 |
| Mixed | 166.7 | 33.2 | 441.2 | 311.2 |
| Exact domain | 165.9 | 33.3 | 417.6 | 295.6 |
| Simple suffix wildcard | 173.6 | 33.3 | 478.3 | 309.6 |
| Keyword | 152.6 | 26.5 | 417.2 | 260.5 |
| General glob | 181.2 | 33.2 | 478.2 | 356.2 |
| Regular expression | 198.4 | 33.5 | 943.0 | 814.1 |
| Namespace | 171.7 | 33.1 | 446.6 | 324.5 |
| IPv4 network | 150.2 | 19.1 | 310.8 | 188.6 |
| IPv6 network | 161.0 | 18.0 | 311.1 | 188.6 |

The 2M no-namespace input compresses to 33,402,399 bytes. Its decoded
size is 172,333,840 bytes. Loading that gzip file returned the configured
size-limit error on both the host and KN-3812. Even a small compressed
file can exceed the decode budget. The size of an active configuration
also excludes any staging space required to replace it.

### Full configuration storage

Build the daemon and harness as in the local checks. Run in a fresh
directory for the generated files. The commands below use repository
paths from the root.

```sh
python3 -B tools/bench/tests/test_rule_store.py
python3 -B tools/bench/rule_store_io.py --rows 100000 --trials 3 > host-store-io.csv
bench=src/backend-c/build/host/bench-rule-types
work=$(mktemp -d)
for shape in no-namespace router
do
  python3 -B tools/bench/rule_types.py group "$shape" 100 > "$work/seed"
  python3 -B tools/bench/rule_types.py cases "$shape" 2000000 > "$work/cases"
  BENCH_EXPORT=compact BENCH_GROUP_ROWS=2000000 \
    "$bench" "$work/seed" "$work/cases" "$work/$shape.mtc"
  python3 -B tools/bench/rule_storage.py --verify "$work/$shape.mtc" \
    --shapes "$shape" --count 2000000
  "$bench" "$work/$shape.mtc" "$work/cases"
done
```

[host-store-io.csv](host-store-io.csv) uses the offline converter to
produce canonical plain YAML, gzip YAML and MTCFG1 files from the same
seed. The canonical exports match byte for byte. Each process loads one
file, builds a snapshot, checks sampled names and saves over that file.
Check the SHA-256 again after each save. Rotate format order between the
three trials. The table reports median process CPU milliseconds and peak
RSS in MiB through the queries for 100,000 rows. The save includes
compression. Process CPU omits time blocked on storage.

| Collection | Workload | Load gzip | Load compact | Save gzip | Save compact | Peak gzip | Peak compact |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Group | no-namespace | 558.4 | 68.2 | 390.7 | 72.0 | 19.1 | 19.1 |
| Group | mixed | 636.0 | 95.3 | 379.9 | 118.5 | 22.1 | 22.2 |
| Group | domain | 653.8 | 55.6 | 460.7 | 67.1 | 21.0 | 21.0 |
| Subscription | no-namespace | 644.4 | 83.8 | 369.7 | 96.8 | 22.8 | 22.7 |
| Subscription | mixed | 633.7 | 75.3 | 425.7 | 93.9 | 24.6 | 24.6 |
| Subscription | domain | 433.6 | 48.2 | 366.4 | 58.9 | 23.9 | 24.0 |

[host-store-large.csv](host-store-large.csv) covers two full compact
files with two million individually editable rules and no namespace
entries. The first command generates the model in memory and exports it.
The second process loads the complete saved file from disk before
building the snapshot. The independent verifier compares every record,
including ordered IDs and raw strings. The matcher tests 21 positive
and 48 negative queries per file. These runs do not install routes.

| Group | Stored MiB | Decoded MiB | Cold load peak MiB | With matcher MiB | IPv4 | IPv6 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| no-namespace | 28.1 | 54.6 | 212.2 | 278.0 | 200,000 | 100,000 |
| router | 28.7 | 56.3 | 216.4 | 283.4 | 40,000 | 20,000 |

The first workload exceeds the default 65,536-entry limit per family
and set. The second retains all seven rule shapes with fewer networks.
Both fit the decoded file limit. Neither fits a 128 MiB router as
individual objects. Atomic replacement also needs room for the complete
next file. See [manual selection and rollback](../../../../docs/config-storage.md).

### Reading and exporting 100,000 rows in Router Emulator

[router-store-io.csv](router-store-io.csv) uses `bench-rule-types` with
the daemon stopped and `ulimit -v 49152` (48 MiB). Generate the
`no-namespace` group and subscription separately. Use the offline
converter to create gzip YAML and MTCFG1, and confirm that converting
the latter back to YAML gives the decompressed former byte for byte.
Copy both pairs and the cases to the guest's tmpfs. Use the same inputs
on both models. For each pair run the following on a new output path.

```sh
BENCH_IO=sync BENCH_EXPORT="$format" ./bench-rule-types "$input" cases "$output"
```

Read the phase markers over SSH. For each `begin` line record the host
wall clock and QEMU process CPU time before sending a newline to let the
guest proceed. Record both clocks again on `end`. This prevents a pair of
markers arriving together from producing a spurious zero. The `ack`
columns time a separate empty exchange. Times include delivery of the
acknowledgement and the ending marker. Discarded earlier unsynchronized
trials are excluded. Verify 21 matches and 48 misses, and check the full
decoded SHA-256 of every output before using that output as the next
input. Reverse the collection and format order in the second round.

Medians of three trials, in wall seconds, for the file operations alone.
Each export writes a new file. The comparison that can skip a flash
write is a separate experiment. Individual times varied with host load.

| Router | Collection | Load gzip | Load compact | Export gzip | Export compact |
| --- | --- | ---: | ---: | ---: | ---: |
| KN-3812 | Group | 40.22 | 3.23 | 21.88 | 3.26 |
| KN-3812 | Subscription | 38.31 | 2.21 | 17.91 | 2.01 |
| KN-1910 | Group | 123.20 | 1.98 | 84.75 | 5.63 |
| KN-1910 | Subscription | 248.02 | 3.89 | 89.02 | 8.15 |

MTCFG1 reduced the group file from 1,716,974 to 1,468,787 bytes and
the subscription file from 1,753,152 to 1,538,375 bytes. Peak RSS with
the matcher on KN-1910 was about 10 MiB for the group in either format.
For subscriptions the median dropped from 14,928 to 12,124 KiB.
DNS listeners, the rest of the daemon and kernel sets need additional
memory. These tests do not measure end-to-end startup.

### Memory during load and reload

[host-store-packed.csv](host-store-packed.csv) isolates the allocation
changes in `77c5772` against `d000028`. Both binaries read the same files
generated above. The small cases use 100,000 rows and the large cases
use 2,000,000. Run each in a fresh process, alternating binary order in
three pairs. Use `BENCH_EXPORT=compact` or `BENCH_EXPORT=gzip` and a new
output path, then compare the saved file with the input byte for byte.
Each process checks 21 hits by ID and 48 misses. Median process high-water
marks through matcher queries on x86-64 were as follows.

| Workload | Rows | Before (MiB) | Packed (MiB) |
| --- | ---: | ---: | ---: |
| Group, no-namespace, compact | 100,000 | 19.2 | 17.9 |
| Subscription, no-namespace, compact | 100,000 | 22.8 | 18.2 |
| Group, no-namespace, compact | 2,000,000 | 278.0 | 251.4 |
| Group, router, compact | 2,000,000 | 283.4 | 253.7 |

To measure live reload separately, run
`BENCH_RELOAD=1 build/host/bench-rule-types CONFIG CASES` in the backend
directory. The benchmark hands the initial snapshot to the DNS pipeline,
calls `mt_app_reload_config` on the same file and repeats the name and ID
checks through the pipeline. The reported peaks include the whole process.
The host benchmark keeps kernel routes disabled. For all three formats
and both collections, run `python3 -B tools/bench/rule_store_io.py --reload`
from the repository root.

[host-store-reload.csv](host-store-reload.csv) uses the same benchmark
source from `7219fc2` linked against three backend revisions. The baseline
is `d000028`. The shared variant is `7219fc2`, including packed rows and
reuse of identical rows and DNS snapshots. The final variant adds the
two-byte ID partition in `83b69e5`. Run the three binaries in rotating
order on the same unmodified input, one process per variant and trial.
Each of 54 processes validated the 21 hits and 48 misses before and after
reload. Values below are medians of three runs. Peak RSS is in MiB and
CPU time is in milliseconds. Timing varied under concurrent VM load.

| Collection | Shape | Rows | Format | Baseline peak | Shared peak | Final peak | Baseline CPU | Final CPU |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| Group | no-namespace | 100,000 | gzip | 32.8 | 27.3 | 26.9 | 617.9 | 550.8 |
| Group | no-namespace | 100,000 | compact | 33.0 | 19.8 | 19.4 | 100.9 | 36.1 |
| Subscription | no-namespace | 100,000 | gzip | 41.8 | 37.8 | 37.8 | 1070.2 | 699.1 |
| Subscription | no-namespace | 100,000 | compact | 41.6 | 21.2 | 21.2 | 188.7 | 45.6 |
| Group | no-namespace | 2,000,000 | compact | 549.4 | 282.6 | 274.5 | 4225.7 | 1188.6 |
| Group | router | 2,000,000 | compact | 561.3 | 284.9 | 276.8 | 4618.9 | 1072.9 |

These results cover an unchanged file. A DNS rule change, a different
priority or new content behind a local list can require a fresh matcher.
On a device near its memory limit this may require stopping the service.

### Sharing exact names and avoiding flash writes

The following measurements are separate paired experiments on x86-64.
Each cell is the median of three runs per variant. CPU times exclude
scheduling delays, which were substantial with several QEMU guests active.
The cases use the same generator and compact inputs as the previous table.
The `router` group has 1.56 million exact rules, 160,000 simple masks,
160,000 keywords, 20,000 regexes, 40,000 other globs, 40,000 IPv4 networks
and 20,000 IPv6 networks. It has no namespace rules.

[Exact row references](host-exact-refs.csv) compare the previous matcher
with the matcher retaining immutable domain rows. Every cold run adds
8,192 hits and 8,192 misses to the 69 ordinary checks. For indices
`j = 1..8192`, use domain number `(j * 104729) % domain_count`, its ID
and an uppercase or `www.` variant on alternating iterations. Reload
runs use the original 69 checks before and after the reload.

| Group | Rows | Cold peak before → after (MiB) | Reload peak before → after (MiB) |
| --- | ---: | ---: | ---: |
| no-namespace | 100,000 | 17.9 → 16.2 | 19.5 → 17.8 |
| no-namespace | 2,000,000 | 251.4 → 218.5 | 274.7 → 237.8 |
| router | 2,000,000 | 253.6 → 210.1 | 277.0 → 229.7 |

[Save trials](host-save.csv) check file identity as well as content.
Use `bench-rule-types CONFIG CASES DESTINATION` with a private mode 0600
copy at the destination. Start each run with either the same bytes,
a changed priority in the header, or the enabled flag inverted on the
last row. Both writers had to reproduce the original SHA-256. In the
comparison variant only the identical case kept the inode. For two
million rows it took 978 ms of CPU versus 2,913 ms for a rewrite.
The comparison adds work when contents change. The header case took
2,963 ms versus 2,284 ms, and the last flag took 4,252 ms versus 2,998 ms.
These times cover saving alone. A replacement still needs space for
a second file and a durable rename.

### Refreshing subscriptions and cached routes

[Subscription parsing](host-fetch.csv) uses
`bench-large-rules fetch plain|packed OLD_FEED NEW_FEED` with
`rule_types.py feed SHAPE 100000`. Use the same input twice, then repeat
with `--first 1` for the second input. The no-namespace case kept 100,000
IDs on an identical refresh and 99,993 on a shift. The median peak
fell from 42.7 to 33.5 MiB in both cases. The packed variant also kept
the unchanged row objects. This comparison excludes network transfer.

[Cached DNS results](host-warm-cache.csv) use
`bench-rule-cache CONFIG CASES ordered` and `indexed` as the first
variant in alternating trials. Each process compares both projections
and checks addresses and TTLs. For the two-million-row router fixture
with 69 names and 21 dynamic addresses, median CPU time for this step
fell from 3,901 to 86 ms. Full reload includes reading the configuration,
validation and kernel routing work outside these timers.

### Sending a full group or subscription through HTTP

The [paired response trials](host-responses.csv) include the loaded
model, matcher and serialization. A fresh process handles each arm.
The streaming arm counts the exact content length, retains row references
and emits the complete body in bounded chunks. Length, CRC32, DNS hits
and misses have to agree on every run. Preparation time ends when the
size is known. Total CPU includes preparation and consuming all bytes,
excluding socket I/O and browser parsing.

| Collection | Rows | Body (bytes) | Peak before → after (MiB) | Preparation after (ms) | Total CPU before → after (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Group, no-namespace | 100,000 | 9,113,543 | 33.8 → 17.0 | 6.9 | 110.5 → 16.7 |
| Subscription, no-namespace | 100,000 | 9,025,490 | 35.9 → 19.0 | 5.7 | 131.4 → 17.8 |
| Group, router | 2,000,000 | 183,800,673 | 564.6 → 225.3 | 354.3 | 4,509.7 → 805.4 |

Run from the repository root on a host with enough memory for both
encoders and temporary space for the generated YAML.

```sh
make -C src/backend-c all bench_rule_types bench_rule_cache bench_large_rules
python3 -B tools/bench/rule_store_io.py --responses --shapes no-namespace
python3 -B tools/bench/rule_store_io.py --responses --collection group --rows 2000000 --shapes router
```

The rules-only endpoint omits group metadata. Set `BENCH_RULES_ONLY=1`
and `BENCH_RESPONSE=stream` directly on `bench-rule-types CONFIG CASES`
to reproduce its 183,800,569-byte payload. HTTP request limits still
apply to imports and edits. The WebUI must hold the decoded array.

### DNS during preparation of large HTTP responses

[host-http-latency.csv](host-http-latency.csv) uses the
[loopback server and client](../../http-latency/README.md) from `82697a9`.
Link the same benchmark code with each backend and run the client with
`--trials 1 --interval-ms 5` on the same two-million-row `router` file.
Run one variant at a time. Rotate the starting variant for each of three
rounds. The baseline is `b18b9cb`, incremental is `82697a9` and cached
is `2a98bb1`. In each fresh server the rules request is cold, the groups
request includes that same array and the snapshot adds a revision pass.
The full responses, array hashes and snapshot revisions matched across
all 27 transfers. The CSV records preparation and body phases separately.

The table gives medians from the three rounds. Time to first byte (TTFB)
is wall time. First batch CPU time measures the first event loop turn.
The final two columns count probes that both started and finished during
preparation. A preparation shorter than the probe interval can finish
without a single probe.

| Backend | Route | TTFB (ms) | First batch CPU (ms) | DNS | Short GETs |
| --- | --- | ---: | ---: | ---: | ---: |
| Baseline | Rules | 980.4 | 334.84 | 0 | 0 |
| Incremental | Rules | 599.7 | 0.15 | 64 | 71 |
| Cached | Rules | 1,021.7 | 0.12 | 74 | 94 |
| Baseline | Groups | 726.9 | 265.56 | 0 | 0 |
| Incremental | Groups | 752.6 | 0.15 | 84 | 93 |
| Cached | Groups | 2.1 | 0.28 | 0 | 0 |
| Baseline | Snapshot | 1,440.3 | 927.41 | 0 | 0 |
| Incremental | Snapshot | 3,893.3 | 0.12 | 288 | 331 |
| Cached | Snapshot | 2,265.9 | 0.14 | 188 | 219 |

The cached groups request took two event loop batches to its header,
down from 3,908. Sending the 183,800,686-byte body still took a median
2.61 seconds on loopback. Snapshot preparation still visits every byte
for the revision. Host load varied substantially with concurrent QEMU
tests. Shorter individual batches help other clients even when the full
transfer takes longer. Median process high-water RSS was 226.0 MiB at
baseline, 211.2 MiB incremental and 210.9 MiB cached.

### DNS while saving an editable group

[host-save-dns.csv](host-save-dns.csv) covers twelve requests to
`POST /api/v1/system/config/save` on a two-million-row compact file.
Use the [save benchmark](../../http-latency/README.md) with `--save`,
`--trials 1 --interval-ms 5` and a fresh process and copy for each cell.
Run unchanged first and then `--changed` in each of three rounds. Reverse
the order of baseline and `--cooperative` in round two. Both modes use
the same server binary. The cooperative mode polls only the DNS proxy
while the parent HTTP handler saves the file.

Each cell below is the median over three rounds. The last column gives
the median of the worst DNS latency in each run. It includes probes
that finished after the save.

| File | Mode | Wall (ms) | CPU (ms) | DNS replies during save | Max DNS (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| Unchanged | Baseline | 2,110 | 914 | 0 | 2,110 |
| Unchanged | Cooperative | 3,362 | 1,533 | 319 | 97 |
| Changed | Baseline | 7,784 | 3,072 | 0 | 7,783 |
| Changed | Cooperative | 7,440 | 2,870 | 634 | 152 |

All twelve saves returned HTTP 200. An unchanged file kept its inode and
SHA-256. Changing one setting replaced the file and produced the same new
SHA-256 in all six trials. The rule array stayed identical. Concurrent
short HTTP probes still waited for the handler to finish. Host load from
other emulator runs varied. Polling can add CPU and wall time and cannot
bound stalls in a single filesystem call.

### Sizes of alternative rule encodings

Run the size comparison on the host with Python 3.12.14 and zlib 1.3.2.

```sh
python3 -B tools/bench/rule_storage.py --shapes mixed no-namespace router domain subnet subnet6 > host-rule-storage.csv
python3 -B tools/bench/rule_storage.py --domains domains.txt --shapes domain > host-rule-corpus.csv
```

[host-rule-storage.csv](host-rule-storage.csv) compares the row payloads
from the existing group and typed subscription fixtures. Each row keeps
its type, source string, enable flag and four-byte ID. The YAML measurement
uses the generated flow-style rows. JSON is one compact array of objects
with the same fields. Neither text fixture includes an empty rule name.
The shuffled runs permute the same IDs with Python's `Random(120)`,
preserving row order and the set of IDs. This breaks the relationship
between synthetic host labels and their IDs.

[host-rule-corpus.csv](host-rule-corpus.csv) replaces synthetic exact names
with the first 100,000 entries of the
[Majestic Million sample](../namespace-storage/README.md#real-names)
in their original order, with lower-case ASCII names, one per line.

Each test compresses the payload as one level 1 gzip member. The byte
counts exclude all shared settings, collection headers, counts and file
headers outside gzip. They cannot predict the file size after a daemon
save, CPU cost, UBIFS allocation or peak memory.

All binary estimates store raw IDs and a flag byte with a type code.
`nul` terminates each original UTF-8 string with a zero byte. `length`
uses a single byte for its length, valid for every tested string.
`reverse` reverses string bytes before adding the terminator.
`columns256` groups 256 IDs, followed by their flags and NUL-terminated
strings. `cidr` stores the prefix length and significant address bytes
for canonical network literals. `typed` represents known feed prefixes
using the flag byte, including a distinct keyword code. `typed-cidr`
combines the two. For a cross-check, strip the metadata length,
YAML metadata and single nine-byte collection header from each decoded
compact C output. Its rule bytes matched the `nul` layout exactly for
all 11 fixtures at 300 rows each in both collections. The other binary
layouts are experimental and have no production reader.

Gzip level 1, bytes per 100,000 rows with fixture IDs.

| Workload | Collection | YAML | JSON | NUL | Length | Separate columns |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| no-namespace | group | 1,667,301 | 1,644,081 | 1,468,207 | 1,489,176 | 1,403,798 |
| no-namespace | subscription | 1,680,408 | 1,690,148 | 1,537,736 | 1,550,173 | 1,471,185 |
| router | group | 1,730,157 | 1,698,375 | 1,504,360 | 1,535,731 | 1,441,291 |
| router | subscription | 1,732,196 | 1,749,742 | 1,582,432 | 1,603,468 | 1,506,640 |
| corpus-domain | group | 1,595,224 | 1,570,591 | 1,273,640 | 1,321,106 | 1,216,858 |
| corpus-domain | subscription | 1,582,829 | 1,604,851 | 1,385,950 | 1,407,628 | 1,277,504 |
| subnet | group | 1,001,243 | 1,006,961 | 699,094 | 743,702 | 719,450 |
| subnet | subscription | 1,010,932 | 1,008,946 | 708,636 | 755,089 | 732,771 |
| subnet6 | group | 941,859 | 967,032 | 674,951 | 671,918 | 700,876 |
| subnet6 | subscription | 963,897 | 975,615 | 708,925 | 708,404 | 712,665 |

For the no-namespace fixture the NUL layout reduces the decoded group
payload from 8,613,428 to 2,861,428 bytes. With gzip, the saving is 11.9%
for groups and 8.5% for subscriptions. With shuffled IDs it becomes
16.1% and 11.7% respectively. For real names the corresponding savings
with fixture IDs are 20.2% and 12.4%.

Separating ID and flag columns reduces compressed size on these domain
fixtures but increases it for the two network-only groups with fixture
IDs. The optional binary network encoding takes 577,190 bytes for IPv4
and 583,860 bytes for IPv6 in those groups. On the no-namespace group
it saves only 32,778 bytes beyond the NUL layout. The network inputs
use consecutive aligned prefixes, so the results depend on list order.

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

### Regexes with a required ending

[host-regex-tail.csv](host-regex-tail.csv) uses the generated fixtures
above at 100,000 rows. [host-regex-corpus.csv](host-regex-corpus.csv)
also tests 100,000 group expressions built from the first 100,000 unique
names in the same [Majestic sample](../namespace-storage/README.md).
Timings are aggregate CPU nanoseconds. Divide `hit_ns` or `miss_ns` by
`repetitions` and the respective query count, then take the median over
three runs. The shared host was busy with emulation and compilation.
Small timing differences are inconclusive.

For `majestic`, lowercase each name, escape the dots and wrap it as
`(^|\.)NAME$`. Query `svc.NAME` and `svc.NAME.invalid` every 3,077th row
starting at zero, plus the final row. Resolve nested hits to the earliest
matching row. For `flag` put `(?i)` in front of every tenth expression,
starting with the first. For `fallback` use `(?m)` at the same positions.
For `generic` use `(?m)` on all of them. The `shared` fixture uses
`^svc[0-9]+\.NNNNNNNN\.shared\.test$` with an eight-digit decimal index.
Probe `svc4` with that index and with the index plus 100,000. The last
12 bytes are identical across the whole shared fixture.

| Group of 100,000 expressions | Earlier hit, µs | Updated hit, µs | Earlier miss, µs | Updated miss, µs |
| --- | ---: | ---: | ---: | ---: |
| Majestic names | 16,049.85 | 12.56 | 48,633.73 | 7.90 |
| Shared ending | 13,243.44 | 0.94 | 28,128.16 | 1.19 |
| 10% multiline flag | 17,827.10 | 9,486.10 | 48,859.98 | 22,862.78 |
| 100% multiline flag | 38,676.66 | 37,105.47 | 111,562.75 | 110,977.27 |

`baseline` is the matcher at `396cd04`. The trials start with 4,096
buckets and compare tail widths in bytes. `index` uses 6/12, `tri`
4/12/18, `powers` 4/8/16, `four` 4/6/12/18 and `four10` 4/6/10/16.
`mask` uses the four widths ending at 18 and hashes only those present
in a group. `fold` additionally recognizes a leading redundant case
flag. A `large` suffix, or `large` alone for `index`, means 16,384
buckets throughout. `adaptive` is the selected implementation from
`2a6ec77`. It can grow once after 32,768 scanned rules. The selected
runs use the primary adaptive series for `fallback` and a separate
control series for its baseline and both `generic` variants.

Only expressions with a provable mandatory tail in a small grammar
qualify. PCRE2 still verifies every candidate. A group full of unsupported
syntax retains the cost of scanning all expressions. Processing many
unrelated names sharing a long literal ending can also put them into
one bucket. Measure the actual rules before choosing a capacity.

### Regexes in Router Emulator

[router-regex-tail.csv](router-regex-tail.csv) covers 50,000 rows under a
40 MiB process address-space limit. These are matcher calls inside the
guest. The proxy and kernel tables are outside this measurement. Each
process checks the selected IDs against the fixture while measuring the
same queries repeatedly. Rotate the three binaries over three rounds.
Use 2 passes for the regex baseline and 500 for each indexed variant,
20 and 400 for mixed, 24 and 450 for the set without namespaces.

The table gives median QEMU process CPU microseconds per lookup between
the query markers, including other activity in the guest. SSH buffering,
clock granularity and host contention affect short intervals. Use the
measurements to compare large differences within a model. They cannot
predict hardware DNS latency.

| Router | Fixture | Baseline | Fold | Adaptive |
| --- | --- | ---: | ---: | ---: |
| KN-3812 | Regex group | 164,118 | 55 | 16 |
| KN-3812 | Regex subscription | 340,882 | 72 | 16 |
| KN-3812 | Mixed group | 1,058 | 92 | 48 |
| KN-3812 | Group without namespaces | 1,389 | 74 | 43 |
| KN-1910 | Regex group | 681,765 | 341 | 86 |
| KN-1910 | Regex subscription | 160,000 | 155 | 93 |
| KN-1910 | Mixed group | 3,174 | 417 | 130 |
| KN-1910 | Group without namespaces | 1,504 | 177 | 159 |

## Router Emulator measurements with editable rules

KN-3812 runs AArch64 with 497,616 KiB of reported RAM. KN-1910 runs
MIPSel with 124,704 KiB. See the [storage notes](../namespace-storage/README.md)
for the guest environment. The following three experiments measure
different resources.

* [router-capacity.csv](router-capacity.csv) runs the in-memory seed
  expansion above. The process address-space limits were 320 MiB on
  KN-3812 and 48 MiB on KN-1910. The guest needed another 32 MiB or
  12 MiB respectively in `MemAvailable` before starting. Start at 2M,
  falling back to smaller fixtures on allocation failure. A row marked
  `pass` includes the sampled positive and negative ID checks. The
  permanent network rows in this experiment occupy model memory only.
* [router-timings.csv](router-timings.csv) compares 10,000 rows, four
  paired runs in alternating order. The old matcher scans masks and the
  updated one indexes literals and glob tails through `1724771`. Measure
  user and system CPU time for the whole emulator on the host, between
  receipt of the start and end query markers over SSH. Divide by the
  number of queries including repetitions. This excludes most startup,
  parsing and snapshot work. Background guest activity, marker transport
  and clock granularity affect the measurements. The guest clock itself
  could move backwards under load. The original one-way markers arrived
  together for KN-3812 glob subscription round 2 with the updated matcher.
  Its two zeros represent missing timing data. Exclude this pair from
  timing comparisons.
* [router-live.csv](router-live.csv) runs the actual daemon with a
  gzip configuration, DNS clients over UDP and TCP and both kernel sets.
  For each full run, start a group or sync a typed feed over loopback HTTP,
  save the configuration, shift every nonempty rule type by one entry,
  reload the group or sync the new feed, save and restart. Compare all
  saved rows, types and IDs to the expected sequence. Check all static
  prefixes returned by `ipset save` in both families, test boundary
  addresses and sample positive and negative DNS routing. Each new
  phase uses different response addresses. Where recorded, `cached_hits`
  counts earlier answers checked against the new rules. Blank fields
  indicate a measurement was inapplicable or unavailable. `VmHWM` is
  the daemon's process high-water mark, including prior phases in the
  same process. It excludes kernel allocations, the WebUI and helper
  programs. `gzip_bytes` covers the configuration alone.

The original live runs used the package from
[52480774053](https://github.com/MagiTrickle/mt-c/actions/runs/52480774053)
with a separate startup script on the disposable guest. Phases 180–185
exercised 10,000 mixed rules. Phases 186–188 exercised 100,000 mixed group
rows and retained 99,993 IDs on both machines. KN-1910 hit the 180-second
startup timeout on restart. The socket appeared after about 176 seconds.
The same PID subsequently answered HTTP 204 and passed the saved-row,
DNS and prefix checks. The revised script starts the routing wait when a
new socket appears, including on the last startup poll. A pre-existing
socket alone cannot start that second wait.

The 100,000-domain case on KN-1910 also exceeded its original
180-second wait in phase 192. The same process subsequently passed.
Phase 199 repeats this test with the revised init script.

Phases 189–191 checked 100,000 mixed subscription rows on KN-3812 and
50,000 on KN-1910. Both first responses were truncated despite successful
persistence. The clients reported 1,175,832 and 3,491,443 missing bytes
respectively. The table marks these responses as `short` even when all
routing checks passed. The first blocked write now starts its own idle
deadline. Later writes refresh it only after making progress.

Phases 192–198 check individual rule types on cold start. Phases 200–202
and 204–206 exercise 65,536, 65,537 and 65,535 distinct permanent prefixes
per family with the default kernel limit. At overflow, the previous
65,536 prefixes must stay active. This limit is per set and family.
For example, two million editable rows at the no-namespace ratio would
require 200,000 IPv4 and 100,000 IPv6 networks in one group. The
in-memory test cannot demonstrate that those kernel sets would fit.

#### Repeated live tests after the first fixes

The `updated` rows are cumulative tests on three revisions. Start with
[5671a6e](https://github.com/MagiTrickle/mt-c/actions/runs/52512989453)
on both machines. On KN-3812, phases 219 and higher use
[bd81447](https://github.com/MagiTrickle/mt-c/actions/runs/52534544965).
On KN-1910, phases 213–215 and 219–221 use
[8e80a0e](https://github.com/MagiTrickle/mt-c/actions/runs/52562212140).
Phase numbers identify the address block, not the order of execution.

| Phases | Collection and mix | Complete HTTP response after shifting each type |
|---|---|---:|
| 210–212 | Group without namespaces | 9,113,446 bytes |
| 213–215 | Subscription without namespaces | 9,025,506 bytes |
| 216–218 | Mixed group | 9,238,927 bytes |
| 219–221 | Mixed subscription | 9,251,987 bytes |

Both routers kept 99,993 IDs in each 100,000-row run. Read responses
slowly in 32 KiB blocks and check the saved rows after restart. For
KN-3812 the original mixed sync disconnected before sending headers.
The table includes the successful repeat after the update. On KN-1910
one attempt with a slow local feed returned 502. The previous 100,000
rules survived. The repeat used a one-shot HTTP server with the feed
already open on the guest, serving the same bytes via sendfile.

Phases 224–230 repeat the two kernel set limits. Phases 232–235
exercise 100,000 simple wildcards, 100,000 keywords, 100,000 more
complex globs and 10,000 regexes separately. In phase 232 KN-1910
exceeded the intermediate 360-second startup allowance. Record that
exception even though the same process later served the complete
response and passed DNS checks. A later run with the progress-aware
init script on that guest passed without a manual restart.

### Two million editable rows on a running router

[router-editable-2m.csv](router-editable-2m.csv) follows the full
`router` group described above. Generate the same compact file as for
the [HTTP benchmark](../../http-latency/README.md), copy it to the
guest and compare SHA-256. Run `magitrickled --check-config FILE` with
the virtual memory limit in the table. Install the file with the daemon
stopped. Use disposable guests with the test DNS upstream and ipset
checks from [the live suite](#router-emulator-measurements-with-editable-rules).
Each probe here covers 52 UDP and 17 TCP questions, including 21 matches,
and all 40,000 IPv4 and 20,000 IPv6 permanent prefixes.

* KN-1910 declined the 30,109,166-byte file at the model budget check.
  This is different from using eight local lists alongside 50,000
  editable rows, which fits on the same machine.
* KN-3812 loaded all two million rows. The first daemon save changed
  the file to 28,641,854 bytes. A priority change under memory pressure
  was refused. The previous routes and answers survived. After restoring
  the file, an early restart hit the service deadline. A later upgrade
  from `74ffcd1` to `5fd02f0` hit the shutdown deadline and required
  `opkg configure mt-c`. After recovery the process reached HTTP 204,
  passed the DNS and prefix checks and saved without replacing the file.
* Repeat the upgrade on a running daemon. Check package status, compare
  the installed binary and `/proc/PID/exe` with the IPK, check the init
  script, repeat the probes and compare the configuration SHA-256 and
  inode across another save. Both `8e80a0e` and `82697a9` upgraded directly
  in these trials, in 206 and 365 seconds. The latter process high-water
  mark was 225,332 KiB. Kernel allocations are additional.

Wall times include host scheduling. The QEMU process times include
other activity in the guest. Load varied substantially between runs.
The table records individual observations, including failures, and
does not establish a speedup between package versions.

To check the event stream, open `GET /api/v1/logs/stream`, wait for the
ready event and a heartbeat, and issue one or three concurrent
`POST /api/v1/system/config/save` requests. Keep reading the same TCP
connection until two further heartbeats arrive after all responses.
Use a client timeout longer than the entire operation. The following
wall times cover the HTTP saves on KN-3812 with this group.

| Build | Requests | Wall time (s) | Stream |
| --- | ---: | ---: | --- |
| `8e80a0e` | 1 | 22.236 | Open, below the 30 s idle deadline |
| `8e80a0e` | 1 | 62.169 | Closed |
| `8e80a0e` | 1 | 39.254 | Open |
| `8e80a0e` | 3 | 92.446 | Open |
| `82697a9` | 3 | 112.915 | Open |

The intermittent failure depended on whether maintenance preceded
the writable event. A unit test exercises that order deterministically.
The last run also preserved the PID, inode and configuration digest.
An open connection can still have long pauses between heartbeats.

### Concurrent requests on the running daemon

[router-http-2m.csv](router-http-2m.csv) uses the same live group on KN-3812.
Download `groups/12345678/rules`, `groups?with_rules=true` and
`system/config/snapshot` under `/api/v1/` over separate connections.
Stream the JSON into an independent array hash, verify each exact
Content-Length, compute the revision over the serialized inner config
and check the remaining fields. Read 32 KiB of one additional rules
response and close the connection. Check that the daemon PID, group
metadata and configuration digest survive.

The four runs returned identical arrays of 183,800,559 bytes and the
same snapshot revision `f20456768a6bad61`. A snapshot is slightly larger
on the Keenetic than on the generic host. The CSV gives total wall time
to the final client read, before waiting on concurrent probes. RSS
measurements are process samples. VmHWM includes earlier operations.

* After the first 32 KiB, request group metadata and run 69 DNS queries.
  On `5fd02f0` the first snapshot delivered the expected revision but
  DNS question 3 over TCP timed out. The table uses the successful retry.
* Where available, `prepare_small_gets` counts metadata requests started
  while waiting for headers, with a one-second delay between probes.
  The last one may complete after the headers. On `8e80a0e` the snapshot
  probe took 20.59 seconds. On `82697a9` there were 52 such probes
  with a maximum of 6.47 seconds before or across the header boundary.
* On `82697a9` also launch a separate 69-question UDP and TCP probe one
  second after starting each download. Check all answers and kernel set
  memberships. All three probes passed. Only the snapshot probe returned
  over SSH before the HTTP headers arrived. The DNS query duration
  excludes process startup, SSH and the subsequent ipset checks.
* The snapshot header itself took 86 seconds on `82697a9`. Both
  scheduling and hashing can delay the first byte. Use the
  [paired host runs](#dns-during-preparation-of-large-http-responses)
  to separate event loop batch length from whole-request latency.
* On `b9d82f7` the first rules request took 14.86 seconds to receive
  headers. The subsequent full group request could reuse the computed
  array length and returned headers in 18 ms, down from 13.28 seconds
  on `82697a9`. No preparation probes started within that interval.
  The group still took 136.54 seconds to receive in full. The snapshot
  requires its own revision hash and took 19.13 seconds for headers.
  Both preparation probes and all three body probes passed. These
  wall times are observations under differing host load.

### DNS during an HTTP save on KN-3812

[router-save-dns.csv](router-save-dns.csv) covers the same 2 million
editable rows compressed to 28,641,854 bytes. Test both an unchanged
save and a forced rewrite. For the latter, keep the previous file under
a second hard link until after the request. This forces atomic replacement
even with identical data. Check the inode, SHA-256 and daemon PID before
and after each save. All eight POSTs returned HTTP 200.

Run `namespaceprobe` in the guest with `MT_PROBE_GATE=1`. Wait for
`READY DNS` after the initial kernel set inspection. POST `{}` to
`/api/v1/system/config/save`, wait at least 350 ms with no response
and release the probe with `run` on stdin. Verify 52 UDP and 17 TCP
answers and all 21 expected additions and 48 exclusions in ipset.
The host timestamps each answer received over SSH. Guest times start
at the gate, and the largest interval includes probe overhead and
scheduling as well as DNS. Use a fresh address range on every run.

On `82697a9` the first UDP request hit the six-second timeout in both
cases. On `b9d82f7` all 69 answers arrived before the HTTP response in
each of three runs per case. The last answer arrived 5.0–11.3 seconds
after the POST. This checks the start of the operation. A blocked write
or fsync later in the save can still delay DNS. These trials used
different host loads and do not establish a change in save throughput.

For a longer observation window, set `MT_PROBE_GATE=follow`. Use the
same handshake and keep reading each `ANSWER` line. After the first
pass the probe cycles over the DNS names, waiting 100 ms between
queries. Send `stop` followed by a newline after receiving the HTTP
response and observing both transports again. The probe finishes at
least one pass, checks the resulting kernel membership for each unique
address and reports counts for all queries. A closed pipe without a
stop message, a timeout or an incorrect answer fails the probe.

### Signed WebUI updates and manual storage selection

[router-web-storage.csv](router-web-storage.csv) records two disposable
Keenetic guests. Both started with the 0.9.4 IPK and a 1,000-row
`group router` fixture. The 1.0.0 and 1.0.1 version strings identify
local test packages assembled with the corresponding CI package templates
and target builds from the source commit in the table. They were signed
with an ephemeral test key. No release was published.

1. Save the fixture through the daemon. Use Chromium to select the
   offered update, click once, check the single POST, job result and
   installed version, then compare the running binary with the new IPK.
   The release listing, manifests, signatures and packages come from a
   local test server. Verify that the guest rejects its TLS certificate
   before trusting the lab CA in that disposable guest.
2. Check that the YAML SHA-256 survived the update. Stop the service,
   [convert to compact](../../../../docs/config-storage.md) and export
   it back to YAML. Check both outputs and compare the exported YAML
   byte for byte with the daemon's saved YAML. Activate the compact
   file and start the daemon. This reduced 100,157 bytes to 14,360.
3. Offer 1.0.1 with a manifest signed by another key. Verify that the
   installer reports an invalid manifest without fetching the IPK,
   changing the PID, replacing the binary or modifying the file. Retry
   explicitly with a valid signature. Verify a new process and the
   unchanged compact file hash. Restore the guest's original trust
   material, name resolution and fixture after testing.

At the start and after every step, check all rules including order, IDs,
types and enabled flags, settings, 52 UDP and 17 TCP queries and the
permanent 20 IPv4 and 10 IPv6 networks. `shutdown_lines` counts daemon
shutdowns in package-manager and installer output. The installer in
0.9.4 stopped the daemon twice, as did the earlier KN-1910 test build.
The KN-3812 update from 1.0.0 with 8e80a0e stopped it once. The new
installer still calls the readiness check after opkg starts the new
binary. Initial attempts under CPU contention on both guests failed to
reach the local release server before fetching an IPK. The table records
the completed flows after reserving host CPU time for the guest.

### Preprocessing adjacent networks

[host-cidr.csv](host-cidr.csv) isolates the 300,000 permanent networks
from the two-million-row `no-namespace` fixture. The generator emits
contiguous IPv4 /29s and IPv6 /64s. For one policy, the union of those
addresses fits in 6 + 6 prefixes. Advancing both ranges by one row changes
their alignment and yields 23 + 22. Both runs checked each family's first
and last addresses, continuity, and the number of unique source prefixes.
Importing the result twice retained every ID and shared every row. Input
bytes include the type labels only in the second run.

Run at the repository root with fresh output paths.

```sh
make -C src/backend-c bench_large_rules
for first in 0 1; do
  PYTHONPATH=tools/bench python3 - "$first" > "networks-$first.txt" <<'PY'
import sys, rule_types as rt
first = int(sys.argv[1])
counts = rt.quantities('no-namespace', 2000000)
for kind in ('subnet', 'subnet6'):
    for i in range(first, first + counts[kind]):
        print((rt.TYPES[kind] + ',' if first else '') + rt.pattern(kind, i))
PY
  file="compiled-$first.txt"
  python3 tools/compile_cidr.py "networks-$first.txt" "$file"
  wc -c "networks-$first.txt" "$file"
  src/backend-c/build/host/bench-large-rules fetch packed "$file" "$file"
done
```

The [offline compiler](../../../../docs/ruleset-import.md#preparing-a-cidr-subscription)
produces a new subscription. It changes individual identities and cannot
carry over overrides. It keeps IPv4 /32 and IPv6 /128 keys distinct. A
separate fixture of 65,536 IPv4 hosts and 34,464 IPv6 hosts retained
100,000 rows. Increasing the IPv4 set to 65,537 or feeding 50,000 IPv4 and
50,001 IPv6 hosts failed without publishing output. Allow additional space
for DNS answers in live sets.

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
