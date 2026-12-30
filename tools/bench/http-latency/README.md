# HTTP and DNS latency during rule exports and config saves

This Linux host benchmark measures whether the event loop can serve a small
HTTP request and a DNS query during a large HTTP reply or a config save.
The server uses the production config loader, matcher, DNS proxy, HTTP routes
and event loop. The match sink only counts actions. The server never starts
routing or needs root. The default export test is read-only. The optional save
test writes to a private copy. All listeners and the UDP stub use ephemeral
ports on 127.0.0.1. Use synthetic input because the test routes have no auth.

## Build and run

Use Python 3.9+, GNU make, a linker supporting `--wrap` and the usual native
backend build dependencies. Run these commands from the repository root.
The extra makefile adds one target to the regular host build and uses its
object list, compiler flags and libraries. Pass any local `CFLAGS_EXTRA` or
`DEP_LIBS` overrides on the make command line.

```sh
set -eu
make -C src/backend-c -f Makefile -f ../../tools/bench/http-latency/bench.mk \
    BUILD=host bench_http_latency bench_rule_types

work=$(mktemp -d)
printf 'Benchmark files in %s\n' "$work"
rows=2000000
python3 -B tools/bench/rule_types.py group router 100 > "$work/seed"
python3 -B tools/bench/rule_types.py cases router "$rows" > "$work/cases"
BENCH_EXPORT=compact BENCH_GROUP_ROWS="$rows" \
    src/backend-c/build/host/bench-rule-types "$work/seed" "$work/cases" "$work/router.mtc"
python3 -B tools/bench/http-latency/bench.py "$work/router.mtc" --rows "$rows" \
    --trials 3 --interval-ms 5 > "$work/latency.csv"
```

For a smoke test set `rows=10000` and use `--trials 1` in a fresh directory.
The existing [fixture generator](../rule_types.py) and
[expander](../rule-types.c) produce the same interleaved group at both
sizes. To verify every compact record independently, run
`python3 -B tools/bench/rule_storage.py --verify "$work/router.mtc" --shapes router --count "$rows"`.
Keep the CSV and remove the temporary directory when done.

To compare builds, run the same script once per server with the same fixture,
passing `--server /path/to/bench-http-latency` and redirecting to separate CSVs.
Use one run at a time under comparable host load. Check that the response
lengths, hashes and snapshot revision match before comparing timings.
The client streams all bodies and checks HTTP status, length, framing, group
identity, array hashes and DNS matches. For two million rows the independent
reference array contains 183,800,559 bytes including the brackets, with SHA-256
`f4f647c262781f85264d121275d09c1b88de03535af8d3f0b48a122f516b763a`.
Smaller runs use the first rules response as the array reference. The server
buffers up to 250,000 timing records in memory. If it fills, reduce the trial
count. Only the generated fixture, seed, cases and CSV need disk space for
exports.

## Config saves

Run the four cases separately using the same compact fixture and server.
Set `TMPDIR` to choose the filesystem for writes. The examples use the work
directory above.

```sh
save_latency() {
    TMPDIR="$work" python3 -B tools/bench/http-latency/bench.py "$work/router.mtc" \
        --rows "$rows" --trials 3 --interval-ms 5 --save "$@"
}
save_latency                         > "$work/unchanged-baseline.csv"
save_latency --cooperative           > "$work/unchanged-cooperative.csv"
save_latency --changed               > "$work/changed-baseline.csv"
save_latency --changed --cooperative > "$work/changed-cooperative.csv"
```

Each invocation loads a fresh 0600 copy in a temporary directory. Allow room
for two copies in addition to the original during atomic replacement. The
client removes the directory on exit, including errors. It checks the original
file identity and SHA-256 and verifies the compact signature, gzip trailer,
settings version, group ID and row count. Each trial sends one empty
`POST /api/v1/system/config/save` on a fresh connection and requires HTTP/1.1
200, zero Content-Length and a clean close.

* The default save must preserve the copy's device, inode, size, modification
  and change timestamps and SHA-256. With `--changed`, the server toggles
  `app.showAllInterfaces` just before dispatch to force a full write. The
  client checks for a new inode, exactly that settings change and an identical
  SHA-256 of the decoded binary rule records. File checks run outside the
  measured interval.
* Baseline uses one loop. With `--cooperative`, the DNS proxy runs on a child
  loop polled during save on the same thread. The HTTP metadata probe stays
  on the parent loop and can stall for the entire save.
* Each CSV row covers one save. `duration_ms` and `cpu_ms` cover dispatch to
  first header send, including DNS work on the server thread. `ttfb_ms` is
  measured by the client. `peak_kib` is the server's high-water RSS for the
  entire invocation, including startup. The `idle_` columns report the same
  450 ms warmup before the first save.
* The probes below also run during saves. Here `dns_sent` and `http_sent`
  count sends from the client POST up to the server's header send. Maxima include
  replies to those probes received after the save. `dns_inside` and
  `http_inside` count round trips entirely between dispatch and header send.
  A blank maximum means no query was sent in that window. Increase the row
  count or shorten the interval if the save is too short to sample.

These are warm-cache measurements with one outstanding probe per socket.
They do not estimate sustained throughput. Filesystem latency, especially
`fsync`, and host scheduling affect the observed stalls.

## Reading the export CSV

Each trial downloads three responses over fresh TCP connections.

| Route | GET path |
| --- | --- |
| rules | `/api/v1/groups/12345678/rules` |
| groups | `/api/v1/groups?with_rules=true` |
| snapshot | `/api/v1/system/config/snapshot` |

The client also requests `GET /api/v1/groups` on a separate persistent
connection and sends UDP A queries for `d00000000.zone00000.test`. The local
upstream returns 192.0.2.9. Each probe has at most one request outstanding.
A long stall can produce just one long sample. The client measures an idle
period of 450 ms first and prints those counts and maxima to stderr.

* Each response has a `prep` and a `body` row. `duration_ms` runs from handler
  dispatch to the first successful header send for prep, then from that send
  to the final client read for body. `ttfb_ms` measures request send to first
  client read, excluding connect. `body_ms` measures first to final read.
  `prep_cpu_ms` uses the server thread's CPU clock. These last three metrics
  describe the same request on both rows.
* `batches` counts intervals from returning from one `epoll_wait` to calling
  the next. The interval containing the first send belongs to prep. The first
  and maximum batch durations use monotonic time and thread CPU time.
  Scheduling delays affect wall time. Batch timings include neighboring
  callbacks and the instrumentation adds clock reads.
* `http_dispatch` counts short GETs reaching the server middleware in the
  phase. `http_inside` and `dns_inside` count probes started and completed
  within it. The sent counts and maximum round trips group probes by send
  time, including probes sent before initial dispatch in prep. A blank
  maximum means there was no sample. Short smoke tests can finish before
  a probe is due.
* `peak_kib` is the server's high-water RSS across the run. `bytes` and
  `wire_sha256` cover each full JSON body. `rules_sha256` covers the rules
  array alone. `revision` applies only to the snapshot.

A high TTFB can coexist with short DNS latencies when the loop yields during
preparation. Compare the batch maxima and probe counts alongside response
times. Client scheduling, concurrent upstream emulation and hashing affect
wall times. These measurements apply to this host and workload.
