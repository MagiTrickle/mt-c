# HTTP and DNS latency during rule exports

This Linux host benchmark measures whether the event loop can serve a small
HTTP request and a DNS query while preparing and sending a large HTTP reply.
The server uses the production config loader, matcher, DNS proxy, HTTP routes
and event loop. The match sink only counts actions. It never starts routing,
writes the config or needs root. All listeners and the UDP stub use ephemeral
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
count. Only the generated fixture, seed, cases and CSV need disk space.

## Reading the CSV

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
