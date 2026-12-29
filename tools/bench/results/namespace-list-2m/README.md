# Two million domains on Keenetic

Router Emulator, Entware GCC 8.4 with the target ABI and `-O2`. KN-3812
uses AArch64 and KN-1910 uses little-endian MIPS soft float. Guests used
the release 0.9.4 environment with the experimental daemon installed for
the check. The daemon read a regular file on /opt, with a single enabled
list in the same group as a control namespace. Running these tests requires
a disposable, isolated router. The fixture enables unauthenticated HTTP.

| Dataset | File size | KN-3812 RSS / reload peak, MiB | KN-1910 RSS / reload peak, MiB |
| --- | ---: | ---: | ---: |
| Shared suffix | 10.57 MiB | 18.89 / 29.94 | 15.37 / 26.31 |
| 65,521 suffixes | 20.02 MiB | 28.34 / 48.84 | 24.99 / 45.36 |

Measurements use the daemon's VmRSS after the replacement probe and VmHWM
at that point (phases 12 and 32 in [dns.csv](dns.csv)). The peak is the
process high-water mark while replacing the list, including both generations.
VmSwap stayed zero. Absolute timing can drift under emulation, especially on
MIPS. The columns exclude the OS, file cache and DNS test client. Each name
in a dataset is unique. Numeric labels compress well, so row count alone
cannot predict the memory usage of a different list.

## Input and exhaustive checks

From the repository root, build a host C benchmark with the usual dependencies.
Select `DIVERSE=0` for `h%07u.bench.test` or `DIVERSE=1` for
`h%07u.zone%05u.test`, where the zone number is the index modulo 65521.

```sh
make -C src/backend-c bench_namespace_list
export DIVERSE=1
bench=src/backend-c/build/host/bench-namespace-list
"$bench" generate > old.txt
"$bench" generate 1 > new.txt
python3 tools/compile_namespace.py old.txt old.mtn
python3 tools/compile_namespace.py new.txt new.mtn
"$bench" check new.mtn 1
```

Build the same target with the Entware toolchain and flags used for the daemon.
In each guest run `DIVERSE=1 ./bench-namespace-list check new.mtn 1` for the
diverse list, then repeat with the matching data and selector for the shared
suffix. [exhaustive.csv](exhaustive.csv) records a separate process that
validates the file, builds the production DNS snapshot and checks every
ID-bearing positive and a near miss per key plus every hundredth subdomain.
These checks do not send packets. The benchmark includes name generation
in lookup time. File contents use the same matcher in every phase. The
physical-memory guard was added after the initial exhaustive checks.

## DNS and kernel checks

From tools/bench, build the probe with `CGO_ENABLED=0 GOOS=linux GOARCH=arm64
go build -o probe-dns ./namespaceprobe` or substitute `GOARCH=mipsle
GOMIPS=softfloat`. Set `GOMAXPROCS=1` in the guest. Use [guest.yaml](guest.yaml)
and install the chosen file as `/opt/var/lib/magitrickle/lists/large.mtn`.
The probe runs a temporary upstream on loopback port 5399 and queries the
daemon on port 3553 over both UDP and TCP. It assigns a different IP to
every name in every phase. It checks each reply and the full membership
of the sampled IPs via `ipset save mt_12345678_4`, plus individual boundary
checks. Names include mixed case, subdomains and similar negative controls.
The sample sizes, match counts and memory readings are in dns.csv.

- Phases 11–13 use the shared suffix. Begin with `old.mtn` and run
  `./probe-dns 11 0 2000000`. Rename the second file over the first and send
  SIGHUP. Check the previous answers in ipset before issuing new queries.
  Run `./probe-dns 12 1 2000001`. Try a truncated replacement, restore the
  file and use phase 13 to confirm that the active policy survived.
- Phases 21–22 repeat the successful swap with `DIVERSE=1` and the diverse
  dataset. This session precedes the final memory guard.
- Phases 31–35 run the final daemon in a fresh process with `DIVERSE=1`.
  Begin with `new.mtn` and `./probe-dns 31 1 2000001`. Replace it with
  `old.mtn`, signal and verify that 198.18.31.2 and 198.18.31.3 are present
  and 198.18.31.4 is absent before sending fresh queries. Run
  `./probe-dns 32 0 2000000`. Use the same range for phases 33–35.
  After a failed reload of a truncated list, restore the file and test
  phase 33. Add five references on AArch64 or one on MIPS with distinct
  rule IDs to deliberately exceed the aggregate budget. Verify rejection,
  restore the configuration, probe phase 34, then reload and probe phase 35.
  The PID must be unchanged throughout. The intentional multi-copy test
  raises the process high-water mark on AArch64 far above the single-list peak.

These are functional tests. Probes run after reload completes. Synchronous
validation may delay live requests during reload. The results do not cover
WAN throughput, real flash latency, millions of IP addresses or regexes.
