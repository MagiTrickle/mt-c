# Keenetic backend measurements against mt-c 0.9.4

These microbenchmarks compare the release sources (`0f98eb2`) with this
patch. We ran the same benchmark code against both versions in Router
Emulator on KN-3812 (AArch64) and KN-1910 (MIPS little-endian), both with
Linux 4.9-ndm-6 and the Entware SDK (GCC 8.4, `-O2`). Values are medians
in milliseconds measured inside the guest. The MIPS guest clock drifted
during longer service tests. Treat its timings as indicative. The counts
of successful netlink sends are independent of timing.

| Operation | KN-3812 release | KN-3812 patch | KN-1910 release | KN-1910 patch |
|---|---:|---:|---:|---:|
| Replace 4,097 entries per address family | 369 | 147 | 246 | 127 |
| Parse 20k mixed entries | 281 | 173 | 249 | 154 |
| Refresh 20k mixed entries | 274 | 187 | 288 | 142 |
| Parse 20k IPv4 subnets | 124 | 126 | 141 | 141 |

## Reproduce

Use the same target flags and libraries as the daemon. Copy the two
benchmark sources to the release checkout when measuring the baseline.

- Build `tools/bench/ipset-refresh.c` using the command in its header.
  On a disposable guest run `./ipset-refresh 4097 5` in release, patch,
  patch, release order. Round 0 of each run fills fresh sets. Rounds 1–4
  each change one permanent address per family. The timer covers
  `mt_ipset_replace`. The benchmark reads back both sets after each round
  and checks the contents and the expiring entry. Replacements required
  8,204 sends before and 524 after on both guests. See [all runs](ipset.csv).
- From `src/backend-c` build `make bench_large_rules`. Run the resulting
  `bench-large-rules 20000 mixed` and `bench-large-rules 20000` on the guest,
  five times per version in the order recorded in [the samples](subscriptions.csv).
  The mixed source has four bare domains per explicit DOMAIN record.
  Each run checks the count and equality after refreshing the unchanged
  source. Timings exclude download and kernel updates.

The measurements cover these operations only. They do not predict packet
throughput, DNS query latency or total service startup on physical hardware.
