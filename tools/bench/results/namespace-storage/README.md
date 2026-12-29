# Compressed local storage on two Keenetic targets

These tests used disposable Router Emulator guests on 2026-12-29. KN-3812
reports 497,616 KiB of RAM and runs AArch64. KN-1910 reports 124,704 KiB
and runs little-endian MIPS soft float. Both use the internal UBIFS mount
at `/opt` with `compr=zlib`. No USB disk was attached. The test installed
0.9.4 and then ran a daemon built from this change with the Entware GCC 8.4
toolchain and `-O2`. Stock 0.9.4 cannot load either of the new file formats.

## How to size a list

[Compiled files](indexes.csv) come from the production compiler. The
table uses MiB (1,048,576 bytes). Each index holds the decoded payload and
an offset table. Add the small object header, page alignment, allocator
costs, decoder workspace, ordinary rules, daemon and OS memory separately.
The replacement column budgets two indexes the same size. For different
versions add the two sizes. Snapshots can extend the lifetime of an index.

| Input | Effective names | File | Index | Two indexes |
| --- | ---: | ---: | ---: | ---: |
| Majestic Million | 953,016 | 4.29 | 7.39 | 14.79 |
| 2M, one suffix | 2,000,000 | 0.043 | 0.84 | 1.68 |
| 2M, 65,521 suffixes | 2,000,000 | 5.69 | 19.64 | 39.28 |
| 2M, 16 hex digits and 65,521 suffixes | 2,000,000 | 19.99 | 35.25 | 70.50 |
| 100M, one suffix | 100,000,000 | 0.69 | 5.88 | 11.75 |

The 100M input is deliberately regular. Entire blocks of 512 tails repeat
across stems. The number of distinct blocks depends on the alignment of the
sorted keys, so payload size can even decrease as the number of keys grows.
The format has an independent 64 MiB limit on the decoded payload. On Linux
the daemon also limits its aggregate live index budget to the lesser of two
maximum index allocations or 37.5% of physical RAM. This allows 46,764 KiB
on KN-1910. A single 2M hex index fits that budget. Two copies exceed it.

[Page sizes](page-sizes.csv) measures the same encoder on less repetitive
data one zone at a time. `first_over_limit` counts effective names through
the first page that would exceed 64 MiB. The measurement continues counting
in memory after that point. The raw DEFLATE byte count excludes the gzip
wrapper and the 20-byte index header. The compiler still rejects oversize
files. For a 2M run, check the payload against the actual compiled file.
A 100M run of this tool measures storage requirements only.

| 100M names across 65,521 suffixes | Raw DEFLATE (MiB) | Index (MiB) | First page over 64 MiB ends at |
| --- | ---: | ---: | ---: |
| Sequential host numbers | 325.54 | 886.46 | 7,226,368 |
| 16 hex digits per host | 905.04 | 1,594.34 | 4,016,640 |

These are streaming counts over all 100M generated names for each case.
Neither shape could be loaded into either guest. Splitting into files
does not lift the aggregate memory limit.

## Editable rules and the filesystem

[Editable configuration](editable.csv) uses the normal save and load paths
on 100,000 editable domain rules in one group or one subscription. Runs
use separate processes for write and read. The fixture checks the row count
and compares SHA-256 of plaintext YAML and the decompressed gzip. The
`normal` generator uses sequential IDs and item numbers. `scatter` uses
scrambled 32-bit IDs, distinct 16-digit hex labels and 65,521 zones.
Each format keeps the existing editable rules in memory.

The table reports the drop in available KiB for two files on the internal
volume with the scatter fixture. A save needs the original plus a complete
new file before rename. Each measurement used a separate copy of the same
content as the staged file. We ran `sync` and `df -k /opt` before writing,
after writing one file, with both files present and after cleanup. The CSV
includes all four readings or their deltas. [Compiled lists](disk.csv)
use the same procedure with the daemon stopped. The firmware already
compresses blocks. File sizes, free space and actual NAND writes are three
different quantities. These measurements do not estimate flash wear.

| Emulator | Group YAML | Group gzip | Subscription YAML | Subscription gzip |
| --- | ---: | ---: | ---: | ---: |
| KN-3812 | 4,644 | 3,444 | 4,440 | 3,540 |
| KN-1910 | 4,760 | 3,568 | 4,444 | 3,668 |

To repeat, build `bench_config_io` for the target. For each of `group` and
`subscription`, run `bench-config-io group write first`, then
`bench-config-io group read first`. Copy `first` to `second`. Start in
an empty test directory for each run. Substitute `gzip` for `write` for
the compressed case. Export `SCATTER=1` for the second corpus and unset it
for sequential data. Guest CPU time and high-water marks are recorded per
operation. Timing fluctuates under concurrent emulation.

For a separate out-of-space test, mount a disposable 128 KiB tmpfs in
a guest. Run each writer in that empty directory with a fresh target.
The save must fail. Check that the only remaining file is the original
empty plaintext seed or a valid gzip member containing the single line
`configVersion: 0.8.8`. All four cases passed on both models. This checks
replacement and cleanup without filling the guest's real system volume.

[Host codec comparison](codecs.csv) gives a separate estimate of the
benefit of changing the editable rule format. Run `python3 codec-check.py
/path/to/bench-config-io` in this directory with a generic host build. The
script checks that the two collections have identical IDs and names. It
tries storing just the variable fields as a 4-byte ID, 1-byte length and
ASCII domain, interleaved or with IDs first. These optimistic projections
omit the type, enable flag, rule name, configuration, migration overhead
and metadata. They are experimental byte counts. Only the YAML variants
represent complete configurations. Compression uses the host zlib, which
can give different lengths from the router package. At level 1, storing
the two fields in columns took 1,807,039 bytes for the scatter fixture.
The group and subscription YAML took 2,290,566 and 2,251,887 bytes
respectively. The opt-in gzip setting keeps those other fields and
allows recovery with a standard decompressor.

### Other compression choices

[Host compression measurements](compression.csv) compare complete files in
bytes. For the 100k scatter group, Zstandard level 1 took 1,545,128 bytes
and gzip level 1 took 2,290,566. For the real domain index Zstandard
level 1 took 4,859,141 bytes and the compiler's gzip level 6 took 4,502,062.
Zstandard level 9 reduced this to 4,109,392. Savings depend on the input
and the compression settings. Both clean router installations already had
zlib-ng 2.3.3. Neither included libzstd or liblzma. The Entware feed listed
libzstd 1.5.7-1 packages of 302,390 bytes on AArch64 and 356,915 on MIPSel.
These are download sizes. A different codec would also require its own
decoder memory and installed space. Only gzip is supported in this change.

To reproduce on a computer, use the four complete YAML fixtures from
`codec-check.py` and the decoded `--compact` files for the 1M real, 2M
diverse, 2M scatter and 100M shared sets. Keep the 20-byte header. For
each input compare the following outputs and verify that each decompresses
to the input bytes. Measurements used Python 3.12.14 and zlib 1.3.2.

- Use `gzip.compress(data, compresslevel=level, mtime=0)` at levels 1, 6, 9.
- Pipe the input to `zstd -q --single-thread -c -1` and repeat with
  `-3` and `-9` using Zstandard 1.5.7. Use stdin without a size hint.
- Use `lzma.compress(data, preset=level)` at levels 0 and 1 with
  liblzma 5.8.1 and the default XZ container.

## Staging only the changed ranges

[File measurements](parts.csv) cover three consecutive windows of two
million hex names. `first` is the lower bound of the window, `write` means
the file differed byte for byte from the preceding generation. These files
are independent compact indexes. The desktop compiler keeps the original
cut points in `bounds.txt` even if an individual cut key disappears.
Leave this file on the build machine.

| First | Changed files | Additional file bytes | Additional index bytes | Peak files (MiB) | Peak indexes (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 8 | 20,968,592 | 36,963,270 | 20.00 | 35.25 |
| 1 | 1 | 2,621,499 | 4,620,914 | 22.50 | 39.66 |
| 2 | 2 | 5,242,837 | 9,241,625 | 25.00 | 44.06 |

The peak sums the previous files or indexes and all changed replacements.
It excludes headers in RAM, the process, filesystem overhead and the
small config file. The first update deletes host zero and adds host
2000000 within the first range. The second removes host one from part 1
and adds host 2000001 in part 2. They have 249,999 and 250,001 names after
the second update. A widespread change can still require two complete
generations. Splitting a policy adds one matcher entry per range.

For comparison, distributing the original names by CRC32 of the entire
lowercase domain modulo the part count needed 38.59, 39.83 and 40.82 MiB
of indexes for 8, 12 and 16 parts. In the first update two parts changed
in each case. Reserving the old sizes of those two parts as an estimate
for their replacements gave 48.23, 46.48 and 45.92 MiB respectively.
Hashing just the zone and suffix into eight parts gave 35.41 and 44.27
MiB. This last method puts every key under a single suffix into one
part for the shared-suffix fixture. To reproduce these estimates, feed
`generated_keys(2000000, True)` from `namespace-storage.py` into separate
buckets in the original order. Hash `line[:-1][::-1]` or its bytes after
the first dot. For each bucket strip newlines and sum the length of
every record from `compact_pages` plus four bytes per page. The production
compiler uses ordered ranges.

With the same `bench` and `work` as below, run the three builds on a computer.

```sh
export SCATTER=1
"$bench" generate |
    python3 tools/compile_namespace.py --compact --parts 8 /dev/stdin "$work/parts0"
for i in 1 2; do
    "$bench" generate "$i" |
        python3 tools/compile_namespace.py --compact --previous "$work/parts$((i-1))" /dev/stdin "$work/parts$i"
done
for i in 0 1 2; do
    "$bench" check-parts "$i" "$work/parts$i"/*.mtn
done
unset SCATTER
```

## Reproducing the indexes

From the repository root, build `make -C src/backend-c bench_namespace_list`.
Use a fresh directory on a computer for list compilation. Keep the text
and sort runs off the router. For example, with `work` set to that directory,

```sh
set -eu
bench=src/backend-c/build/host/bench-namespace-list
export DIVERSE=1
"$bench" generate > "$work/old.txt"
"$bench" generate 1 > "$work/new.txt"
python3 tools/compile_namespace.py "$work/old.txt" "$work/flat.mtn"
python3 tools/compile_namespace.py --compact "$work/old.txt" "$work/old.mtn"
python3 tools/compile_namespace.py --compact "$work/new.txt" "$work/new.mtn"
"$bench" check "$work/new.mtn" 1
unset DIVERSE
python3 tools/bench/namespace-storage.py 2000000 --scatter --emit |
    python3 tools/compile_namespace.py --compact --presorted /dev/stdin "$work/hex.mtn"
SCATTER=1 "$bench" check "$work/hex.mtn"
python3 tools/bench/namespace-storage.py 100000000
python3 tools/bench/namespace-storage.py 100000000 --scatter
```

Omit `DIVERSE` to use `h%07u.bench.test` for the 2M test. With `DIVERSE=1`
the name is `h%07u.zone%05u.test`, with the zone equal to the host number
modulo 65,521. The hex generator multiplies that host number by
6,364,136,223,846,793,005 modulo 2^64. Explicit `COUNT` in the C generator
selects eight digits. On Linux the following pipeline streams 100M names
in byte-reversed sort order, without staging their plaintext on disk.

```sh
export COUNT=100000000
"$bench" sorted |
    python3 tools/compile_namespace.py --compact --presorted /dev/stdin "$work/wide.mtn"
"$bench" sorted 1 |
    python3 tools/compile_namespace.py --compact --presorted /dev/stdin "$work/shifted.mtn"
"$bench" check "$work/wide.mtn"
"$bench" check "$work/shifted.mtn" 1
unset COUNT
```

For the 10M, 25M and 50M steps use the corresponding `COUNT`. The updated
100M set removes host 0 and adds host 100000000. The per-name checks
use a separate process that loads the file, builds the production snapshot
and releases the original model reference. Each name must return the expected
rule ID, every hundredth must match under `www.`, and changing the initial
letter to `x` must miss. [Counts and process peak](exhaustive.csv) include
only completed runs. The tests exercise matching in memory, without UDP
or TCP traffic.

## Real names

We used the Domain column from the [Majestic Million](https://downloads.majestic.com/majestic_million.csv)
snapshot served on 2026-12-29, one lowercase ASCII domain per line. The
CSV had 80,195,203 bytes and SHA-256
`7e39b8f310637008588f13404a8badb90aa589ac7d780d007d1e4a7647811b26`.
The extracted file had 15,605,711 bytes and SHA-256
`b6780a6d3f5c06993fc8cbf3f4edbe8c98afc27ac62ede52fbc7ee5ac12cd617`.
The public feed changes over time. No raw domains are included here and
the experiment never contacted the sites.

Compile once with default options and once with `--compact`. Run
`bench-namespace-list compare flat.mtn compact.mtn < domains.txt`.
[Comparison results](corpus.csv) cover one million original names, their
`www.` subdomains, an `x` prefix and an extra `.invalid` suffix. The first
two must match both indexes. For the other two the answers must agree,
since some prefixed names are themselves valid entries. The compact
compiler removes 46,984 names already covered by a parent in the same list.

[Controlled deletions](corpus-updates.csv) use the same million source
lines. Compile the original with `--compact --parts 8`. Prepare two new
inputs with `awk 'NR != 1000'` and `awk 'NR % 1000 != 0'` on the extracted
file in its original order. Compile each with `--compact --previous`
pointing to the original build directory. This is a simulation of edits
to real names. It does not measure the daily change rate of the feed.

Removing line 1,000 changed one file of 558,680 bytes. Removing every
thousandth line changed all eight files. The latter update needed another
4,502,483 bytes in files and 7,745,352 bytes in indexes. A small edit count
can therefore require space for an entire second generation. Use the
compiler's `To stage` result for the actual update.

## DNS and reload checks in Router Emulator

Use [the isolated guest configuration](../namespace-list-2m/guest.yaml)
and the [probe build instructions](../namespace-list-2m/README.md).
The fixture exposes an unauthenticated API. Only run it in a disposable
guest. Put a single gzip member at the normal configuration path, and the
compiled file at `/opt/var/lib/magitrickle/lists/large.mtn`. Start through
the package init script with daemon output redirected to a test log.
For each phase, run `probe-dns PHASE FIRST END`, with the range from
[dns.csv](dns.csv). The upper endpoint is exclusive. Wait for the log
to confirm a successful load or the expected failure before probing. For
every reload, verify that the process ID stays the same.

The probe uses a loopback upstream, sends both UDP and TCP queries, and
checks the answers and kernel ipset membership of every sampled IP.
A fresh IP per sample and phase avoids relying on stale set membership.
The CSV records the daemon's VmRSS and process high-water mark after each
completed probe, in KiB. Measurements exclude the probe, other processes
and filesystem cache. Negative guest clock intervals were observed on
MIPS, so the results omit DNS timing. These checks cover behavior after
reload. They give no throughput guarantee during synchronous validation.

- Phase 41 starts with two million names under one suffix. Save through
  `POST /api/v1/system/config/save`, run `gzip -t`, and verify that
  `GET /api/v1/groups?with_rules=true` retains the list and rule ID.
  Phase 40 reloads that save. Replace the list using a same-directory
  rename and send SIGHUP. Phase 42 removes name zero and adds name
  2000000. Check the old set members before new queries. Phases 43 and
  44 truncate the list and the compressed YAML by four bytes in turn,
  attempt reload, restore the file and verify the active policy survived.
  Phase 45 reloads valid data.
- Phases 46 and 47 switch to 65,521 zones and then shift that list by
  one name. Set `DIVERSE=1`. Try a truncated list in phase 48, exceed
  the aggregate index budget with repeated enabled references in phase
  49, then restore and reload. The first AArch64 probe used a new UDP
  socket per datagram. Phases 50 and 52 encountered a local UDP write
  error and the kernel conntrack insert failure counter increased by two.
  Only completed probes are in the CSV. Phases 53 through 57 repeated
  the check with one UDP socket per phase. All 1,130 queries passed and
  that counter stayed unchanged. TCP still uses separate connections.
- Phases 40 through 57 used the compact format before the change to
  anonymous mappings. Phases 80 through 83 use the final allocator with
  the shifted 65,521-zone file. Record startup, one ordinary reload, a
  deliberate over-budget reload and five more good reloads. Add seven
  extra references on KN-3812 or two on KN-1910 for the budget test.
  The high-water mark from this negative test includes partially loaded
  candidates. Use phase 81 for ordinary reload peaks.
- [RSS after repeated reloads](reload-rss.csv) covers the state before
  those five successful reloads and after each one. The earlier malloc
  run had also seen a failed over-budget reload. The AArch64 daemon
  retained 28,712 to 68,796 KiB across the earlier samples. With explicit
  mappings it retained 28,472 to 28,484 KiB. Cold startup, allocator
  history and earlier requests can affect both endpoints.
- With `WIDE=1`, phases 61 through 68 exercise 10M, 25M, 50M and 100M
  names in turn. Start a fresh daemon for each size, then reload. For
  phase 69 replace the 100M file with the shifted generation. Check
  that 198.18.68.3 remains present and 198.18.68.2 disappears before
  issuing new queries. Phase 70 checks truncation and phase 71 reloads
  the restored file.

The number of possible domain matches does not predict how many IPs can
be held concurrently. The kernel set, DNS cache, TTLs and live traffic
constrain that separately. The tests do not represent 100M separate
editable rules, simultaneous connections, or automatic subscription fetches.

### Large unchanged lists and range updates

Use the scatter fixture for phases 91–113. An older build loaded the
single 2M file on KN-1910 but could not allocate a second copy on HUP.
Phase 92 checked that the original still worked. With byte-verified reuse,
phase 94 started a new daemon and phase 95 reloaded the unchanged list.
The KN-1910 process grew from 40,412 to 40,540 KiB RSS. KN-3812 grew from
43,864 to 43,932 KiB. Phases 96 and 97 rejected an over-budget candidate
and a truncated gzip member. Phase 98 reloaded the restored version.
Phases 111–113 exercised individual rule editing, bulk replacement,
config import, save and a restart using the same list. Each completed
phase checked 225 fresh addresses over UDP and TCP.

[Range staging and memory](reuse.csv) records a second run with eight
ordered files in one group. Run `sync` before each `df -k /opt` sample.
The baseline is free space before installing range files. Staged and
verified columns measure usage above that baseline, including filesystem
metadata. The rejected attempt has no committed staging measurement.

| Phase | Change | Shared files | KN-1910 staged KiB | KN-3812 staged KiB |
| ---: | --- | ---: | ---: | ---: |
| 100 | Initial load | 0 | 19,924 | 19,936 |
| 101 | Unchanged HUP | 8 | 19,920 | 19,928 |
| 102 | Change one file | 7 | 22,364 | 22,380 |
| 103 | Reject missing second file | | | |
| 104 | Change two files | 6 | 24,944 | 24,956 |
| 105 | Unchanged HUP | 8 | 19,940 | 19,944 |
| 106 | Restart after cleanup | 0 | 19,936 | 19,944 |

The two-file update left 16,044 KiB free on KN-1910. A separate attempt
to stage a second full scatter file left only 1,156 KiB after sync.
That is too little headroom for reliable package maintenance. Both
routers passed 4,020,000 checks of the updated eight-file generation
in the production matcher. With the pinned WebUI, decoding a live compact
group response on the host, editing metadata and serializing the result
preserved all eight IDs and filenames. This exercises the data model.
The browser has no list compiler or upload control.

### Reducing range lookups

[Router timing samples](router-ranges.csv) compare the matcher before
and after the range check in `3294dcf`. Compile 100,000 scatter names
both as a single file and with `--parts 8`. Run the matching
`check` or `check-parts 0` command with `SCATTER=1 COUNT=100000`.
The queries cover 100,000 hits, 100,000 misses and 1,000 child names
in each run. Alternate version order over eight pairs per layout.

| Model | Files | Baseline CPU s | Filtered CPU s | Faster pairs |
| --- | ---: | ---: | ---: | ---: |
| KN-1910 | 1 | 14.875 | 14.985 | 3/8 |
| KN-1910 | 8 | 49.565 | 22.340 | 6/8 |
| KN-3812 | 1 | 7.720 | 8.795 | 3/8 |
| KN-3812 | 8 | 16.635 | 8.950 | 7/8 |

These are medians of host CPU time charged to the entire QEMU process,
sampled from `/proc/PID/stat` between the validated snapshot and the
final assertion. Guest services and delivery of the SSH markers contribute
noise. The single-file case bypasses the range test and showed no
repeatable speedup. This experiment excludes DNS and kernel updates.

### Package upgrades with installed data

On both models, start with 0.9.4-1 and a compatible plaintext config.
Install the matching IPK from [the first build](https://github.com/MagiTrickle/mt-c/actions/runs/52473791968)
using opkg. Only after upgrading, switch to gzip and the synthetic
100M file. Phase 114 checks that setup. Upgrade again using
[the second build](https://github.com/MagiTrickle/mt-c/actions/runs/52480774053)
and repeat in phase 115. Verify the installed version, fresh PID,
daemon and init hashes, unchanged config and list checksums, and HTTP
204 from the Unix status hook. Opkg returned success while warning
about a separate `config.yaml-opkg` conffile. Both active files retained
their original bytes. This checks local package installation.

A separate manual start of the first build after the switch to gzip on
KN-1910 exceeded its old 60 s wait. The original process then returned
204 on recheck. On another run loading the 2M scatter file, the Unix API
took about 71 s to appear. Both observations can explain a failed
postinst with a healthy process later. They cannot establish why a
particular physical router timed out.

Phases 120–124 cold-start the 100M file, reload it, switch to the next
generation, reject truncation and reload the restored file. Phase 130
injects a 70 s sleep before exec in an isolated copy of the package
start path. A first KN-3812 attempt with a 120 s startup budget timed
out on a busy emulator. The same daemon later returned 204. A retry
succeeded. The KN-1910 test passed with the 180 s startup budget.
