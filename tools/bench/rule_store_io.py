#!/usr/bin/env python3
"""Compare canonical YAML, gzip YAML and compact storage for the same rows."""

import argparse
from contextlib import redirect_stdout
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import rule_types


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            result.update(chunk)
    return result.digest()


def compare(directory, binaries, collection, shape, count, trials, reload_live=False):
    root = Path(directory)
    bench = binaries / "bench-rule-types"
    daemon = binaries / "magitrickled-c"
    seed, cases = root / "seed", root / "cases"
    counts = rule_types.quantities(shape, count)
    with seed.open("w") as output, redirect_stdout(output):
        rule_types.config(collection, counts, 0)
    with cases.open("w") as output, redirect_stdout(output):
        rule_types.cases(counts, 0)

    def convert(mode, source, dest):
        subprocess.run([daemon, "--convert-config", mode, source, dest], check=True)

    formats = ["yaml", "gzip", "compact"]
    convert("yaml", seed, root / "yaml")
    seed.unlink()
    canonical = digest(root / "yaml")
    for mode in formats[1:]:
        convert(mode, root / "yaml", root / mode)
        convert("yaml", root / mode, seed)
        if digest(seed) != canonical:
            raise ValueError(f"{mode} changed the canonical configuration")
        seed.unlink()

    env = os.environ.copy()
    for key in ("BENCH_GROUP_ROWS", "BENCH_RESPONSE", "QUERY_REPEATS", "BENCH_IO", "BENCH_EXPORT", "BENCH_RELOAD"):
        env.pop(key, None)
    fields = ("load_ns", "build_ns", "save_ns", "load_peak_kib", "peak_kib", "hits", "misses")
    if reload_live:
        env["BENCH_RELOAD"] = "1"
        fields = ("before_peak_kib", "reload_peak_kib", "reload_ns", "hits", "misses")
    for trial in range(trials):
        for mode in formats[trial % 3:] + formats[:trial % 3]:
            path = root / mode
            # The ordinary writer preserves the format. Reload only reads it.
            before = digest(path)
            command = [bench, path, cases]
            if not reload_live:
                command.append(path)
            proc = subprocess.run(command, capture_output=True, env=env)
            if proc.returncode:
                raise RuntimeError(proc.stderr.decode(errors="replace"))
            sample = json.loads(proc.stdout)
            if sample["rows"] != count or digest(path) != before:
                raise ValueError(f"{mode} configuration changed during benchmark")
            yield dict(collection=collection, shape=shape, rows=count, trial=trial + 1,
                       format=mode, file_bytes=path.stat().st_size,
                       **{key: sample[key] for key in fields})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path(__file__).resolve().parents[2] / "src/backend-c/build/host")
    parser.add_argument("--rows", type=int, default=100000)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--reload", action="store_true", help="reload the active model and recheck DNS IDs")
    parser.add_argument("--shapes", nargs="+", default=["no-namespace", "mixed", "domain"],
                        choices=[*rule_types.TYPES, *rule_types.MIXTURES])
    args = parser.parse_args()
    if args.trials < 1 or not 0 < args.rows <= 100000 or args.rows % 100:
        parser.error("use positive trials and a multiple of 100 up to 100000 rows")
    writer = None
    for shape in args.shapes:
        for collection in ("group", "subscription"):
            with TemporaryDirectory() as directory:
                for row in compare(directory, args.bin, collection, shape, args.rows, args.trials, args.reload):
                    if not writer:
                        writer = csv.DictWriter(sys.stdout, fieldnames=row, lineterminator="\n")
                        writer.writeheader()
                    writer.writerow(row)
                    sys.stdout.flush()


if __name__ == "__main__":
    main()
