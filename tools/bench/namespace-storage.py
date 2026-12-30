#!/usr/bin/env python3
"""Measure compact pages on generated input without storing an oversized file."""

import argparse
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import compile_namespace as compiler  # noqa: E402

ZONES = 65_521


def generated_keys(count, scatter):
    # Sort one zone at a time, at most 1,527 names even for 100 million.
    # An odd multiplier produces distinct 64-bit labels for distinct inputs.
    width = 8 if count > 2_000_000 else 7
    for rev, zone in sorted((f"{i:05d}"[::-1], i) for i in range(ZONES)):
        prefix = f"tset.{rev}enoz.".encode()
        values = range(zone, count, ZONES)
        if scatter:
            labels = (f"{i * 6364136223846793005 & ((1 << 64) - 1):016x}" for i in values)
        else:
            labels = (f"h{i:0{width}d}" for i in values)
        for label in sorted(name[::-1] for name in labels):
            yield prefix + label.encode() + b"\n"


def measure(count, scatter):
    # Count the raw DEFLATE stream of the page body. No header or wrapper
    # and no relaxed limits in the file compiler or the router.
    encoder = zlib.compressobj(6, wbits=-15)
    payload = compressed = pages = n = 0
    first_over_limit = None
    keys = compiler.uncovered_keys(generated_keys(count, scatter))
    for n, record in compiler.compact_pages(keys):
        pages += 1
        payload += len(record)
        compressed += len(encoder.compress(record))
        if payload > compiler.MAX_PAYLOAD and first_over_limit is None:
            first_over_limit = n
    compressed += len(encoder.flush())
    if n != count:
        raise ValueError(f"expected {count} distinct names, got {n}")
    return dict(shape="scatter" if scatter else "diverse", count=count,
                payload_bytes=payload, deflate_body_bytes=compressed,
                index_bytes=payload + 4 * pages, first_over_limit=first_over_limit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("count", type=int)
    parser.add_argument("--scatter", action="store_true", help="use 16 hex digits per host")
    parser.add_argument("--emit", action="store_true", help="write presorted names for the real compiler")
    args = parser.parse_args()
    if not 1 <= args.count <= compiler.MAX_COMPACT_KEYS:
        parser.error(f"count must be 1..{compiler.MAX_COMPACT_KEYS}")
    if args.emit:
        for key in generated_keys(args.count, args.scatter):
            sys.stdout.buffer.write(key[:-1][::-1] + b"\n")
    else:
        print(json.dumps(measure(args.count, args.scatter)))


if __name__ == "__main__":
    main()
