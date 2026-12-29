#!/usr/bin/env python3
"""Compile a plain domain list to a MagiTrickle MTNSIDX1 namespace index."""

import argparse
from contextlib import closing, ExitStack
import heapq
from itertools import groupby, islice
import os
from pathlib import Path
import re
import struct
import tempfile
import zlib


HEADER = struct.Struct("<8sIII")
MAX_KEYS = 2_000_000
MAX_PAYLOAD = 64 * 1024 * 1024
BLOCK_SIZE = 16
CHUNK_SIZE = 100_000
FAN_IN = 32
DOMAIN = re.compile(rb"[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*")


def read_keys(source):
    """Limit reads even on malformed input or very long comment lines."""
    number = 1
    pending = b""
    while True:
        piece = source.readline(4096)
        domain = (pending + piece).strip()
        if domain.startswith(b"#"):
            domain = b"#"
        elif len(domain) > 253:
            raise ValueError(f"line {number}: domain exceeds 253 bytes")
        if piece and not piece.endswith(b"\n"):
            # Keep a space between tokens even when a read splits whitespace.
            pending = domain + b" " if domain and piece[-1:].isspace() else domain
            continue
        if domain and domain != b"#":
            domain = domain.lower()
            if not DOMAIN.fullmatch(domain):
                raise ValueError(f"line {number}: invalid ASCII domain or label length")
            yield domain[::-1] + b"\n"
        if not piece:
            return
        pending = b""
        number += 1


def merge_runs(paths):
    with ExitStack() as stack:
        files = [stack.enter_context(path.open("rb")) for path in paths]
        for key, _ in groupby(heapq.merge(*files)):
            yield key


def sorted_keys(source, directory):
    # Newline sorts before every valid key byte, preserving prefix order.
    keys = read_keys(source)
    count = 0
    while chunk := set(islice(keys, CHUNK_SIZE)):
        with (directory / f"0-{count}").open("wb") as run:
            run.writelines(sorted(chunk))
        count += 1
        del chunk

    # Repeated input can produce more runs than unique domains suggest.
    level = 0
    while count > FAN_IN:
        merged = 0
        for start in range(0, count, FAN_IN):
            batch = [directory / f"{level}-{i}" for i in range(start, min(start + FAN_IN, count))]
            with (directory / f"{level + 1}-{merged}").open("wb") as run:
                run.writelines(merge_runs(batch))
            merged += 1
            for old in batch:
                old.unlink()
        count = merged
        level += 1
    yield from merge_runs(directory / f"{level}-{i}" for i in range(count))


def write_index(keys, output):
    output.write(bytes(HEADER.size))
    count = size = crc = 0
    previous = b""
    for line in keys:
        if count >= MAX_KEYS:
            raise ValueError(f"more than {MAX_KEYS} unique domains")
        key = line[:-1]
        prefix = 0
        if count % BLOCK_SIZE:
            limit = min(len(previous), len(key))
            while prefix < limit and previous[prefix] == key[prefix]:
                prefix += 1
        record = bytes((prefix, len(key) - prefix)) + key[prefix:]
        size += len(record)
        if size > MAX_PAYLOAD:
            raise ValueError(f"index payload exceeds {MAX_PAYLOAD} bytes")
        output.write(record)
        crc = zlib.crc32(record, crc)
        previous = key
        count += 1
    if not count:
        raise ValueError("input contains no domains")
    output.seek(0)
    output.write(HEADER.pack(b"MTNSIDX1", count, size, crc))
    return count, size


def compile_index(source, destination):
    if destination.exists() and source.samefile(destination):
        raise ValueError("input and output must be different files")
    with tempfile.TemporaryDirectory(dir=destination.parent) as work:
        directory = Path(work)
        candidate = directory / "index.mtn"
        with source.open("rb") as src, candidate.open("wb") as dst:
            with closing(sorted_keys(src, directory)) as keys:
                count, size = write_index(keys, dst)
        os.replace(candidate, destination)
    return count, size


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="one ASCII domain per line, # comments allowed")
    parser.add_argument("output", type=Path, help="destination .mtn file")
    args = parser.parse_args()
    try:
        count, size = compile_index(args.input, args.output)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"{count} unique domains, {size} payload bytes")


if __name__ == "__main__":
    main()
