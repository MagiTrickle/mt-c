#!/usr/bin/env python3
"""Compile a plain domain list to a MagiTrickle namespace or exact-domain index."""

import argparse
from bisect import bisect_right
from contextlib import closing, ExitStack
import filecmp
import gzip
import heapq
from itertools import groupby, islice
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
import zlib


HEADER = struct.Struct("<8sIII")
MAX_KEYS = 2_000_000
MAX_COMPACT_KEYS = 100_000_000
MAX_PARTS = 32
PAGE_SIZE = 512
DICT_LIMIT = 16 * 1024 * 1024
U32 = struct.Struct("<I")
MAX_PAYLOAD = 64 * 1024 * 1024
BLOCK_SIZE = 16
CHUNK_SIZE = 100_000
FAN_IN = 32
DOMAIN = re.compile(rb"[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*")


def read_keys(source, *, exact=False):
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
            folded = domain.lower()
            if not DOMAIN.fullmatch(folded):
                raise ValueError(f"line {number}: invalid ASCII domain or label length")
            if not exact:
                domain = folded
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


def sorted_keys(source, directory, *, exact=False):
    # Newline sorts before every valid key byte, preserving prefix order.
    keys = read_keys(source, exact=exact)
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


def presorted_keys(source, *, exact=False):
    """The producer already sorts by normalized, byte-reversed domain."""
    previous = b""
    for line in read_keys(source, exact=exact):
        if line < previous:
            raise ValueError("input is not in reversed domain order")
        if line != previous:
            yield line
            previous = line


def uncovered_keys(lines):
    """Keep ancestors at dot boundaries, only within this one policy."""
    active = []
    for line in lines:
        key = line[:-1]
        while active and not key.startswith(active[-1]):
            active.pop()
        if active and key[len(active[-1])] == ord("."):
            continue
        active.append(key)
        yield key


def common_length(a, b):
    length = 0
    limit = min(len(a), len(b))
    while length < limit and a[length] == b[length]:
        length += 1
    return length


def encode_block(block):
    # Keep at least one literal byte even when the first key is a prefix.
    shared = min(len(block[0]) - 1, common_length(block[0], block[-1]))
    stem = block[0][:shared]
    starts = bytearray()
    records = bytearray()
    previous = b""
    for i, key in enumerate(block):
        tail = key[shared:]
        if i % BLOCK_SIZE:
            prefix = common_length(previous, tail)
        else:
            starts += U32.pack(len(records))
            prefix = 0
        records += bytes((prefix, len(tail) - prefix))
        records += tail[prefix:]
        previous = tail
    return stem, bytes(starts + records)


def compact_pages(keys):
    """Encode the effective keys in sorted order, reporting the cumulative count."""
    seen = {}
    count = dictionary_bytes = 0
    while block := list(islice(keys, PAGE_SIZE)):
        if count + len(block) > MAX_COMPACT_KEYS:
            raise ValueError(f"more than {MAX_COMPACT_KEYS} effective domains")
        stem, body = encode_block(block)
        # Equal length and final label position mean the same body is
        # valid at either stem. A reference is always backwards, one hop.
        signature = (len(stem), stem.rfind(b"."), body)
        link = seen.get(signature, 0) if len(block) == PAGE_SIZE else 0
        if not link and len(block) == PAGE_SIZE and dictionary_bytes + len(body) <= DICT_LIMIT:
            seen[signature] = count // PAGE_SIZE + 1
            dictionary_bytes += len(body)
        record = bytes([len(stem)]) + stem + U32.pack(link)
        if not link:
            record += body
        count += len(block)
        yield count, record


def write_compact(keys, output, directory, *, exact=False):
    count = size = crc = 0
    with tempfile.TemporaryFile(dir=directory) as payload:
        for count, record in compact_pages(keys):
            size += len(record)
            if size > MAX_PAYLOAD:
                raise ValueError(f"index payload exceeds {MAX_PAYLOAD} bytes before gzip "
                                 f"at {count} effective domains")
            payload.write(record)
            crc = zlib.crc32(record, crc)
        if not count:
            raise ValueError("input contains no domains")
        payload.seek(0)
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, compresslevel=6, mtime=0) as archive:
            archive.write(HEADER.pack(b"MTDNIDX2" if exact else b"MTNSIDX2", count, size, crc))
            shutil.copyfileobj(payload, archive)
    return count, size


def effective_keys(ordered, exact):
    # With exact matching a child is never covered by its parent.
    return (line[:-1] for line in ordered) if exact else uncovered_keys(ordered)


def compile_index(source, destination, *, compact=False, presorted=False, exact=False):
    if exact and not compact:
        raise ValueError("--exact requires --compact")
    if destination.exists() and source.samefile(destination):
        raise ValueError("input and output must be different files")
    with tempfile.TemporaryDirectory(dir=destination.parent) as work:
        directory = Path(work)
        candidate = directory / "index.mtn"
        with source.open("rb") as src, candidate.open("wb") as dst:
            ordered = presorted_keys(src, exact=exact) if presorted else sorted_keys(src, directory, exact=exact)
            with closing(ordered) as keys:
                if compact:
                    count, size = write_compact(effective_keys(keys, exact), dst, directory, exact=exact)
                else:
                    count, size = write_index(keys, dst)
        os.replace(candidate, destination)
    return count, size


def initial_bounds(keys, parts, spool):
    """Choose roughly equal contiguous ranges once, before the first deployment."""
    if not 2 <= parts <= MAX_PARTS:
        raise ValueError(f"parts must be between 2 and {MAX_PARTS}")
    count = 0
    for count, key in enumerate(keys, 1):
        if count > MAX_COMPACT_KEYS:
            raise ValueError(f"more than {MAX_COMPACT_KEYS} effective domains")
        spool.write(key + b"\n")
    if count < parts:
        raise ValueError("fewer effective domains than parts")
    cuts = {i * count // parts for i in range(1, parts)}
    spool.seek(0)
    bounds = [line[:-1] for i, line in enumerate(spool) if i in cuts]
    spool.seek(0)
    return bounds


def compile_parts(source, destination, *, parts=None, previous=None, presorted=False, exact=False):
    """Keep cut points on the computer so insertions do not shift unrelated files."""
    if (parts is None) == (previous is None):
        raise ValueError("specify either the initial part count or the previous directory")
    if destination.exists() or destination.is_symlink():
        raise ValueError("choose a new output directory")
    results = []
    with tempfile.TemporaryDirectory(dir=destination.parent) as work, ExitStack() as stack:
        directory = Path(work)
        candidate = directory / "output"
        candidate.mkdir()
        src = stack.enter_context(source.open("rb"))
        ordered = presorted_keys(src, exact=exact) if presorted else sorted_keys(src, directory, exact=exact)
        stack.enter_context(closing(ordered))
        # A parent can cover records on both sides of a boundary.
        keys = effective_keys(ordered, exact)
        bounds_name = "exact-bounds.txt" if exact else "bounds.txt"
        if previous is None:
            spool = stack.enter_context(tempfile.TemporaryFile(dir=directory))
            bounds = initial_bounds(keys, parts, spool)
            keys = (line[:-1] for line in spool)
        else:
            with (previous / bounds_name).open("rb") as saved:
                bounds = [line[:-1] for line in islice(read_keys(saved, exact=exact), MAX_PARTS)]
            if not 1 <= len(bounds) < MAX_PARTS or bounds != sorted(set(bounds)):
                raise ValueError("invalid or unordered part boundaries")
        with (candidate / bounds_name).open("wb") as saved:
            saved.writelines(key[::-1] + b"\n" for key in bounds)
        total = 0
        for i, rows in groupby(keys, key=lambda key: bisect_right(bounds, key)):
            if i != len(results):
                raise ValueError("empty part, rebuild with --parts")
            path = candidate / f"part{i + 1:02d}.mtn"
            with path.open("wb") as output:
                count, size = write_compact(rows, output, directory, exact=exact)
            total += count
            if total > MAX_COMPACT_KEYS:
                raise ValueError(f"more than {MAX_COMPACT_KEYS} effective domains")
            changed = previous is None or not filecmp.cmp(previous / path.name, path, shallow=False)
            resident = size + 4 * ((count + PAGE_SIZE - 1) // PAGE_SIZE)
            results.append((path.name, count, path.stat().st_size, resident, changed))
        if len(results) != len(bounds) + 1:
            raise ValueError("empty part, rebuild with --parts")
        candidate.rename(destination)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="one ASCII domain per line, # comments allowed")
    parser.add_argument("output", type=Path, help="destination .mtn file or new directory for parts")
    parser.add_argument("--compact", action="store_true",
                        help="use gzip and shared blocks, remove subdomains covered by namespace rules")
    parser.add_argument("--exact", action="store_true",
                        help="compile a case-sensitive domain-list, keep child names (requires --compact)")
    parser.add_argument("--presorted", action="store_true",
                        help="verify already sorted input (byte-reversed, lowercase unless --exact)")
    split = parser.add_mutually_exclusive_group()
    split.add_argument("--parts", type=int, help="split a compact list into stable ranges")
    split.add_argument("--previous", type=Path, help="reuse ranges from a previous parts directory")
    args = parser.parse_args()
    try:
        if args.parts is not None or args.previous is not None:
            if not args.compact:
                parser.error("--parts and --previous require --compact")
            results = compile_parts(args.input, args.output, parts=args.parts, previous=args.previous,
                                    presorted=args.presorted, exact=args.exact)
            for name, count, disk, resident, changed in results:
                action = "write" if changed else "reuse"
                print(f"{action} {name}: {count} domains, {disk} file bytes, {resident} index bytes")
            for title, subset in (("Total", results), ("To stage", [r for r in results if r[4]])):
                print(f"{title}: {sum(r[2] for r in subset)} file bytes, "
                      f"{sum(r[3] for r in subset)} index bytes in RAM plus overhead")
            return
        count, size = compile_index(args.input, args.output, compact=args.compact, presorted=args.presorted, exact=args.exact)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.compact:
        resident = size + 4 * ((count + PAGE_SIZE - 1) // PAGE_SIZE)
        file_size = args.output.stat().st_size
        print(f"{count} effective domains, {size} payload bytes, {file_size} file bytes")
        print(f"Two equal versions: {2 * file_size} file bytes, "
              f"{2 * resident} index bytes in RAM plus overhead")
    else:
        print(f"{count} unique domains, {size} payload bytes")


if __name__ == "__main__":
    main()
