#!/usr/bin/env python3
"""Compare rule payload sizes under gzip level 1, independent of container overhead.

The YAML rows reproduce rule_types.config. JSON uses the same fields in
one compact array. The binary candidates keep the original order and raw
four-byte IDs. A flag byte has an enabled bit (0x80), room for an optional
name (0x40, absent here) and a type code. All generated strings fit in 254
bytes. Size estimates cover these fixtures only and exclude shared settings,
collection headers and counts. No binary candidate here is a file reader.
"""

import argparse
from array import array
from contextlib import nullcontext
import csv
import gzip
from json.encoder import encode_basestring
import random
import re
import socket
import struct
import sys
import zlib

import rule_types as rt

CODES = {"domain": 1, "namespace": 2, "wildcard": 3, "regex": 4, "subnet": 5, "subnet6": 6}
SHAPES = ["mixed", "no-namespace", "router", "domain", "subnet", "subnet6"]


def verify_compact(stream, collection, shape, count, first=0):
    """Check every generated fixture row independently of the C reader."""
    if stream.read(8) != b"\x89MTCFG1\n":
        raise ValueError("incorrect file signature")
    sub = collection == "subscription"
    counts = rt.quantities(shape, count)
    with gzip.GzipFile(fileobj=stream) as data:
        length, = struct.unpack("<I", data.read(4))
        if not 0 < length <= 8 * 1024 * 1024 or len(data.read(length)) != length:
            raise ValueError("invalid settings header")
        table = (b"S" if sub else b"G") + bytes.fromhex("12345678") + struct.pack("<I", count)
        if data.read(9) != table:
            raise ValueError("unexpected table ID, kind or size")
        for pos, (kind, i) in enumerate(rt.rules(counts, first)):
            label = "wildcard" if kind in ("keyword", "glob") else kind
            value = rt.pattern(kind, i)
            if sub:
                value = rt.TYPES[kind] + "," + value
            elif kind == "keyword":
                value = "*" + value + "*"
            expected = (bytes.fromhex(rt.identifier(kind, i)) + bytes([0x80 | CODES[label]])
                        + value.encode() + b"\0")
            if data.read(len(expected)) != expected:
                raise ValueError(f"unexpected row at position {pos}")
        if data.read(1):
            raise ValueError("trailing rows")
        return data.tell()


class Sizes:
    def __init__(self):
        self.plain = self.gzip = 0
        self.stream = zlib.compressobj(1, zlib.DEFLATED, 31)

    def add(self, data):
        self.plain += len(data)
        self.gzip += len(self.stream.compress(data))

    def finish(self):
        self.gzip += len(self.stream.flush())
        return self.plain, self.gzip


def cidr_bytes(text):
    """Only canonical, aligned prefixes can be re-created byte-for-byte."""
    address, slash = text.rsplit("/", 1)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    full = socket.inet_pton(family, address)
    bits = int(slash)
    short = full[:(bits + 7) // 8]
    restored = socket.inet_ntop(family, short.ljust(len(full), b"\0"))
    if f"{restored}/{bits}" != text:
        raise ValueError("non-canonical prefix in generated fixture")
    return bytes([bits]) + short


def measure(shape, count, collection, order, domains=None):
    counts = rt.quantities(shape, count)
    sub = collection == "subscription"
    names = ["yaml", "json", "nul", "length", "reverse", "columns256", "cidr"]
    if sub:
        names += ["typed", "typed-cidr"]
    sizes = {name: Sizes() for name in names}
    # Shuffle exactly the same four-byte IDs without changing rule order.
    if order == "shuffled":
        shuffled = array("I", (int(rt.identifier(k, i), 16) for k, i in rt.rules(counts, 0)))
        random.Random(120).shuffle(shuffled)

    ids, flags, texts = bytearray(), bytearray(), bytearray()
    for n, (kind, i) in enumerate(rt.rules(counts, 0), 1):
        key = rt.identifier(kind, i) if order == "fixture" else f"{shuffled[n - 1]:08x}"
        label = "wildcard" if kind in ("keyword", "glob") else kind
        if domains is not None and kind == "domain":
            pattern = next(domains, "").strip()
            if not re.fullmatch("[a-z0-9._-]+", pattern):
                raise ValueError("expected enough lowercase ASCII domain labels")
        else:
            pattern = rt.pattern(kind, i)
        prefix = f"{rt.TYPES[kind]}," if sub else ""
        text = prefix + pattern
        if not sub and kind == "keyword":
            text = f"*{pattern}*"
        row = f"      - {{id: '{key}', type: {label}, rule: '{text}', enable: true}}\n"
        sizes["yaml"].add(row.encode())
        row = (("[" if n == 1 else ",")
               + f'{{"id":"{key}","type":"{label}",'
               f'"rule":{encode_basestring(text)},"enable":true}}')
        sizes["json"].add(row.encode())

        rid = bytes.fromhex(key)
        flag = 0x80 | CODES[label]
        header = rid + bytes([flag])
        data = text.encode()
        if len(data) > 254 or b"\0" in data:
            raise ValueError("fixture outside short-string encoding")
        sizes["nul"].add(header + data + b"\0")
        sizes["length"].add(header + bytes([len(data)]) + data)
        sizes["reverse"].add(header + data[::-1] + b"\0")
        ids.extend(rid)
        flags.append(flag)
        texts.extend(data + b"\0")
        if n % 256 == 0 or n == count:
            sizes["columns256"].add(ids + flags + texts)
            ids.clear()
            flags.clear()
            texts.clear()

        # Preserve the typed prefix verbatim in cidr. In the two typed
        # variants a separate bit means a known prefix can be reconstructed
        # from the type. Code 7 distinguishes keywords from wildcard masks.
        network = cidr_bytes(pattern) if kind in ("subnet", "subnet6") else None
        if network:
            raw = rid + bytes([flag | 0x20]) + prefix.encode() + network
        else:
            raw = header + data + b"\0"
        sizes["cidr"].add(raw)
        if sub:
            code = 0x90 | (7 if kind == "keyword" else CODES[label])
            raw = rid + bytes([code]) + pattern.encode() + b"\0"
            sizes["typed"].add(raw)
            if network:
                raw = rid + bytes([code | 0x20]) + network
            sizes["typed-cidr"].add(raw)
    sizes["json"].add(b"]")
    for name, size in sizes.items():
        label = f"corpus-{shape}" if domains is not None else shape
        yield collection, label, count, order, name, *size.finish()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shapes", nargs="+", choices=[*rt.TYPES, *rt.MIXTURES])
    parser.add_argument("--orders", nargs="+", choices=["fixture", "shuffled"],
                        default=["fixture", "shuffled"])
    parser.add_argument("--count", type=int, default=100_000)
    parser.add_argument("--domains", help="replace exact domain patterns with lowercase ASCII lines")
    parser.add_argument("--verify", type=argparse.FileType("rb"), metavar="MTCFG",
                        help="compare one saved fixture against generated rows in order")
    parser.add_argument("--collection", choices=["group", "subscription"], default="group")
    parser.add_argument("--first", type=int, default=0, help="start of the verification window")
    args = parser.parse_args()
    if not args.shapes:
        args.shapes = ["domain"] if args.domains else SHAPES
    if args.domains and any(shape not in ("domain", *rt.MIXTURES) for shape in args.shapes):
        parser.error("--domains requires domain or a mixed shape")
    if not 1 <= args.count <= 2_000_000:
        parser.error("choose 1..2000000 rows")
    if args.count % 100 and any(shape in rt.MIXTURES for shape in args.shapes):
        parser.error("mixed fixtures require a multiple of 100 rows")
    if args.verify:
        if len(args.shapes) != 1 or args.domains or args.first < 0:
            parser.error("--verify requires one shape and a nonnegative --first, without --domains")
        with args.verify as stream:
            size = verify_compact(stream, args.collection, args.shapes[0], args.count, args.first)
        print(f"PASS rows={args.count} decoded_bytes={size}")
        return
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("collection", "shape", "rows", "id_order", "encoding",
                     "bytes", "gzip1_bytes"))
    for order in args.orders:
        for shape in args.shapes:
            for collection in ("group", "subscription"):
                names = open(args.domains, encoding="ascii") if args.domains else nullcontext()
                with names as domains:
                    writer.writerows(measure(shape, args.count, collection, order, domains))
                sys.stdout.flush()


if __name__ == "__main__":
    main()
