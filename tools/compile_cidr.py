#!/usr/bin/env python3
"""Combine a single policy's network list into a new typed mt-c subscription."""

import argparse
from contextlib import closing
from ipaddress import IPv4Address, IPv6Address, ip_network, summarize_address_range
import os
from pathlib import Path
import sqlite3
import sys
import tempfile


MAX_RULES = 100_000
MAX_ELEMS = 65_536  # Default hash:net capacity per address family.
MAX_LINE = 4096
LABELS = {4: "IP-CIDR", 6: "IP-CIDR6"}


def read_prefixes(source):
    """Reject mixed formats and unsupported lines before publishing any output."""
    typed = None
    number = 0
    # Leave room for a BOM, CRLF and one byte to detect a truncated line.
    while line := source.readline(MAX_LINE + 6):
        number += 1
        if number == 1 and line.startswith(b"\xef\xbb\xbf"):
            line = line[3:]
        if line.endswith(b"\n"):
            line = line[:-1]
        if line.endswith(b"\r"):
            line = line[:-1]
        if len(line) > MAX_LINE or b"\r" in line or b"\0" in line:
            raise ValueError(f"line {number} is invalid or exceeds {MAX_LINE} bytes")
        line = line.strip()
        if not line or line.startswith((b"#", b";", b"//")):
            continue
        try:
            fields = [field.strip() for field in line.decode("ascii").split(",")]
            if typed is None:
                typed = len(fields) > 1
            if len(fields) != (2 if typed else 1):
                raise ValueError("use a single format without policies or modifiers")
            value = fields[-1]
            address, slash, prefix = value.partition("/")
            if "%" in address or (slash and not prefix.isdecimal()):
                raise ValueError("expected an address with an optional numeric prefix")
            # Older Python versions accepted ambiguous zero-padded IPv4 octets.
            if "." in address and any(len(x) > 1 and x.startswith("0")
                                      for x in address.rsplit(":", 1)[-1].split(".")):
                raise ValueError("leading zeros in IPv4 octets are ambiguous")
            network = ip_network(value, strict=True)
            if typed:
                tag = fields[0].upper()
                if tag == "IP6-CIDR":
                    tag = "IP-CIDR6"
                if tag != LABELS[network.version]:
                    raise ValueError("expected a matching IP-CIDR or IP-CIDR6 tag")
        except ValueError as error:
            raise ValueError(f"line {number} has invalid input ({error})") from error
        host = network.prefixlen == network.max_prefixlen
        yield network.version, host, network.network_address.packed, network.prefixlen


def intervals(rows):
    """Merge only overlapping or adjacent ranges in numeric address order."""
    first = last = None
    for packed, bits in rows:
        start = int.from_bytes(packed, "big")
        end = start + (1 << (8 * len(packed) - bits)) - 1
        if first is None or start > last + 1:
            if first is not None:
                yield first, last
            first = start
        last = end if last is None else max(last, end)
    if first is not None:
        yield first, last


def compact(db, version):
    address = IPv4Address if version == 4 else IPv6Address
    query = ("SELECT ip, bits FROM networks WHERE version = ? AND host = ? "
             "ORDER BY ip, bits")
    for first, last in intervals(db.execute(query, (version, False))):
        for network in summarize_address_range(address(first), address(last)):
            # The daemon splits /0 into two /1s for the kernel. Count both.
            if network.prefixlen == 0:
                yield from network.subnets()
            else:
                yield network
    # A timed DNS write can replace a host entry. Preserve distinct /32
    # and /128 keys even when a broader network already covers them.
    for packed, bits in db.execute(query, (version, True)):
        yield f"{address(packed)}/{bits}"


def compile_feed(source, destination):
    if os.path.lexists(destination):
        raise FileExistsError(f"destination already exists ({destination})")
    with tempfile.TemporaryDirectory(dir=destination.parent) as work:
        output = Path(work) / "feed"
        # The temporary primary key deduplicates and sorts the input on disk.
        with closing(sqlite3.connect(str(Path(work) / "index"))) as db:
            db.execute("CREATE TABLE networks (version INTEGER, host INTEGER, ip BLOB, bits INTEGER, "
                       "PRIMARY KEY (version, host, ip, bits)) WITHOUT ROWID")
            inserted = db.executemany("INSERT OR IGNORE INTO networks VALUES (?, ?, ?, ?)",
                                      read_prefixes(source)).rowcount
            if not inserted:
                raise ValueError("the source contains no networks")
            counts = {4: 0, 6: 0}
            with output.open("wb") as stream:
                for version in (4, 6):
                    for network in compact(db, version):
                        counts[version] += 1
                        if counts[version] > MAX_ELEMS:
                            raise ValueError(f"IPv{version} output exceeds {MAX_ELEMS} kernel entries")
                        if counts[4] + counts[6] > MAX_RULES:
                            raise ValueError(f"output exceeds {MAX_RULES} subscription rules")
                        # Even 100,000 maximum-length typed CIDRs fit in 8 MiB.
                        stream.write(f"{LABELS[version]},{network}\n".encode("ascii"))
        # A concurrent creator, including a dangling symlink, must win.
        os.link(output, destination)
    return inserted, counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="one CIDR or address per line, all raw or all typed. Use - for stdin")
    parser.add_argument("output", type=Path, help="new file for a separate subscription")
    args = parser.parse_args()
    try:
        with (sys.stdin.buffer if args.input == "-" else open(args.input, "rb")) as source:
            count, rows = compile_feed(source, args.output)
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.error(str(error))
    print(f"{count} distinct inputs, {rows[4]} IPv4 and {rows[6]} IPv6 entries")


if __name__ == "__main__":
    main()
