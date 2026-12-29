#!/usr/bin/env python3
"""Build a two-million-rule fixture without namespace rules, for a disposable router."""

import argparse
from bisect import bisect_right
import filecmp
from pathlib import Path

import rule_types as fixture


EXACT = 1_950_000
# Interleave six editable types in batches of 100. Exact names live in
# separate files and get the ID of the file that contains them.
EDITABLE = dict(wildcard=15_000, keyword=10_000, regex=2_000,
                subnet=12_000, subnet6=6_000, glob=5_000)


def list_id(part):
    return f"fa11{part:04d}"


def pattern(i):
    return fixture.pattern("domain", i)


def boundaries(directory):
    cuts = (directory / "exact-bounds.txt").read_text(encoding="ascii").splitlines()
    cuts = [name[::-1] for name in cuts]
    if len(cuts) != 7 or cuts != sorted(set(cuts)):
        raise ValueError("the fixture expects eight parts")
    return cuts


def config(directory, previous, first, subscription=False):
    boundaries(directory)
    if subscription:
        # A separate group keeps its files while the subscription syncs.
        fixture.config("subscription", {}, first)
        print("groups:")
        print("  - id: '87654321'\n    name: Exact\n    interface: blackhole\n    enable: true")
        print("    rules:")
    else:
        fixture.config("group", EDITABLE, first)
    for part in range(1, 9):
        name = f"part{part:02d}"
        path = directory / (name + ".mtn")
        if not path.is_file():
            raise ValueError(f"missing {path}")
        if previous and not filecmp.cmp(previous / path.name, path, shallow=False):
            name = "b" + name
        print(f"      - {{id: '{list_id(part)}', type: domain-list, rule: {name}, enable: true}}")


def cases(directory, first, include_editable=True):
    cuts = boundaries(directory)
    if include_editable:
        fixture.cases(EDITABLE, first)
    # Include the keys just outside both windows plus samples from all files.
    for i in sorted({0, 1, EXACT - 1, EXACT, EXACT + 1, *range(0, EXACT, 32_749)}):
        host = pattern(i)
        part = bisect_right(cuts, host[::-1]) + 1
        print(list_id(part) if first <= i < first + EXACT else "-", host)
        print("-", "www." + host)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["names", "group", "cases", "subscription",
                                         "feed", "feed-cases", "list-cases"])
    parser.add_argument("--first", type=int, choices=[0, 1], default=0)
    parser.add_argument("--directory", type=Path, help="compiler output directory")
    parser.add_argument("--previous", type=Path, help="initial directory when switching a running group")
    args = parser.parse_args()
    if args.mode == "names":
        for i in range(args.first, args.first + EXACT):
            print(pattern(i))
        return
    if args.mode == "feed":
        fixture.config("feed", EDITABLE, args.first)
        return
    if args.mode == "feed-cases":
        fixture.cases(EDITABLE, args.first)
        return
    if not args.directory:
        parser.error("--directory is required for config and list cases")
    if args.previous and (args.mode not in ("group", "subscription") or args.first != 1):
        parser.error("--previous is for the second config")
    if args.mode in ("group", "subscription"):
        config(args.directory, args.previous, args.first, args.mode == "subscription")
    else:
        cases(args.directory, args.first, args.mode == "cases")


if __name__ == "__main__":
    main()
