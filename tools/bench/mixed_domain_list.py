#!/usr/bin/env python3
"""Build mixed exact-name fixtures without namespace rules for a disposable router."""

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
UNIFORM = 100_000_000 - sum(EDITABLE.values())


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


def subscription_header():
    # A separate group keeps its files while the subscription syncs.
    fixture.config("subscription", {}, 0)
    print("groups:")
    print("  - id: '87654321'\n    name: Exact\n    interface: blackhole\n    enable: true")
    print("    rules:")


def config(directory, previous, first, subscription=False, masks=False):
    boundaries(directory)
    if subscription:
        subscription_header()
    else:
        fixture.config("group", EDITABLE, first)
    for part in range(1, 9):
        name = f"part{part:02d}"
        path = directory / (name + ".mtn")
        if not path.is_file():
            raise ValueError(f"missing {path}")
        if previous and not filecmp.cmp(previous / path.name, path, shallow=False):
            name = "b" + name
        kind = "wildcard-list" if masks and part % 2 == 0 else "domain-list"
        print(f"      - {{id: '{list_id(part)}', type: {kind}, rule: {name}, enable: true}}")


def cases(directory, first, include_editable=True, masks=False):
    cuts = boundaries(directory)
    if include_editable:
        fixture.cases(EDITABLE, first)
    # Include the keys just outside both windows plus samples from all files.
    for i in sorted({0, 1, EXACT - 1, EXACT, EXACT + 1, *range(0, EXACT, 32_749)}):
        host = pattern(i)
        part = bisect_right(cuts, host[::-1]) + 1
        expected = list_id(part) if first <= i < first + EXACT else "-"
        mask = masks and part % 2 == 0
        print("-" if mask else expected, host)
        print(expected if mask else "-", "www." + host)
        # Probes use the last octet for an independent DNS answer.
        if masks and i % 2 == 0:
            print(expected if mask else "-", "a.b." + host)


def uniform_cases():
    # Same names as COUNT=99950000 EXACT=uniform bench-namespace-list sorted.
    points = {0, 1, 511, 512, 513, UNIFORM - 2, UNIFORM - 1, UNIFORM, UNIFORM + 1}
    for i in sorted(points | set(range(0, UNIFORM, 1_000_003))):
        host = f"h{i:08d}.bench.test"
        print(list_id(1) if i < UNIFORM else "-", host)
        print("-", "www." + host)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["names", "group", "cases", "subscription",
                                         "feed", "feed-cases", "list-cases", "uniform", "uniform-cases"])
    parser.add_argument("--first", type=int, choices=[0, 1], default=0)
    parser.add_argument("--directory", type=Path, help="compiler output directory")
    parser.add_argument("--previous", type=Path, help="initial directory when switching a running group")
    parser.add_argument("--masks", action="store_true",
                        help="interpret even parts as *.key masks and odd parts as exact names")
    args = parser.parse_args()
    if args.masks and args.mode not in ("group", "subscription", "cases", "list-cases"):
        parser.error("--masks is for groups and list probes")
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
    if args.mode in ("uniform", "uniform-cases"):
        if args.first or args.previous or args.directory:
            parser.error("the uniform file is fixed during subscription changes")
        if args.mode == "uniform":
            subscription_header()
            print(f"      - {{id: '{list_id(1)}', type: domain-list, rule: uniform, enable: true}}")
        else:
            uniform_cases()
        return
    if not args.directory:
        parser.error("--directory is required for config and list cases")
    if args.previous and (args.mode not in ("group", "subscription") or args.first != 1):
        parser.error("--previous is for the second config")
    if args.mode in ("group", "subscription"):
        config(args.directory, args.previous, args.first, args.mode == "subscription", args.masks)
    else:
        cases(args.directory, args.first, args.mode == "cases", args.masks)


if __name__ == "__main__":
    main()
