#!/usr/bin/env python3
"""Generate matching router YAML, typed subscriptions and probes for disposable guests."""

import argparse
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path


TYPES = {
    "domain": "DOMAIN",
    "namespace": "DOMAIN-SUFFIX",
    "wildcard": "DOMAIN-WILDCARD",
    "keyword": "DOMAIN-KEYWORD",
    "regex": "DOMAIN-REGEX",
    "subnet": "IP-CIDR",
    "subnet6": "IP-CIDR6",
    "glob": "DOMAIN-WILDCARD",
}
# Interleave types, so a group isn't seven independent runs.
MIXTURES = {
    "mixed": dict(domain=50, namespace=25, wildcard=10, keyword=5, regex=1, subnet=6, subnet6=3),
    "no-namespace": dict(domain=60, wildcard=12, keyword=10, regex=1, subnet=10, subnet6=5, glob=2),
    # At two million rows both families still fit default 65,536-entry sets.
    "router": dict(domain=78, wildcard=8, keyword=8, regex=1, subnet=2, subnet6=1, glob=2),
}
TEMPLATE = Path(__file__).parent / "results/namespace-list-2m/guest.yaml"


def quantities(shape, count):
    if shape in MIXTURES:
        if count % 100:
            raise ValueError("use a multiple of 100 for the mixed fixture")
        return {key: count // 100 * pct for key, pct in MIXTURES[shape].items()}
    return {shape: count}


def identifier(kind, i):
    # The same source retains its ID when changing the window or collection.
    value = (i * 8 + list(TYPES).index(kind) + 1) * 2654435761
    return f"{value & 0xffffffff:08x}"


def base(kind, i):
    token = f"{i * 2654435761 & 0xffffffff:08x}"
    return f"{kind[0]}{token}.zone{i % 65521:05d}.test"


def pattern(kind, i):
    if kind == "subnet":
        return f"{IPv4Address(0x0afffff8 - i * 8)}/29"
    if kind == "subnet6":
        return f"{IPv6Address((0x20010db800000000 + i) << 64)}/64"
    if kind == "keyword":
        return f"kw-{i * 2654435761 & 0xffffffff:08x}-x"
    domain = base(kind, i)
    if kind == "wildcard":
        return "*." + domain
    if kind == "glob":
        return "sv?-*." + domain
    if kind == "regex":
        return "^svc[0-9]+[.]" + domain.replace(".", "[.]") + "$"
    return domain


def rules(counts, first):
    blocks = sum(counts.values()) // 100 if len(counts) > 1 else sum(counts.values())
    steps = {kind: count // blocks for kind, count in counts.items()}
    for block in range(blocks):
        for kind, step in steps.items():
            for i in range(first + block * step, first + (block + 1) * step):
                yield kind, i


def config(mode, counts, first):
    sub = mode == "subscription"
    if mode != "feed":
        print(TEMPLATE.read_text().split("\ngroups:\n")[0])
        print("subscriptions:" if sub else "groups:")
        print("  - id: '12345678'\n    name: Traffic\n    interface: blackhole\n    enable: true")
        if sub:
            print("    url: 'http://127.0.0.1:39588/list'\n    interval: 0\n    overrides: []")
        print("    rules:" if counts else "    rules: []")
    if not counts:
        return
    for kind, i in rules(counts, first):
        value = pattern(kind, i)
        source = f"{TYPES[kind]},{value}"
        if mode == "feed":
            print(source)
            continue
        if sub:
            value = source
        elif kind == "keyword":
            value = f"*{value}*"
        label = "wildcard" if kind in ("keyword", "glob") else kind
        print(f"      - {{id: '{identifier(kind, i)}', type: {label}, rule: '{value}', enable: true}}")


def dns_examples(kind, i):
    """Expected positives (if the row exists) and near misses."""
    name = base(kind, i)
    if kind == "domain":
        return [name], ["www." + name, "x" + name]
    if kind == "namespace":
        return [name, "a.b." + name], ["x" + name, name + ".invalid"]
    if kind == "wildcard":
        return ["a." + name, "a.b." + name], [name, "a" + name]
    if kind == "keyword":
        token = pattern(kind, i)
        return ["ab" + token + "cd.test"], [token[:-1] + "z.test"]
    if kind == "glob":
        return ["svc-." + name, "sv1-a.b." + name], ["sv-." + name, "sv12-a." + name]
    if kind == "regex":
        return ["svc42." + name], ["svc." + name, "svc42." + name + ".invalid"]
    raise ValueError(kind)


def cases(counts, first):
    # Each domain occurs once. Static prefixes are probed independently.
    for i in range(5):
        print(f"- absent{i}.test")
    for kind, count in counts.items():
        end = first + count
        points = sorted({0, first, first + count // 2, end - 1, end})
        for i in points:
            present = first <= i < end
            if kind in ("subnet", "subnet6"):
                address = pattern(kind, i).split("/")[0]
                v4 = kind == "subnet"
                network = (IPv4Address if v4 else IPv6Address)(address)
                for offset in (0, 1, 7 if v4 else (1 << 64) - 1):
                    print(4 if v4 else 6, int(present), network + offset)
                continue
            hits, misses = dns_examples(kind, i)
            for name in hits:
                print(identifier(kind, i) if present else "-", name)
            for name in misses:
                print("-", name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["group", "subscription", "feed", "cases"])
    parser.add_argument("shape", choices=[*TYPES, *MIXTURES])
    parser.add_argument("count", type=int)
    parser.add_argument("--first", type=int, choices=[0, 1], default=0)
    args = parser.parse_args()
    if not 0 <= args.count <= 2_000_000 or (args.count == 0 and args.mode != "subscription"):
        parser.error("use 1..2000000 rows, or 0 for an empty subscription")
    try:
        counts = quantities(args.shape, args.count) if args.count else {}
    except ValueError as exc:
        parser.error(str(exc))
    if args.mode == "cases":
        cases(counts, args.first)
    else:
        config(args.mode, counts, args.first)


if __name__ == "__main__":
    main()
