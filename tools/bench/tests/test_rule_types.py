#!/usr/bin/env python3
"""Check the mixed fixtures and exercise the real YAML loader and matcher."""

from contextlib import redirect_stdout
import gzip
from ipaddress import ip_address, ip_network
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
import rule_types as fixture
import rule_storage
import mixed_domain_list as mixed


def capture(fn, *args):
    with redirect_stdout(StringIO()) as stream:
        fn(*args)
        return stream.getvalue()


class RuleTypes(unittest.TestCase):
    def test_exact_mixture(self):
        self.assertEqual(mixed.EXACT + sum(mixed.EDITABLE.values()), 2_000_000)
        self.assertEqual(set(mixed.EDITABLE), set(fixture.TYPES) - {"domain", "namespace"})
        with tempfile.TemporaryDirectory() as work:
            parts = Path(work)
            cuts = [mixed.pattern(i) for i in range(1, 8)]
            (parts / "exact-bounds.txt").write_text("\n".join(sorted(cuts, key=lambda x: x[::-1])))
            for first in (0, 1):
                samples = [line.split() for line in capture(mixed.cases, parts, first).splitlines()]
                dns = {entry[1]: entry[0] for entry in samples if len(entry) == 2}
                self.assertEqual(len(dns), sum(len(entry) == 2 for entry in samples))
                self.assertLessEqual(len(dns), 254)
                self.assertEqual(dns[mixed.pattern(0)] == "-", bool(first))
                self.assertEqual(dns[mixed.pattern(mixed.EXACT)] != "-", bool(first))
                self.assertEqual(dns["www." + mixed.pattern(1)], "-")
                ids = {fixture.identifier(k, i) for k, i in fixture.rules(mixed.EDITABLE, first)}
                ids.update(mixed.list_id(i) for i in range(1, 9))
                self.assertEqual(len(ids), 50_008)
                self.assertFalse(set(dns.values()) - ids - {"-"})

    def test_exact_with_separate_subscription(self):
        with tempfile.TemporaryDirectory() as work:
            parts = Path(work)
            cuts = [mixed.pattern(i) for i in range(1, 8)]
            (parts / "exact-bounds.txt").write_text("\n".join(sorted(cuts, key=lambda x: x[::-1])) + "\n")
            for i in range(1, 9):
                (parts / f"part{i:02}.mtn").write_bytes(b"test")
            config = capture(mixed.config, parts, None, 0, True)
            self.assertIn("subscriptions:\n  - id: '12345678'", config)
            self.assertIn("groups:\n  - id: '87654321'", config)
            self.assertEqual(config.count("type: domain-list"), 8)
            self.assertEqual(config.count("rules: []"), 1)
            alternate = capture(mixed.config, parts, None, 0, True, True)
            self.assertEqual(alternate.count("type: wildcard-list"), 4)
            self.assertEqual(alternate.count("type: domain-list"), 4)
            for first in (0, 1):
                feed = capture(fixture.config, "feed", mixed.EDITABLE, first)
                self.assertEqual(len(set(feed.splitlines())), 50_000)
                self.assertLess(len(feed.encode()), 8 * 1024 * 1024)
                dynamic = capture(fixture.cases, mixed.EDITABLE, first)
                exact = capture(mixed.cases, parts, first, False)
                self.assertEqual(dynamic + exact, capture(mixed.cases, parts, first))
                both = capture(mixed.cases, parts, first, True, True)
                probes = {line[1]: line[0] for line in map(str.split, both.splitlines()) if len(line) == 2}
                self.assertLessEqual(len(probes), 254)
                self.assertTrue(any(key.startswith("a.b.") for key in probes))
                for key in exact.splitlines()[::2]:
                    owner, host = key.split()
                    mask = owner != "-" and int(owner[-1]) % 2 == 0
                    self.assertEqual(probes[host], "-" if mask else owner)
                    self.assertEqual(probes["www." + host], owner if mask else "-")
                    if "a.b." + host in probes:
                        self.assertEqual(probes["a.b." + host], owner if mask else "-")

    def test_uniform_exact_boundaries(self):
        self.assertEqual(mixed.UNIFORM + sum(mixed.EDITABLE.values()), 100_000_000)
        checks = [line.split() for line in capture(mixed.uniform_cases).splitlines()]
        by_name = {host: owner for owner, host in checks}
        self.assertEqual(len(checks), len(by_name))
        self.assertLessEqual(len(checks), 254)
        for i in (0, 1, 511, 512, 513, mixed.UNIFORM - 1, mixed.UNIFORM):
            name = f"h{i:08d}.bench.test"
            self.assertEqual(by_name[name], mixed.list_id(1) if i < mixed.UNIFORM else "-")
            self.assertEqual(by_name["www." + name], "-")

    def test_windows(self):
        for shape in (*fixture.TYPES, *fixture.MIXTURES):
            with self.subTest(shape=shape):
                sizes = fixture.quantities(shape, 1000)
                windows = []
                for first in (0, 1):
                    sources = capture(fixture.config, "feed", sizes, first).splitlines()
                    self.assertEqual(len(set(sources)), 1000)
                    windows.append(set(sources))
                    ids = {fixture.identifier(k, i) for k, i in fixture.rules(sizes, first)}
                    self.assertEqual(len(ids), 1000)
                    networks = [ip_network(s.split(",")[1]) for s in sources if s.startswith("IP-")]
                    domains = set()
                    for line in capture(fixture.cases, sizes, first).splitlines():
                        fields = line.split()
                        if len(fields) == 2:
                            identity, domain = fields
                            self.assertTrue(identity == "-" or identity in ids)
                            self.assertNotIn(domain, domains)
                            domains.add(domain)
                        else:
                            family, want, address = fields
                            host = ip_address(address)
                            self.assertEqual(host.version, int(family))
                            self.assertEqual(any(host in net for net in networks), want == "1")
                self.assertEqual(len(windows[0] - windows[1]), len(sizes))
        for shape, mix in fixture.MIXTURES.items():
            self.assertEqual(sum(mix.values()), 100)
            with self.assertRaises(ValueError):
                fixture.quantities(shape, 101)
        self.assertNotIn("namespace", fixture.quantities("no-namespace", 100000))

    def test_roundtrip(self):
        binary = BENCH.parents[1] / "src/backend-c/build/host/bench-rule-types"
        if not binary.is_file():
            self.skipTest("build bench_rule_types first")
        with tempfile.TemporaryDirectory() as work:
            source, cases, saved, packed = (Path(work) / name for name in ("in", "cases", "out", "gzip"))
            for shape in (*fixture.TYPES, *fixture.MIXTURES):
                counts = fixture.quantities(shape, 1000)
                for first in (0, 1):
                    cases.write_text(capture(fixture.cases, counts, first))
                    dns = [s for s in cases.read_text().splitlines() if len(s.split()) == 2]
                    misses = sum(s.startswith("- ") for s in dns)
                    for kind in ("group", "subscription"):
                        with self.subTest(kind=kind, first=first, shape=shape):
                            source.write_text(capture(fixture.config, kind, counts, first))
                            packed.write_bytes(gzip.compress(b"configVersion: 0.8.8\n"))
                            for path, dest in [(source, [saved]), (saved, [packed]), (packed, [])]:
                                result = json.loads(subprocess.check_output([binary, path, cases, *dest]))
                                self.assertEqual(result["rows"], 1000)
                                self.assertEqual(result["hits"], len(dns) - misses)
                                self.assertEqual(result["misses"], misses)
                            self.assertEqual(saved.read_bytes(), gzip.decompress(packed.read_bytes()))
                            # Export from gzip, then save over the compact file using
                            # the normal format-preserving path and read it once more.
                            compact = Path(work) / "compact"
                            restored = Path(work) / "restored"
                            subprocess.run([binary, packed, cases, compact], check=True,
                                           env=dict(os.environ, BENCH_EXPORT="compact"),
                                           capture_output=True)
                            before = compact.read_bytes()
                            self.assertTrue(before.startswith(b"\x89MTCFG1\n"))
                            with compact.open("rb") as stream:
                                rule_storage.verify_compact(stream, kind, shape, 1000, first)
                            subprocess.run([binary, compact, cases, compact], check=True, capture_output=True)
                            self.assertEqual(before, compact.read_bytes())
                            subprocess.run([binary, compact, cases, restored], check=True, capture_output=True)
                            self.assertEqual(saved.read_bytes(), restored.read_bytes())
                            compact.unlink()

    def test_cached_routes_and_shifted_subscription_refresh(self):
        binaries = BENCH.parents[1] / "src/backend-c/build/host"
        projection = binaries / "bench-rule-cache"
        parser = binaries / "bench-large-rules"
        if not projection.is_file() or not parser.is_file():
            self.skipTest("build bench_rule_cache and bench_large_rules first")
        with tempfile.TemporaryDirectory() as work:
            source, cases, feed, shifted = (Path(work) / name for name in ("in", "cases", "feed", "new"))
            for shape in fixture.MIXTURES:
                counts = fixture.quantities(shape, 5000)
                cases.write_text(capture(fixture.cases, counts, 0))
                for kind in ("group", "subscription"):
                    with self.subTest(shape=shape, kind=kind):
                        source.write_text(capture(fixture.config, kind, counts, 0))
                        result = json.loads(subprocess.check_output([projection, source, cases, "indexed"]))
                        self.assertEqual(result["rows"], 5000)
                        self.assertEqual(result["static4"], counts["subnet"])
                        self.assertEqual(result["static6"], counts["subnet6"])
                        self.assertGreater(result["dynamic"], 0)
                feed.write_text(capture(fixture.config, "feed", counts, 0))
                shifted.write_text(capture(fixture.config, "feed", counts, 1))
                for mode in ("plain", "packed"):
                    for target in (feed, shifted):
                        with self.subTest(shape=shape, mode=mode, file=target.name):
                            sample = json.loads(subprocess.check_output([parser, "fetch", mode, feed, target]))
                            kept = 5000 if target == feed else 5000 - len(counts)
                            self.assertEqual(sample["old"], 5000)
                            self.assertEqual(sample["rows"], 5000)
                            self.assertEqual(sample["changed"], int(target != feed))
                            self.assertEqual(sample["kept"], kept)
                            self.assertEqual(sample["shared"], kept if mode == "packed" else 0)

    def test_router_measurement_waits_for_each_start_marker(self):
        binary = BENCH.parents[1] / "src/backend-c/build/host/bench-rule-types"
        if not binary.is_file():
            self.skipTest("build bench_rule_types first")
        with tempfile.TemporaryDirectory() as work:
            source, cases, saved = (Path(work) / name for name in ("in", "cases", "out"))
            counts = fixture.quantities("no-namespace", 100)
            source.write_text(capture(fixture.config, "group", counts, 0))
            cases.write_text(capture(fixture.cases, counts, 0))
            env = dict(os.environ, BENCH_IO="sync", QUERY_REPEATS="2")
            command = [binary, source, cases, saved]
            markers = [f"{event} {phase}" for phase in ("load", "queries", "save")
                       for event in ("begin", "end")]
            for acks in range(4):
                with self.subTest(acks=acks):
                    run = subprocess.run(command, input="\n" * acks, env=env, text=True,
                                         capture_output=True, timeout=10)
                    if acks < 3:
                        self.assertNotEqual(run.returncode, 0)
                        self.assertFalse(saved.exists())
                        self.assertEqual(run.stderr.splitlines()[:-1], markers[:acks * 2 + 1])
                    else:
                        self.assertEqual(run.returncode, 0, run.stderr)
                        self.assertEqual(run.stderr.splitlines(), markers)
                        self.assertEqual(json.loads(run.stdout)["rows"], 100)
                        self.assertTrue(saved.is_file())

    def test_streamed_api_matches_cjson(self):
        binary = BENCH.parents[1] / "src/backend-c/build/host/bench-rule-types"
        if not binary.is_file():
            self.skipTest("build bench_rule_types first")
        with tempfile.TemporaryDirectory() as work:
            source, cases = (Path(work) / name for name in ("in", "cases"))
            for owner in ("group", "subscription"):
                for size in (255, 256, 5000):
                    with self.subTest(owner=owner, size=size):
                        counts = fixture.quantities("no-namespace" if size == 5000 else "domain", size)
                        cases.write_text(capture(fixture.cases, counts, 0))
                        source.write_text(capture(fixture.config, owner, counts, 0))
                        samples = []
                        for mode in ("buffer", "stream"):
                            env = dict(os.environ, BENCH_RESPONSE=mode)
                            out = json.loads(subprocess.check_output([binary, source, cases], env=env))
                            self.assertEqual(out["rows"], size)
                            self.assertGreater(out["response_bytes"], 0)
                            samples.append((out["response_bytes"], out["response_crc32"]))
                        self.assertEqual(*samples)

    def test_in_memory_groups_match_the_full_file(self):
        binary = BENCH.parents[1] / "src/backend-c/build/host/bench-rule-types"
        if not binary.is_file():
            self.skipTest("build bench_rule_types first")
        with tempfile.TemporaryDirectory() as work:
            source, cases, saved = (Path(work) / name for name in ("in", "cases", "out"))
            env = dict(os.environ, BENCH_RESPONSE="1")
            env.pop("BENCH_GROUP_ROWS", None)
            for shape in (*fixture.TYPES, *fixture.MIXTURES):
                with self.subTest(shape=shape):
                    counts = fixture.quantities(shape, 1000)
                    cases.write_text(capture(fixture.cases, counts, 0))
                    source.write_text(capture(fixture.config, "group", counts, 0))
                    command = [binary, source, cases, saved]
                    reference = json.loads(subprocess.check_output(command, env=env))
                    yaml = saved.read_bytes()
                    seed = fixture.quantities(shape, 100)
                    source.write_text(capture(fixture.config, "group", seed, 0))
                    result = json.loads(subprocess.check_output(command, env=dict(env, BENCH_GROUP_ROWS="1000")))
                    self.assertEqual(yaml, saved.read_bytes())
                    for key in ("rows", "hits", "misses", "response_bytes", "response_crc32"):
                        self.assertEqual(result[key], reference[key])
                    self.assertGreater(result["response_bytes"], 0)



if __name__ == "__main__":
    unittest.main()
