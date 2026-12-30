#!/usr/bin/env python3
"""Exercise the installed CLI contract and corrupt compact inputs."""

import gzip
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest


BINARY = Path(__file__).resolve().parents[3] / "src/backend-c/build/host/magitrickled-c"
MAGIC = b"\x89MTCFG1\n"
HEADER = (b"configVersion: 0.8.8\ngroups:\n- id: '12345678'\n  rules: []\n"
          b"subscriptions:\n- id: 'abcdef00'\n  overrides: []\n  rules: []\n")
GROUP = b"G\x12\x34\x56\x78" + struct.pack("<I", 1)
SUB = b"S\xab\xcd\xef\x00" + struct.pack("<I", 1)
DOMAIN = b"\xaa\xbb\xcc\xdd\x81MiXeD.example\x00"
SOURCE = b"\x99\xaa\xbb\xcc\x81DOMAIN,feed.example\x00"


def body(header=HEADER, group=GROUP + DOMAIN, sub=SUB + SOURCE):
    return struct.pack("<I", len(header)) + header + group + sub


def store(raw):
    return MAGIC + gzip.compress(raw, compresslevel=1, mtime=0)


@unittest.skipUnless(BINARY.is_file(), "build magitrickled-c first")
class RuleStoreTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.input = self.root / "in"
        self.output = self.root / "out"

    def convert(self, src, dest, mode, success=True):
        proc = subprocess.run([BINARY, "--convert-config", mode, src, dest],
                              capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0 if success else 1, proc.stderr)
        self.assertEqual(proc.stdout, b"")
        if success:
            self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
        self.assertFalse(list(self.root.glob("*.tmp.*")))

    def test_missing_profile_cannot_be_confused_with_a_missing_file(self):
        marker = self.root / "config.yaml"
        data = self.root / "config.mtc"
        marker.write_bytes(b"@config.mtc\n")
        for field in (b"groups:", b"subscriptions:"):
            header = HEADER.replace(field + b"\n- id:", field + b"\n- profile: missing\n  id:")
            encoded = store(body(header))
            data.write_bytes(encoded)
            for path in (marker, data):
                check = subprocess.run([BINARY, "--check-config", path], capture_output=True, timeout=10)
                self.assertEqual(check.returncode, 1)
                self.assertIn(b"invalid argument", check.stderr)
                self.assertEqual(check.stdout, b"")
                self.convert(path, self.output, "yaml", success=False)
                self.assertFalse(self.output.exists())
            self.assertEqual(data.read_bytes(), encoded)
            self.assertEqual(marker.read_bytes(), b"@config.mtc\n")

    def test_explicit_sibling_check_and_export(self):
        marker = self.root / "config.yaml"
        data = self.root / "config.mtc"
        ref = b"@config.mtc\n"
        saved = store(body())

        def check(success):
            result = subprocess.run([BINARY, "--check-config", "config.yaml"], cwd=self.root,
                                    timeout=10, capture_output=True)
            self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
            return result.stdout

        marker.write_bytes(ref)
        check(False)
        data.write_bytes(saved)
        self.assertIn(b"groups=1 rules=1 subscriptions=1 cached_rules=1", check(True))
        self.convert(marker, marker, "yaml", success=False)
        self.convert(marker, data, "yaml", success=False)
        self.convert(marker, self.output, "yaml")
        self.assertIn(b"MiXeD.example", self.output.read_bytes())
        self.assertEqual(marker.read_bytes(), ref)
        self.assertEqual(data.read_bytes(), saved)
        data.write_bytes(saved[:-1])
        check(False)
        self.convert(marker, self.input, "yaml", success=False)
        self.assertFalse(self.input.exists())
        # A stale or damaged sibling cannot affect a standalone configuration.
        self.output.replace(marker)
        self.assertIn(b"groups=1 rules=1 subscriptions=1 cached_rules=1", check(True))
        self.assertEqual(data.read_bytes(), saved[:-1])

    def test_independently_encoded_record_and_conversion(self):
        self.input.write_bytes(store(body()))
        self.convert(self.input, self.output, "yaml")
        data = self.output.read_bytes()
        for marker in (b"MiXeD.example", b"DOMAIN,feed.example", b"aabbccdd", b"99aabbcc"):
            self.assertIn(marker, data)
        previous = self.output
        for name, mode in (("packed", "compact"), ("compressed", "gzip"),
                           ("packed2", "compact"), ("restored", "yaml")):
            current = self.root / name
            self.convert(previous, current, mode)
            if mode == "compact":
                blob = current.read_bytes()
                self.assertTrue(blob.startswith(MAGIC))
                raw = gzip.decompress(blob[len(MAGIC):])
                length = struct.unpack_from("<I", raw)[0]
                self.assertEqual(raw[4 + length:], GROUP + DOMAIN + SUB + SOURCE)
            if mode == "gzip":
                self.assertEqual(gzip.decompress(current.read_bytes()), data)
            previous = current
        self.assertEqual(previous.read_bytes(), data)

    def test_never_replaces_input_or_existing_output(self):
        original = store(body())
        self.input.write_bytes(original)
        self.convert(self.input, self.input, "yaml", False)
        self.assertEqual(self.input.read_bytes(), original)
        self.output.write_bytes(b"keep")
        self.convert(self.input, self.output, "gzip", False)
        self.assertEqual(self.output.read_bytes(), b"keep")
        self.output.unlink()
        self.output.symlink_to(self.input)
        self.convert(self.input, self.output, "yaml", False)
        self.assertTrue(self.output.is_symlink())
        self.assertEqual(self.input.read_bytes(), original)

    def test_rejects_ambiguous_subscription_tables_on_read_and_write(self):
        duplicate = HEADER + HEADER.split(b"subscriptions:\n")[1]
        for source, mode in ((duplicate, "compact"),
                             (store(body(header=duplicate, sub=(SUB + SOURCE) * 2)), "yaml")):
            self.input.write_bytes(source)
            self.convert(self.input, self.output, mode, False)
            self.assertFalse(self.output.exists())
            self.assertEqual(self.input.read_bytes(), source)

    def test_non_keenetic_converter_never_drops_policy(self):
        # build/host is the generic target in this job.
        config = HEADER + b"app: {keeneticPolicy: {enabled: true, policyId: Policy0, mode: exclude}}\n"
        for source in (config, gzip.compress(config), store(body(header=config))):
            self.input.write_bytes(source)
            self.convert(self.input, self.output, "compact", False)
            self.assertFalse(self.output.exists())

    def test_offline_commands_consume_one_complete_yaml_document(self):
        valid = (b"configVersion: 0.8.8\ngroups:\n"
                 b"- {id: abcdef01, rules: &rows [{id: '12345678', rule: kept.test}]}\n"
                 b"- {id: abcdef02, rules: *rows}\n...\n# trailing comment\n")
        for text in (valid, valid + b"---\n{}\n", HEADER + b"---\ngroups: [\n",
                     valid.replace(b"rules: *rows", b"rules: [], rules: *rows"),
                     HEADER.replace(b"overrides: []", b"overrides: []\n  overrides: []"),
                     HEADER + b"app: {unknownSetting: true}\n"):
            for data in (text, gzip.compress(text)):
                with self.subTest(text=text, gzip=data != text):
                    self.input.write_bytes(data)
                    check = subprocess.run([BINARY, "--check-config", self.input],
                                           capture_output=True, timeout=10)
                    self.assertEqual(check.returncode, 0 if text == valid else 1, check.stderr)
                    self.convert(self.input, self.output, "yaml", text == valid)
                    if text == valid:
                        self.assertIn(b"groups=2 rules=2", check.stdout)
                        self.assertEqual(self.output.read_bytes().count(b"kept.test"), 2)
                        self.output.unlink()
                    self.assertFalse(self.output.exists())
                    self.assertEqual(self.input.read_bytes(), data)

    def test_differential_fixtures_match_the_existing_normalized_exports(self):
        differential = BINARY.parents[2] / "tests/differential"
        configtool = BINARY.with_name("mt-configtool")
        fixtures = sorted((differential / "fixtures").glob("*.yaml"))
        self.assertTrue(fixtures)
        for fixture in fixtures:
            with self.subTest(name=fixture.name):
                golden = differential / "golden/config-fixtures" / (fixture.stem + ".golden.yaml")
                expected = golden.read_bytes()
                # A runtime load ignores unknown fields. During conversion
                # a foreign app section must never silently disappear.
                invalid = expected.strip() == b"ERROR"
                unknown = fixture.name == "06-unknown-fields.yaml"
                if invalid or unknown:
                    self.convert(fixture, self.output, "compact", False)
                    self.assertFalse(self.output.exists())
                    if invalid:
                        continue
                self.convert(golden if unknown else fixture, self.output, "compact")
                actual = subprocess.check_output([configtool, "resave", self.output, "0.99.0"],
                                                 timeout=30)
                self.assertEqual(actual, expected)
                self.output.unlink()

    def test_exact_metadata_and_field_boundaries(self):
        limit = 8 * 1024 * 1024
        header = HEADER + b"#" + b" " * (limit - len(HEADER) - 1)
        text = b"z" * (1024 * 1024 - 1)
        self.input.write_bytes(store(body(header=header, group=GROUP + DOMAIN[:5] + text + b"\0")))
        self.convert(self.input, self.output, "yaml")
        self.assertIn(text, self.output.read_bytes())

    def test_invalid_input_never_produces_output(self):
        good = store(body())
        invalid = {
            "missing": None,
            "short magic": MAGIC[:-1],
            "future version": MAGIC.replace(b"1", b"2") + good[len(MAGIC):],
            "empty": MAGIC,
            "uncompressed": MAGIC + body(),
            "bad crc": good[:-8] + bytes([good[-8] ^ 1]) + good[-7:],
            "truncated gzip": good[:-1],
            "trailing bytes": good + b"extra",
            "second gzip": good + gzip.compress(b""),
            "extra decoded data": store(body() + b"\x00"),
            "extra decoded block": store(body() + b"x" * 8192),
            "empty metadata": store(body(b"")),
            "metadata too big": store(struct.pack("<I", 8 * 1024 * 1024 + 1)),
            "short metadata": store(struct.pack("<I", 300) + HEADER),
            "missing panels": store(body(b"configVersion: 0.8.8\n", b"", b"")),
            "inline rules": store(body(HEADER.replace(b"[]", b"[{rule: x}]", 1))),
            "second document": store(body(HEADER + b"---\n{}\n")),
            "duplicate groups": store(body(HEADER + b"groups: []\n")),
            "alias": store(body(HEADER + b"a: &a x\nb: *a\n")),
            "wrong owner": store(body(group=b"G\x00" + GROUP[2:] + DOMAIN)),
            "wrong order": store(body(group=SUB + SOURCE, sub=GROUP + DOMAIN)),
            "unknown type code": store(body(group=GROUP + DOMAIN[:4] + b"\xbf" + DOMAIN[5:])),
            "name in feed": store(body(sub=SUB + SOURCE[:4] + b"\xc1name\x00" + SOURCE[5:])),
            "excessive count": store(body(group=GROUP[:5] + struct.pack("<I", 2_000_001))),
            "cumulative count": store(body(sub=SUB[:5] + struct.pack("<I", 2_000_000))),
            "duplicate rule ID": store(body(group=GROUP[:5] + struct.pack("<I", 2) + DOMAIN * 2)),
            "long string": store(body(group=GROUP + DOMAIN[:5] + b"a" * (1024 * 1024) + b"\0")),
            "short row": store(body(sub=SUB + SOURCE[:4])),
            "missing terminator": store(body()[:-1]),
            "unicode surrogate": store(body(group=GROUP + DOMAIN[:5] + b"\xed\xa0\x80\0")),
            "overlong encoding": store(body(group=GROUP + DOMAIN[:5] + b"\xc0\x80\0")),
            "unicode range": store(body(group=GROUP + DOMAIN[:5] + b"\xf4\x90\x80\x80\0")),
            "truncated unicode": store(body(group=GROUP + DOMAIN[:5] + b"\xf0\x90\0")),
        }
        for name, blob in invalid.items():
            with self.subTest(name):
                if blob is not None:
                    self.input.write_bytes(blob)
                self.convert(self.input, self.output, "yaml", False)
                self.assertFalse(self.output.exists())

    def test_incomplete_cli_does_not_start_daemon(self):
        for args in [[], ["compact"], ["yaml", self.input], ["unknown", self.input, self.output]]:
            result = subprocess.run([BINARY, "--convert-config", *args], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"Usage", result.stderr)
        self.assertFalse(self.output.exists())

    def test_check_only_reports_decoded_counts_and_never_writes(self):
        def check(*args):
            return subprocess.run([BINARY, "--check-config", *args], capture_output=True, timeout=10)

        self.assertEqual(check().returncode, 2)
        self.assertEqual(check(self.input).returncode, 1)
        self.assertEqual(check(self.input, self.output).returncode, 2)
        self.input.symlink_to(self.output)
        self.assertEqual(check(self.input).returncode, 1)
        self.input.unlink()
        for data in (store(body()), HEADER, gzip.compress(HEADER)):
            self.input.write_bytes(data)
            proc = check(self.input)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            count = int(data.startswith(MAGIC))
            self.assertEqual(proc.stdout,
                             f"OK groups=1 rules={count} subscriptions=1 cached_rules={count}\n".encode())
            self.assertEqual(self.input.read_bytes(), data)
        self.input.write_bytes(store(body())[:-1])
        invalid = check(self.input)
        self.assertEqual(invalid.returncode, 1)
        self.assertEqual(invalid.stdout, b"")
        self.assertEqual(list(self.root.iterdir()), [self.input])

    def test_invalid_offline_invocations_never_fall_back_to_startup(self):
        for args in (("--check-conf", self.input), ("--config",), ("--config", ""),
                     ("--config", "--check-config"), ("--config", self.input, "--check-config"),
                     ("--convert-config", "compact", self.input), ("--version", self.input)):
            with self.subTest(args=args):
                proc = subprocess.run([BINARY, *args], capture_output=True, timeout=10)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertEqual(proc.stdout, b"")
                self.assertIn(b"Usage:", proc.stderr)
        proc = subprocess.run([BINARY, "--help"], capture_output=True, check=True, timeout=10)
        for arg in (b"--config", b"--check-config", b"--convert-config", b"--version"):
            self.assertIn(arg, proc.stdout)
        self.assertFalse(list(self.root.iterdir()))


if __name__ == "__main__":
    unittest.main()
