#!/usr/bin/env python3
"""Offline tests for the CIDR subscription compiler."""

import io
from ipaddress import collapse_addresses, ip_network, IPv4Network, IPv6Network
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import compile_cidr as compiler
else:
    import compile_cidr as compiler


class CompileCIDRTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.output = Path(work.name) / "feed.list"

    def compile(self, data):
        count, rows = compiler.compile_feed(io.BytesIO(data), self.output)
        result = self.output.read_bytes()
        self.output.unlink()
        self.assertEqual(sum(rows.values()), result.count(b"\n"))
        return count, result

    def test_raw_and_typed_are_equivalent_and_preserve_host_keys(self):
        raw = (b"\xef\xbb\xbf # comment\r\n; comment\n // comment\n\n 192.0.2.128/25\r\n"
               b"192.0.2.7\n192.0.2.7/32\n192.0.2.0/25\n192.0.2.128/26\n"
               b"::/127\n::2/127\n::2\n::3/128")
        _, result = self.compile(raw)
        self.assertEqual(b"IP-CIDR,192.0.2.0/24\nIP-CIDR,192.0.2.7/32\n"
                         b"IP-CIDR6,::/126\nIP-CIDR6,::2/128\nIP-CIDR6,::3/128\n", result)
        typed = result.replace(b"IP-CIDR6,", b"ip6-cidr, ")
        self.assertEqual((5, result), self.compile(typed))
        self.assertEqual((5, result), self.compile(result))

    def test_zero_masks_and_last_address(self):
        _, result = self.compile(b"0.0.0.0/0\n255.255.255.255\n::/1\n8000::/1\n"
                                 b"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n")
        self.assertEqual(b"IP-CIDR,0.0.0.0/1\nIP-CIDR,128.0.0.0/1\nIP-CIDR,255.255.255.255/32\n"
                         b"IP-CIDR6,::/1\nIP-CIDR6,8000::/1\n"
                         b"IP-CIDR6,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128\n", result)

    def test_random_coverage_holes_and_permutations(self):
        rng = random.Random(20261229)
        for _ in range(12):
            rows = []
            expected = set()
            for cls, bits in ((IPv4Network, 32), (IPv6Network, 128)):
                networks = []
                for _ in range(70):
                    addr = rng.randrange(4096)
                    net = cls((addr, bits - rng.randrange(6)), strict=False)
                    rows.append(str(net))
                    if net.prefixlen == bits:
                        expected.add(net)
                    else:
                        networks.append(net)
                expected.update(collapse_addresses(networks))
            def encode():
                return self.compile("\n".join(rows).encode("ascii"))[1]
            result = encode()
            rng.shuffle(rows)
            self.assertEqual(result, encode())
            got = [ip_network(line.split(",")[1]) for line in result.decode("ascii").splitlines()]
            self.assertEqual(expected, set(got))
            self.assertEqual(len(expected), len(got))

    def test_invalid_line_never_publishes_partial_content(self):
        invalid = (b"invalid", b"192.0.2.1/24", b"192.168.01.0/24", b"::1%eth0", b"::/129",
                   b"192.0.2.0/255.255.255.0", b"192.0.2.0/24,policy", b"DOMAIN,example.org",
                   b"IP-CIDR6,192.0.2.1", b"IP-CIDR,::", b"IP-CIDR,10.0.0.0/8,no-resolve",
                   b"IP-CIDR6,::1,src", b"IP-CIDR,1.2.3.4,route", b"\0", b"\xff", b"#" * 4097)
        for line in invalid:
            start = b"IP-CIDR,192.0.2.0/24\n" if b"," in line else b"::/64\n"
            with self.subTest(line=line[:50]), self.assertRaisesRegex(ValueError, "line 2"):
                self.compile(start + line)
        for data in (b"", b"# comment\n", b"::1\nIP-CIDR6,::1", b"IP-CIDR6,::1\n::1",
                     b"\xef\xbb\xbf" + b" " * 4095 + b"::1\n"):
            with self.assertRaises(ValueError):
                self.compile(data)
        self.assertEqual([], list(self.output.parent.iterdir()))

    def test_limits_apply_after_compression_and_zero_split(self):
        with patch.object(compiler, "MAX_ELEMS", 2), patch.object(compiler, "MAX_RULES", 3):
            self.assertEqual((4, b"IP-CIDR,0.0.0.0/1\nIP-CIDR,128.0.0.0/1\nIP-CIDR6,::/126\n"),
                             self.compile(b"0.0.0.0/0\n10.0.0.0/8\n::/127\n::2/127\n"))
            with self.assertRaisesRegex(ValueError, "IPv6"):
                self.compile(b"::/0\n::1\n")
            with self.assertRaisesRegex(ValueError, "subscription"):
                self.compile(b"0.0.0.0/0\n::/0\n")
        self.assertFalse(self.output.exists())

    def test_cli_stdin_and_no_clobber(self):
        cmd = [sys.executable, "-B", compiler.__file__, "-", self.output]
        first = subprocess.run(cmd, input=b"10.0.0.0/8", capture_output=True)
        self.assertEqual(0, first.returncode, first.stderr)
        second = subprocess.run(cmd, input=b"::/1", capture_output=True)
        self.assertNotEqual(0, second.returncode)
        self.assertEqual(b"IP-CIDR,10.0.0.0/8\n", self.output.read_bytes())

    def test_existing_source_and_dangling_symlink(self):
        source = self.output.parent / "original"
        source.write_bytes(b"::1")
        with self.assertRaises(FileExistsError), source.open("rb") as src:
            compiler.compile_feed(src, source)
        self.assertEqual(b"::1", source.read_bytes())
        try:
            self.output.symlink_to(self.output.parent / "absent")
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(FileExistsError):
            self.compile(b"::/64")
        self.assertTrue(self.output.is_symlink())
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
