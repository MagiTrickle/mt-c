#!/usr/bin/env python3
"""Standalone format and CLI tests for compile_namespace.py."""

import binascii
import gzip
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import compile_namespace as compiler
else:
    import compile_namespace as compiler


class CompileNamespaceTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.source = self.directory / "input.txt"
        self.output = self.directory / "output.mtn"

    def cli(self):
        return subprocess.run(
            [sys.executable, compiler.__file__, self.source, self.output],
            text=True, capture_output=True,
        )

    def check_index(self, domains):
        raw = self.output.read_bytes()
        self.assertEqual(raw[:8], b"MTNSIDX1")
        count, size, crc = struct.unpack("<III", raw[8:20])
        payload = raw[20:]
        self.assertEqual(size, len(payload))
        self.assertEqual(crc, binascii.crc32(payload))
        expected = sorted({domain.lower()[::-1] for domain in domains})
        self.assertEqual(count, len(expected))
        previous = b""
        pos = 0
        for i, key in enumerate(expected):
            prefix, tail = payload[pos:pos + 2]
            pos += 2
            if i % 16 == 0:
                self.assertEqual(prefix, 0)
            self.assertLessEqual(prefix, len(previous))
            self.assertGreater(tail, 0)
            previous = previous[:prefix] + payload[pos:pos + tail]
            self.assertEqual(previous, key)
            pos += tail
        self.assertEqual(pos, len(payload))

    def read_compact(self, path=None, *, exact=False):
        raw = gzip.decompress((path or self.output).read_bytes())
        magic, count, size, crc = struct.unpack_from("<8sIII", raw)
        self.assertEqual(magic, b"MTDNIDX2" if exact else b"MTNSIDX2")
        body = raw[20:]
        self.assertEqual(len(body), size)
        self.assertEqual(binascii.crc32(body), crc)
        pages, links, names = [], [], []
        pos = 0
        while len(names) < count:
            length = body[pos]
            stem = body[pos + 1:pos + 1 + length]
            pos += 1 + length
            link, = struct.unpack_from("<I", body, pos)
            links.append(link)
            pos += 4
            if link:
                tails = pages[link - 1]
            else:
                n = min(count - len(names), 512)
                runs = (n + 15) // 16
                offsets = struct.unpack_from(f"<{runs}I", body, pos)
                pos += 4 * runs
                start = pos
                tails = []
                for i in range(n):
                    prefix, size = body[pos:pos + 2]
                    if not i % 16:
                        self.assertEqual(prefix, 0)
                        self.assertEqual(pos - start, offsets[i // 16])
                    pos += 2
                    tails.append((tails[-1][:prefix] if prefix else b"") + body[pos:pos + size])
                    pos += size
            pages.append(tails)
            names.extend((stem + t)[::-1] for t in tails)
        self.assertEqual(count, len(names))
        self.assertEqual(pos, len(body))
        return names, links

    def test_exact_keeps_case_and_distinct_children(self):
        names = [b"a.test", b"A.Test", b"x.a.test", b"a.test", b"X.a.test"]
        ordered = sorted(set(names), key=lambda n: n[::-1])
        self.source.write_bytes(b"\n".join(names))
        with self.assertRaises(ValueError):
            compiler.compile_index(self.source, self.output, exact=True)
        self.assertFalse(self.output.exists())
        subprocess.run([sys.executable, compiler.__file__, "--compact", "--exact",
                        self.source, self.output], capture_output=True, check=True)
        self.assertEqual(self.read_compact(exact=True)[0], ordered)
        self.source.write_bytes(b"\n".join(ordered))
        compiler.compile_index(self.source, self.output, compact=True, exact=True, presorted=True)
        self.assertEqual(self.read_compact(exact=True)[0], ordered)
        compiler.compile_index(self.source, self.output, compact=True)
        self.assertEqual(self.read_compact()[0], [b"a.test"])

    def test_exact_parts_keep_their_own_boundaries(self):
        names = [f"h{i:04d}.TEST".encode() for i in range(1025)] + [b"TEST", b"test"]
        self.source.write_bytes(b"\n".join(names))
        compiler.compile_parts(self.source, self.output, parts=4, exact=True)
        actual = []
        for path in sorted(self.output.glob("part*.mtn")):
            actual.extend(self.read_compact(path, exact=True)[0])
        self.assertEqual(actual, sorted(names, key=lambda n: n[::-1]))
        followup = self.directory / "followup"
        with self.assertRaises(OSError):
            compiler.compile_parts(self.source, followup, previous=self.output)
        self.assertFalse(followup.exists())
        result = compiler.compile_parts(self.source, followup, previous=self.output, exact=True)
        self.assertEqual(len(result), 4)
        self.assertFalse(any(row[-1] for row in result))

    def test_parts_are_stable_across_inserts_and_deletes(self):
        names = [f"h{i:04d}.test".encode() for i in range(4097)]
        ordered = sorted(names, key=lambda n: n[::-1])
        self.source.write_bytes(b"\n".join(names + [b"H0000.test", b"WWW.h0000.test"]))
        result = compiler.compile_parts(self.source, self.output, parts=8)
        self.assertEqual(len(result), 8)
        self.assertTrue(all(row[4] for row in result))
        combined = []
        for name, count, disk, resident, _ in result:
            path = self.output / name
            domains, _ = self.read_compact(path)
            self.assertEqual(count, len(domains))
            self.assertEqual(disk, path.stat().st_size)
            self.assertEqual(resident, len(gzip.decompress(path.read_bytes())) - 20
                             + 4 * ((count + 511) // 512))
            combined.extend(domains)
        self.assertEqual(combined, ordered)

        updated = self.directory / "updated"
        # Delete a boundary key and insert a name before the first key.
        del ordered[512]
        ordered.insert(0, b"000.test")
        self.source.write_bytes(b"\n".join(ordered))
        result = compiler.compile_parts(self.source, updated, previous=self.output, presorted=True)
        self.assertEqual([r[0] for r in result if r[4]], ["part01.mtn", "part02.mtn"])
        self.assertEqual((updated / "bounds.txt").read_bytes(), (self.output / "bounds.txt").read_bytes())
        self.assertEqual([n for r in result for n in self.read_compact(updated / r[0])[0]], ordered)
        again = compiler.compile_parts(self.source, self.directory / "again", previous=updated)
        self.assertFalse(any(row[4] for row in again))

    def test_parts_remove_covered_children_across_a_cut(self):
        self.source.write_bytes(b"a.net\nfoo.test\nx.foo.test\nz.test\n")
        compiler.compile_parts(self.source, self.output, parts=2)
        self.assertEqual((self.output / "bounds.txt").read_bytes(), b"foo.test\n")
        self.source.write_bytes(b"a.net\nfoo.test\nx.foo.test\nz.test\ntest\n")
        with self.assertRaisesRegex(ValueError, "empty part"):
            compiler.compile_parts(self.source, self.directory / "updated", previous=self.output)
        self.assertFalse((self.directory / "updated").exists())
        self.assertEqual(self.read_compact(self.output / "part02.mtn")[0], [b"foo.test", b"z.test"])

    def test_invalid_parts_do_not_publish_partial_results(self):
        self.source.write_bytes(b"b\na\nc\nd\n")
        for parts in (0, 1, 5, compiler.MAX_PARTS + 1):
            with self.assertRaises(ValueError):
                compiler.compile_parts(self.source, self.output, parts=parts)
        with self.assertRaisesRegex(ValueError, "reversed domain order"):
            compiler.compile_parts(self.source, self.output, parts=2, presorted=True)
        with patch.object(compiler, "MAX_PAYLOAD", 1), self.assertRaises(ValueError):
            compiler.compile_parts(self.source, self.output, parts=2)
        self.assertEqual(set(self.directory.iterdir()), {self.source})
        self.output.mkdir()
        with self.assertRaisesRegex(ValueError, "new output directory"):
            compiler.compile_parts(self.source, self.output, parts=2)
        new = self.directory / "new"
        for contents in (b"", b"c\nb\n", b"a\na\n", b"not valid\n"):
            (self.output / "bounds.txt").write_bytes(contents)
            with self.assertRaises(ValueError):
                compiler.compile_parts(self.source, new, previous=self.output)
            self.assertFalse(new.exists())

    def test_compact_only_removes_covered_dot_boundaries(self):
        names = [b"a", b"a", b"x.a", b"x.y.a", b"-a", b"b.-a", b"_a", b"aa",
                 b"example.com", b"EXAMPLE.COM", b"x.Example.com", b"badexample.com"]
        self.source.write_bytes(b"\n".join(names))
        compiler.compile_index(self.source, self.output, compact=True)
        self.assertEqual(self.read_compact()[0], sorted(
            [b"a", b"-a", b"_a", b"aa", b"example.com", b"badexample.com"], key=lambda s: s[::-1]
        ))

    def test_compact_presorted_references_and_partial_page(self):
        names = [f"h{i:03d}.{zone}".encode() for zone in "abc" for i in range(512)]
        names.append(b"x.d")
        ordered = sorted(names, key=lambda s: s[::-1])
        self.source.write_bytes(b"\n".join(reversed(names)))
        compiler.compile_index(self.source, self.output, compact=True)
        self.assertEqual(self.read_compact(), (ordered, [0, 1, 1, 0]))
        expected = self.output.read_bytes()
        with self.assertRaisesRegex(ValueError, "reversed domain order"):
            compiler.compile_index(self.source, self.output, compact=True, presorted=True)
        self.assertEqual(self.output.read_bytes(), expected)
        self.source.write_bytes(b"\n".join(v for name in ordered for v in (name, name.upper())))
        compiler.compile_index(self.source, self.output, compact=True, presorted=True)
        self.assertEqual(self.output.read_bytes(), expected)
        with patch.object(compiler, "DICT_LIMIT", 0):
            compiler.compile_index(self.source, self.output, compact=True)
        self.assertEqual(self.read_compact(), (ordered, [0, 0, 0, 0]))

    def test_compact_limits_and_output_preserved(self):
        self.output.write_bytes(b"old")
        self.source.write_bytes(b"a\nb\n")
        for limit in ("MAX_COMPACT_KEYS", "MAX_PAYLOAD"):
            with patch.object(compiler, limit, 1), self.assertRaises(ValueError):
                compiler.compile_index(self.source, self.output, compact=True)
            self.assertEqual(self.output.read_bytes(), b"old")
        self.source.write_bytes(b"# nothing\n")
        with self.assertRaisesRegex(ValueError, "no domains"):
            compiler.compile_index(self.source, self.output, compact=True)
        self.assertEqual(set(self.directory.iterdir()), {self.source, self.output})

    def test_cli_format_comments_case_and_no_final_newline(self):
        data = b" \t# ignore me\r\n\r\nABC.test \r\n  TEST\nabc.Test\nZ.Test"
        self.source.write_bytes(data)
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.source.read_bytes(), data)
        self.check_index([b"test", b"abc.test", b"z.test"])
        self.assertEqual(self.output.read_bytes()[20:], b"\0\x04tset\x04\x04.cba\x05\x01z")

    def test_multilevel_merge_dedup_and_restart_every_16(self):
        names = [f"n{i}.test".encode() for i in range(65)]
        self.source.write_bytes(b"\n".join(names + [x.upper() for x in reversed(names)]))
        with patch.object(compiler, "CHUNK_SIZE", 3), patch.object(compiler, "FAN_IN", 2):
            compiler.compile_index(self.source, self.output)
        self.check_index(names)
        merged = self.output.read_bytes()
        self.source.write_bytes(b"\n".join(reversed(names)))
        compiler.compile_index(self.source, self.output)
        self.assertEqual(self.output.read_bytes(), merged)

    def test_valid_bounds_and_very_long_whitespace(self):
        longest = b".".join([b"x" * 63] * 3 + [b"y" * 61])
        names = [b"a", b"_dns.-A-0_", longest, b"z" + longest[1:]]
        self.source.write_bytes(
            b"\t#" + b"!" * 9000 + b"\n" + b" " * 4095 + b"\n".join(names) + b" " * 9000
        )
        compiler.compile_index(self.source, self.output)
        self.check_index(names)

    def test_invalid_line_reports_number_and_keeps_previous_index(self):
        invalid = [b".bad", b"bad.", b"x..y", b"x y", b"*.test", b"x\x00y", b"\xff",
                   b"x" * 64, b".".join([b"x" * 63] * 3 + [b"y" * 62]),
                   b"a" + b" " * 4095 + b"b"]
        self.output.write_bytes(b"previous")
        for line in invalid:
            with self.subTest(line=line[:64]):
                self.source.write_bytes(b"# header\nvalid.test\n" + line + b"\n")
                with self.assertRaisesRegex(ValueError, "line 3"):
                    compiler.compile_index(self.source, self.output)
                self.assertEqual(self.output.read_bytes(), b"previous")
        result = self.cli()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("line 3", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_limits_apply_after_dedup_and_failure_is_atomic(self):
        self.source.write_bytes(b"x\nX\nx\n")
        with patch.object(compiler, "MAX_KEYS", 1), patch.object(compiler, "MAX_PAYLOAD", 3):
            compiler.compile_index(self.source, self.output)
        self.check_index([b"x"])
        saved = self.output.read_bytes()
        self.source.write_bytes(b"x\ny\n")
        for limit, value, message in [("MAX_KEYS", 1, "unique domains"), ("MAX_PAYLOAD", 5, "payload")]:
            with patch.object(compiler, limit, value), self.assertRaisesRegex(ValueError, message):
                compiler.compile_index(self.source, self.output)
            self.assertEqual(self.output.read_bytes(), saved)
            self.assertEqual(set(self.directory.iterdir()), {self.source, self.output})

    def test_empty_input(self):
        self.source.write_bytes(b"\t\n  # comment\r\n")
        with self.assertRaisesRegex(ValueError, "no domains"):
            compiler.compile_index(self.source, self.output)
        self.assertFalse(self.output.exists())

    def test_reject_same_source_and_output(self):
        self.source.write_bytes(b"only.example")
        os.link(self.source, self.output)
        for destination in (self.source, self.output):
            with self.assertRaisesRegex(ValueError, "different files"):
                compiler.compile_index(self.source, destination)
            self.assertEqual(self.source.read_bytes(), b"only.example")


if __name__ == "__main__":
    unittest.main()
