#!/usr/bin/env python3
"""Check that the size experiment counts actual compiler bytes."""

import gzip
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zlib


SCRIPT = Path(__file__).resolve().parents[1] / "namespace-storage.py"
SPEC = importlib.util.spec_from_file_location("namespace_storage", SCRIPT)
storage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(storage)
compiler = storage.compiler


class NamespaceStorageTest(unittest.TestCase):
    @patch.object(storage, "ZONES", 37)
    def test_sizes_and_order(self):
        for scatter in (False, True):
            with self.subTest(scatter=scatter), tempfile.TemporaryDirectory() as work:
                source = Path(work) / "in.txt"
                dest = Path(work) / "list.mtn"
                # Include a partial page and multiple names under each zone.
                count = 1025
                keys = list(storage.generated_keys(count, scatter))
                self.assertEqual(len(keys), count)
                self.assertEqual(keys, sorted(set(keys)))
                names = b"".join(k[:-1][::-1] + b"\n" for k in keys)
                self.assertEqual(keys, list(compiler.presorted_keys(io.BytesIO(names))))
                source.write_bytes(names)
                compiler.compile_index(source, dest, compact=True, presorted=True)
                payload = gzip.decompress(dest.read_bytes())[compiler.HEADER.size:]
                stats = storage.measure(count, scatter)
                self.assertEqual(stats["payload_bytes"], len(payload))
                self.assertEqual(stats["deflate_body_bytes"], len(zlib.compress(payload, 6)) - 6)
                self.assertEqual(stats["index_bytes"], len(payload) + 4 * ((count + 511) // 512))
                self.assertIsNone(stats["first_over_limit"])

    @patch.object(storage, "ZONES", 37)
    def test_report_capacity_without_raising_compiler_limit(self):
        with patch.object(compiler, "MAX_PAYLOAD", 1):
            stats = storage.measure(513, False)
            self.assertEqual(stats["count"], 513)
            self.assertEqual(stats["first_over_limit"], 512)
            self.assertEqual(compiler.MAX_PAYLOAD, 1)


if __name__ == "__main__":
    unittest.main()
