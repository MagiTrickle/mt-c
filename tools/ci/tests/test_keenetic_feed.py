#!/usr/bin/env python3
"""Offline checks for the runner-local Keenetic dependency feed."""

import http.client
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import keenetic_feed as feed


class GuestFeedTest(unittest.TestCase):
    def setUp(self):
        self.port = self.enterContext(feed.serve_feed())
        self.factory = self.enterContext(patch.object(feed, "build_opener"))
        self.open = self.factory.return_value.open

    def get(self, path, method="GET"):
        client = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            client.request(method, path)
            result = client.getresponse()
            return result.status, result.read()
        finally:
            client.close()

    def test_unchanged_indexes_and_binary_packages(self):
        for path in ("/mipselsf-k3.4/Packages.gz", "/aarch64-k3.10/keenetic/Packages.gz",
                     "/aarch64-k3.10/libcurl_8.23.0-1_aarch64-3.10.ipk",
                     "/mipselsf-k3.4/keenetic/pkg_1+git~abc_mipsel-3.4_kn.ipk"):
            with self.subTest(path=path):
                response = io.BytesIO(b"\x1f\x8b\x00fixture")
                response.status = 200
                self.open.return_value = response
                self.assertEqual(self.get(path), (200, b"\x1f\x8b\x00fixture"))
                self.open.assert_called_with("https://bin.entware.net" + path, timeout=20)

    def test_only_feed_paths(self):
        for path in ("/", "/../Packages.gz", "/x/../../Packages.gz", "/x/%2e%2e/pkg.ipk",
                     "/x/nested/pkg.ipk", "/x/pkg.ipk?q=1", "/x/keys.pem",
                     "http://example.org/aarch64-k3.10/Packages.gz"):
            with self.subTest(path=path):
                self.assertEqual(self.get(path)[0], 404)
        self.assertEqual(self.get("/aarch64-k3.10/Packages.gz", "POST")[0], 501)
        self.open.assert_not_called()

    def test_no_redirect_to_another_host(self):
        self.open.side_effect = HTTPError("", 302, "redirect", {}, None)
        self.assertEqual(self.get("/aarch64-k3.10/Packages.gz")[0], 502)
        self.factory.assert_called_once_with(feed.NoRedirect)
        self.assertIsNone(feed.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.org/"))

    def test_upstream_errors_reach_opkg(self):
        for error, expected in (
            (TimeoutError("timeout"), 502),
            (http.client.IncompleteRead(b"partial"), 502),
            (HTTPError("", 404, "missing", {}, None), 404),
        ):
            with self.subTest(expected=expected):
                self.open.side_effect = error
                self.assertEqual(self.get("/aarch64-k3.10/Packages.gz")[0], expected)


if __name__ == "__main__":
    unittest.main()
