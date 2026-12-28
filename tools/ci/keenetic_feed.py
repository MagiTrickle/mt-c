#!/usr/bin/env python3
"""Provide Entware dependencies to the disposable Keenetic guest via QEMU user networking."""

from contextlib import contextmanager
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import re
import subprocess
import sys
from threading import Thread
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, build_opener


# Keep the appliance's opkg architecture priorities and SHA-256 checks. Its
# bootstrap wget uses HTTP, but port 80 on bin.entware.net can refuse connections
# from hosted runners. Only the loopback hop to the guest needs plain HTTP.
FEED_PATH = re.compile(
    r"/[A-Za-z0-9][A-Za-z0-9_.-]*/(?:keenetic/)?"
    r"(?:Packages\.gz|[A-Za-z0-9][A-Za-z0-9._+~-]*\.ipk)"
)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class FeedHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if not FEED_PATH.fullmatch(self.path):
            self.send_error(404)
            return

        try:
            with build_opener(NoRedirect).open("https://bin.entware.net" + self.path, timeout=20) as response:
                if response.status != 200:
                    self.send_error(502)
                    return
                payload = response.read()
        except HTTPError as error:
            error.close()
            self.send_error(404 if error.code == 404 else 502)
            return
        except (OSError, HTTPException) as error:
            self.log_error("Entware fetch failed: %s", error)
            self.send_error(502)
            return

        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@contextmanager
def serve_feed():
    with ThreadingHTTPServer(("127.0.0.1", 0), FeedHandler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    with serve_feed() as port:
        sys.exit(subprocess.call(sys.argv[1:], env={**os.environ, "ENTWARE_FEED_PORT": str(port)}))
