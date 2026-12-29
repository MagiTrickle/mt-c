#!/usr/bin/env python3
"""Real GitHub baseline and an HTTPS release fixture for disposable routers.

The release package is downloaded unchanged and checked against GitHub's digest.
The fixture changes only the emulated router's DNS/CA trust: production update
code still validates HTTPS, its fixed GitHub URLs, package size and SHA-256.
Neither the router binary nor its package-manager executable is substituted.
"""

import argparse
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import runpy
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sign_release import release_manifest


REPOSITORY = "MagiTrickle/mt-c"
RELEASE_PATH = f"/repos/{REPOSITORY}/releases?per_page=100"
RELEASE_API = "https://api.github.com" + RELEASE_PATH
# Expected GitHub API windows when the first stable release is number 100.
RELEASE_PAGES = {
    f"/repos/{REPOSITORY}/releases?per_page={limit}" + (f"&page={page}" if page > 1 else ""):
        ((page - 1) * limit, page * limit)
    for limit, page in ((2, 1), (2, 2), (4, 2), (8, 2), (16, 2), (32, 2), (32, 3), (4, 25))
}
DOWNLOAD_ROOT = f"https://github.com/{REPOSITORY}/releases/download/"
# The SDK build keeps the real configuration-writer version separately;
# these deliberately high values identify only disposable update packages.
TEST_VERSION = "999.999.998"
SIGNED_VERSION = "999.999.999"
TAMPERED_VERSION = "999.999.1002"
MISSING_SIGNATURE_VERSION = "999.999.1003"
DUPLICATE_SIGNATURE_VERSION = "999.999.1004"
WRONG_KEY_VERSION = "999.999.1005"
RELABELLED_VERSION = "999.999.1006"
WRONG_TARGET_VERSION = "999.999.1007"
MISSING_METADATA_VERSION = "999.999.1008"
FAILURE_VERSION = "999.999.1000"
HOOK_FAILURE_VERSION = "999.999.1001"
BROKEN_PACKAGE = b"mt-c emulator fixture: intentionally invalid package archive\n"


class UpdateTestError(RuntimeError):
    pass


def version_key(text):
    match = re.fullmatch(
        r"v?([0-9]+(?:\.[0-9]+){1,3})(?:(-rev)([1-9][0-9]*)|"
        r"(~git)[0-9]{14}\.[0-9a-f]{7,40}|(_pre)[0-9]{14})?", text
    )
    if not match:
        raise UpdateTestError(f"unsupported version: {text!r}")
    numbers = tuple(int(part) for part in match[1].split("."))
    return numbers + (0,) * (4 - len(numbers)) + (
        0 if match[4] or match[5] else 1, int(match[3] or 1)
    )


def select_baseline(releases, suffix, before_version, before_revision=1):
    """Newest published release older than the real candidate build.

    Match the exact firmware/architecture suffix. An unavailable compatible
    baseline is a test failure, never an excuse to use a repacked current binary.
    Include prereleases: the previous installed version may use that channel,
    and the user's reported 0.8.7.5 -> 0.8.7.6 transition did so.
    """
    if not isinstance(releases, list):
        raise UpdateTestError("GitHub releases response is not a list")
    before = version_key(before_version)
    if type(before_revision) is not int or before_revision < 1:
        raise UpdateTestError("candidate revision must be a positive integer")
    if "-rev" not in before_version:
        before = before[:-1] + (before_revision,)
    choices = []
    for release in releases:
        if not isinstance(release, dict) or release.get("draft") is not False or type(release.get("prerelease")) is not bool:
            continue
        tag, published = release.get("tag_name"), release.get("published_at")
        if not isinstance(tag, str) or not re.fullmatch(r"v?[0-9]+(?:\.[0-9]+){1,3}(?:-rev[1-9][0-9]*)?", tag):
            continue
        if not isinstance(published, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", published):
            continue
        if version_key(tag) >= before:
            continue
        base = tag.removeprefix("v").split("-rev", 1)[0]
        revision = version_key(tag)[-1]
        names = {f"mt-c_{base}-{revision}_{suffix}"}
        if suffix.endswith(".apk"):
            names.add(f"mt-c_{base}-r{revision}_{suffix}")
        assets = [asset for asset in release.get("assets", [])
                  if isinstance(asset, dict) and asset.get("name") in names]
        if len(assets) > 1:
            raise UpdateTestError(f"{tag}: ambiguous compatible baseline packages")
        if assets:
            choices.append((published, release, assets[0], base, revision))
    if not choices:
        raise UpdateTestError(f"no published compatible package older than {before_version} matches {suffix}")
    _, release, asset, base, revision = max(choices, key=lambda item: item[0])
    tag, name = release["tag_name"], asset["name"]
    if type(release.get("id")) is not int or not 0 < release["id"] <= 9007199254740991:
        raise UpdateTestError(f"{tag}: invalid GitHub release ID")
    expected_url = DOWNLOAD_ROOT + tag + "/" + name
    digest = asset.get("digest", "")
    size = asset.get("size")
    if asset.get("browser_download_url") != expected_url or asset.get("state") != "uploaded":
        raise UpdateTestError(f"{tag}: baseline package URL/state is invalid")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise UpdateTestError(f"{tag}: baseline lacks a published SHA-256 digest")
    if type(size) is not int or not 0 < size <= 64 * 1024 * 1024:
        raise UpdateTestError(f"{tag}: invalid baseline package size")
    return dict(tag=tag, release_id=release["id"], published_at=release["published_at"], prerelease=release["prerelease"],
                version=base, revision=revision, name=name, suffix=suffix,
                url=expected_url, sha256=digest[7:], size=size)


def request_with_retries(request):
    for attempt in range(3):
        try:
            return urllib.request.urlopen(request, timeout=90)
        except (OSError, urllib.error.URLError) as error:
            if attempt == 2:
                raise UpdateTestError(f"cannot download mt-c release: {error}") from error
            time.sleep(2 ** attempt)


def fetch_baseline(destination, suffix, before_version, token=None, before_revision=1):
    headers = {"User-Agent": "mt-c-emulator-update-test", "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    with request_with_retries(urllib.request.Request(RELEASE_API, headers=headers)) as response:
        release = select_baseline(json.load(response), suffix, before_version, before_revision)
    destination.mkdir(parents=True, exist_ok=True)
    extension = Path(release["name"]).suffix
    with tempfile.TemporaryDirectory(prefix=".baseline-", dir=destination) as temporary:
        path = Path(temporary) / ("baseline" + extension)
        digest, count = hashlib.sha256(), 0
        request = urllib.request.Request(release["url"], headers={"User-Agent": "mt-c-emulator-update-test"})
        with request_with_retries(request) as response, path.open("wb") as output:
            while block := response.read(1024 * 1024):
                count += len(block)
                if count > release["size"]:
                    raise UpdateTestError("baseline package exceeds its published size")
                digest.update(block)
                output.write(block)
        if count != release["size"] or digest.hexdigest() != release["sha256"]:
            raise UpdateTestError("baseline package size/SHA-256 differs from GitHub")
        path.replace(destination / path.name)
    (destination / "baseline-release.json").write_text(json.dumps(release, indent=2) + "\n")
    return release


class GitHubFixture:
    """Host-only HTTPS endpoint and loopback control for the browser test."""

    def __init__(self, package, suffix, directory, hook_failure_package=None,
                 before_hook_failure=None, before_scenario_change=None,
                 signing_key=None, bootstrap_package=None, before_upgrade_download=None):
        self.package = Path(package)
        self.bootstrap_package = Path(bootstrap_package) if bootstrap_package else self.package
        self.suffix = suffix
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.hook_failure_package = Path(hook_failure_package) if hook_failure_package else None
        self.before_hook_failure = before_hook_failure
        self.before_scenario_change = before_scenario_change
        self.before_upgrade_download = before_upgrade_download
        self.scenario = "success"
        self.events = []
        self.lock = threading.Lock()
        self.ca = self.directory / "ca.pem"
        self.certificate = self.directory / "server.pem"
        self.key = self.directory / "server.key"
        self.signing_key = Path(signing_key) if signing_key else self.directory / "release-signing.key"
        if signing_key is None:
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                            "-out", self.signing_key], check=True, stderr=subprocess.PIPE, timeout=30)
            self.signing_key.chmod(0o600)
        if not self.signing_key.is_file():
            raise UpdateTestError("release fixture signing key is missing")
        self.public_key = self.directory / "release-signing.pem"
        self.public_key.write_bytes(subprocess.check_output(
            ["openssl", "pkey", "-in", self.signing_key, "-pubout"],
            stderr=subprocess.PIPE, timeout=30))
        self.wrong_signing_key = self.directory / "wrong-release-signing.key"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                        "-out", self.wrong_signing_key], check=True,
                       stderr=subprocess.PIPE, timeout=30)
        self.wrong_signing_key.chmod(0o600)
        self.signatures = {}

    def scenarios(self):
        signed = ("signed-success", "tampered-signature", "missing-signature",
                  "duplicate-signature", "wrong-key-signature", "relabelled-package",
                  "wrong-target", "missing-manifest-metadata", "failure")
        return ("success", *signed, "hook-failure") if self.hook_failure_package else ("success", *signed)

    def payload(self, scenario):
        if scenario == "success":
            return self.bootstrap_package.read_bytes()
        if scenario in ("signed-success", "tampered-signature", "missing-signature",
                        "duplicate-signature", "wrong-key-signature", "relabelled-package",
                        "wrong-target", "missing-manifest-metadata"):
            return self.package.read_bytes()
        if scenario == "failure":
            return BROKEN_PACKAGE
        if scenario == "hook-failure" and self.hook_failure_package:
            return self.hook_failure_package.read_bytes()
        raise UpdateTestError(f"unsupported fixture scenario: {scenario}")

    def version(self, scenario):
        return {"success": TEST_VERSION, "signed-success": SIGNED_VERSION,
                "tampered-signature": TAMPERED_VERSION,
                "missing-signature": MISSING_SIGNATURE_VERSION,
                "duplicate-signature": DUPLICATE_SIGNATURE_VERSION,
                "wrong-key-signature": WRONG_KEY_VERSION,
                "relabelled-package": RELABELLED_VERSION,
                "wrong-target": WRONG_TARGET_VERSION,
                "missing-manifest-metadata": MISSING_METADATA_VERSION,
                "failure": FAILURE_VERSION, "hook-failure": HOOK_FAILURE_VERSION}[scenario]

    def asset_name(self, scenario):
        separator = "-r" if self.suffix.endswith(".apk") else "-"
        return f"mt-c_{self.version(scenario)}{separator}1_{self.suffix}"

    def canonical_manifest(self, scenario):
        manifest = release_manifest(self.asset_name(scenario), "stable", self.payload(scenario))
        if scenario == "relabelled-package":
            # Use another four-digit patch version. A shorter label fails the
            # metadata size check before the daemon can verify the signature.
            manifest = manifest.replace(self.version(scenario).encode(), HOOK_FAILURE_VERSION.encode())
        elif scenario == "wrong-target":
            old = self.suffix.removesuffix(Path(self.suffix).suffix).split("_", 1)[-1].encode()
            replacement = old[:-1] + (b"4" if old[-1:] != b"4" else b"3")
            manifest = manifest.replace(b"target=" + old + b"\n", b"target=" + replacement + b"\n")
        return manifest

    def manifest(self, scenario):
        manifest = self.canonical_manifest(scenario)
        if scenario == "tampered-signature":
            marker = b"sha256="
            offset = manifest.index(marker) + len(marker)
            manifest = manifest[:offset] + (b"0" if manifest[offset:offset + 1] != b"0" else b"1") + manifest[offset + 1:]
        return manifest

    def signature(self, scenario):
        if scenario not in self.signatures:
            key = self.wrong_signing_key if scenario == "wrong-key-signature" else self.signing_key
            self.signatures[scenario] = subprocess.check_output(
                ["openssl", "dgst", "-sha256", "-sign", key],
                input=self.canonical_manifest(scenario), stderr=subprocess.PIPE, timeout=30)
        return self.signatures[scenario]

    @staticmethod
    def repositories(scenario):
        # Only the already-installed baseline can predate the repository move.
        if scenario == "success":
            return (REPOSITORY, "dan0102dan/mt-c")
        return (REPOSITORY,)

    def metadata(self, scenario=None, repository=REPOSITORY):
        scenario = scenario or self.scenario
        version = self.version(scenario)
        payload = self.payload(scenario)
        name = self.asset_name(scenario)
        url = f"https://github.com/{repository}/releases/download/{version}/{name}"
        assets = [{"name": name, "state": "uploaded", "size": len(payload),
                   "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
                   "browser_download_url": url}]
        # Even a legacy updater sees full signed releases on GitHub.
        manifest, signature = self.manifest(scenario), self.signature(scenario)
        manifest_asset = {"name": name + ".manifest", "state": "uploaded",
                          "size": len(manifest),
                          "digest": "sha256:" + hashlib.sha256(manifest).hexdigest(),
                          "browser_download_url": url + ".manifest"}
        if scenario == "missing-manifest-metadata":
            manifest_asset.pop("digest")
        assets.append(manifest_asset)
        if scenario != "missing-signature":
            signature_asset = {"name": name + ".manifest.sig", "state": "uploaded",
                               "size": len(signature),
                               "digest": "sha256:" + hashlib.sha256(signature).hexdigest(),
                               "browser_download_url": url + ".manifest.sig"}
            assets.append(signature_asset)
            if scenario == "duplicate-signature":
                assets.append(dict(signature_asset))
        return [{"id": 999000 + self.scenarios().index(scenario),
                 "tag_name": version, "draft": False, "prerelease": False,
                 "published_at": "2099-01-01T00:00:00Z", "assets": assets}]

    def release_listing(self, repository, start=0, stop=100):
        """Exercise selection at position 100 with the whole package matrix.

        Only the selected package and its companions are downloadable. Model
        the legacy hop with compact, unsigned historical package descriptors.
        On the next hop all 100 releases include both companions per package.
        """
        release = self.metadata(repository=repository)[0]
        if self.scenario not in ("success", "signed-success"):
            return [release][start:stop]
        matrix = runpy.run_path(str(Path(__file__).with_name("build-matrix.py")))["build_matrix"]()
        suffixes = []
        for row in matrix:
            system = row["platform"]
            if system == "openwrt":
                system += "-" + row["openwrt_version"]
            suffixes.append(f"{system}_{row['name']}.{row['package_ext']}")
        if self.suffix not in suffixes:
            raise UpdateTestError(f"emulated target is outside the package matrix: {self.suffix}")

        def assets(tag, signed, candidate=False):
            result = []
            for suffix in suffixes:
                if candidate and suffix == self.suffix:
                    continue
                package = f"mt-c_{tag}-1_{suffix}"
                for tail in (("", ".manifest", ".manifest.sig") if signed else ("",)):
                    name = package + tail
                    result.append({"name": name, "state": "uploaded", "size": 123,
                                   "digest": "sha256:" + hashlib.sha256(name.encode()).hexdigest(),
                                   "browser_download_url":
                                       f"https://github.com/{repository}/releases/download/{tag}/{name}"})
            return result

        history = []
        signed = self.scenario == "signed-success"
        # Exercise the per-object parser even when a single page exceeds 4 MiB.
        notes = "x" * (60 * 1024) if signed else ""
        for index in range(start, min(stop, 99)):
            tag = f"998.0.{index}"
            history.append({"id": 998000 + index, "tag_name": tag, "draft": False,
                            "prerelease": True, "published_at": "2098-12-31T23:59:59Z",
                            "body": notes, "assets": assets(tag, signed)})
        if start <= 99 < stop:
            release["assets"].extend(assets(release["tag_name"], True, candidate=True))
            history.append(release)
        return history

    def record(self, transport, method, path, status, size=None):
        with self.lock:
            event = dict(transport=transport, method=method, path=path, status=status,
                         scenario=self.scenario, bytes=size)
            self.events.append(event)
            (self.directory / "requests.json").write_text(json.dumps(self.events, indent=2) + "\n")
            return event

    def require_backend_downloads(self, signed_baseline=False):
        requested = {event["path"] for event in self.events if event["transport"] == "https"}
        fetched = {event["path"] for event in self.events
                   if event["transport"] == "https" and event["status"] == 200}
        for scenario in ("success", "signed-success", "failure", "hook-failure"):
            assets = self.metadata(scenario)[0]["assets"]
            for index, asset in enumerate(assets):
                paths = {urllib.parse.urlsplit(
                    self.metadata(scenario, repo)[0]["assets"][index]["browser_download_url"]).path
                    for repo in self.repositories(scenario)}
                if scenario == "success" and not signed_baseline and index:
                    if paths.intersection(requested):
                        raise UpdateTestError("legacy bootstrap unexpectedly requested signing companions")
                elif not paths.intersection(fetched):
                    raise UpdateTestError(
                        f"production updater did not download {scenario} asset {asset['name']} over HTTPS")
        for scenario in ("tampered-signature", "wrong-key-signature",
                         "relabelled-package", "wrong-target", "missing-signature",
                         "duplicate-signature", "missing-manifest-metadata"):
            assets = self.metadata(scenario)[0]["assets"]
            paths = [urllib.parse.urlsplit(asset["browser_download_url"]).path for asset in assets]
            if paths[0] in requested:
                raise UpdateTestError(f"{scenario} requested the package before authenticating it")
            if scenario in ("missing-signature", "duplicate-signature", "missing-manifest-metadata"):
                if requested.intersection(paths[1:]):
                    raise UpdateTestError(f"{scenario} should have failed during release selection")
            elif not fetched.issuperset(paths[1:]):
                raise UpdateTestError(f"{scenario} did not reach companion verification")
        for transport in ("http", "https"):
            listings = [event for event in self.events if event["transport"] == transport
                        and event["path"].startswith("/repos/")]
            pages = [event for event in listings if event["scenario"] == "signed-success"]
            if ([event["path"] for event in pages] != list(RELEASE_PAGES) or
                    any(event["status"] != 200 for event in pages)):
                raise UpdateTestError(f"incorrect signed release pagination via {transport}")
            if not any(event["bytes"] > 4 * 1024 * 1024 for event in pages):
                raise UpdateTestError(f"missing signed release page over 4 MiB via {transport}")
            ordinary = [event for event in listings if event["scenario"] == "failure"]
            if not ordinary or any(event["path"] != next(iter(RELEASE_PAGES)) for event in ordinary):
                raise UpdateTestError(f"unnecessary release pagination via {transport}")

    def make_certificates(self):
        def openssl(*args):
            subprocess.run(["openssl", *map(str, args)], check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, timeout=30)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-keyout", self.directory / "ca.key", "-out", self.ca,
                "-subj", "/CN=mt-c disposable emulator test CA",
                "-addext", "basicConstraints=critical,CA:TRUE")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", self.key,
                "-out", self.directory / "server.csr", "-subj", "/CN=api.github.com")
        extensions = self.directory / "server.ext"
        extensions.write_text("subjectAltName=DNS:api.github.com,DNS:github.com\n"
                              "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", self.directory / "server.csr", "-CA", self.ca,
                "-CAkey", self.directory / "ca.key", "-CAcreateserial", "-days", "1",
                "-extfile", extensions, "-out", self.certificate)

    def handler(self, transport):
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def send_payload(self, payload, content_type="application/json", status=200):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                fixture.record(transport, self.command, self.path, status, len(payload))

            def do_GET(self):
                if transport == "http" and self.path == "/ca.pem":
                    self.send_payload(fixture.ca.read_bytes(), "application/x-pem-file")
                    return
                if transport == "http" and self.path == "/release-signing.pem":
                    self.send_payload(fixture.public_key.read_bytes(), "application/x-pem-file")
                    return
                if transport == "http" or self.headers.get("Host") == "api.github.com":
                    for repo in fixture.repositories(fixture.scenario):
                        if fixture.scenario == "success" and self.path == f"/repos/{repo}/releases?per_page=100":
                            listing = fixture.release_listing(repo)  # Installed 0.9.3 client.
                        elif repo == REPOSITORY and self.path in RELEASE_PAGES:
                            listing = fixture.release_listing(repo, *RELEASE_PAGES[self.path])
                        else:
                            continue
                        self.send_payload(json.dumps(listing, separators=(",", ":")).encode())
                        return
                if transport == "https" and self.headers.get("Host") == "github.com":
                    for scenario in fixture.scenarios():
                        for repo in fixture.repositories(scenario):
                            for index, asset in enumerate(fixture.metadata(scenario, repo)[0]["assets"]):
                                if self.path == urllib.parse.urlsplit(asset["browser_download_url"]).path:
                                    if index == 0:
                                        if scenario in ("success", "signed-success") and fixture.before_upgrade_download:
                                            try:
                                                fixture.before_upgrade_download()
                                            except Exception as error:
                                                self.send_payload(json.dumps({"error": str(error)}).encode(), status=500)
                                                return
                                        payload = fixture.payload(scenario)
                                    elif asset["name"].endswith(".manifest.sig"):
                                        payload = fixture.signature(scenario)
                                    else:
                                        payload = fixture.manifest(scenario)
                                    self.send_payload(payload, "application/octet-stream")
                                    return
                self.send_payload(b'{"error":"unknown fixture path"}', status=404)

            def do_POST(self):
                scenario = self.path.removeprefix("/scenario/")
                if (transport == "http" and self.path.startswith("/scenario/") and
                        scenario in fixture.scenarios() and scenario != "success"):
                    try:
                        if fixture.before_scenario_change:
                            fixture.before_scenario_change(fixture.scenario, scenario)
                        if scenario == "hook-failure" and fixture.before_hook_failure:
                            fixture.before_hook_failure()
                    except Exception as error:
                        self.send_payload(json.dumps({"error": str(error)}).encode(), status=500)
                        return
                    fixture.scenario = scenario
                    self.send_payload(json.dumps({"scenario": scenario}).encode())
                    return
                self.send_payload(b'{"error":"unknown fixture action"}', status=404)

            def log_message(self, *_):
                pass

        return Handler

    @contextmanager
    def serve(self):
        self.make_certificates()
        tls = ThreadingHTTPServer(("127.0.0.1", 0), self.handler("https"))
        control = ThreadingHTTPServer(("127.0.0.1", 0), self.handler("http"))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.certificate, self.key)
        tls.socket = context.wrap_socket(tls.socket, server_side=True)
        threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (tls, control)]
        for thread in threads:
            thread.start()
        self.tls_port = tls.server_address[1]
        self.control_port = control.server_address[1]
        try:
            yield self
        finally:
            for server in (tls, control):
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join(timeout=5)

    def configure_guest(self, serial):
        # Guest-only trust and DNS overrides. Never disable peer/hostname checks
        # or add fixture URLs/keys to production code or published packages.
        serial.run("cp /etc/hosts /tmp/mtci-update-hosts && "
                   "cp /etc/ssl/certs/ca-certificates.crt /tmp/mtci-update-ca")
        serial.run(f"wget -T 30 -O /tmp/mtci-update-ca.pem http://10.0.2.2:{self.control_port}/ca.pem")
        serial.run("printf '\\n10.0.2.2 api.github.com github.com\\n' >> /etc/hosts")
        serial.run("nft add table ip mtci_github && "
                   "nft 'add chain ip mtci_github output { type nat hook output priority -101; }' && "
                   f"nft add rule ip mtci_github output ip daddr 10.0.2.2 tcp dport 443 dnat to 10.0.2.2:{self.tls_port}")
        # Prove that the fixture would be rejected without its test CA.
        serial.run(f"! curl --silent --fail --connect-timeout 5 --max-time 10 '{RELEASE_API}' >/dev/null 2>&1",
                   timeout=20)
        serial.run("cat /tmp/mtci-update-ca.pem >> /etc/ssl/certs/ca-certificates.crt")
        serial.run(f"curl --silent --show-error --fail --connect-timeout 5 --max-time 10 '{RELEASE_API}' "
                   f"| grep -q '{TEST_VERSION}'", timeout=20)

    def provision_release_key(self, serial):
        """Model an administrator-controlled trust-root handoff on the disposable guest."""
        expected = hashlib.sha256(self.public_key.read_bytes()).hexdigest()
        serial.run(f"wget -T 30 -O /tmp/mtci-release-signing.pem "
                   f"http://10.0.2.2:{self.control_port}/release-signing.pem && "
                   f"printf '%s  %s\\n' '{expected}' /tmp/mtci-release-signing.pem | sha256sum -c -")
        serial.run("mkdir -p /usr/share/magitrickle/keys && "
                   "chmod 0755 /usr/share/magitrickle/keys && "
                   "cp /tmp/mtci-release-signing.pem "
                   "/usr/share/magitrickle/keys/magitrickle.pem && "
                   "chmod 0644 /usr/share/magitrickle/keys/magitrickle.pem && "
                   "rm -f /tmp/mtci-release-signing.pem && "
                   "test ! -e /etc/apk/keys/magitrickle.pem")

    def restore_guest(self, serial):
        serial.run("nft delete table ip mtci_github; "
                   "cp /tmp/mtci-update-hosts /etc/hosts; "
                   "cp /tmp/mtci-update-ca /etc/ssl/certs/ca-certificates.crt", check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--suffix", required=True)
    parser.add_argument("--before-version", required=True)
    parser.add_argument("--before-revision", type=int, default=1)
    args = parser.parse_args()
    try:
        release = fetch_baseline(args.destination, args.suffix, args.before_version,
                                 os.environ.get("GITHUB_TOKEN"), args.before_revision)
    except (UpdateTestError, OSError, ValueError) as error:
        parser.exit(1, f"FAIL: {error}\n")
    print(f"Verified real baseline {release['tag']}: {release['name']} (SHA-256 {release['sha256']})")


if __name__ == "__main__":
    main()
