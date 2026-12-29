#!/usr/bin/env python3
"""Measure loopback HTTP and DNS during rule exports or config saves. Emit CSV."""
import argparse
from collections import defaultdict
import csv
import gzip
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
from time import monotonic_ns as now
from typing import NamedTuple
import zlib


HOST = "127.0.0.1"
SERVER = Path(__file__).resolve().parents[3] / "src/backend-c/build/host/bench-http-latency"
ROUTES = {"rules": "/api/v1/groups/12345678/rules", "groups": "/api/v1/groups?with_rules=true",
          "snapshot": "/api/v1/system/config/snapshot"}
SAVE = (f"POST /api/v1/system/config/save HTTP/1.1\r\nHost: {HOST}\r\n"
        "Content-Length: 0\r\nConnection: close\r\n\r\n").encode()
# Canonical JSON array, including brackets, for rule_types.py group router 2000000.
ROUTER_2M = (183800559, "f4f647c262781f85264d121275d09c1b88de03535af8d3f0b48a122f516b763a")
# A d00000000.zone00000.test, the first exact domain of the router fixture.
QUESTION = b"\x09d00000000\x09zone00000\x04test\x00\x00\x01\x00\x01"
QUERY = b"\x01\x00\x00\x01" + bytes(6) + QUESTION
REPLY = (b"\x81\x80\x00\x01\x00\x01" + bytes(4) + QUESTION
         + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x09")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def request(path, connection):
    return f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: {connection}\r\n\r\n".encode()


def header(buf):
    head, body = buf.split(b"\r\n\r\n", 1)
    check(head.startswith(b"HTTP/1.1 200 "), f"unexpected status {head[:64]!r}")
    check(b"\r\ntransfer-encoding:" not in head.lower(), "unexpected transfer encoding")
    length, = [s.split(b":", 1)[1].strip() for s in head.splitlines() if s.lower().startswith(b"content-length:")]
    check(length.isdigit(), "invalid Content-Length")
    return int(length), body


class Probes:
    """At most one outstanding request per independent socket. No catch-up bursts."""
    def __init__(self, http, dns, stub, interval):
        self.http, self.dns, self.stub = http, dns, stub
        self.interval = interval
        self.pending = {}
        self.due = {"http": 0, "dns": 0}
        self.samples = defaultdict(list)
        self.sequence = 0

    def step(self, deadline, large=None, drain=False):
        t = now()
        if t >= deadline:
            check(large is None and not drain, "timeout waiting for loopback traffic")
            return False
        wake = deadline
        if not drain:
            for kind in self.due:
                if kind in self.pending:
                    continue
                if t < self.due[kind]:
                    wake = min(wake, self.due[kind])
                    continue
                self.pending[kind] = now()
                if kind == "http":
                    self.small = b""
                    self.http.sendall(request("/api/v1/groups", "keep-alive"))
                else:
                    self.sequence = (self.sequence + 1) % 65536
                    self.ident = self.sequence.to_bytes(2, "big")
                    self.dns.send(self.ident + QUERY)
        sockets = [self.http, self.dns, self.stub]
        if large:
            sockets.append(large)
        ready, _, _ = select.select(sockets, [], [], max(0, (wake - now()) / 1e9))
        for sock in ready:
            if sock is large:
                continue
            if sock is self.stub:
                data, peer = sock.recvfrom(4096)
                check(peer[0] == HOST and data[2:] == QUERY, "unexpected upstream DNS query")
                sock.sendto(data[:2] + REPLY, peer)
                continue
            if sock is self.dns:
                reply = sock.recv(4096)
                check(reply == self.ident + REPLY, "bad DNS reply")
                kind = "dns"
            else:
                chunk = sock.recv(8192)
                check(chunk and len(self.small) < 16384, "incomplete or oversized metadata")
                self.small += chunk
                if b"\r\n\r\n" not in self.small:
                    continue
                size, body = header(self.small)
                if len(body) < size:
                    continue
                group, = json.loads(body)["groups"]
                check(len(body) == size and group["id"] == "12345678" and "rules" not in group,
                      "unexpected group metadata")
                kind = "http"
            start = self.pending.pop(kind)
            self.samples[kind].append((start, now()))
            self.due[kind] = start + self.interval
        return large in ready

    def idle(self, milliseconds):
        cutoff = now() + milliseconds * 1000000
        while now() < cutoff:
            self.step(cutoff)
        deadline = now() + 10**10
        while self.pending:
            self.step(deadline, drain=True)


def download(port, probes, route, expected):
    """Hash each array in place, then parse just the envelope with an empty array."""
    digest, rules = hashlib.sha256(), hashlib.sha256()
    size = offset = received = first = 0
    head = prefix = suffix = b""
    with socket.create_connection((HOST, port), timeout=10) as sock:
        wire = request(ROUTES[route], "close")
        start = now()
        sock.sendall(wire)
        probes.due = dict.fromkeys(probes.due, start + probes.interval // 3)
        while not size or received < size:
            if not probes.step(start + 60 * 10**9, sock):
                continue
            part = sock.recv(131072)
            end = now()
            check(part, "truncated HTTP response")
            first = first or end
            if not size:
                head += part
                if b"\r\n\r\n" not in head:
                    check(len(head) < 16384, "oversized headers")
                    continue
                size, part = header(head)
                length = expected[0] if expected else size - len(b'{"rules":}')
                check(0 < length < size <= length + 65536, "invalid Content-Length")
            digest.update(part)
            pos = received
            received += len(part)
            if not offset:
                prefix += part
                key = prefix.find(b'"rules":[{')
                if key < 0:
                    check(len(prefix) < 65536, "missing rules")
                    continue
                offset = key + len(b'"rules":')
                part, pos = prefix, 0
                prefix = prefix[:offset]
            stop = max(0, offset + length - pos)
            rules.update(memoryview(part)[max(0, offset - pos):stop])
            suffix += part[stop:]
        check(received == size and offset and not sock.recv(1), "wrong response size or framing")
    signature = length, rules.hexdigest()
    check(not expected or expected == signature, f"wrong rules array in {route}: {signature}")
    meta = json.loads(prefix + b"[]" + suffix)
    if route == "rules":
        check(meta == {"rules": []}, "wrong rules envelope")
    else:
        group, = (meta["config"] if route == "snapshot" else meta)["groups"]
        check(group["id"] == "12345678" and group["rules"] == [], "wrong group")
        if route == "snapshot":
            check(len(meta["revision"]) == 16, "missing snapshot revision")
    return (start, first, end), signature, dict(bytes=size, wire_sha256=digest.hexdigest(),
                                                rules_sha256=signature[1], revision=meta.get("revision"))


def post_save(port, probes):
    with socket.create_connection((HOST, port), timeout=10) as sock:
        buf = b""
        first = 0
        start = now()
        sock.sendall(SAVE)
        probes.due = dict.fromkeys(probes.due, start + probes.interval // 3)
        while b"\r\n\r\n" not in buf:
            if not probes.step(start + 60 * 10**9, sock):
                continue
            part = sock.recv(16384)
            end = now()
            first = first or end
            buf += part
            check(part and len(buf) <= 16384, "truncated or oversized save response")
        check(header(buf) == (0, b"") and b"\r\nconnection: close\r\n" in buf.lower()
              and not sock.recv(1), "wrong save response size or framing")
        return start, first, end


def sha256(stream):
    digest = hashlib.sha256()
    while block := stream.read(131072):
        digest.update(block)
    return digest.hexdigest()


class Fingerprint(NamedTuple):
    identity: tuple
    size: int
    mtime_ns: int
    ctime_ns: int
    sha256: str


def fingerprint(path):
    with path.open("rb") as stream:
        st = os.fstat(stream.fileno())
        return Fingerprint((st.st_dev, st.st_ino), st.st_size, st.st_mtime_ns, st.st_ctime_ns, sha256(stream))


def compact(path, rows, version):
    """Check the compact envelope and hash the decoded rows through the gzip trailer."""
    with path.open("rb") as stream:
        check(stream.read(8) == b"\x89MTCFG1\n", "save tests require an MTCFG1 fixture")
        with gzip.GzipFile(fileobj=stream) as data:
            size = int.from_bytes(data.read(4), "little")
            check(0 < size <= 8 * 1024 * 1024, "bad settings size")
            settings = data.read(size)
            check(len(settings) == size and settings.startswith(b"configVersion: " + version + b"\n"),
                  "wrong settings version")
            table = b"G" + bytes.fromhex("12345678") + rows.to_bytes(4, "little")
            check(data.read(9) == table, "wrong group ID or rule count")
            return settings, sha256(data)


def save_trials(args, port, probes, idle, copy, version):
    settings, rules = compact(copy, args.rows, version)
    previous = fingerprint(copy)
    source_sha = previous.sha256
    requests = []
    for trial in range(1, args.trials + 1):
        times = post_save(port, probes)
        probes.idle(120)  # Drain delayed probes before any client-side file verification.
        current = fingerprint(copy)
        same_inode = previous.identity == current.identity
        if args.changed:
            check(not same_inode and current.sha256 != previous.sha256, "changed save did not replace file")
            key = b"  showAllInterfaces: "
            old, new = (b"true", b"false") if key + b"true\n" in settings else (b"false", b"true")
            check(settings.count(key + old + b"\n") == 1, "missing showAllInterfaces setting")
            settings = settings.replace(key + old + b"\n", key + new + b"\n")
            check(compact(copy, args.rows, version) == (settings, rules), "unexpected saved data")
        else:
            check(current == previous, "unchanged save changed file identity, timestamps or content")
        result = dict(mode="cooperative" if args.cooperative else "baseline",
                      variant="changed" if args.changed else "unchanged", interval_ms=args.interval_ms,
                      status=200, config_version=version.decode(), same_inode=int(same_inode),
                      file_bytes=current.size, source_sha256=source_sha, file_sha256=current.sha256,
                      rules_sha256=rules, **{"idle_" + k: v for k, v in idle.items()})
        requests.append((trial, "save", times, result))
        previous = current
    return requests


def ms(n):
    return round(n / 1e6, 4) if n is not None else None


def probe_metrics(samples, low, high, client_start):
    row = {}
    for kind in ("http", "dns"):  # Keep CSV columns stable regardless of which probe finished first.
        span = [(a, b) for a, b in samples[kind] if client_start <= a < high]
        row[kind + "_sent"] = len(span)
        row[kind + "_inside"] = sum(low <= a < b <= high for a, b in span)
        row[kind + "_max_ms"] = ms(max((b - a for a, b in span), default=None))
    return row


def report(rows, requests, samples, trace):
    events = defaultdict(list)
    for line in trace.splitlines():
        kind, *times = line.split()
        events[kind].append(tuple(map(int, times)))
    (answers, matches, peak), = events[b"END"]
    check(matches == answers == len(samples["dns"]) > 0, "DNS match count mismatch")
    check(len(events[b"P"]) == len(samples["http"]) > 0, "HTTP probe count mismatch")
    check(len(events[b"Q"]) == len(events[b"H"]) == len(requests), "missing header or dispatch events")
    for req, (q, _, qcpu), (h, _, hcpu) in zip(requests, events[b"Q"], events[b"H"]):
        trial, route, (start, first, end), signature = req
        check(start <= q < h <= first <= end, "client/server clock mismatch")
        if route == "save":
            yield dict(trial=trial, rows=rows, route=route, duration_ms=ms(h - q),
                       cpu_ms=ms(hcpu - qcpu), peak_kib=peak, ttfb_ms=ms(first - start),
                       http_dispatch=sum(q < t < h for t, _, _ in events[b"P"]),
                       **probe_metrics(samples, q, h, start), **signature)
            continue
        for phase, low, high in (("prep", q, h), ("body", h, end)):
            # A batch spanning the first send belongs to preparation only.
            batches = [(b - a, c) for a, b, c in events[b"B"]
                       if (a < h and b > q if phase == "prep" else h <= a < end)]
            check(batches or phase == "body", "missing preparation events")
            yield dict(trial=trial, rows=rows, route=route, phase=phase, ttfb_ms=ms(first - start),
                       duration_ms=ms(high - low), body_ms=ms(end - first), prep_cpu_ms=ms(hcpu - qcpu),
                       batches=len(batches), first_batch_ms=ms(batches[0][0]) if batches else None,
                       first_batch_cpu_ms=ms(batches[0][1]) if batches else None,
                       batch_max_ms=ms(max((x for x, _ in batches), default=None)),
                       batch_cpu_max_ms=ms(max((c for _, c in batches), default=None)),
                       http_dispatch=sum(low < t < high for t, _, _ in events[b"P"]),
                       **probe_metrics(samples, low, high, start if phase == "prep" else h),
                       peak_kib=peak, **signature)


def run_server(args, copy=None):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stub:
        stub.bind((HOST, 0))
        cmd = [args.server.resolve(), args.config, str(stub.getsockname()[1])]
        if copy:
            cmd.extend(["--save", copy])
            if args.cooperative:
                cmd.append("--cooperative")
            if args.changed:
                cmd.append("--changed")
        with subprocess.Popen(cmd, stdout=subprocess.PIPE) as server:
            try:
                check(select.select([server.stdout], [], [], 120)[0], "server startup timeout")
                ready = server.stdout.readline().split()
                check(len(ready) == (7 if copy else 4) and ready[0] == b"READY", "server startup failed")
                port, proxy, rows = map(int, ready[1:4])
                check(rows == args.rows, f"expected {args.rows} rows, loaded {rows}")
                if copy:
                    check(ready[4] == (b"cooperative" if args.cooperative else b"baseline") and
                          ready[5] == (b"changed" if args.changed else b"unchanged"), "wrong server mode")
                expected = ROUTER_2M if rows == 2000000 else None
                requests, signatures = [], {}
                with socket.create_connection((HOST, port), timeout=10) as http, \
                        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
                    dns.connect((HOST, proxy))
                    probes = Probes(http, dns, stub, args.interval_ms * 1000000)
                    before = now()
                    probes.idle(450)
                    idle = probe_metrics(probes.samples, before, now(), before)
                    print("Idle probes", idle, file=sys.stderr)
                    if copy:
                        requests = save_trials(args, port, probes, idle, copy, ready[6])
                    else:
                        for trial in range(1, args.trials + 1):
                            for route in ROUTES:
                                times, expected, result = download(port, probes, route, expected)
                                check(signatures.setdefault(route, result) == result, f"{route} body changed")
                                requests.append((trial, route, times, result))
                                probes.idle(120)
                server.terminate()
                trace, _ = server.communicate(timeout=30)
                check(server.returncode == 0, f"server exited with status {server.returncode}")
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait()
    return list(report(rows, requests, probes.samples, trace))


def run(args):
    if not args.save:
        return run_server(args)
    source = fingerprint(args.config)
    with tempfile.TemporaryDirectory(prefix="mt-save-") as tmp:
        copy = Path(tmp) / "router.mtc"
        shutil.copyfile(args.config, copy)
        copy.chmod(0o600)
        with copy.open("rb") as stream:
            os.fsync(stream.fileno())
            check(sha256(stream) == source.sha256, "fixture copy mismatch")
        records = run_server(args, copy)
        check(fingerprint(args.config) == source, "original fixture changed")
        return records


def terminate(signum, _frame):
    # Unwind the server and temporary-directory contexts on a timeout(1) signal.
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="router fixture generated by bench-rule-types")
    parser.add_argument("--server", type=Path, default=SERVER)
    parser.add_argument("--rows", type=int, default=2000000)
    parser.add_argument("--trials", type=int, choices=range(1, 6), default=3)
    parser.add_argument("--interval-ms", type=int, default=5)
    parser.add_argument("--save", action="store_true", help="POST config saves on a private compact copy")
    parser.add_argument("--cooperative", action="store_true", help="poll a DNS child loop during saves")
    parser.add_argument("--changed", action="store_true", help="toggle showAllInterfaces before each save")
    args = parser.parse_args()
    if (args.cooperative or args.changed) and not args.save:
        parser.error("--cooperative and --changed require --save")
    if not 100 <= args.rows <= 2000000 or args.rows % 100 or not 2 <= args.interval_ms <= 100:
        parser.error("choose a multiple of 100 up to 2000000 rows and a 2..100 ms interval")
    if args.save:
        signal.signal(signal.SIGTERM, terminate)
    try:
        records = run(args)
    except (OSError, ValueError, KeyError, EOFError, zlib.error, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    writer = csv.DictWriter(sys.stdout, fieldnames=records[0], lineterminator="\n")
    writer.writeheader()
    writer.writerows(records)


if __name__ == "__main__":
    main()
