#!/usr/bin/env python3
"""Measure loopback HTTP and DNS during large rule responses. Emit CSV."""
import argparse
from collections import defaultdict
import csv
import hashlib
import json
from pathlib import Path
import select
import socket
import subprocess
import sys
from time import monotonic_ns as now


HOST = "127.0.0.1"
SERVER = Path(__file__).resolve().parents[3] / "src/backend-c/build/host/bench-http-latency"
ROUTES = {"rules": "/api/v1/groups/12345678/rules", "groups": "/api/v1/groups?with_rules=true",
          "snapshot": "/api/v1/system/config/snapshot"}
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
    length, = [int(s.split(b":")[1]) for s in head.splitlines() if s.lower().startswith(b"content-length:")]
    return length, body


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
                check(reply[:8] == self.ident + REPLY[:6] and reply.endswith(REPLY[-4:]), "bad DNS reply")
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


def ms(n):
    return round(n / 1e6, 4) if n is not None else None


def probe_metrics(samples, low, high, client_start):
    row = {}
    for kind, pairs in samples.items():
        span = [(a, b) for a, b in pairs if client_start <= a < high]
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


def run(args):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stub:
        stub.bind((HOST, 0))
        cmd = [args.server.resolve(), args.config, str(stub.getsockname()[1])]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE) as server:
            try:
                check(select.select([server.stdout], [], [], 120)[0], "server startup timeout")
                ready = server.stdout.readline().split()
                check(len(ready) == 4 and ready[0] == b"READY", "server startup failed")
                port, proxy, rows = map(int, ready[1:])
                check(rows == args.rows, f"expected {args.rows} rows, loaded {rows}")
                expected = ROUTER_2M if rows == 2000000 else None
                requests, signatures = [], {}
                with socket.create_connection((HOST, port), timeout=10) as http, \
                        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
                    dns.connect((HOST, proxy))
                    probes = Probes(http, dns, stub, args.interval_ms * 1000000)
                    before = now()
                    probes.idle(450)
                    print("Idle probes", probe_metrics(probes.samples, before, now(), before), file=sys.stderr)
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="router fixture generated by bench-rule-types")
    parser.add_argument("--server", type=Path, default=SERVER)
    parser.add_argument("--rows", type=int, default=2000000)
    parser.add_argument("--trials", type=int, choices=range(1, 6), default=3)
    parser.add_argument("--interval-ms", type=int, default=5)
    args = parser.parse_args()
    if not 100 <= args.rows <= 2000000 or args.rows % 100 or not 2 <= args.interval_ms <= 100:
        parser.error("choose a multiple of 100 up to 2000000 rows and a 2..100 ms interval")
    try:
        records = run(args)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    writer = csv.DictWriter(sys.stdout, fieldnames=records[0], lineterminator="\n")
    writer.writeheader()
    writer.writerows(records)


if __name__ == "__main__":
    main()
