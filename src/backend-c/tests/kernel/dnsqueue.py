#!/usr/bin/env python3
"""NFQUEUE integration, only inside an isolated network namespace.

    sudo unshare --net python3 tests/kernel/dnsqueue.py build/host/dnsqueue-peer

Uses production queue/rule/pipeline/IPSet code, IPv4/IPv6 router and forwarded
external DNS over UDP/TCP, redirected port-41100 replies, unchanged payloads,
terminal-hook ordering, fail-open pressure, graceful drain, and queue-bypass
after SIGKILL. Missing capabilities/modules are failures; CI must not turn
unavailable kernel coverage into a passing skip.
"""

import json
import os
import queue
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
import time


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        block = sock.recv(size - len(data))
        if not block:
            raise AssertionError("TCP stream closed before the complete DNS frame")
        data.extend(block)
    return bytes(data)


def serve_tcp(sock):
    # Three pipelined questions exercise partial framing and multiple replies
    # on one connection. TCP_NODELAY plus an explicit delay makes the first
    # prefix byte and a partial message traverse NFQUEUE as separate packets.
    with sock:
        sock.settimeout(5)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        replies = []
        for _ in range(3):
            size = struct.unpack("!H", read_exact(sock, 2))[0]
            query = read_exact(sock, size)
            payload = answer(struct.unpack("!H", query[:2])[0])
            replies.append(struct.pack("!H", len(payload)) + payload)
        wire = b"".join(replies)
        sock.sendall(wire[:1])
        time.sleep(0.03)
        sock.sendall(wire[1:9])
        time.sleep(0.03)
        sock.sendall(wire[9:])


def tcp_exchange(command):
    family = socket.AF_INET6 if command["family"] == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect((command["to"], command["port"]))
        queries = [bytes.fromhex(wire) for wire in command["queries"]]
        sock.sendall(b"".join(struct.pack("!H", len(wire)) + wire for wire in queries))
        for _ in queries:
            size = struct.unpack("!H", read_exact(sock, 2))[0]
            data = read_exact(sock, size)
            print(json.dumps({"data": data.hex(), "source": sock.getpeername()[0],
                              "port": sock.getpeername()[1], "protocol": "tcp"}), flush=True)


def udp_exchange(command):
    # A fresh source port creates a new conntrack flow, independent of the
    # unsolicited port-20053 packets used by the lifecycle/pressure cases.
    family = socket.AF_INET6 if command["family"] == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.connect((command["to"], command["port"]))
        sock.send(bytes.fromhex(command["request"]))
        data, peer = sock.recvfrom(65535)
        print(json.dumps({"data": data.hex(), "source": peer[0], "port": peer[1],
                          "protocol": "udp"}), flush=True)


def endpoint(port, resolver=False, tcp_only=False):
    sockets = {}
    selector = selectors.DefaultSelector()
    selector.register(sys.stdin, selectors.EVENT_READ)
    for family, address in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
        for kind in ((socket.SOCK_STREAM,) if tcp_only else (socket.SOCK_DGRAM, socket.SOCK_STREAM)):
            sock = socket.socket(family, kind)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
            sock.bind((address, port))
            if kind == socket.SOCK_STREAM:
                sock.listen(8)
            else:
                sockets[family] = sock
            selector.register(sock, selectors.EVENT_READ, kind)
    print(json.dumps({"ready": os.getpid()}), flush=True)
    while True:
        for key, _ in selector.select():
            if key.fileobj is sys.stdin:
                line = sys.stdin.readline()
                if not line:
                    return
                command = json.loads(line)
                if "queries" in command:
                    tcp_exchange(command)
                    continue
                if "request" in command:
                    udp_exchange(command)
                    continue
                sock = sockets[socket.AF_INET6 if command["family"] == 6 else socket.AF_INET]
                data = bytes.fromhex(command["data"])
                for _ in range(command.get("repeat", 1)):
                    sock.sendto(data, (command["to"], command["port"]))
                print(json.dumps({"sent": command.get("repeat", 1)}), flush=True)
            elif key.data == socket.SOCK_STREAM:
                sock, _ = key.fileobj.accept()
                threading.Thread(target=serve_tcp, args=(sock,), daemon=True).start()
            else:
                data, peer = key.fileobj.recvfrom(65535)
                if resolver:
                    assert len(data) >= 12 and not data[2] & 0x80, "invalid DNS query"
                    key.fileobj.sendto(answer(struct.unpack("!H", data[:2])[0]), peer)
                else:
                    print(json.dumps({"data": data.hex(), "source": peer[0], "port": peer[1],
                                      "protocol": "udp"}), flush=True)


class Peer:
    def __init__(self, argv, json_lines=False):
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     text=True, bufsize=1)
        self.lines = queue.Queue()
        self.json_lines = json_lines

        def reader():
            for line in self.proc.stdout:
                self.lines.put(json.loads(line) if self.json_lines else line.strip())
            self.lines.put(None)

        self.thread = threading.Thread(target=reader, daemon=True)
        self.thread.start()

    def wait(self, predicate, timeout=8):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                value = self.lines.get(timeout=max(0.001, deadline - time.monotonic()))
            except queue.Empty:
                break
            if value is None:
                raise AssertionError(f"process exited unexpectedly: {self.proc.args}")
            if predicate(value):
                return value
        raise AssertionError(f"timed out waiting for {self.proc.args}")

    def send(self, command):
        self.proc.stdin.write((json.dumps(command) if self.json_lines else command) + "\n")
        self.proc.stdin.flush()

    def command(self, command):
        self.send(command)
        return self.wait(lambda line: line.startswith(command.split()[0] + " "))

    def pause(self):
        self.proc.send_signal(signal.SIGSTOP)
        # kill(SIGSTOP) only posts the signal. Wait until servicing has really
        # stopped before sending a known number of packets into the queue.
        pid, status = os.waitpid(self.proc.pid, os.WUNTRACED)
        assert pid == self.proc.pid and os.WIFSTOPPED(status), "listener exited before pause"

    def terminate(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGCONT)
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)


def run(*argv):
    return subprocess.check_output(argv, text=True, stderr=subprocess.STDOUT)


def configure_endpoint(peer, host_if, peer_if, router4, endpoint4, router6, endpoint6):
    pid = peer.wait(lambda event: "ready" in event)["ready"]
    run("ip", "link", "add", host_if, "type", "veth", "peer", "name", peer_if)
    run("ip", "link", "set", peer_if, "netns", str(pid))
    run("ip", "addr", "add", router4 + "/24", "dev", host_if)
    run("ip", "-6", "addr", "add", router6 + "/64", "dev", host_if, "nodad")
    run("ip", "link", "set", host_if, "up")

    def child(*args):
        return run("nsenter", "-t", str(pid), "-n", "ip", *args)

    child("link", "set", "lo", "up")
    child("addr", "add", endpoint4 + "/24", "dev", peer_if)
    child("-6", "addr", "add", endpoint6 + "/64", "dev", peer_if, "nodad")
    child("link", "set", peer_if, "up")
    child("route", "add", "default", "via", router4)
    child("-6", "route", "add", "default", "via", router6)


def answer(ident, extra_label_bytes=0):
    # A and AAAA must both remain byte-for-byte unchanged in passive mode.
    return struct.pack("!HHHHHH", ident, 0x8180, 1, 2, 0, 0) + (
        bytes([1 + extra_label_bytes]) + b"a" * (1 + extra_label_bytes) + b"\x04test\0\0\x01\0\x01" +
        b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc6\x12" + struct.pack("!H", ident) +
        b"\xc0\x0c\0\x1c\0\x01\0\0\0\x3c\0\x10"
        b"\x20\x01\x0d\xb8" + b"\0" * 10 + struct.pack("!H", ident))


def question(ident):
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + b"\x01a\x04test\0\0\x01\0\x01"


def received(client, expected, port=53, protocol="udp"):
    ident = expected[:2].hex()
    result = client.wait(lambda event: event.get("data", "").startswith(ident))
    assert result["data"] == expected.hex(), "NFQUEUE changed the DNS payload"
    assert result["port"] == port, "DNS source port changed"
    assert result["protocol"] == protocol, "wrong DNS transport"


def seen(helper, ident, expected):
    result = helper.command(f"seen {ident}")
    assert result == f"seen {ident} {expected}", result
    # This goes through the real kernel IPSet TEST command, not the fixture's
    # callback counters. Every response carries unique A and AAAA addresses.
    present = int(expected != 0)
    result = helper.command(f"learned {ident}")
    assert result == f"learned {ident} {present} {present}", result


def tcp_case(client, helper, family, destination, ident, port=53, expected=1):
    client.send({"family": family, "to": destination, "port": port,
                 "queries": [question(ident + offset).hex() for offset in range(3)]})
    for offset in range(3):
        received(client, answer(ident + offset), port=port, protocol="tcp")
        seen(helper, ident + offset, expected)


def udp_case(client, helper, family, destination, ident, port=53, expected=1):
    client.send({"family": family, "to": destination, "port": port, "request": question(ident).hex()})
    received(client, answer(ident), port=port)
    seen(helper, ident, expected)


def terminal(tool):
    rules = run(tool, "-t", "mangle", "-S", "POSTROUTING").splitlines()
    assert rules[-1] == "-A POSTROUTING -j MT_DNSQ", rules


def counter(tool, mark):
    dump = run(tool + "-save", "-c", "-t", "mangle")
    for line in dump.splitlines():
        if "-A POSTROUTING " in line and "-j MARK " in line and mark in line:
            return int(re.match(r"\[(\d+):", line).group(1))
    raise AssertionError(f"foreign mark rule missing: {dump}")


def queue_state():
    with open("/proc/net/netfilter/nfnetlink_queue", encoding="ascii") as state:
        for line in state:
            fields = line.split()
            if fields and fields[0] == "3553":
                return {"total": int(fields[2]), "user_dropped": int(fields[6])}
    raise AssertionError("NFQUEUE listener disappeared")


def wait_queue_size(size):
    deadline = time.monotonic() + 3
    while True:
        state = queue_state()
        if state["total"] == size:
            return state
        assert time.monotonic() < deadline, f"NFQUEUE did not reach {size}: {state}"
        time.sleep(0.01)


def integration(binary):
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise SystemExit("Refusing host network namespace; run under unshare --net")
    peers = []
    local = []
    try:
        run("ip", "link", "set", "lo", "up")
        run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
        script = os.path.abspath(__file__)
        client = Peer(["unshare", "--net", sys.executable, script, "--endpoint", "20053"], True)
        peers.append(client)
        server = Peer(["unshare", "--net", sys.executable, script, "--endpoint", "53"], True)
        peers.append(server)
        configure_endpoint(client, "mt-q-lan", "mt-q-client", "192.0.2.1", "192.0.2.2", "fd42:1::1", "fd42:1::2")
        configure_endpoint(server, "mt-q-wan", "mt-q-server", "198.51.100.1", "198.51.100.53", "fd42:2::1", "fd42:2::53")
        for mode, port in (("--tcp-only", "53"), ("--resolver", "41100")):
            resolver = Peer([sys.executable, script, mode, port], True)
            peers.append(resolver)
            resolver.wait(lambda event: "ready" in event)
        for tool in ("iptables", "ip6tables"):
            run(tool, "-t", "mangle", "-A", "POSTROUTING", "-p", "udp", "--sport", "53",
                "-j", "MARK", "--set-mark", "0x5a")
        helper = Peer([os.path.abspath(binary)])
        peers.append(helper)
        helper.wait(lambda line: line == "ready")
        collision = subprocess.run([os.path.abspath(binary)], input="", text=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        assert collision.returncode != 0, "another listener stole the live queue"
        for tool in ("iptables", "ip6tables"):
            terminal(tool)
        for family in (4, 6):
            sock = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM)
            local.append(sock)
            if family == 6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind(("0.0.0.0" if family == 4 else "::", 53))
            payload = answer(100 + family)
            sock.sendto(payload, ("192.0.2.2" if family == 4 else "fd42:1::2", 20053))
            received(client, payload)
            seen(helper, 100 + family, 1)
            # Kernel NFQA_PAYLOAD and the final nlmsg can omit tail padding.
            # Exercise each nonzero remainder with real odd-length DNS data.
            for extra in (1, 2, 3):
                ident = 1000 + family * 10 + extra
                payload = answer(ident, extra)
                sock.sendto(payload, ("192.0.2.2" if family == 4 else "fd42:1::2", 20053))
                received(client, payload)
                seen(helper, ident, 1)
            payload = answer(200 + family)
            server.send({"family": family, "to": "192.0.2.2" if family == 4 else "fd42:1::2",
                         "port": 20053, "data": payload.hex()})
            server.wait(lambda event: "sent" in event)
            received(client, payload)
            seen(helper, 200 + family, 1)
        for family in (4, 6):
            router = "192.0.2.1" if family == 4 else "fd42:1::1"
            external = "198.51.100.53" if family == 4 else "fd42:2::53"
            tcp_case(client, helper, family, router, 2000 + family * 10)
            tcp_case(client, helper, family, external, 2100 + family * 10)
            # A resolver that was contacted on 41100 directly is outside the
            # port-53 selector. Removing a userspace source-port guard must
            # not widen which traffic the production firewall queues.
            udp_case(client, helper, family, router, 2200 + family, port=41100, expected=0)
            tcp_case(client, helper, family, router, 2300 + family * 10, port=41100, expected=0)
        for tool in ("iptables", "ip6tables"):
            for protocol, mark in (("udp", "0x5c"), ("tcp", "0x5d")):
                # This reproduces the Keenetic rule shape. At mangle
                # POSTROUTING the reply still has source 41100; conntrack's
                # original destination, not the current source port, is 53.
                run(tool, "-t", "nat", "-A", "PREROUTING", "-i", "mt-q-lan",
                    "-p", protocol, "--dport", "53", "-j", "REDIRECT", "--to-ports", "41100")
                run(tool, "-t", "mangle", "-I", "POSTROUTING", "1", "-p", protocol,
                    "--sport", "41100", "-j", "MARK", "--set-mark", mark)
        for family in (4, 6):
            for offset, destination in enumerate(("192.0.2.1", "198.51.100.53") if family == 4
                                                 else ("fd42:1::1", "fd42:2::53")):
                udp_case(client, helper, family, destination, 2400 + family * 10 + offset)
                tcp_case(client, helper, family, destination, 2500 + family * 20 + offset * 3)
            tool = "iptables" if family == 4 else "ip6tables"
            assert counter(tool, "0x5c") >= 2, "redirected UDP replies did not leave from 41100"
            assert counter(tool, "0x5d") >= 2, "redirected TCP replies did not leave from 41100"
        for tool in ("iptables", "ip6tables"):
            assert counter(tool, "0x5a") >= 2, "foreign mangle rule was bypassed"
            # A foreign append after the old jump must precede it after rebuild.
            run(tool, "-t", "mangle", "-A", "POSTROUTING", "-p", "udp", "--sport", "53",
                "-j", "MARK", "--set-mark", "0x5b")
        assert helper.command("rebuild") == "rebuild ok"
        for family, sock in zip((4, 6), local):
            tool = "iptables" if family == 4 else "ip6tables"
            terminal(tool)
            payload = answer(300 + family)
            sock.sendto(payload, ("192.0.2.2" if family == 4 else "fd42:1::2", 20053))
            received(client, payload)
            assert counter(tool, "0x5b") >= 1, "appended foreign rule was bypassed"
            router = "192.0.2.1" if family == 4 else "fd42:1::1"
            udp_case(client, helper, family, router, 2700 + family)
            tcp_case(client, helper, family, router, 2800 + family * 10)
        for tool in ("iptables", "ip6tables"):
            for protocol in ("udp", "tcp"):
                run(tool, "-t", "nat", "-D", "PREROUTING", "-i", "mt-q-lan",
                    "-p", protocol, "--dport", "53", "-j", "REDIRECT", "--to-ports", "41100")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", 0)); receiver.settimeout(3)
            payload = answer(400)
            local[0].sendto(payload, receiver.getsockname())
            assert receiver.recv(65535) == payload
            seen(helper, 400, 0)
        # Stop with responses already waiting: rules are removed first, then
        # queued packets are accepted before the queue socket is closed.
        helper.pause()
        payload = answer(450)
        server.send({"family": 4, "to": "192.0.2.2", "port": 20053,
                     "data": payload.hex(), "repeat": 16})
        server.wait(lambda event: event.get("sent") == 16)
        wait_queue_size(16)
        helper.send("stop")
        helper.proc.send_signal(signal.SIGCONT)
        assert helper.wait(lambda line: line.startswith("stop ")) == "stop ok"
        for _ in range(16):
            received(client, payload)
        for tool in ("iptables", "ip6tables"):
            assert "MT_DNSQ" not in run(tool + "-save", "-t", "mangle")
        payload = answer(500)
        local[0].sendto(payload, ("192.0.2.2", 20053)); received(client, payload)
        seen(helper, 500, 0)
        assert helper.command("start-pressure") == "start-pressure ok"
        # Test-only kernel limit 32 separates queue-full FAIL_OPEN from socket
        # overflow (which can drop packets on old kernels) and UDP client loss.
        helper.pause()
        flood = answer(30000)
        server.send({"family": 4, "to": "192.0.2.2", "port": 20053,
                     "data": flood.hex(), "repeat": 32})
        server.wait(lambda event: event.get("sent") == 32)
        assert wait_queue_size(32)["user_dropped"] == 0, "netlink receive buffer overflowed before kernel queue filled"
        payload = answer(30001)
        server.send({"family": 4, "to": "192.0.2.2", "port": 20053, "data": payload.hex()})
        server.wait(lambda event: "sent" in event)
        received(client, payload)
        assert queue_state() == {"total": 32, "user_dropped": 0}, "pressure probe did not exercise the kernel queue limit"
        helper.proc.send_signal(signal.SIGCONT)
        wait_queue_size(0)
        seen(helper, 30000, 32)
        seen(helper, 30001, 0)
        stats = helper.command("stats").split()
        assert stats[1] == "1" and stats[-1] == "0", stats
        # SIGKILL leaves queue-bypass rules in place. Only future packets are
        # asserted: the kernel may drop packets already queued at termination.
        helper.proc.kill(); helper.proc.wait(timeout=3)
        for family, sock in zip((4, 6), local):
            payload = answer(600 + family)
            sock.sendto(payload, ("192.0.2.2" if family == 4 else "fd42:1::2", 20053))
            received(client, payload)
        # A later foreign DROP policy must remove an already active observer,
        # not merely fail a rebuild while its ACCEPT verdict still bypasses it.
        helper = Peer([os.path.abspath(binary)])
        peers.append(helper)
        helper.wait(lambda line: line == "ready")
        run("iptables", "-t", "mangle", "-P", "POSTROUTING", "DROP")
        assert helper.command("rebuild") != "rebuild ok"
        assert helper.proc.wait(timeout=5) != 0
        for tool in ("iptables", "ip6tables"):
            assert "MT_DNSQ" not in run(tool + "-save", "-t", "mangle")
        assert "-P POSTROUTING DROP" in run("iptables", "-t", "mangle", "-S", "POSTROUTING")
        print("PASS real NFQUEUE: IPv4/IPv6, router/external UDP+TCP, redirected port-41100 replies, split TCP framing and pipelined responses, real IPSet learning, unchanged bytes including odd lengths, foreign mangle ordering, loopback exclusion, drain, fail-open pressure, crash bypass, changed-policy teardown")
    finally:
        for peer in reversed(peers):
            peer.terminate()
        for sock in local:
            sock.close()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--endpoint":
        endpoint(int(sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] in ("--resolver", "--tcp-only"):
        endpoint(int(sys.argv[2]), resolver=True, tcp_only=sys.argv[1] == "--tcp-only")
    elif len(sys.argv) == 2:
        integration(sys.argv[1])
    else:
        raise SystemExit(__doc__)
