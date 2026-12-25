#!/usr/bin/env python3
"""Exercise opt-in proxy DNS interception against real Linux netfilter.

Run only in a disposable network namespace:
  sudo unshare --net python3 tests/kernel/dnsproxy.py build/host/dnsproxy-peer

The peer uses the production proxy, remap, policy, ipset and routing code.
A matching group deliberately routes external DNS to blackhole: interception
succeeds only when the routing gate preserves the original policy mark. Source
exclusions still take this normal group route, which the fixture verifies using
actual packets and independent kernel counters. No capability skips.
"""

import json
import os
import re
import selectors
import socket
import struct
import subprocess
import sys
import threading

from dnsqueue import Peer, configure_endpoint, question, read_exact, run


def answer(ident, tag):
    return (struct.pack("!HHHHHH", ident, 0x8180, 1, 1, 0, 0) + question(ident)[12:] +
            b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc6\x12\0" + bytes([tag]))


def server(tag, ports, addresses=None):
    selector = selectors.DefaultSelector()

    def tcp(sock):
        with sock:
            sock.settimeout(10)
            try:
                while True:
                    size = struct.unpack("!H", read_exact(sock, 2))[0]
                    request = read_exact(sock, size)
                    payload = answer(struct.unpack("!H", request[:2])[0], tag)
                    sock.sendall(struct.pack("!H", len(payload)) + payload)
            except (OSError, AssertionError):
                return

    for address in addresses or ["0.0.0.0", "::"]:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        for port in ports:
            for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                sock = socket.socket(family, kind)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind((address, port))
                if kind == socket.SOCK_STREAM:
                    sock.listen(16)
                selector.register(sock, selectors.EVENT_READ, kind)
    print(json.dumps({"ready": os.getpid()}), flush=True)
    while True:
        for key, _ in selector.select():
            if key.data == socket.SOCK_STREAM:
                stream, _ = key.fileobj.accept()
                threading.Thread(target=tcp, args=(stream,), daemon=True).start()
            else:
                data, peer = key.fileobj.recvfrom(65535)
                key.fileobj.sendto(answer(struct.unpack("!H", data[:2])[0], tag), peer)


def query(command):
    family = socket.AF_INET if command["family"] == 4 else socket.AF_INET6
    kind = socket.SOCK_STREAM if command["protocol"] == "tcp" else socket.SOCK_DGRAM
    with socket.socket(family, kind) as sock:
        sock.settimeout(command.get("timeout", 3))
        if command.get("source"):
            sock.bind((command["source"], 0))
        try:
            sock.connect((command["destination"], command.get("port", 53)))
            payload = question(command["id"])
            if kind == socket.SOCK_STREAM:
                sock.sendall(struct.pack("!H", len(payload)) + payload)
                size = struct.unpack("!H", read_exact(sock, 2))[0]
                data = read_exact(sock, size)
            else:
                sock.send(payload)
                data = sock.recv(65535)
            return {"data": data.hex(), "peer": sock.getpeername()[:2],
                    "source": sock.getsockname()[0]}
        except (OSError, AssertionError) as exc:
            return {"error": type(exc).__name__, "source": sock.getsockname()[0]}


def counter(tool, comment):
    dump = run(tool + "-save", "-c", "-t", "mangle")
    for line in dump.splitlines():
        if "-A PREROUTING " in line and comment in line:
            return int(re.match(r"\[(\d+):", line).group(1))
    raise AssertionError(f"counter {comment} disappeared: {dump}")


def install_foreign_checks():
    for tool in ("iptables", "ip6tables"):
        # Count only the probed requests: a proxy upstream response must not
        # hide an accidental terminal verdict that skips later foreign rules.
        for protocol in ("udp", "tcp"):
            for port in (53, 1053):
                run(tool, "-t", "mangle", "-A", "PREROUTING", "-p", protocol,
                    "--dport", str(port), "-m", "comment", "--comment",
                    f"foreign-after-{protocol}-{port}", "-j", "MARK", "--or-mark", "0")
        for comment, extra in [("group-routed", ["-m", "mark", "--mark", "0x4d616769"]),
                               ("policy-preserved", ["-m", "mark", "--mark", "0x42"])]:
            run(tool, "-t", "mangle", "-A", "PREROUTING", *extra,
                "-m", "comment", "--comment", comment, "-j", "MARK", "--or-mark", "0")


def assert_interception_removed():
    for tool in ("iptables", "ip6tables"):
        for table in ("nat", "mangle"):
            dump = run(tool + "-save", "-t", table)
            for chain in ("MT_DNSOR", "MT_DNSG", "MT_DNSRT"):
                assert chain not in dump, f"leftover {chain}: {dump}"


def dump_failure_state(namespaces):
    """Preserve the live topology and routing decisions before teardown."""
    commands = [("router", [], ["iptables-save", "-c"]),
                ("router", [], ["ip6tables-save", "-c"]),
                ("router", [], ["ipset", "save"])]
    for name, prefix in [("router", [])] + [
            (name, ["nsenter", "-t", str(peer.proc.pid), "-n"])
            for name, peer in namespaces if peer.proc.poll() is None]:
        commands.append((name, prefix, ["ip", "-br", "address"]))
        for family in ("-4", "-6"):
            commands.append((name, prefix, ["ip", family, "rule", "show"]))
            commands.append((name, prefix, ["ip", family, "route", "show", "table", "all"]))
        if name == "client":
            commands.append((name, prefix, ["ip", "-4", "route", "get", "198.51.100.53"]))
            commands.append((name, prefix, ["ip", "-6", "route", "get", "fd42:2::53"]))
    for name, prefix, command in commands:
        print(json.dumps({"diagnostic_namespace": name, "command": command}),
              file=sys.stderr, flush=True)
        try:
            result = subprocess.run(prefix + command, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, timeout=5, check=False)
            print(result.stdout, file=sys.stderr, flush=True)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"diagnostic failed: {exc}", file=sys.stderr, flush=True)


def integration(binary):
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise SystemExit("Refusing host network namespace; run under unshare --net")
    peers = []
    namespaces = []
    script = os.path.abspath(__file__)
    ident = 0
    try:
        run("ip", "link", "set", "lo", "up")
        run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1",
            "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
        # This initial process only keeps the namespace alive. The upstream
        # resolver is bound explicitly after its addresses exist, so UDP
        # replies retain .53/::53 rather than selecting the primary .2/::2.
        client = Peer(["unshare", "--net", sys.executable, script, "--server", "42", "5354"], True)
        guest = Peer(["unshare", "--net", sys.executable, script, "--server", "7", "5353"], True)
        external = Peer(["unshare", "--net", sys.executable, script, "--server", "7", "53"], True)
        peers.extend((client, guest, external))
        namespaces.extend((("client", client), ("guest", guest), ("external", external)))
        configure_endpoint(client, "mt-p-lan", "mt-p-client", "192.0.2.1", "192.0.2.2", "fd42:1::1", "fd42:1::2")
        configure_endpoint(guest, "mt-p-guest", "mt-p-gclient", "192.0.3.1", "192.0.3.2", "fd42:3::1", "fd42:3::2")
        configure_endpoint(external, "mt-p-wan", "mt-p-server", "198.51.100.1", "198.51.100.53", "fd42:2::1", "fd42:2::53")
        for address in ("192.0.2.3", "192.0.2.53", "192.0.2.60", "192.0.2.129"):
            run("nsenter", "-t", str(client.proc.pid), "-n", "ip", "addr", "add", address + "/24", "dev", "mt-p-client")
        for address in ("fd42:1::3", "fd42:1::53", "fd42:1::60", "fd42:1::180"):
            run("nsenter", "-t", str(client.proc.pid), "-n", "ip", "-6", "addr", "add", address + "/64", "dev", "mt-p-client", "nodad")
        upstream = Peer(["nsenter", "-t", str(client.proc.pid), "-n", sys.executable,
                         script, "--server", "42", "5353", "192.0.2.53,fd42:1::53"], True)
        peers.append(upstream); upstream.wait(lambda event: "ready" in event)
        # Exact binds also preserve the LAN destination when a guest client
        # reaches that router address through the other input interface.
        router_addresses = "127.0.0.1,::1,192.0.2.1,fd42:1::1,192.0.3.1,fd42:3::1,198.51.100.1,fd42:2::1"
        router = Peer([sys.executable, script, "--server", "7", "53,1053", router_addresses], True)
        peers.append(router); router.wait(lambda event: "ready" in event)
        for tool, second in (("iptables", "192.0.2.3"), ("ip6tables", "fd42:1::3")):
            run(tool, "-t", "mangle", "-A", "PREROUTING", "-i", "mt-p-lan", "-j", "MARK", "--set-mark", "0x42")
            run(tool, "-t", "mangle", "-A", "PREROUTING", "-s", second, "-j", "MARK", "--set-mark", "0x43")

        helper = None
        primary_sources = {
            client: {4: "192.0.2.2", 6: "fd42:1::2"},
            guest: {4: "192.0.3.2", 6: "fd42:3::2"},
        }

        def check(peer, family, protocol, destination, tag, observed, source=None, port=53, routed=False):
            nonlocal ident
            ident += 1
            # IPv6 source selection can prefer a later-added alias, including
            # the deliberately excluded ::180. Every case must exercise the
            # stated client identity, independently of address insertion order.
            if source is None and peer is not None:
                source = primary_sources[peer][family]
            tool = "iptables" if family == 4 else "ip6tables"
            foreign_counter = f"foreign-after-{protocol}-{port}"
            before_foreign = counter(tool, foreign_counter) if peer else 0
            before_routing = counter(tool, "group-routed") if routed else 0
            command = {"family": family, "protocol": protocol, "destination": destination,
                       "source": source, "port": port, "id": ident, "timeout": 0.6 if tag is None else 3}
            if peer:
                result = json.loads(run("nsenter", "-t", str(peer.proc.pid), "-n", sys.executable,
                                        script, "--query", json.dumps(command)))
            else:
                result = query(command)
            observed_line = helper.command(f"seen {ident}")
            if source is not None:
                assert result["source"] == source, (command, result, observed_line)
            if tag is None:
                assert "error" in result, f"normal blackhole route was bypassed: {command}, {result}, {observed_line}"
            else:
                assert result.get("data") == answer(ident, tag).hex(), (command, result, tag, observed_line)
                assert result["peer"][1] == port, f"client-visible DNS port changed: {result}"
            assert observed_line == f"seen {ident} {observed}", (command, observed_line)
            if peer:
                assert counter(tool, foreign_counter) > before_foreign, "own gate bypassed subsequent foreign mangle rule"
            if routed:
                assert counter(tool, "group-routed") > before_routing, "excluded source did not take normal group routing"

        for upstream_family in (4, 6):
            helper = Peer([os.path.abspath(binary), str(upstream_family)])
            peers.append(helper); helper.wait(lambda line: line == "ready")
            if upstream_family == 4:
                install_foreign_checks()
            # Same actual proxy upstream is used by the rule generator; prove
            # automatic exclusion for each address family in separate lifetimes.
            for family in (4, 6):
                lan = "192.0.2.1" if family == 4 else "fd42:1::1"
                outside = "198.51.100.53" if family == 4 else "fd42:2::53"
                manual = "192.0.2.60" if family == 4 else "fd42:1::60"
                subnet = "192.0.2.129" if family == 4 else "fd42:1::180"
                automatic = "192.0.2.53" if family == 4 else "fd42:1::53"
                for protocol in ("udp", "tcp"):
                    check(client, family, protocol, outside, 42, 1)
                    check(client, family, protocol, lan, 42, 1)
                    # Input-interface selection also applies when the selected
                    # LAN's router address is reached from another interface.
                    check(guest, family, protocol, lan, 7, 0)
                    check(client, family, protocol, lan, 7, 0, source=manual)
                    check(client, family, protocol, lan, 7, 0, source=subnet)
                    check(client, family, protocol, outside, None, 0, source=manual, routed=True)
                    check(client, family, protocol, outside, None, 0, source=subnet, routed=True)
                    if family == upstream_family:
                        check(client, family, protocol, lan, 7, 0, source=automatic)
                        check(client, family, protocol, outside, None, 0, source=automatic, routed=True)
                    check(client, family, protocol, lan, 7, 0, port=1053)
                    check(None, family, protocol, "127.0.0.1" if family == 4 else "::1", 7, 0)

            # Rewrite the owned rules as firmware can, then ask the production
            # compiler to reconstruct them. Exact packet cases must still work.
            for tool in ("iptables", "ip6tables"):
                run(tool, "-t", "nat", "-F", "MT_DNSOR")
                run(tool, "-t", "mangle", "-F", "MT_DNSG")
                run(tool, "-t", "mangle", "-F", "MT_DNSRT")
            assert helper.command("rebuild") == "rebuild ok"
            for family in (4, 6):
                outside = "198.51.100.53" if family == 4 else "fd42:2::53"
                for protocol in ("udp", "tcp"):
                    check(client, family, protocol, outside, 42, 1)

            for mode in ("include", "exclude", "unknown"):
                assert helper.command("policy " + mode) == "policy " + mode + " ok"
                for family in (4, 6):
                    outside = "198.51.100.53" if family == 4 else "fd42:2::53"
                    lan = "192.0.2.1" if family == 4 else "fd42:1::1"
                    for selected in (True, False):
                        source = ("192.0.2.2" if selected else "192.0.2.3") if family == 4 else ("fd42:1::2" if selected else "fd42:1::3")
                        intercept = (mode == "include" and selected) or (mode == "exclude" and not selected)
                        for protocol in ("udp", "tcp"):
                            before = counter("iptables" if family == 4 else "ip6tables", "policy-preserved")
                            check(client, family, protocol, outside, 42 if intercept else 7, int(intercept), source=source)
                            check(client, family, protocol, lan, 42 if intercept else 7, int(intercept), source=source)
                            if selected:
                                assert counter("iptables" if family == 4 else "ip6tables", "policy-preserved") > before

            assert helper.command("stop") == "stop ok"
            assert_interception_removed()
            for family in (4, 6):
                for protocol in ("udp", "tcp"):
                    check(client, family, protocol, "192.0.2.1" if family == 4 else "fd42:1::1", 7, 0)
            assert helper.command("fail-start") == "fail-start ok"
            assert_interception_removed()
            assert helper.command("policy all") == "policy all ok"
            assert helper.command("start") == "start ok"
            for family in (4, 6):
                check(client, family, "udp", "198.51.100.53" if family == 4 else "fd42:2::53", 42, 1)
            assert helper.command("quit") == "quit ok"
            assert helper.proc.wait(timeout=5) == 0
            assert_interception_removed()
        print("PASS real proxy interception: IPv4/IPv6 UDP+TCP router/external DNS, exact ingress, "
              "manual source/CIDR and real-upstream exemptions, normal routing for exempt sources, "
              "policy include/exclude/unknown with matching routing IPSet, foreign mangle traversal, "
              "non53 and loopback/OUTPUT, rule reconstruction, disable and failed IPv6 install cleanup")
    except Exception:
        dump_failure_state(namespaces)
        raise
    finally:
        for peer in reversed(peers):
            peer.terminate()


if __name__ == "__main__":
    if len(sys.argv) in (4, 5) and sys.argv[1] == "--server":
        server(int(sys.argv[2]), [int(port) for port in sys.argv[3].split(",")],
               sys.argv[4].split(",") if len(sys.argv) == 5 else None)
    elif len(sys.argv) == 3 and sys.argv[1] == "--query":
        print(json.dumps(query(json.loads(sys.argv[2]))))
    elif len(sys.argv) == 2:
        integration(sys.argv[1])
    else:
        raise SystemExit(__doc__)
