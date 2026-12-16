"""Exercise tracked IP fragments on the private veth in test_integration.sh."""
from __future__ import annotations

from pathlib import Path
import socket
import struct
import subprocess
import sys

from auto_xdp.bpf.conntrack import configure
from auto_xdp.bpf.maps import BpfRuntimeConfigMap, XDP_CFG_FLAG_TRACKED_FRAGMENTS
from auto_xdp.telemetry.events import COUNTER_NAMES
from kernel_conntrack import update
from kernel_packet_lengths import ethernet
from kernel_packet_telemetry import checksum, counter, run_packet


PAYLOAD = bytes(range(256)) * 16  # three IP fragments at the fixture's 1500-byte MTU
XDP_DROP, XDP_PASS = 1, 2


def peer(host: str, udp_port: int, tcp_port: int) -> None:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.settimeout(5)
        # Explicitly allow source fragmentation regardless of the namespace's
        # PMTU defaults. Older Python versions omit these Linux constants.
        if family == socket.AF_INET:
            udp.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_MTU_DISCOVER", 10), 0)
        else:
            udp.setsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_MTU_DISCOVER", 23), 0)
        udp.sendto(PAYLOAD, (host, udp_port))
        request, address = udp.recvfrom(64)
        assert request == b"query"
        udp.sendto(PAYLOAD[::-1], address)
    with socket.create_connection((host, tcp_port), timeout=8) as tcp:
        tcp.sendall(b"!")
        assert tcp.recv(1) == b"!"


def tcp_fragments(conn: socket.socket, ident: int):
    """Checksummed test-run frames for the live tuple. No TCP data is injected."""
    family = conn.family
    source, sport = conn.getpeername()[:2]
    dest, dport = conn.getsockname()[:2]
    src, dst = socket.inet_pton(family, source), socket.inet_pton(family, dest)
    segment = struct.pack("!HHIIHHHH", sport, dport, 123, 456, 0x5010, 65535, 0, 0) + PAYLOAD[:1580]
    pseudo = (struct.pack("!BBH", 0, 6, len(segment)) if family == socket.AF_INET
              else struct.pack("!I3xB", len(segment), 6))
    check = checksum(src + dst + pseudo + segment)
    segment = segment[:16] + struct.pack("!H", check) + segment[18:]
    for offset, body in ((0, segment[:1440]), (1440, segment[1440:])):
        if family == socket.AF_INET:
            frag = 0x2000 if not offset else offset // 8
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, frag, 64, 6, 0, src, dst)
            ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
            yield ethernet(ip + body, 4)
        else:
            frag6 = struct.pack("!BBHI", 6, 0, offset or 1, ident)
            ip = struct.pack("!IHBB16s16s", 6 << 28, 8 + len(body), 44, 64, src, dst)
            yield ethernet(ip + frag6 + body, 6)


def check_family(pin: Path, ns: str, ifindex: int, family: int, host: str) -> None:
    with socket.socket(family, socket.SOCK_DGRAM) as udp, \
            socket.socket(family, socket.SOCK_DGRAM) as reply, \
            socket.socket(family, socket.SOCK_STREAM) as listener:
        for sock in (udp, reply, listener):
            sock.bind((host, 0))
            sock.settimeout(5)
        listener.listen(1)
        udp_port, tcp_port = udp.getsockname()[1], listener.getsockname()[1]
        allow = struct.pack("=IIQQ", 1, 0, 1, 0)
        update(pin, "udp_whitelist", udp_port, struct.pack("=I", 1))
        update(pin, "tcp_whitelist", tcp_port, allow)
        names = ("FRAG_FIRST", "FRAG_MIDDLE", "FRAG_LAST", "FRAG_PASS", "FRAG_DROP")

        def counts():
            return [counter(pin / "pkt_counters", COUNTER_NAMES.index(name)) for name in names]

        before = counts()
        proc = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, __file__, "--peer",
                                 host, str(udp_port), str(tcp_port)])
        try:
            data, addr = udp.recvfrom(8192)
            assert data == PAYLOAD, "listener did not receive the original UDP datagram"
            # Only conntrack can admit this response to the unlisted second port.
            reply.sendto(b"query", addr)
            assert reply.recvfrom(8192)[0] == PAYLOAD[::-1], "fragmented UDP reply corrupted"
            delta = [end - start for start, end in zip(before, counts())]
            assert delta == [2, 2, 2, 6, 0], (host, dict(zip(names, delta)))

            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5)
                assert conn.recv(1) == b"!"
                profile = struct.pack("=IIQQ", 1, 1, 1, 1)
                for ident, policy in enumerate((allow, profile, bytes(24)), start=1):
                    update(pin, "tcp_whitelist", tcp_port, allow)
                    first, last = tcp_fragments(conn, ident)
                    assert run_packet(pin, ifindex, first)[0] == XDP_PASS, (host, ident, "first")
                    update(pin, "tcp_whitelist", tcp_port, policy)
                    expected = XDP_PASS if policy == allow else XDP_DROP
                    assert run_packet(pin, ifindex, last)[0] == expected, (host, ident, "last")
                update(pin, "tcp_whitelist", tcp_port, allow)
                conn.sendall(b"!")
            assert proc.wait(timeout=5) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            update(pin, "udp_whitelist", udp_port, bytes(4))
            update(pin, "tcp_whitelist", tcp_port, bytes(24))
        print(f"{host}: UDP reassembly, conntrack replies and established TCP fragment policy passed")


def main(pin: Path, ns: str, iface: str) -> None:
    runtime = BpfRuntimeConfigMap(str(pin / "xdp_runtime_cfg"))
    fields, flags = runtime.get(), runtime.get_cfg_flags()
    assert fields is not None and flags is not None
    configure()
    try:
        assert runtime.set(fields, flags | XDP_CFG_FLAG_TRACKED_FRAGMENTS)
        for family, host in ((socket.AF_INET, "10.99.0.1"), (socket.AF_INET6, "2001:db8:99::1")):
            check_family(pin, ns, socket.if_nametoindex(iface), family, host)
    finally:
        assert runtime.set(fields, flags)
        runtime.close()
        configure(remove=True)


if __name__ == "__main__":
    if sys.argv[1] == "--peer":
        peer(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    else:
        main(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
