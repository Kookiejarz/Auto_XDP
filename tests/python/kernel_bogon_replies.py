"""Bogon-source policy for both backends, on a real kernel.

A private or reserved source is refused when it starts a conversation, never
when it answers one this host started or when the operator trusts it. A source
that is never valid on the wire is refused in every case. IPv6 neighbour
discovery keeps working although it uses link-local sources by design.

Run only through tests/bash/test_integration.sh inside its private fixture.
"""
from __future__ import annotations

from contextlib import contextmanager
import ipaddress
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

from kernel_conntrack import receive, remote, request, send_udp, update
from kernel_packet_telemetry import checksum, counter, run_packet

XDP_DROP, XDP_PASS = 1, 2
CNT_BOGON_DROP, CNT_PORT_NOT_AUTHORIZED = 27, 46
HOST4, PEER4, HOST6 = "10.99.0.1", "10.99.0.2", "2001:db8:99::1"
ULA_HOST, ULA_PEER = "fd00:99::1", "fd00:99::2"
TCP_PORT, UDP_PORT, CLOSED_PORT = 7713, 7714, 7715


def packed(address: str) -> bytes:
    return ipaddress.ip_address(address).packed


def frame(source: str, protocol: int, segment: bytes) -> bytes:
    """One Ethernet frame from `source` to this host, IPv4 or IPv6 by its address."""
    src = packed(source)
    if len(src) == 4:
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 7, 0, 64, protocol, 0, src, packed(HOST4))
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        return bytes.fromhex("0200000000010200000000020800") + ip + segment
    ip = struct.pack("!IHBB16s16s", 6 << 28, len(segment), protocol, 64, src, packed(HOST6))
    return bytes.fromhex("02000000000102000000000286dd") + ip + segment


def udp(dport: int, sport: int = 40123) -> bytes:
    return struct.pack("!HHHH", sport, dport, 13, 0) + b"probe"


def tcp_syn(dport: int) -> bytes:
    return struct.pack("!HHIIHHHH", 40123, dport, 1, 0, (5 << 12) | 0x02, 65535, 0, 0)


def icmp(kind: int, body: bytes = bytes(28)) -> bytes:
    return struct.pack("!BBHI", kind, 0, 0, 0) + body


def trust(pin: Path, cidr: str, present: bool = True) -> None:
    network = ipaddress.ip_network(cidr)
    name = "trusted_ipv4" if network.version == 4 else "trusted_ipv6"
    key = (struct.pack("<I", network.prefixlen) + network.network_address.packed).hex(" ").split()
    command = ["bpftool", "map", "update" if present else "delete", "pinned", str(pin / name), "key", "hex", *key]
    subprocess.run(command + (["value", "hex", "01", "00", "00", "00"] if present else []), check=present,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def expect(pin: Path, ifindex: int, what: str, packet: bytes, verdict: int, reason: int | None = None) -> None:
    before = counter(pin / "pkt_counters", reason) if reason is not None else 0
    actual, _ = run_packet(pin, ifindex, packet)
    assert actual == verdict, f"{what}: XDP returned {actual}, expected {verdict}"
    if reason is not None:
        assert counter(pin / "pkt_counters", reason) > before, f"{what}: not counted under reason {reason}"


def verdicts(pin: Path, ifindex: int) -> None:
    """The policy for single packets. Every refused case would pass without the filter."""
    update(pin, "tcp_whitelist", TCP_PORT, struct.pack("<IIQQ", 1, 0, 0, 0))
    update(pin, "udp_whitelist", UDP_PORT, struct.pack("<I", 1))
    families = [
        # private source, public control, trusted network, never-valid sources and the trust that covers them
        ("10.250.1.1", "198.51.100.7", "10.250.0.0/16", 1, 3,
         [("127.0.0.1", "127.0.0.0/8"), ("224.0.0.251", "224.0.0.0/4"),
          ("0.1.2.3", "0.0.0.0/8"), ("240.0.0.1", "240.0.0.0/4")]),
        ("fd00:250::1", "2001:db8:250::1", "fd00:250::/64", 58, 1,
         [("::1", "::1/128"), ("ff02::1", "ff00::/8"), ("::ffff:10.0.0.1", "::ffff:0:0/96")]),
    ]
    for private, public, trusted, icmp_protocol, unreachable, martians in families:
        probes = [("UDP", 17, udp(UDP_PORT)), ("TCP SYN", 6, tcp_syn(TCP_PORT)),
                  ("ICMP error", icmp_protocol, icmp(unreachable))]
        for name, protocol, segment in probes:
            expect(pin, ifindex, f"{name} from public {public}", frame(public, protocol, segment), XDP_PASS)
            expect(pin, ifindex, f"{name} from private {private}", frame(private, protocol, segment),
                   XDP_DROP, CNT_BOGON_DROP)
        trust(pin, trusted)
        try:
            for name, protocol, segment in probes:
                expect(pin, ifindex, f"{name} from trusted {private}", frame(private, protocol, segment), XDP_PASS)
            expect(pin, ifindex, f"trusted {private} to a closed port", frame(private, 17, udp(CLOSED_PORT)),
                   XDP_DROP, CNT_PORT_NOT_AUTHORIZED)
        finally:
            trust(pin, trusted, present=False)
        for martian, cover in martians:
            trust(pin, cover)
            try:
                for name, protocol, segment in probes[:2]:
                    expect(pin, ifindex, f"{name} from never-valid {martian}, although trusted",
                           frame(martian, protocol, segment), XDP_DROP, CNT_BOGON_DROP)
            finally:
                trust(pin, cover, present=False)
    # The address lists themselves: every range, and the first address past each.
    for source in ("10.0.0.1", "10.255.255.254", "100.64.0.1", "100.127.255.254", "169.254.0.1",
                   "172.16.0.1", "172.31.255.254", "192.168.0.1", "192.168.255.254",
                   "0.0.0.1", "127.255.255.254", "224.0.0.1", "239.255.255.254", "240.0.0.1", "255.255.255.255",
                   "fc00::1", "fdff:ffff::1", "fe80::1", "febf:ffff::1",
                   "::", "::1", "::ffff:198.51.100.7", "ff00::1", "ffff::1"):
        expect(pin, ifindex, f"UDP from bogon {source}", frame(source, 17, udp(UDP_PORT)), XDP_DROP, CNT_BOGON_DROP)
        expect(pin, ifindex, f"TCP SYN from bogon {source}", frame(source, 6, tcp_syn(TCP_PORT)),
               XDP_DROP, CNT_BOGON_DROP)
    for source in ("9.255.255.254", "11.0.0.1", "100.63.255.254", "100.128.0.1", "169.253.255.254", "169.255.0.1",
                   "172.15.255.254", "172.32.0.1", "192.167.255.254", "192.169.0.1",
                   "1.0.0.1", "126.255.255.254", "128.0.0.1", "223.255.255.254",
                   "fbff::1", "fe00::1", "fe7f:ffff::1", "fec0::1", "feff::1",
                   "::2", "::1:0:0:1", "0:0:0:1::1", "::fffe:1.2.3.4", "1::", "2001:db8::1"):
        expect(pin, ifindex, f"UDP from ordinary {source}", frame(source, 17, udp(UDP_PORT)), XDP_PASS)
        expect(pin, ifindex, f"TCP SYN from ordinary {source}", frame(source, 6, tcp_syn(TCP_PORT)), XDP_PASS)
    # Neighbour discovery: duplicate address detection asks from ::, a neighbour from fe80::.
    solicitation = icmp(135, packed(HOST6))
    for source in ("::", "fe80::1"):
        expect(pin, ifindex, f"neighbour solicitation from {source}", frame(source, 58, solicitation), XDP_PASS)


def reply_frames(pin: Path, ifindex: int) -> None:
    """A conntrack entry vouches for a private peer, never for a never-valid source."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((HOST4, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(HOST4))
        port = sock.getsockname()[1]
        sock.sendto(b"query", (PEER4, 5353))
        sock.sendto(b"query", ("224.0.0.251", 5353))
        expect(pin, ifindex, "reply from the private peer this host asked",
               frame(PEER4, 17, udp(port, sport=5353)), XDP_PASS)
        expect(pin, ifindex, "'reply' from a multicast source this host sent to",
               frame("224.0.0.251", 17, udp(port, sport=5353)), XDP_DROP, CNT_BOGON_DROP)
        expect(pin, ifindex, "private peer answering from another port",
               frame(PEER4, 17, udp(port, sport=5354)), XDP_DROP, CNT_BOGON_DROP)


@contextmanager
def unique_local_addresses(ns: str, veth: str, veth_in: str):
    """The fixture's IPv6 prefix is not a bogon; add unique-local addresses for the test."""
    subprocess.run(["ip", "-6", "addr", "add", f"{ULA_HOST}/64", "dev", veth, "nodad"], check=True)
    subprocess.run(["ip", "netns", "exec", ns, "ip", "-6", "addr", "add", f"{ULA_PEER}/64",
                    "dev", veth_in, "nodad"], check=True)
    try:
        time.sleep(0.2)
        yield
    finally:
        subprocess.run(["ip", "-6", "addr", "del", f"{ULA_HOST}/64", "dev", veth])
        subprocess.run(["ip", "netns", "exec", ns, "ip", "-6", "addr", "del", f"{ULA_PEER}/64", "dev", veth_in])


def replies(ns: str, family: int, local: str, other: str) -> None:
    """TCP and UDP answers from a bogon peer to connections opened here."""
    with remote(ns, family, socket.SOCK_STREAM, other) as (proc, port), \
            socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((local, 0))
        sock.settimeout(3)
        request(proc, "accept")
        sock.connect((other, port))  # the SYN-ACK comes from the bogon source
        assert receive(proc)
        request(proc, "send", "tcp-reply")
        receive(proc)
        assert sock.recv(4096) == b"tcp-reply"
    with remote(ns, family, socket.SOCK_DGRAM, other) as (proc, port), \
            socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.bind((local, 0))
        sock.settimeout(3)
        request(proc, "recv")
        sock.sendto(b"request", (other, port))
        data, wire_target = receive(proc)
        assert data == "request"
        send_udp(proc, "udp-reply", wire_target)
        assert sock.recv(4096) == b"udp-reply"


def probe(ns: str, dest: str, port: int) -> bool:
    """True when a SYN from the namespace is answered (accepted or reset)."""
    family = "AF_INET6" if ":" in dest else "AF_INET"
    code = (f"import socket,sys\ns=socket.socket(socket.{family},socket.SOCK_STREAM)\ns.settimeout(0.8)\n"
            f"try:\n s.connect(({dest!r},{port}))\nexcept ConnectionRefusedError:\n pass\n"
            "except OSError:\n sys.exit(1)\n")
    return subprocess.run(["ip", "netns", "exec", ns, sys.executable, "-c", code]).returncode == 0


def link_local(ns: str, device: str) -> tuple[str, bytes]:
    # Earlier fixtures bounce the link; its address is unusable until
    # duplicate address detection has finished.
    deadline = time.monotonic() + 6
    while True:
        out = subprocess.run(["ip", "netns", "exec", ns, "ip", "-j", "addr", "show", "dev", device],
                             capture_output=True, text=True, check=True).stdout
        link = json.loads(out)[0]
        ready = [item["local"] for item in link["addr_info"]
                 if item["family"] == "inet6" and item["scope"] == "link" and not item.get("tentative")]
        if ready:
            return ready[0], bytes.fromhex(link["address"].replace(":", ""))
        assert time.monotonic() < deadline, f"{device} has no usable link-local address"
        time.sleep(0.2)


SOLICIT = r"""
import socket, struct, sys, time
source, device, target, mac = sys.argv[1], sys.argv[2], sys.argv[3], bytes.fromhex(sys.argv[4])
scope = socket.if_nametoindex(device)
sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, scope)
sock.bind((source, 0, 0, scope))
packed = socket.inet_pton(socket.AF_INET6, target)
# Neighbour Solicitation (135) with a source link-layer address option.
message = struct.pack("!BBHI", 135, 0, 0, 0) + packed + bytes([1, 1]) + mac
group = "ff02::1:ff" + packed[13:14].hex() + ":" + packed[14:16].hex()
sock.settimeout(0.5)
deadline = time.monotonic() + 3
while time.monotonic() < deadline:
    sock.sendto(message, (group, 0, 0, scope))
    try:
        data, _ = sock.recvfrom(1500)
    except TimeoutError:
        continue
    if data[0] == 136 and data[8:24] == packed:   # Neighbour Advertisement for the target
        sys.exit(0)
sys.exit(1)
"""


def neighbour_discovery_from_link_local(ns: str, device: str, target: str) -> bool:
    source, mac = link_local(ns, device)
    return subprocess.run(["ip", "netns", "exec", ns, sys.executable, "-c", SOLICIT,
                           source, device, target, mac.hex()]).returncode == 0


def xdp(pin: Path, ns: str, veth: str, veth_in: str) -> None:
    from auto_xdp.bpf.conntrack import configure
    ifindex = socket.if_nametoindex(veth)
    configure()
    try:
        verdicts(pin, ifindex)
        print("single packets: private, trusted, never-valid and neighbour-discovery sources judged as expected")
        reply_frames(pin, ifindex)
        replies(ns, socket.AF_INET, HOST4, PEER4)
        print("IPv4: replies from a private peer admitted, never-valid 'reply' dropped")
        with unique_local_addresses(ns, veth, veth_in):
            replies(ns, socket.AF_INET6, ULA_HOST, ULA_PEER)
            assert not probe(ns, ULA_HOST, TCP_PORT), "unique-local source reached an authorized port"
            print("IPv6: replies from a unique-local peer admitted, its own connection attempt dropped")
    finally:
        configure(remove=True)


def nftables(ns: str, veth: str, veth_in: str, host4: str, peer4: str, host6: str) -> None:
    from auto_xdp import config as cfg
    from auto_xdp.backends.nftables import NftablesBackend
    from auto_xdp.state import DesiredState, EndpointPolicy

    cfg.NFT_FAMILY, cfg.NFT_TABLE = "inet", "axdp_integ"
    cfg.BOGON_FILTER_ENABLED = True
    cfg.SLOT_DEFAULT_ACTION = "drop"
    endpoint = ("tcp", "*", 7707, "public")
    backend = NftablesBackend()

    def apply(trusted: set[str], bogon: bool = True) -> None:
        result = backend.reconcile(DesiredState(
            endpoint_policies={endpoint: EndpointPolicy(allow=True, reason="test grant")},
            bogon_filter_enabled=bogon, trusted_cidrs=trusted), dry_run=False)
        assert result.successful, result

    try:
        apply(set())
        assert not probe(ns, host4, 7707), "bogon source reached an authorized port"
        replies(ns, socket.AF_INET, host4, peer4)
        if not neighbour_discovery_from_link_local(ns, veth_in, host6):
            for command in (["nft", "list", "chain", "inet", "axdp_integ", "input"],
                            ["ip", "-d", "link", "show"], ["ip", "-6", "addr", "show"],
                            ["ip", "netns", "exec", ns, "ip", "-6", "addr", "show"],
                            ["bpftool", "net", "show"]):
                done = subprocess.run(command, capture_output=True, text=True)
                print("$", " ".join(command), "\n", done.stdout[-3500:], done.stderr[-500:], file=sys.stderr)
            raise AssertionError("neighbour solicitation from a link-local source was not answered")
        with unique_local_addresses(ns, veth, veth_in):
            assert not probe(ns, ULA_HOST, 7707), "unique-local source reached an authorized port"
            replies(ns, socket.AF_INET6, ULA_HOST, ULA_PEER)
            apply({"10.99.0.0/24", "fd00:99::/64"})
            assert probe(ns, ULA_HOST, 7707), "trusted unique-local source was dropped as a bogon"
            assert not probe(ns, ULA_HOST, 7708), "trusted unique-local source reached a closed port"
        assert probe(ns, host4, 7707), "trusted private source was dropped as a bogon"
        assert not probe(ns, host4, 7708), "trusted source reached a closed port"
        print("nftables: bogon drop, reply admission, neighbour discovery and trust exemption passed, IPv4 and IPv6")
    finally:
        try:
            apply(set(), bogon=False)  # the ruleset the packet-path test leaves for later tests
        finally:
            backend.close()


if __name__ == "__main__":
    if sys.argv[1] == "xdp":
        xdp(Path(sys.argv[2]), *sys.argv[3:6])
    elif sys.argv[1] == "nftables":
        nftables(*sys.argv[2:8])
    else:
        raise SystemExit(f"unknown mode: {sys.argv[1]}")
