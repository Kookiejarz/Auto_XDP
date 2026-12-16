"""Established TCP scope cache tests in the integration suite's private netns."""
from contextlib import closing
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys

from auto_xdp.admin.handlers import _set_handler_marker
from auto_xdp.bpf.conntrack import configure
from auto_xdp.bpf.maps import (
    BpfEndpointScopeMap, BpfRuntimeConfigMap, XDP_CFG_FLAG_ENDPOINT_POLICY,
)
from auto_xdp.bpf.syscall import map_max_entries
from kernel_flood_paths import Map, Program, XDP_DROP, XDP_PASS, pin_to
from kernel_handler_dispatch import connection, update
from kernel_packet_lengths import ethernet
from kernel_packet_telemetry import checksum, counter


def ack(family, src, dst, sport, dport):
    tcp = struct.pack("!HHIIHHHH", sport, dport, 1, 1, 0x5010, 4096, 0, 0)
    if family == socket.AF_INET:
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0, src, dst)
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
        pseudo = src + dst + struct.pack("!BBH", 0, 6, 20)
    else:
        header = struct.pack("!IHBB16s16s", 6 << 28, 20, 6, 64, src, dst)
        pseudo = src + dst + struct.pack("!I3xB", 20, 6)
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    return ethernet(header + tcp, 4 if family == socket.AF_INET else 6, padding=60)


def check(pin, ns, iface, local4, other4, local6, other6):
    configure()
    cpu = min(os.sched_getaffinity(0))
    pin_to(cpu)
    ifindex = socket.if_nametoindex(iface)
    program = Program(pin, ifindex)
    wrong_interface = Program(pin, socket.if_nametoindex("lo"))
    cache = Map(pin / "tcp_fast", 56, per_cpu=True)
    hints = Map(pin / "tcp_fast_ports", 65536)
    epoch = Map(pin / "tcp_scope_epoch", 8)
    try:
        with closing(BpfRuntimeConfigMap(str(pin / "xdp_runtime_cfg"))) as runtime, \
             closing(BpfEndpointScopeMap(str(pin / "endpoint_scopes"),
                                          epoch_path=str(pin / "tcp_scope_epoch"),
                                          port_hints_path=str(pin / "tcp_fast_ports"))) as scope:
            assert runtime.set(runtime.get(), runtime.get_cfg_flags() | XDP_CFG_FLAG_ENDPOINT_POLICY)
            for family, local, other in ((socket.AF_INET, local4, other4), (socket.AF_INET6, local6, other6)):
                port = 43100 + family
                key = struct.pack("=I", port)
                src, dst = (socket.inet_pton(family, address) for address in (other, local))
                wildcard = struct.pack("=IHBB16s", ifindex, port, 6, family, bytes(16))
                exact = struct.pack("=IHBB16s", ifindex, port, 6, family, dst)
                allow = struct.pack("=IIQQ", 1, 0, 1, 0)
                update(pin, "tcp_whitelist", key, allow)
                assert scope.set(wildcard, 1) and scope.verify() == 0
                scope.publish_tcp_epoch()
                first = epoch.read()
                assert first != bytes(8)
                with connection(ns, family, socket.SOCK_STREAM, local, other, port) as (reply, _, conn):
                    reply()
                    sport = conn.getpeername()[1]
                    frame = ack(family, src, dst, sport, port)
                    reverse = ack(family, dst, src, port, sport)
                    # Reset after socket setup. Missing hints must still let an
                    # established service on a high port populate its cache.
                    hints.write(bytes(65536))
                    assert program.run(reverse) == XDP_PASS
                    assert hints.read()[sport] == 0
                    assert program.run(frame, 3) == XDP_PASS
                    assert hints.read()[port] == 1
                    assert any(cache.read(slot)[cpu*56:cpu*56+8] == first
                               for slot in range(map_max_entries(cache.fd)))
                    # A port that used to serve inbound traffic can later be a
                    # local client port. It still needs an actual CT reply.
                    marked = bytearray(hints.read())
                    marked[sport] = 1
                    hints.write(bytes(marked))
                    assert program.run(reverse) == XDP_PASS
                    assert wrong_interface.run(frame) == XDP_DROP
                    update(pin, "tcp_whitelist", key, bytes(24))
                    assert program.run(frame) == XDP_DROP
                    update(pin, "tcp_whitelist", key, struct.pack("=IIQQ", 1, 9, 2, 3))
                    assert program.run(frame) == XDP_DROP, "missing required profile"
                    update(pin, "tcp_whitelist", key, allow)
                    assert program.run(frame) == XDP_PASS
                    calls = counter(pin / "pkt_counters", 22)
                    _set_handler_marker(pin / "frag_handlers", 2, port, 1)
                    assert program.run(frame) == XDP_PASS
                    assert counter(pin / "pkt_counters", 22) > calls, "new handler was skipped"
                    _set_handler_marker(pin / "frag_handlers", 2, port, None)
                    assert program.run(frame) == XDP_PASS
                    # The cache contains a previously established tuple. Force
                    # classification again after removing its Linux CT entry.
                    # This fixture has no cookie program, so dispatch increments
                    # the tail-call miss counter and returns to normal policy.
                    update(pin, "sync_run_cfg", bytes(4), struct.pack("=IIIIQ", 1, 90, 200, 1000, 0))
                    update(pin, "tcp_port_cfg", key, struct.pack("=8I", 0, 0, 2, 32, 128, 0, 0, 0))
                    misses = counter(pin / "pkt_counters", 44)
                    assert program.run(frame) == XDP_PASS
                    assert counter(pin / "pkt_counters", 44) == misses
                    subprocess.run(["conntrack", "-D", "-f", "ipv4" if family == socket.AF_INET else "ipv6",
                                    "-p", "tcp", "-s", other, "-d", local,
                                    "--sport", str(sport), "--dport", str(port)], check=True)
                    assert program.run(reverse) == XDP_DROP, "stale port hint granted a reply"
                    hints.write(bytes(65536))
                    assert program.run(reverse) == XDP_DROP, "missing port hint granted a reply"
                    hints.write(bytes(marked))
                    assert program.run(frame) == XDP_PASS
                    assert counter(pin / "pkt_counters", 44) > misses, "stale tuple skipped cookie validation"
                    update(pin, "sync_run_cfg", bytes(4), bytes(24))
                    # New exact deny must shadow the cached wildcard immediately.
                    assert scope.set(exact, 0) and epoch.read() == bytes(8)
                    assert program.run(frame) == XDP_DROP
                    assert scope.verify() == 0
                    scope.publish_tcp_epoch()
                    assert epoch.read() not in (first, bytes(8))
                    assert hints.read()[port] == 0 and hints.read()[sport] == 0
                    assert program.run(frame) == XDP_DROP
                    assert scope.delete(exact) and epoch.read() == bytes(8)
                    assert program.run(frame) == XDP_PASS
                    assert scope.delete(wildcard)
                    assert program.run(frame) == XDP_DROP
                print(f"{local}: established cache, interface, port, profile, handler and scope changes passed")
    finally:
        for resource in (program, wrong_interface, cache, hints, epoch):
            os.close(resource.fd)
        configure(remove=True)


if __name__ == "__main__":
    check(Path(sys.argv[1]), *sys.argv[2:])
