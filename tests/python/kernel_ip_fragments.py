"""Ordered fragment association contracts on a private, detached XDP program."""
from __future__ import annotations

import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

from auto_xdp.bpf.maps import (
    BpfRuntimeConfigMap, XDP_CFG_FLAG_BOGON_DISABLED,
    XDP_CFG_FLAG_ENDPOINT_POLICY, XDP_CFG_FLAG_TRACKED_FRAGMENTS,
)
from kernel_conntrack import update
from kernel_flood_paths import Counters, Program, XDP_DROP, XDP_PASS, header_constants
from kernel_packet_lengths import ethernet, ipv4, ipv6, udp
from kernel_packet_telemetry import checksum

PORT = 7739


def fragment(family, ident, start, body, more, *, proto=17, vlan=False, extra_flags=0):
    assert start % 8 == 0
    if family == 4:
        ip = bytearray(ipv4(proto, body))
        struct.pack_into("!HH", ip, 4, ident, (start // 8) | (int(more) << 13) | extra_flags)
        ip[10:12] = bytes(2)
        struct.pack_into("!H", ip, 10, checksum(ip[:20]))
    else:
        header = struct.pack("!BBHI", proto, 0, start | int(more) | extra_flags, ident)
        ip = ipv6(44, header + body)
    return ethernet(bytes(ip), family, padding=96, vlan=vlan)


def check(pin, iface):
    ifindex = socket.if_nametoindex(iface)
    program = Program(pin, ifindex)
    counts = Counters(pin, header_constants()[0])
    cfg = BpfRuntimeConfigMap(str(pin / "xdp_runtime_cfg"))
    fields, original = cfg.get(), cfg.get_cfg_flags()
    assert fields is not None and original is not None
    enabled = original | XDP_CFG_FLAG_TRACKED_FRAGMENTS

    def expect(packet, reason="FRAG_PASS"):
        names = (reason,) if reason in ("FRAG_PASS", "FRAG_DROP") else (reason, "FRAG_DROP")
        before = counts.read(*names)
        action = program.run(packet)
        delta = counts.delta(before)
        assert action == (XDP_PASS if reason == "FRAG_PASS" else XDP_DROP), (reason, action, delta)
        assert all(n == 1 for n in delta.values()), (reason, delta)

    def authorize(allowed):
        update(pin, "udp_whitelist", PORT, struct.pack("=I", int(allowed)))

    def guard(present):
        key = struct.pack("=II", 3, PORT)
        subprocess.run(["bpftool", "map", "update" if present else "delete",
                        "pinned", str(pin / "frag_handlers"), "key", "hex",
                        *key.hex(" ").split(), *(["value", "1", "0", "0", "0"] if present else [])],
                       check=True)

    def pieces(ident, vlan=False):
        return (fragment(family, ident, 0, data[:16], True, vlan=vlan),
                fragment(family, ident, 16, data[16:32], True, vlan=vlan),
                fragment(family, ident, 32, data[32:], False, vlan=vlan))

    try:
        authorize(True)
        for family in (4, 6):
            data = udp(PORT, family, bytes(range(35)))
            first, middle, last = pieces(1)
            assert cfg.set(fields, original)
            positions = counts.read("FRAG_FIRST", "FRAG_MIDDLE", "FRAG_LAST")
            for item in (first, middle, last):
                expect(item, "FRAG_DROP")
            assert counts.delta(positions) == dict.fromkeys(positions, 1)
            assert cfg.set(fields, enabled)

            # A later fragment has no ports. Neither a missing first piece,
            # a gap, a duplicate nor an overlap can advance the byte cursor.
            expect(middle, "FRAG_STATE_MISS")
            expect(first)
            expect(first, "FRAG_STATE_MISS")
            expect(last, "FRAG_STATE_MISS")
            expect(fragment(family, 1, 8, data[8:24], True), "FRAG_STATE_MISS")
            expect(pieces(2)[1], "FRAG_STATE_MISS")
            expect(pieces(1, True)[1], "FRAG_STATE_MISS")
            other = Program(pin, socket.if_nametoindex("lo"))
            assert other.run(middle) == XDP_DROP
            os.close(other.fd)
            expect(middle)
            expect(middle, "FRAG_STATE_MISS")
            expect(fragment(family, 1, 32, data[32:-1], False), "FRAG_INVALID")
            expect(fragment(family, 1, 32, data[32:] + b"x", False), "FRAG_INVALID")
            expect(last)
            expect(last, "FRAG_STATE_MISS")

            first, middle, last = pieces(3, True)
            expect(first)
            wrong_tag = middle[:14] + b"\x00\x08" + middle[16:]
            expect(wrong_tag, "FRAG_STATE_MISS")
            expect(middle)
            expect(last)

            first, middle, last = pieces(4)
            authorize(False)
            expect(first, "PORT_NOT_AUTHORIZED")
            authorize(True)
            expect(middle, "FRAG_STATE_MISS")
            expect(first)
            authorize(False)
            expect(middle, "PORT_NOT_AUTHORIZED")
            authorize(True)
            assert cfg.set(fields, enabled | XDP_CFG_FLAG_ENDPOINT_POLICY)
            expect(middle, "PORT_NOT_AUTHORIZED")
            assert cfg.set(fields, enabled)
            guard(True)
            expect(middle, "FRAG_PROTECTED")
            expect(pieces(5)[0], "FRAG_PROTECTED")
            guard(False)
            # The rate budget must apply to continuations, not just the first.
            update(pin, "udp_port_policies", PORT, struct.pack("=6I", 0, 1, 32, 128, 0, 0))
            dropped = counts.read("UDP_DROP")
            expect(middle, "UDP_AGG_RATE_DROP")
            assert counts.delta(dropped) == {"UDP_DROP": 1}
            update(pin, "udp_port_policies", PORT, bytes(24))
            assert cfg.set(fields, original)
            expect(last, "FRAG_DROP")
            assert cfg.set(fields, enabled)

            for body in (b"", data[:7], data[:9], bytes(16), udp(PORT, family),
                         udp(PORT, family, length=15) + bytes(8)):
                expect(fragment(family, 6, 0, body, True), "FRAG_INVALID")
            expect(fragment(family, 6, 65528, bytes(8), False), "FRAG_INVALID")
            expect(fragment(family, 6, 0, data[:16], True, extra_flags=0x4000 if family == 4 else 2),
                   "FRAG_INVALID")
            expect(fragment(family, 6, 0, data[:16], True, proto=6), "FRAG_INVALID")
            expect(fragment(family, 6, 0, data[:16], True, proto=47), "FRAG_INVALID")

            if family == 4:
                assert cfg.set(fields, enabled & ~XDP_CFG_FLAG_BOGON_DISABLED)
                expect(first, "BOGON_DROP")
                assert cfg.set(fields, enabled)
                corrupt = bytearray(pieces(7)[0])
                corrupt[24] ^= 1
                expect(bytes(corrupt), "FRAG_INVALID")
            else:
                # Atomic packets are complete and cannot touch a live cursor.
                atom = fragment(6, 7, 0, data, False)
                first, middle, last = pieces(7)
                expect(first)
                atomic = counts.read("FRAG_ATOMIC")
                expect(atom)
                assert counts.delta(atomic) == {"FRAG_ATOMIC": 1}
                expect(middle)
                expect(last)
                expect(fragment(6, 8, 0, data[:16], False), "FRAG_INVALID")
                expect(fragment(6, 8, 0, data[:16], True, proto=44), "FRAG_INVALID")
                ext = bytes((44, 0)) + bytes(6) + struct.pack("!BBHI", 17, 0, 1, 9)
                expect(ethernet(ipv6(0, ext + data[:16]), 6), "FRAG_INVALID")
                guard(True)
                expect(atom, "FRAG_PROTECTED")
                guard(False)
            print(f"IPv{family} policy, bounds, order and association isolation passed")

        # The first fragment can arrive on a different receive queue from
        # the rest. Exercise the exact piece limit across all available CPUs.
        affinity = os.sched_getaffinity(0)
        cpus = sorted(affinity)
        try:
            for pieces_total in (128, 129):
                segment = udp(PORT, 6, bytes((pieces_total - 1) * 8))
                for index in range(128):
                    if index < len(cpus):
                        os.sched_setaffinity(0, {cpus[index]})
                    start = index * 8
                    item = fragment(6, pieces_total, start, segment[start:start + 8],
                                    index + 1 < pieces_total)
                    expect(item, "FRAG_STATE_MISS" if index == 127 and pieces_total > 128 else "FRAG_PASS")
        finally:
            os.sched_setaffinity(0, affinity)
        print("128-piece limit and shared fragment state passed")

        first, middle, last = pieces(10)
        expect(first)
        time.sleep(2.1)
        expect(middle, "FRAG_STATE_MISS")
        expect(first)
        expect(middle)
        expect(last)
        print("Expired state rejected, datagram ID reusable after expiry")
    finally:
        assert cfg.set(fields, original)
        cfg.close()
        os.close(program.fd)
        os.close(counts.map.fd)


if __name__ == "__main__":
    check(Path(sys.argv[1]), sys.argv[2])
