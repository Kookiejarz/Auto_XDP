"""Flood-path contracts on a real kernel: the per-CPU packet-event budget and
the ICMP token bucket's lock-free drop path.

Both are shortcuts, so the tests hold them to what the long path does: every
verdict and every drop counter is exact, and only the number of event records
is bounded.

BPF_PROG_TEST_RUN executes on the calling CPU and both shortcuts keep per-CPU
state, so each calling thread pins itself to a CPU. Assertions that depend
on elapsed time are derived from clock readings taken around each run, never
from how long this script is assumed to take. Run only through
tests/bash/test_integration.sh, with the fixture's veth detached so that no
live packet touches the state under test.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import os
from pathlib import Path
import re
import socket
import struct
from threading import Barrier
import time

from auto_xdp.bpf.maps import BpfRuntimeConfigMap
from auto_xdp.bpf.syscall import BPF_MAP_LOOKUP_ELEM, BPF_MAP_UPDATE_ELEM, bpf, obj_get
from kernel_icmp_conntrack import frame as icmp_frame
from kernel_packet_telemetry import SPORT, check_event, frame, tcp_frame
from pkt_relay import RingBufReader

ROOT = Path(__file__).resolve().parents[2]
BPF_PROG_TEST_RUN = 10
XDP_DROP, XDP_PASS = 1, 2
XDP_CFG_FLAG_DROP_EVENTS_DISABLED = 1 << 2
NS_PER_SEC = 10**9
MS = 10**6
# The program's clock and ours are the same CLOCK_MONOTONIC, read by different
# kernel paths; allow for that when a deadline falls next to a reading.
CLOCK_SLACK_NS = 20_000
# The event budget's window opens on the tick-granular clock, which lags the
# precise one by up to a tick: 10 ms at the lowest CONFIG_HZ in use.
TICK_SLACK_NS = 10 * MS
# icmp_rate_limit(): a recorded deadline is never further ahead than this.
ICMP_DENY_RECHECK_NS = 100 * MS
PEER4, HOST4 = "10.99.0.2", "10.99.0.1"
PEER6, HOST6 = "2001:db8:99::2", "2001:db8:99::1"


def monotonic_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def header_constants() -> tuple[dict[str, int], int, int, int]:
    """Counter ids, then the drop budget, allow budget and window (ns) of telemetry.h."""
    counters = {name: int(value) for name, value in re.findall(
        r"\bCNT_(\w+)\s*=\s*(\d+)", (ROOT / "bpf/include/counters.h").read_text())}
    telemetry = (ROOT / "bpf/include/telemetry.h").read_text()
    budget = int(re.search(r"#define EVENT_BUDGET_PER_WINDOW\s+(\d+)U", telemetry).group(1))
    allow = int(re.search(r"#define EVENT_BUDGET_ALLOW_PER_WINDOW\s+(\d+)U", telemetry).group(1))
    window = re.search(r"#define EVENT_BUDGET_WINDOW_NS\s+(\w+)", telemetry).group(1)
    return counters, budget, allow, NS_PER_SEC if window == "NS_PER_SEC" else int(window.rstrip("UL"))


def possible_cpus() -> int:
    last = Path("/sys/devices/system/cpu/possible").read_text().strip().split(",")[-1]
    return int(last.split("-")[-1]) + 1


class Program:
    """Run one frame through the pinned program on the current CPU."""

    def __init__(self, pin: Path, ifindex: int) -> None:
        self.fd = obj_get(str(pin / "prog"))
        self.ifindex = ifindex

    def run(self, packet: bytes, repeat: int = 1) -> int:
        data = ctypes.create_string_buffer(packet, len(packet))
        # xdp_md: data, data_end, data_meta, ingress_ifindex, rx_queue_index, egress_ifindex.
        context = ctypes.create_string_buffer(struct.pack("<6I", 0, len(packet), 0, self.ifindex, 0, 0), 24)
        attr = ctypes.create_string_buffer(128)
        struct.pack_into("=IIIIQQIIIIQQ", attr, 0, self.fd, 0, len(packet), 0, ctypes.addressof(data), 0,
                         repeat, 0, len(context), 0, ctypes.addressof(context), 0)
        bpf(BPF_PROG_TEST_RUN, attr)
        return struct.unpack_from("=I", attr, 4)[0]


class Map:
    """Key-zero-capable raw access to one pinned array map."""

    def __init__(self, path: Path, value_size: int, per_cpu: bool = False) -> None:
        self.fd = obj_get(str(path))
        self.cpus = possible_cpus() if per_cpu else 1
        self.value = ctypes.create_string_buffer(value_size * self.cpus)
        self.key = ctypes.create_string_buffer(4)

    def _attr(self, key: int) -> ctypes.Array:
        struct.pack_into("=I", self.key, 0, key)
        attr = ctypes.create_string_buffer(128)
        struct.pack_into("=I4xQQQ", attr, 0, self.fd, ctypes.addressof(self.key), ctypes.addressof(self.value), 0)
        return attr

    def read(self, key: int = 0) -> bytes:
        bpf(BPF_MAP_LOOKUP_ELEM, self._attr(key))
        return self.value.raw

    def write(self, data: bytes, key: int = 0) -> None:
        assert len(data) == len(self.value)
        ctypes.memmove(self.value, data, len(data))
        bpf(BPF_MAP_UPDATE_ELEM, self._attr(key))


class Counters:
    def __init__(self, pin: Path, ids: dict[str, int]) -> None:
        self.map = Map(pin / "pkt_counters", 8, per_cpu=True)
        self.ids = ids

    def read(self, *names: str) -> dict[str, int]:
        return {name: sum(struct.unpack(f"={self.map.cpus}Q", self.map.read(self.ids[name]))) for name in names}

    def delta(self, before: dict[str, int]) -> dict[str, int]:
        after = self.read(*before)
        return {name: after[name] - before[name] for name in before}


def pin_to(cpu: int) -> None:
    os.sched_setaffinity(0, {cpu})


# ---------------------------------------------------------------------------
# Packet-event budget
# ---------------------------------------------------------------------------
EVENT_COUNTERS = ("EVENT_EMITTED", "EVENT_RATE_LIMITED", "EVENT_ALLOW_RATE_LIMITED", "EVENT_LOST",
                  "EVENT_SUPPRESSED", "PORT_NOT_AUTHORIZED", "UDP_DROP", "FRAG_DROP", "TCP_NEW_ALLOW")
CLOSED_PORT = 7791
OPEN_PORT = 7792


def check_events(pin: Path, ifindex: int) -> None:
    ids, budget, allow_budget, window_ns = header_constants()
    cpus = sorted(os.sched_getaffinity(0))
    pin_to(cpus[0])
    program, counters = Program(pin, ifindex), Counters(pin, ids)
    reader = RingBufReader(str(pin / "pkt_ringbuf"))
    payload = b"flood-path-contract"
    datagram = struct.pack("!HHHH", SPORT, CLOSED_PORT, 8 + len(payload), 0) + payload
    # The closed-port drop is decided after the program read its clock and
    # stamps its event with that reading; the fragment drop holds no clock
    # value and reads one only for a record it writes.
    closed, fragment = frame(17, datagram), bytearray(frame(17, datagram))
    struct.pack_into("!H", fragment, 14 + 6, 0x2000)  # More Fragments
    fragment = bytes(fragment)
    # A new connection to an open port is admitted and reported as an allow
    # event. No per-port policy exists, so no SYN rate limit applies.
    syn = tcp_frame(OPEN_PORT, 0x02)
    policy = Map(pin / "tcp_whitelist", 24)
    policy.write(struct.pack("<IIQQ", 1, 0, 0, 0), OPEN_PORT)
    state = Map(pin / "evt_budget", 24, per_cpu=True)
    new_window = window_ns / NS_PER_SEC + 0.15
    extra = 500

    def burst(packet: bytes, repeat: int,
              expected: int = XDP_DROP) -> tuple[dict[str, int], list[bytes], int, int]:
        assert not list(reader.drain()), "unexpected event before a controlled burst"
        before = counters.read(*EVENT_COUNTERS)
        started = monotonic_ns()
        verdict = program.run(packet, repeat)
        ended = monotonic_ns()
        assert verdict == expected, f"XDP returned {verdict}, expected {expected}"
        return counters.delta(before), list(reader.drain()), started, ended

    def expect(delta: dict[str, int], **wanted: int) -> None:
        wanted = {name: wanted.get(name, 0) for name in EVENT_COUNTERS}
        assert delta == wanted, f"counter delta {delta}, expected {wanted}"

    try:
        # Below the budget every drop is reported, whichever emitter form wrote it.
        time.sleep(new_window)
        half = budget // 2
        delta, records, started, ended = burst(closed, half)
        expect(delta, EVENT_EMITTED=half, PORT_NOT_AUTHORIZED=half, UDP_DROP=half)
        assert len(records) == half
        for raw in (records[0], records[-1]):
            check_event(raw, reason=ids["PORT_NOT_AUTHORIZED"], ifindex=ifindex, packet=closed,
                        protocol=17, family=2, dport=CLOSED_PORT, verdict=1)
            stamp = struct.unpack_from("<Q", raw)[0]
            assert started - CLOCK_SLACK_NS <= stamp <= ended + CLOCK_SLACK_NS, "event not stamped during its run"
        delta, records, started, ended = burst(fragment, budget - half)
        expect(delta, EVENT_EMITTED=budget - half, FRAG_DROP=budget - half)
        assert len(records) == budget - half
        raw = records[-1]
        assert raw[44:48] == bytes((17, 2, 1, ids["FRAG_DROP"])), raw.hex()
        stamp = struct.unpack_from("<Q", raw)[0]
        assert started - CLOCK_SLACK_NS <= stamp <= ended + CLOCK_SLACK_NS, \
            "lazily stamped event does not carry the precise clock"
        print(f"below the budget: {budget} drops in two bursts, {budget} events")

        # Above it the excess is counted, not written; drop counters stay exact.
        time.sleep(new_window)
        delta, records, opened, _ = burst(closed, budget + extra)
        expect(delta, EVENT_EMITTED=budget, EVENT_RATE_LIMITED=extra,
               PORT_NOT_AUTHORIZED=budget + extra, UDP_DROP=budget + extra)
        assert len(records) == budget
        delta, records, _, ended = burst(fragment, 50)
        if ended - opened < window_ns - TICK_SLACK_NS:
            expect(delta, EVENT_RATE_LIMITED=50, FRAG_DROP=50)
            assert not records
        else:  # the host stalled for a whole window between two system calls
            print("SKIP: window elapsed between bursts; exhausted-window check not applicable")
        print(f"above the budget: {budget + extra} drops, {budget} events, {extra} counted as rate-limited")

        # Admitted connections have their own, smaller allowance in the same
        # window: a spent drop budget does not hide them, and what they exceed
        # is counted apart from the drops. (Should the window have rolled over
        # in between, the allowance is whole as well.)
        delta, records, _, _ = burst(syn, allow_budget + 20, XDP_PASS)
        expect(delta, EVENT_EMITTED=allow_budget, EVENT_ALLOW_RATE_LIMITED=20, TCP_NEW_ALLOW=allow_budget + 20)
        assert len(records) == allow_budget
        check_event(records[-1], reason=ids["TCP_NEW_ALLOW"], ifindex=ifindex, packet=syn,
                    protocol=6, family=2, dport=OPEN_PORT, verdict=2)
        # Nor do they use up the drop budget when they come first.
        time.sleep(new_window)
        delta, records, _, _ = burst(syn, allow_budget + 20, XDP_PASS)
        expect(delta, EVENT_EMITTED=allow_budget, EVENT_ALLOW_RATE_LIMITED=20, TCP_NEW_ALLOW=allow_budget + 20)
        delta, records, _, _ = burst(closed, budget)
        expect(delta, EVENT_EMITTED=budget, PORT_NOT_AUTHORIZED=budget, UDP_DROP=budget)
        assert len(records) == budget
        print(f"allow events: {allow_budget} of {allow_budget + 20} written beside a spent drop budget, "
              f"and {budget} drops written beside a spent allow budget")

        # Switching events off is a different counter and spends no budget.
        runtime = BpfRuntimeConfigMap(str(pin / "xdp_runtime_cfg"))
        fields, flags = runtime.get(), runtime.get_cfg_flags() or 0
        try:
            assert fields is not None and runtime.set(fields, flags | XDP_CFG_FLAG_DROP_EVENTS_DISABLED)
            delta, records, _, _ = burst(fragment, 10)
            expect(delta, EVENT_SUPPRESSED=10, FRAG_DROP=10)
            assert not records
        finally:
            runtime.set(fields, flags)
            runtime.close()

        # A new window reopens the budget.
        time.sleep(new_window)
        delta, records, _, _ = burst(fragment, budget + extra)
        expect(delta, EVENT_EMITTED=budget, EVENT_RATE_LIMITED=extra, FRAG_DROP=budget + extra)
        assert len(records) == budget
        print(f"new window: budget reopened, {budget} events of {budget + extra} drops")

        # The budget is per CPU: this CPU has just spent its own, the next one has not.
        if len(cpus) > 1:
            pin_to(cpus[1])
            delta, records, _, _ = burst(closed, budget + extra)
            expect(delta, EVENT_EMITTED=budget, EVENT_RATE_LIMITED=extra,
                   PORT_NOT_AUTHORIZED=budget + extra, UDP_DROP=budget + extra)
            assert len(records) == budget
            print(f"per CPU: CPU {cpus[1]} had its own {budget} events")
        else:
            print("SKIP: one usable CPU; per-CPU budget isolation not exercised")

        # The window clock belongs to the budget. A window start ahead of that
        # clock, which no emitter can produce, must not silence this CPU until
        # the clock catches up: the next check reopens the window.
        pin_to(cpus[0])
        slots = bytearray(state.read())
        struct.pack_into("=QQII", slots, 24 * cpus[0], monotonic_ns() + 3600 * NS_PER_SEC, 0,
                         budget, allow_budget)
        state.write(bytes(slots))
        delta, records, _, _ = burst(closed, 5)
        expect(delta, EVENT_EMITTED=5, PORT_NOT_AUTHORIZED=5, UDP_DROP=5)
        delta, records, _, _ = burst(fragment, 5)
        expect(delta, EVENT_EMITTED=5, FRAG_DROP=5)
        assert len(records) == 5
        print("window start ahead of the clock: reopened by the next event")
        assert reader.invalid_records == 0
    finally:
        policy.write(bytes(24), OPEN_PORT)
        reader.close()


# ---------------------------------------------------------------------------
# ICMP token bucket
# ---------------------------------------------------------------------------
class Bucket:
    """The shared token bucket, its per-CPU shortcut state and its settings."""

    def __init__(self, pin: Path) -> None:
        self.state = Map(pin / "icmp_tb", 24)
        self.deny = Map(pin / "icmp_deny", 16, per_cpu=True)
        self.runtime = BpfRuntimeConfigMap(str(pin / "xdp_runtime_cfg"))
        self.fields, self.flags = self.runtime.get(), self.runtime.get_cfg_flags() or 0
        assert self.fields is not None
        self.token_max = self.ns_per_token = 0

    def configure(self, token_max: int, ns_per_token: int) -> None:
        fields = list(self.fields)
        fields[3], fields[4] = token_max, ns_per_token  # icmp_token_max, icmp_ns_per_token
        assert self.runtime.set(tuple(fields), self.flags)
        self.token_max, self.ns_per_token = token_max, ns_per_token

    def read(self) -> tuple[int, int]:
        """(tokens, last_refill_ns)"""
        return struct.unpack_from("=QQ", self.state.read(), 8)

    def write(self, tokens: int, last_refill_ns: int) -> None:
        self.state.write(struct.pack("=IIQQ", 0, 0, tokens, last_refill_ns))

    def slots(self) -> list[tuple[int, int]]:
        """Per possible CPU: (until_ns, refill_ns)"""
        return list(struct.iter_unpack("=QQ", self.deny.read()))

    def close(self) -> None:
        self.runtime.set(self.fields, self.flags)
        self.runtime.close()


def one_packet(program: Program, bucket: Bucket, packet: bytes, before: tuple[int, int],
               *, same_rate: bool = True) -> tuple[int, tuple[int, int], int, int]:
    """Run one echo request and hold its verdict to the token-bucket contract.

    The program's clock reading lies between ours, so `earliest` and `latest`
    bound what the locked path can have computed. With `same_rate` the verdict
    must be exactly the locked path's whenever those bounds agree.
    """
    tokens, last = before
    earliest = monotonic_ns()
    verdict = program.run(packet)
    latest = monotonic_ns()
    after = bucket.read()
    assert verdict in (XDP_DROP, XDP_PASS), f"unexpected XDP action {verdict}"
    if last == 0:
        assert verdict == XDP_PASS, "first echo request ever was not passed"
        assert after[0] == bucket.token_max - 1 and earliest - CLOCK_SLACK_NS <= after[1] <= latest + CLOCK_SLACK_NS
        return verdict, after, earliest, latest
    rate = bucket.ns_per_token
    fewest = max(0, earliest - CLOCK_SLACK_NS - last) // rate
    most = max(0, latest + CLOCK_SLACK_NS - last) // rate
    if verdict == XDP_PASS:
        added, remainder = divmod(after[1] - last, rate)
        assert remainder == 0 and fewest <= added <= most, \
            f"refill clock moved {after[1] - last} ns, allowed {fewest}..{most} intervals of {rate} ns"
        assert tokens + added > 0, "passed without a token"
        # The bucket is clamped to its capacity only when it is refilled.
        filled = min(tokens + added, bucket.token_max) if added else tokens
        assert after[0] == filled - 1, f"tokens {before} -> {after}"
    else:
        assert after == before, f"a dropped packet changed the bucket: {before} -> {after}"
        assert tokens == 0, f"dropped while the bucket held {tokens} tokens"
        if same_rate:
            assert fewest == 0, \
                f"dropped {earliest - last} ns after the last refill; a token was due after {rate} ns"
    return verdict, after, earliest, latest


def flood(program: Program, bucket: Bucket, packet: bytes, duration_ns: int,
          cpus: list[int] | None = None) -> tuple[list[int], int]:
    """Back-to-back echo requests, each one checked; returns the verdicts and the time it really took."""
    state, verdicts, index = bucket.read(), [], 0
    started = monotonic_ns()
    while monotonic_ns() - started < duration_ns:
        if cpus:
            pin_to(cpus[index % len(cpus)])
            index += 1
        verdict, state, _, _ = one_packet(program, bucket, packet, state)
        verdicts.append(verdict)
    return verdicts, monotonic_ns() - started


def drain(program: Program, bucket: Bucket, packet: bytes, cpu: int) -> tuple[tuple[int, int], int, int]:
    """Empty the bucket and have this CPU find it empty under the lock.

    Waiting out the CPU's recorded deadline first (100 ms at most) sends the
    next packets to the lock, so the drop that ends the loop is the one that
    recorded the current deadline. Returns the bucket and that packet's clock bounds.
    """
    time.sleep(max(0, bucket.slots()[cpu][0] - monotonic_ns()) / NS_PER_SEC + 0.001)
    state = bucket.read()
    for _ in range(64):
        verdict, state, earliest, latest = one_packet(program, bucket, packet, state)
        if verdict == XDP_DROP:
            return state, earliest, latest
    raise AssertionError("bucket never emptied")


def recorded_deadline(bucket: Bucket, state: tuple[int, int], clock_ns: int) -> int:
    """What a CPU records when it finds the bucket empty at `clock_ns`."""
    return min(state[1] + bucket.ns_per_token, clock_ns + ICMP_DENY_RECHECK_NS)


def check_icmp(pin: Path, ifindex: int) -> None:
    ids = header_constants()[0]
    cpus = sorted(os.sched_getaffinity(0))
    cpu = cpus[0]
    pin_to(cpu)
    program, counters, bucket = Program(pin, ifindex), Counters(pin, ids), Bucket(pin)
    echo = icmp_frame(socket.AF_INET, PEER4, HOST4, 4242, kind=8)
    echo6 = icmp_frame(socket.AF_INET6, PEER6, HOST6, 4242, kind=128)
    unreachable = icmp_frame(socket.AF_INET, PEER4, HOST4, 0, kind=3)
    accounting = ("ICMP_DROP", "EVENT_EMITTED", "EVENT_RATE_LIMITED", "EVENT_LOST")
    try:
        assert bucket.read() == (0, 0) and not any(any(slot) for slot in bucket.slots()), "ICMP state not fresh"

        # A burst: token_max passes, then drops, then one pass per elapsed
        # interval. Every packet is checked against the bucket it met; the
        # interval is shorter than the recheck cap, so each recorded deadline
        # is the exact time of the next token.
        token_max, interval = 5, 20 * MS
        bucket.configure(token_max, interval)
        before = counters.read(*accounting)
        verdicts, elapsed = flood(program, bucket, echo, 250 * MS)
        passes, drops = verdicts.count(XDP_PASS), verdicts.count(XDP_DROP)
        assert verdicts[:token_max] == [XDP_PASS] * token_max, verdicts[:token_max]
        assert drops > passes, f"flood too slow to exercise the drop path: {passes} passes, {drops} drops"
        # Each packet was held to the contract above; the totals only show
        # that refills happened and never ran ahead of the clock.
        refills = passes - token_max
        assert 1 <= refills <= elapsed // interval + 1, \
            f"{refills} refills in {elapsed / MS:.0f} ms at one per {interval // MS} ms"
        delta = counters.delta(before)
        assert delta["ICMP_DROP"] == drops, f"ICMP_DROP {delta['ICMP_DROP']}, dropped {drops}"
        assert delta["EVENT_EMITTED"] + delta["EVENT_RATE_LIMITED"] + delta["EVENT_LOST"] == drops, delta
        print(f"burst: {token_max} passed, then one per {interval // MS} ms ({refills} refills), {drops} dropped")

        # What the dropping CPU recorded, and only that CPU.
        state, earliest, latest = drain(program, bucket, echo, cpu)
        slots = bucket.slots()
        assert slots[cpu][1] == state[1], f"slot {slots[cpu]}, bucket {state}"
        assert recorded_deadline(bucket, state, earliest - CLOCK_SLACK_NS) <= slots[cpu][0] \
            <= recorded_deadline(bucket, state, latest + CLOCK_SLACK_NS), f"slot {slots[cpu]}, bucket {state}"
        assert not any(any(slot) for index, slot in enumerate(slots) if index != cpu), slots

        # CPUs taking turns never over-drop either: a token another CPU spent
        # or added is seen by the next packet wherever it arrives.
        if len(cpus) > 1:
            verdicts, elapsed = flood(program, bucket, echo, 150 * MS, cpus[:2])
            assert 1 <= verdicts.count(XDP_PASS) <= elapsed // interval + 1
            assert all(any(bucket.slots()[index]) for index in cpus[:2]), bucket.slots()
            pin_to(cpu)
            print(f"two CPUs alternating: {verdicts.count(XDP_PASS)} passed, {verdicts.count(XDP_DROP)} dropped")
        else:
            print("SKIP: one usable CPU; cross-CPU ICMP sequence not exercised")

        # A slow rate: the deadline is capped, so the CPU rechecks under the
        # lock every 100 ms and still passes exactly at the refill time.
        interval = 400 * MS
        bucket.configure(token_max, interval)
        state, earliest, latest = drain(program, bucket, echo, cpu)
        until, seen = bucket.slots()[cpu]
        assert seen == state[1]
        assert recorded_deadline(bucket, state, earliest - CLOCK_SLACK_NS) <= until \
            <= recorded_deadline(bucket, state, latest + CLOCK_SLACK_NS), \
            f"deadline {until} for a drop at {earliest}..{latest}, bucket {state}"
        assert until <= latest + CLOCK_SLACK_NS + ICMP_DENY_RECHECK_NS
        verdicts, elapsed = flood(program, bucket, echo, 550 * MS)
        assert 1 <= verdicts.count(XDP_PASS) <= elapsed // interval + 1, \
            f"{verdicts.count(XDP_PASS)} passes in {elapsed / MS:.0f} ms at one per {interval // MS} ms"
        print(f"capped deadline: rechecked every 100 ms, {verdicts.count(XDP_PASS)} refill(s) passed on time")

        # A higher configured rate is honoured as soon as the recorded deadline
        # has passed, which is at most 100 ms after the change.
        state, _, _ = drain(program, bucket, echo, cpu)
        until = bucket.slots()[cpu][0]
        bucket.configure(token_max, MS)
        changed = monotonic_ns()
        assert until <= changed + ICMP_DENY_RECHECK_NS + CLOCK_SLACK_NS
        while True:
            verdict, state, earliest, latest = one_packet(program, bucket, echo, state, same_rate=False)
            if verdict == XDP_PASS:
                break
            assert earliest - CLOCK_SLACK_NS < until, "dropped after the recorded deadline although a token was due"
        print(f"rate raised: first pass {(latest - changed) / MS:.1f} ms after the change")

        # While the deadline holds and the bucket's refill stamp is unchanged
        # the drop does not take the lock: tokens placed behind the program's
        # back (a state it never produces itself) are not seen until then.
        bucket.configure(2, 10 * NS_PER_SEC)
        for _ in range(3):
            state, _, _ = drain(program, bucket, echo, cpu)
            until = bucket.slots()[cpu][0]
            bucket.write(2, state[1])
            shortcut = 0
            while True:
                earliest = monotonic_ns()
                verdict = program.run(echo)
                latest = monotonic_ns()
                if latest + CLOCK_SLACK_NS < until:
                    assert verdict == XDP_DROP, "locked path taken before the recorded deadline"
                    shortcut += 1
                elif earliest - CLOCK_SLACK_NS >= until:
                    assert verdict == XDP_PASS, "tokens ignored after the recorded deadline"
                if verdict == XDP_PASS:
                    break
            if shortcut:
                break
        assert shortcut, "host stalled across three 100 ms deadlines; shortcut not observed"
        print(f"shortcut: {shortcut} drops decided without the lock, then the deadline expired")

        # A slot must not outlive its bucket: a reset bucket starts full at once.
        state, _, _ = drain(program, bucket, echo, cpu)
        until = bucket.slots()[cpu][0]
        bucket.write(0, 0)
        verdict, state, _, latest = one_packet(program, bucket, echo, (0, 0))
        assert verdict == XDP_PASS and state[0] == 1
        if latest + CLOCK_SLACK_NS >= until:
            print("SKIP: deadline expired before the reset bucket was probed")
        else:
            print("reset bucket: stale per-CPU deadline ignored")

        # The other ICMP paths. No token is due for ten seconds: IPv6 echo
        # requests share the bucket and its accounting, errors are never limited.
        state, _, _ = drain(program, bucket, echo, cpu)
        before = counters.read(*accounting)
        assert program.run(echo6) == XDP_DROP, "IPv6 echo request passed an empty bucket"
        delta = counters.delta(before)
        assert delta["ICMP_DROP"] == 1 and sum(delta.values()) == 2, delta
        assert program.run(unreachable) == XDP_PASS, "ICMP error was rate limited"
        assert bucket.read() == state

        # Another CPU can refill after this packet reads the clock but before
        # it takes the lock. Seed that ordering without relying on a race.
        for packet, tokens in ((echo, 0), (echo6, 2)):
            future = monotonic_ns() + NS_PER_SEC
            bucket.write(tokens, future)
            verdict, state, _, latest = one_packet(program, bucket, packet, (tokens, future))
            assert latest + CLOCK_SLACK_NS < future, "missed the simulated clock inversion"
            assert verdict == (XDP_PASS if tokens else XDP_DROP)
            assert state == (max(0, tokens - 1), future), state
        print("older timestamps: no refill or clock reversal, existing tokens still usable")

        # Both configured fields can span the full unsigned 64-bit range.
        u64_max = (1 << 64) - 1
        bucket.configure(u64_max, MS)
        bucket.write(u64_max - 1, monotonic_ns() - 3 * MS)
        verdict, state, _, _ = one_packet(program, bucket, echo, bucket.read())
        assert verdict == XDP_PASS and state[0] == u64_max - 1, state
        bucket.configure(1, u64_max)
        bucket.write(0, monotonic_ns())
        verdict, state, earliest, latest = one_packet(program, bucket, echo6, bucket.read())
        until, seen = bucket.slots()[cpu]
        assert verdict == XDP_DROP and seen == state[1]
        assert earliest - CLOCK_SLACK_NS <= until - ICMP_DENY_RECHECK_NS <= latest + CLOCK_SLACK_NS
        print("uint64 limits: refill saturates and the drop deadline stays capped")

        # Run both families on separate CPUs against one shared budget. No
        # token is due during this burst, regardless of the lock order.
        if len(cpus) > 1:
            bucket.configure(32, 10 * NS_PER_SEC)
            stamp = monotonic_ns()
            bucket.write(bucket.token_max, stamp)
            start = Barrier(2, timeout=5)

            def worker(index: int, packet: bytes) -> list[int]:
                pin_to(index)
                start.wait()
                return [program.run(packet) for _ in range(64)]

            before = counters.read(*accounting)
            with ThreadPoolExecutor(max_workers=2) as pool:
                v4 = pool.submit(worker, cpus[0], echo)
                v6 = pool.submit(worker, cpus[1], echo6)
                verdicts = v4.result() + v6.result()
            assert monotonic_ns() - stamp + CLOCK_SLACK_NS < bucket.ns_per_token
            assert verdicts.count(XDP_PASS) == bucket.token_max, verdicts
            assert verdicts.count(XDP_DROP) == len(verdicts) - bucket.token_max, verdicts
            assert counters.delta(before)["ICMP_DROP"] == verdicts.count(XDP_DROP)
            assert bucket.read() == (0, stamp)
            print("two CPUs concurrently: IPv4 and IPv6 shared one burst allowance")
    finally:
        bucket.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("events", "icmp"))
    parser.add_argument("pin_dir", type=Path)
    parser.add_argument("iface")
    args = parser.parse_args()
    check = check_events if args.mode == "events" else check_icmp
    check(args.pin_dir, socket.if_nametoindex(args.iface))


if __name__ == "__main__":
    main()
