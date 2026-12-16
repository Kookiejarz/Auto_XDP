"""Check SYN cookie guard transitions on the private, detached XDP fixture.

Each invocation uses a fresh test-run frame. A SYN challenge rewrites its
input in place, so repeating it within a single syscall would test the reply.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time

from auto_xdp.bpf.maps import (
    BpfPortPolicyMap, BpfRuntimeConfigMap, BpfSyncookieRuntimeMap, XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE,
)
from auto_xdp.bpf.syscall import map_value_size
from auto_xdp.config import parse_toml_config
from auto_xdp.discovery.listener_check import listening_sockets
from kernel_conntrack import update
from kernel_flood_paths import Counters, Map, Program, XDP_DROP, XDP_PASS, header_constants, pin_to
from kernel_packet_lengths import ethernet, ipv4, tcp
from kernel_packet_telemetry import run_packet, tcp_frame

XDP_TX = 3
AUTO, ALWAYS = 1, 2
RATE = struct.Struct("=IIQQ")
STATE = struct.Struct("=IIQ")
FEEDBACK = struct.Struct("=QQQQIIII")


def check_listener_feedback(pin: Path, port: int, sent: int, handed_off: int) -> None:
    # The listener fixture uses just one port with IPv4 and IPv6 sockets.
    # Both programs must write the same per-port array as the main program.
    feedback = Map(pin / "sync_feedback", FEEDBACK.size)
    try:
        assert map_value_size(feedback.fd) == FEEDBACK.size
        actual = FEEDBACK.unpack(feedback.read(port))[:2]
        assert actual == (sent, handed_off), (actual, sent, handed_off)
        print(f"Port {port} recorded {sent} challenges sent and {handed_off} handoffs")
    finally:
        os.close(feedback.fd)


def configure(pin: Path, port: int, mode: int, limit: int) -> bytes:
    update(pin, "tcp_whitelist", port, struct.pack("=IIQQ", 1, 0, 0, 0))
    update(pin, "tcp_synck_policy", port, struct.pack("=I", mode))
    update(pin, "sync_port_limit", port, struct.pack("=I", limit))
    return ethernet(ipv4(6, tcp(port, 4)), 4)


def rollover(rate: Map, port: int) -> None:
    # Leave the previous count and feedback intact. Age the window by a
    # little over one second so the next invocation performs the rollover.
    _, activation, _, count = RATE.unpack(rate.read(port))
    rate.write(RATE.pack(0, activation, time.monotonic_ns() - 1_100_000_000, count), port)


def end_cooldown(state: Map, port: int) -> None:
    mode, reserved, deadline = STATE.unpack(state.read(port))
    assert deadline > time.monotonic_ns(), (mode, deadline)
    state.write(STATE.pack(mode, reserved, time.monotonic_ns() - 1), port)


def check_recovery(pin: Path, program: Program, counters: Counters, rate: Map, state: Map) -> None:
    port = 7740
    syn = configure(pin, port, AUTO, 10)
    before = counters.read("SYN_GUARD_SHED_ENTER", "SYN_COOKIE_PORT_BUDGET_DROP")
    actions = [program.run(syn) for _ in range(21)]
    assert actions == [XDP_PASS] * 8 + [XDP_TX] * 11 + [XDP_DROP] * 2, actions
    assert counters.delta(before) == {"SYN_GUARD_SHED_ENTER": 1, "SYN_COOKIE_PORT_BUDGET_DROP": 2}

    # Low traffic after overload must get a chance to connect immediately.
    rollover(rate, port)
    action, reply = run_packet(pin, program.ifindex, syn)
    assert action == XDP_TX, action
    end_cooldown(state, port)
    assert program.run(syn) == XDP_PASS

    # The reply to the recovery challenge still needs verification, even
    # though subsequent clients can now reach the ordinary listener.
    sequence = struct.unpack_from("!I", reply, 14 + 20 + 4)[0]
    ack = tcp_frame(port, 0x10, sequence=12346, acknowledgement=(sequence + 1) & 0xFFFFFFFF)
    before = counters.read("SYN_COOKIE_VALID")
    assert program.run(ack) == XDP_PASS
    assert counters.delta(before) == {"SYN_COOKIE_VALID": 1}
    print("Overload recovered through a challenge, then passed new SYNs and verified pending ACKs")


def check_shared_limit(pin: Path, program: Program, counters: Counters, rate: Map) -> None:
    # In always mode the limit is exclusive. Two independent per-CPU limits
    # would admit all 128 challenges and leave the drop counter at zero.
    cpus = sorted(os.sched_getaffinity(0))[:2]
    syn = configure(pin, 7741, ALWAYS, 80)
    start = threading.Barrier(len(cpus), timeout=10)

    def worker(cpu: int) -> list[int]:
        pin_to(cpu)
        start.wait()
        return [program.run(syn) for _ in range(128 // len(cpus))]

    before = counters.read("SYN_COOKIE_SENT", "SYN_COOKIE_PORT_BUDGET_DROP", "SYN_GUARD_SHED_ENTER")
    with ThreadPoolExecutor(max_workers=len(cpus)) as pool:
        actions = [action for results in pool.map(worker, cpus) for action in results]
    assert actions.count(XDP_TX) == 79 and actions.count(XDP_DROP) == 49, actions
    delta = counters.delta(before)
    assert delta == {"SYN_COOKIE_SENT": 79, "SYN_COOKIE_PORT_BUDGET_DROP": 49,
                     "SYN_GUARD_SHED_ENTER": 1}, delta
    # Concurrent increments in flight may cross the threshold together.
    # Once saturated, later drops should no longer write to the shared count.
    count = RATE.unpack(rate.read(7741))[-1]
    assert count >= 80, count
    assert program.run(syn) == XDP_DROP
    assert RATE.unpack(rate.read(7741))[-1] == count
    print(f"Shared whole-port limit on CPUs {cpus} produced 79 challenges and 49 drops")


def enable_adaptive_with_busy_queue(pin: Path, program: Program, rate: Map) -> None:
    config = parse_toml_config({"discovery": {"exclude_loopback": False},
                                "modules": {"syncookie": {"enabled": True, "adaptive": True}}})
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        listener.settimeout(2)
        port = listener.getsockname()[1]

        def busy() -> bool:
            pressure: set[int] = set()
            found = listening_sockets(config=config, sctp=False, tcp_accept_pressure=pressure)
            assert found and any(item[:2] == ("tcp", port) for item in found)
            return port in pressure

        assert not busy()
        for _ in range(4):
            stack.enter_context(socket.create_connection(listener.getsockname(), timeout=2))
        assert busy(), "SOCK_DIAG missed a full accept queue"
        policies = stack.enter_context(closing(BpfPortPolicyMap(str(pin / "tcp_port_policies"))))
        runtime = stack.enter_context(closing(BpfRuntimeConfigMap(str(pin / "xdp_runtime_cfg"))))
        fields, flags = runtime.get(), runtime.get_cfg_flags()
        assert fields is not None and flags is not None
        syn = configure(pin, port, AUTO, 20)

        def pressure(until: int) -> None:
            assert policies.set_fields(port, policies.policy_fields(0, 0, 32, 128, until))

        pressure(int(time.monotonic()) + 30)
        assert program.run(syn) == XDP_PASS, "queue pressure ignored the adaptive switch"
        assert runtime.set(fields, flags | XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE)
        pressure(int(time.monotonic()) - 1)
        rollover(rate, port)
        assert program.run(syn) == XDP_PASS, "expired queue pressure still applied"
        pressure(int(time.monotonic()) + 30)
        rollover(rate, port)
        assert program.run(syn) == XDP_TX, "queue pressure did not trigger early protection"
        for _ in range(4):
            listener.accept()[0].close()
        assert not busy(), "SOCK_DIAG retained pressure after draining the queue"
        print("Loopback accept queue pressure detected and cleared, stale and disabled hints ignored")


def check_adaptive(pin: Path, program: Program, rate: Map, state: Map, feedback: Map) -> None:
    enable_adaptive_with_busy_queue(pin, program, rate)
    # A healthy low-rate history can bring the activation point down from
    # 18 to 9, but only after four complete windows.
    port = 7746
    syn = configure(pin, port, AUTO, 20)
    for _ in range(4):
        assert program.run(syn) == XDP_PASS
        rollover(rate, port)
    assert [program.run(syn) for _ in range(9)] == [XDP_PASS] * 8 + [XDP_TX]

    # Step up to a sustained higher load. TC assignments, not just the SYN
    # count, must let the learned threshold recover towards its ceiling.
    for _ in range(2):
        assert all(program.run(syn) == XDP_TX for _ in range(18))
        stats = list(FEEDBACK.unpack(feedback.read(port)))
        stats[1] = stats[0]  # Simulate a successful handoff for every challenge.
        feedback.write(FEEDBACK.pack(*stats), port)
        rollover(rate, port)
        assert program.run(syn) == XDP_TX  # still cooling down
    assert 9 < RATE.unpack(rate.read(port))[1] <= 18
    # A static interval must not count as a single adaptive training sample.
    with closing(BpfRuntimeConfigMap(str(pin / "xdp_runtime_cfg"))) as runtime:
        fields, flags = runtime.get(), runtime.get_cfg_flags()
        assert fields is not None and flags is not None
        assert runtime.set(fields, flags & ~XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE)
        rollover(rate, port)
        end_cooldown(state, port)
        assert program.run(syn) == XDP_PASS
        assert RATE.unpack(rate.read(port))[1] == 0
        assert runtime.set(fields, flags)
        rollover(rate, port)
        assert program.run(syn) == XDP_PASS
        assert FEEDBACK.unpack(feedback.read(port))[5] == 0
    rollover(rate, port)
    assert program.run(syn) == XDP_PASS
    assert FEEDBACK.unpack(feedback.read(port))[5] == 1
    # After a quiet interval the next burst starts with the configured ceiling.
    rate.write(RATE.pack(0, 9, time.monotonic_ns() - 3_000_000_000, 1), port)
    assert program.run(syn) == XDP_PASS
    assert RATE.unpack(rate.read(port))[1] == 18
    assert FEEDBACK.unpack(feedback.read(port))[5] == 0

    # Twenty challenges without a single successful listener handoff lower
    # the next activation point. The configured hard ceiling stays at 40.
    port = 7747
    syn = configure(pin, port, AUTO, 20)
    assert [program.run(syn) for _ in range(37)] == [XDP_PASS] * 17 + [XDP_TX] * 20
    rollover(rate, port)
    end_cooldown(state, port)
    actions = [program.run(syn) for _ in range(40)]
    assert actions == [XDP_PASS] * 8 + [XDP_TX] * 31 + [XDP_DROP], actions
    print("Warm-up and poor handoff success advanced challenges without raising the hard limit")


def check(pin: Path, iface: str) -> None:
    with ExitStack() as stack:
        program = Program(pin, socket.if_nametoindex(iface))
        stack.callback(os.close, program.fd)
        counters = Counters(pin, header_constants()[0])
        stack.callback(os.close, counters.map.fd)
        rate = Map(pin / "sync_port_rate", RATE.size)
        stack.callback(os.close, rate.fd)
        state = Map(pin / "sync_port_state", STATE.size)
        stack.callback(os.close, state.fd)
        assert map_value_size(rate.fd) == RATE.size and map_value_size(state.fd) == STATE.size
        runtime = stack.enter_context(closing(BpfSyncookieRuntimeMap(str(pin / "sync_run_cfg"))))
        assert runtime.set(True, 90, 200, 1000, 5_000_000_000)
        check_recovery(pin, program, counters, rate, state)
        check_shared_limit(pin, program, counters, rate)
        for mode, verdict in ((AUTO, XDP_PASS), (ALWAYS, XDP_TX)):
            syn = configure(pin, 7742 + mode, mode, 0)
            assert program.run(syn) == verdict, mode
        feedback = Map(pin / "sync_feedback", FEEDBACK.size)
        stack.callback(os.close, feedback.fd)
        check_adaptive(pin, program, rate, state, feedback)


if __name__ == "__main__":
    check(Path(sys.argv[1]), sys.argv[2])
