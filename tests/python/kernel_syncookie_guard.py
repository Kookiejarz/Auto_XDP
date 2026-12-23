"""Check guard transitions on detached XDP, then live updates on the private veth.

Each invocation uses a fresh test-run frame. A SYN challenge rewrites its
input in place, so repeating it within a single syscall would test the reply.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import ctypes
import gzip
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from unittest import mock

from auto_xdp.admin import config_file, handler_catalog, handlers, minecraft_prefixes, module_runtime
from auto_xdp.backends.xdp import XdpBackend
from auto_xdp.bpf.maps import (
    BpfPortPolicyMap, BpfRateOuterMap, BpfRuntimeConfigMap, BpfSyncookieRuntimeMap,
    XDP_CFG_FLAG_MC_ASN, XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE,
)
from auto_xdp.bpf.syscall import bpf, map_value_size, obj_get
from auto_xdp.config import RATE_MAP_ENTRIES_V4, RATE_MAP_ENTRIES_V6, parse_toml_config
from auto_xdp.discovery.listener_check import listening_sockets
from auto_xdp.discovery.listeners import _pid_systemd_unit
from auto_xdp.minecraft_asn import Policy as AsnPolicy
from auto_xdp.state import DesiredState, EndpointPolicy
from kernel_conntrack import update
from kernel_flood_paths import BPF_PROG_TEST_RUN, Counters, Map, Program, XDP_DROP, XDP_PASS, header_constants, pin_to
from kernel_packet_lengths import ethernet, ipv4, ipv6, tcp
from kernel_packet_telemetry import byte_counts, run_packet, tcp_frame, tcp6_frame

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
    update(pin, "tcp_port_cfg", port, struct.pack("=8I", 0, 0, mode, 32, 128, 0, limit, 0))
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
        policies = stack.enter_context(closing(BpfPortPolicyMap(str(pin / "tcp_port_cfg"))))
        runtime = stack.enter_context(closing(BpfRuntimeConfigMap(str(pin / "xdp_runtime_cfg"))))
        fields, flags = runtime.get(), runtime.get_cfg_flags()
        assert fields is not None and flags is not None
        syn = configure(pin, port, AUTO, 20)

        def pressure(until: int) -> None:
            assert policies.set_fields(port, policies.policy_fields(0, 0, 32, 128, until, AUTO, 20))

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


def check_pending_handoff(pin: Path, program: Program, counters: Counters, feedback: Map) -> None:
    # No listener in this fixture. A valid ACK must reach listener lookup,
    # including a data-bearing ACK after the policy has changed.
    fd = obj_get(str(pin / "modules/syncookie/ingress"))

    def ingress(packet: bytes) -> None:
        data = ctypes.create_string_buffer(packet)
        attr = ctypes.create_string_buffer(128)
        struct.pack_into("=IIIIQQII", attr, 0, fd, 0, len(packet), 0, ctypes.addressof(data), 0, 1, 0)
        bpf(BPF_PROG_TEST_RUN, attr)
        assert struct.unpack_from("=I", attr, 4)[0] == 0  # TC_ACT_OK

    try:
        for family, port, frame, offset in ((4, 7750, tcp_frame, 34), (6, 7751, tcp6_frame, 54)):
            configure(pin, port, ALWAYS, 0)
            before = counters.read("SYN_COOKIE_HANDOFF_ATTEMPT", "SYN_COOKIE_HANDOFF_NO_LISTENER")
            assert FEEDBACK.unpack(feedback.read(port))[0] == 0
            ingress(frame(port, 0x10))
            assert not any(counters.delta(before).values())
            verdict, reply = run_packet(pin, program.ifindex, frame(port, 0x02))
            assert verdict == XDP_TX and FEEDBACK.unpack(feedback.read(port))[0] == 1
            ack = (struct.unpack_from("!I", reply, offset + 4)[0] + 1) & 0xffffffff
            configure(pin, port, 0, 0)
            for flags, payload in ((0x10, b""), (0x18, b"first data")):
                packet = frame(port, flags, payload, sequence=12346, acknowledgement=ack)
                ingress(packet)
                segment = packet[offset:]
                extended = (ipv4(6, segment, options=b"\x01" * 4) if family == 4
                            else ipv6(0, b"\x06" + bytes(7) + segment))
                ingress(ethernet(extended, family, vlan=True))
            assert counters.delta(before) == {
                "SYN_COOKIE_HANDOFF_ATTEMPT": 4, "SYN_COOKIE_HANDOFF_NO_LISTENER": 4,
            }
    finally:
        os.close(fd)
    print("TC checked pending IPv4/IPv6 ACKs after policy change, including data, VLAN and extended headers")


def check_minecraft_syn_budget(pin: Path, program: Program, counters: Counters,
                               rate: Map, state: Map, feedback: Map, port: int, family: int) -> None:
    """Only admitted sources can spend the last available SYN on a port."""
    if family == 4:
        frame, source, player = tcp_frame, "SOURCE", socket.inet_aton("10.99.0.4")
        capacity = RATE_MAP_ENTRIES_V4
    else:
        frame, source, player = tcp6_frame, "SOURCE6", socket.inet_pton(socket.AF_INET6, "2001:db8:99::4")
        capacity = RATE_MAP_ENTRIES_V6
    listed = frame(port, 0x02)
    with mock.patch(f"kernel_packet_telemetry.{source}", player):
        allowed = frame(port, 0x02)
    totals = byte_counts(pin)
    for mode, hard in ((AUTO, 20), (ALWAYS, 10)):
        configure(pin, port, mode, 10)
        update(pin, "tcp_whitelist", port, struct.pack("=IIQQ", 1, 1, 11, 1))
        rate.write(RATE.pack(0, 0, time.monotonic_ns(), hard - 2), port)
        state.write(STATE.pack(0, 0, 0), port)
        before = counters.read("PROFILE_DROP", "SYN_COOKIE_SENT", "SYN_COOKIE_PORT_BUDGET_DROP")
        saved = (rate.read(port), state.read(port), feedback.read(port))
        assert program.run(listed) == XDP_DROP
        assert (rate.read(port), state.read(port), feedback.read(port)) == saved, (port, mode)
        assert program.run(allowed) == XDP_TX
        assert RATE.unpack(rate.read(port))[-1] == hard - 1
        assert program.run(allowed) == XDP_DROP
        assert counters.delta(before) == {"PROFILE_DROP": 1, "SYN_COOKIE_SENT": 1,
                                          "SYN_COOKIE_PORT_BUDGET_DROP": 1}

    # With cookies off, exercise each limiter separately. Both addresses
    # share a single slot under the configured /24 or /64 source mask.
    with closing(BpfRateOuterMap(str(pin / f"syn{family}"), len(player), 8, capacity, "mc_")) as outer:
        assert outer.set(port, capacity)
        try:
            for per_source, aggregate, reason in ((1, 0, "SYN_RATE_DROP"), (0, 1, "SYN_AGG_RATE_DROP")):
                update(pin, "tcp_port_cfg", port, struct.pack("=8I", per_source, aggregate, 0, 24, 64, 0, 0, 0))
                before = counters.read("PROFILE_DROP", reason)
                assert program.run(listed) == XDP_DROP
                assert program.run(allowed) == XDP_PASS
                assert program.run(allowed) == XDP_DROP
                assert counters.delta(before) == {"PROFILE_DROP": 1, reason: 1}
        finally:
            assert outer.delete(port)
    # Four groups of three SYNs: one ASN drop, one admission, one rate drop.
    delta = [end - start for start, end in zip(totals, byte_counts(pin))]
    assert delta == [12 * len(listed), 8 * len(listed), 12, 8], delta


def check_minecraft_asn(pin: Path, program: Program, counters: Counters,
                        rate: Map, state: Map, feedback: Map) -> None:
    """The filter covers a previously issued cookie as well as new SYNs."""
    sdk = Path(__file__).resolve().parents[2] / "handlers"
    live, table = pin / "profile_handlers/tcp/1", pin / "tcp_profile_handlers"
    with tempfile.TemporaryDirectory() as work, closing(BpfRuntimeConfigMap(str(pin / "xdp_runtime_cfg"))) as runtime:
        obj = handlers.compile_handler_source(sdk / "minecraft_handler.c", 1, Path(work), sdk_dir=sdk)
        config = Path(work) / "config.toml"
        with gzip.open(minecraft_prefixes.database(config), "wt") as db:
            for addr in ("10.99.0.3", "2001:db8:99::3"):
                db.write(f"{addr}\t{addr}\t64496\tZZ\tfixture\n")
        minecraft_prefixes.database(config).chmod(0o600)
        policy = AsnPolicy("paper", "blacklist", (64496,))
        digest = minecraft_prefixes.identity(config, policy, (11,))
        handlers.load_handler_object(table, 1, obj, live, handlers.handler_shared_maps(obj, pin),
                                     prepare_maps=lambda maps: minecraft_prefixes.stage(maps, config, policy, (11,), digest))
        fields, flags = runtime.get(), runtime.get_cfg_flags()
        assert fields is not None and flags is not None
        try:
            assert runtime.set(fields, flags | XDP_CFG_FLAG_MC_ASN)
            for family, port, frame, offset in ((4, 7753, tcp_frame, 34), (6, 7754, tcp6_frame, 54)):
                configure(pin, port, ALWAYS, 0)
                update(pin, "tcp_whitelist", port, struct.pack("=IIQQ", 1, 1, 12, 1))
                syn = frame(port, 0x02)
                verdict, reply = run_packet(pin, program.ifindex, syn)
                assert verdict == XDP_TX, "an unrelated MC endpoint lost its cookie responder"
                ack = (struct.unpack_from("!I", reply, offset + 4)[0] + 1) & 0xffffffff
                update(pin, "tcp_whitelist", port, struct.pack("=IIQQ", 1, 1, 11, 1))
                before = counters.read("PROFILE_DROP", "SYN_COOKIE_SENT", "SYN_COOKIE_VALID")
                assert program.run(syn) == XDP_DROP
                assert program.run(frame(port, 0x10, sequence=12346, acknowledgement=ack)) == XDP_DROP
                assert counters.delta(before) == {"PROFILE_DROP": 2, "SYN_COOKIE_SENT": 0, "SYN_COOKIE_VALID": 0}
                check_minecraft_syn_budget(pin, program, counters, rate, state, feedback, port, family)
            print("Minecraft IPv4/IPv6 source filter precedes SYN budgets and outstanding cookie ACK validation")
        finally:
            assert runtime.set(fields, flags)
            handlers.transactional_handler_pair(table, 1, None, live)


def check_admission(pin: Path, iface: str) -> None:
    config = parse_toml_config({"xdp": {"bpf_pin_dir": str(pin)},
                                "modules": {"syncookie": {"enabled": True}}})
    protected = ("tcp", "*", 7760, "public")
    ordinary = ("tcp", "*", 7761, "public")
    udp = ("udp", "*", 7760, "public")
    allow = EndpointPolicy(True, "test")
    desired = DesiredState(config=config, endpoint_policies={
        protected: EndpointPolicy(True, "test", syncookie_mode="auto", syncookie_rate=1000),
        ordinary: allow, udp: allow,
    })
    with tempfile.TemporaryDirectory() as state, mock.patch.dict(os.environ, RUN_STATE_DIR=state, IFACES=iface):
        with XdpBackend(config) as backend:
            assert backend.reconcile(desired, False).successful
            # The fixture deliberately has no TC module on its loopback.
            with mock.patch.dict(os.environ, IFACES=f"{iface} lo"):
                held = backend.reconcile(desired, False)
            assert held.applied.endpoint_admission == {
                protected: "closed", ordinary: "admitted", udp: "admitted",
            }
            assert not backend.syncookie_runtime_map.get()[0]
            assert backend.reconcile(desired, False).successful
            assert backend.syncookie_runtime_map.get()[0]
    print("Live XDP/TC readback closed and restored only the protected TCP port")


def check_live_update(pin: Path, iface: str, namespace: str, host: str) -> None:
    """Apply through the same catalog as the CLI and TUI, with a real controller."""
    with ExitStack() as stack:
        run = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(mock.patch.dict(os.environ, RUN_STATE_DIR=str(run), IFACES=iface, XDP_OBJ_PATH=""))
        stack.enter_context(mock.patch.object(handler_catalog, "_refresh_managed_runtime",
                                              side_effect=AssertionError("unexpected controller restart")))
        listener = stack.enter_context(socket.socket())
        listener.bind(("", 0))
        listener.listen()
        listener.settimeout(3)
        port = listener.getsockname()[1]
        comm = Path("/proc/self/comm").read_text().strip()
        unit = _pid_systemd_unit(os.getpid())
        owner = {"systemd_unit": unit} if unit else {"process_name": comm}
        config = run / "config.toml"
        config_file.write_toml(config, {
            "policy": {"mode": "enforce"},
            "firewall": {"bogon_filter": False},
            "xdp": {"bpf_pin_dir": str(pin), "runtime": {"icmp_burst_packets": 137}},
            "subjects": {"fixture": {"resolve": owner, "exposure": {"public": {"tcp": {"ports": [port]}}}}},
            "modules": {"syncookie": {"enabled": True, "default_mode": "always",
                                      "activation_percent": 87, "port_rate_default": 1234}},
        })
        (run / "backend").write_text("xdp\n")
        (run / "auto_xdp.env").write_text(
            f'TOML_CONFIG="{config}"\nBPF_PIN_DIR="{pin}"\nIFACES="{iface}"\nRUN_STATE_DIR="{run}"\n')
        (run / "auto_xdp_start.sh").touch()
        # Keep discovery and notifications off host container tools and relay sockets.
        script = run / "xdp_port_sync.py"
        script.write_text(
            "from auto_xdp import cli, config, syncer\n"
            "from auto_xdp.discovery import listeners\n"
            "listeners._CONTAINER_RUNTIMES = ()\n"
            f"config._DEFAULT_SETTINGS['RINGBUF_SOCKET_PATH'] = {str(run / 'events.sock')!r}\n"
            # Simulate another editor after the test revision has reached the maps.
            "confirm = syncer._confirm_module_update\n"
            "def race(report):\n"
            "    confirm(report)\n"
            "    if report['config'].SYNCOOKIE_ACTIVATION_PERCENT == 67:\n"
            f"        with open({str(config)!r}, 'a') as out:\n"
            "            out.write('# competing edit\\n')\n"
            "syncer._confirm_module_update = race\n"
            "cli.main()\n")
        context = handler_catalog.Context(config, run, run / "handlers", pin, run, iface)
        module = handler_catalog.select(context, "syncookie")
        binding = module_runtime.syncookie_binding(pin)
        assert binding is not None
        runtime = stack.enter_context(closing(BpfRuntimeConfigMap(str(pin / "xdp_runtime_cfg"))))
        cookie = stack.enter_context(closing(BpfSyncookieRuntimeMap(str(pin / "sync_run_cfg"))))
        policies = stack.enter_context(closing(BpfPortPolicyMap(str(pin / "tcp_port_cfg"))))
        watcher = subprocess.Popen([sys.executable, str(script), "--config", str(config), "--watch", "--backend", "xdp"])
        try:
            (run / "backend_settled").write_text(f"{watcher.pid}\n")
            deadline = time.monotonic() + 15
            while True:
                assert watcher.poll() is None, watcher.returncode
                policies.verify()
                record = policies.active_structs().get(port)
                if (run / "module.sock").is_socket() and record and record[6] == 1234 and cookie.get()[1] == 87:
                    break
                assert time.monotonic() < deadline, (port, record, cookie.get())
                time.sleep(0.05)
            peer = """
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=15) as conn:
    for _ in range(4):
        data = conn.recv(1)
        if not data:
            break
        conn.sendall(data)
"""
            client = stack.enter_context(subprocess.Popen(
                ["ip", "netns", "exec", namespace, sys.executable, "-c", peer, host, str(port)]))
            server = stack.enter_context(listener.accept()[0])
            server.settimeout(3)
            server.sendall(b"0")
            assert server.recv(1) == b"0"
            check_listener_feedback(pin, port, 1, 1)
            # An unrelated edit on disk must stay pending through both applies.
            doc = config_file.read_snapshot(config)
            doc.data["xdp"]["runtime"]["icmp_burst_packets"] = 321
            doc.save()
            for rate, percent, adaptive in ((3456, 73, False), (1234, 81, True)):
                started = time.monotonic()
                message = handler_catalog.configure(context, module, {
                    "activation_percent": percent, "adaptive": adaptive,
                    "port_rate_by_port": {str(port): rate} if rate != 1234 else {},
                }, apply=True)
                assert message.startswith("SYN Cookie parameters updated live"), message
                assert watcher.poll() is None and module_runtime.syncookie_binding(pin) == binding
                policies.verify()
                assert policies.active_structs()[port][6] == rate and cookie.get()[1] == percent
                assert bool(runtime.get_cfg_flags() & XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE) == adaptive
                assert runtime.get()[3] == 137
                server.sendall(b"x")
                assert server.recv(1) == b"x"
                print(f"Verified activation={percent}% port_rate={rate} adaptive={adaptive} ICMP=137 "
                      f"in {time.monotonic() - started:.3f}s")
            try:
                handler_catalog.configure(context, module, {
                    "activation_percent": 67, "port_rate_by_port": {str(port): 5555}, "adaptive": False,
                }, apply=True)
            except handler_catalog.ActivationError as exc:
                assert "Previous live policy restored" in str(exc), exc
            else:
                raise AssertionError("A superseded revision was published")
            policies.verify()
            assert config.read_text().endswith("# competing edit\n")
            assert policies.active_structs()[port][6] == 1234 and cookie.get()[1] == 81
            assert runtime.get_cfg_flags() & XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE and runtime.get()[3] == 137
            assert watcher.poll() is None and module_runtime.syncookie_binding(pin) == binding
            server.sendall(b"r")
            assert server.recv(1) == b"r"
            print("A concurrent edit survived and the controller restored all three live maps")
            assert client.wait(timeout=3) == 0
            print(f"Live SYN Cookie updates kept PID {watcher.pid}, programs {binding} and TCP through {iface}")
        finally:
            watcher.terminate()
            try:
                watcher.wait(timeout=3)
            except subprocess.TimeoutExpired:
                watcher.kill()
                watcher.wait()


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
        check_pending_handoff(pin, program, counters, feedback)
        check_minecraft_asn(pin, program, counters, rate, state, feedback)
        # Even an ABI-sized cooldown must not wrap its deadline or ACK grace.
        assert runtime.set(True, 90, 200, 1000, (1 << 64) - 1)
        port = 7752
        configure(pin, port, AUTO, 2)
        assert program.run(tcp_frame(port, 0x02)) == XDP_TX
        assert STATE.unpack(state.read(port))[2] == (1 << 64) - 1
        assert program.run(tcp_frame(port, 0x10, acknowledgement=1234)) == XDP_DROP
    check_admission(pin, iface)


if __name__ == "__main__":
    if len(sys.argv) == 5:
        check_live_update(Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        check(Path(sys.argv[1]), sys.argv[2])
