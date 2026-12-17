import socket
import threading
import time
from types import SimpleNamespace
from unittest import mock

import pytest

from auto_xdp.admin import ports as admin_ports
from auto_xdp.bpf import maps
from auto_xdp.state import ObservedState
from auto_xdp.tui import app
from auto_xdp.tui.metrics import NetworkMetrics
from test_bpf_closed_maps import install, u32


@pytest.fixture
def snapshot_env(tmp_path, monkeypatch):
    config = tmp_path / "config.toml"
    config.write_text('[policy]\nmode = "audit"\n')
    args = SimpleNamespace(
        iface="ens5", config=str(config), bpf_pin_dir=str(tmp_path / "pins"),
        install_dir=str(tmp_path / "release"), handlers_dir=str(tmp_path / "custom"),
        run_state_dir=str(tmp_path / "run"), nft_family="inet", nft_table="auto_xdp",
    )
    backend = mock.Mock(side_effect=RuntimeError("No active Auto XDP backend detected."))
    stats = mock.Mock(return_value=([("XDP_TOTAL", 100, 4096)], "42"))
    ports = mock.Mock(return_value=[("TCP", 22, "ssh", "sshd", "-")])
    audit_rows = [{"action": "allow", "protocol": "TCP", "port": 22, "subject": "sshd"}]
    monkeypatch.setattr("auto_xdp.tui.handlers._query", lambda *args: [])
    monkeypatch.setattr(app, "detect_backend", backend)
    monkeypatch.setattr(app, "collect_stats_rows", stats)
    monkeypatch.setattr(app, "_collect_port_rows", ports)
    monkeypatch.setattr(app, "_collect_map_usage", mock.Mock(return_value=[]))
    monkeypatch.setattr(app, "_collect_audit_rows", lambda path: audit_rows)
    monkeypatch.setattr(app, "read_xdp_ports", lambda path: ([22], []))
    monkeypatch.setattr(app, "_xdp_attach_mode", lambda iface: "xdp native")
    monkeypatch.setattr(app, "_read_runtime_flags", lambda path: 0)
    monkeypatch.setattr(app, "_read_cookie_runtime", lambda path: None)
    monitor = mock.Mock(spec=app.NetworkMonitor)
    monitor.latest.return_value = NetworkMetrics(iface="ens5", rx_bytes=4096)
    return SimpleNamespace(
        args=args, config=config, backend=backend, stats=stats, ports=ports,
        audit_rows=audit_rows, monitor=monitor,
    )


@pytest.mark.parametrize("mode", ["audit", "observe"])
def test_inactive_policy_keeps_network_and_audit_monitoring(snapshot_env, mode):
    env = snapshot_env
    env.config.write_text(f'[policy]\nmode = "{mode}"\n')
    snap, previous, _ = app._collect_snapshot(
        env.args, {"XDP_TOTAL": (9999, 65536)}, 1, network_monitor=env.monitor,
    )
    assert snap.backend == "inactive"
    assert snap.policy_mode == mode
    assert snap.attach_mode == f"inactive ({mode})"
    assert snap.attach_targets == [("ens5", f"inactive ({mode})")]
    assert snap.network.rx_bytes == 4096
    assert snap.hostname == socket.gethostname()
    assert snap.audit_rows == env.audit_rows
    assert snap.audit_status == ""
    assert snap.stats == []
    assert [(proto, port, owner, limit) for proto, port, _, owner, limit in snap.ports] == [
        ("TCP", 22, "sshd", "not active"),
    ]
    assert snap.rates == previous == {}
    assert snap.map_id == "-"
    env.stats.assert_not_called()
    env.ports.assert_not_called()
    env.monitor.configure.assert_called_once_with(iface="ens5")


def test_local_handlers_and_live_bindings_publish_without_waiting_for_maps(snapshot_env, monkeypatch):
    env = snapshot_env
    env.args.interval = 30
    env.backend.side_effect = None
    env.backend.return_value = "xdp"
    maps_started, maps_done = threading.Event(), threading.Event()
    checking, checked = threading.Event(), threading.Event()
    published = threading.Event()
    live = app.HandlerInventory([app.HandlerRow("ICMP", 1, 57, "ICMP", "loaded")])

    def slow_maps(*args, **kwargs):
        maps_started.set()
        assert maps_done.wait(5)
        return []

    def slow_check(*args):
        checking.set()
        assert checked.wait(5)
        return live

    probe = mock.Mock(side_effect=slow_check)
    monkeypatch.setattr(app, "_collect_map_usage", slow_maps)
    monkeypatch.setattr(app, "_handler_inventory", probe)
    worker = app.SnapshotWorker(env.args)
    publish = worker._publish_handlers

    def on_publish(inventory, epoch):
        publish(inventory, epoch)
        published.set()

    monkeypatch.setattr(worker, "_publish_handlers", on_publish)
    worker.start()
    try:
        assert checking.wait(3) and maps_started.wait(3)
        local = worker.handlers()
        assert local.pending and {"ICMP", "SYN Cookie", "Minecraft Java"} <= {r.name for r in local.rows}
        assert not local.visible_rows(False)
        worker.show_handlers(True)
        checked.set()
        assert published.wait(3)
        assert worker.handlers() is live and worker.get()[0].collected_at == 0
        worker.show_handlers(False)
        worker.show_handlers(True)
        assert worker.handlers() is live
        assert not worker._wakeup.is_set()
        published.clear()
        worker.refresh_handlers()
        assert published.wait(3)
        assert probe.call_count == 2
    finally:
        maps_done.set()
        checked.set()
        worker.stop()
    assert not worker._handler_thread.is_alive()


def test_graph_clock_runs_during_slow_inventory_and_ignores_inventory_wakeups(snapshot_env, monkeypatch):
    env = snapshot_env
    env.args.interval = 30
    env.args.graph_interval = 0.1
    inventory_started, release_inventory = threading.Event(), threading.Event()

    def blocked_maps(*args, **kwargs):
        inventory_started.set()
        assert release_inventory.wait(5)
        return []

    def wait_for_snapshot(predicate):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            snap, error = worker.get()
            assert not error
            if predicate(snap):
                return snap
            time.sleep(0.01)
        pytest.fail("timed out waiting for TUI snapshot")

    monkeypatch.setattr(app, "_collect_map_usage", blocked_maps)
    worker = app.SnapshotWorker(env.args)
    worker.start()
    try:
        assert inventory_started.wait(3)
        fast = wait_for_snapshot(lambda snap: len(snap.network.rx_history) >= 3)
        assert fast.collected_at == 0 and fast.network.interval == 0.1

        worker.network.configure(interval=3600)
        baseline = wait_for_snapshot(lambda snap: len(snap.network.rx_history) == 1).network
        assert baseline.interval == 3600 and baseline.rx_history == (None,)
        release_inventory.set()
        first = wait_for_snapshot(lambda snap: snap.collected_at > 0)
        worker.wakeup()
        second = wait_for_snapshot(lambda snap: snap.collected_at > first.collected_at)
        assert first.network is second.network is baseline
    finally:
        release_inventory.set()
        worker.stop()


@pytest.mark.parametrize("interval,expected", [(5, 5), (0.25, 0.5)])
def test_graph_defaults_to_effective_inventory_interval(snapshot_env, interval, expected):
    snapshot_env.args.interval = interval
    assert app.SnapshotWorker(snapshot_env.args).get()[0].network.interval == expected


def test_enforce_without_backend_still_reports_failure(snapshot_env):
    env = snapshot_env
    env.config.write_text('[policy]\nmode = "enforce"\n')
    snap, _, _ = app._collect_snapshot(env.args, {}, 1)
    assert snap.policy_mode == "enforce" and snap.backend == "inactive"
    assert "No active Auto XDP backend" in snap.protection_error
    env.stats.assert_not_called()


@pytest.mark.parametrize("content", [None, '[policy', '[policy]\nmode = "typo"\n', 'policy = []'])
def test_bad_or_missing_config_is_not_reported_as_inactive(snapshot_env, content):
    env = snapshot_env
    if content is None:
        env.config.unlink()
    else:
        env.config.write_text(content)
    with pytest.raises((OSError, ValueError)):
        app._collect_snapshot(env.args, {}, 1)


@pytest.mark.parametrize("backend", ["xdp", "nftables"])
def test_snapshot_recovers_when_backend_activates(snapshot_env, backend):
    env = snapshot_env
    _, previous, timestamp = app._collect_snapshot(env.args, {}, 1)
    env.backend.side_effect = None
    env.backend.return_value = backend
    snap, previous, _ = app._collect_snapshot(env.args, previous, timestamp)
    assert snap.backend == backend
    assert snap.ports == env.ports.return_value
    assert previous == {"XDP_TOTAL": (100, 4096)}
    assert snap.rates["XDP_TOTAL"] == (None, None)
    assert snap.attach_mode == (
        "xdp native" if backend == "xdp" else "nftables fallback (inet auto_xdp)"
    )
    env.stats.assert_called_once()
    env.ports.assert_called_once()


def test_policy_mode_follows_configuration_not_backend_label(snapshot_env):
    env = snapshot_env
    env.backend.side_effect = None
    env.backend.return_value = "xdp"
    snap, previous, timestamp = app._collect_snapshot(env.args, {}, 1)
    assert snap.policy_mode == "audit"
    env.config.write_text('[policy]\nmode="enforce"\n')
    snap, _, _ = app._collect_snapshot(env.args, previous, timestamp)
    assert snap.policy_mode == "enforce"


@pytest.mark.parametrize("flags,adaptive,events", [
    (None, None, None), (0, False, True),
    (maps.XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE | maps.XDP_CFG_FLAG_DROP_EVENTS_DISABLED, True, False),
])
def test_cookie_adaptation_and_event_state_share_one_runtime_read(snapshot_env, monkeypatch, flags, adaptive, events):
    snapshot_env.backend.side_effect = None
    snapshot_env.backend.return_value = "xdp"
    read = mock.Mock(return_value=flags)
    monkeypatch.setattr(app, "_read_runtime_flags", read)
    snap, _, _ = app._collect_snapshot(snapshot_env.args, {}, 1)
    read.assert_called_once()
    assert snap.cookie_adaptive is adaptive and snap.packet_events_enabled is events


@pytest.fixture
def xdp_inventory(tmp_path, monkeypatch):
    config = tmp_path / "config.toml"
    config.write_text('[policy]\nmode = "enforce"\n')
    pin = tmp_path / "maps"
    pin.mkdir()
    args = SimpleNamespace(
        iface="ens5", config=str(config), bpf_pin_dir=str(pin),
        install_dir=str(tmp_path / "release"), handlers_dir=str(tmp_path / "custom"),
        run_state_dir=str(tmp_path / "run"), nft_family="inet", nft_table="auto_xdp",
    )
    kernel = install(monkeypatch, pin)
    tcp = kernel.pin("tcp_whitelist", 4, 24, {u32(22): u32(1) + bytes(20)})
    kernel.pin("udp_whitelist", 4, 4, {u32(53): u32(1)})
    kernel.pin("tcp_zone_whitelist", 8, 24, {u32(7, 8443): u32(1) + bytes(20)})
    kernel.pin("udp_zone_whitelist", 8, 4, {u32(7, 53): u32(0)})
    monkeypatch.setattr(admin_ports.links, "link_index", lambda name: 7)
    monkeypatch.setattr(app, "_all_map_info", lambda: {m.name: {} for m in kernel.by_path.values()})
    monkeypatch.setattr(app, "detect_backend", lambda *args: "xdp")
    monkeypatch.setattr(app, "collect_stats_rows", lambda *args: ([], "42"))
    monkeypatch.setattr(app, "_xdp_attach_mode", lambda iface: "xdp native")
    monkeypatch.setattr(app, "get_listening_ports", lambda **kwargs: ObservedState())
    return args, kernel, kernel.by_path[tcp]


def test_snapshot_reads_config_and_global_arrays_once_and_refreshes_them(xdp_inventory, monkeypatch):
    args, kernel, tcp = xdp_inventory
    load = mock.Mock(wraps=app.load_toml_config)
    monkeypatch.setattr(app, "load_toml_config", load)
    monkeypatch.setattr(app, "_load_toml", lambda path: pytest.fail("redundant config read"))
    for expected in ([22, 8443], [8443]):
        snap, _, _ = app._collect_snapshot(args, {}, 1, fast=True)
        load.assert_called_once_with(args.config, strict=True)
        assert snap.map_id == "42" and not snap.audit_status
        assert [name for name, cmd in kernel.requests if cmd == maps.BPF_MAP_LOOKUP_BATCH] == [
            "tcp_whitelist", "udp_whitelist",
        ]
        counts = {row.name: row.current for row in snap.maps}
        assert (counts["tcp_whitelist"], counts["udp_whitelist"]) == (len(tcp.store), 1)
        assert [(proto, port) for proto, port, *_ in snap.ports] == [("TCP", port) for port in expected]
        kernel.requests.clear()
        load.reset_mock()
        tcp.store.clear()


def test_snapshot_retries_unavailable_global_ports_and_surfaces_persistent_errors(xdp_inventory, monkeypatch):
    args, _, _ = xdp_inventory
    monkeypatch.setattr(app, "read_xdp_ports", mock.Mock(side_effect=OSError("unavailable")))
    snap, _, _ = app._collect_snapshot(args, {}, 1, fast=True)
    assert [port for _, port, *_ in snap.ports] == [22, 8443]
    monkeypatch.setattr(admin_ports, "read_xdp_ports", mock.Mock(side_effect=RuntimeError("still missing")))
    with pytest.raises(RuntimeError, match="still missing"):
        app._collect_snapshot(args, {}, 1, fast=True)
