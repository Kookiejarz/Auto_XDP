"""Who loads the AbuseIPDB blocklist, when, and how it is shut down."""
from __future__ import annotations

import json
import logging
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

from auto_xdp import abuseipdb, config as cfg, syncer as syncer_mod
from auto_xdp.backends.xdp import XdpBackend
from auto_xdp.bpf import maps as maps_mod, syscall as sc
from test_bpf_closed_maps import RUNTIME, FakeBpf, install, u32


pytestmark = pytest.mark.component

REPO = Path(__file__).resolve().parents[2]
TIMING = (1, 2, 3, 4, 5, 6, 7, 8)
FLAGS = (maps_mod.XDP_CFG_FLAG_ENDPOINT_POLICY | maps_mod.XDP_CFG_FLAG_ABUSEIPDB_ENABLED
         | maps_mod.XDP_CFG_FLAG_SLOT_DROP)
RUNTIME_ENTRY = {u32(0): RUNTIME.pack(*TIMING, FLAGS, 0)}
IPS = [f"198.51.{n // 250}.{n % 250 + 1}" for n in range(400)]


def lpm_key(address: str) -> bytes:
    return u32(32) + socket.inet_aton(address)


class Generation:
    """The pinned maps of one firewall generation that a backend opens."""

    def __init__(self, kernel: FakeBpf, name: str, blocklist: list[str] | None = None, **settings) -> None:
        self.kernel = kernel
        self.dir = kernel.root / name
        self.dir.mkdir()
        self.runtime = self.pin("xdp_runtime_cfg", 4, RUNTIME.size, RUNTIME_ENTRY)
        self.blocklist = self.pin("abuseipdb_v4", 8, 4, {lpm_key(address): u32(1) for address in blocklist or ()})
        self.map(self.blocklist).max_entries = 1 << 20
        self.pin("endpoint_scopes", 24, 4)
        self.pin("tcp_scope_epoch", 4, 8, {u32(0): bytes(8)})
        self.pin("tcp_fast", 4, 4)
        self.pin("tcp_fast_ports", 4, 65536, {u32(0): bytes(65536)})
        self.pin("tcp_whitelist", 4, 24)
        self.pin("udp_whitelist", 4, 4)
        self.pin("tcp_zone_whitelist", 8, 24)
        self.pin("udp_zone_whitelist", 8, 4)
        self.pin("tcp_profile_handlers", 4, 4)
        self.pin("trusted_ipv4", 8, 4)
        self.pin("trusted_ipv6", 20, 4)
        self.config = cfg.ConfigSnapshot({
            **cfg.snapshot_config().values, **cfg._bpf_pin_paths(str(self.dir)),
            "ABUSEIPDB_ENABLED": True, **settings,
        })

    def pin(self, name: str, key_size: int, value_size: int, entries=None) -> str:
        return self.kernel.pin(f"{self.dir.name}/{name}", key_size, value_size, entries)

    def map(self, path: str):
        return self.kernel.by_path[path]

    def requests(self, path: str) -> list[int]:
        name = self.map(path).name
        return [cmd for target, cmd in self.kernel.requests if target == name]


@pytest.fixture
def kernel(monkeypatch, tmp_path):
    monkeypatch.setenv("RUN_STATE_DIR", str(tmp_path / "run"))
    kernel = install(monkeypatch, tmp_path)
    monkeypatch.setattr(abuseipdb, "map_max_entries", kernel.max_entries)
    monkeypatch.setattr(maps_mod, "map_shape", lambda fd: (sc.BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 16))
    return kernel


@pytest.fixture
def quiet(caplog):
    """Fails the test if anything at WARNING or above is logged."""
    with caplog.at_level(logging.WARNING):
        yield caplog
    assert [record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING] == []


def refresh_threads() -> list[threading.Thread]:
    return [thread for thread in threading.enumerate() if thread.name == "abuseipdb-syncer"]


def wait_for(condition, seconds: float = 5.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.002)


def test_a_one_shot_reconcile_leaves_the_blocklist_to_the_daemon(kernel, monkeypatch, quiet):
    generation = Generation(kernel, "xdp_fw", blocklist=["192.0.2.1"])
    monkeypatch.setattr(abuseipdb, "fetch_blocklist", lambda *args: pytest.fail("a one-shot process downloaded"))
    with XdpBackend(config=generation.config) as backend:
        assert backend._abuseipdb_syncer is None
        assert refresh_threads() == []
    # Not even read: only the data path and the refresh need its entries.
    assert generation.requests(generation.blocklist) == []


def test_closing_the_backend_while_the_blocklist_loads(kernel, monkeypatch, quiet):
    generation = Generation(kernel, "xdp_fw")
    monkeypatch.setattr(abuseipdb, "fetch_blocklist", lambda source, base_url: list(IPS))
    backend = XdpBackend(config=generation.config)
    staging = threading.Event()
    stopping = threading.Event()
    closed_before_the_stop: list[str] = []
    stop = abuseipdb.AbuseIPDBSyncer.stop

    def recorded_stop(self):
        # The thread is inside a map request at this moment (see park below),
        # so a map closed by now was closed under it.
        closed_before_the_stop.extend(
            name for name, held in [*vars(backend).items(), ("_risk_maps", backend._risk_maps._map4)]
            if isinstance(held, maps_mod.BpfFdMap) and held.fd < 0)
        stopping.set()
        stop(self)

    monkeypatch.setattr(abuseipdb.AbuseIPDBSyncer, "stop", recorded_stop)

    def park(fake, cmd):
        # Hold the thread inside one request until close() tells it to stop.
        if fake is generation.map(generation.blocklist) and cmd == sc.BPF_MAP_UPDATE_ELEM and len(fake.store) == 50:
            staging.set()
            stopping.wait(5)

    kernel.before_request = park
    backend.start_background_refresh()
    (thread,) = refresh_threads()
    assert staging.wait(5)
    backend.close()

    assert stopping.is_set() and closed_before_the_stop == []
    assert not thread.is_alive()
    requests_at_close = len(kernel.requests)
    assert backend.runtime_config_map.fd == -1
    # The request in flight completed; the update ended before its next one.
    assert len(generation.map(generation.blocklist).store) == 51
    assert generation.map(generation.runtime).store == RUNTIME_ENTRY
    assert generation.requests(generation.runtime) == []
    time.sleep(0.05)
    assert len(kernel.requests) == requests_at_close


def test_the_refresh_never_reads_or_writes_the_runtime_config(kernel, monkeypatch, quiet):
    generation = Generation(kernel, "xdp_fw")
    monkeypatch.setattr(abuseipdb, "fetch_blocklist", lambda source, base_url: list(IPS))

    def unreadable(fake, cmd):
        # A failing read used to be taken for all-zero timing and no flags,
        # which the refresh would then have published.
        if fake is generation.map(generation.runtime):
            raise OSError(5, "Input/output error")

    with XdpBackend(config=generation.config) as backend:
        kernel.before_request = unreadable
        backend.start_background_refresh()
        wait_for(lambda: len(generation.map(generation.blocklist).store) == len(IPS))
        (thread,) = refresh_threads()
    assert not thread.is_alive()
    assert generation.map(generation.runtime).store == RUNTIME_ENTRY
    assert generation.requests(generation.runtime) == []


def test_the_refresh_starts_once_and_only_when_enabled(kernel, monkeypatch, quiet):
    release = threading.Event()
    monkeypatch.setattr(abuseipdb, "fetch_blocklist", lambda source, base_url: release.wait(5) and [])
    monkeypatch.setattr(abuseipdb, "STOP_JOIN_SECONDS", 0.05)
    with XdpBackend(config=Generation(kernel, "disabled", ABUSEIPDB_ENABLED=False).config) as backend:
        backend.start_background_refresh()
        assert backend._abuseipdb_syncer is None and refresh_threads() == []
    with XdpBackend(config=Generation(kernel, "enabled").config) as backend:
        backend.start_background_refresh()
        syncer = backend._abuseipdb_syncer
        backend.start_background_refresh()
        assert backend._abuseipdb_syncer is syncer and len(refresh_threads()) == 1
    assert backend._abuseipdb_syncer is None and backend._risk_maps is None
    release.set()
    wait_for(lambda: refresh_threads() == [])


def test_an_enabled_blocklist_without_its_map_is_reported(kernel, caplog):
    generation = Generation(kernel, "xdp_fw")
    os.unlink(generation.blocklist)
    with caplog.at_level(logging.WARNING), XdpBackend(config=generation.config) as backend:
        backend.start_background_refresh()
        assert backend._abuseipdb_syncer is None and refresh_threads() == []
        assert backend.carry_over_blocklist(str(kernel.root / "elsewhere")) is None
    assert ["AbuseIPDB map unavailable" in record.getMessage() for record in caplog.records] == [True]


def test_a_candidate_takes_over_the_running_blocklist(kernel, quiet):
    live = Generation(kernel, "xdp_fw", blocklist=["192.0.2.1", "198.51.100.7", "203.0.113.9"])
    candidate = Generation(kernel, "xdp_fw_next")
    with XdpBackend(config=candidate.config) as backend:
        assert backend.carry_over_blocklist(str(live.dir)) == 3
        assert backend._abuseipdb_syncer is None and refresh_threads() == []
    assert candidate.map(candidate.blocklist).store == live.map(live.blocklist).store
    assert sc.BPF_MAP_UPDATE_ELEM not in live.requests(live.blocklist)
    assert sc.BPF_MAP_DELETE_ELEM not in live.requests(live.blocklist)


@pytest.mark.parametrize("case", ["cold_start", "same_generation", "disabled"])
def test_nothing_is_carried_over_without_a_running_blocklist(kernel, quiet, case):
    live = Generation(kernel, "xdp_fw", blocklist=["192.0.2.1"])
    candidate = Generation(kernel, "xdp_fw_next", ABUSEIPDB_ENABLED=case != "disabled")
    source = {"cold_start": kernel.root / "never_loaded", "same_generation": candidate.dir, "disabled": live.dir}[case]
    with XdpBackend(config=candidate.config) as backend:
        assert backend.carry_over_blocklist(str(source)) is None
    assert candidate.map(candidate.blocklist).store == {}
    assert candidate.requests(candidate.blocklist) == live.requests(live.blocklist) == []


def test_a_failed_carry_over_is_a_warning_not_a_failed_candidate(kernel, caplog):
    live = Generation(kernel, "xdp_fw", blocklist=["192.0.2.1"])
    candidate = Generation(kernel, "xdp_fw_next")

    def unreadable(fake, cmd):
        if fake is live.map(live.blocklist):
            raise OSError(5, "Input/output error")

    kernel.before_request = unreadable
    with caplog.at_level(logging.WARNING), XdpBackend(config=candidate.config) as backend:
        assert backend.carry_over_blocklist(str(live.dir)) is None
    assert ["could not be carried over" in record.getMessage() for record in caplog.records] == [True]


@pytest.mark.parametrize(("dry_run", "started"), [(False, 1), (True, 0)])
def test_only_the_daemon_starts_the_refresh_and_not_in_a_dry_run(dry_run, started):
    backend = mock.MagicMock()
    backend.last_apply_failures = 0
    backend.is_stale.return_value = False
    backend.verify_kernel_state.return_value = 0
    order = mock.Mock()
    order.attach_mock(backend.start_background_refresh, "refresh")
    notifications = mock.MagicMock()
    notifications.wait.side_effect = [None, KeyboardInterrupt()]
    with mock.patch.object(syncer_mod, "open_backend", return_value=backend), \
         mock.patch.object(syncer_mod, "NotificationReceiver", return_value=notifications), \
         mock.patch.object(syncer_mod, "sync_once") as sync_once:
        order.attach_mock(sync_once, "sync")
        syncer_mod.watch(dry_run=dry_run, backend_name="xdp", monotonic=lambda: 100.0, mode="enforce")
    assert backend.start_background_refresh.call_count == started
    if started:
        # Before the first reconcile, whose failure must not leave the daemon without it.
        assert [call[0] for call in order.mock_calls[:2]] == ["refresh", "sync"]
    backend.close.assert_called_once()


def test_a_one_shot_cli_sync_never_starts_the_refresh(monkeypatch):
    from auto_xdp import cli

    backend = mock.MagicMock()
    backend.__enter__.return_value = backend
    monkeypatch.setattr(sys, "argv", ["xdp_port_sync.py", "--backend", "xdp", "--mode", "enforce"])
    with mock.patch.object(cli, "apply_toml_config"), mock.patch.object(cli, "load_toml_config", return_value={}), \
         mock.patch.object(cli, "open_backend", return_value=backend), \
         mock.patch.object(cli, "sync_once", return_value={}):
        cli.main()
    backend.start_background_refresh.assert_not_called()
    backend.__exit__.assert_called_once()


PRESEED_STUBS = '''
import atexit, json, os
from auto_xdp import config as cfg
import auto_xdp.backends.xdp as xdp
import auto_xdp.syncer as syncer

calls = []
atexit.register(lambda: open(os.environ["PRESEED_CALLS"], "w").write(json.dumps(calls)))


class Backend:
    last_apply_failures = int(os.environ.get("PRESEED_FAILURES", "0"))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        calls.append(["close"])

    def carry_over_blocklist(self, live_dir):
        calls.append(["carry", live_dir, cfg.BPF_PIN_DIR])
        return json.loads(os.environ["PRESEED_CARRIED"])


xdp.XdpBackend = Backend
syncer.sync_once = lambda backend, dry_run: calls.append(["sync", cfg.BPF_PIN_DIR])
'''


def run_preseed(tmp_path: Path, pin_dir: str, *, enabled: bool = True, carried: int | None = 3, failures: int = 0):
    """Run the runtime's real pre-seed helper against a recording backend."""
    stubs = tmp_path / "stubs"
    stubs.mkdir(exist_ok=True)
    (stubs / "sitecustomize.py").write_text(PRESEED_STUBS)
    config = tmp_path / "config.toml"
    config.write_text(f'[xdp]\nbpf_pin_dir = "{tmp_path}/xdp_fw"\n\n[abuseipdb]\nenabled = {str(enabled).lower()}\n')
    calls = tmp_path / "calls.json"
    env = {
        **os.environ, "PYTHON3_BIN": sys.executable, "PYTHON_LIB_DIR": str(REPO), "PYTHONPATH": str(stubs),
        "TOML_CONFIG": str(config), "AUTO_XDP_ICMP_DEGRADE_OK": "0", "RUN_STATE_DIR": str(tmp_path / "run"),
        "PRESEED_CALLS": str(calls), "PRESEED_CARRIED": json.dumps(carried), "PRESEED_FAILURES": str(failures),
    }
    script = 'source "$1/runtime/auto_xdp_runtime_common.sh"; preseed_xdp_candidate_policy "$2" 0'
    result = subprocess.run(["bash", "-c", script, "preseed", str(REPO), pin_dir], env=env,
                            capture_output=True, text=True, timeout=60)
    return result, json.loads(calls.read_text())


def test_the_preseed_helper_carries_the_running_blocklist_into_the_candidate(tmp_path):
    live, candidate = f"{tmp_path}/xdp_fw", f"{tmp_path}/xdp_fw_next"
    result, calls = run_preseed(tmp_path, candidate)
    assert (result.returncode, result.stderr) == (0, "")
    # Asked of the candidate's backend, after its policy was reconciled, for the configured live directory.
    assert calls == [["sync", candidate], ["carry", live, candidate], ["close"]]
    assert result.stdout == "[auto_xdp] AbuseIPDB blocklist: 3 entries carried over from the running generation.\n"


@pytest.mark.parametrize("carried", [None, 0])
def test_the_preseed_helper_says_when_the_blocklist_starts_empty(tmp_path, carried):
    result, calls = run_preseed(tmp_path, f"{tmp_path}/xdp_fw_next", carried=carried)
    assert (result.returncode, result.stderr) == (0, "")
    assert result.stdout == "[auto_xdp] AbuseIPDB blocklist: empty until the daemon's first refresh loads it.\n"


@pytest.mark.parametrize(("pin_dir", "enabled"), [("xdp_fw", True), ("xdp_fw/", True), ("xdp_fw_next", False)])
def test_the_preseed_helper_copies_nothing_onto_itself_or_when_disabled(tmp_path, pin_dir, enabled):
    result, calls = run_preseed(tmp_path, f"{tmp_path}/{pin_dir}", enabled=enabled)
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")
    assert [call[0] for call in calls] == ["sync", "close"]


def test_the_preseed_helper_does_not_copy_into_a_candidate_it_rejects(tmp_path):
    result, calls = run_preseed(tmp_path, f"{tmp_path}/xdp_fw_next", failures=2)
    assert result.returncode == 1 and "2 BPF map update failure(s)" in result.stderr
    assert [call[0] for call in calls] == ["sync", "close"]
