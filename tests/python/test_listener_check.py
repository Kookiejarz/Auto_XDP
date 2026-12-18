"""Listeners that come or go without an event still reach a reconcile, and soon."""
from __future__ import annotations

import os
import socket
import sys
from unittest import mock

import pytest

from auto_xdp import config as cfg, syncer as syncer_mod
from auto_xdp.discovery import listener_check, listeners
from auto_xdp.discovery.listener_check import ListenerCheck, listening_sockets
from auto_xdp.discovery.notifications import Notification


DNS = ("udp", 53, ("0.0.0.0",), 1001)
QUERY_PORT = ("udp", 27015, ("0.0.0.0",), 1002)
WEB = ("tcp", 443, ("::", "0.0.0.0"), 1003)
CLIENT = ("udp", 41234, ("0.0.0.0",), 1004)
CLIENT_2 = ("udp", 52711, ("0.0.0.0",), 1005)


class Tables:
    """The socket tables, read in turn: each reading returns the next set."""

    def __init__(self, *readings) -> None:
        self.readings = list(readings)

    def __call__(self, **_):
        reading = self.readings.pop(0)
        if isinstance(reading, BaseException):
            raise reading
        return None if reading is None else frozenset(reading)


def checks(tables: Tables, *, reconciled_at=(0,), seconds_apart=100.0) -> list[bool]:
    """What each check reports; a reconcile starts before the readings named.

    Readings are *seconds_apart*; by default far enough that no reconcile the
    check requested holds back the next one.
    """
    clock = [0.0]
    check = ListenerCheck(tables, monotonic=lambda: clock[0])
    reported = []
    reading = 0
    while tables.readings:
        if reading in reconciled_at:
            check.reconcile_started()
        else:
            reported.append(check.changed())
        reading += 1
        clock[0] += seconds_apart
    return reported


def test_a_listener_opened_later_is_reported_once_two_readings_saw_it():
    # The reconcile saw DNS; QUERY_PORT opens before the third check.
    tables = Tables({DNS}, {DNS}, {DNS}, {DNS, QUERY_PORT}, {DNS, QUERY_PORT})
    assert checks(tables) == [False, False, False, True]


def test_the_reconcile_that_found_a_listener_settles_it():
    tables = Tables({DNS}, {DNS}, {DNS, QUERY_PORT}, {DNS, QUERY_PORT},
                    {DNS, QUERY_PORT}, {DNS, QUERY_PORT}, {DNS, QUERY_PORT})
    assert checks(tables, reconciled_at=(0, 4)) == [False, False, True, False, False]


def test_a_listener_found_by_an_event_driven_reconcile_needs_no_second_one():
    # The service's exec woke a reconcile that already found its socket.
    tables = Tables({DNS}, {DNS}, {DNS, QUERY_PORT}, {DNS, QUERY_PORT}, {DNS, QUERY_PORT}, {DNS, QUERY_PORT})
    assert checks(tables, reconciled_at=(0, 3)) == [False, False, False, False]


def test_a_listener_the_reconcile_saw_is_reported_closed_once_two_readings_missed_it():
    tables = Tables({DNS, WEB}, {DNS, WEB}, {DNS, WEB}, {DNS}, {DNS}, {DNS})
    assert checks(tables) == [False, False, False, True, False]


def test_one_dump_that_skips_a_listener_wakes_nothing():
    tables = Tables({DNS, WEB}, {DNS, WEB}, {DNS, WEB}, {DNS}, {DNS, WEB}, {DNS, WEB})
    assert checks(tables) == [False] * 5


class Timeline:
    """A ListenerCheck on a clock; the tables are a function of the time."""

    def __init__(self, tables) -> None:
        self.clock = 0.0
        self.check = ListenerCheck(lambda **_: frozenset(tables(self.clock)), monotonic=lambda: self.clock)
        self.check.reconcile_started()

    def checks(self, times) -> list[bool]:
        """What the check reports at each time; a reconcile follows each request."""
        reported = []
        for at in times:
            self.clock = at
            reported.append(self.check.changed())
            if reported[-1]:
                self.check.reconcile_started()
        return reported

    def requests(self, times) -> list[float]:
        return [at for at, requested in zip(times, self.checks(times)) if requested]


def opened_at(*opened):
    """The tables at a time: DNS, and each (socket, opening time) since it opened."""
    return lambda at: {DNS} | {sock for sock, since in opened if at >= since}


def test_back_to_back_changes_are_spaced_out_up_to_the_periodic_interval():
    # A new socket every two seconds, each open for two, read once a second.
    timeline = Timeline(lambda at: {DNS, ("udp", 20000 + int(at // 2), ("0.0.0.0",), int(at // 2))})
    requested = timeline.requests([float(second) for second in range(1, 200)])
    assert requested[0] == 3.0
    gaps = [later - earlier for earlier, later in zip(requested, requested[1:])]
    assert gaps[:5] == [2.0, 4.0, 8.0, 16.0, 30.0]
    assert set(gaps[5:]) == {30.0}


def test_a_change_after_a_quiet_spell_is_requested_at_once_and_soon_after_another():
    socks = [("udp", 30000 + n, ("0.0.0.0",), 2000 + n) for n in range(5)]
    timeline = Timeline(opened_at(*zip(socks, (0.5, 2.5, 4.5, 50.5, 52.5))))
    requested = timeline.requests([float(second) for second in range(1, 61)])
    # The third waits for a pause of four seconds; after 40 quiet seconds the
    # pauses start again from none.
    assert requested == [2.0, 4.0, 8.0, 52.0, 54.0]


def test_a_closing_found_during_a_pause_is_requested_when_it_ends():
    # WEB opens and is requested at 2.0 (a pause until 4.0), then closes at
    # 2.3: missed at 2.4 and 2.6, so found at 2.6 and kept until 4.0.
    timeline = Timeline(lambda at: {DNS, WEB} if 0.5 <= at < 2.3 else {DNS})
    reported = timeline.checks([1.0, 2.0, 2.2, 2.4, 2.6, 2.8, 3.0, 4.0, 5.0])
    assert reported == [False, True, False, False, False, False, False, True, False]


def test_a_reconcile_for_another_reason_settles_a_change_found_during_a_pause():
    timeline = Timeline(opened_at((WEB, 0.5), (QUERY_PORT, 2.5)))
    reported = timeline.checks([1.0, 2.0, 3.0, 3.5])
    timeline.clock = 3.7
    timeline.check.reconcile_started()  # an exec woke the daemon
    reported += timeline.checks([4.0, 5.0, 6.0])
    assert reported == [False, True, False, False, False, False, False]


def test_a_reconcile_for_another_reason_after_a_pause_takes_the_next_turn():
    # So under steady churn the periodic round takes the check's turn, and
    # the check adds no round of its own.
    first, second, third = (("udp", 31000 + n, ("0.0.0.0",), 3000 + n) for n in range(3))
    timeline = Timeline(opened_at((first, 0.5), (second, 2.5), (third, 8.6)))
    assert timeline.checks([1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]) == [False, True, False, True] + [False] * 4
    # The pause of four seconds has ended when an exec wakes the daemon at
    # 8.5; the third socket, found at 10.0, waits for 8.5 + 4.
    timeline.clock = 8.5
    timeline.check.reconcile_started()
    assert timeline.checks([9.0, 10.0, 11.0, 12.0, 13.0]) == [False, False, False, False, True]


def test_a_reconcile_for_another_reason_during_a_pause_does_not_lengthen_it():
    first, second, third = (("udp", 31000 + n, ("0.0.0.0",), 3000 + n) for n in range(3))
    timeline = Timeline(opened_at((first, 0.5), (second, 2.5), (third, 5.5)))
    assert timeline.checks([1.0, 2.0, 3.0, 4.0]) == [False, True, False, True]
    # A container listing refresh at 5.0, inside the pause until 8.0; the
    # third socket, found at 7.0, is still requested when the pause ends.
    timeline.clock = 5.0
    timeline.check.reconcile_started()
    assert timeline.checks([6.0, 7.0, 8.0]) == [False, False, True]


def test_a_listener_that_opened_and_closed_unseen_wakes_nothing_when_it_goes():
    # No reconcile follows the request; two readings then miss QUERY_PORT.
    tables = Tables({DNS}, {DNS}, {DNS, QUERY_PORT}, {DNS, QUERY_PORT}, {DNS}, {DNS})
    assert checks(tables, reconciled_at=(0,)) == [False, False, True, False, False]


def test_a_client_socket_seen_by_one_reading_wakes_nothing():
    tables = Tables({DNS}, {DNS}, {DNS, CLIENT}, {DNS}, {DNS, CLIENT_2}, {DNS}, {DNS})
    assert checks(tables) == [False] * 6


def test_a_client_socket_that_the_reconcile_caught_wakes_nothing_when_it_closes():
    # Otherwise a host that sends queries from unconnected sockets would
    # reconcile after every reconcile that happened to see one of them.
    tables = Tables({DNS}, {DNS}, {DNS, CLIENT}, {DNS}, {DNS, CLIENT_2}, {DNS}, {DNS})
    assert checks(tables, reconciled_at=(0, 2, 4)) == [False, False, False, False]


def test_without_a_reconcile_there_is_nothing_to_compare_with():
    assert checks(Tables({DNS}, {DNS, WEB}, {DNS, WEB}), reconciled_at=()) == [False, False, False]


FAILURES = [None, OSError("ENOBUFS"), listeners.DiscoveryError("truncated dump")]


@pytest.mark.parametrize("failure", FAILURES)
def test_a_reading_that_fails_is_left_out(failure):
    # The readings on either side of it are two in a row.
    tables = Tables({DNS}, {DNS, WEB}, failure, {DNS, WEB})
    assert checks(tables) == [False, False, True]


@pytest.mark.parametrize("failure", FAILURES)
@pytest.mark.parametrize("failed_at", [3, 4])
def test_a_reading_that_fails_around_a_closing_does_not_lose_it(failure, failed_at):
    # WEB is seen twice, then missed twice, with a failed reading before or
    # between the misses: the history must survive it.
    readings = [{DNS, WEB}, {DNS, WEB}, {DNS, WEB}, {DNS}, {DNS}]
    readings.insert(failed_at, failure)
    assert checks(Tables(*readings)) == [False, False, False, False, True]


def test_a_reconcile_whose_reading_fails_leaves_nothing_to_compare_with():
    tables = Tables(OSError("EPERM"), {DNS, WEB}, {DNS, WEB}, {DNS})
    assert checks(tables) == [False, False, False]


def _dump_calls(monkeypatch, tmp_path, *, sctp_loaded: bool, built_in: bool = False) -> list[int]:
    module = tmp_path / "sctp_diag"
    if sctp_loaded and not module.exists():
        module.mkdir()
    monkeypatch.setattr(listener_check, "_SCTP_DIAG_MODULE", str(module))
    monkeypatch.setattr(listener_check, "_sctp_diag_built_in", lambda: built_in)
    monkeypatch.setattr(listeners, "_IS_LINUX", True)
    calls: list[int] = []

    def dump(family, protocol, states):
        calls.append(protocol)
        return iter(())

    monkeypatch.setattr(listeners, "_nldiag_dump", dump)
    assert listening_sockets() == frozenset()
    return calls


def test_sctp_is_read_only_while_its_diag_handler_is_present(monkeypatch, tmp_path):
    # Without the handler, every SCTP dump makes the kernel run modprobe.
    assert listeners._IPPROTO_SCTP not in _dump_calls(monkeypatch, tmp_path, sctp_loaded=False)
    assert _dump_calls(monkeypatch, tmp_path, sctp_loaded=True).count(listeners._IPPROTO_SCTP) == 2
    assert _dump_calls(monkeypatch, tmp_path / "x", sctp_loaded=False, built_in=True).count(listeners._IPPROTO_SCTP) == 2


@pytest.mark.parametrize(("contents", "built_in"), [
    ("kernel/net/ipv4/inet_diag.ko\nkernel/net/sctp/sctp_diag.ko\n", True),
    ("kernel/net/ipv4/inet_diag.ko\nkernel/net/sctp/sctp.ko\n", False),
    (None, False),
])
def test_a_built_in_sctp_diag_handler_is_found_in_modules_builtin(monkeypatch, tmp_path, contents, built_in):
    listing = tmp_path / "modules.builtin"
    if contents is not None:
        listing.write_text(contents)
    monkeypatch.setattr(listener_check, "_MODULES_BUILTIN", str(listing))
    assert listener_check._sctp_diag_built_in.__wrapped__() is built_in


def test_the_readings_read_sctp_as_the_reconcile_did(monkeypatch):
    # Discovery's own SCTP dump can load the diag module after the reconcile
    # read the tables without SCTP. Readings that then saw SCTP listeners
    # would report them opened, though none opened.
    present = [False]
    monkeypatch.setattr(listener_check, "sctp_diag_present", lambda: present[0])
    asked = []

    def read(*, config, sctp):
        asked.append(sctp)
        return frozenset({DNS})

    check = ListenerCheck(read)
    check.reconcile_started()
    present[0] = True
    check.changed()
    check.changed()
    check.reconcile_started()
    check.changed()
    assert asked == [False, False, False, True, True]


def test_there_are_no_socket_tables_to_read_off_linux(monkeypatch):
    monkeypatch.setattr(listeners, "_IS_LINUX", False)
    assert listening_sockets() is None


def test_tcp_pressure_uses_existing_listener_dump_and_is_bounded(monkeypatch):
    config = cfg.parse_toml_config({"modules": {"syncookie": {"enabled": True}}})
    pressure = [3]
    clock = [0.0]

    def dump(family, protocol, states):
        if family == socket.AF_INET and protocol == socket.IPPROTO_TCP:
            yield listeners._DiagSocket(443, 0, ("0.0.0.0",), 0, pressure[0], 4)
            yield listeners._DiagSocket(443, 0, ("0.0.0.0",), 0, 0, 4)
            yield listeners._DiagSocket(80, 0, ("0.0.0.0",), 0, 3, 0)
            yield listeners._DiagSocket(22, 0, ("127.0.0.1",), 0, 3, 4)

    monkeypatch.setattr(listeners, "_IS_LINUX", True)
    monkeypatch.setattr(listeners, "_nldiag_dump", dump)
    monkeypatch.setattr(listeners, "_parse_proc_udp", lambda _: {})
    monkeypatch.setattr(cfg, "snapshot_config", lambda: config)
    observed = listeners._get_listening_ports_netlink(config=config)
    assert observed.tcp_accept_pressure == {443}
    check = ListenerCheck(listening_sockets, monotonic=lambda: clock[0])
    check.reconcile_started()
    check.watch_accept_queues({443}, observed.tcp_accept_pressure)
    assert not check.changed()
    pressure[0] = 2
    assert check.changed()
    check.reconcile_started()
    check.watch_accept_queues({443}, set())
    pressure[0] = 3
    clock[0] += 1.0
    assert not check.changed()
    clock[0] += listener_check.PRESSURE_PAUSE_SECONDS
    assert check.changed()
    check.reconcile_started()
    check.watch_accept_queues({80}, set())
    clock[0] += listener_check.PRESSURE_PAUSE_SECONDS
    assert not check.changed()


@pytest.mark.skipif(sys.platform != "linux", reason="reads the running kernel's socket tables")
def test_tcp_accept_pressure_uses_kernel_listen_queue():
    with socket.socket() as listener, socket.socket() as client:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(3)
        client.settimeout(3)
        client.connect(listener.getsockname())
        inode = os.fstat(listener.fileno()).st_ino

        def busy():
            return next(sock.accept_queue_busy for sock in listeners._nldiag_dump(
                socket.AF_INET, socket.IPPROTO_TCP, listeners._SS_LISTEN) if sock.inode == inode)

        assert busy()
        listener.accept()[0].close()
        assert not busy()


@pytest.mark.skipif(sys.platform != "linux", reason="reads the running kernel's socket tables")
def test_reads_the_listeners_discovery_would_expose_and_no_others():
    def cookie(sock: socket.socket) -> int:
        return int.from_bytes(sock.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_COOKIE", 57), 8), sys.byteorder)

    def read(*, exclude_loopback: bool) -> dict[int, tuple]:
        with mock.patch.object(cfg, "DISCOVERY_EXCLUDE_PORTS", {excluded.getsockname()[1]}), \
             mock.patch.object(cfg, "DISCOVERY_EXCLUDE_LOOPBACK", exclude_loopback):
            found = listening_sockets()
        assert found is not None
        return {entry[3]: entry for entry in found}

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as excluded, \
         socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, \
         socket.socket(socket.AF_INET, socket.SOCK_STREAM) as local:
        server.bind(("0.0.0.0", 0))
        peer.bind(("127.0.0.1", 0))
        # Connected to a loopback peer, the client's own address is loopback too.
        client.connect(peer.getsockname())
        excluded.bind(("0.0.0.0", 0))
        listener.bind(("0.0.0.0", 0))
        listener.listen()
        local.bind(("127.0.0.1", 0))
        local.listen()
        cookies = read(exclude_loopback=True)
        assert cookies[cookie(server)] == ("udp", server.getsockname()[1], ("0.0.0.0",), cookie(server))
        assert cookies[cookie(listener)] == ("tcp", listener.getsockname()[1], ("0.0.0.0",), cookie(listener))
        # A loopback bind is not exposed, and an excluded port is not discovered.
        assert not {cookie(peer), cookie(local), cookie(excluded)} & set(cookies)
        # With loopback binds exposed, the unconnected peer counts and the
        # connected client still does not: it is a client, whatever its address.
        cookies = read(exclude_loopback=False)
        assert cookie(peer) in cookies and cookie(local) in cookies
        assert cookie(client) not in cookies


def watch_sync_times(tables, *, seconds: float, events: tuple[float, ...] = ()) -> list[float]:
    """When the daemon reconciles, in seconds after its first round.

    *tables* says which listeners exist at a time, in seconds after start.
    """
    # Times stay in one binade, where adding and subtracting whole seconds and
    # their thousandths is exact: a round requested at t and a pause of p are
    # then due at the tick t + p, not a float's breadth after it.
    start = 4096.0
    backend = mock.MagicMock()
    backend.last_apply_failures = 0
    backend.last_apply_result = None
    backend.is_stale.return_value = False
    backend.verify_kernel_state.return_value = 0
    backend.ensure_conntrack_activation.return_value = False
    clock = [start]
    synced: list[float] = []

    def wait(timeout):
        if clock[0] - start >= seconds:
            raise KeyboardInterrupt()
        before = clock[0] - start
        clock[0] += max(timeout, 0.001)
        if any(before < at <= clock[0] - start for at in events):
            return Notification(clock[0], clock[0], True)
        return None

    notifications = mock.MagicMock()
    notifications.wait.side_effect = wait
    with mock.patch.object(syncer_mod, "open_backend", return_value=backend), \
         mock.patch.object(syncer_mod, "NotificationReceiver", return_value=notifications), \
         mock.patch.object(syncer_mod, "sync_once", side_effect=lambda *a, **k: synced.append(round(clock[0] - start, 3))), \
         mock.patch.object(syncer_mod, "listening_sockets", side_effect=lambda **_: frozenset(tables(clock[0] - start))), \
         mock.patch.object(cfg, "DEBOUNCE_SECONDS", 0.4):
        syncer_mod.watch(dry_run=False, backend_name="xdp", monotonic=lambda: clock[0], mode="enforce")
    return synced


def test_a_late_udp_bind_is_reconciled_within_two_seconds_instead_of_thirty():
    # A service that started before the daemon's last round binds its UDP
    # port at 4.5 s; nothing else happens until the periodic round at 30 s.
    times = watch_sync_times(lambda at: {DNS, QUERY_PORT} if at >= 4.5 else {DNS}, seconds=35.0)
    assert times == [0.0, pytest.approx(6.0, abs=0.01)]
    assert times[1] - 4.5 <= 2 * syncer_mod.LISTENER_CHECK_INTERVAL_SECONDS


def test_a_closed_udp_socket_is_reconciled_within_two_seconds():
    times = watch_sync_times(lambda at: {DNS, QUERY_PORT} if at < 7.5 else {DNS}, seconds=20.0)
    assert times == [0.0, pytest.approx(9.0, abs=0.01)]


def test_sockets_that_each_live_a_few_seconds_cannot_keep_the_daemon_reconciling():
    # A media server's per-call ports: a new one every 3 s, each open for 3 s
    # (from 1.5 s before a multiple of three to 1.5 s after).
    def tables(at: float):
        call = int((at + 1.5) // 3)
        return {DNS, ("udp", 20000 + call, ("0.0.0.0",), call)}

    times = watch_sync_times(tables, seconds=200.0)
    gaps = [round(later - earlier, 1) for earlier, later in zip(times, times[1:])]
    # Found 3 s after the first round, then rounds 3, 4, 8 and 16 s apart,
    # then one every 30 s: the periodic round, which the check has joined.
    assert gaps[:5] == [3.0, 3.0, 4.0, 8.0, 16.0]
    assert set(gaps[5:]) == {30.0}


def test_client_sockets_that_live_less_than_a_second_cost_no_reconcile():
    # A query every 0.25 s from a fresh unconnected socket that lives 0.1 s.
    def tables(at: float):
        return {DNS, ("udp", 40000 + int(at * 4), ("0.0.0.0",), int(at * 4))} if at % 0.25 < 0.1 else {DNS}

    assert watch_sync_times(tables, seconds=29.0) == [0.0]


def test_a_listener_an_event_already_reconciled_is_not_reconciled_again():
    # The service's exec at 3 s woke a round that found its socket.
    times = watch_sync_times(lambda at: {DNS, QUERY_PORT} if at >= 2.9 else {DNS}, seconds=20.0, events=(3.0,))
    assert times == [0.0, pytest.approx(3.0, abs=0.01)]
