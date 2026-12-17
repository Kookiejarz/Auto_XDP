import struct
import socket
import unittest

import pytest

import auto_xdp.discovery.sock_state as sock_state_mod
from auto_xdp.discovery.sock_state import SockStateReader, SOCK_STATE_EVENT_SIZE

_STRUCT = struct.Struct("<QHBBB3x")
_AF_INET  = 2
_AF_INET6 = 10
_TCP      = 6


def _make_raw(ts_ns=1000, port=8080, proto=_TCP, action=1, family=_AF_INET):
    return _STRUCT.pack(ts_ns, port, proto, action, family)


class TestSockStateReader(unittest.TestCase):

    def test_event_size_constant(self):
        self.assertEqual(SOCK_STATE_EVENT_SIZE, 16)

    def test_decode_open_ipv4(self):
        raw = _make_raw(ts_ns=123456789, port=443, action=1, family=_AF_INET)
        ev = SockStateReader.decode_raw(raw)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["type"],   "port_change")
        self.assertEqual(ev["port"],   443)
        self.assertEqual(ev["proto"],  "tcp")
        self.assertEqual(ev["action"], "open")
        self.assertEqual(ev["family"], 4)
        self.assertEqual(ev["ts_ns"],  123456789)

    def test_decode_close_ipv6(self):
        raw = _make_raw(port=22, action=0, family=_AF_INET6)
        ev = SockStateReader.decode_raw(raw)
        self.assertEqual(ev["action"], "close")
        self.assertEqual(ev["family"], 6)

    def test_decode_returns_none_for_short_buffer(self):
        ev = SockStateReader.decode_raw(b"\x00" * 15)
        self.assertIsNone(ev)

    def test_decode_unknown_proto_uses_string(self):
        raw = _make_raw(proto=132)  # SCTP
        ev = SockStateReader.decode_raw(raw)
        self.assertEqual(ev["proto"], "sctp")

    def test_seen_at_is_recent(self):
        raw = _make_raw()
        with mock.patch.object(sock_state_mod.time, "time", return_value=1234.5):
            ev = SockStateReader.decode_raw(raw)
        self.assertEqual(ev["seen_at"], 1234.5)


import json
import os
import stat
import tempfile
from pathlib import Path
from unittest import mock
import pkt_relay as relay_mod


class TestRelayBroadcastPortChange(unittest.TestCase):

    def test_tracepoint_attach_passes_program_fd_by_value(self):
        with (
            mock.patch.object(relay_mod, "_tp_id", return_value=123),
            mock.patch.object(relay_mod, "obj_get", return_value=41),
            mock.patch.object(relay_mod.platform, "machine", return_value="x86_64"),
            mock.patch.object(relay_mod.os, "cpu_count", return_value=1),
            mock.patch.object(relay_mod, "_libc") as libc,
            mock.patch.object(relay_mod.fcntl, "ioctl") as ioctl,
            mock.patch.object(relay_mod.os, "close"),
        ):
            libc.syscall.return_value = 42
            self.assertEqual(relay_mod.attach_tracepoint("/prog", "sock/tp"), [42])

            attr = bytes(libc.syscall.call_args.args[1]._obj)
            self.assertEqual(struct.unpack_from("<IIQ", attr), (2, 128, 123))
            ioctl.assert_any_call(42, relay_mod._PERF_EVENT_IOC_SET_BPF, 41)

    def test_ringbuf_reader_accepts_sock_state_record_size(self):
        raw = _make_raw(port=45683)
        reader = relay_mod.RingBufReader.__new__(relay_mod.RingBufReader)
        reader._mask = 63
        reader._event_size = SOCK_STATE_EVENT_SIZE
        reader._consumer = bytearray(8)
        reader._producer = bytearray(struct.pack("<Q", 24))
        reader._data = bytearray(struct.pack("<II", len(raw), 0) + raw + b"\0" * 40)

        self.assertEqual(list(reader.drain()), [raw])

    def _make_relay(self):
        rb = mock.MagicMock()
        rb.drain.return_value = iter([])
        rb.fileno.return_value = 99
        return relay_mod.RelayServer(
            rb,
            sock_path="/tmp/_test_relay_t5.sock",
            retention_seconds=5,
            max_events=100,
            max_history_send=10,
        )

    def test_broadcast_port_change_preserves_type(self):
        server = self._make_relay()
        sent = []

        class FakeConn:
            def sendall(self, data):
                sent.append(data)

        server._clients[1] = FakeConn()
        ev = {"type": "port_change", "port": 8080, "action": "open",
              "proto": "tcp", "ts_ns": 1, "seen_at": 1.0, "family": 4}
        server._broadcast(ev)
        self.assertEqual(len(sent), 1)
        decoded = json.loads(sent[0].decode().strip())
        self.assertEqual(decoded["type"], "port_change")
        self.assertEqual(decoded["port"], 8080)

    def test_broadcast_packet_event_wraps_with_event_type(self):
        server = self._make_relay()
        sent = []

        class FakeConn:
            def sendall(self, data):
                sent.append(data)

        server._clients[1] = FakeConn()
        ev = {"src": "1.2.3.4", "dport": 80, "verdict": "DROP", "seen_at": 1.0}
        server._broadcast(ev)
        decoded = json.loads(sent[0].decode().strip())
        self.assertEqual(decoded["type"], "event")

    def test_history_retention_uses_relay_wall_clock_not_bpf_timestamp(self):
        server = self._make_relay()
        server._history.extend(
            [
                {"ts_ns": 1, "seen_at": 994.0},
                {"ts_ns": 2, "seen_at": 996.0},
            ]
        )
        with mock.patch.object(relay_mod.time, "time", return_value=1000.0):
            server._trim_history()
        self.assertEqual(len(server._history), 1)
        self.assertEqual(server._history[0]["seen_at"], 996.0)


@pytest.mark.component
class TestRelaySecurity(unittest.TestCase):
    def _relay(self, directory: str) -> relay_mod.RelayServer:
        rb = mock.MagicMock()
        rb.drain.return_value = iter([])
        rb.fileno.return_value = 99
        return relay_mod.RelayServer(
            rb,
            sock_path=str(Path(directory) / "pkt_events.sock"),
            retention_seconds=5,
            max_events=10,
            max_history_send=2,
        )

    def test_socket_directory_and_node_are_restricted(self):
        with tempfile.TemporaryDirectory() as directory:
            server = self._relay(directory)
            server._open_server()
            try:
                parent_mode = stat.S_IMODE(os.stat(directory).st_mode)
                socket_mode = stat.S_IMODE(os.stat(server._sock_path).st_mode)
                self.assertEqual(parent_mode, 0o750)
                self.assertEqual(socket_mode, relay_mod.SOCKET_MODE)
            finally:
                server._cleanup()

    def test_socket_path_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target"
            target.write_text("not a socket")
            socket_path = Path(directory) / "pkt_events.sock"
            socket_path.symlink_to(target)
            server = self._relay(directory)
            with self.assertRaises(RuntimeError):
                server._open_server()
            self.assertEqual(target.read_text(), "not a socket")

    def test_unauthorized_client_is_rejected_before_history(self):
        with tempfile.TemporaryDirectory() as directory:
            server = self._relay(directory)
            server._open_server()
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                client.connect(server._sock_path)
                with mock.patch.object(relay_mod, "_peer_is_authorized", return_value=False):
                    server._accept_client()
                self.assertEqual(server._clients, {})
            finally:
                client.close()
                server._cleanup()

    def test_initial_history_is_sent_before_client_becomes_nonblocking(self):
        server = self._relay("/tmp")
        conn = mock.MagicMock()
        conn.fileno.return_value = 7
        conn.recv.side_effect = BlockingIOError()
        server._server = mock.MagicMock()
        server._server.accept.return_value = (conn, None)

        with mock.patch.object(relay_mod, "_peer_is_authorized", return_value=True):
            server._accept_client()

        self.assertEqual(conn.method_calls[:2], [
            mock.call.recv(1, socket.MSG_DONTWAIT), mock.call.settimeout(1.0),
        ])
        self.assertEqual(json.loads(conn.sendall.call_args_list[0].args[0])["type"], "history")
        self.assertEqual(conn.method_calls[-2], mock.call.setblocking(False))
        self.assertIs(server._clients[7], conn)

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux SO_PEERCRED is required")
    def test_peer_credentials_authorize_same_process(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.assertTrue(relay_mod._peer_is_authorized(left))
            self.assertTrue(relay_mod._peer_is_authorized(right))
        finally:
            left.close()
            right.close()

    def test_pid_file_is_locked_and_removed_only_by_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_path = str(Path(directory) / "relay.pid")
            fd = relay_mod._write_pid(pid_path)
            try:
                self.assertEqual(
                    stat.S_IMODE(os.stat(pid_path).st_mode),
                    relay_mod.PID_FILE_MODE,
                )
                self.assertEqual(Path(pid_path).read_text(), f"{os.getpid()}\n")
                with self.assertRaises(OSError):
                    relay_mod._write_pid(pid_path)
            finally:
                relay_mod._remove_pid(pid_path, fd)
            self.assertFalse(os.path.exists(pid_path))

    def test_pid_symlink_is_rejected_without_touching_target(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target"
            target.write_text("protected")
            pid_path = Path(directory) / "relay.pid"
            pid_path.symlink_to(target)
            with self.assertRaises(OSError):
                relay_mod._write_pid(str(pid_path))
            self.assertEqual(target.read_text(), "protected")


import auto_xdp.discovery.notifications as notifications_mod


class TestSyncerDrainRelayLines(unittest.TestCase):

    def test_port_change_line_returns_true(self):
        line = json.dumps({
            "type": "port_change", "port": 9999, "action": "open",
            "proto": "tcp", "ts_ns": 1, "seen_at": 1.0, "family": 4,
        }).encode() + b"\n"
        fake_sock = mock.MagicMock()
        fake_sock.recv.side_effect = [line, BlockingIOError()]
        triggered = notifications_mod._drain_relay_lines(fake_sock)
        self.assertTrue(triggered)

    def test_non_port_change_line_returns_false(self):
        line = json.dumps({"type": "event", "verdict": "DROP"}).encode() + b"\n"
        fake_sock = mock.MagicMock()
        fake_sock.recv.side_effect = [line, BlockingIOError()]
        triggered = notifications_mod._drain_relay_lines(fake_sock)
        self.assertFalse(triggered)

    def test_empty_recv_raises_connection_reset(self):
        fake_sock = mock.MagicMock()
        fake_sock.recv.return_value = b""
        with self.assertRaises(ConnectionResetError):
            notifications_mod._drain_relay_lines(fake_sock)

    def test_port_change_split_across_reads_is_preserved(self):
        line = json.dumps({
            "type": "port_change", "port": 9999, "action": "open",
            "proto": "tcp", "ts_ns": 1, "seen_at": 1.0, "family": 4,
        }).encode() + b"\n"
        split_at = len(line) // 2
        pending = bytearray()
        fake_sock = mock.MagicMock()
        fake_sock.recv.side_effect = [line[:split_at], BlockingIOError()]

        self.assertFalse(notifications_mod._drain_relay_lines(fake_sock, pending))
        self.assertEqual(bytes(pending), line[:split_at])

        fake_sock.recv.side_effect = [line[split_at:], BlockingIOError()]
        self.assertTrue(notifications_mod._drain_relay_lines(fake_sock, pending))
        self.assertEqual(pending, bytearray())


import auto_xdp.tui.app as tui_mod


class TestTuiPortsDirty(unittest.TestCase):

    def _make_relay(self):
        return tui_mod.RelayClient("/tmp/test-relay.sock", max_events=100)

    def test_port_change_sets_ports_dirty(self):
        relay = self._make_relay()
        relay._append({"type": "port_change", "port": 443, "action": "open",
                       "proto": "tcp", "ts_ns": 1, "seen_at": 1.0, "family": 4})
        self.assertTrue(relay.ports_dirty)

    def test_packet_event_does_not_set_ports_dirty(self):
        relay = self._make_relay()
        relay._append({"type": "event", "verdict": "DROP", "seen_at": 1.0})
        self.assertFalse(relay.ports_dirty)


class TestSnapshotWorkerWakeup(unittest.TestCase):

    def _make_worker(self):
        return tui_mod.SnapshotWorker(mock.Mock(interval=30, graph_interval=None, iface="lo"))

    def test_wakeup_sets_event(self):
        worker = self._make_worker()
        self.assertFalse(worker._wakeup.is_set())
        worker.wakeup()
        self.assertTrue(worker._wakeup.is_set())

    def test_approval_query_is_opt_in(self):
        worker = self._make_worker()
        worker.show_approvals(True)
        self.assertTrue(worker._include_approvals)
        self.assertTrue(worker._wakeup.is_set())

    def test_stop_also_sets_wakeup(self):
        worker = self._make_worker()
        worker._thread = mock.MagicMock()
        worker._handler_thread = mock.MagicMock()
        worker.network = mock.MagicMock()
        worker.stop()
        self.assertTrue(worker._wakeup.is_set())
        self.assertTrue(worker._handler_wakeup.is_set())
        self.assertTrue(worker._stop.is_set())
        worker.network.stop.assert_called_once_with()
        worker._thread.join.assert_called_once()
        worker._handler_thread.join.assert_called_once()

    def test_a_real_worker_stops_all_of_its_threads(self):
        with (mock.patch.object(tui_mod, "_collect_snapshot", side_effect=RuntimeError("no kernel here")),
              mock.patch.object(tui_mod, "_handler_inventory", return_value=tui_mod.HandlerInventory()),
              mock.patch.object(tui_mod, "collect_catalog", return_value=tui_mod.HandlerInventory()),
              mock.patch.object(tui_mod.handler_catalog.Context, "from_args"),
              mock.patch.object(tui_mod, "_load_toml", return_value={})):
            worker = self._make_worker()
            threads = worker._thread, worker.network._thread, worker._handler_thread
            worker.start()
            try:
                self.assertTrue(all(thread.is_alive() for thread in threads))
            finally:
                worker.stop()
        self.assertFalse(any(thread.is_alive() for thread in threads))


if __name__ == "__main__":
    unittest.main()


def test_relay_retries_late_socket_tracker_and_closes_owned_resources(monkeypatch):
    import pkt_relay

    packet_ring, socket_ring = mock.Mock(), mock.Mock()
    server = pkt_relay.RelayServer(packet_ring, sock_state_pin_path="/late/sock_state_rb")
    open_ring = mock.Mock(side_effect=[FileNotFoundError(), socket_ring, socket_ring])
    attach = mock.Mock(side_effect=[[], [42]])
    monkeypatch.setattr(pkt_relay, "RingBufReader", open_ring)
    monkeypatch.setattr(pkt_relay, "attach_tracepoint", attach)
    monkeypatch.setattr(pkt_relay.os.path, "exists", lambda _path: False)
    server._connect_sock_state()  # Neither the map nor the program is ready.
    assert server._ss is None
    server._connect_sock_state()  # Map published, attachment still unavailable.
    assert server._ss is None
    socket_ring.close.assert_called_once()
    socket_ring.reset_mock()
    server._connect_sock_state()
    assert server._ss is not None
    server._connect_sock_state()  # Never attach the same tracker twice.
    assert open_ring.call_count == 3
    assert attach.call_count == 2
    with mock.patch.object(pkt_relay.os, "close") as close, \
         mock.patch.object(pkt_relay.os, "unlink"):
        server._cleanup()
    socket_ring.close.assert_called_once()
    close.assert_called_once_with(42)
