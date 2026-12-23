"""SYN-cookie hot update transport and its legacy fallback boundary."""
import errno
import os
from pathlib import Path
import socket
import stat
import struct
import tempfile
from unittest import mock

import pytest

from auto_xdp import module_control as control


pytestmark = pytest.mark.component
PID = 3123
REVISION = "0d" * 32
PIN = Path("/sys/fs/bpf/custom root")
PACKET = b"syncookie\0" + REVISION.encode() + b"\0" + os.fsencode(PIN)


@pytest.fixture
def connection(monkeypatch):
    # Exercise both sides of the Linux credential check on other platforms.
    monkeypatch.setattr(socket, "SO_PEERCRED", 17, raising=False)
    conn = mock.MagicMock()
    conn.getsockopt.return_value = struct.pack("=iII", PID, 0, 0)
    conn.__enter__.return_value = conn
    monkeypatch.setattr(socket, "socket", mock.Mock(return_value=conn))
    return conn


def test_client_verifies_pid_and_waits_for_apply_result(connection):
    connection.recv.return_value = b"ok\0SYN cookies updated"
    assert control.request(Path("/run"), PID, REVISION, PIN) == "SYN cookies updated"
    connection.connect.assert_called_once_with("/run/module.sock")
    connection.sendall.assert_called_once_with(PACKET)
    assert 0 < connection.settimeout.call_args.args[0] <= 30


def test_minecraft_request_reuses_the_authenticated_socket_without_transmitting_settings(server, connection):
    connection.recv.return_value = b"ok\0confirmed"
    assert control.request(Path("/run"), PID, REVISION, PIN, module="minecraft-asn") == "confirmed"
    wire = PACKET.replace(b"syncookie", b"minecraft-asn")
    connection.sendall.assert_called_once_with(wire)
    connection.recv.side_effect = [wire, BlockingIOError()]
    update = mock.Mock(return_value="confirmed")
    control.poll(server, update)
    update.assert_called_once_with(REVISION, PIN, "minecraft-asn")


@pytest.mark.parametrize("uid,pid", [(1, PID), (0, PID + 1)])
def test_client_rejects_other_controllers_before_sending(connection, uid, pid):
    connection.getsockopt.return_value = struct.pack("=iII", pid, uid, 0)
    with pytest.raises((RuntimeError, PermissionError)):
        control.request(Path("/run"), PID, REVISION, PIN)
    connection.sendall.assert_not_called()


@pytest.mark.parametrize("number", [errno.ENOENT, errno.ECONNREFUSED])
def test_only_a_missing_listener_permits_fallback(connection, number):
    connection.connect.side_effect = OSError(number, "no listener")
    assert control.request(Path("/run"), PID, REVISION, PIN) is None
    connection.connect.side_effect = PermissionError()
    with pytest.raises(PermissionError):
        control.request(Path("/run"), PID, REVISION, PIN)
    connection.connect.side_effect = None
    connection.recv.side_effect = OSError(number, "failed after delivery")
    with pytest.raises(OSError):
        control.request(Path("/run"), PID, REVISION, PIN)


@pytest.mark.parametrize("answer", [b"", b"ok", b"unexpected\0data", b"ok\0\xff",
                                    b"ok\0" + b"a" * 8192, TimeoutError()])
def test_client_never_retries_an_unacknowledged_request(connection, answer):
    if isinstance(answer, Exception):
        connection.recv.side_effect = answer
    else:
        connection.recv.return_value = answer
    with pytest.raises((RuntimeError, OSError)):
        control.request(Path("/run"), PID, REVISION, PIN)
    connection.sendall.assert_called_once()


@pytest.fixture
def server(connection):
    listener = mock.Mock()
    listener.accept.return_value = connection, ""
    return control._Server(listener)


def test_server_rejects_non_root_before_reading(server, connection):
    connection.getsockopt.return_value = struct.pack("=iII", PID, 1000, 1000)
    apply = mock.Mock()
    control.poll(server, apply)
    connection.recv.assert_not_called()
    connection.close.assert_called_once()
    apply.assert_not_called()


def test_failed_credentials_and_abandoned_requests_cannot_apply(server, connection):
    apply = mock.Mock()
    connection.getsockopt.side_effect = OSError("cannot inspect caller")
    control.poll(server, apply)
    connection.recv.assert_not_called()
    connection.getsockopt.side_effect = None
    connection.recv.side_effect = [PACKET, b""]
    control.poll(server, apply)
    apply.assert_not_called()
    connection.sendall.assert_not_called()


@pytest.mark.parametrize("packet", [
    PACKET + b"\0enabled=true", PACKET.replace(b"syncookie", b"other"),
    PACKET.replace(b"0d", b"0D"), PACKET.replace(b"0d", b"1"),
    PACKET.replace(os.fsencode(PIN), b"relative"), PACKET + b"x" * 8192,
])
def test_server_rejects_unknown_or_malformed_requests(server, connection, packet):
    connection.recv.return_value = packet
    apply = mock.Mock()
    control.poll(server, apply)
    apply.assert_not_called()
    assert connection.sendall.call_args.args[0].startswith(b"error\0")
    connection.close.assert_called_once()


def test_pending_and_idle_clients_cannot_block_watch(server, connection, monkeypatch):
    clock = [15.0]
    monkeypatch.setattr(control.time, "monotonic", lambda: clock[0])
    connection.recv.side_effect = BlockingIOError()
    apply = mock.Mock()
    control.poll(server, apply)
    connection.setblocking.assert_called_with(False)
    assert server.pending is connection
    clock[0] += 10
    control.poll(server, apply)
    assert server.pending is None
    connection.close.assert_called_once()
    apply.assert_not_called()


def test_preempted_client_resumes_and_receives_the_callback_error(server, connection):
    connection.recv.side_effect = [BlockingIOError(), PACKET, BlockingIOError()]
    apply = mock.Mock(side_effect=RuntimeError("settings changed"))
    control.poll(server, apply)
    assert server.pending is connection
    control.poll(server, apply)
    server.listener.accept.assert_called_once()
    apply.assert_called_once_with(REVISION, PIN, "syncookie")
    assert server.pending is None
    connection.close.assert_called_once()
    connection.recv.side_effect = None
    connection.recv.return_value = connection.sendall.call_args.args[0]
    with pytest.raises(RuntimeError, match="settings changed"):
        control.request(Path("/run"), PID, REVISION, PIN)


def test_explicit_disable_or_unavailable_directory_does_not_interrupt_watch(tmp_path):
    with control.listen(None) as server:
        assert server is None
    with control.listen(tmp_path / "missing") as server:
        assert server is None
    with pytest.raises(RuntimeError, match="worker failure"):
        with control.listen(tmp_path / "missing"):
            raise RuntimeError("worker failure")


@pytest.mark.skipif(os.geteuid() != 0 or not hasattr(socket, "SO_PEERCRED"), reason="Linux root credentials")
def test_real_listener_checks_and_preserves_another_socket_at_its_path():
    # Keep the address shorter than Linux's sockaddr_un even under long pytest roots.
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        root = Path(directory)
        path = root / "module.sock"
        path.write_text("must remain")
        with control.listen(root) as server:
            assert server is None
        assert path.read_text() == "must remain"
        path.unlink()
        # Closing without unlinking models the watcher being terminated.
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as abandoned:
            abandoned.bind(str(path))
            abandoned.listen()
        with control.listen(root) as server:
            assert server is not None and stat.S_IMODE(path.stat().st_mode) == 0o600
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                client.settimeout(2)
                client.connect(str(path))
                assert control._peer_pid(client) == os.getpid()
                client.sendall(PACKET)
                apply = mock.Mock(return_value="confirmed")
                control.poll(server, apply)
                assert client.recv(128) == b"ok\0confirmed"
                apply.assert_called_once_with(REVISION, PIN, "syncookie")
        assert not path.exists()
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as other:
            with control.listen(root) as server:
                assert server is not None
                path.unlink()
                other.bind(str(path))
                other.listen()
            assert path.is_socket()
            with control.listen(root) as server:
                assert server is None
            assert path.is_socket()
