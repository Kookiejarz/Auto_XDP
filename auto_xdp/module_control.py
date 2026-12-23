"""One module apply request per local connection, handled by the watch loop.

The controller reads the settings itself. The client sends only the saved
revision and the expected pin directory. A missing listener allows a legacy
activation, but a lost reply can mean the change was already applied.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import errno
import fcntl
import logging
import os
from pathlib import Path
import re
import socket
import stat
import struct
import time


log = logging.getLogger(__name__)
_SOCKET = "module.sock"
_MAX_PACKET = 8192
_TIMEOUT = 30.0
_CREDENTIALS = struct.Struct("=iII")


def _peer_pid(conn: socket.socket) -> int:
    if not hasattr(socket, "SO_PEERCRED"):
        raise RuntimeError("Module control requires Linux peer credentials")
    credentials = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size)
    if len(credentials) != _CREDENTIALS.size:
        raise PermissionError("Missing module control peer credentials")
    pid, uid, _ = _CREDENTIALS.unpack(credentials)
    if uid != 0 or pid <= 0:
        raise PermissionError("Module control requires a root peer")
    return pid


def _parse(packet: bytes) -> tuple[str, Path, str]:
    # NUL cannot occur in a filesystem path. Reject extra fields as well.
    fields = packet.split(b"\0")
    if (len(packet) > _MAX_PACKET or len(fields) != 3 or fields[0] not in (b"syncookie", b"minecraft-asn")
            or not re.fullmatch(b"[0-9a-f]{64}", fields[1]) or not fields[2].startswith(b"/")):
        raise RuntimeError("Invalid module apply request")
    return fields[1].decode("ascii"), Path(os.fsdecode(fields[2])), fields[0].decode("ascii")


@dataclass
class _Server:
    listener: socket.socket
    pending: socket.socket | None = None
    expires: float = 0.0


def _unlink_owned(path: Path, identity: os.stat_result) -> None:
    try:
        current = path.lstat()
        if stat.S_ISSOCK(current.st_mode) and os.path.samestat(identity, current):
            path.unlink()
    except FileNotFoundError:
        pass


def _bind(listener: socket.socket, path: Path) -> os.stat_result:
    # The previous process may have exited through SIGTERM. Serialize the
    # bind/listen gap so another watcher cannot mistake a new socket for an
    # abandoned one. Never remove a live socket or another kind of file.
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        directory = os.fstat(fd)
        if directory.st_uid != 0 or directory.st_mode & 0o022:
            raise PermissionError(f"Unsafe module control directory: {path.parent}")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            listener.bind(str(path))
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise
            previous = path.lstat()
            if previous.st_uid != 0 or not stat.S_ISSOCK(previous.st_mode):
                raise
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as probe:
                probe.setblocking(False)
                try:
                    probe.connect(str(path))
                except ConnectionRefusedError:
                    _unlink_owned(path, previous)
                else:
                    raise exc
            listener.bind(str(path))
        identity = path.lstat()
        try:
            path.chmod(0o600)
            listener.listen(4)
        except OSError:
            _unlink_owned(path, identity)
            raise
        return identity
    finally:
        os.close(fd)


@contextmanager
def listen(run_dir: Path | None) -> Iterator[_Server | None]:
    """Failure to offer hot updates must not prevent firewall startup."""
    if run_dir is None:
        yield None
        return
    path = run_dir / _SOCKET
    listener = None
    identity = None
    server = None
    try:
        try:
            if os.geteuid() != 0 or not hasattr(socket, "SO_PEERCRED"):
                raise PermissionError("Module control needs root and Linux peer credentials")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            listener.setblocking(False)
            identity = _bind(listener, path)
            server = _Server(listener)
        except OSError as exc:
            if listener is not None:
                listener.close()
            log.warning("Module hot updates unavailable at %s: %s", path, exc)
        yield server
    finally:
        if server is not None and server.pending is not None:
            server.pending.close()
        if listener is not None:
            listener.close()
        if identity is not None:
            try:
                _unlink_owned(path, identity)
            except OSError as exc:
                log.warning("Could not remove module control socket %s: %s", path, exc)


def poll(server: _Server, apply: Callable[[str, Path, str], str]) -> None:
    """Process at most one request without waiting for the client."""
    conn = server.pending
    if conn is None:
        try:
            conn, _ = server.listener.accept()
        except BlockingIOError:
            return
        except OSError as exc:
            log.warning("Cannot accept module control request: %s", exc)
            return
        server.expires = time.monotonic() + 3.0
    server.pending = None
    try:
        conn.setblocking(False)
        _peer_pid(conn)
        try:
            packet = conn.recv(_MAX_PACKET + 1)
        except BlockingIOError:
            # A client can be preempted between connect and send.
            if time.monotonic() < server.expires:
                server.pending = conn
            return
        if not packet:
            return
        try:
            parameters = _parse(packet)
            # If the request queued while the caller timed out, don't apply
            # it after the client has already reported an unknown outcome.
            try:
                if not conn.recv(1, socket.MSG_PEEK):
                    return
                raise RuntimeError("Expected one request per connection")
            except BlockingIOError:
                pass
            message = apply(*parameters)
            reply = b"ok\0" + message.encode("utf-8")
        except Exception as exc:
            reply = b"error\0" + (str(exc) or type(exc).__name__).encode("utf-8", errors="replace")
        if len(reply) > _MAX_PACKET:
            reply = b"error\0Module apply response too large"
        conn.sendall(reply)
    except OSError as exc:
        log.warning("Module control connection failed: %s", exc)
    finally:
        if server.pending is None:
            conn.close()


def request(run_dir: Path, pid: int, revision: str, pin_dir: Path, *, module: str = "syncookie") -> str | None:
    """Only an absent listener permits fallback to the legacy activation path."""
    if pid <= 0 or not re.fullmatch("[0-9a-f]{64}", revision):
        raise RuntimeError("Invalid module control PID or configuration revision")
    packet = b"\0".join((module.encode("ascii"), revision.encode("ascii"), os.fsencode(pin_dir)))
    _parse(packet)
    deadline = time.monotonic() + _TIMEOUT
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(_TIMEOUT)
        try:
            conn.connect(str(run_dir / _SOCKET))
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ECONNREFUSED):
                return None
            raise
        if _peer_pid(conn) != pid:
            raise RuntimeError("Module control socket belongs to a different process")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("Timed out connecting to the policy controller")
        conn.settimeout(remaining)
        conn.sendall(packet)
        conn.settimeout(max(0.0, deadline - time.monotonic()))
        try:
            answer = conn.recv(_MAX_PACKET + 1)
        except TimeoutError as exc:
            raise RuntimeError(f"Timed out waiting for the controller to confirm the {module} update") from exc
    status, _, payload = answer.partition(b"\0")
    if len(answer) > _MAX_PACKET or not payload or b"\0" in payload or status not in {b"ok", b"error"}:
        raise RuntimeError("Module apply was not acknowledged by the controller")
    try:
        message = payload.decode("utf-8")
    except UnicodeError as exc:
        raise RuntimeError("Invalid module control response") from exc
    if status == b"error":
        raise RuntimeError(message)
    return message
