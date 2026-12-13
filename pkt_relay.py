#!/usr/bin/env python3
"""BPF event transport, bounded history, and relay health reporting.

Consumes pkt_ringbuf, maintains a configurable retention window,
and fans out to TUI clients via a Unix domain socket.

Protocol: line-delimited JSON.
  On connect: {"type":"history","events":[...]}  (up to max_history_on_connect)
  Live:       {"type":"event",...}
  Health:     {"type":"telemetry_status","packet_state":..., ...} (once per second)
              packet_state is ready, waiting, inactive, or error.
  A client may send P to receive only coalesced {"type":"port_change"} hints.
"""
from __future__ import annotations

import argparse
import collections
import ctypes
import ctypes.util
import errno
import fcntl
import json
import itertools
import logging
import mmap
import os
import platform
import queue
import select
import signal
import socket
import stat
import struct
import sys
import threading
import time
import uuid

from auto_xdp.bpf.syscall import obj_get
from auto_xdp.config import load_toml_config
from auto_xdp.discovery.sock_state import SOCK_STATE_EVENT_SIZE, SockStateReader
from auto_xdp.telemetry.relay_client import PORT_CHANGES_ONLY
from auto_xdp.telemetry.events import (
    PACKET_EVENT_SIZES,
    PACKET_EVENT_V1_SIZE,
    PROTO_NAMES as _PROTO_NAMES,
    REASON_NAMES as _REASON_NAMES,
    decode_event,
)

# paths & defaults

TOML_CONFIG_PATH        = "/etc/auto_xdp/config.toml"
RINGBUF_PIN_PATH        = "/sys/fs/bpf/xdp_fw/pkt_ringbuf"
SOCK_STATE_RB_PIN_PATH  = "/sys/fs/bpf/xdp_fw/sock_state_rb"
SOCK_STATE_PROG_PIN_PATH = "/sys/fs/bpf/xdp_fw/sock_state_prog"
SOCK_STATE_LINK_PIN_PATH = "/sys/fs/bpf/xdp_fw/sock_state_link"
SOCK_STATE_TRACEPOINT   = "sock/inet_sock_set_state"
SOCK_STATE_RB_MAX_ENTRIES = 1 << 16   # 64 KiB — must match C definition
SOCKET_PATH        = "/var/run/auto_xdp/pkt_events.sock"
PID_FILE           = "/var/run/auto_xdp/pkt_relay.pid"
RUNTIME_DIR_MODE   = 0o750
SOCKET_MODE        = 0o660
PID_FILE_MODE      = 0o600
RINGBUF_MAX_ENTRIES = 1 << 22   # 4 MiB — must match C definition
RETENTION_SECONDS  = 300
MAX_EVENTS         = 100_000
MAX_HISTORY_SEND   = 5_000      # cap history batch sent on client connect
EVENT_QUEUE_MAX    = 20_000     # reader→broadcaster queue depth before dropping
EVENT_BROADCAST_BATCH = 256
# ponytail: replay is a bounded sample; use incremental replay only if a full
# retained history becomes a requirement. Fits the client's bounded poll loop.
MAX_HISTORY_BYTES = 512 * 1024

PAGE_SIZE = mmap.PAGESIZE

# ring buffer record constants

_BUSY_BIT    = 1 << 31
_DISCARD_BIT = 1 << 30
_HDR_SZ      = 8               # u32 hdr + u32 pad

_PKT_EVENT_SIZE = PACKET_EVENT_V1_SIZE  # retained import compatibility
_AF_INET        = 2
_AF_INET6       = 10


def _secure_parent_dir(path: str) -> str:
    """Create and validate a private runtime directory for a control file."""
    parent = os.path.abspath(os.path.dirname(path) or ".")
    os.makedirs(parent, mode=RUNTIME_DIR_MODE, exist_ok=True)
    try:
        info = os.stat(parent, follow_symlinks=False)
    except OSError as exc:
        raise RuntimeError(f"cannot inspect runtime directory {parent}: {exc}") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeError(f"runtime path is not a directory: {parent}")
    if info.st_uid not in (0, os.geteuid()):
        raise RuntimeError(f"runtime directory is not owned by root or the service user: {parent}")
    # Group read/execute is allowed for the dedicated operator group; writes
    # by group/other and all other-world permissions are never safe here.
    if info.st_mode & 0o022:
        raise RuntimeError(f"runtime directory is writable by group or other: {parent}")
    os.chmod(parent, RUNTIME_DIR_MODE)
    return parent


def _peer_credentials(conn: socket.socket) -> tuple[int, int, int] | None:
    """Return Linux SO_PEERCRED (pid, uid, gid), or None if unavailable."""
    option = getattr(socket, "SO_PEERCRED", None)
    if option is None:
        return None
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, option, struct.calcsize("=3i"))
    except OSError:
        return None
    if len(raw) != struct.calcsize("=3i"):
        return None
    return struct.unpack("=3i", raw)


def _peer_groups(pid: int) -> set[int]:
    """Read supplementary groups for a peer when procfs exposes them."""
    if sys.platform != "linux":
        return set()
    try:
        with open(f"/proc/{pid}/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("Groups:"):
                    return {int(value) for value in line.split()[1:]}
    except (OSError, ValueError):
        pass
    return set()


def _peer_is_authorized(conn: socket.socket) -> bool:
    credentials = _peer_credentials(conn)
    if credentials is None:
        return False
    pid, uid, gid = credentials
    service_uid = os.geteuid()
    service_gid = os.getegid()
    if uid == service_uid:
        return True
    if gid == service_gid:
        return True
    return service_gid in _peer_groups(pid)

# perf_event_open-based tracepoint attachment (fallback when bpftool link create
# is unavailable). Attachment lifetime is tied to the returned fds.

_PERF_EVENT_OPEN_NR: dict[str, int] = {
    "x86_64": 298, "aarch64": 241, "armv7l": 364, "i386": 336,
}
_PERF_TYPE_TRACEPOINT   = 2
_PERF_FLAG_FD_CLOEXEC   = 1 << 3
_PERF_EVENT_IOC_ENABLE  = 0x2400
_PERF_EVENT_IOC_SET_BPF = 0x40042408

_libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)


def _tp_id(tracepoint: str) -> int | None:
    for base in ("/sys/kernel/tracing/events", "/sys/kernel/debug/tracing/events"):
        try:
            with open(f"{base}/{tracepoint}/id") as f:
                return int(f.read().strip())
        except OSError:
            continue
    return None


def attach_tracepoint(prog_pin: str, tracepoint: str) -> list[int]:
    """Attach pinned BPF prog to tracepoint on all CPUs via perf_event_open.

    Returns open perf fds — caller must keep them open for the attachment to
    remain active.
    """
    nr = _PERF_EVENT_OPEN_NR.get(platform.machine())
    if nr is None:
        return []

    tp_id = _tp_id(tracepoint)
    if tp_id is None:
        return []

    try:
        prog_fd = obj_get(prog_pin)
    except OSError:
        return []

    # perf_event_attr: 128-byte struct; only type/size/config matter here.
    attr = bytearray(128)
    struct.pack_into("<IIQ", attr, 0, _PERF_TYPE_TRACEPOINT, 128, tp_id)
    attr_c = (ctypes.c_char * 128).from_buffer(attr)

    import fcntl
    n_cpus = os.cpu_count() or 1
    perf_fds: list[int] = []
    for cpu in range(n_cpus):
        ret = _libc.syscall(
            ctypes.c_long(nr),
            ctypes.byref(attr_c),
            ctypes.c_int(-1),
            ctypes.c_int(cpu),
            ctypes.c_int(-1),
            ctypes.c_long(_PERF_FLAG_FD_CLOEXEC),
        )
        if ret < 0:
            continue
        pfd = int(ret)
        try:
            fcntl.ioctl(pfd, _PERF_EVENT_IOC_SET_BPF, prog_fd)
            fcntl.ioctl(pfd, _PERF_EVENT_IOC_ENABLE, 0)
            perf_fds.append(pfd)
        except OSError:
            os.close(pfd)

    os.close(prog_fd)
    return perf_fds


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)


# ring buffer reader

class RingBufReader:
    """Consumes a pinned BPF_MAP_TYPE_RINGBUF via mmap."""

    def __init__(
        self,
        pin_path: str,
        max_entries: int = RINGBUF_MAX_ENTRIES,
        event_size: int | tuple[int, ...] = PACKET_EVENT_SIZES,
    ) -> None:
        self._max = max_entries
        self._mask = max_entries - 1
        self._event_size = event_size
        self.invalid_records = 0
        self._fd = obj_get(pin_path)

        # Consumer page: read+write — we store the consumer position here.
        self._consumer = mmap.mmap(
            self._fd, PAGE_SIZE, access=mmap.ACCESS_WRITE, offset=0
        )
        # Producer page: read-only — kernel updates producer position here.
        self._producer = mmap.mmap(
            self._fd, PAGE_SIZE, access=mmap.ACCESS_READ, offset=PAGE_SIZE
        )
        # Data area: double-mapped (2 × max_entries) so wraparound is transparent.
        self._data = mmap.mmap(
            self._fd, 2 * max_entries, access=mmap.ACCESS_READ, offset=2 * PAGE_SIZE
        )

    def _cpos(self) -> int:
        return struct.unpack_from("<Q", self._consumer, 0)[0]

    def _ppos(self) -> int:
        return struct.unpack_from("<Q", self._producer, 0)[0]

    def _set_cpos(self, pos: int) -> None:
        struct.pack_into("<Q", self._consumer, 0, pos)

    def drain(self):
        cpos = self._cpos()
        ppos = self._ppos()

        while cpos != ppos:
            off = cpos & self._mask
            (hdr,) = struct.unpack_from("<I", self._data, off)

            if hdr & _BUSY_BIT:
                break

            data_len = hdr & ~(_BUSY_BIT | _DISCARD_BIT)
            if not (hdr & _DISCARD_BIT):
                sizes = self._event_size if isinstance(self._event_size, tuple) else (self._event_size,)
                if data_len in sizes:
                    yield bytes(self._data[off + _HDR_SZ: off + _HDR_SZ + data_len])
                else:
                    self.invalid_records = getattr(self, "invalid_records", 0) + 1

            cpos += _HDR_SZ + ((data_len + 7) & ~7)
            self._set_cpos(cpos)

    def fileno(self) -> int:
        return self._fd

    def close(self) -> None:
        self._consumer.close()
        self._producer.close()
        self._data.close()
        os.close(self._fd)


# relay server

class RelayServer:
    """Accepts Unix socket clients and streams DROP events to them."""

    def __init__(
        self,
        ringbuf: RingBufReader | None,
        *,
        sock_path: str = SOCKET_PATH,
        retention_seconds: float = RETENTION_SECONDS,
        max_events: int = MAX_EVENTS,
        max_history_send: int = MAX_HISTORY_SEND,
        sock_state_reader: SockStateReader | None = None,
        sock_state_pin_path: str | None = None,
        packet_pin_path: str | None = None,
        config_path: str = TOML_CONFIG_PATH,
        retry_interval: float = 2.0,
    ) -> None:
        if type(max_events) is not int or max_events < 1:
            raise ValueError("max_events must be a positive integer")
        if type(max_history_send) is not int or max_history_send < 0:
            raise ValueError("max_history_send must be a non-negative integer")
        if ringbuf is None and not packet_pin_path:
            raise ValueError("a packet ring or its pin path is required")
        self._rb = ringbuf
        self._rb_pin = packet_pin_path
        self._config_path = config_path
        self._retry_interval = max(retry_interval, 0.1)
        self._packet_status = {
            "packet_state": "ready" if ringbuf is not None else "waiting",
            "policy_mode": "", "packet_error": "",
        }
        self._ss = sock_state_reader
        self._ss_pin = sock_state_pin_path
        self._ss_perf_fds: list[int] = []
        self._sock_path = sock_path
        self._retention_ns = int(retention_seconds * 1e9)
        self._history: collections.deque[dict] = collections.deque(maxlen=max_events)
        self._max_history_send = max_history_send
        self._clients: dict[int, socket.socket] = {}   # fd → socket
        self._port_clients: set[int] = set()
        self._port_pending = threading.Event()
        self._wake_pending = threading.Event()
        self._server: socket.socket | None = None
        self._wakeup_reader: socket.socket | None = None
        self._wakeup_writer: socket.socket | None = None
        self._running = False
        self._queue: queue.Queue[dict] = queue.Queue(maxsize=EVENT_QUEUE_MAX)
        self._session_id = uuid.uuid4().hex
        self._seq = 0
        self._decoded_events = 0
        self._queue_dropped = 0
        self._port_events_dropped = 0
        self._invalid_records = 0
        self._client_disconnects = 0

    # internal helpers

    def _open_server(self) -> None:
        _secure_parent_dir(self._sock_path)
        try:
            existing = os.lstat(self._sock_path)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode) or not stat.S_ISSOCK(existing.st_mode):
                raise RuntimeError(f"refusing to replace non-socket path: {self._sock_path}")
            if existing.st_uid not in (0, os.geteuid()):
                raise RuntimeError(f"socket is not owned by root or the service user: {self._sock_path}")
            os.unlink(self._sock_path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.setblocking(False)
            srv.bind(self._sock_path)
            os.chmod(self._sock_path, SOCKET_MODE, follow_symlinks=False)
            srv.listen(32)
            self._server = srv
        except Exception:
            srv.close()
            raise
        log.info("Listening on %s", self._sock_path)

    def _trim_history(self) -> None:
        cutoff = time.time() - (self._retention_ns / 1e9)
        while self._history and self._history[0].get("seen_at", 0.0) < cutoff:
            self._history.popleft()

    def _send_line(self, sock: socket.socket, obj: object) -> bool:
        try:
            sock.sendall((json.dumps(obj, separators=(",", ":")) + "\n").encode())
            return True
        except OSError:
            return False

    def _accept_client(self) -> None:
        assert self._server is not None
        try:
            conn, _ = self._server.accept()
        except OSError:
            return
        if not _peer_is_authorized(conn):
            log.warning("Rejected unauthorized relay client")
            conn.close()
            return
        # A subscription already waiting on the socket can skip replay.
        # A request racing accept() is handled in the live read loop.
        try:
            request = conn.recv(1, socket.MSG_DONTWAIT)
        except BlockingIOError:
            request = None
        except OSError:
            conn.close()
            return
        if request == PORT_CHANGES_ONLY:
            conn.setblocking(False)
            self._clients[conn.fileno()] = conn
            self._subscribe_ports(conn.fileno())
            return
        # The initial history can exceed the Unix socket send buffer.  Give
        # sendall() a bounded blocking window, then switch live fan-out back
        # to non-blocking mode.
        conn.settimeout(1.0)
        self._trim_history()
        if not self._send_line(conn, self._history_message()):
            self._client_disconnects += 1
            conn.close()
            return
        if not self._send_line(conn, self._health_status()):
            self._client_disconnects += 1
            conn.close()
            return
        conn.setblocking(False)
        fd = conn.fileno()
        self._clients[fd] = conn
        log.debug("client connected fd=%d total=%d", fd, len(self._clients))

    def _history_message(self) -> dict:
        """Newest events, bounded by both count and serialized wire bytes."""
        message = {"type": "history", "session_id": self._session_id,
                   "events": [], "available_events": len(self._history),
                   "truncated": False}
        # 'false' is longer than 'true'; initial overhead includes the newline.
        size = len(json.dumps(message, separators=(",", ":")).encode()) + 1
        events: list[dict] = []
        for event in itertools.islice(reversed(self._history), self._max_history_send):
            event_size = len(json.dumps(event, separators=(",", ":")).encode()) + bool(events)
            if size + event_size > MAX_HISTORY_BYTES:
                break
            events.append(event)
            size += event_size
        message["events"] = list(reversed(events))
        message["truncated"] = len(events) < len(self._history)
        return message

    def _drop_client(self, fd: int) -> None:
        self._port_clients.discard(fd)
        conn = self._clients.pop(fd, None)
        if conn:
            self._client_disconnects += 1
            try:
                conn.close()
            except OSError:
                pass
            log.debug("client disconnected fd=%d total=%d", fd, len(self._clients))

    def _subscribe_ports(self, fd: int) -> None:
        if fd not in self._port_clients:
            self._port_clients.add(fd)
            # Cover changes between the client's connect and this switch.
            if not self._send_line(self._clients[fd], {"type": "port_change"}):
                self._drop_client(fd)

    def _broadcast(self, event: dict) -> None:
        if len(self._clients) == len(self._port_clients):
            return
        msg = event if "type" in event else {"type": "event", **event}
        line = (json.dumps(msg, separators=(",", ":")) + "\n").encode()
        dead: list[int] = []
        for fd, conn in list(self._clients.items()):
            if fd in self._port_clients:
                continue
            try:
                conn.sendall(line)
            except OSError:
                dead.append(fd)
        for fd in dead:
            self._drop_client(fd)

    # main loop

    def _enqueue(self, event: dict) -> None:
        """Reader-thread only: assign identity even when the queue is full."""
        self._seq += 1
        event.update(session_id=self._session_id, seq=self._seq)
        event.setdefault("seen_at", time.time())
        self._decoded_events += 1
        port_change = event.get("type") == "port_change"
        if port_change:
            # The sample queue can overflow. Listener discovery must still
            # run, and the ordinary stream must retain its sequence order.
            self._port_pending.set()
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            if port_change:
                self._port_events_dropped += 1
            else:
                self._queue_dropped += 1
                return
        if not self._wake_pending.is_set():
            self._wake_pending.set()
            self._wake_broadcaster()

    def _wake_broadcaster(self) -> None:
        wakeup = self._wakeup_writer
        if wakeup is not None:
            try:
                wakeup.send(b"\0")
            except OSError:
                # Full or closing socket: events stay queued for the polling fallback.
                pass

    def _health_status(self) -> dict:
        """Cumulative relay counters, independent of retained packet samples."""
        rejected = getattr(self._rb, "invalid_records", 0)
        # In-process test adapters need not expose a ring-reader counter.
        rejected = rejected if isinstance(rejected, int) else 0
        return {
            "type": "telemetry_status", "session_id": self._session_id,
            **self._packet_status,
            "decoded_events": self._decoded_events,
            "queue_dropped": self._queue_dropped,
            "port_events_dropped": self._port_events_dropped,
            "invalid_records": self._invalid_records + rejected,
            "client_disconnects": self._client_disconnects,
            "retained_events": len(self._history), "queue_depth": self._queue.qsize(),
        }

    def _flush_batch(self) -> int:
        """Bound work so continuous input cannot starve health and new clients."""
        # Re-arm before draining. A concurrent enqueue is either consumed
        # now or leaves a wake for the next pass through select().
        self._wake_pending.clear()
        if self._port_pending.is_set():
            self._port_pending.clear()
            for fd in tuple(self._port_clients):
                if not self._send_line(self._clients[fd], {"type": "port_change"}):
                    self._drop_client(fd)
        sent = 0
        for _ in range(EVENT_BROADCAST_BATCH):
            try:
                event = self._queue.get_nowait()
            except queue.Empty:
                break
            self._history.append(event)
            self._broadcast(event)
            sent += 1
        return sent

    def _connect_sock_state(self) -> None:
        if self._ss is not None or self._ss_pin is None:
            return
        try:
            rb = RingBufReader(self._ss_pin, SOCK_STATE_RB_MAX_ENTRIES, SOCK_STATE_EVENT_SIZE)
        except OSError:
            return
        if not os.path.exists(SOCK_STATE_LINK_PIN_PATH):
            self._ss_perf_fds = attach_tracepoint(SOCK_STATE_PROG_PIN_PATH, SOCK_STATE_TRACEPOINT)
            if not self._ss_perf_fds:
                rb.close()
                return
        self._ss = SockStateReader(rb)
        log.info("sock_state_rb opened; port_change events enabled.")

    def _connect_packet_ring(self) -> None:
        if self._rb is not None or self._rb_pin is None:
            return
        try:
            rb = RingBufReader(self._rb_pin)
        except OSError as exc:
            # Re-read policy while waiting so enforcement failures cannot be
            # hidden by an earlier audit/observe decision.
            mode = _inactive_policy_mode(self._config_path) if exc.errno == errno.ENOENT else None
            status = {
                "packet_state": "inactive" if mode else "error",
                "policy_mode": mode or "", "packet_error": str(exc),
            }
            if mode:
                if status != self._packet_status:
                    log.info("Waiting for ring buffer %s: policy.mode=%s; packet events are inactive",
                             self._rb_pin, mode)
            else:
                log.warning("Cannot open ring buffer %s: %s; retrying in %.1fs",
                            self._rb_pin, exc, self._retry_interval)
            self._packet_status = status
        else:
            self._rb = rb
            self._packet_status = {"packet_state": "ready", "policy_mode": "", "packet_error": ""}
            log.info("Packet ring buffer opened: %s", self._rb_pin)

    def close_packet_ring(self) -> None:
        if self._rb is not None:
            self._rb.close()
            self._rb = None

    def _reader_loop(self) -> None:
        next_socket_retry = next_packet_retry = 0.0
        while self._running:
            now = time.monotonic()
            if self._rb is None and now >= next_packet_retry:
                self._connect_packet_ring()
                next_packet_retry = now + self._retry_interval
            if self._ss is None and now >= next_socket_retry:
                self._connect_sock_state()
                next_socket_retry = now + 1.0
            rb = self._rb
            watch_fds = [rb.fileno()] if rb is not None else []
            if self._ss is not None:
                watch_fds.append(self._ss.fileno())
            timeout = 0.5 if rb is not None else min(0.5, max(0.0, next_packet_retry - time.monotonic()))
            try:
                select.select(watch_fds, [], [], timeout)
            except (ValueError, OSError):
                break
            if rb is not None:
                for raw in rb.drain():
                    ev = decode_event(raw)
                    if ev:
                        self._enqueue(ev)
                    else:
                        self._invalid_records += 1
            if self._ss is not None:
                for ev in self._ss.drain():
                    self._enqueue(ev)

    def run(self) -> None:
        self._open_server()
        assert self._server is not None
        reader = threading.Thread(target=self._reader_loop, name="rb-reader", daemon=True)
        try:
            self._wakeup_reader, self._wakeup_writer = socket.socketpair()
            self._wakeup_reader.setblocking(False)
            self._wakeup_writer.setblocking(False)
            self._running = True
            log.info("pkt_relay running  retention=%.0fs", self._retention_ns / 1e9)
            reader.start()
            srv_fd = self._server.fileno()
            wakeup_fd = self._wakeup_reader.fileno()
            last_trim = time.monotonic()

            while self._running:
                rfds: list[int] = [srv_fd, wakeup_fd, *self._clients.keys()]
                try:
                    readable, _, _ = select.select(rfds, [], [], 0 if not self._queue.empty() else 0.05)
                except (InterruptedError, ValueError):
                    readable = []

                for rfd in readable:
                    if rfd == wakeup_fd:
                        self._wakeup_reader.recv(65536)
                    elif rfd == srv_fd:
                        self._accept_client()
                    else:
                        conn = self._clients.get(rfd)
                        if conn:
                            try:
                                data = conn.recv(256)
                            except OSError:
                                data = b""
                            if not data:
                                self._drop_client(rfd)
                            elif data == PORT_CHANGES_ONLY:
                                self._subscribe_ports(rfd)

                self._flush_batch()

                now = time.monotonic()
                if now - last_trim >= 1.0:
                    self._trim_history()
                    self._broadcast(self._health_status())
                    last_trim = now
        finally:
            self._running = False
            if reader.ident is not None:
                reader.join(timeout=2.0)
            self._cleanup()

    def stop(self) -> None:
        self._running = False
        self._wake_broadcaster()

    def _cleanup(self) -> None:
        self.close_packet_ring()
        if self._ss is not None:
            self._ss.close()
            self._ss = None
        for fd in self._ss_perf_fds:
            os.close(fd)
        self._ss_perf_fds.clear()
        for wakeup in (self._wakeup_reader, self._wakeup_writer):
            if wakeup is not None:
                wakeup.close()
        self._wakeup_reader = self._wakeup_writer = None
        for conn in list(self._clients.values()):
            try:
                conn.close()
            except OSError:
                pass
        self._clients.clear()
        self._port_clients.clear()
        if self._server:
            try:
                self._server.close()
            except OSError:
                pass
        try:
            os.unlink(self._sock_path)
        except FileNotFoundError:
            pass
        log.info("pkt_relay stopped")


# PID file

def _write_pid(path: str) -> int:
    """Create and lock a PID file without following symlinks.

    The returned descriptor must remain open for the lifetime of the process;
    the advisory lock is the authoritative single-instance guard.
    """
    _secure_parent_dir(path)
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise RuntimeError("secure PID files require O_NOFOLLOW")
    flags = os.O_RDWR | os.O_CREAT | nofollow | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags, PID_FILE_MODE)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.fchmod(fd, PID_FILE_MODE)
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
        return fd
    except Exception:
        os.close(fd)
        raise


def _remove_pid(path: str, fd: int) -> None:
    try:
        if fd >= 0:
            expected = os.fstat(fd)
            try:
                actual = os.lstat(path)
            except FileNotFoundError:
                actual = None
            if (
                actual is not None
                and actual.st_dev == expected.st_dev
                and actual.st_ino == expected.st_ino
            ):
                os.unlink(path)
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
    except FileNotFoundError:
        if fd >= 0:
            os.close(fd)


# entry point

def _inactive_policy_mode(config_path: str) -> str | None:
    """Only treat a missing packet ring as expected for a readable inactive policy."""
    try:
        config = load_toml_config(config_path, strict=True)
    except (OSError, ValueError, RuntimeError):
        return None
    policy = config.get("policy", {})
    if not isinstance(policy, dict):
        return None
    mode = str(policy.get("mode", "audit")).lower()
    return mode if mode in {"audit", "observe"} else None


def main() -> None:
    ap = argparse.ArgumentParser(
        description="BPF ring buffer relay — streams DROP events to TUI clients",
    )
    ap.add_argument("--config",    default=TOML_CONFIG_PATH, metavar="PATH",
                    help="TOML config file (default: %(default)s)")
    ap.add_argument("--pin-path",  default=RINGBUF_PIN_PATH, metavar="PATH",
                    help="pinned pkt_ringbuf map (default: %(default)s)")
    ap.add_argument("--socket",    default=None, metavar="PATH",
                    help="Unix socket path (overrides config)")
    ap.add_argument("--retention", default=None, type=float, metavar="SECS",
                    help="event retention window in seconds (overrides config)")
    ap.add_argument("--max-events", default=None, type=int, metavar="N",
                    help="in-memory event cap (overrides config)")
    ap.add_argument("--pid-file",  default=PID_FILE, metavar="PATH")
    ap.add_argument("--wait-for-ringbuf", action="store_true",
                    help="wait and retry until the pinned ring buffer map is available")
    ap.add_argument("--retry-interval", default=2.0, type=float, metavar="SECS",
                    help="retry interval for --wait-for-ringbuf (default: %(default)s)")
    ap.add_argument(
        "--sock-state-rb",
        default=SOCK_STATE_RB_PIN_PATH,
        metavar="PATH",
        help="pinned sock_state_rb map path (default: %(default)s)",
    )
    ap.add_argument("--debug",     action="store_true")
    args = ap.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    toml = load_toml_config(args.config)
    cfg  = toml.get("ringbuf", {})

    sock_path  = args.socket    or cfg.get("socket_path",       SOCKET_PATH)
    retention  = args.retention or cfg.get("retention_seconds", RETENTION_SECONDS)
    max_events = args.max_events or cfg.get("max_events",       MAX_EVENTS)

    rb = None
    if not args.wait_for_ringbuf:
        try:
            rb = RingBufReader(args.pin_path)
        except OSError as exc:
            log.error("Cannot open ring buffer %s: %s", args.pin_path, exc)
            sys.exit(1)

    max_history_send = cfg.get("max_history_send", MAX_HISTORY_SEND)

    relay = RelayServer(
        rb,
        sock_path=sock_path,
        retention_seconds=float(retention),
        max_events=int(max_events),
        max_history_send=int(max_history_send),
        sock_state_pin_path=args.sock_state_rb,
        packet_pin_path=args.pin_path if args.wait_for_ringbuf else None,
        config_path=args.config,
        retry_interval=args.retry_interval,
    )

    def _on_signal(signum: int, _frame: object) -> None:
        log.info("received signal %d, shutting down", signum)
        relay.stop()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT,  _on_signal)

    pid_fd = -1
    try:
        pid_fd = _write_pid(args.pid_file)
        relay.run()
    finally:
        _remove_pid(args.pid_file, pid_fd)
        relay.close_packet_ring()



if __name__ == "__main__":
    main()
