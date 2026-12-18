"""Receive listener-change hints without running discovery or touching maps."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import json
import logging
import select
import socket
import threading
import time

from auto_xdp.bpf.listener import MAX_DIRTY, Change, Group, ListenerFeed
from auto_xdp.discovery.proc_events import open_proc_connector
from auto_xdp.discovery.publications import drain_publications, open_publications
from auto_xdp.telemetry.relay_client import MAX_MESSAGE_BYTES, MAX_READS_PER_POLL, PORT_CHANGES_ONLY

log = logging.getLogger(__name__)
EVENT_SOURCE_RETRY_INTERVAL_SECONDS = 5.0


def _open_relay_client(sock_path: str) -> socket.socket | None:
    sock = None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.setblocking(False)
        sock.connect(sock_path)
        # A legacy relay continues sending the full stream. Reconciliation
        # needs only the fact that listeners may have changed.
        sock.sendall(PORT_CHANGES_ONLY)
    except BlockingIOError:
        pass
    except OSError:
        if sock is not None:
            sock.close()
        return None
    return sock


def _drain_relay_lines(sock: socket.socket, pending: bytearray | None = None) -> bool:
    """Read a bounded batch, retaining incomplete lines between polls."""
    if pending is None:
        pending = bytearray()
    found = False
    for _ in range(MAX_READS_PER_POLL):
        try:
            chunk = sock.recv(65536)
        except BlockingIOError:
            break
        if not chunk:
            raise ConnectionResetError("relay disconnected")
        pending.extend(chunk)
        if len(pending) > MAX_MESSAGE_BYTES:
            raise OSError("relay message exceeds buffer limit")
        while (line_end := pending.find(b"\n")) >= 0:
            raw_line = bytes(pending[:line_end])
            del pending[:line_end + 1]
            # Skip packet samples and history on legacy connections. Escaped
            # JSON might still decode to a port change.
            if found or (b"port_change" not in raw_line and b"\\" not in raw_line):
                continue
            try:
                message = json.loads(raw_line)
            except (ValueError, UnicodeDecodeError, RecursionError):
                continue
            if isinstance(message, dict) and message.get("type") == "port_change":
                found = True
    return found


@dataclass(frozen=True)
class Notification:
    first_seen: float
    last_seen: float
    immediate: bool
    changes: tuple[Change, ...] = ()
    full: bool = True
    publication: bool = False
    lost: bool = False


class NotificationReceiver:
    def __init__(self, relay_path: str, *, monotonic: Callable[[], float] = time.monotonic) -> None:
        self._relay_path = relay_path
        self._monotonic = monotonic
        self._condition = threading.Condition()
        self._pending: Notification | None = None
        self._root: Path | None = None
        self._native = False
        self._control_listener: socket.socket | None = None
        self._control_ready = False
        self._error: Exception | None = None
        self._stop = threading.Event()
        self._wake_reader, self._wake_writer = socket.socketpair()
        self._wake_reader.setblocking(False)
        self._wake_writer.setblocking(False)
        self._thread = threading.Thread(target=self._run, name="auto-xdp-notifications", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        self.wake()
        if self._thread.ident is not None:
            self._thread.join()
        self._wake_reader.close()
        self._wake_writer.close()

    def wake(self) -> None:
        """Wake the worker from a signal handler without taking its condition lock.

        The receiver thread publishes the notification, so a wake arriving
        between wait's predicate check and waiter registration cannot be lost.
        """
        try:
            self._wake_writer.send(b"\0")
        except (BlockingIOError, OSError):
            # A full channel already carries a wake; a closed one is shutting down.
            pass

    @property
    def native(self) -> bool:
        with self._condition:
            return self._native

    def arm_lifecycle(self, root: Path | None) -> None:
        """The reader thread exclusively owns the ring and its descriptors."""
        with self._condition:
            if root == self._root:
                return
            self._root = root
            self._native = False
        self.wake()

    def _notify(
        self, *, immediate: bool, changes: dict[Group, Change] | None = None, publication: bool = False,
        lost: bool = False,
    ) -> None:
        with self._condition:
            now = self._monotonic()
            previous = self._pending
            pending = {c.group: c for c in previous.changes} if previous else {}
            for group, change in (changes or {}).items():
                pending[group] = change.after(pending.get(group))
            overflow = len(pending) > MAX_DIRTY
            self._pending = Notification(
                previous.first_seen if previous is not None else now,
                now, immediate or overflow or (previous.immediate if previous else False),
                () if overflow else tuple(pending.values()),
                (changes is None and not publication) or overflow or (previous.full if previous else False),
                publication or (previous.publication if previous else False),
                lost or overflow or (previous.lost if previous else False),
            )
            self._condition.notify()

    def arm_control(self, listener: socket.socket | None) -> None:
        """Wake the watch loop once for an incoming request, without requesting a policy sync."""
        with self._condition:
            self._control_listener = listener
            self._control_ready = False

    def wait(self, timeout: float) -> Notification | None:
        with self._condition:
            if self._pending is None and self._error is None and not self._control_ready:
                self._condition.wait(timeout)
            if self._error is not None:
                raise RuntimeError("listener notification receiver failed") from self._error
            pending, self._pending = self._pending, None
            return pending

    def _run(self) -> None:
        nl = relay = publications = None
        feed: ListenerFeed | None = None
        next_open = next_check = 0.0
        relay_pending = bytearray()
        next_netlink = next_relay = next_publication = 0.0
        try:
            while not self._stop.is_set():
                now = self._monotonic()
                with self._condition:
                    root = self._root
                if feed and feed.root != root:
                    feed.close()
                    feed = None
                    next_open = 0.0
                if root is not None and feed is None and now >= next_open:
                    next_open = now + EVENT_SOURCE_RETRY_INTERVAL_SECONDS
                    try:
                        feed = ListenerFeed(root)
                    except (OSError, ValueError) as exc:
                        log.warning("Listener hooks unavailable, using socket diagnostics: %s", exc)
                    else:
                        if relay is not None:
                            relay.close()
                            relay = None
                            relay_pending.clear()
                        with self._condition:
                            self._native = self._root == root
                        next_check = now + 1
                        log.info("Listener hooks ready: netns=%d pins=%s lost=%d", feed.netns, root, feed.lost)
                        self._notify(immediate=True)
                if root is not None and publications is None and now >= next_publication:
                    next_publication = now + 30
                    publications = open_publications()
                if nl is None and now >= next_netlink:
                    next_netlink = now + EVENT_SOURCE_RETRY_INTERVAL_SECONDS
                    nl = open_proc_connector()
                    if nl is not None:
                        self._notify(immediate=True)
                if feed is None and relay is None and now >= next_relay:
                    next_relay = now + EVENT_SOURCE_RETRY_INTERVAL_SECONDS
                    relay = _open_relay_client(self._relay_path)
                    if relay is not None:
                        log.info("Connected to pkt_relay for port_change events.")
                        # A reconnect can hide changes made during the gap.
                        self._notify(immediate=True)

                readers = [self._wake_reader, *[sock for sock in (nl, relay, feed, publications) if sock is not None]]
                with self._condition:
                    control = self._control_listener
                if control is not None:
                    readers.append(control)
                try:
                    ready, _, _ = select.select(readers, [], [], 0.2)
                except OSError as exc:
                    log.warning("Notification polling failed (%s); reconnecting.", exc)
                    for sock in (nl, relay, publications):
                        if sock is not None:
                            sock.close()
                    nl = relay = publications = None
                    relay_pending.clear()
                    next_netlink = next_relay = self._monotonic() + EVENT_SOURCE_RETRY_INTERVAL_SECONDS
                    self._notify(immediate=True)
                    continue

                if control is not None and control in ready:
                    # Only the watch thread accepts clients. Disarm until it has
                    # polled the socket so a queued client cannot spin select().
                    with self._condition:
                        if self._control_listener is control:
                            self._control_listener = None
                            self._control_ready = True
                            self._condition.notify()
                if self._wake_reader in ready:
                    self._wake_reader.recv(4096)
                    self._notify(immediate=True)

                if feed is not None:
                    try:
                        changes: dict[Group, Change] = {}
                        lost = False
                        if feed in ready:
                            changes, lost = feed.drain()
                        if now >= next_check:
                            next_check = now + 1
                            lost |= feed.check_loss(verify=True)
                        if lost:
                            log.warning("Listener event loss, rebuilding inventory (kernel lost=%d)", feed.lost)
                            self._notify(immediate=True, lost=True)
                        elif changes:
                            self._notify(immediate=False, changes=changes)
                    except (OSError, ValueError) as exc:
                        log.warning("Lost listener source, resuming socket diagnostics: %s", exc)
                        feed.close()
                        feed = None
                        next_open = now + EVENT_SOURCE_RETRY_INTERVAL_SECONDS
                        with self._condition:
                            self._native = False
                        self._notify(immediate=True, lost=True)
                if publications is not None and publications in ready:
                    try:
                        if drain_publications(publications):
                            self._notify(immediate=False, publication=True)
                    except OSError:
                        publications.close()
                        publications = None
                        self._notify(immediate=False, publication=True)
                if nl is not None and nl in ready:
                    try:
                        if nl.drain():
                            self._notify(immediate=False)
                    except OSError as exc:
                        log.warning("Netlink event error (%s); reconnecting proc connector.", exc)
                        nl.close()
                        nl = None
                        next_netlink = self._monotonic() + EVENT_SOURCE_RETRY_INTERVAL_SECONDS
                        self._notify(immediate=True)
                if relay is not None and relay in ready:
                    try:
                        if _drain_relay_lines(relay, relay_pending):
                            self._notify(immediate=True)
                    except OSError:
                        log.info("pkt_relay disconnected; retaining proc and periodic reconciliation.")
                        relay.close()
                        relay = None
                        relay_pending.clear()
                        next_relay = self._monotonic() + EVENT_SOURCE_RETRY_INTERVAL_SECONDS
                        self._notify(immediate=True)
        except Exception as exc:
            log.exception("Listener notification receiver failed.")
            with self._condition:
                self._error = exc
                self._condition.notify()
        finally:
            for owned_socket in (nl, relay, feed, publications):
                if owned_socket is not None:
                    owned_socket.close()
