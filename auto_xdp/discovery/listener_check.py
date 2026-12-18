"""Fallback listener discovery and targeted socket diagnostics.

Native lifecycle hooks drive TCP/UDP discovery. Registry checks reuse the
lightweight diagnostic view for SCTP and adaptive accept-queue pressure.
When the hooks are unavailable, ListenerCheck detects new listeners and
the registry checks already admitted groups on a separate, faster cadence.
"""
from __future__ import annotations

import functools
import logging
import math
import os
import socket
import time
from collections.abc import Callable

from auto_xdp import config as cfg
from auto_xdp.discovery import listeners
from auto_xdp.state import ListeningSocket

log = logging.getLogger(__name__)

# A UDP socket without a peer is in TCP_CLOSE, a connected one in TCP_ESTABLISHED.
_SS_UNCONNECTED = 1 << 7
_SCTP_DIAG_MODULE = "/sys/module/sctp_diag"
# A built-in diag handler has no /sys/module entry: it has no parameters.
_MODULES_BUILTIN = "/lib/modules/{release}/modules.builtin"
# Reconciles the check requests back to back are spaced out, from this pause
# doubling up to the periodic reconcile's interval; after this long without a
# change, the next one is requested at once again.
FIRST_PAUSE_SECONDS = 2.0
MAX_PAUSE_SECONDS = 30.0
# A busy accept queue can fluctuate each second. Bound pressure-only policy
# reconciles independently so they never postpone genuine listener changes.
PRESSURE_PAUSE_SECONDS = 5.0


@functools.cache
def _sctp_diag_built_in() -> bool:
    """Whether the kernel has SCTP's diag handler built in, with no /sys/module entry."""
    try:
        with open(_MODULES_BUILTIN.format(release=os.uname().release), encoding="utf-8") as fh:
            return any(line.rstrip().endswith("/sctp_diag.ko") for line in fh)
    except OSError:
        return False


def sctp_diag_present() -> bool:
    """Whether SCTP sockets can be dumped without the kernel running modprobe."""
    return os.path.exists(_SCTP_DIAG_MODULE) or _sctp_diag_built_in()


def listening_sockets(
    *, config: cfg.ConfigSnapshot | None = None, sctp: bool | None = None,
    tcp_accept_pressure: set[int] | None = None,
    groups: set[tuple[str, int]] | None = None,
    protocols: set[str] | None = None,
) -> frozenset[ListeningSocket] | None:
    """The listeners discovery would expose; None where sock_diag does not exist.

    TCP and SCTP sockets in LISTEN and UDP sockets without a peer, under
    discovery's exclusions. Discovery also counts a connected UDP socket as
    a server while it has a receive backlog or SO_REUSEPORT peers; that
    comes and goes with traffic and is left to the periodic reconcile.
    SCTP is read when *sctp* says so, by default only while its diag handler
    is present: for a protocol without one, every dump makes the kernel run
    modprobe.
    """
    if not listeners._IS_LINUX:
        return None
    config = cfg.snapshot_config() if config is None else config
    exclude_nets = listeners._discovery_exclude_networks(config=config)
    dumps = [("tcp", socket.IPPROTO_TCP, listeners._SS_LISTEN), ("udp", socket.IPPROTO_UDP, _SS_UNCONNECTED)]
    if sctp_diag_present() if sctp is None else sctp:
        dumps.append(("sctp", listeners._IPPROTO_SCTP, listeners._SS_LISTEN))
    found: set[ListeningSocket] = set()
    for protocol, number, states in dumps:
        if protocols is not None and protocol not in protocols:
            continue
        if groups is not None and not any(proto == protocol for proto, _ in groups):
            continue
        for family in (socket.AF_INET, socket.AF_INET6):
            for sock in listeners._nldiag_dump(family, number, states):
                if groups is not None and (protocol, sock.port) not in groups:
                    continue
                if not sock.port or sock.port in config.DISCOVERY_EXCLUDE_PORTS:
                    continue
                addresses = tuple(
                    address for address in sock.bind_addresses
                    if listeners._bind_ip_is_exposed(address, exclude_nets, config=config)
                )
                if addresses:
                    found.add((protocol, sock.port, addresses, getattr(sock, "cookie", 0) or sock.inode))
                    if tcp_accept_pressure is not None and protocol == "tcp" and sock.accept_queue_busy:
                        tcp_accept_pressure.add(sock.port)
    return frozenset(found)


def _describe(sockets: frozenset[ListeningSocket]) -> str:
    return " ".join(sorted({f"{protocol}/{port}" for protocol, port, _, _ in sockets}))


class ListenerCheck:
    """Says when the listeners differ from those the last reconcile began with.

    A socket counts as opened once two readings in a row have seen it, and
    as closed once two readings in a row have missed it after two had seen
    it. A client socket that lives for one query (a lookup sent from an
    unconnected UDP socket, say) does not last from one reading to the next:
    it wakes nothing when it opens, nor when it closes after a reconcile that
    happened to see it, which would otherwise start a reconcile for every one
    that a reconcile catches. Nor does one dump that skips a socket. A
    reading that fails is left out, as if it had not been taken.

    Sockets that each live a few seconds (a media server's per-call ports)
    do count. So that a stream of them cannot keep the daemon reconciling,
    each reconcile the check requests starts a pause that doubles with every
    request, from FIRST_PAUSE_SECONDS up to MAX_PAUSE_SECONDS. A change found
    during a pause is requested when it ends, unless a reconcile for another
    reason has read the tables meanwhile. Such a reconcile after a pause has
    ended starts the next one in place of a request. One during a pause does
    not lengthen it. So once a steady stream has drawn the pause out to
    MAX_PAUSE_SECONDS, the check requests at most one reconcile per
    MAX_PAUSE_SECONDS, the periodic rate; where nothing else reconciles in
    between, that is the periodic reconcile itself, which takes the check's
    turn. Once no change has been found for MAX_PAUSE_SECONDS, the next one
    is requested at once.
    """

    def __init__(
        self,
        read: Callable[..., frozenset[ListeningSocket] | None] = listening_sockets,
        *,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        """*read* is listening_sockets or a stand-in taking its keywords."""
        self._read = read
        self._monotonic = monotonic
        self._config: cfg.ConfigSnapshot | None = None
        self._sctp: bool | None = None
        self._reconciled: frozenset[ListeningSocket] | None = None
        self._last: frozenset[ListeningSocket] | None = None
        # Seen by the last two readings, and by the two before the last one.
        self._lasting: frozenset[ListeningSocket] = frozenset()
        self._lasted: frozenset[ListeningSocket] = frozenset()
        self._pending = False
        # How long after the reconcile that started the pause (_round_at)
        # the next request must wait.
        self._pause = 0.0
        self._round_at = -math.inf
        self._requested = False
        self._found_at = -math.inf
        self._auto_ports: set[int] = set()
        self._pressure: set[int] = set()
        self._next_pressure_check = -math.inf

    def watch_accept_queues(self, ports: set[int], pressure: set[int]) -> None:
        """Track pressure changes only on ports with adaptive cookies enabled."""
        self._auto_ports = ports
        self._pressure = pressure & ports

    def _reading(self, pressure: set[int] | None = None) -> frozenset[ListeningSocket] | None:
        try:
            if self._auto_ports and pressure is not None:
                return self._read(config=self._config, sctp=self._sctp, tcp_accept_pressure=pressure)
            return self._read(config=self._config, sctp=self._sctp)
        except (OSError, listeners.DiscoveryError) as exc:
            log.debug("Cannot read the socket tables for the listener check: %s", exc)
            return None

    def reconcile_started(self, *, require_sctp: bool = False) -> frozenset[ListeningSocket] | None:
        """Remember the listeners that a reconcile is about to discover.

        Read before discovery, a socket that opens in between only adds a
        reconcile that finds it again; read after, it could be missed. The
        configuration is taken here too, which makes up two thirds of a
        reading's cost otherwise: a reload is always followed by a reconcile.
        So is whether SCTP is read: discovery's own dump may load its diag
        module, and readings that began to see SCTP listeners this one missed
        would report them opened.
        """
        now = self._monotonic()
        if not self._requested and now >= self._round_at + self._pause:
            self._round_at = now
        self._requested = False
        self._auto_ports = set()
        self._config = cfg.snapshot_config()
        # A confirmed SCTP listener is stronger evidence than module metadata.
        # Never let a deliberately skipped protocol look like a closed port.
        self._sctp = require_sctp or sctp_diag_present()
        self._reconciled = self._reading()
        self._pending = False
        return self._reconciled

    def changed(self) -> bool:
        """Read again; True when a listener or accept queue needs a reconcile."""
        pressure: set[int] = set()
        current = self._reading(pressure)
        now = self._monotonic()
        if current is not None:
            last, self._last = self._last, current
            lasted_before, self._lasted = self._lasted, self._lasting
            self._lasting = current & last if last is not None else frozenset()
            if last is not None and self._reconciled is not None:
                opened = self._lasting - self._reconciled
                closed = (lasted_before - current - last) & self._reconciled
                if opened or closed:
                    if now - self._found_at >= MAX_PAUSE_SECONDS:
                        self._pause = 0.0
                    self._found_at = now
                    if not self._pending:
                        log.info(
                            "Listeners changed without an event: opened [%s] closed [%s].",
                            _describe(opened), _describe(closed),
                        )
                        self._pending = True
        if not self._pending or now < self._round_at + self._pause:
            if (current is not None and self._auto_ports and now >= self._next_pressure_check
                    and pressure & self._auto_ports != self._pressure):
                self._next_pressure_check = now + PRESSURE_PAUSE_SECONDS
                return True
            return False
        # The reconcile this asks for starts the next pause from now.
        self._round_at = now
        self._requested = True
        self._pause = min(max(self._pause * 2, FIRST_PAUSE_SECONDS), MAX_PAUSE_SECONDS)
        self._pending = False
        return True
