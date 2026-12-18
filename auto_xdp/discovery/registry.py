"""Coordinate socket generations, targeted discovery, and fallback revocation."""
from __future__ import annotations

import logging
from collections.abc import Callable
from typing import TYPE_CHECKING

from auto_xdp import config as cfg
from auto_xdp.bpf.listener import CLOSE, MAX_DIRTY, Change, Group
from auto_xdp.discovery.listeners import DiscoveryError
from auto_xdp.discovery.ownership import OwnerWatch
from auto_xdp.policy import resolve_exposure_decisions
from auto_xdp.state import ApplyResult, DesiredState, EndpointKey, ListeningSocket, ObservedState

if TYPE_CHECKING:
    from auto_xdp.backends.base import PortBackend

log = logging.getLogger(__name__)
# Only uninstrumented protocols require fast fallback diagnostics.
CHECK_SECONDS = 0.2
# Coalesce bind + listen / connect and discard short-lived UDP client pairs.
SETTLE_SECONDS = 0.025


class ListenerRegistry:
    """Events can revoke and schedule work. Only confirmed discovery can grant."""

    def __init__(self, monotonic: Callable[[], float]) -> None:
        self._now = monotonic
        self._observed = ObservedState()
        self._owners = OwnerWatch()
        self._grants: dict[EndpointKey, str] = {}
        self._expected: dict[Group, set[ListeningSocket]] = {}
        self._config: cfg.ConfigSnapshot | None = None
        self._pending: set[Group] = set()
        self._read_failed = False
        self.next_check: float | None = None
        self.native = False
        self._dirty: dict[Group, Change] = {}
        self.due: float | None = None
        self._baseline = False
        self._active: set[Group] = set()
        self._pressure_ports: set[int] = set()
        self._pressure: set[int] = set()
        self._next_pressure = 0.0

    def source(self, native: bool) -> None:
        if self.native != native:
            self.native = native
            self.reset_delta()
            self._baseline = False
            self.next_check = self._now() if self._poll_groups() else None

    def _poll_groups(self) -> set[Group]:
        return {g for g in self._expected if not self.native or g[0] == "sctp"}

    def lost(self, *, kernel_gate: bool) -> None:
        """Never replay a partial batch after overflow or a reader disconnect."""
        self._baseline = False
        self.reset_delta()
        if not kernel_gate:
            self._pending.update(group for group in self._active if group[0] in {"tcp", "udp"})

    def events(self, changes: tuple[Change, ...], *, kernel_gate: bool) -> bool:
        """Schedule bounded, per-group work. Return True for a mandatory baseline."""
        if not self.native or not self._baseline:
            return True
        for change in changes:
            group = change.group
            change = change.after(self._dirty.get(group))
            if group in self._active:
                # nftables has no map on ingress. Suspend it before attribution.
                if not kernel_gate:
                    self._pending.add(group)
                self.due = self._now()
            elif change.action == CLOSE and not change.multiple and group not in self._observed.sockets:
                self._dirty.pop(group, None)
                continue
            self._dirty[group] = change
            if len(self._dirty) > MAX_DIRTY:
                self.lost(kernel_gate=kernel_gate)
                return True
        if not self._dirty:
            self.due = None
        elif self.due is None:
            self.due = self._now() + SETTLE_SECONDS
        return False

    def take_delta(self) -> tuple[ObservedState, set[Group]] | None:
        dirty = set(self._dirty)
        self.reset_delta()
        if self.native and self._baseline and dirty:
            return self._observed, dirty
        return None

    def reset_delta(self) -> None:
        self._dirty = {}
        self.due = None

    def auxiliary(self, read: Callable, *, sctp: bool) -> bool:
        """Keep SCTP discovery and adaptive SYN pressure independent of TCP/UDP churn."""
        if self._owners.changed(self._observed):
            return True
        protocols = {"sctp"} if sctp or self.tracks_sctp else set()
        if self._pressure_ports and self._now() >= self._next_pressure:
            protocols.add("tcp")
        if not protocols or self._config is None:
            return False
        pressure: set[int] = set()
        try:
            sockets = read(config=self._config, sctp="sctp" in protocols,
                           protocols=protocols, tcp_accept_pressure=pressure)
        except (OSError, DiscoveryError) as exc:
            log.debug("Auxiliary listener check unavailable: %s", exc)
            return False
        if sockets is None:
            return False
        if ("sctp" in protocols and {s for s in sockets if s[0] == "sctp"} !=
                {s for s in self._observed.listener_sockets if s[0] == "sctp"}):
            return True
        if "tcp" in protocols and self._pressure_ports & pressure != self._pressure:
            self._next_pressure = self._now() + 5
            return True
        return False

    @property
    def pending(self) -> bool:
        return bool(self._pending)

    @property
    def tracks_sctp(self) -> bool:
        return any(proto == "sctp" for proto, _ in self._expected)

    def remember(self, observed: ObservedState, desired: DesiredState, result: ApplyResult) -> None:
        """Use the actual discovery dump, not a scan made before or after apply."""
        if result.dry_run or result.applied is None:
            return
        admission = result.applied.endpoint_admission
        uncertain = bool(result.failures or result.unconfirmed)
        grants = {
            key: policy.subject for key, policy in desired.endpoint_policies.items()
            if policy.allow and (admission.get(key) == "admitted" or
                                 (uncertain and admission.get(key) != "closed"))
        }
        if uncertain:
            # Keep retrying groups that may still expose a previous listener.
            # An unrelated failure must not suspend a reauthorized group twice.
            self._pending.update((key[0], key[2]) for key in self._grants
                                 if key not in grants and admission.get(key) != "closed")
            confirmed = {(key[0], key[2]) for key in admission}
            unknown = {(key[0], key[2]) for key in self._grants.keys() | desired.endpoint_policies.keys()
                       if admission.get(key) not in {"admitted", "closed"}}
            self._pending.difference_update(confirmed - unknown)
        else:
            self._pending.clear()
        self._grants = grants
        self._active = {(key[0], key[2]) for key in grants}
        self._baseline = not uncertain
        self._pressure_ports = desired.adaptive_cookie_ports()
        self._pressure = set(desired.tcp_accept_pressure_until) & self._pressure_ports
        self._observed = observed
        self._config = desired.config
        groups = {(key[0], key[2]) for key in self._grants}
        self._expected = {}
        for item in observed.listener_sockets:
            group = item[0], item[1]
            if group in groups:
                self._expected.setdefault(group, set()).add(item)
        self.next_check = self._now() + CHECK_SECONDS if self._poll_groups() else None

    def grants_changed(self, config: cfg.ConfigSnapshot) -> None:
        """Old evidence can identify a withdrawn grant, never create one."""
        if not self._grants:
            return
        allowed = {
            decision.endpoint.key: decision.subject
            for decision in resolve_exposure_decisions(self._observed, config=config)
            if decision.action == "allow"
        }
        self._pending.update((key[0], key[2]) for key, owner in self._grants.items()
                             if allowed.get(key) != owner)

    def compare(self, sockets: frozenset[ListeningSocket] | None) -> None:
        if sockets is None or not self._expected:
            return
        current: dict[Group, set[ListeningSocket]] = {}
        for item in sockets:
            group = item[0], item[1]
            if group in self._expected:
                current.setdefault(group, set()).add(item)
        self._pending.update(group for group in self._poll_groups()
                             if current.get(group) != self._expected[group])

    def poll(self, read: Callable[..., frozenset[ListeningSocket] | None]) -> bool:
        """A complete scan suffices for already admitted sockets, even on the first tick."""
        if self.next_check is None or self._now() < self.next_check:
            return False
        groups = self._poll_groups()
        previous = len(self._pending)
        try:
            self.compare(read(config=self._config, groups=groups, sctp=self.tracks_sctp))
            self._read_failed = False
        except (OSError, DiscoveryError) as exc:
            if not self._read_failed:
                log.warning("Cannot verify admitted listeners: %s", exc)
            self._read_failed = True
        self.next_check = self._now() + CHECK_SECONDS
        # An already pending write failure has its own bounded retry.
        return len(self._pending) > previous

    def suspend(self, backend: PortBackend) -> None:
        if not self._pending:
            return
        groups = self._pending
        started = self._now()
        backend.suspend_admission(groups)
        log.info("Suspended admission before discovery: %s elapsed_ms=%.3f",
                 sorted(groups), (self._now() - started) * 1000)
        # No repeated emergency writes while ordinary discovery is unavailable.
        self._grants = {key: owner for key, owner in self._grants.items()
                        if (key[0], key[2]) not in groups}
        for group in groups:
            self._expected.pop(group, None)
        self._active.difference_update(groups)
        if not self._poll_groups():
            self.next_check = None
        self._pending = set()
