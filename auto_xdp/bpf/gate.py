"""Read/write contract for the listener generation checked on XDP ingress."""
from __future__ import annotations

from collections import defaultdict
from contextlib import ExitStack
import ctypes
import mmap
from pathlib import Path
import struct
import time

from auto_xdp.bpf.listener import GATE_SHAPE, _config, _element, netns_id, pinned
from auto_xdp.bpf.syscall import map_id, map_is_mmapable_array
from auto_xdp.state import ApplyResult, DesiredState, EndpointKey, ListenerGroup, ObservedState

_SLOT = struct.Struct("=QQQ")
_SIZE = _SLOT.size * GATE_SHAPE[-1]


def _offset(group: ListenerGroup) -> int:
    proto, port = group
    if proto not in ("tcp", "udp") or not 0 < port < 65536:
        raise ValueError(f"invalid listener group {group}")
    return (port + (65536 if proto == "udp" else 0)) * _SLOT.size


class ListenerGate:
    """Only the kernel writes serial. Never send a whole slot back via map_update."""

    def __init__(self, root: Path, *, writable: bool = False) -> None:
        self.root = root
        self.writable = writable
        self._resources = ExitStack()
        with ExitStack() as opened:
            fd = opened.enter_context(pinned(root / "listen_gate", GATE_SHAPE))
            if not map_is_mmapable_array(fd) or ctypes.sizeof(ctypes.c_void_p) != 8:
                raise OSError("invalid listener generation array")
            self.ident = map_id(fd)
            self.slots = opened.enter_context(mmap.mmap(
                fd, _SIZE, access=mmap.ACCESS_WRITE if writable else mmap.ACCESS_READ))
            if writable:
                self.retired = opened.enter_context(pinned(
                    root / "lifecycle" / "ls_retired", (9, 8, 4, 16384)))
                self.netns = netns_id()
                _config(root / "lifecycle")
                with pinned(root / "lifecycle" / "listen_gate", GATE_SHAPE) as shared:
                    if map_id(shared) != self.ident:
                        raise OSError("listener admission belongs to a different generation")
            self._resources = opened.pop_all()

    def close(self) -> None:
        self._resources.close()

    def snapshot(self, groups: set[ListenerGroup] | None) -> bytes | dict[ListenerGroup, int]:
        # Snapshot *before* any socket dump. An incremental round is allowed to
        # certify only the groups it will read. Never replay a cached certificate.
        if groups is None:
            return self.slots[:]
        return {group: _SLOT.unpack_from(self.slots, _offset(group))[0] for group in groups}

    def current(self, group: ListenerGroup) -> bool:
        serial, limit, expires = _SLOT.unpack_from(self.slots, _offset(group))
        return bool(serial <= limit and (not expires or time.monotonic_ns() < expires))

    def suspend(self, groups: set[ListenerGroup]) -> None:
        """Fence a withdrawn grant before any fallible scope-map operation."""
        if not self.writable:
            raise RuntimeError("listener generation is read-only")
        for group in groups:
            if group[0] in {"tcp", "udp"}:
                ctypes.c_uint64.from_buffer(self.slots, _offset(group) + 16).value = 1

    def prepare(self, observed: ObservedState) -> None:
        """Do not expose an unbounded NAT grant even if apply stops halfway."""
        if not self.writable:
            return
        for group in observed.publication_deadlines:
            if group[0] not in {"tcp", "udp"}:
                continue
            off = _offset(group)
            if not _SLOT.unpack_from(self.slots, off)[2]:
                ctypes.c_uint64.from_buffer(self.slots, off + 16).value = 1

    def _retired(self, cookie: int) -> bool:
        try:
            _element(self.retired, struct.pack("=Q", cookie), bytes(4))
        except FileNotFoundError:
            return False
        return True

    def confirm(
        self, snapshot: bytes | dict[ListenerGroup, int], observed: ObservedState,
        desired: DesiredState, result: ApplyResult,
    ) -> None:
        """Release a revoked port only after a complete, confirmed policy apply."""
        if not self.writable or result.dry_run or result.applied is None:
            return
        applied = result.applied
        ready = not result.failures and not result.unconfirmed
        groups: dict[ListenerGroup, list[EndpointKey]] = defaultdict(list)
        for key, policy in desired.endpoint_policies.items():
            if key[0] in {"tcp", "udp"} and policy.allow and applied.endpoint_admission.get(key) == "admitted":
                groups[key[0], key[2]].append(key)
        for group, keys in groups.items():
            off = _offset(group)
            if isinstance(snapshot, bytes):
                before = _SLOT.unpack_from(snapshot, off)[0]
            else:
                before = snapshot.get(group)
            if ready and before is not None:
                members = observed.sockets.get(group, [])
                # A release can be visible at the hook just before SOCK_DIAG
                # stops returning the old socket. Its cookie cannot be endorsed.
                deadline = observed.publication_deadlines.get(group, 0)
                valid = (bool(members or deadline) and all(
                    member.netns == self.netns and member.cookie and not self._retired(member.cookie)
                    for member in members
                ))
                extra = 0
                if valid and not deadline and len(members) > 1:
                    profiles = {(desired.endpoint_policies[k].subject, desired.endpoint_policies[k].profile)
                                for k in keys}
                    addresses = {member.addresses for member in members}
                    if (len(profiles) == len(addresses) == 1 and all(not m.connected for m in members)
                            and {k[1] for k in keys} == set(members[0].addresses)):
                        # Shared FDs count once. No allowance across bind scopes,
                        # different owners, connected UDP or partially known sets.
                        extra = min(65535, len({m.cookie for m in members}) - 1)
                serial, limit, expires = _SLOT.unpack_from(self.slots, off)
                if valid and serial == before:
                    # Aligned single-writer stores. A hook racing publication
                    # advances serial independently and still wins. The expiry
                    # always comes from the actual listing, never this round.
                    if limit != before + extra:
                        ctypes.c_uint64.from_buffer(self.slots, off + 8).value = before + extra
                    if expires != deadline:
                        ctypes.c_uint64.from_buffer(self.slots, off + 16).value = deadline
                elif not valid:
                    ctypes.c_uint64.from_buffer(self.slots, off + 16).value = 1
                if not valid or serial != before:
                    result.unconfirmed[f"listener:{group}"] = "listener changed during discovery"
            if not self.current(group):
                result.unconfirmed[f"listener:{group}"] = "kernel listener generation is suspended"
                for key in keys:
                    applied.endpoint_admission[key] = "closed"


def effective_ports(root: Path, ports: tuple[list[int], list[int]]) -> tuple[list[int], list[int]]:
    """The whitelist may still name a port the independent kernel gate just closed."""
    if not (root / "listen_gate").exists():
        return ports
    try:
        gate = ListenerGate(root)
    except OSError as exc:
        raise RuntimeError(f"Cannot read listener generations at {root}: {exc}") from exc
    try:
        return ([p for p in ports[0] if gate.current(("tcp", p))],
                [p for p in ports[1] if gate.current(("udp", p))])
    finally:
        gate.close()
