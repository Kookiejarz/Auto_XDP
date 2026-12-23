"""Read/write contract for the listener generation checked on XDP ingress."""
from __future__ import annotations

from collections import defaultdict
from contextlib import ExitStack
import ctypes
import mmap
import os
from pathlib import Path
import struct
import time

from auto_xdp.bpf.listener import GATE_SHAPE, JOIN_SHAPE, PAIR_SHAPE, _config, _element, netns_id, pinned
from auto_xdp.bpf.syscall import BPF_MAP_DELETE_ELEM, bpf, map_id, map_is_mmapable_array
from auto_xdp.state import (
    ApplyResult, DesiredState, EndpointKey, ListenerGroup, ObservedState, SocketIdentity,
)

_SLOT = struct.Struct("=QQQ")
_SIZE = _SLOT.size * GATE_SHAPE[-1]
_JOIN = struct.Struct("=6QII16s")
_PAIR = struct.Struct("=QQQ24x")


def _join_proof(serial: int, members: list[SocketIdentity], keys: list[EndpointKey],
                desired: DesiredState) -> bytes | None:
    """Restrict continuity to a fully attributed, homogeneous host TCP group."""
    if not members or len(members[0].holders) != 1:
        return None
    anchor = members[0]
    owner = anchor.holders[0]
    if (owner.pid <= 1 or owner.fd < 0 or not owner.name or owner.container_id
            or {key[1] for key in keys} != set(anchor.addresses)):
        return None
    if any(m.connected or m.addresses != anchor.addresses or len(m.holders) != 1
           or m.holders[0].pid <= 1 or m.holders[0].fd < 0 or m.holders[0].name != owner.name
           or m.holders[0].unit != owner.unit or m.holders[0].container_id for m in members):
        return None
    instances = {m.instance_id for m in members}
    policies = [desired.endpoint_policies[key] for key in keys]
    if (len({p.subject for p in policies}) != 1 or any(
            not p.allow or not p.subject or p.profile or p.syncookie_mode != "off"
            or set(p.instance_id.split(",")) != instances for p in policies)):
        return None
    proc = Path("/proc") / str(owner.pid)
    try:
        if os.sysconf("SC_CLK_TCK") != 100:
            return None
        start = int((proc / "stat").read_bytes().rsplit(b")", 1)[1].split()[19])
        comm = (proc / "comm").read_bytes().removesuffix(b"\n")
        if not start or comm != owner.name.encode() or len(comm) >= 16:
            return None
        if os.readlink(proc / "fd" / str(owner.fd)) != f"socket:[{anchor.inode}]":
            return None
        ns = (proc / "ns/pid").stat()
        cgroups = (proc / "cgroup").read_text().splitlines()
        if len(cgroups) != 1 or not cgroups[0].startswith("0::/"):
            return None
        path = Path(cgroups[0][3:])
        unit = next((c for c in reversed(path.parts) if c.endswith(".service")), "")
        if ".." in path.parts or unit != owner.unit:
            return None
        cgroup = (Path("/sys/fs/cgroup") / path.relative_to("/")).stat().st_ino
        return _JOIN.pack(serial, anchor.cookie, cgroup, ns.st_dev, ns.st_ino, start,
                          owner.pid, owner.fd, comm)
    except (OSError, ValueError, IndexError, struct.error):
        return None


def _offset(group: ListenerGroup) -> int:
    proto, port = group
    if proto not in ("tcp", "udp") or not 0 < port < 65536:
        raise ValueError(f"invalid listener group {group}")
    return (port + (65536 if proto == "udp" else 0)) * _SLOT.size


class ListenerGate:
    """Only the kernel writes serial. Never send a whole slot back via map_update."""

    join_fd: int | None = None
    pair_fd: int | None = None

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
                join = root / "lifecycle" / "ls_join"
                if join.exists():  # Older observers always fence additions.
                    self.join_fd = opened.enter_context(pinned(join, JOIN_SHAPE))
                pair = root / "lifecycle" / "ls_pair"
                if pair.exists():
                    if self.join_fd is None:
                        raise OSError("missing listener join proof map")
                    self.pair_fd = opened.enter_context(pinned(pair, PAIR_SHAPE))
                self.netns = netns_id()
                _config(root / "lifecycle", paired=self.pair_fd is not None)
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

    def certified_join(self, port: int, prior: set[str]) -> bool:
        """The hook preserved this exact serial and a previously admitted anchor."""
        if self.join_fd is None:
            return False
        try:
            proof = _element(self.join_fd, struct.pack("=I", port), bytes(_JOIN.size))
        except OSError:
            return False
        serial, cookie = _JOIN.unpack(proof)[:2]
        now, limit, expires = _SLOT.unpack_from(self.slots, _offset(("tcp", port)))
        if expires or now > limit or f"net:{self.netns}:socket:{cookie}" not in prior:
            return False
        if now == serial:
            return True
        # An unconfirmed peer may roll back before the next dump. No
        # departure credit is renewed by continuing the original grant.
        pair = self._pending_pair(port)
        return bool(now == serial + 1 and pair and pair[0] == cookie
                    and self._retired(pair[1]) and not self._retired(cookie))

    def _pending_pair(self, port: int) -> tuple[int, int] | None:
        """The odd close was consumed and no new approval has superseded it."""
        if self.pair_fd is None:
            return None
        try:
            data = _element(self.pair_fd, struct.pack("=I", port), bytes(_PAIR.size))
        except OSError:
            return None
        serial, anchor, peer = _PAIR.unpack(data)
        now, limit, expires = _SLOT.unpack_from(self.slots, _offset(("tcp", port)))
        if now == serial + 1 == limit and not expires and anchor and peer and anchor != peer:
            return anchor, peer
        return None

    def certified_handoff(self, port: int, prior: str, current: str) -> bool:
        """A replacement can skip the two-member dump only for this exact pair."""
        pair = self._pending_pair(port)
        return bool(pair and prior == f"net:{self.netns}:socket:{pair[0]}"
                    and current == f"net:{self.netns}:socket:{pair[1]}")

    def departure_step(self, group: ListenerGroup) -> int:
        """Older observers and UDP charge one unit for every departing socket."""
        return 2 if group[0] == "tcp" and self.pair_fd is not None else 1

    def _publish_join(self, port: int, proof: bytes | None) -> None:
        if self.join_fd is None:
            return
        key = struct.pack("=I", port)
        if proof is not None:
            try:
                _element(self.join_fd, key, proof, write=True)
                return
            except OSError:
                # No optimization under map pressure. Remove any previous proof.
                pass
        index = ctypes.create_string_buffer(key)
        attr = ctypes.create_string_buffer(struct.pack("=I4xQ", self.join_fd, ctypes.addressof(index)))
        try:
            bpf(BPF_MAP_DELETE_ELEM, attr)
        except FileNotFoundError:
            pass

    def suspend(self, groups: set[ListenerGroup]) -> None:
        """Fence a withdrawn grant before any fallible scope-map operation."""
        if not self.writable:
            raise RuntimeError("listener generation is read-only")
        for group in groups:
            if group[0] in {"tcp", "udp"}:
                ctypes.c_uint64.from_buffer(self.slots, _offset(group) + 16).value = 1
        # Every proof requires expires_ns == 0. A later confirmation must
        # replace or remove it before lifting this fence.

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
        excluded: set[ListenerGroup] = set()
        for key, policy in desired.endpoint_policies.items():
            if key[0] in {"tcp", "udp"} and policy.allow and applied.endpoint_admission.get(key) == "admitted":
                groups[key[0], key[2]].append(key)
            else:
                excluded.add((key[0], key[2]))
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
                        step = self.departure_step(group)
                        extra = step * min(65535 // step, len({m.cookie for m in members}) - 1)
                serial, limit, expires = _SLOT.unpack_from(self.slots, off)
                if valid and serial == before:
                    if group[0] == "tcp" and self.join_fd is not None:
                        proof = (None if deadline or group in excluded else
                                 _join_proof(before, members, keys, desired))
                        try:
                            self._publish_join(group[1], proof)
                        except OSError as exc:
                            # Cannot establish that a stale proof was removed.
                            self.suspend({group})
                            result.unconfirmed[f"listener:{group}"] = str(exc)
                            for key in keys:
                                applied.endpoint_admission[key] = "closed"
                            continue
                        # A single listener cannot survive an ordinary close (cost 2).
                        # Only a kernel-recorded pair may spend the odd unit. Never
                        # stack it on the N-1 allowance from a multi-member dump.
                        if self.pair_fd is not None and proof and len(members) == 1:
                            extra = 1
                    # Aligned single-writer stores. A hook racing publication
                    # advances serial independently and still wins. The expiry
                    # always comes from the actual listing, never this round.
                    if limit != before + extra:
                        ctypes.c_uint64.from_buffer(self.slots, off + 8).value = before + extra
                    if expires != deadline:
                        ctypes.c_uint64.from_buffer(self.slots, off + 16).value = deadline
                elif not valid:
                    # A dump started before a proven close may still include
                    # the retired member. Discard that dump and retry. Never
                    # publish a limit or lift a fence from this stale evidence.
                    pair = (self._pending_pair(group[1]) if group[0] == "tcp" and
                            serial == before + 1 and not deadline and group not in excluded else None)
                    if not (pair and members and all(
                            m.netns == self.netns and m.cookie in pair for m in members)):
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
