"""Pinned per-generation socket observers and their private control ring."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from collections.abc import Iterator
from typing import NamedTuple

from auto_xdp.bpf.ring import RingReader
from auto_xdp.bpf.syscall import (
    BPF_MAP_LOOKUP_ELEM, BPF_MAP_UPDATE_ELEM, bpf, map_id, map_is_mmapable_array,
    map_shape, obj_get, tracing_link_id,
)

LINKS = ("ls_tcp_state", "ls_listen", "ls_udp_bind", "ls_udp_close", "ls_udp_peer", "ls_fd_start", "ls_fd_done")
CONFIG = struct.Struct("=IIQ")
EVENT = struct.Struct("=QQIHBB")
ABI = 1
PAIR_ABI = 2
PAIR_SHAPE = (9, 4, 48, 16384)
JOIN_SHAPE = (1, 4, 72, 65536)
GATE_SHAPE = (2, 4, 24, 131072)
RING_SIZE = 1 << 20
MAX_DIRTY = 256
CLOSE = 2
Group = tuple[str, int]


class Change(NamedTuple):
    cookie: int
    timestamp: int
    group: Group
    action: int
    multiple: bool = False

    def after(self, previous: Change | None) -> Change:
        """A close can cancel a short-lived open only for the very same socket."""
        if previous is not None and (previous.multiple or self.cookie != previous.cookie):
            return self._replace(multiple=True)
        return self


def netns_id() -> int:
    return os.stat("/proc/self/ns/net").st_ino


@contextmanager
def pinned(path: Path, shape: tuple[int, int, int, int] | None = None) -> Iterator[int]:
    fd = obj_get(str(path))
    try:
        if shape and map_shape(fd) != shape:
            raise OSError(f"unexpected map ABI for {path}")
        yield fd
    finally:
        os.close(fd)


def _element(fd: int, key: bytes, value: bytes, *, write: bool = False) -> bytes:
    """Caller validates both sizes on opening the map."""
    index = ctypes.create_string_buffer(key)
    data = ctypes.create_string_buffer(value)
    attr = ctypes.create_string_buffer(32)
    struct.pack_into("=I4xQQ", attr, 0, fd, ctypes.addressof(index), ctypes.addressof(data))
    bpf(BPF_MAP_UPDATE_ELEM if write else BPF_MAP_LOOKUP_ELEM, attr)
    return data.raw[:len(value)]


def _config(directory: Path, *, activate: bool = False, paired: bool | None = None) -> int:
    # A one-unit credit would be unsafe with a one-unit close hook. Never
    # infer the active accounting protocol from an optional pin alone.
    if paired is None:
        paired = (directory / "ls_pair").exists()
    expected = PAIR_ABI if paired else ABI
    with pinned(directory / "ls_config", (2, 4, CONFIG.size, 1)) as fd:
        if activate:
            _element(fd, bytes(4), CONFIG.pack(netns_id(), expected, 0), write=True)
        ns, version, lost = CONFIG.unpack(_element(fd, bytes(4), bytes(CONFIG.size)))
        if ns != netns_id() or version != expected:
            raise OSError("listener observer ABI or network namespace mismatch")
        return int(lost)


def _verify(root: Path, directory: Path) -> tuple[int, ...]:
    ids = []
    for name in LINKS:
        with pinned(directory / "links" / name) as fd:
            ids.append(tracing_link_id(fd, tracepoint=name == "ls_tcp_state"))
    if len(set(ids)) != len(LINKS):
        raise OSError("duplicate listener link")
    with pinned(directory / "listen_gate", GATE_SHAPE) as fd:
        if not map_is_mmapable_array(fd) or struct.calcsize("P") != 8:
            raise OSError("listener generations require mmap and a 64-bit controller")
        ids.append(map_id(fd))
    # An independent nftables observer only supplies hints.
    if (root / "listen_gate").exists():
        with pinned(root / "listen_gate", GATE_SHAPE) as fd:
            if map_id(fd) != ids[-1]:
                raise OSError("listener/XDP generation mismatch")
    with pinned(directory / "ls_events", (27, 0, 0, RING_SIZE)) as fd:
        ids.append(map_id(fd))
    with pinned(directory / "ls_retired", (9, 8, 4, 16384)) as fd:
        ids.append(map_id(fd))
    if (directory / "ls_pair").exists():
        for name, shape in (("ls_join", JOIN_SHAPE), ("ls_pair", PAIR_SHAPE)):
            with pinned(directory / name, shape) as fd:
                ids.append(map_id(fd))
    return tuple(ids)


def install(root: Path, obj: Path, bpftool: str, *, standalone: bool = False) -> None:
    """Enable only a complete set of links. Never detach a working generation."""
    target = root / "lifecycle"
    if target.exists():
        _verify(root, target)
        _config(target)
        return
    stage = root / "lifecycle_next"
    if stage.exists():
        shutil.rmtree(stage)
    (stage / "links").mkdir(mode=0o700, parents=True)
    try:
        command = [bpftool, "prog", "loadall", str(obj), str(stage / "links")]
        if not standalone:
            command.extend(["map", "name", "listen_gate", "pinned", str(root / "listen_gate")])
        subprocess.run([*command, "pinmaps", str(stage), "autoattach"], check=True, timeout=20)
        _verify(root, stage)
        _config(stage, activate=True)
        stage.rename(target)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise


class ListenerStatus(NamedTuple):
    source: str
    kernel_guard: bool = False
    netns: int | None = None
    lost: int | None = None

    @property
    def label(self) -> str:
        if self.source != "events":
            return self.source
        mode = "kernel revoke" if self.kernel_guard else "controller revoke"
        return f"events · {mode} · netns {self.netns} · lost {self.lost}"


def listener_status(root: Path, backend: str) -> ListenerStatus:
    """Read the pins directly, even if the controller or relay has exited."""
    if backend not in {"xdp", "nftables"}:
        return ListenerStatus("inactive")
    directory = root / "lifecycle"
    try:
        if not directory.is_dir():
            return ListenerStatus("SOCK_DIAG")
        if backend == "xdp" and not (root / "listen_gate").exists():
            return ListenerStatus("unverified")
        _verify(root, directory)
        lost = _config(directory)
        return ListenerStatus("events", backend == "xdp", netns_id(), lost)
    except OSError:
        return ListenerStatus("unverified")


class ListenerFeed:
    """Single reader, independent of telemetry, with an out-of-band loss counter."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.directory = root / "lifecycle"
        self.ids = _verify(root, self.directory)
        self.lost = _config(self.directory)
        self.netns = netns_id()
        self.ring = RingReader(str(self.directory / "ls_events"), RING_SIZE, EVENT.size)

    def check_loss(self, *, verify: bool = False) -> bool:
        if verify and _verify(self.root, self.directory) != self.ids:
            raise OSError("listener pins replaced")
        lost, previous = _config(self.directory), self.lost
        self.lost = lost
        return lost != previous

    def fileno(self) -> int:
        return self.ring.fileno()

    def close(self) -> None:
        self.ring.close()

    def drain(self) -> tuple[dict[Group, Change], bool]:
        changes: dict[Group, Change] = {}
        invalid = self.ring.invalid_records
        full = False
        for raw in self.ring.drain():
            cookie, timestamp, ns, port, protocol, action = EVENT.unpack(raw)
            if ns != self.netns or not cookie or not port or protocol not in (6, 17) or action not in (1, 2, 3, 4):
                full = True
                continue
            group = ("tcp" if protocol == 6 else "udp", port)
            if len(changes) < MAX_DIRTY or group in changes:
                changes[group] = Change(cookie, timestamp, group, action).after(changes.get(group))
            else:
                full = True
        return changes, self.check_loss() or full or invalid != self.ring.invalid_records


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("obj", type=Path)
    parser.add_argument("--bpftool", default="bpftool")
    parser.add_argument("--standalone", action="store_true")
    args = parser.parse_args()
    try:
        install(args.root, args.obj, args.bpftool, standalone=args.standalone)
    except (OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"listener hooks unavailable ({exc})")
