"""A closed map wrapper must fail, never reach the map that took its descriptor."""
from __future__ import annotations

import ctypes
import errno
import os
import socket
import struct
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from auto_xdp import config as cfg
from auto_xdp.bpf import maps as maps_mod
from auto_xdp.bpf import syscall as sc


def u32(*values: int) -> bytes:
    return struct.pack(f"={len(values)}I", *values)


class FakeMap:
    def __init__(self, name: str, key_size: int, value_size: int, entries: dict[bytes, bytes]) -> None:
        self.name, self.key_size, self.value_size = name, key_size, value_size
        self.store = dict(entries)
        self.max_entries = 16


class FakeBpf:
    """bpf(2) over real descriptors.

    Every map is a file, and a request reaches whichever map its descriptor
    names at that moment, as in the kernel: EBADF for a number that is not
    open, EINVAL for one that is open but not a map. Each request that
    reaches a map is recorded.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self.by_path: dict[str, FakeMap] = {}
        self._by_inode: dict[tuple[int, int], FakeMap] = {}
        self.requests: list[tuple[str, int]] = []
        self.before_request: Callable[[FakeMap, int], None] | None = None

    def pin(self, name: str, key_size: int, value_size: int, entries: dict[bytes, bytes] | None = None) -> str:
        path = self.root / name
        path.touch()
        info = path.stat()
        fake = FakeMap(name, key_size, value_size, entries or {})
        self.by_path[str(path)] = self._by_inode[(info.st_dev, info.st_ino)] = fake
        return str(path)

    def obj_get(self, path: str) -> int:
        return os.open(path, os.O_RDONLY)

    def open_other(self, *_args: Any, **_kwargs: Any) -> int:
        """A descriptor that is no pinned map (an inner map, in these tests)."""
        return os.open(os.devnull, os.O_RDONLY)

    def _resolve(self, fd: int) -> FakeMap:
        try:
            info = os.fstat(fd)
        except (OSError, OverflowError):
            raise OSError(errno.EBADF, os.strerror(errno.EBADF)) from None
        fake = self._by_inode.get((info.st_dev, info.st_ino))
        if fake is None:
            raise OSError(errno.EINVAL, os.strerror(errno.EINVAL))
        return fake

    def max_entries(self, fd: int) -> int:
        try:
            return self._resolve(fd).max_entries
        except OSError as exc:
            if exc.errno != errno.EINVAL:
                raise
            return 16

    def value_size(self, fd: int) -> int:
        return self._resolve(fd).value_size

    def map_id(self, fd: int) -> int:
        return list(self._by_inode.values()).index(self._resolve(fd)) + 1

    def bpf(self, cmd: int, attr: Any) -> int:
        raw = bytes(attr)
        batch = cmd == sc.BPF_MAP_LOOKUP_BATCH
        (fd,) = struct.unpack_from("=i", raw, 36 if batch else 0)
        fake = self._resolve(fd)
        if self.before_request is not None:
            self.before_request(fake, cmd)
        self.requests.append((fake.name, cmd))
        if batch:
            _in, _out, keys_ptr, values_ptr, count = struct.unpack_from("=QQQQI", raw)
            page = list(fake.store.items())[:count]
            for index, (key, value) in enumerate(page):
                ctypes.memmove(keys_ptr + index * fake.key_size, key, fake.key_size)
                ctypes.memmove(values_ptr + index * fake.value_size, value, fake.value_size)
            struct.pack_into("=I", attr, 32, len(page))
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        _fd, key_ptr, value_ptr = struct.unpack_from("=i4xQQ", raw)
        if cmd == sc.BPF_MAP_GET_NEXT_KEY:
            keys = list(fake.store)
            current = ctypes.string_at(key_ptr, fake.key_size) if key_ptr else None
            index = keys.index(current) + 1 if current in keys else 0
            if index >= len(keys):
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
            ctypes.memmove(value_ptr, keys[index], fake.key_size)
            return 0
        key = ctypes.string_at(key_ptr, fake.key_size)
        if cmd == sc.BPF_MAP_LOOKUP_ELEM:
            if key not in fake.store:
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
            ctypes.memmove(value_ptr, fake.store[key], fake.value_size)
        elif cmd == sc.BPF_MAP_UPDATE_ELEM:
            fake.store[key] = ctypes.string_at(value_ptr, fake.value_size)
        elif cmd == sc.BPF_MAP_DELETE_ELEM:
            if key not in fake.store:
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
            del fake.store[key]
        else:
            raise AssertionError(f"unexpected bpf command {cmd}")
        return 0


def install(monkeypatch: pytest.MonkeyPatch, root: Path) -> FakeBpf:
    kernel = FakeBpf(root)
    monkeypatch.setattr(maps_mod, "bpf", kernel.bpf)
    monkeypatch.setattr(maps_mod, "obj_get", kernel.obj_get)
    monkeypatch.setattr(maps_mod, "map_max_entries", kernel.max_entries)
    monkeypatch.setattr(maps_mod, "map_value_size", kernel.value_size)
    monkeypatch.setattr(maps_mod, "_map_id", kernel.map_id)
    monkeypatch.setattr(maps_mod, "map_get_fd_by_id", kernel.open_other)
    monkeypatch.setattr(maps_mod, "map_create", kernel.open_other)
    return kernel


@pytest.fixture
def kernel(monkeypatch, tmp_path):
    return install(monkeypatch, tmp_path)
