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


RUNTIME = struct.Struct("=QQQQQQQQII")
SCOPE_KEY = bytes(range(24))
V6_KEY = u32(64) + socket.inet_pton(socket.AF_INET6, "2001:db8::")

# name -> key size, value size, entries, how to open it, and the operations
# that go to the kernel. Each of them changes or reads the map when it is open.
WRAPPERS: dict[str, tuple[int, int, dict[bytes, bytes], Callable[[str], Any], list[Callable[[Any], Any]]]] = {
    "array": (4, 4, {u32(1): u32(1)}, maps_mod.BpfArrayMap, [
        lambda m: m.set(2, 1), lambda m: m.delete(1), lambda m: m.verify(), lambda m: m.refresh(),
        lambda m: m.map_id()]),
    "zone_ports": (8, 4, {u32(2, 80): u32(1)}, maps_mod.BpfZonePortMap, [
        lambda m: m.set(3, 443), lambda m: m.delete(2, 80), lambda m: m.verify()]),
    "endpoint_scopes": (24, 4, {SCOPE_KEY: u32(1)}, maps_mod.BpfEndpointScopeMap, [
        lambda m: m.set(bytes(24), 1), lambda m: m.delete(SCOPE_KEY), lambda m: m.verify()]),
    "runtime_config": (4, RUNTIME.size, {u32(0): RUNTIME.pack(1, 2, 3, 4, 5, 6, 7, 8, 0x1a, 0)},
                       maps_mod.BpfRuntimeConfigMap, [
        lambda m: m.get(), lambda m: m.get_cfg_flags(), lambda m: m.set((0,) * 8, 0x2)]),
    "syncookie_runtime": (4, 24, {u32(0): struct.pack("=IIIIQ", 1, 2, 3, 4, 5)},
                          maps_mod.BpfSyncookieRuntimeMap, [
        lambda m: m.get(), lambda m: m.set(False, 6, 7, 8, 9)]),
    "global_rate": (4, 40, {u32(0): struct.pack("=IIQQQQ", 0, 7, 0, 0, 0, 0)}, maps_mod.BpfGlobalRlMap, [
        lambda m: m.get(), lambda m: m.set(9)]),
    "lpm": (8, 4, {u32(24) + socket.inet_aton("192.0.2.0"): u32(1)},
            lambda path: maps_mod.BpfLpmMap(path, socket.AF_INET), [
        lambda m: m.set("198.51.100.0/24", 1), lambda m: m.delete("192.0.2.0/24"), lambda m: m.verify()]),
    "acl": (20, cfg.ACL_VAL_SIZE, {V6_KEY: struct.pack("=IH", 1, 22).ljust(cfg.ACL_VAL_SIZE, b"\0")},
            lambda path: maps_mod.BpfAclMap(path, socket.AF_INET6), [
        lambda m: m.set("2001:db8:1::/64", [80]), lambda m: m.delete("2001:db8::/64"), lambda m: m.verify()]),
    "syn_rate_ports": (4, 8, {u32(80): u32(100, 0)}, maps_mod.BpfSynRatePortsMap, [
        lambda m: m.set(81, 5), lambda m: m.delete(80), lambda m: m.verify()]),
    "rate_outer": (4, 4, {u32(8): u32(7)}, lambda path: maps_mod.BpfRateOuterMap(path, 4, 8, 16, "s4_"), [
        lambda m: m.set(9, 16), lambda m: m.delete(8), lambda m: m.verify()]),
    "port_policy": (4, 32, {u32(80): u32(1, 2, 3, 32, 128, 0, 0, 0)}, maps_mod.BpfPortPolicyMap, [
        lambda m: m.set_fields(81, (4, 5, 6, 24, 64, 0, 0, 0)), lambda m: m.delete(80), lambda m: m.verify()]),
    "sit4_endpoints": (4, 4, {socket.inet_aton("192.0.2.1"): u32(1)}, maps_mod.BpfSit4EndpointsMap, [
        lambda m: m.set("192.0.2.2"), lambda m: m.delete("192.0.2.1"), lambda m: m.verify()]),
}


@pytest.mark.parametrize("reused_by", ["nothing", "another_map", "its_own_map_reopened"])
@pytest.mark.parametrize("name", WRAPPERS)
def test_a_closed_wrapper_fails_whatever_its_descriptor_number_names_now(kernel, name, reused_by):
    key_size, value_size, entries, open_map, operations = WRAPPERS[name]
    path = kernel.pin(name, key_size, value_size, entries)
    victim_path = kernel.pin("victim", key_size, value_size, entries)
    wrapper = open_map(path)
    number = wrapper.fd
    wrapper.close()
    assert wrapper.fd == -1

    holder = -1
    if reused_by != "nothing":
        holder = kernel.obj_get(victim_path if reused_by == "another_map" else path)
        assert holder == number, "the freed number was not handed out again"
    kernel.requests.clear()
    try:
        for operation in operations:
            try:
                result = operation(wrapper)
            except OSError as exc:
                assert exc.errno == errno.EBADF
            else:
                assert result in (False, None)
    finally:
        if holder >= 0:
            os.close(holder)
    assert kernel.requests == []
    assert kernel.by_path[path].store == entries
    assert kernel.by_path[victim_path].store == entries


def test_the_composite_wrappers_close_every_map_they_hold(kernel):
    v4 = kernel.pin("trusted4", 8, 4)
    v6 = kernel.pin("trusted6", 20, 4)
    trusted = maps_mod.BpfTrustedMaps(v4, v6)
    trusted.close()
    kernel.requests.clear()
    assert trusted.set("192.0.2.1/32", 1) is False
    assert trusted.set("2001:db8::1/128", 1) is False
    assert kernel.requests == []


def test_closing_twice_closes_the_descriptor_once(kernel):
    path = kernel.pin("runtime_config", 4, RUNTIME.size, {u32(0): bytes(RUNTIME.size)})
    wrapper = maps_mod.BpfRuntimeConfigMap(path)
    wrapper.close()
    # Whoever opens next gets the number; a second close must leave it alone.
    holder = kernel.obj_get(path)
    try:
        wrapper.close()
        os.fstat(holder)
    finally:
        os.close(holder)


def test_an_open_wrapper_still_reaches_its_map(kernel):
    path = kernel.pin("runtime_config", 4, RUNTIME.size, {u32(0): RUNTIME.pack(1, 2, 3, 4, 5, 6, 7, 8, 0x1a, 0)})
    wrapper = maps_mod.BpfRuntimeConfigMap(path)
    try:
        assert wrapper.get() == (1, 2, 3, 4, 5, 6, 7, 8) and wrapper.get_cfg_flags() == 0x1a
        assert wrapper.set((8, 7, 6, 5, 4, 3, 2, 1), 0x2)
        assert kernel.by_path[path].store[u32(0)] == RUNTIME.pack(8, 7, 6, 5, 4, 3, 2, 1, 0x2, 0)
    finally:
        wrapper.close()
