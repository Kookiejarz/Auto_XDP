"""BPF syscall buffers must die with their last reference.

A buffer whose address was taken with ctypes.cast() references itself and
is then only reclaimed by the cyclic collector, which is triggered by object
counts rather than bytes: 256 KiB map dumps pile up into hundreds of MiB.
"""
from __future__ import annotations

import ast
import ctypes
import errno
import gc
import os
import re
import socket
import struct
import tokenize
import weakref
from pathlib import Path
from types import SimpleNamespace

import pytest

import support
from auto_xdp import config as cfg
from auto_xdp.admin import ports as ports_mod
from auto_xdp.bpf import maps as maps_mod
from auto_xdp.bpf import syscall as sc
from tests.contracts import check_source_syntax


pytestmark = pytest.mark.component

# Only a name: the tests fake bpf(2), so nothing is opened.
PIN = "/sys/fs/bpf/axdp-test/some_map"


def u32(*values: int) -> bytes:
    return struct.pack(f"={len(values)}I", *values)


@pytest.fixture
def buffers(monkeypatch):
    """Weak references to every buffer the code under test allocates, with the
    cyclic collector off so that only reference counts can release them."""
    refs: list[weakref.ref] = []
    create = ctypes.create_string_buffer

    def tracked(init, size=None):
        buf = create(init, size)
        refs.append(weakref.ref(buf))
        return buf

    monkeypatch.setattr(ctypes, "create_string_buffer", tracked)
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        yield refs
    finally:
        if was_enabled:
            gc.enable()


def alive(refs: list[weakref.ref]) -> list[int]:
    """Sizes of the tracked buffers that are still allocated."""
    return [len(buf) for buf in (ref() for ref in refs) if buf is not None]


class FakeKernel:
    """Enough of bpf(2) to drive each map helper through its read and write
    paths. It dereferences the addresses packed into attr, so a wrong pointer
    shows up as wrong data, and it keeps only bytes, never the buffers."""

    max_entries = 16

    def __init__(self) -> None:
        self.batch = True
        self.keys: list[bytes] = []
        self.value = b""
        self.updates: list[tuple[bytes, bytes]] = []
        self.deletes: list[bytes] = []

    def load(self, keys: list[bytes], value: bytes) -> None:
        self.keys, self.value = keys, value

    def open(self, *_args, **_kwargs) -> int:
        # A real descriptor, because the helpers close what they open.
        return os.open(os.devnull, os.O_RDONLY)

    def _key(self, pointer: int) -> bytes:
        return ctypes.string_at(pointer, len(self.keys[0]))

    def bpf(self, cmd, attr) -> int:
        if cmd == sc.BPF_MAP_LOOKUP_BATCH:
            if not self.batch:
                raise OSError(errno.EINVAL, "batch lookup unsupported")
            _in, _out, keys_ptr, values_ptr, count = struct.unpack_from("=QQQQI", attr)
            page = self.keys[:count]
            for index, key in enumerate(page):
                ctypes.memmove(keys_ptr + index * len(key), key, len(key))
                ctypes.memmove(values_ptr + index * len(self.value), self.value, len(self.value))
            struct.pack_into("=I", attr, 32, len(page))
            raise OSError(errno.ENOENT, "end of map")
        if cmd == sc.BPF_MAP_GET_NEXT_KEY:
            _fd, current_ptr, next_ptr = struct.unpack_from("=I4xQQ", attr)
            index = self.keys.index(self._key(current_ptr)) + 1 if current_ptr else 0
            if index >= len(self.keys):
                raise OSError(errno.ENOENT, "last key")
            ctypes.memmove(next_ptr, self.keys[index], len(self.keys[index]))
            return 0
        if cmd == sc.BPF_MAP_LOOKUP_ELEM:
            _fd, key_ptr, value_ptr = struct.unpack_from("=I4xQQ", attr)
            if self._key(key_ptr) not in self.keys:
                raise OSError(errno.ENOENT, "no such entry")
            ctypes.memmove(value_ptr, self.value, len(self.value))
            return 0
        if cmd == sc.BPF_MAP_UPDATE_ELEM:
            _fd, key_ptr, value_ptr = struct.unpack_from("=I4xQQ", attr)
            self.updates.append((self._key(key_ptr), ctypes.string_at(value_ptr, len(self.value))))
            return 0
        if cmd == sc.BPF_MAP_DELETE_ELEM:
            _fd, key_ptr = struct.unpack_from("=I4xQ", attr)
            self.deletes.append(self._key(key_ptr))
            return 0
        raise AssertionError(f"unexpected bpf command {cmd}")


@pytest.fixture
def kernel(monkeypatch):
    fake = FakeKernel()
    monkeypatch.setattr(maps_mod, "bpf", fake.bpf)
    monkeypatch.setattr(maps_mod, "obj_get", fake.open)
    monkeypatch.setattr(maps_mod, "map_max_entries", lambda fd: fake.max_entries)
    monkeypatch.setattr(maps_mod, "map_value_size", lambda fd: len(fake.value))
    monkeypatch.setattr(maps_mod, "map_get_fd_by_id", fake.open)
    monkeypatch.setattr(maps_mod, "map_create", fake.open)
    return fake


def array_map(kernel, tmp_path):
    kernel.load([u32(1), u32(2)], u32(1))
    ports = maps_mod.BpfArrayMap(PIN)
    assert ports.active_ports() == {1, 2}
    assert ports.verify() == 0
    assert ports.set(3, 1) and kernel.updates[-1] == (u32(3), u32(1))
    assert ports.delete(3) and kernel.updates[-1] == (u32(3), u32(0))
    ports.close()


def zone_port_map(kernel, tmp_path):
    kernel.load([u32(2, 80), u32(3, 443)], u32(1))
    zones = maps_mod.BpfZonePortMap(PIN)
    assert zones.entries() == {(2, 80), (3, 443)}
    assert zones.verify() == 0
    assert zones.set(4, 22) and kernel.updates[-1] == (u32(4, 22), u32(1))
    assert zones.delete(4, 22) and kernel.deletes[-1] == u32(4, 22)
    zones.close()


def endpoint_scope_map(kernel, tmp_path):
    present, added = bytes(range(24)), bytes(range(24, 48))
    kernel.load([present], u32(1))
    scopes = maps_mod.BpfEndpointScopeMap(PIN)
    assert scopes.active() == {present: 1}
    assert scopes.verify() == 0
    assert scopes.set(added, 2) and kernel.updates[-1] == (added, u32(2))
    assert scopes.delete(added) and kernel.deletes[-1] == added
    scopes.close()


def runtime_config_map(kernel, tmp_path):
    kernel.load([u32(0)], struct.pack("=QQQQQQQQII", 1, 2, 3, 4, 5, 6, 7, 8, 0x10, 0))
    runtime = maps_mod.BpfRuntimeConfigMap(PIN)
    assert runtime.get() == (1, 2, 3, 4, 5, 6, 7, 8)
    assert runtime.get_cfg_flags() == 0x10
    assert runtime.set((8, 7, 6, 5, 4, 3, 2, 1), 0x20)
    assert kernel.updates[-1] == (u32(0), struct.pack("=QQQQQQQQII", 8, 7, 6, 5, 4, 3, 2, 1, 0x20, 0))
    runtime.close()


def syncookie_runtime_map(kernel, tmp_path):
    kernel.load([u32(0)], struct.pack("=IIIIQ", 1, 2, 3, 4, 5))
    runtime = maps_mod.BpfSyncookieRuntimeMap(PIN)
    assert runtime.get() == (1, 2, 3, 4, 5)
    assert runtime.set(False, 6, 7, 8, 9)
    assert kernel.updates[-1] == (u32(0), struct.pack("=IIIIQ", 0, 6, 7, 8, 9))
    runtime.close()


def global_rate_map(kernel, tmp_path):
    kernel.load([u32(0)], struct.pack("=IIQQQQ", 0, 7, 0, 0, 0, 0))
    limiter = maps_mod.BpfGlobalRlMap(PIN)
    assert limiter.get() == 7
    assert limiter.set(9)
    assert kernel.updates[-1] == (u32(0), struct.pack("=IIQQQQ", 0, 9, 0, 0, 0, 0))
    limiter.close()


def lpm_map(kernel, tmp_path):
    def key(network: str) -> bytes:
        return u32(24) + socket.inet_aton(network)

    kernel.load([key("192.0.2.0")], u32(1))
    trusted = maps_mod.BpfLpmMap(PIN, socket.AF_INET)
    assert trusted.active_keys() == {"192.0.2.0/24"}
    assert trusted.verify() == 0
    assert trusted.set("198.51.100.0/24", 1)
    assert kernel.updates[-1] == (key("198.51.100.0"), u32(1))
    assert trusted.delete("198.51.100.0/24") and kernel.deletes[-1] == key("198.51.100.0")
    trusted.close()


def acl_map(kernel, tmp_path):
    def key(network: str) -> bytes:
        return u32(64) + socket.inet_pton(socket.AF_INET6, network)

    def value(port: int) -> bytes:
        return struct.pack("=IH", 1, port).ljust(cfg.ACL_VAL_SIZE, b"\x00")

    kernel.load([key("2001:db8::")], value(22))
    acl = maps_mod.BpfAclMap(PIN, socket.AF_INET6)
    assert acl.active_entries() == {"2001:db8::/64": frozenset({22})}
    assert acl.verify() == 0
    assert acl.set("2001:db8:1::/64", [80])
    assert kernel.updates[-1] == (key("2001:db8:1::"), value(80))
    assert acl.delete("2001:db8:1::/64") and kernel.deletes[-1] == key("2001:db8:1::")
    acl.close()


def syn_rate_ports_map(kernel, tmp_path):
    kernel.load([u32(80)], u32(100, 0))
    rates = maps_mod.BpfSynRatePortsMap(PIN)
    assert rates.active() == {80: 100}
    assert rates.verify() == 0
    assert rates.set(81, 5) and kernel.updates[-1] == (u32(81), u32(5, 0))
    assert rates.delete(81) and kernel.deletes[-1] == u32(81)
    rates.close()


def rate_outer_map(kernel, tmp_path):
    # Slot 8 holds inner map ID 7; the per-slot path only walks max_entries slots.
    kernel.load([u32(8)], u32(7))
    outer = maps_mod.BpfRateOuterMap(PIN, 4, 8, kernel.max_entries, "s4_")
    assert outer.active() == {8: kernel.max_entries}
    assert outer.verify() == 0
    assert outer.set(9, kernel.max_entries) and kernel.updates[-1][0] == u32(9)
    assert outer.delete(8) and kernel.deletes[-1] == u32(8)
    outer.close()


def port_policy_map(kernel, tmp_path):
    kernel.load([u32(80)], u32(1, 2, 3, 32, 128, 0, 0, 0))
    policies = maps_mod.BpfPortPolicyMap(PIN)
    assert policies.active_structs() == {80: (1, 2, 3, 32, 128, 0, 0, 0)}
    assert policies.verify() == 0
    assert policies.set_fields(81, (4, 5, 6, 24, 64, 0, 0, 0))
    assert kernel.updates[-1] == (u32(81), u32(4, 5, 6, 24, 64, 0, 0, 0))
    assert policies.delete(81) and kernel.deletes[-1] == u32(81)
    policies.close()


def sit4_endpoints_map(kernel, tmp_path):
    kernel.load([socket.inet_aton("192.0.2.1")], u32(1))
    endpoints = maps_mod.BpfSit4EndpointsMap(PIN)
    assert endpoints.active_keys() == {"192.0.2.1"}
    assert endpoints.verify() == 0
    assert endpoints.set("192.0.2.2")
    assert kernel.updates[-1] == (socket.inet_aton("192.0.2.2"), u32(1))
    assert endpoints.delete("192.0.2.2") and kernel.deletes[-1] == socket.inet_aton("192.0.2.2")
    endpoints.close()


def admin_port_reader(kernel, tmp_path):
    kernel.load([u32(1), u32(2)], u32(1))
    for name in ("tcp_whitelist", "udp_whitelist"):
        (tmp_path / name).touch()
    assert ports_mod.read_xdp_ports(str(tmp_path)) == ([1, 2], [1, 2])


BATCH_READERS = (array_map, rate_outer_map, admin_port_reader)
SCENARIOS = [
    *((scenario, True) for scenario in (
        array_map, zone_port_map, endpoint_scope_map, runtime_config_map,
        syncookie_runtime_map, global_rate_map, lpm_map, acl_map,
        syn_rate_ports_map, rate_outer_map, port_policy_map, sit4_endpoints_map,
        admin_port_reader,
    )),
    # Kernels without BPF_MAP_LOOKUP_BATCH take a separate per-key path.
    *((scenario, False) for scenario in BATCH_READERS),
]


@pytest.mark.parametrize(
    ("scenario", "batch"), SCENARIOS,
    ids=[f"{scenario.__name__}-{'batch' if batch else 'single'}" for scenario, batch in SCENARIOS],
)
def test_map_helpers_release_buffers_by_refcount(scenario, batch, buffers, kernel, tmp_path):
    kernel.batch = batch
    scenario(kernel, tmp_path)
    assert buffers, "scenario allocated no tracked buffer"
    assert alive(buffers) == []


def test_syscall_helpers_release_buffers_by_refcount(buffers, monkeypatch):
    paths = []

    def syscall(_nr, cmd, attr_ptr, size):
        attr = ctypes.string_at(attr_ptr.value, size.value)
        if cmd.value == sc.BPF_OBJ_GET:
            paths.append(ctypes.string_at(struct.unpack_from("=Q", attr)[0]))
        elif cmd.value == sc.BPF_OBJ_GET_INFO_BY_FD:
            _fd, info_len, info_ptr = struct.unpack_from("=IIQ", attr)
            ctypes.memmove(info_ptr, u32(*range(100, 100 + info_len // 4)), info_len)
        return 5

    monkeypatch.setattr(sc, "_libc", SimpleNamespace(syscall=syscall))
    assert sc.obj_get(PIN) == 5
    assert paths == [PIN.encode()]
    assert (sc.map_id(5), sc.map_value_size(5), sc.map_max_entries(5)) == (101, 103, 104)
    assert sc.map_create(sc.BPF_MAP_TYPE_LRU_HASH, 4, 16, 64, name=b"probe") == 5
    assert sc.map_get_fd_by_id(101) == 5
    assert buffers
    assert alive(buffers) == []


def test_bootstrap_helper_releases_its_path_buffer(buffers, monkeypatch):
    helpers = support.load_module("auto_xdp_bpf_helpers_lifetime", "auto_xdp_bpf_helpers.py")
    paths = []

    def syscall(_nr, _cmd, attr, _size):
        paths.append(ctypes.string_at(struct.unpack_from("=Q", attr)[0]))
        return 6

    monkeypatch.setattr(helpers, "libc", SimpleNamespace(syscall=syscall))
    assert helpers.obj_get(PIN) == 6
    assert paths == [PIN.encode()]
    assert buffers
    assert alive(buffers) == []


def test_tracking_reports_a_buffer_held_only_by_a_cycle(buffers):
    # Guards the tests above against passing vacuously on some interpreter.
    buf = ctypes.create_string_buffer(8)
    buf.itself = buf
    del buf
    assert alive(buffers) == [8]
    buffers[0]().__dict__.clear()
    assert alive(buffers) == []


def test_bpf_passes_the_address_of_every_accepted_attr_type(monkeypatch):
    seen = []

    def syscall(_nr, _cmd, attr_ptr, size):
        seen.append(ctypes.string_at(attr_ptr.value, size.value))
        return 0

    monkeypatch.setattr(sc, "_libc", SimpleNamespace(syscall=syscall))
    payload = bytes(range(1, 17))
    for attr in (
        ctypes.create_string_buffer(payload, len(payload)),
        bytearray(payload),
        memoryview(bytearray(payload)),
    ):
        assert sc.bpf(sc.BPF_MAP_LOOKUP_ELEM, attr) == 0
    assert seen == [payload] * 3

    # The kernel writes results into attr; an immutable object must not get there.
    with pytest.raises(TypeError):
        sc.bpf(sc.BPF_MAP_LOOKUP_ELEM, payload)
    assert len(seen) == 3


def ctypes_cast_uses(source: str) -> list[int]:
    """Lines where a module reaches ctypes.cast, however ctypes was imported."""
    tree = ast.parse(source)
    modules = {"ctypes"} | {
        alias.asname
        for node in ast.walk(tree) if isinstance(node, ast.Import)
        for alias in node.names if alias.name == "ctypes" and alias.asname
    }
    lines = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            found = node.module == "ctypes" and any(alias.name in ("cast", "*") for alias in node.names)
        else:
            found = (
                isinstance(node, ast.Attribute) and node.attr == "cast"
                and isinstance(node.value, ast.Name) and node.value.id in modules
            )
        if found:
            lines.append(node.lineno)
    return sorted(lines)


def test_source_guard_recognises_each_import_spelling():
    assert ctypes_cast_uses("import ctypes\nptr = ctypes.cast(buf, ctypes.c_void_p).value\n") == [2]
    assert ctypes_cast_uses("import ctypes as ct\nptr = ct.cast(buf, ct.c_void_p)\n") == [2]
    assert ctypes_cast_uses("from ctypes import addressof, cast\n") == [1]
    assert ctypes_cast_uses("from ctypes import *\n") == [1]
    assert ctypes_cast_uses(
        "import ctypes\nfrom typing import cast\ncast(int, ctypes.addressof(buf))\n"
    ) == []


def embedded_ctypes_cast_uses(text: str) -> list[int]:
    """The same check for Python embedded in shell or YAML, which ast cannot parse."""
    names = {"ctypes", *re.findall(r"\bimport\s+ctypes\s+as\s+(\w+)", text)}
    pattern = re.compile(
        r"\b(?:%s)\s*\.\s*cast\b|\bfrom\s+ctypes\s+import\b.*(?:\bcast\b|\*)" % "|".join(sorted(names))
    )
    return [number for number, line in enumerate(text.splitlines(), 1) if pattern.search(line)]


def test_embedded_source_guard_recognises_each_import_spelling():
    assert embedded_ctypes_cast_uses(
        "python3 - <<'PY'\nimport ctypes\nptr = ctypes.cast(buf, ctypes.c_void_p)\nPY\n"
    ) == [3]
    assert embedded_ctypes_cast_uses("python3 -c 'import ctypes as ct; ct.cast(buf, ct.c_void_p)'\n") == [1]
    assert embedded_ctypes_cast_uses("from ctypes import addressof, cast\n") == [1]
    assert embedded_ctypes_cast_uses("from ctypes import *\n") == [1]
    assert embedded_ctypes_cast_uses(
        "import ctypes\nfrom typing import cast\ncast(int, ctypes.addressof(buf))\nbroadcast(ctypes)\n"
    ) == []


SCRIPT_SUFFIXES = (".sh", ".yml", ".yaml")
SCRIPT_TREES = ("lib", "runtime", "handlers", "tests", ".github/workflows")


def script_sources() -> list[Path]:
    """Project-owned files that can carry embedded Python."""
    root = check_source_syntax.ROOT
    found = {root / "axdp", *root.glob("*.sh")}
    for tree in SCRIPT_TREES:
        found.update(path for path in (root / tree).rglob("*") if path.suffix in SCRIPT_SUFFIXES)
    return sorted(path for path in found if path.is_file())


def relative(paths: list[Path]) -> list[str]:
    return [path.relative_to(check_source_syntax.ROOT).as_posix() for path in paths]


def test_no_maintained_source_uses_ctypes_cast():
    python_sources = check_source_syntax.maintained_sources((".py",))
    scripts = script_sources()
    # An empty or misrooted scan would pass without having looked at anything.
    assert {
        "auto_xdp/bpf/syscall.py", "auto_xdp/bpf/maps.py", "auto_xdp/admin/ports.py",
        "auto_xdp_bpf_helpers.py", "pkt_relay.py", "xdp_port_sync.py",
    } <= set(relative(python_sources))
    assert {
        "axdp", "setup_xdp.sh", "runtime/auto_xdp_runtime_common.sh", "lib/setup/install.sh",
        "tests/bash/test_integration.sh",
    } <= set(relative(scripts))

    offenders = []
    for path, name in zip(python_sources, relative(python_sources)):
        with tokenize.open(path) as source:
            offenders += [f"{name}:{line}" for line in ctypes_cast_uses(source.read())]
    for path, name in zip(scripts, relative(scripts)):
        text = path.read_text(encoding="utf-8")
        offenders += [f"{name}:{line}" for line in embedded_ctypes_cast_uses(text)]
    assert offenders == [], (
        "ctypes.cast() makes its source object reference itself; "
        "use ctypes.addressof() to take a buffer address"
    )
