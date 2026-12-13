"""Reading a port array back: every active slot, at a cost set by how many there are."""
from __future__ import annotations

from pathlib import Path
import struct

import pytest

from auto_xdp.bpf import maps as maps_mod
from test_bpf_closed_maps import install, u32


@pytest.fixture
def kernel(monkeypatch, tmp_path):
    monkeypatch.setattr(maps_mod, "map_is_mmapable_array", lambda fd: False)
    return install(monkeypatch, tmp_path)


class CountingArrayMap(maps_mod.BpfArrayMap):
    decoded = 0

    def _is_active(self, value):
        self.decoded += 1
        return super()._is_active(value)


def pinned_array(kernel, slots: int, value_format: str, values: dict[int, tuple[int, ...]]) -> str:
    """An array map as the kernel returns it: one value per slot, zero unless set."""
    size = struct.calcsize(value_format)
    path = kernel.pin("ports", 4, size, {
        u32(slot): struct.pack(value_format, *values[slot]) if slot in values else bytes(size)
        for slot in range(slots)
    })
    kernel.by_path[path].max_entries = slots
    return path


@pytest.mark.parametrize(("slots", "value_format", "values"), [
    # Both ends of the array, and both sides of wherever a run of slots may end.
    (65536, "=I", {0: (1,), 65535: (9,), **{slot: (slot,) for run in (64, 256, 1024, 4096) for slot in (run - 1, run)}}),
    # A value is active by its first field: the others alone do not make it so,
    # and a high byte of that field alone does.
    (65536, "=IIQQ", {22: (1, 2, 3, 4), 80: (0, 5, 6, 7), 8080: (1 << 31, 0, 0, 0), 65535: (1, 0, 0, 1 << 63)}),
    # An array that ends inside a run, with its last slot in use.
    (1000, "=IIQQ", {999: (7, 0, 0, 0), 768: (1, 1, 1, 1)}),
    (1, "=I", {0: (1,)}),
    (256, "=I", {}),
])
def test_every_active_slot_is_read_back(kernel, slots, value_format, values):
    wrapper = maps_mod.BpfArrayMap(pinned_array(kernel, slots, value_format, values), value_format)
    try:
        expected = {slot: value for slot, value in values.items() if value[0]}
        assert wrapper._read_kernel() == expected
        assert wrapper.verify() == 0
    finally:
        wrapper.close()


def test_the_readback_decodes_the_runs_in_use_and_not_the_whole_array(kernel):
    values = {22: (1, 0, 0, 0), 443: (1, 0, 0, 0), 51820: (1, 0, 0, 0)}
    wrapper = CountingArrayMap(pinned_array(kernel, 65536, "=IIQQ", values), "=IIQQ")
    try:
        wrapper.decoded = 0
        assert wrapper.verify() == 0
        # Decoding all 65536 slots of each array was most of an idle reconcile.
        assert len(values) <= wrapper.decoded <= 65536 // 16
    finally:
        wrapper.close()


def test_a_change_made_behind_the_cache_is_still_found(kernel):
    path = pinned_array(kernel, 65536, "=I", {22: (1,)})
    wrapper = maps_mod.BpfArrayMap(path)
    try:
        store = kernel.by_path[path].store
        store[u32(40000)] = u32(1)
        store[u32(22)] = u32(0)
        assert wrapper.verify() == 2
        assert wrapper.active_ports() == {40000}
    finally:
        wrapper.close()


@pytest.mark.parametrize("fmt,item", [("=I", (7,)), ("=IIQQ", (1, 2, 3, 4))])
def test_mapped_readback_uses_padded_slots_and_releases_mapping(kernel, monkeypatch, fmt, item):
    path = kernel.pin("ports", 4, struct.calcsize(fmt))
    kernel.by_path[path].max_entries = 65536
    monkeypatch.setattr(maps_mod, "map_is_mmapable_array", lambda fd: True)
    stride = (struct.calcsize(fmt) + 7) & ~7
    data = bytearray(65536 * stride)
    for slot in (0, 255, 256, 65535):
        struct.pack_into(fmt, data, stride * slot, *item)
    data[stride * 2 - 1] = 1  # Padding or an inactive policy's last field.
    Path(path).write_bytes(data)
    wrapper = maps_mod.BpfArrayMap(path, fmt)
    mapping = wrapper._mapping
    try:
        assert mapping is not None and wrapper.active_ports() == {0, 255, 256, 65535}
        assert wrapper.value(65535) == item
        with pytest.raises(TypeError):
            mapping[0] = 0
        with open(path, "r+b") as stream:
            stream.seek(256 * stride)
            stream.write(bytes(stride))
        assert wrapper.verify() == 1
        assert wrapper.active_ports() == {0, 255, 65535}
        assert not kernel.requests
    finally:
        wrapper.close()
    assert mapping.closed
    wrapper.close()


def test_mapping_denied_falls_back_to_batch(kernel, monkeypatch):
    path = pinned_array(kernel, 65536, "=I", {22: (1,)})
    monkeypatch.setattr(maps_mod, "map_is_mmapable_array", lambda fd: True)
    def unavailable(*args, **kwargs):
        raise PermissionError("mapping denied")
    monkeypatch.setattr(maps_mod.mmap, "mmap", unavailable)
    wrapper = maps_mod.BpfArrayMap(path)
    try:
        assert wrapper.active_ports() == {22} and wrapper._mapping is None
        assert kernel.requests == [("ports", maps_mod.BPF_MAP_LOOKUP_BATCH)]
    finally:
        wrapper.close()
