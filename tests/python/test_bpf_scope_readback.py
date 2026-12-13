"""Scope hash traversal must confirm a complete snapshot, including explicit denies."""
import ctypes
import errno
import struct

import pytest

from auto_xdp.bpf import maps
from test_bpf_closed_maps import install, u32


def scope_key(port):
    return struct.pack("=IHBB16s", 0, port, 6, 2, bytes(16))


@pytest.fixture
def scopes(tmp_path, monkeypatch):
    kernel = install(monkeypatch, tmp_path)
    table = maps.BpfEndpointScopeMap(kernel.pin("scopes", 24, 4, {scope_key(22): u32(1)}))
    try:
        yield table
    finally:
        table.close()


def test_scope_pages_include_last_enoent_and_detect_drift(scopes, monkeypatch):
    calls = []

    def batch(cmd, attr):
        assert cmd == maps.BPF_MAP_LOOKUP_BATCH
        cursor, out, keys, values, count = struct.unpack_from("=QQQQI", attr)
        assert count >= 2
        calls.append(ctypes.string_at(cursor, 4) if cursor else None)
        for i in range(2):
            ctypes.memmove(keys + i * 24, scope_key(len(calls) * 100 + i), 24)
            ctypes.memmove(values + i * 4, u32(i), 4)
        struct.pack_into("=I", attr, 32, 2)
        ctypes.memmove(out, u32(37), 4)
        if cursor:
            raise OSError(errno.ENOENT, "last two entries")

    monkeypatch.setattr(maps, "bpf", batch)
    assert scopes.verify() == 5
    assert calls == [None, u32(37)]
    assert scopes.active() == {scope_key(p): p % 2 for p in (100, 101, 200, 201)}


@pytest.mark.parametrize("failure", [errno.EINVAL, errno.ENOSPC, errno.EOPNOTSUPP, errno.ENOSYS])
def test_unsupported_batch_or_large_bucket_restarts_traversal(scopes, monkeypatch, failure):
    individual = maps.bpf

    def lookup(cmd, attr):
        if cmd == maps.BPF_MAP_LOOKUP_BATCH:
            raise OSError(failure, "cannot use batch")
        return individual(cmd, attr)

    monkeypatch.setattr(maps, "bpf", lookup)
    assert scopes.verify() == 0 and scopes.active() == {scope_key(22): 1}


@pytest.mark.parametrize("problem", ["failed_read", "empty", "invalid_count", "stuck"])
def test_bad_scope_page_keeps_the_previous_cache(scopes, monkeypatch, problem):
    def batch(cmd, attr):
        assert cmd == maps.BPF_MAP_LOOKUP_BATCH
        cursor, out, keys, values, capacity = struct.unpack_from("=QQQQI", attr)
        if cursor and problem == "failed_read":
            raise OSError(errno.EIO, "unreadable second page")
        ctypes.memmove(out, u32(1), 4)
        ctypes.memmove(keys, scope_key(80), 24)
        ctypes.memmove(values, u32(1), 4)
        struct.pack_into("=I", attr, 32, {"empty": 0, "invalid_count": capacity + 1}.get(problem, 1))

    monkeypatch.setattr(maps, "bpf", batch)
    with pytest.raises(OSError) as error:
        scopes.verify()
    assert error.value.errno == errno.EIO
    assert scopes.active() == {scope_key(22): 1}
