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


def test_tcp_scope_publication_invalidates_before_set_delete_and_drift(tmp_path, monkeypatch):
    kernel = install(monkeypatch, tmp_path)
    epoch = kernel.pin("tcp_scope_epoch", 4, 8, {u32(0): bytes(8)})
    path = kernel.pin("endpoint_scopes", 24, 4)
    table = maps.BpfEndpointScopeMap(path, epoch_path=epoch)

    def generation():
        return kernel.by_path[epoch].store[u32(0)]

    def check_before_write(resource, operation):
        if resource.name == "endpoint_scopes" and operation in (maps.BPF_MAP_UPDATE_ELEM, maps.BPF_MAP_DELETE_ELEM):
            assert generation() == bytes(8)

    kernel.before_request = check_before_write
    try:
        table.publish_tcp_epoch()
        first = generation()
        assert first != bytes(8)
        table.publish_tcp_epoch()
        assert table.set(scope_key(443), 1, dry_run=True)
        assert generation() == first
        assert table.set(scope_key(443), 1)
        assert generation() == bytes(8)
        table.publish_tcp_epoch()
        second = generation()
        assert second not in (bytes(8), first)
        assert table.delete(scope_key(443))
        assert generation() == bytes(8)
        table.publish_tcp_epoch()
        assert generation() != bytes(8)
        kernel.by_path[path].store[scope_key(22)] = u32(1)
        assert table.verify() == 1
        assert generation() == bytes(8)
    finally:
        table.close()


def test_port_hints_reset_only_on_new_generation(tmp_path, monkeypatch):
    kernel = install(monkeypatch, tmp_path)
    epoch = kernel.pin("tcp_scope_epoch", 4, 8, {u32(0): bytes(8)})
    path = kernel.pin("endpoint_scopes", 24, 4)
    old = bytes([1]) * 65536
    hints = kernel.pin("tcp_fast_ports", 4, 65536, {u32(0): old})
    kernel.by_path[hints].max_entries = 1
    store = kernel.by_path[hints].store
    table = maps.BpfEndpointScopeMap(path, epoch_path=epoch, port_hints_path=hints)
    try:
        table.publish_tcp_epoch()
        assert store[u32(0)] == bytes(65536)
        store[u32(0)] = old
        table.publish_tcp_epoch()
        assert table.set(scope_key(443), 1, dry_run=True)
        assert store[u32(0)] == old
        assert table.set(scope_key(443), 1) and table.set(scope_key(8443), 1)
        assert store[u32(0)] == old
        table.publish_tcp_epoch()
        assert store[u32(0)] == bytes(65536)
        updates = [cmd for name, cmd in kernel.requests
                   if name == "tcp_fast_ports" and cmd == maps.BPF_MAP_UPDATE_ELEM]
        assert len(updates) == 2
    finally:
        table.close()


def test_epoch_invalidation_failure_stops_scope_change(tmp_path, monkeypatch):
    kernel = install(monkeypatch, tmp_path)
    epoch = kernel.pin("tcp_scope_epoch", 4, 8, {u32(0): u32(9, 0)})
    path = kernel.pin("endpoint_scopes", 24, 4, {scope_key(22): u32(1)})
    table = maps.BpfEndpointScopeMap(path, epoch_path=epoch)

    def fail_epoch(resource, operation):
        if resource.name == "tcp_scope_epoch" and operation == maps.BPF_MAP_UPDATE_ELEM:
            raise OSError(errno.EPERM, "read only")

    kernel.before_request = fail_epoch
    try:
        with pytest.raises(OSError, match="invalidate"):
            table.set(scope_key(22), 0)
        with pytest.raises(OSError, match="invalidate"):
            table.delete(scope_key(22))
        assert kernel.by_path[path].store == {scope_key(22): u32(1)}
    finally:
        table.close()


def test_drift_remains_visible_until_epoch_can_be_invalidated(tmp_path, monkeypatch):
    kernel = install(monkeypatch, tmp_path)
    epoch = kernel.pin("tcp_scope_epoch", 4, 8, {u32(0): u32(9, 0)})
    path = kernel.pin("endpoint_scopes", 24, 4, {scope_key(22): u32(1)})
    table = maps.BpfEndpointScopeMap(path, epoch_path=epoch)
    try:
        kernel.by_path[path].store[scope_key(22)] = u32(0)
        with monkeypatch.context() as patch:
            patch.setattr(table._epoch, "set", lambda *_: False)
            with pytest.raises(OSError, match="invalidate"):
                table.verify()
        assert table.verify() == 1
        assert kernel.by_path[epoch].store[u32(0)] == bytes(8)
        assert table.verify() == 0
    finally:
        table.close()
