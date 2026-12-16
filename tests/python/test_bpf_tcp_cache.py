"""TCP cache resizing and read-only sampling of fixed-size per-CPU pages."""
from contextlib import closing
import ctypes
import errno
import os
import struct
from types import SimpleNamespace

import pytest

from auto_xdp.bpf import maps, syscall as sc

pytestmark = pytest.mark.component


@pytest.fixture
def kernel(monkeypatch, tmp_path):
    # Real descriptors make leaked references visible. Outer lookup returns
    # a map ID, whereas replacement takes a descriptor.
    state = SimpleNamespace(active={}, created=[], writes=[], samples=[], fail=None,
                            possible=tmp_path / "possible",
                            outer=(12, 4, 4, 16), inner=(6, 4, 56, 256))
    state.possible.write_bytes(b"0-1,5\n")
    monkeypatch.setattr(maps.BpfTcpCacheMap, "_POSSIBLE_CPUS", state.possible)
    ids = {}

    def descriptor(map_id):
        fd = os.open(os.devnull, os.O_RDONLY)
        ids[fd] = map_id
        return fd

    def request(cmd, attr):
        if cmd == state.fail:
            raise OSError(errno.ENOMEM, "injected failure")
        if cmd == sc.BPF_MAP_CREATE:
            kind, key, value, slots, flags, template = struct.unpack_from("=6I", attr)
            assert (kind, key, value, slots, flags, template) == (6, 4, 56, 256, 0, 0)
            state.created.append(slots)
            return descriptor(len(state.created))
        if cmd == sc.BPF_MAP_GET_FD_BY_ID:
            map_id, = struct.unpack_from("=I", attr)
            assert map_id in state.active.values()
            return descriptor(map_id)
        fd, = struct.unpack_from("=i", attr)
        os.fstat(fd)
        if cmd == sc.BPF_OBJ_GET_INFO_BY_FD:
            _, size, ptr = struct.unpack_from("=IIQ", attr)
            kind, key, value, slots = state.inner if ids[fd] else state.outer
            info = struct.pack("=5I", kind, 123, key, value, slots)
            assert size >= len(info)
            ctypes.memmove(ptr, info, len(info))
            return 0
        _, key, ptr, flags = struct.unpack_from("=i4xQQQ", attr)
        page, = struct.unpack("=I", ctypes.string_at(key, 4))
        if ids[fd]:
            assert cmd == sc.BPF_MAP_LOOKUP_ELEM and page < 256 and flags == 0
            if state.fail == "sample":
                raise OSError(errno.EIO, "sample failed")
            index = (ids[fd] - 1) * 256 + page
            state.samples.append(index)
            values = b"".join(struct.pack("=52xI", (cpu << 30) | index) for cpu in range(3))
            ctypes.memmove(ptr, values, len(values))
            return 0
        assert fd == state.fd and 0 <= page < 16 and flags == 0
        if (cmd, page) == state.fail:
            raise OSError(errno.ENOMEM, "interrupted resize")
        if cmd == sc.BPF_MAP_LOOKUP_ELEM:
            if page not in state.active:
                raise OSError(errno.ENOENT, "empty slot")
            ctypes.memmove(ptr, struct.pack("=I", state.active[page]), 4)
        elif cmd == sc.BPF_MAP_UPDATE_ELEM:
            inner_fd, = struct.unpack("=I", ctypes.string_at(ptr, 4))
            os.fstat(inner_fd)
            state.active[page] = ids[inner_fd]
            state.writes.append((page, ids[inner_fd]))
        else:
            assert cmd == sc.BPF_MAP_DELETE_ELEM and ptr == 0
            del state.active[page]
            state.writes.append((page, 0))
        return 0

    state.fd = descriptor(0)
    monkeypatch.setattr(maps, "obj_get", lambda path: state.fd)
    monkeypatch.setattr(sc, "bpf", request)
    monkeypatch.setattr(maps, "bpf", request)
    yield state
    for fd in ids:
        with pytest.raises(OSError) as error:
            os.fstat(fd)
        assert error.value.errno == errno.EBADF


def test_page_reuse_idempotence_dry_run_and_disable(kernel):
    with closing(maps.BpfTcpCacheMap("tcp_fast")) as cache:
        assert cache.capacity() == 0
        assert cache.resize(0)
        assert cache.resize(4096, dry_run=True)
        assert kernel.created == []
        sizes = [256, 512, 1024, 2048, 4096, 256]
        for n in sizes:
            assert cache.resize(n) and cache.capacity() == n
            assert cache.resize(n)
        assert cache.resize(0, dry_run=True) and cache.capacity() == 256
        assert cache.resize(0) and cache.capacity() == 0
        assert kernel.created == [256] * 16
        assert kernel.writes == ([(p, p + 1) for p in range(16)]
                                 + [(p, 0) for p in reversed(range(16))])


@pytest.mark.parametrize("op", [sc.BPF_MAP_CREATE, sc.BPF_MAP_UPDATE_ELEM, sc.BPF_MAP_DELETE_ELEM,
                                sc.BPF_MAP_GET_FD_BY_ID, sc.BPF_MAP_LOOKUP_ELEM])
def test_failed_resizing_does_not_remove_live_cache(kernel, op):
    with closing(maps.BpfTcpCacheMap("tcp_fast")) as cache:
        assert cache.resize(256)
        kernel.fail = op
        assert not cache.resize(0 if op == sc.BPF_MAP_DELETE_ELEM else 4096)
        assert "injected failure" in cache.last_error
        assert kernel.writes == [(0, 1)]
        kernel.fail = None
        assert cache.capacity() == 256
        assert cache.resize(4096) and not cache.last_error


def test_interrupted_growth_and_shrink_keep_low_pages_and_resume(kernel):
    with closing(maps.BpfTcpCacheMap("tcp_fast")) as cache:
        assert cache.resize(512)
        low = dict(kernel.active)
        kernel.fail = (sc.BPF_MAP_UPDATE_ELEM, 3)
        assert not cache.resize(2048)
        assert cache.capacity() == 768
        partial = dict(kernel.active)
        kernel.fail = None
        assert cache.resize(2048) and cache.capacity() == 2048
        assert partial.items() <= kernel.active.items()
        kernel.fail = (sc.BPF_MAP_DELETE_ELEM, 4)
        assert not cache.resize(512)
        assert cache.capacity() == 1280
        kernel.fail = None
        assert cache.resize(512) and kernel.active == low


def test_missing_pages_are_repaired_and_sparse_cache_can_be_disabled(kernel):
    with closing(maps.BpfTcpCacheMap("tcp_fast")) as cache:
        assert cache.resize(4096)
        del kernel.active[0], kernel.active[3]
        assert cache.capacity() == -1
        kernel.writes.clear()
        assert cache.resize(4096) and cache.capacity() == 4096
        assert kernel.writes == [(0, 17), (3, 18)]
        del kernel.active[0]
        assert cache.resize(0) and cache.capacity() == 0
        assert not kernel.active


def test_rejects_bad_capacities_and_closed_descriptors(kernel):
    with closing(maps.BpfTcpCacheMap("tcp_fast")) as cache:
        for bad in [False, None, -1, 128, 256.0, 257, 8192, "512"]:
            assert not cache.resize(bad) and cache.last_error
        assert not kernel.created
    with pytest.raises(OSError) as error:
        cache.capacity()
    assert error.value.errno == errno.EBADF
    assert not cache.resize(256)


@pytest.mark.parametrize("shape", [(6, 4, 56, 256), (2, 4, 4, 16), (12, 8, 4, 16), (12, 4, 4, 1)])
def test_rejects_legacy_or_wrong_pin_before_slot_access(kernel, shape):
    kernel.outer = shape
    with pytest.raises(OSError) as error:
        maps.BpfTcpCacheMap("tcp_fast")
    assert error.value.errno == errno.EINVAL


def test_invalid_inner_and_lookup_race_are_not_empty_slots(kernel, monkeypatch):
    with closing(maps.BpfTcpCacheMap("tcp_fast")) as cache:
        assert cache.resize(256)
        kernel.inner = (6, 4, 56, 512)
        with pytest.raises(OSError) as error:
            cache.capacity()
        assert error.value.errno == errno.EINVAL

        def missing(map_id):
            raise OSError(errno.ENOENT, "inner vanished")

        monkeypatch.setattr(maps, "map_get_fd_by_id", missing)
        with pytest.raises(OSError, match="inner vanished"):
            cache.capacity()


@pytest.mark.parametrize("slots", [256, 512, 1024, 2048, 4096])
def test_samples_are_stable_uniform_and_per_possible_cpu(kernel, slots):
    with closing(maps.BpfTcpCacheMap("tcp_fast")) as cache:
        assert cache.resize(slots)
        kernel.writes.clear()
        rows = cache.sample_activity(slots)
        stride = slots // 64
        assert [i // stride for i in kernel.samples] == list(range(64))
        assert {i % stride for i in kernel.samples} == set(range(stride))
        assert rows == tuple(tuple((cpu << 30) | i for i in kernel.samples) for cpu in range(3))
        assert cache.sample_activity(slots) == rows
        assert not kernel.writes


def test_sampling_requires_matching_pages_and_releases_descriptors(kernel):
    with closing(maps.BpfTcpCacheMap("tcp_fast")) as cache:
        for bad in [0, True, 256.0, 768, "auto"]:
            with pytest.raises(ValueError):
                cache.sample_activity(bad)
        with pytest.raises(OSError):
            cache.sample_activity(256)
        assert cache.resize(512)
        with pytest.raises(OSError):
            cache.sample_activity(256)
        del kernel.active[0]
        with pytest.raises(OSError):
            cache.sample_activity(512)
        assert cache.resize(512)
        kernel.fail = "sample"
        with pytest.raises(OSError, match="sample failed"):
            cache.sample_activity(512)
        kernel.inner = (6, 4, 64, 256)
        with pytest.raises(OSError, match="page ABI"):
            cache.sample_activity(512)


@pytest.mark.parametrize("mask", [None, b"", b"0-1", b"0-1,2-\n", b"0-3,3\n", b"3-2\n",
                                  b"-1\n", b"0-9999999999\n"])
def test_unknown_possible_cpus_never_issues_percpu_lookup(kernel, mask):
    with closing(maps.BpfTcpCacheMap("tcp_fast")) as cache:
        assert cache.resize(256)
        if mask is None:
            kernel.possible.unlink()
        else:
            kernel.possible.write_bytes(mask)
        with pytest.raises((OSError, ValueError)):
            cache.sample_activity(256)
        assert not kernel.samples
