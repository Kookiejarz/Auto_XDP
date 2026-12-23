from __future__ import annotations

import ctypes
import errno
import ipaddress
import logging
import mmap
import os
import secrets
import socket
import struct
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from auto_xdp import config as cfg
from auto_xdp.bpf.syscall import (
    BPF_F_LOCK,
    BPF_MAP_DELETE_ELEM,
    BPF_MAP_GET_NEXT_KEY,
    BPF_MAP_LOOKUP_BATCH,
    BPF_MAP_LOOKUP_ELEM,
    BPF_MAP_TYPE_ARRAY_OF_MAPS,
    BPF_MAP_TYPE_LRU_HASH,
    BPF_MAP_TYPE_PERCPU_ARRAY,
    BPF_MAP_UPDATE_ELEM,
    bpf,
    map_create,
    map_get_fd_by_id,
    map_id as _map_id,
    map_is_mmapable_array,
    map_max_entries,
    map_shape,
    map_value_size,
    obj_get,
)


log = logging.getLogger(__name__)

NFT_SUSPENSION_COMMENT = "auto_xdp:listener-suspended"


def render_nft_ports(ports: set[int]) -> str:
    return "{ " + ", ".join(str(port) for port in sorted(ports)) + " }"


def run_nft(args: list[str], input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["nft", *args],
        input=input_text,
        text=True,
        capture_output=True,
        check=check,
    )


class BpfBaseMap:
    def close(self) -> None:
        raise NotImplementedError

    def __del__(self) -> None:
        self.close()


class CacheVerifyMixin:
    """Kernel verification for userspace-owned config maps.

    Subclasses keep a local cache (set or dict) mirroring kernel contents and
    implement _read_kernel() as a pure read. verify() re-reads the kernel,
    repairs the cache on drift, and returns the discrepancy count. The next
    reconcile pass then restores any missing/extra kernel entries.
    """

    path: str
    _cache: Any

    def _read_kernel(self) -> Any:
        raise NotImplementedError

    def verify(self) -> int:
        kernel = self._read_kernel()
        if kernel == self._cache:
            return 0
        if isinstance(kernel, dict) and isinstance(self._cache, dict):
            keys = kernel.keys() | self._cache.keys()
            diff = sum(1 for k in keys if kernel.get(k) != self._cache.get(k))
        else:
            diff = len(set(kernel) ^ set(self._cache))
        log.warning(
            "BPF map cache drift path=%s discrepancies=%d; cache repaired from kernel",
            self.path, diff,
        )
        self._cache = kernel
        return diff


class BpfFdMap(BpfBaseMap):
    # Requests that a subclass builds once and reuses; each begins with the
    # descriptor. Requests built per call pack self.fd as a signed field.
    _REQUEST_BUFFERS = ("_update_attr", "_lookup_attr", "_delete_attr", "_next_attr")

    def __init__(self, path: str) -> None:
        self.path = path
        self.fd = obj_get(path)

    def close(self) -> None:
        fd = getattr(self, "fd", -1)
        if fd >= 0:
            # The number is free for the next open() from here on. A request
            # made through this wrapper afterwards has to carry -1, which the
            # kernel refuses with EBADF, and never a number that may by then
            # name another map.
            self.fd = -1
            for name in self._REQUEST_BUFFERS:
                request = getattr(self, name, None)
                if request is not None:
                    struct.pack_into("=i", request, 0, -1)
            os.close(fd)


class BpfArrayMap(CacheVerifyMixin, BpfFdMap):
    # Slots compared at once when the whole array is read back.
    _READ_RUN = 256
    _mapping: mmap.mmap | None = None

    def __init__(self, path: str, value_format: str | None = "=I", active_index: int = 0) -> None:
        """With no value schema (None), inspect only the leading port flag, read-only."""
        super().__init__(path)
        try:
            self._initialize(value_format, active_index)
        except BaseException:
            self.close()
            raise

    def _initialize(self, value_format: str | None, active_index: int) -> None:
        self._max_entries: int = map_max_entries(self.fd)
        actual_value_size = map_value_size(self.fd)
        self._flags_only = value_format is None
        if value_format is None:
            # Legacy TCP and UDP values and extended endpoint policies all
            # use the first u32. Never write back a partially decoded value.
            if actual_value_size < 4:
                raise RuntimeError(f"Invalid BPF map value size {actual_value_size} for {self.path}")
            value_format = f"=I{actual_value_size - 4}x"
        self._value_format = value_format
        self._value_size = struct.calcsize(value_format)
        if actual_value_size != self._value_size:
            raise OSError(
                errno.EINVAL,
                f"BPF map {self.path} value_size={actual_value_size}, expected {self._value_size}",
            )
        self._value_fields = len(struct.unpack(value_format, bytes(self._value_size)))
        self._active_index = active_index
        self._cache: dict[int, tuple[int, ...]] = {}

        self._key = ctypes.create_string_buffer(4)
        self._val = ctypes.create_string_buffer(self._value_size)
        self._update_attr = ctypes.create_string_buffer(128)
        self._lookup_attr = ctypes.create_string_buffer(128)
        k_ptr = ctypes.addressof(self._key)
        v_ptr = ctypes.addressof(self._val)
        struct.pack_into("=i4xQQQ", self._update_attr, 0, self.fd, k_ptr, v_ptr, 0)
        struct.pack_into("=i4xQQ", self._lookup_attr, 0, self.fd, k_ptr, v_ptr)
        # The kernel stores ordinary array slots at an 8-byte stride even
        # when the userspace value has only four bytes. Keep writes on bpf(2).
        self._stride = (self._value_size + 7) & ~7
        if self._max_entries == 65536:
            try:
                if map_is_mmapable_array(self.fd):
                    self._mapping = mmap.mmap(self.fd, self._stride * self._max_entries,
                                              flags=mmap.MAP_SHARED, prot=mmap.PROT_READ)
            except (OSError, ValueError, OverflowError) as exc:
                log.debug("Using batch readback for %s: %s", self.path, exc)
        self._load_cache()

    def close(self) -> None:
        if self._mapping is not None:
            self._mapping.close()
            self._mapping = None
        super().close()

    def _normalize_value(self, val: int | tuple[int, ...]) -> tuple[int, ...]:
        return (val, *(0 for _ in range(self._value_fields - 1))) if isinstance(val, int) else val

    def _update(self, port: int, val: tuple[int, ...]) -> None:
        if self._flags_only:
            raise OSError(errno.EPERM, "Port inventory is read-only")
        struct.pack_into("=I", self._key, 0, port)
        struct.pack_into(self._value_format, self._val, 0, *val)
        bpf(BPF_MAP_UPDATE_ELEM, self._update_attr)

    def _lookup(self, port: int) -> tuple[int, ...]:
        struct.pack_into("=I", self._key, 0, port)
        bpf(BPF_MAP_LOOKUP_ELEM, self._lookup_attr)
        return struct.unpack_from(self._value_format, self._val, 0)

    def _is_active(self, value: tuple[int, ...]) -> bool:
        return bool(value[self._active_index])

    def _read_kernel(self) -> dict[int, tuple[int, ...]]:
        if self.fd < 0:
            raise OSError(errno.EBADF, os.strerror(errno.EBADF))
        n = self._max_entries
        if self._mapping is not None:
            return self._decode_slots(self._mapping, n, self._stride)
        keys_buf = ctypes.create_string_buffer(4 * n)
        vals_buf = ctypes.create_string_buffer(self._value_size * n)
        out_batch = ctypes.create_string_buffer(4)
        attr = ctypes.create_string_buffer(56)
        # BPF_MAP_LOOKUP_BATCH attr: in_batch, out_batch, keys, values, count, map_fd, elem_flags, flags
        struct.pack_into(
            "=QQQQIiQQ", attr, 0,
            0,
            ctypes.addressof(out_batch),
            ctypes.addressof(keys_buf),
            ctypes.addressof(vals_buf),
            n, self.fd, 0, 0,
        )
        try:
            bpf(BPF_MAP_LOOKUP_BATCH, attr)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                # Kernel too old or other error; fall back to sequential scan.
                result: dict[int, tuple[int, ...]] = {}
                # Inventory tolerates missing/unreadable ports. Reconcile
                # must never turn a lookup failure into a policy change.
                ports = range(1, min(n, 65536)) if self._flags_only else range(n)
                for port in ports:
                    try:
                        value = self._lookup(port)
                        if self._is_active(value):
                            result[port] = value
                    except OSError as exc:
                        if exc.errno != errno.ENOENT and not self._flags_only:
                            raise
                return result
            # ENOENT: end of map; kernel has written the fetched count back to attr.
        fetched = struct.unpack_from("=I", attr, 32)[0]
        # .raw would copy both full arrays before decoding any of the runs.
        return self._decode_slots(vals_buf, fetched, self._value_size, keys_buf)

    def _decode_slots(
        self, values: ctypes.Array[ctypes.c_char] | mmap.mmap, count: int, stride: int,
        keys: ctypes.Array[ctypes.c_char] | None = None,
    ) -> dict[int, tuple[int, ...]]:
        # A port array has a slot for every port and a handful in use. Every
        # reconcile reads all of its arrays back, so decoding slot by slot is
        # most of what a reconcile with nothing to change costs. An all-zero
        # value is never active: runs of them are skipped undecoded.
        result: dict[int, tuple[int, ...]] = {}
        decode = struct.Struct(self._value_format).unpack_from
        # Single-entry arrays can have wide values (the port hints use
        # 64 KiB). Never allocate a full 256-slot run for a shorter map.
        blank = bytes(min(count, self._READ_RUN) * stride)
        for start in range(0, count, self._READ_RUN):
            stop = min(start + self._READ_RUN, count)
            # Take one bounded copy so the zero check and decode see the
            # same bytes. A shared mapping is not a transaction across slots.
            chunk = values[start * stride:stop * stride]
            assert isinstance(chunk, bytes)  # c_char array slices are bytes, unlike other ctypes arrays.
            if chunk == blank[:len(chunk)]:
                continue
            for offset in range(stop - start):
                value = decode(chunk, offset * stride)
                if self._is_active(value):
                    index = start + offset
                    key = index if keys is None else struct.unpack_from("=I", keys, index * 4)[0]
                    result[key] = value
        return result

    def _load_cache(self) -> None:
        self._cache = self._read_kernel()

    def refresh(self) -> None:
        """Refresh after a coordinated out-of-process map update."""
        self._load_cache()

    def active_ports(self) -> set[int]:
        return set(self._cache)

    def active_values(self) -> dict[int, int]:
        return {port: value[0] for port, value in self._cache.items()}

    def map_id(self) -> int:
        if self.fd < 0:
            raise OSError(errno.EBADF, os.strerror(errno.EBADF))
        return _map_id(self.fd)

    def get(self, port: int) -> int:
        return 1 if port in self._cache else 0

    def value(self, port: int) -> tuple[int, ...] | None:
        return self._cache.get(port)

    def set(self, port: int, val: int | tuple[int, ...], dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s port %d -> %s", self.path, port, val)
            return True
        value = self._normalize_value(val)
        try:
            self._update(port, value)
            if self._is_active(value):
                self._cache[port] = value
            else:
                self._cache.pop(port, None)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.warning("BPF update failed port=%d: %s", port, exc)
            return False

    def delete(self, port: int, dry_run: bool = False) -> bool:
        return self.set(port, 0, dry_run)


class BpfZonePortMap(CacheVerifyMixin, BpfFdMap):
    """Interface-index/port admission map for non-public exposure grants."""

    def __init__(self, path: str, value_format: str = "=I", active_index: int = 0) -> None:
        super().__init__(path)
        self._value_format = value_format
        self._value_size = struct.calcsize(value_format)
        actual_value_size = map_value_size(self.fd)
        if actual_value_size != self._value_size:
            self.close()
            raise OSError(
                errno.EINVAL,
                f"BPF map {path} value_size={actual_value_size}, expected {self._value_size}",
            )
        self._value_fields = len(struct.unpack(value_format, bytes(self._value_size)))
        self._active_index = active_index
        self._cache: dict[tuple[int, int], tuple[int, ...]] = {}
        self._key = ctypes.create_string_buffer(8)
        self._next_key = ctypes.create_string_buffer(8)
        self._val = ctypes.create_string_buffer(self._value_size)
        self._update_attr = ctypes.create_string_buffer(128)
        self._lookup_attr = ctypes.create_string_buffer(128)
        self._delete_attr = ctypes.create_string_buffer(128)
        self._next_attr = ctypes.create_string_buffer(128)
        k_ptr = ctypes.addressof(self._key)
        next_k_ptr = ctypes.addressof(self._next_key)
        v_ptr = ctypes.addressof(self._val)
        struct.pack_into("=i4xQQQ", self._update_attr, 0, self.fd, k_ptr, v_ptr, 0)
        struct.pack_into("=i4xQQ", self._lookup_attr, 0, self.fd, k_ptr, v_ptr)
        struct.pack_into("=i4xQ", self._delete_attr, 0, self.fd, k_ptr)
        struct.pack_into("=i4xQQ", self._next_attr, 0, self.fd, 0, next_k_ptr)
        self._load_cache()

    def _pack_key(self, ifindex: int, port: int) -> tuple[int, int]:
        key = (int(ifindex), int(port))
        struct.pack_into("=II", self._key, 0, *key)
        return key

    def _iter_raw_keys(self):
        current_ptr = 0
        while True:
            struct.pack_into(
                "=i4xQQ", self._next_attr, 0, self.fd, current_ptr,
                ctypes.addressof(self._next_key),
            )
            try:
                bpf(BPF_MAP_GET_NEXT_KEY, self._next_attr)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    break
                raise
            key_raw = bytes(self._next_key.raw[:8])
            yield key_raw
            ctypes.memmove(self._key, key_raw, 8)
            current_ptr = ctypes.addressof(self._key)

    def _read_kernel(self) -> dict[tuple[int, int], tuple[int, ...]]:
        result: dict[tuple[int, int], tuple[int, ...]] = {}
        for key_raw in self._iter_raw_keys():
            ctypes.memmove(self._key, key_raw, 8)
            try:
                bpf(BPF_MAP_LOOKUP_ELEM, self._lookup_attr)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    continue
                raise
            result[struct.unpack_from("=II", self._key, 0)] = struct.unpack_from(self._value_format, self._val, 0)
        return result

    def _load_cache(self) -> None:
        self._cache = self._read_kernel()

    def active_entries(self) -> set[tuple[int, int]]:
        return {
            key for key, value in self._cache.items() if value[self._active_index]
        }

    def entries(self) -> set[tuple[int, int]]:
        return set(self._cache)

    def value(self, ifindex: int, port: int) -> tuple[int, ...] | None:
        return self._cache.get((ifindex, port))

    def set(self, ifindex: int, port: int, val: int | tuple[int, ...] = 1, dry_run: bool = False) -> bool:
        key = self._pack_key(ifindex, port)
        if dry_run:
            log.info("[DRY] %s %s -> %s", self.path, key, val)
            return True
        value = (
            (val, *(0 for _ in range(self._value_fields - 1)))
            if isinstance(val, int)
            else val
        )
        try:
            struct.pack_into(self._value_format, self._val, 0, *value)
            bpf(BPF_MAP_UPDATE_ELEM, self._update_attr)
            self._cache[key] = value
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.warning("BPF zone update failed key=%s: %s", key, exc)
            return False

    def delete(self, ifindex: int, port: int, dry_run: bool = False) -> bool:
        key = self._pack_key(ifindex, port)
        if dry_run:
            log.info("[DRY] %s delete %s", self.path, key)
            return True
        try:
            bpf(BPF_MAP_DELETE_ELEM, self._delete_attr)
            self._cache.pop(key, None)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            if exc.errno == errno.ENOENT:
                self._cache.pop(key, None)
                return True
            log.warning("BPF zone delete failed key=%s: %s", self.path, exc)
            return False


class BpfTcpCacheMap(BpfFdMap):
    """A contiguous prefix of fixed-size per-CPU pages holds the TCP scope cache."""

    _PAGE_SLOTS = 256
    _PAGES = 16
    _ACTIVITY = struct.Struct("=52xI")
    _INNER = (BPF_MAP_TYPE_PERCPU_ARRAY, 4, _ACTIVITY.size, _PAGE_SLOTS)
    _POSSIBLE_CPUS = Path("/sys/devices/system/cpu/possible")
    _SAMPLES = 64
    last_error = ""

    def __init__(self, path: str) -> None:
        super().__init__(path)
        try:
            # The previous pin was itself a per-CPU array. Reading it into
            # a four-byte map ID buffer would overrun that buffer.
            if map_shape(self.fd) != (BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, self._PAGES):
                raise OSError(errno.EINVAL, f"Unexpected TCP cache map ABI at {path}")
        except BaseException:
            self.close()
            raise

    def _slot(self, command: int, page: int, inner_fd: int = 0) -> int:
        key = ctypes.c_uint32(page)
        value = ctypes.c_uint32(inner_fd)
        attr = ctypes.create_string_buffer(32)
        value_ptr = 0 if command == BPF_MAP_DELETE_ELEM else ctypes.addressof(value)
        struct.pack_into("=i4xQQQ", attr, 0, self.fd, ctypes.addressof(key), value_ptr, 0)
        bpf(command, attr)
        return value.value

    @contextmanager
    def _page(self, page: int) -> Iterator[int | None]:
        try:
            inner_id = self._slot(BPF_MAP_LOOKUP_ELEM, page)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                raise
            yield None
            return
        # An inner ID that vanished after lookup is a readback race.
        fd = map_get_fd_by_id(inner_id)
        try:
            if map_shape(fd) != self._INNER:
                raise OSError(errno.EINVAL, f"Unexpected TCP cache page ABI at {self.path}[{page}]")
            yield fd
        finally:
            os.close(fd)

    def _pages(self) -> set[int]:
        pages: set[int] = set()
        for page in range(self._PAGES):
            with self._page(page) as fd:
                if fd is not None:
                    pages.add(page)
        return pages

    def _possible_cpu_count(self) -> int:
        # The kernel copies one value per possible CPU, including offline
        # CPUs. A fallback to online CPUs or affinity could overrun the buffer.
        count, previous = 0, -1
        mask = self._POSSIBLE_CPUS.read_bytes()
        if not mask.endswith(b"\n"):
            raise ValueError("Incomplete possible CPU list")
        for group in mask[:-1].split(b","):
            first, sep, last = group.partition(b"-")
            if not first.isdigit() or (sep and not last.isdigit()):
                raise ValueError("Invalid possible CPU list")
            start, end = int(first), int(last or first)
            if not previous < start <= end < 65536:
                raise ValueError("Invalid possible CPU range")
            count += end - start + 1
            previous = end
        return count

    def sample_activity(self, slots: int) -> tuple[tuple[int, ...], ...]:
        """Read the same 64 activity counters per possible CPU on each poll."""
        if type(slots) is not int or slots not in cfg.TCP_CACHE_SIZES:
            raise ValueError(f"Invalid TCP cache capacity: {slots!r}")
        count = self._possible_cpu_count()
        rows: list[list[int]] = [[] for _ in range(count)]
        key = ctypes.c_uint32()
        values = ctypes.create_string_buffer(count * self._ACTIVITY.size)
        attr = ctypes.create_string_buffer(32)
        struct.pack_into("=QQ", attr, 8, ctypes.addressof(key), ctypes.addressof(values))
        stride = slots // self._SAMPLES
        pages = slots // self._PAGE_SLOTS
        for page in range(self._PAGES):
            with self._page(page) as fd:
                if (fd is not None) != (page < pages):
                    raise OSError(errno.EINVAL, "TCP cache pages do not match sample capacity")
                if fd is None:
                    continue
                struct.pack_into("=i", attr, 0, fd)
                for start in range(0, self._PAGE_SLOTS, stride):
                    # One slot per stratum. An odd step cycles through all
                    # low-bit offsets for each supported power-of-two stride.
                    index = (page * self._PAGE_SLOTS + start) // stride
                    key.value = start + (index * 13) % stride
                    bpf(BPF_MAP_LOOKUP_ELEM, attr)
                    for row, (activity,) in zip(rows, self._ACTIVITY.iter_unpack(values)):
                        row.append(activity)
        return tuple(tuple(row) for row in rows)

    def capacity(self) -> int:
        """Return zero for an empty cache and -1 for a sparse page set."""
        pages = self._pages()
        return len(pages) * self._PAGE_SLOTS if pages == set(range(len(pages))) else -1

    def resize(self, slots: int, dry_run: bool = False) -> bool:
        self.last_error = ""
        if type(slots) is not int or (slots != 0 and slots not in cfg.TCP_CACHE_SIZES):
            self.last_error = f"Invalid TCP cache capacity: {slots!r}"
            return False
        try:
            if dry_run:
                return True
            current = self._pages()
            wanted = set(range(slots // self._PAGE_SLOTS))
            # Fill holes first and trim from the high end. A retry resumes
            # from actual kernel state, preserving all reusable pages.
            for page in sorted(wanted - current):
                fd = map_create(*self._INNER, name=b"tcp_fast_inner")
                try:
                    self._slot(BPF_MAP_UPDATE_ELEM, page, fd)
                finally:
                    os.close(fd)
            for page in sorted(current - wanted, reverse=True):
                self._slot(BPF_MAP_DELETE_ELEM, page)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.warning("TCP cache resize failed path=%s slots=%d: %s", self.path, slots, exc)
            return False


class BpfEndpointScopeMap(CacheVerifyMixin, BpfFdMap):
    """Canonical address/family admission; raw keys follow endpoint_scope_key."""

    _epoch: BpfArrayMap | None = None
    _port_hints: BpfArrayMap | None = None
    _published = False

    def __init__(self, path: str, *, epoch_path: str | None = None,
                 port_hints_path: str | None = None) -> None:
        super().__init__(path)
        if epoch_path is not None:
            self._epoch = BpfArrayMap(epoch_path, "=Q")
        if port_hints_path is not None:
            # Reset only. Packing a zero byte plus zero padding clears every
            # port in one update. These kernel-owned hints are never verified
            # as controller policy.
            self._port_hints = BpfArrayMap(port_hints_path, "=B65535x")
        self._cache: dict[bytes, int] = self._read_kernel()

    def close(self) -> None:
        if self._port_hints is not None:
            self._port_hints.close()
        if self._epoch is not None:
            self._epoch.close()
        super().close()

    def _invalidate_tcp(self) -> None:
        # Deny shadows and wildcard changes can affect many cached flows at
        # once. Invalidate before the kernel write, even on a later failure.
        self._published = False
        if self._epoch is not None and not self._epoch.set(0, 0):
            raise OSError(errno.EIO, "Cannot invalidate the TCP scope cache")

    def publish_tcp_epoch(self) -> None:
        """Re-enable caching only after the complete policy was confirmed."""
        if self._epoch is None or self._published:
            return
        # Old entries cannot match a fresh generation. Drop their port hints
        # once per publication, not once per endpoint. A missed reset merely
        # costs an extra probe and cannot change an admission decision.
        if self._port_hints is not None:
            self._port_hints.set(0, 0)
        # Never restart the generation counter at one on daemon restart:
        # the per-CPU slots can outlive the userspace process.
        self._published = self._epoch.set(0, secrets.randbits(64) or 1)
        if not self._published:
            log.warning("TCP scope cache publication failed, using full lookups")

    def verify(self) -> int:
        previous = self._cache
        drift = super().verify()
        if drift:
            try:
                self._invalidate_tcp()
            except OSError:
                # Retry the invalidation even if the next read sees the same
                # kernel contents. Do not acknowledge an unhandled change.
                self._cache = previous
                raise
        return drift

    def _read_kernel(self) -> dict[bytes, int]:
        # Hash batches may end with data and ENOENT in the same call. Keep
        # partial pages private until the whole traversal has completed.
        capacity = 256
        keys = ctypes.create_string_buffer(24 * capacity)
        values = ctypes.create_string_buffer(4 * capacity)
        cursor = ctypes.create_string_buffer(24)
        attr = ctypes.create_string_buffer(56)
        result: dict[bytes, int] = {}
        previous = None
        while True:
            struct.pack_into("=QQQQIiQQ", attr, 0, ctypes.addressof(cursor) if previous is not None else 0,
                             ctypes.addressof(cursor), ctypes.addressof(keys), ctypes.addressof(values),
                             capacity, self.fd, 0, 0)
            finished = False
            try:
                bpf(BPF_MAP_LOOKUP_BATCH, attr)
            except OSError as exc:
                if exc.errno == errno.ENOSPC or (previous is None and exc.errno in
                                                 (errno.EINVAL, errno.EOPNOTSUPP, errno.ENOSYS)):
                    # A whole hash bucket must fit into one page. Restart
                    # from scratch for oversized buckets or older kernels.
                    return self._read_individually()
                if exc.errno != errno.ENOENT:
                    raise
                finished = True
            count = struct.unpack_from("=I", attr, 32)[0]
            if count > capacity or (not finished and (not count or cursor.raw == previous)):
                raise OSError(errno.EIO, "invalid BPF scope batch")
            raw_keys = keys.raw
            for index in range(count):
                key = raw_keys[24 * index:24 * (index + 1)]
                result[key] = struct.unpack_from("=I", values, index * 4)[0]
            if finished:
                return result
            previous = cursor.raw

    def _read_individually(self) -> dict[bytes, int]:
        result: dict[bytes, int] = {}
        current = None
        while True:
            key = ctypes.create_string_buffer(current, 24) if current is not None else None
            next_key = ctypes.create_string_buffer(24)
            attr = ctypes.create_string_buffer(128)
            struct.pack_into("=i4xQQ", attr, 0, self.fd,
                             ctypes.addressof(key) if key is not None else 0,
                             ctypes.addressof(next_key))
            try:
                bpf(BPF_MAP_GET_NEXT_KEY, attr)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return result
                raise
            current = next_key.raw
            value = ctypes.create_string_buffer(4)
            struct.pack_into("=i4xQQ", attr, 0, self.fd,
                             ctypes.addressof(next_key), ctypes.addressof(value))
            try:
                bpf(BPF_MAP_LOOKUP_ELEM, attr)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    continue
                raise
            result[current] = struct.unpack("=I", value.raw)[0]

    def active(self) -> dict[bytes, int]:
        return dict(self._cache)

    def set(self, raw_key: bytes, value: int, dry_run: bool = False) -> bool:
        if dry_run:
            return True
        if raw_key[6] == socket.IPPROTO_TCP:
            self._invalidate_tcp()
        key = ctypes.create_string_buffer(raw_key, 24)
        val = ctypes.create_string_buffer(struct.pack("=I", value), 4)
        attr = ctypes.create_string_buffer(128)
        struct.pack_into("=i4xQQQ", attr, 0, self.fd,
                         ctypes.addressof(key), ctypes.addressof(val), 0)
        try:
            bpf(BPF_MAP_UPDATE_ELEM, attr)
        except OSError as exc:
            self.last_error = str(exc)
            return False
        self._cache[raw_key] = value
        return True

    def delete(self, raw_key: bytes, dry_run: bool = False) -> bool:
        if dry_run:
            return True
        if raw_key[6] == socket.IPPROTO_TCP:
            self._invalidate_tcp()
        key = ctypes.create_string_buffer(raw_key, 24)
        attr = ctypes.create_string_buffer(128)
        struct.pack_into("=i4xQ", attr, 0, self.fd, ctypes.addressof(key))
        try:
            bpf(BPF_MAP_DELETE_ELEM, attr)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                self.last_error = str(exc)
                return False
        self._cache.pop(raw_key, None)
        return True


XDP_CFG_FLAG_ENDPOINT_POLICY = 1 << 4
XDP_CFG_FLAG_BOGON_DISABLED       = 1 << 0  # bogon filter off (default: on)
XDP_CFG_FLAG_ABUSEIPDB_ENABLED    = 1 << 1  # AbuseIPDB active (default: off)
XDP_CFG_FLAG_DROP_EVENTS_DISABLED = 1 << 2  # ring-buf events off (default: on)
XDP_CFG_FLAG_SLOT_DROP            = 1 << 3  # unknown proto → drop (default: pass)
XDP_CFG_FLAG_ECN_REFUSED          = 1 << 5  # listener netns has net.ipv4.tcp_ecn=0
XDP_CFG_FLAG_ICMP_REPLY           = 1 << 6  # managed ICMP reply handler required
XDP_CFG_FLAG_TRACKED_FRAGMENTS    = 1 << 7  # opt in to ordered IP fragments
XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE   = 1 << 8  # adapt the auto-mode challenge threshold
XDP_CFG_FLAG_TCP_CACHE_DISABLED   = 1 << 9
XDP_CFG_FLAG_TCP_CACHE_NO_HINTS   = 1 << 10
XDP_CFG_FLAG_TCP_CACHE_AUTO       = 1 << 14
XDP_CFG_FLAG_MC_ASN               = 1 << 15
XDP_CFG_TCP_CACHE_ORDER_SHIFT     = 11      # log2(slots per CPU) - 8


class BpfRuntimeConfigMap(BpfFdMap):
    # 8 × u64 timing fields + u32 cfg_flags + u32 _pad
    _STRUCT_FMT = "=QQQQQQQQII"
    _STRUCT_SIZE = struct.calcsize(_STRUCT_FMT)

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self._key = ctypes.create_string_buffer(4)
        self._val = ctypes.create_string_buffer(self._STRUCT_SIZE)
        self._update_attr = ctypes.create_string_buffer(128)
        self._lookup_attr = ctypes.create_string_buffer(128)
        k_ptr = ctypes.addressof(self._key)
        v_ptr = ctypes.addressof(self._val)
        struct.pack_into("=i4xQQQ", self._update_attr, 0, self.fd, k_ptr, v_ptr, 0)
        struct.pack_into("=i4xQQ", self._lookup_attr, 0, self.fd, k_ptr, v_ptr)

    def _lookup_raw(self) -> tuple[int, ...] | None:
        try:
            struct.pack_into("=I", self._key, 0, 0)
            bpf(BPF_MAP_LOOKUP_ELEM, self._lookup_attr)
            return struct.unpack_from(self._STRUCT_FMT, self._val, 0)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                log.warning("BPF runtime config lookup failed path=%s: %s", self.path, exc)
            return None

    def get(self) -> tuple[int, int, int, int, int, int, int, int] | None:
        raw = self._lookup_raw()
        return raw[:8] if raw is not None else None  # type: ignore[return-value]

    def get_cfg_flags(self) -> int | None:
        raw = self._lookup_raw()
        return raw[8] if raw is not None else None

    def set(self, fields: tuple[int, int, int, int, int, int, int, int],
            cfg_flags: int = 0, dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s runtime_config=%s cfg_flags=0x%x", self.path, fields, cfg_flags)
            return True
        try:
            struct.pack_into("=I", self._key, 0, 0)
            struct.pack_into(self._STRUCT_FMT, self._val, 0, *fields, cfg_flags, 0)
            bpf(BPF_MAP_UPDATE_ELEM, self._update_attr)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.warning("BPF runtime config update failed path=%s: %s", self.path, exc)
            return False


class BpfSyncookieRuntimeMap(BpfFdMap):
    _STRUCT_FMT = "=IIIIQ"
    _STRUCT_SIZE = struct.calcsize(_STRUCT_FMT)

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self._key = ctypes.create_string_buffer(4)
        self._val = ctypes.create_string_buffer(self._STRUCT_SIZE)
        self._update_attr = ctypes.create_string_buffer(128)
        self._lookup_attr = ctypes.create_string_buffer(128)
        key_ptr = ctypes.addressof(self._key)
        val_ptr = ctypes.addressof(self._val)
        struct.pack_into("=i4xQQQ", self._update_attr, 0,
                         self.fd, key_ptr, val_ptr, 0)
        struct.pack_into("=i4xQQ", self._lookup_attr, 0,
                         self.fd, key_ptr, val_ptr)

    def get(self) -> tuple[int, int, int, int, int] | None:
        try:
            struct.pack_into("=I", self._key, 0, 0)
            bpf(BPF_MAP_LOOKUP_ELEM, self._lookup_attr)
            return struct.unpack_from(self._STRUCT_FMT, self._val, 0)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                log.warning("BPF SYN-cookie runtime lookup failed path=%s: %s",
                            self.path, exc)
            return None

    def set(self, enabled: bool, activation: int, auto_max: int,
            invalid_pps: int, cooldown_ns: int,
            dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s syncookie enabled=%s activation=%d auto_max=%d",
                     self.path, enabled, activation, auto_max)
            return True
        try:
            struct.pack_into("=I", self._key, 0, 0)
            struct.pack_into(self._STRUCT_FMT, self._val, 0, int(enabled),
                             activation, auto_max, invalid_pps, cooldown_ns)
            bpf(BPF_MAP_UPDATE_ELEM, self._update_attr)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.warning("BPF SYN-cookie runtime update failed path=%s: %s",
                        self.path, exc)
            return False


class BpfGlobalRlMap(BpfFdMap):
    # struct udp_global_state: lock(4) + byte_rate_max(4) + window_start_ns(8) + prev_bytes(8) + curr_bytes(8) + blocked_until_ns(8)
    _STRUCT_FMT = "=IIQQQQ"
    _STRUCT_SIZE = struct.calcsize(_STRUCT_FMT)  # 40 bytes

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self._key = ctypes.create_string_buffer(4)
        self._val = ctypes.create_string_buffer(self._STRUCT_SIZE)
        self._update_attr = ctypes.create_string_buffer(128)
        self._lookup_attr = ctypes.create_string_buffer(128)
        k_ptr = ctypes.addressof(self._key)
        v_ptr = ctypes.addressof(self._val)
        struct.pack_into("=i4xQQQ", self._update_attr, 0, self.fd, k_ptr, v_ptr, BPF_F_LOCK)
        struct.pack_into("=i4xQQQ", self._lookup_attr, 0, self.fd, k_ptr, v_ptr, BPF_F_LOCK)

    def get(self) -> int | None:
        try:
            struct.pack_into("=I", self._key, 0, 0)
            bpf(BPF_MAP_LOOKUP_ELEM, self._lookup_attr)
            _, byte_rate_max, _, _, _, _ = struct.unpack_from(self._STRUCT_FMT, self._val, 0)
            return byte_rate_max
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                log.warning("BPF global rl lookup failed path=%s: %s", self.path, exc)
            return None

    def set(self, byte_rate_max: int, dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s global_rl byte_rate_max=%d bytes/s", self.path, byte_rate_max)
            return True
        try:
            struct.pack_into("=I", self._key, 0, 0)
            struct.pack_into(self._STRUCT_FMT, self._val, 0, 0, byte_rate_max, 0, 0, 0, 0)
            bpf(BPF_MAP_UPDATE_ELEM, self._update_attr)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.warning("BPF global rl update failed path=%s: %s", self.path, exc)
            return False


class BpfLpmMap(CacheVerifyMixin, BpfFdMap):
    def __init__(self, path: str, family: int) -> None:
        super().__init__(path)
        self._family = family
        self._addr_len = 4 if family == socket.AF_INET else 16
        self._key_len = 4 + self._addr_len
        self._cache: set[str] = set()
        self._key = ctypes.create_string_buffer(self._key_len)
        self._next_key = ctypes.create_string_buffer(self._key_len)
        self._val = ctypes.create_string_buffer(4)
        self._update_attr = ctypes.create_string_buffer(128)
        self._lookup_attr = ctypes.create_string_buffer(128)
        self._delete_attr = ctypes.create_string_buffer(128)
        self._next_attr = ctypes.create_string_buffer(128)
        k_ptr = ctypes.addressof(self._key)
        next_k_ptr = ctypes.addressof(self._next_key)
        v_ptr = ctypes.addressof(self._val)
        struct.pack_into("=i4xQQQ", self._update_attr, 0, self.fd, k_ptr, v_ptr, 0)
        struct.pack_into("=i4xQQ", self._lookup_attr, 0, self.fd, k_ptr, v_ptr)
        struct.pack_into("=i4xQ", self._delete_attr, 0, self.fd, k_ptr)
        struct.pack_into("=i4xQQ", self._next_attr, 0, self.fd, 0, next_k_ptr)
        self._load_cache()

    def _pack_key(self, cidr_str: str) -> str:
        net: ipaddress.IPv4Network | ipaddress.IPv6Network
        if self._family == socket.AF_INET:
            net = ipaddress.IPv4Network(cidr_str, strict=False)
        else:
            net = ipaddress.IPv6Network(cidr_str, strict=False)
        addr_bytes = net.network_address.packed
        ctypes.memmove(self._key, struct.pack("=I", net.prefixlen) + addr_bytes, self._key_len)
        return f"{net.network_address}/{net.prefixlen}"

    def _unpack_key(self, key_raw: bytes) -> str:
        prefixlen = struct.unpack_from("=I", key_raw, 0)[0]
        addr_raw = key_raw[4:4 + self._addr_len]
        if self._family == socket.AF_INET:
            ip_str = socket.inet_ntoa(addr_raw)
        else:
            ip_str = socket.inet_ntop(socket.AF_INET6, addr_raw)
        return f"{ip_str}/{prefixlen}"

    def _update(self, cidr_str: str, val: int) -> str:
        normalized = self._pack_key(cidr_str)
        struct.pack_into("=I", self._val, 0, val)
        bpf(BPF_MAP_UPDATE_ELEM, self._update_attr)
        return normalized

    def _delete_key(self, cidr_str: str) -> str:
        normalized = self._pack_key(cidr_str)
        bpf(BPF_MAP_DELETE_ELEM, self._delete_attr)
        return normalized

    def _lookup_raw_key(self, key_raw: bytes) -> int:
        ctypes.memmove(self._key, key_raw, self._key_len)
        bpf(BPF_MAP_LOOKUP_ELEM, self._lookup_attr)
        return struct.unpack_from("=I", self._val, 0)[0]

    def _iter_raw_keys(self):
        current_ptr = 0
        while True:
            struct.pack_into("=i4xQQ", self._next_attr, 0, self.fd, current_ptr, ctypes.addressof(self._next_key))
            try:
                bpf(BPF_MAP_GET_NEXT_KEY, self._next_attr)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    break
                raise
            key_raw = bytes(self._next_key.raw[:self._key_len])
            yield key_raw
            ctypes.memmove(self._key, key_raw, self._key_len)
            current_ptr = ctypes.addressof(self._key)

    def _read_kernel(self) -> set[str]:
        result: set[str] = set()
        for key_raw in self._iter_raw_keys():
            try:
                if self._lookup_raw_key(key_raw):
                    result.add(self._unpack_key(key_raw))
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise
        return result

    def _load_cache(self) -> None:
        self._cache = self._read_kernel()

    def active_keys(self) -> set[str]:
        return set(self._cache)

    def set(self, cidr_str: str, val: int, dry_run: bool = False) -> bool:
        if not val:
            return self.delete(cidr_str, dry_run)
        if dry_run:
            log.info("[DRY] %s cidr %s -> 1", self.path, cidr_str)
            return True
        try:
            normalized = self._update(cidr_str, 1)
            self._cache.add(normalized)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.warning("BPF update failed cidr=%s: %s", cidr_str, exc)
            return False

    def delete(self, cidr_str: str, dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s delete cidr %s", self.path, cidr_str)
            return True
        try:
            normalized = self._delete_key(cidr_str)
            self._cache.discard(normalized)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            if exc.errno == errno.ENOENT:
                self._cache.discard(cfg.normalize_cidr(cidr_str))
                return True
            log.warning("BPF delete failed cidr=%s: %s", cidr_str, exc)
            return False


class BpfTrustedMaps(BpfBaseMap):
    def __init__(self, path4: str, path6: str) -> None:
        self._map4 = BpfLpmMap(path4, socket.AF_INET)
        self._map6 = BpfLpmMap(path6, socket.AF_INET6)

    def close(self) -> None:
        if (map4 := getattr(self, "_map4", None)) is not None:
            map4.close()
        if (map6 := getattr(self, "_map6", None)) is not None:
            map6.close()

    def active_keys(self) -> set[str]:
        return self._map4.active_keys() | self._map6.active_keys()

    def set(self, cidr_str: str, val: int, dry_run: bool = False) -> bool:
        self._last_operation_map = self._map6 if ":" in cidr_str else self._map4
        return self._last_operation_map.set(cidr_str, val, dry_run)

    def delete(self, cidr_str: str, dry_run: bool = False) -> bool:
        self._last_operation_map = self._map6 if ":" in cidr_str else self._map4
        return self._last_operation_map.delete(cidr_str, dry_run)

    @property
    def last_error(self) -> str:
        return getattr(getattr(self, "_last_operation_map", None), "last_error", "map operation returned failure")

    def verify(self) -> int:
        return self._map4.verify() + self._map6.verify()


class BpfAclMap(CacheVerifyMixin, BpfFdMap):
    def __init__(self, path: str, family: int) -> None:
        super().__init__(path)
        self._family = family
        self._addr_len = 4 if family == socket.AF_INET else 16
        self._key_len = 4 + self._addr_len
        self._cache: dict[str, frozenset[int]] = {}
        self._key = ctypes.create_string_buffer(self._key_len)
        self._next_key = ctypes.create_string_buffer(self._key_len)
        self._val = ctypes.create_string_buffer(cfg.ACL_VAL_SIZE)
        self._update_attr = ctypes.create_string_buffer(128)
        self._lookup_attr = ctypes.create_string_buffer(128)
        self._delete_attr = ctypes.create_string_buffer(128)
        self._next_attr = ctypes.create_string_buffer(128)
        k_ptr = ctypes.addressof(self._key)
        next_k_ptr = ctypes.addressof(self._next_key)
        v_ptr = ctypes.addressof(self._val)
        struct.pack_into("=i4xQQQ", self._update_attr, 0, self.fd, k_ptr, v_ptr, 0)
        struct.pack_into("=i4xQQ", self._lookup_attr, 0, self.fd, k_ptr, v_ptr)
        struct.pack_into("=i4xQ", self._delete_attr, 0, self.fd, k_ptr)
        struct.pack_into("=i4xQQ", self._next_attr, 0, self.fd, 0, next_k_ptr)
        self._load_cache()

    def _pack_key(self, cidr_str: str) -> str:
        net: ipaddress.IPv4Network | ipaddress.IPv6Network
        if self._family == socket.AF_INET:
            net = ipaddress.IPv4Network(cidr_str, strict=False)
        else:
            net = ipaddress.IPv6Network(cidr_str, strict=False)
        addr_bytes = net.network_address.packed
        ctypes.memmove(self._key, struct.pack("=I", net.prefixlen) + addr_bytes, self._key_len)
        return f"{net.network_address}/{net.prefixlen}"

    def _unpack_key(self, key_raw: bytes) -> str:
        prefixlen = struct.unpack_from("=I", key_raw, 0)[0]
        addr_raw = key_raw[4:4 + self._addr_len]
        if self._family == socket.AF_INET:
            ip_str = socket.inet_ntoa(addr_raw)
        else:
            ip_str = socket.inet_ntop(socket.AF_INET6, addr_raw)
        return f"{ip_str}/{prefixlen}"

    def _pack_val(self, ports: list[int]) -> None:
        clamped = ports[:cfg.ACL_MAX_PORTS]
        count = len(clamped)
        padded = clamped + [0] * (cfg.ACL_MAX_PORTS - count)
        ctypes.memmove(self._val, struct.pack("=I" + "H" * cfg.ACL_MAX_PORTS, count, *padded), cfg.ACL_VAL_SIZE)

    def _unpack_val(self) -> frozenset[int]:
        count = struct.unpack_from("=I", self._val, 0)[0]
        count = min(count, cfg.ACL_MAX_PORTS)
        ports = struct.unpack_from(f"={count}H", self._val, 4)
        return frozenset(ports)

    def _iter_raw_keys(self):
        current_ptr = 0
        while True:
            struct.pack_into("=i4xQQ", self._next_attr, 0, self.fd, current_ptr, ctypes.addressof(self._next_key))
            try:
                bpf(BPF_MAP_GET_NEXT_KEY, self._next_attr)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    break
                raise
            key_raw = bytes(self._next_key.raw[:self._key_len])
            yield key_raw
            ctypes.memmove(self._key, key_raw, self._key_len)
            current_ptr = ctypes.addressof(self._key)

    def _read_kernel(self) -> dict[str, frozenset[int]]:
        result: dict[str, frozenset[int]] = {}
        for key_raw in self._iter_raw_keys():
            try:
                ctypes.memmove(self._key, key_raw, self._key_len)
                bpf(BPF_MAP_LOOKUP_ELEM, self._lookup_attr)
                cidr = self._unpack_key(key_raw)
                result[cidr] = self._unpack_val()
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise
        return result

    def _load_cache(self) -> None:
        self._cache = self._read_kernel()

    def active_entries(self) -> dict[str, frozenset[int]]:
        return dict(self._cache)

    def set(self, cidr_str: str, ports: list[int], dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s cidr %s ports %s", self.path, cidr_str, ports)
            return True
        try:
            normalized = self._pack_key(cidr_str)
            self._pack_val(ports)
            bpf(BPF_MAP_UPDATE_ELEM, self._update_attr)
            self._cache[normalized] = frozenset(ports)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.warning("BPF ACL update failed cidr=%s: %s", cidr_str, exc)
            return False

    def delete(self, cidr_str: str, dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s delete cidr %s", self.path, cidr_str)
            return True
        try:
            normalized = self._pack_key(cidr_str)
            bpf(BPF_MAP_DELETE_ELEM, self._delete_attr)
            self._cache.pop(normalized, None)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            if exc.errno == errno.ENOENT:
                self._cache.pop(normalized, None)
                return True
            log.warning("BPF ACL delete failed cidr=%s: %s", cidr_str, exc)
            return False


class BpfAclMaps(BpfBaseMap):
    def __init__(self, tcp4: str, tcp6: str, udp4: str, udp6: str) -> None:
        self._tcp4 = BpfAclMap(tcp4, socket.AF_INET)
        self._tcp6 = BpfAclMap(tcp6, socket.AF_INET6)
        self._udp4 = BpfAclMap(udp4, socket.AF_INET)
        self._udp6 = BpfAclMap(udp6, socket.AF_INET6)

    def close(self) -> None:
        for attr in ("_tcp4", "_tcp6", "_udp4", "_udp6"):
            if (map_obj := getattr(self, attr, None)) is not None:
                map_obj.close()

    def _map_for(self, proto: str, cidr: str) -> BpfAclMap:
        is6 = ":" in cidr
        if proto == "tcp":
            return self._tcp6 if is6 else self._tcp4
        return self._udp6 if is6 else self._udp4

    def set(self, proto: str, cidr: str, ports: list[int], dry_run: bool = False) -> bool:
        return self._map_for(proto, cidr).set(cidr, ports, dry_run)

    def delete(self, proto: str, cidr: str, dry_run: bool = False) -> bool:
        return self._map_for(proto, cidr).delete(cidr, dry_run)

    @property
    def last_error(self) -> str:
        return getattr(getattr(self, "_last_operation_map", None), "last_error", "map operation returned failure")

    def verify(self) -> int:
        return (
            self._tcp4.verify() + self._tcp6.verify()
            + self._udp4.verify() + self._udp6.verify()
        )

    def active_entries(self) -> dict[tuple[str, str], frozenset[int]]:
        result: dict[tuple[str, str], frozenset[int]] = {}
        for cidr, ports in self._tcp4.active_entries().items():
            result[("tcp", cidr)] = ports
        for cidr, ports in self._tcp6.active_entries().items():
            result[("tcp", cidr)] = ports
        for cidr, ports in self._udp4.active_entries().items():
            result[("udp", cidr)] = ports
        for cidr, ports in self._udp6.active_entries().items():
            result[("udp", cidr)] = ports
        return result


class BpfSynRatePortsMap(CacheVerifyMixin, BpfFdMap):
    def __init__(self, path: str) -> None:
        super().__init__(path)
        self._max_entries: int = map_max_entries(self.fd)
        self._cache: dict[int, int] = {}
        self._key = ctypes.create_string_buffer(4)
        self._val = ctypes.create_string_buffer(8)
        self._update_attr = ctypes.create_string_buffer(128)
        self._delete_attr = ctypes.create_string_buffer(128)
        k_ptr = ctypes.addressof(self._key)
        v_ptr = ctypes.addressof(self._val)
        struct.pack_into("=i4xQQQ", self._update_attr, 0, self.fd, k_ptr, v_ptr, 0)
        struct.pack_into("=i4xQ", self._delete_attr, 0, self.fd, k_ptr)
        self._load_cache()

    def _read_kernel(self) -> dict[int, int]:
        result: dict[int, int] = {}
        n = self._max_entries
        keys_buf = ctypes.create_string_buffer(4 * n)
        vals_buf = ctypes.create_string_buffer(8 * n)
        out_batch = ctypes.create_string_buffer(4)
        attr = ctypes.create_string_buffer(56)
        struct.pack_into(
            "=QQQQIiQQ", attr, 0,
            0,
            ctypes.addressof(out_batch),
            ctypes.addressof(keys_buf),
            ctypes.addressof(vals_buf),
            n, self.fd, 0, 0,
        )
        try:
            bpf(BPF_MAP_LOOKUP_BATCH, attr)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                raise
        fetched = struct.unpack_from("=I", attr, 32)[0]
        for i in range(fetched):
            port = struct.unpack_from("=I", keys_buf, i * 4)[0]
            rate_max = struct.unpack_from("=I", vals_buf, i * 8)[0]
            result[port] = rate_max
        return result

    def _load_cache(self) -> None:
        self._cache = self._read_kernel()

    def active(self) -> dict[int, int]:
        return dict(self._cache)

    def set(self, port: int, rate_max: int, dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s port %d rate_max=%d", self.path, port, rate_max)
            return True
        try:
            struct.pack_into("=I", self._key, 0, port)
            struct.pack_into("=II", self._val, 0, rate_max, 0)
            bpf(BPF_MAP_UPDATE_ELEM, self._update_attr)
            self._cache[port] = rate_max
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.warning("BPF port config update failed path=%s port=%d: %s", self.path, port, exc)
            return False

    def delete(self, port: int, dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s delete port %d", self.path, port)
            return True
        try:
            struct.pack_into("=I", self._key, 0, port)
            bpf(BPF_MAP_DELETE_ELEM, self._delete_attr)
            self._cache.pop(port, None)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            if exc.errno == errno.ENOENT:
                self._cache.pop(port, None)
                return True
            log.warning("BPF port config delete failed path=%s port=%d: %s", self.path, port, exc)
            return False


class BpfRateOuterMap(CacheVerifyMixin, BpfFdMap):
    """ARRAY_OF_MAPS outer keyed by dport; each occupied slot holds a
    per-port LRU inner matching the compiled map template exactly.

    Cache shape: {dport: inner max_entries}.
    """

    def __init__(self, path: str, inner_key_size: int,
                 inner_value_size: int, inner_max_entries: int,
                 name_prefix: str) -> None:
        super().__init__(path)
        self._inner_key_size = inner_key_size
        self._inner_value_size = inner_value_size
        self._inner_max_entries = inner_max_entries
        self._name_prefix = name_prefix
        self._max_entries: int = map_max_entries(self.fd)
        self._cache: dict[int, int] = self._read_kernel()

    def active(self) -> dict[int, int]:
        return dict(self._cache)

    def _read_kernel(self) -> dict[int, int]:
        """Read all occupied slots and verify their inner-map capacities."""
        out: dict[int, int] = {}
        for port, inner_id in self._iter_inner_maps():
            ifd = map_get_fd_by_id(inner_id)
            try:
                out[port] = map_max_entries(ifd)
            finally:
                os.close(ifd)
        return out

    def _iter_inner_maps(self) -> Iterator[tuple[int, int]]:
        batch_size = min(self._max_entries, 1024)
        keys = ctypes.create_string_buffer(4 * batch_size)
        values = ctypes.create_string_buffer(4 * batch_size)
        cursor = ctypes.create_string_buffer(4)
        attr = ctypes.create_string_buffer(56)
        in_batch = 0
        while True:
            struct.pack_into("=QQQQIiQQ", attr, 0, in_batch,
                             ctypes.addressof(cursor), ctypes.addressof(keys),
                             ctypes.addressof(values), batch_size, self.fd, 0, 0)
            finished = False
            try:
                bpf(BPF_MAP_LOOKUP_BATCH, attr)
            except OSError as exc:
                if not in_batch and exc.errno in (errno.EINVAL, errno.EOPNOTSUPP, errno.ENOSYS):
                    break  # Older kernels may not support batch reads for map-in-map.
                if exc.errno != errno.ENOENT:
                    raise
                finished = True  # The final ENOENT can still contain entries.
            count = struct.unpack_from("=I", attr, 32)[0]
            if count > batch_size or (not count and not finished):
                raise OSError(errno.EIO, "invalid BPF outer-map batch count")
            for index in range(count):
                yield (struct.unpack_from("=I", keys, index * 4)[0],
                       struct.unpack_from("=I", values, index * 4)[0])
            if finished:
                return
            in_batch = ctypes.addressof(cursor)

        key = ctypes.create_string_buffer(4)
        val = ctypes.create_string_buffer(4)
        attr = ctypes.create_string_buffer(64)
        k_ptr = ctypes.addressof(key)
        v_ptr = ctypes.addressof(val)
        struct.pack_into("=i4xQQ", attr, 0, self.fd, k_ptr, v_ptr)
        for port in range(self._max_entries):
            struct.pack_into("=I", key, 0, port)
            try:
                bpf(BPF_MAP_LOOKUP_ELEM, attr)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise
                continue  # empty slot
            yield port, struct.unpack_from("=I", val, 0)[0]

    def _update_slot(self, port: int, inner_fd: int) -> bool:
        key = ctypes.create_string_buffer(4)
        val = ctypes.create_string_buffer(4)
        attr = ctypes.create_string_buffer(64)
        struct.pack_into("=I", key, 0, port)
        struct.pack_into("=I", val, 0, inner_fd)
        k_ptr = ctypes.addressof(key)
        v_ptr = ctypes.addressof(val)
        struct.pack_into("=i4xQQQ", attr, 0, self.fd, k_ptr, v_ptr, 0)
        try:
            bpf(BPF_MAP_UPDATE_ELEM, attr)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.error("rate outer %s: slot update port=%d failed: %s",
                      self.path, port, exc)
            return False

    def _delete_slot(self, port: int) -> bool:
        key = ctypes.create_string_buffer(4)
        attr = ctypes.create_string_buffer(64)
        struct.pack_into("=I", key, 0, port)
        k_ptr = ctypes.addressof(key)
        struct.pack_into("=i4xQ", attr, 0, self.fd, k_ptr)
        try:
            bpf(BPF_MAP_DELETE_ELEM, attr)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            if exc.errno == errno.ENOENT:
                return True
            log.error("rate outer %s: slot delete port=%d failed: %s",
                      self.path, port, exc)
            return False

    def set(self, port: int, capacity: int, dry_run: bool = False) -> bool:
        if capacity != self._inner_max_entries:
            log.error(
                "rate outer %s: inner capacity %d does not match compiled template %d",
                self.path, capacity, self._inner_max_entries,
            )
            return False
        if self._cache.get(port) == capacity:
            return True
        if dry_run:
            log.info("[DRY] %s port %d inner entries=%d", self.path, port, capacity)
            return True
        name = f"{self._name_prefix}{port}".encode()[:15]
        try:
            inner_fd = map_create(BPF_MAP_TYPE_LRU_HASH,
                                  self._inner_key_size,
                                  self._inner_value_size,
                                  capacity, 0, name=name)
        except OSError as exc:
            self.last_error = str(exc)
            log.error("rate outer %s: inner create port=%d entries=%d failed: %s",
                      self.path, port, capacity, exc)
            return False
        try:
            if not self._update_slot(port, inner_fd):
                return False
        finally:
            os.close(inner_fd)
        self._cache[port] = capacity
        return True

    def delete(self, port: int, dry_run: bool = False) -> bool:
        if port not in self._cache:
            return True
        if dry_run:
            log.info("[DRY] %s delete port %d", self.path, port)
            return True
        if not self._delete_slot(port):
            return False
        self._cache.pop(port, None)
        return True


class BpfPortPolicyMap(CacheVerifyMixin, BpfFdMap):
    """Hash map: dest port → struct tcp_port_policy_cfg (8 × u32).

    One record holds source rates, SYN cookie settings and a temporary queue hint.
    """

    _STRUCT_FMT = "=IIIIIIII"
    _STRUCT_SIZE = struct.calcsize(_STRUCT_FMT)
    # Either source rate or a nonzero cookie mode keeps this entry alive.
    _RATE_FIELDS = 3
    _PREFIX_V4_INDEX = 3
    _PREFIX_V6_INDEX = 4
    _PRESSURE_INDEX: int | None = 5
    _ZERO_INDICES: tuple[int, ...] = ()
    DEFAULT_FIELDS: tuple[int, ...] = (0, 0, 0, 32, 128, 0, 0, 0)

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self._max_entries: int = map_max_entries(self.fd)
        actual_value_size = map_value_size(self.fd)
        if actual_value_size != self._STRUCT_SIZE:
            self.close()
            raise OSError(
                errno.EINVAL,
                f"BPF map {path} value_size={actual_value_size}, expected {self._STRUCT_SIZE}",
            )
        self._cache: dict[int, tuple[int, ...]] = {}
        self._key = ctypes.create_string_buffer(4)
        self._val = ctypes.create_string_buffer(self._STRUCT_SIZE)
        self._update_attr = ctypes.create_string_buffer(128)
        self._delete_attr = ctypes.create_string_buffer(128)
        k_ptr = ctypes.addressof(self._key)
        v_ptr = ctypes.addressof(self._val)
        struct.pack_into("=i4xQQQ", self._update_attr, 0, self.fd, k_ptr, v_ptr, 0)
        struct.pack_into("=i4xQ", self._delete_attr, 0, self.fd, k_ptr)
        self._load_cache()

    def _read_kernel(self) -> dict[int, tuple[int, ...]]:
        result: dict[int, tuple[int, ...]] = {}
        # Keep readback memory bounded even with a 65536-port ceiling.
        # A final partial batch can report ENOENT together with its data.
        capacity = min(self._max_entries, 1024)
        keys = ctypes.create_string_buffer(4 * capacity)
        values = ctypes.create_string_buffer(self._STRUCT_SIZE * capacity)
        cursor = ctypes.create_string_buffer(4)
        attr = ctypes.create_string_buffer(56)
        previous = None
        while True:
            struct.pack_into("=QQQQIiQQ", attr, 0, ctypes.addressof(cursor) if previous is not None else 0,
                             ctypes.addressof(cursor), ctypes.addressof(keys), ctypes.addressof(values),
                             capacity, self.fd, 0, 0)
            finished = False
            try:
                bpf(BPF_MAP_LOOKUP_BATCH, attr)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise
                finished = True
            count = struct.unpack_from("=I", attr, 32)[0]
            if count > capacity or (not finished and (not count or cursor.raw == previous)):
                raise OSError(errno.EIO, "invalid BPF port policy batch")
            for i in range(count):
                port = struct.unpack_from("=I", keys, i * 4)[0]
                result[port] = struct.unpack_from(self._STRUCT_FMT, values, i * self._STRUCT_SIZE)
            if finished:
                return result
            previous = cursor.raw

    def _load_cache(self) -> None:
        self._cache = self._read_kernel()

    def active_structs(self) -> dict[int, tuple[int, ...]]:
        return dict(self._cache)

    @property
    def capacity(self) -> int:
        return self._max_entries

    def set_fields(self, port: int, fields: tuple[int, ...], dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s port %d fields=%s", self.path, port, fields)
            return True
        try:
            struct.pack_into("=I", self._key, 0, port)
            struct.pack_into(self._STRUCT_FMT, self._val, 0, *fields)
            bpf(BPF_MAP_UPDATE_ELEM, self._update_attr)
            self._cache[port] = fields
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.warning("BPF port policy update failed path=%s port=%d: %s", self.path, port, exc)
            return False

    @classmethod
    def policy_fields(cls, rate: int, aggregate: int, prefix_v4: int, prefix_v6: int,
                      pressure_until: int = 0, cookie_mode: int = 0,
                      cookie_limit: int = 0) -> tuple[int, ...]:
        """Build a complete native value, including zeroed reserved fields."""
        fields = list(cls.DEFAULT_FIELDS)
        fields[0], fields[1] = rate, aggregate
        fields[cls._PREFIX_V4_INDEX], fields[cls._PREFIX_V6_INDEX] = prefix_v4, prefix_v6
        if cls._PRESSURE_INDEX is not None:
            fields[2] = cookie_mode
            fields[cls._PRESSURE_INDEX] = pressure_until
            fields[6] = cookie_limit
        return tuple(fields)

    @classmethod
    def admission_fields(cls, fields: tuple[int, ...] | None) -> tuple[int, ...] | None:
        """Queue hints alone do not require revoking the existing grant."""
        idx = cls._PRESSURE_INDEX
        if fields is None or idx is None or not fields[idx]:
            return fields
        if not any(fields[:cls._RATE_FIELDS]):
            return None  # A hint with all rates disabled needs no admission change.
        return (*fields[:idx], 0, *fields[idx + 1:])

    def ensure_prefixes(self, ports: set[int], prefix_v4: int, prefix_v6: int, dry_run: bool = False) -> bool:
        """Compatibility helper for direct users. Reconcile writes complete policies."""
        success = True
        for port in sorted(ports):
            current = self._cache.get(port)
            if current is None:
                continue
            updated = list(current)
            updated[self._PREFIX_V4_INDEX] = prefix_v4
            updated[self._PREFIX_V6_INDEX] = prefix_v6
            for index in self._ZERO_INDICES:
                updated[index] = 0
            fields = tuple(updated)
            if fields != current and not self.set_fields(port, fields, dry_run):
                success = False
        return success

    def rates_cleared(self, fields: tuple[int, ...]) -> bool:
        return not any(fields[:self._RATE_FIELDS]) and (
            self._PRESSURE_INDEX is None or not fields[self._PRESSURE_INDEX])

    def delete(self, port: int, dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s delete port %d", self.path, port)
            return True
        try:
            struct.pack_into("=I", self._key, 0, port)
            bpf(BPF_MAP_DELETE_ELEM, self._delete_attr)
            self._cache.pop(port, None)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            if exc.errno == errno.ENOENT:
                self._cache.pop(port, None)
                return True
            log.warning("BPF port policy delete failed path=%s port=%d: %s", self.path, port, exc)
            return False


class BpfUdpPortPolicyMap(BpfPortPolicyMap):
    """Hash map: dest port → struct udp_port_policy_cfg (6 × u32)."""

    _STRUCT_FMT = "=IIIIII"
    _STRUCT_SIZE = struct.calcsize(_STRUCT_FMT)
    # rate_max, agg_rate_max.
    _RATE_FIELDS = 2
    _PREFIX_V4_INDEX = 2
    _PREFIX_V6_INDEX = 3
    _PRESSURE_INDEX = None
    # Releases that wrote this map with the TCP layout left 128 in _pad0.
    _ZERO_INDICES = (4, 5)
    DEFAULT_FIELDS = (0, 0, 32, 128, 0, 0)


class BpfPortPolicyViewMap:
    def __init__(self, backing: BpfPortPolicyMap, field_index: int, path: str) -> None:
        self._backing = backing
        self._field_index = field_index
        self.path = path

    @property
    def last_error(self) -> str:
        return getattr(self._backing, "last_error", "map operation returned failure")

    def active(self) -> dict[int, int]:
        return {
            port: fields[self._field_index]
            for port, fields in self._backing.active_structs().items()
            if fields[self._field_index] != 0
        }

    def set(self, port: int, rate_max: int, dry_run: bool = False) -> bool:
        current = self._backing.active_structs().get(port, self._backing.DEFAULT_FIELDS)
        updated = list(current)
        updated[self._field_index] = rate_max
        fields = tuple(updated)
        if self._backing.rates_cleared(fields):
            return self._backing.delete(port, dry_run)
        return self._backing.set_fields(port, fields, dry_run)

    def delete(self, port: int, dry_run: bool = False) -> bool:
        current = self._backing.active_structs().get(port)
        if current is None:
            return self._backing.delete(port, dry_run)
        updated = list(current)
        updated[self._field_index] = 0
        fields = tuple(updated)
        if self._backing.rates_cleared(fields):
            return self._backing.delete(port, dry_run)
        return self._backing.set_fields(port, fields, dry_run)


class BpfSit4EndpointsMap(CacheVerifyMixin, BpfFdMap):
    """Hash map: outer IPv4 source → allowed (1) for 6in4 tunnel endpoints.

    Key: 4-byte network-order IPv4 address (__be32).
    Value: 4-byte __u32 (1 = allow).
    """

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self._cache: set[str] = set()
        self._key = ctypes.create_string_buffer(4)
        self._next_key = ctypes.create_string_buffer(4)
        self._val = ctypes.create_string_buffer(4)
        self._update_attr = ctypes.create_string_buffer(128)
        self._lookup_attr = ctypes.create_string_buffer(128)
        self._delete_attr = ctypes.create_string_buffer(128)
        self._next_attr = ctypes.create_string_buffer(128)
        k_ptr = ctypes.addressof(self._key)
        nk_ptr = ctypes.addressof(self._next_key)
        v_ptr = ctypes.addressof(self._val)
        struct.pack_into("=i4xQQQ", self._update_attr, 0, self.fd, k_ptr, v_ptr, 0)
        struct.pack_into("=i4xQQ", self._lookup_attr, 0, self.fd, k_ptr, v_ptr)
        struct.pack_into("=i4xQ", self._delete_attr, 0, self.fd, k_ptr)
        struct.pack_into("=i4xQQ", self._next_attr, 0, self.fd, 0, nk_ptr)
        self._load_cache()

    def _pack_key(self, ip_str: str) -> None:
        ctypes.memmove(self._key, socket.inet_aton(ip_str), 4)

    def _read_kernel(self) -> set[str]:
        result: set[str] = set()
        current_ptr = 0
        while True:
            struct.pack_into(
                "=i4xQQ", self._next_attr, 0, self.fd,
                current_ptr,
                ctypes.addressof(self._next_key),
            )
            try:
                bpf(BPF_MAP_GET_NEXT_KEY, self._next_attr)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    break
                raise
            key_raw = bytes(self._next_key.raw[:4])
            result.add(socket.inet_ntoa(key_raw))
            ctypes.memmove(self._key, key_raw, 4)
            current_ptr = ctypes.addressof(self._key)
        return result

    def _load_cache(self) -> None:
        self._cache = self._read_kernel()

    def active_keys(self) -> set[str]:
        return set(self._cache)

    def set(self, ip_str: str, dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s sit4 +%s", self.path, ip_str)
            return True
        try:
            self._pack_key(ip_str)
            struct.pack_into("=I", self._val, 0, 1)
            bpf(BPF_MAP_UPDATE_ELEM, self._update_attr)
            self._cache.add(ip_str)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            log.warning("BPF sit4_endpoints update failed ip=%s: %s", ip_str, exc)
            return False

    def delete(self, ip_str: str, dry_run: bool = False) -> bool:
        if dry_run:
            log.info("[DRY] %s sit4 -%s", self.path, ip_str)
            return True
        try:
            self._pack_key(ip_str)
            bpf(BPF_MAP_DELETE_ELEM, self._delete_attr)
            self._cache.discard(ip_str)
            return True
        except OSError as exc:
            self.last_error = str(exc)
            if exc.errno == errno.ENOENT:
                self._cache.discard(ip_str)
                return True
            log.warning("BPF sit4_endpoints delete failed ip=%s: %s", ip_str, exc)
            return False
