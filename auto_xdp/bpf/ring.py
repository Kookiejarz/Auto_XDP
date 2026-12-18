"""Shared single-consumer BPF ring reader for independent data and control rings."""
from __future__ import annotations

from contextlib import ExitStack
import mmap
import os
import struct

from auto_xdp.bpf.syscall import obj_get

PAGE_SIZE = mmap.PAGESIZE
_BUSY_BIT = 1 << 31
_DISCARD_BIT = 1 << 30
_HDR_SZ = 8


class RingReader:
    """Consumes a pinned BPF_MAP_TYPE_RINGBUF via mmap."""

    def __init__(
        self,
        pin_path: str,
        max_entries: int,
        event_size: int | tuple[int, ...],
    ) -> None:
        self._max = max_entries
        self._mask = max_entries - 1
        self._event_size = event_size
        self.invalid_records = 0
        self._fd = obj_get(pin_path)

        try:
            with ExitStack() as opened:
                self._consumer = opened.enter_context(mmap.mmap(
                    self._fd, PAGE_SIZE, access=mmap.ACCESS_WRITE))
                self._producer = opened.enter_context(mmap.mmap(
                    self._fd, PAGE_SIZE, access=mmap.ACCESS_READ, offset=PAGE_SIZE))
                # The second mapping makes wrapped records contiguous.
                self._data = opened.enter_context(mmap.mmap(
                    self._fd, 2 * max_entries, access=mmap.ACCESS_READ, offset=2 * PAGE_SIZE))
                opened.pop_all()
        except BaseException:
            os.close(self._fd)
            raise

    def _cpos(self) -> int:
        return struct.unpack_from("<Q", self._consumer, 0)[0]

    def _ppos(self) -> int:
        return struct.unpack_from("<Q", self._producer, 0)[0]

    def _set_cpos(self, pos: int) -> None:
        struct.pack_into("<Q", self._consumer, 0, pos)

    def drain(self):
        cpos = self._cpos()
        ppos = self._ppos()

        while cpos != ppos:
            off = cpos & self._mask
            (hdr,) = struct.unpack_from("<I", self._data, off)

            if hdr & _BUSY_BIT:
                break

            data_len = hdr & ~(_BUSY_BIT | _DISCARD_BIT)
            if not (hdr & _DISCARD_BIT):
                sizes = self._event_size if isinstance(self._event_size, tuple) else (self._event_size,)
                if data_len in sizes:
                    yield bytes(self._data[off + _HDR_SZ: off + _HDR_SZ + data_len])
                else:
                    self.invalid_records = getattr(self, "invalid_records", 0) + 1

            cpos += _HDR_SZ + ((data_len + 7) & ~7)
            self._set_cpos(cpos)

    def fileno(self) -> int:
        return self._fd

    def close(self) -> None:
        self._consumer.close()
        self._producer.close()
        self._data.close()
        os.close(self._fd)
