"""Decoder for sock_state_rb ring buffer records.

Binary layout shared by listener_watch.c and the legacy sock_state_track.c:
  u64 ts_ns   — ktime_get_ns() timestamp
  u16 port    — local port, host byte order
  u8  proto   — IPPROTO_TCP=6, etc.
  u8  action  — 1=opened, 0=closed, 3=UDP peer changed
  u8  family  — AF_INET=2, AF_INET6=10
  u8  scoped  — 1=network namespace, 0=legacy global trace
  u8[2] pad
Total: 16 bytes.
"""
from __future__ import annotations

import struct
import time
from typing import Any

SOCK_STATE_EVENT_SIZE = 16

_STRUCT = struct.Struct("=QHBBBB2x")

_PROTO_NAMES: dict[int, str] = {6: "tcp", 17: "udp", 132: "sctp"}
_AF_INET  = 2


class SockStateReader:
    """Thin wrapper around a RingBufReader that yields port_change dicts."""

    @staticmethod
    def decode_raw(raw: bytes) -> dict[str, Any] | None:
        if len(raw) < SOCK_STATE_EVENT_SIZE:
            return None
        ts_ns, port, proto, action, family, scoped = _STRUCT.unpack_from(raw)
        return {
            "type":    "port_change",
            "ts_ns":   ts_ns,
            "port":    port,
            "proto":   _PROTO_NAMES.get(proto, str(proto)),
            "action":  "open" if action == 1 else "peer" if action == 3 else "close",
            **({"scope": "netns"} if scoped == 1 else {}),
            "family":  4 if family == _AF_INET else 6,
            "seen_at": time.time(),
        }

    def __init__(self, rb: Any) -> None:
        """rb must be a RingBufReader (or duck-typed equivalent)."""
        self._rb = rb

    def drain(self):
        """Yield decoded port_change dicts from the ring buffer."""
        for raw in self._rb.drain():
            ev = self.decode_raw(raw)
            if ev is not None:
                yield ev

    def fileno(self) -> int:
        return self._rb.fileno()

    def close(self) -> None:
        self._rb.close()
