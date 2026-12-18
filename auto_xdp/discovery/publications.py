"""Early refresh hints for host NAT publications, never a source of grants."""
from __future__ import annotations

import logging
import shutil
import socket
import struct
import sys

from auto_xdp.discovery.listeners import _CONTAINER_RUNTIMES

log = logging.getLogger(__name__)

# linux/netfilter/{nfnetlink,nf_tables}.h. The first name attribute of
# tables, chains, rules, sets and set elements identifies their table.
_NETLINK_NETFILTER = 12
_NFNLGRP_NFTABLES = 7
_NFNL_SUBSYS_NFTABLES = 10
_NLMSG = struct.Struct("=IHHII")
_NLA = struct.Struct("=HH")
_TABLES = {b"nat", b"netavark", b"docker-bridges"}


def _publication_change(data: bytes) -> bool:
    offset = 0
    while offset + _NLMSG.size <= len(data):
        size, kind, _, _, _ = _NLMSG.unpack_from(data, offset)
        end = offset + size
        if size < _NLMSG.size or end > len(data):
            return True  # interrupted or truncated notification
        if kind >> 8 == _NFNL_SUBSYS_NFTABLES and (kind & 255) <= 14:
            pos = offset + _NLMSG.size + 4  # nfgenmsg
            while pos + _NLA.size <= end:
                length, attr = _NLA.unpack_from(data, pos)
                if length < _NLA.size or pos + length > end:
                    return True
                if (attr & 0x3fff) == 1:
                    if data[pos + _NLA.size:pos + length].rstrip(b"\0") in _TABLES:
                        return True
                    break
                pos += (length + 3) & ~3
        offset += (size + 3) & ~3
    return False


def open_publications() -> socket.socket | None:
    """No additional runtime processes. The timed listing covers other drivers."""
    if sys.platform != "linux" or not any(shutil.which(rt) for rt in _CONTAINER_RUNTIMES):
        return None
    sock = None
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_NETFILTER)
        sock.setblocking(False)
        sock.bind((0, 1 << (_NFNLGRP_NFTABLES - 1)))
        log.debug("Watching container NAT publications")
        return sock
    except OSError as exc:
        if sock is not None:
            sock.close()
        log.debug("NAT hints unavailable, using timed listings: %s", exc)
        return None


def drain_publications(sock: socket.socket) -> bool:
    changed = False
    for _ in range(64):
        try:
            data, sender = sock.recvfrom(65536)
        except BlockingIOError:
            break
        if sender[0] == 0 and not changed:
            changed = _publication_change(data)
    return changed
