"""Interface lookups that leave the kernel's module loader alone."""
from __future__ import annotations

import errno
import os
import socket
import struct
import sys

_RTM_NEWLINK = 16
_RTM_GETLINK = 18
_NLM_F_REQUEST = 0x01
_NLMSG_ERROR = 2
_IFLA_IFNAME = 3
_IFNAMSIZ = 16
_NLMSGHDR = struct.Struct("=IHHII")
# struct ifinfomsg: family, pad, type, index, flags, change.
_IFINFOMSG = struct.Struct("=BxHiII")
_NLA_HDR = struct.Struct("=HH")


def link_index(name: str) -> int:
    """The index of the interface with this name or alternative name.

    Raises OSError when there is none. socket.if_nametoindex() answers the
    same question through an ioctl, and for a privileged caller that ioctl
    runs modprobe twice whenever the name is not an interface. A zone that
    lists an interface which is down (a VPN, say) then costs two processes
    per lookup, and each of them is a process event that wakes the daemon
    for another reconcile. rtnetlink resolves the name without side effects.
    """
    if sys.platform != "linux":
        return socket.if_nametoindex(name)
    raw = os.fsencode(name)
    # Same limit as if_nametoindex(): longer names cannot be primary names.
    if not raw or len(raw) >= _IFNAMSIZ:
        raise OSError(errno.ENODEV, os.strerror(errno.ENODEV))
    attr = _NLA_HDR.pack(_NLA_HDR.size + len(raw) + 1, _IFLA_IFNAME) + raw + b"\0"
    body = _IFINFOMSG.pack(socket.AF_UNSPEC, 0, 0, 0, 0) + attr + bytes(-len(attr) % 4)
    request = _NLMSGHDR.pack(_NLMSGHDR.size + len(body), _RTM_GETLINK, _NLM_F_REQUEST, 1, 0) + body
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as nl:
        nl.bind((0, 0))
        nl.sendall(request)
        reply = nl.recv(4096)
    if len(reply) >= _NLMSGHDR.size + 4:
        _, kind, _, _, _ = _NLMSGHDR.unpack_from(reply)
        if kind == _NLMSG_ERROR:
            (error,) = struct.unpack_from("=i", reply, _NLMSGHDR.size)
            if error:
                raise OSError(-error, os.strerror(-error))
        elif kind == _RTM_NEWLINK and len(reply) >= _NLMSGHDR.size + _IFINFOMSG.size:
            return _IFINFOMSG.unpack_from(reply, _NLMSGHDR.size)[2]
    raise OSError(errno.EPROTO, "unexpected reply to an interface lookup")
