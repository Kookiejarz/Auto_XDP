"""Interface lookups must not go through the ioctl that runs modprobe."""
from __future__ import annotations

import errno
import socket
import struct
import sys

import pytest

from auto_xdp.backends import xdp as xdp_mod
from auto_xdp.discovery import links
# The name the conftest fixture replaces for every test; kept here unpatched.
from auto_xdp.discovery.links import link_index


def reply(kind: int, body: bytes) -> bytes:
    return struct.pack("=IHHII", 16 + len(body), kind, 0, 1, 4321) + body


NEWLINK_7 = reply(links._RTM_NEWLINK, struct.pack("=BxHiII", 0, 772, 7, 0x10049, 0) + bytes(64))


class FakeNetlink:
    def __init__(self, answer: bytes) -> None:
        self.answer = answer
        self.opened: list[tuple[int, ...]] = []
        self.sent: list[bytes] = []
        self.closed = 0

    def socket(self, *args: int) -> "FakeNetlink":
        self.opened.append(args)
        return self

    def __enter__(self) -> "FakeNetlink":
        return self

    def __exit__(self, *_: object) -> None:
        self.closed += 1

    def bind(self, address: tuple[int, int]) -> None:
        assert address == (0, 0)

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, size: int) -> bytes:
        return self.answer[:size]


@pytest.fixture
def netlink(monkeypatch):
    def install(answer: bytes) -> FakeNetlink:
        fake = FakeNetlink(answer)
        monkeypatch.setattr(links.sys, "platform", "linux")
        monkeypatch.setattr(links.socket, "AF_NETLINK", 16, raising=False)
        monkeypatch.setattr(links.socket, "NETLINK_ROUTE", 0, raising=False)
        monkeypatch.setattr(links.socket, "socket", fake.socket)
        return fake
    return install


def test_the_name_is_resolved_by_one_rtnetlink_request(netlink, monkeypatch):
    fake = netlink(NEWLINK_7)
    monkeypatch.setattr(links.socket, "if_nametoindex", lambda name: pytest.fail("ioctl lookup used"))
    assert link_index("wg0") == 7
    assert fake.opened == [(16, socket.SOCK_RAW, 0)] and fake.closed == 1
    (request,) = fake.sent
    length, kind, flags, _seq, _pid = struct.unpack_from("=IHHII", request)
    assert (length, kind, flags) == (len(request), links._RTM_GETLINK, links._NLM_F_REQUEST)
    # An all-zero ifinfomsg: the link is named by the attribute alone.
    assert request[16:32] == bytes(16)
    assert request[32:] == struct.pack("=HH", 8, links._IFLA_IFNAME) + b"wg0\0"


def test_the_name_attribute_is_padded_but_not_its_length(netlink):
    fake = netlink(NEWLINK_7)
    assert link_index("tailscale0") == 7
    assert fake.sent[0][32:] == struct.pack("=HH", 15, links._IFLA_IFNAME) + b"tailscale0\0\0"
    assert len(fake.sent[0]) % 4 == 0


def test_a_missing_interface_is_the_kernels_error(netlink):
    netlink(reply(links._NLMSG_ERROR, struct.pack("=i", -errno.ENODEV) + bytes(16)))
    with pytest.raises(OSError) as caught:
        link_index("wg0")
    assert caught.value.errno == errno.ENODEV


@pytest.mark.parametrize("name", ["", "x" * 16, "a-name-longer-than-ifnamsiz"])
def test_names_no_interface_can_have_are_refused_without_asking(netlink, name):
    fake = netlink(NEWLINK_7)
    with pytest.raises(OSError) as caught:
        link_index(name)
    assert caught.value.errno == errno.ENODEV
    assert fake.opened == []


@pytest.mark.parametrize("answer", [
    b"",
    NEWLINK_7[:24],
    reply(links._NLMSG_ERROR, struct.pack("=i", 0) + bytes(16)),
    reply(3, bytes(4)),
], ids=["nothing", "cut_short", "bare_ack", "end_of_dump"])
def test_an_answer_that_names_no_link_is_an_error(netlink, answer):
    netlink(answer)
    with pytest.raises(OSError) as caught:
        link_index("wg0")
    assert caught.value.errno == errno.EPROTO


def test_other_platforms_keep_the_libc_lookup(monkeypatch):
    monkeypatch.setattr(links.sys, "platform", "darwin")
    monkeypatch.setattr(links.socket, "if_nametoindex", lambda name: {"en0": 4}[name])
    assert link_index("en0") == 4


@pytest.mark.skipif(sys.platform != "linux", reason="asks the running kernel")
def test_the_running_kernel_answers_like_if_nametoindex():
    assert link_index("lo") == socket.if_nametoindex("lo")
    with pytest.raises(OSError) as caught:
        link_index("axdp-nolink0")
    assert caught.value.errno == errno.ENODEV


def test_the_backend_resolves_zone_interfaces_without_the_ioctl(monkeypatch):
    asked: list[str] = []

    def lookup(name: str) -> int:
        asked.append(name)
        if name == "wg0":
            raise OSError(errno.ENODEV, "No such device")
        return 7

    monkeypatch.setattr(links, "link_index", lookup)
    monkeypatch.setattr(socket, "if_nametoindex", lambda name: pytest.fail("ioctl lookup used"))
    monkeypatch.setattr(socket, "if_nameindex", lambda: [(1, "lo"), (7, "eth0")])
    lookups = xdp_mod._InterfaceLookups()
    assert lookups.index("eth0") == 7
    assert lookups.index("wg0") is None and lookups.error("wg0").errno == errno.ENODEV
    assert not lookups.present("wg0")
    # Each name is asked once per round, missing or not.
    assert lookups.index("wg0") is None and lookups.index("eth0") == 7
    assert asked == ["eth0", "wg0"]
