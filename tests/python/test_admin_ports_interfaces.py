"""Ports of selected interfaces: how the port inventory resolves their names."""
from __future__ import annotations

import errno
import socket

import pytest

from auto_xdp.admin import ports
from auto_xdp.discovery import links


@pytest.fixture
def pinned_maps(tmp_path, monkeypatch):
    """A pin directory whose global maps admit TCP 22 and UDP 53."""
    for name in ("tcp_whitelist", "udp_whitelist", "tcp_zone_whitelist", "udp_zone_whitelist"):
        (tmp_path / name).touch()
    arrays = {str(tmp_path / "tcp_whitelist"): 22, str(tmp_path / "udp_whitelist"): 53}
    opened: dict[int, str] = {}

    def obj_get(path: str) -> int:
        fd = 1000 + len(opened)
        opened[fd] = path
        return fd

    def lookup_batch(_cmd: int, attr) -> None:
        _in, _out, keys, values, _count, fd = ports.struct.unpack_from("=QQQQII", attr, 0)
        ports.ctypes.memmove(keys, ports.struct.pack("=I", arrays[opened[fd]]), 4)
        ports.ctypes.memmove(values, ports.struct.pack("=I", 1), 4)
        ports.struct.pack_into("=I", attr, 32, 1)

    monkeypatch.setattr(ports, "obj_get", obj_get)
    monkeypatch.setattr(ports, "map_max_entries", lambda fd: 4)
    monkeypatch.setattr(ports, "map_value_size", lambda fd: 4)
    monkeypatch.setattr(ports, "bpf", lookup_batch)
    monkeypatch.setattr(ports.os, "close", lambda fd: None)
    zones = {"tcp_zone_whitelist": {(7, 8443): True, (9, 9000): True}, "udp_zone_whitelist": {(7, 53): False}}
    monkeypatch.setattr(ports, "_read_zone_ports", lambda path, _format: zones[path.name])
    return str(tmp_path)


def test_selected_interfaces_are_resolved_without_the_ioctl(pinned_maps, monkeypatch):
    asked: list[str] = []

    def lookup(name: str) -> int:
        asked.append(name)
        return 7

    monkeypatch.setattr(links, "link_index", lookup)
    monkeypatch.setattr(socket, "if_nametoindex", lambda name: pytest.fail("ioctl lookup used"))
    assert ports.read_xdp_ports(pinned_maps, interfaces=["eth0"]) == ([22, 8443], [])
    assert asked == ["eth0"]


def test_an_interface_that_does_not_exist_is_reported_without_the_ioctl(pinned_maps, monkeypatch):
    def lookup(name: str) -> int:
        raise OSError(errno.ENODEV, "No such device")

    monkeypatch.setattr(links, "link_index", lookup)
    monkeypatch.setattr(socket, "if_nametoindex", lambda name: pytest.fail("ioctl lookup used"))
    with pytest.raises(RuntimeError, match="Cannot resolve selected interface: .*No such device"):
        ports.read_xdp_ports(pinned_maps, interfaces=["wg0"])


def test_global_ports_need_no_interface_lookup(pinned_maps, monkeypatch):
    monkeypatch.setattr(links, "link_index", lambda name: pytest.fail("interface looked up"))
    assert ports.read_xdp_ports(pinned_maps) == ([22], [53])
