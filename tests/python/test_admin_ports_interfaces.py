"""Ports of selected interfaces: how the port inventory resolves their names."""
from __future__ import annotations

import errno
import os
import socket

import pytest

from auto_xdp.admin import ports
from auto_xdp.bpf import maps
from auto_xdp.discovery import links
from test_bpf_closed_maps import install, u32


@pytest.fixture
def pinned_maps(tmp_path, monkeypatch):
    """A pin directory whose global maps admit TCP 22 and UDP 53."""
    kernel = install(monkeypatch, tmp_path)
    kernel.pin("tcp_whitelist", 4, 4, {u32(22): u32(1)})
    kernel.pin("udp_whitelist", 4, 4, {u32(53): u32(1)})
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


@pytest.mark.parametrize("width", [4, 8, 24, 27])
def test_port_flags_use_first_u32_regardless_of_metadata_width(tmp_path, monkeypatch, width):
    kernel = install(monkeypatch, tmp_path)
    metadata = bytes([255]) * (width - 4)
    enabled = u32(1 << 31) + metadata
    kernel.pin("tcp_whitelist", 4, width, {
        u32(0): enabled, u32(65535): enabled, u32(65536): enabled,
        u32(80): u32(0) + metadata, u32(22): enabled,
    })
    kernel.pin("udp_whitelist", 4, 4)
    assert ports.read_xdp_ports(str(tmp_path)) == ([22, 65535], [])


def test_port_flag_reader_is_read_only_and_closes_on_invalid_width(tmp_path, monkeypatch):
    kernel = install(monkeypatch, tmp_path)
    path = kernel.pin("tcp_whitelist", 4, 24, {u32(1): u32(1) + bytes(20)})
    kernel.pin("udp_whitelist", 4, 4)
    array = maps.BpfArrayMap(path, value_format=None)
    try:
        assert not array.delete(1)
        assert array.active_ports() == {1}
        assert kernel.requests == [("tcp_whitelist", maps.BPF_MAP_LOOKUP_BATCH)]
    finally:
        array.close()

    fd = kernel.obj_get(path)
    monkeypatch.setattr(maps, "obj_get", lambda path: fd)
    kernel.by_path[path].value_size = 2
    with pytest.raises(RuntimeError, match="Invalid BPF map value size 2") as error:
        ports.read_xdp_ports(str(tmp_path))
    # The exception still owns the constructor frame, so __del__ cannot help.
    assert error.value.__traceback__ is not None
    with pytest.raises(OSError) as closed:
        os.fstat(fd)
    assert closed.value.errno == errno.EBADF


def test_sequential_inventory_skips_unreadable_ports_but_reconcile_still_fails(tmp_path, monkeypatch):
    kernel = install(monkeypatch, tmp_path)
    path = kernel.pin("tcp_whitelist", 4, 4, {u32(2): u32(1)})
    kernel.pin("udp_whitelist", 4, 4)

    def reject_batch_and_first_lookup(fake, cmd):
        if cmd == maps.BPF_MAP_LOOKUP_BATCH:
            raise OSError(errno.EINVAL, "batch unsupported")
        if not kernel.requests:
            kernel.requests.append((fake.name, cmd))
            raise OSError(errno.EIO, "lookup failed")

    kernel.before_request = reject_batch_and_first_lookup
    assert ports.read_xdp_ports(str(tmp_path)) == ([2], [])
    kernel.requests.clear()
    with pytest.raises(OSError, match="lookup failed"):
        maps.BpfArrayMap(path)
