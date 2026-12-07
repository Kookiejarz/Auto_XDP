from __future__ import annotations

import socket

import pytest

from auto_xdp.discovery import links


@pytest.fixture(autouse=True)
def interfaces_come_from_the_socket_module(monkeypatch):
    """Tests describe the host's interfaces by patching socket.if_nametoindex
    and socket.if_nameindex. The backend resolves names over rtnetlink, which
    those patches do not reach; routed through the socket module here, a test
    that fakes an interface never reads the machine's real ones instead."""
    monkeypatch.setattr(links, "link_index", lambda name: socket.if_nametoindex(name))

