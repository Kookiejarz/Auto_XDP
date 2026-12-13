from __future__ import annotations

import socket

import pytest

from auto_xdp import syncer
from auto_xdp.discovery import links, listeners


@pytest.fixture(autouse=True)
def interfaces_come_from_the_socket_module(monkeypatch):
    """Tests describe the host's interfaces by patching socket.if_nametoindex
    and socket.if_nameindex. The backend resolves names over rtnetlink, which
    those patches do not reach; routed through the socket module here, a test
    that fakes an interface never reads the machine's real ones instead."""
    monkeypatch.setattr(links, "link_index", lambda name: socket.if_nametoindex(name))



@pytest.fixture(autouse=True)
def no_container_listing_is_left_reused(monkeypatch):
    """Discovery remembers whether it reused a container listing, and the
    daemon's loop schedules another round on it. A test that discovers twice
    must not hand that to the next test's loop."""
    monkeypatch.setattr(listeners, "_CONTAINER_LISTING_REUSED", False)


@pytest.fixture(autouse=True)
def the_daemon_loop_reads_no_real_socket_tables(monkeypatch):
    """The loop reads the socket tables every second for listeners that came
    without an event. A test that runs it on its own clock describes those
    tables itself, and must not reconcile because the machine running it
    opened or closed a socket."""
    monkeypatch.setattr(syncer, "listening_sockets", lambda **_: frozenset())
