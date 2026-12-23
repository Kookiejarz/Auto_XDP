"""Kernel generations and targeted discovery must only reduce a proven grant."""
from __future__ import annotations

from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock
import mmap
import socket
import struct

import pytest

from auto_xdp import config as cfg
from auto_xdp.backends.xdp import XdpBackend
from auto_xdp.bpf import gate as gate_module, listener
from auto_xdp.bpf.gate import ListenerGate, _offset, _SLOT
from auto_xdp.bpf.listener import Change, ListenerFeed, MAX_DIRTY
from auto_xdp.discovery import listeners as discovery
from auto_xdp.discovery.notifications import NotificationReceiver
from auto_xdp.discovery.registry import ListenerRegistry, SETTLE_SECONDS
from auto_xdp.state import (
    AppliedState, ApplyResult, DesiredState, EndpointPolicy, ObservedState, SocketHolder, SocketIdentity,
)


GROUP = ("tcp", 8443)
KEY = ("tcp", "0.0.0.0", 8443, "public")
HOLDER = SocketHolder(22, 3, "web", "", "")
OTHER = replace(HOLDER, pid=23)
FIRST = SocketIdentity(10, 3001, 401, ("0.0.0.0",), (HOLDER,))
SECOND = replace(FIRST, cookie=3002, inode=402, holders=(OTHER,))


@pytest.fixture
def gate():
    guard = object.__new__(ListenerGate)
    guard.writable = True
    guard.slots = mmap.mmap(-1, _SLOT.size * listener.GATE_SHAPE[-1])
    guard.netns = FIRST.netns
    guard._retired = Mock(return_value=False)
    _SLOT.pack_into(guard.slots, _offset(GROUP), 65536, 0, 0)
    yield guard
    guard.slots.close()


def sample(*members):
    observed = ObservedState(sockets={GROUP: list(members)})
    observed.listener_sockets = {(*GROUP, m.addresses, m.cookie) for m in members}
    desired = DesiredState(endpoint_policies={KEY: EndpointPolicy(True, "ok", "web")})
    result = ApplyResult(applied=AppliedState(endpoint_admission={KEY: "admitted"}))
    return observed, desired, result


def advance(guard, step):
    off = _offset(GROUP)
    serial = _SLOT.unpack_from(guard.slots, off)[0]
    struct.pack_into("=Q", guard.slots, off, serial + step)


def test_distinct_reuseport_members_survive_exactly_one_departure(gate):
    assert _SLOT.size == listener.GATE_SHAPE[2]
    assert _offset(("udp", 8443)) - _offset(GROUP) == 65536 * _SLOT.size
    assert not gate.current(GROUP)
    gate.confirm(gate.snapshot(None), *sample(FIRST, SECOND))
    advance(gate, 1)
    assert gate.current(GROUP)
    advance(gate, 1)
    assert not gate.current(GROUP)


@pytest.mark.parametrize("second", [
    replace(FIRST, holders=(HOLDER, OTHER)), replace(SECOND, connected=True),
    replace(SECOND, addresses=("::",)), replace(SECOND, addresses=("::", "0.0.0.0")),
])
def test_no_departure_credit_for_shared_fd_connected_or_different_scope(gate, second):
    gate.confirm(gate.snapshot({GROUP}), *sample(FIRST, second))
    assert gate.current(GROUP)
    advance(gate, 1)
    assert not gate.current(GROUP)


def test_unproven_join_invalidates_the_remaining_roster(gate):
    gate.confirm(gate.snapshot(None), *sample(FIRST, SECOND))
    advance(gate, 65536)
    assert not gate.current(GROUP)


@pytest.mark.parametrize("paired", [False, True])
def test_listener_abi_must_agree_with_pair_map(tmp_path, monkeypatch, paired):
    assert listener.PAIR_SHAPE[2] == gate_module._PAIR.size
    assert listener.JOIN_SHAPE[2] == gate_module._JOIN.size
    monkeypatch.setattr(listener, "netns_id", lambda: 10)
    monkeypatch.setattr(listener, "pinned", lambda *args: nullcontext(11))
    if paired:
        (tmp_path / "ls_pair").touch()
    valid, invalid = (2, 1) if paired else (1, 2)
    read = Mock(return_value=listener.CONFIG.pack(10, valid, 7))
    monkeypatch.setattr(listener, "_element", read)
    assert listener._config(tmp_path) == 7
    read.return_value = listener.CONFIG.pack(10, invalid, 7)
    with pytest.raises(OSError, match="ABI"):
        listener._config(tmp_path)


def enable_pair(gate, monkeypatch):
    gate.join_fd, gate.pair_fd = 101, 102
    gate._publish_join = Mock()
    monkeypatch.setattr(gate_module, "_join_proof", Mock(return_value=b"verified"))
    gate.confirm(gate.snapshot(None), *sample(FIRST))


def test_one_unit_never_covers_an_ordinary_close(gate, monkeypatch):
    enable_pair(gate, monkeypatch)
    assert gate.departure_step(GROUP) == 2 and gate.departure_step(("udp", 8443)) == 1
    assert _SLOT.unpack_from(gate.slots, _offset(GROUP)) == (65536, 65537, 0)
    advance(gate, 2)
    assert not gate.current(GROUP)


@pytest.mark.parametrize("first_step", [1, 2])
def test_racing_confirmation_never_stacks_two_departure_allowances(gate, monkeypatch, first_step):
    enable_pair(gate, monkeypatch)
    gate.confirm(gate.snapshot(None), *sample(FIRST, SECOND))
    assert _SLOT.unpack_from(gate.slots, _offset(GROUP)) == (65536, 65538, 0)
    # Either the hook saw the original pair or it saw the confirmed group.
    advance(gate, first_step)
    assert gate.current(GROUP)
    advance(gate, 2)
    assert not gate.current(GROUP)


def test_exact_replacement_requires_consumed_pair_and_identical_policy(gate, monkeypatch):
    enable_pair(gate, monkeypatch)
    backend = object.__new__(XdpBackend)
    backend.listener_gate = gate
    old = EndpointPolicy(True, "ok", "web", FIRST.instance_id)
    new = replace(old, instance_id=SECOND.instance_id)
    lookup = Mock(return_value=gate_module._PAIR.pack(65536, FIRST.cookie, SECOND.cookie))
    monkeypatch.setattr(gate_module, "_element", lookup)
    assert not backend._surviving_member(KEY, old, new)
    advance(gate, 1)
    assert backend._surviving_member(KEY, old, new)
    assert not backend._surviving_member(KEY, new, old)
    assert not backend._surviving_member(KEY, old, replace(new, syn_rate=5))
    assert not backend._surviving_member(KEY, old, replace(new, subject="other"))
    assert not backend._surviving_member(KEY, old, replace(new, instance_id="net:10:socket:4000"))
    lookup.side_effect = FileNotFoundError()
    assert not backend._surviving_member(KEY, old, new)
    lookup.side_effect = None
    gate.suspend({GROUP})
    assert not backend._surviving_member(KEY, old, new)


def test_closed_pair_cannot_be_replayed_across_a_fresh_dump(gate, monkeypatch):
    enable_pair(gate, monkeypatch)
    stale = gate.snapshot({GROUP})
    advance(gate, 1)
    observed, desired, result = sample(FIRST, SECOND)
    gate.confirm(stale, observed, desired, result)
    assert result.unconfirmed
    gate.confirm(gate.snapshot(None), *sample(SECOND))
    monkeypatch.setattr(gate_module, "_element", Mock(
        return_value=gate_module._PAIR.pack(65536, FIRST.cookie, SECOND.cookie)))
    assert not gate.certified_handoff(GROUP[1], FIRST.instance_id, SECOND.instance_id)
    advance(gate, 2)
    assert not gate.current(GROUP)


@pytest.mark.parametrize("retired", [FIRST, SECOND])
def test_stale_pair_dump_does_not_fence_the_valid_survivor(gate, monkeypatch, retired):
    enable_pair(gate, monkeypatch)
    snap = gate.snapshot({GROUP})
    advance(gate, 1)
    gate._retired.side_effect = lambda cookie: cookie == retired.cookie
    monkeypatch.setattr(gate_module, "_element", Mock(
        return_value=gate_module._PAIR.pack(65536, FIRST.cookie, SECOND.cookie)))
    observed, desired, result = sample(FIRST, SECOND)
    gate.confirm(snap, observed, desired, result)
    assert result.unconfirmed and gate.current(GROUP)
    assert _SLOT.unpack_from(gate.slots, _offset(GROUP)) == (65537, 65537, 0)
    gate._publish_join.assert_called_once()
    # A different cookie in that same stale dump is never covered.
    gate.confirm(snap, *sample(retired, replace(FIRST, cookie=9999)))
    assert not gate.current(GROUP)


def test_only_original_live_holder_can_retry_after_rollback(gate, monkeypatch):
    enable_pair(gate, monkeypatch)
    advance(gate, 1)
    proof = gate_module._JOIN.pack(65536, FIRST.cookie, 12, 1, 2, 3, 22, 3, b"web")
    pair = gate_module._PAIR.pack(65536, FIRST.cookie, SECOND.cookie)
    monkeypatch.setattr(gate_module, "_element", lambda fd, *args: proof if fd == gate.join_fd else pair)
    assert not gate.certified_join(GROUP[1], {FIRST.instance_id})
    gate._retired.side_effect = lambda cookie: cookie == FIRST.cookie
    assert not gate.certified_join(GROUP[1], {FIRST.instance_id})
    gate._retired.side_effect = lambda cookie: cookie == SECOND.cookie
    assert gate.certified_join(GROUP[1], {FIRST.instance_id})
    assert not gate.certified_join(GROUP[1], {SECOND.instance_id})
    advance(gate, 2)
    assert not gate.current(GROUP) and not gate.certified_join(GROUP[1], {FIRST.instance_id})


def test_only_live_anchor_and_unchanged_policy_allow_tcp_addition(gate, monkeypatch):
    old = EndpointPolicy(True, "ok", "web", FIRST.instance_id)
    new = replace(old, instance_id=f"{FIRST.instance_id},{SECOND.instance_id}")
    backend = object.__new__(XdpBackend)
    backend.listener_gate = gate
    gate.confirm(gate.snapshot(None), *sample(FIRST))
    assert not backend._surviving_member(KEY, old, new)  # old observer
    gate.join_fd = 100
    proof = gate_module._JOIN.pack(65536, FIRST.cookie, 12, 1, 2, 3, 22, 3, b"web")
    monkeypatch.setattr(gate_module, "_element", Mock(return_value=proof))
    assert backend._surviving_member(KEY, old, new)
    assert not gate.certified_join(GROUP[1], {SECOND.instance_id})
    assert not backend._surviving_member(KEY, old, replace(new, subject="other"))
    assert not backend._surviving_member(KEY, old, replace(new, allow=False))
    assert not backend._surviving_member(KEY, old, replace(new, syn_rate=123))
    for change in (dict(profile="minecraft"), dict(syncookie_mode="always")):
        assert not backend._surviving_member(KEY, replace(old, **change), replace(new, **change))
    gate.suspend({GROUP})
    assert not backend._surviving_member(KEY, old, new)
    _SLOT.pack_into(gate.slots, _offset(GROUP), 65537, 65537, 0)
    assert gate.current(GROUP) and not backend._surviving_member(KEY, old, new)


@pytest.mark.parametrize("member", [
    replace(FIRST, holders=()), replace(FIRST, holders=(HOLDER, OTHER)),
    replace(FIRST, holders=(replace(HOLDER, container_id="container"),)),
    replace(FIRST, holders=(replace(HOLDER, pid=1),)), replace(FIRST, connected=True),
    replace(FIRST, addresses=("::",)),
])
def test_no_join_proof_without_a_sole_host_holder(member, monkeypatch):
    _, desired, _ = sample(member)
    desired.endpoint_policies[KEY] = EndpointPolicy(True, "ok", "web", member.instance_id)
    monkeypatch.setattr(gate_module.os, "sysconf", Mock(side_effect=AssertionError))
    assert gate_module._join_proof(65536, [member], [KEY], desired) is None


@pytest.mark.parametrize("fault", ["stale", "retired", "incomplete", "denied", "publication", "delete"])
def test_join_publication_requires_readback_and_matching_snapshot(gate, monkeypatch, fault):
    gate.join_fd = 100
    proof = Mock(return_value=b"confirmed")
    monkeypatch.setattr(gate_module, "_join_proof", proof)
    gate._publish_join = Mock()
    snap = gate.snapshot(None)
    observed, desired, result = sample(FIRST)
    if fault == "stale":
        advance(gate, 65536)
    elif fault == "retired":
        gate._retired.return_value = True
    elif fault == "incomplete":
        result.unconfirmed["scopes"] = "unknown"
    elif fault == "denied":
        desired.endpoint_policies["tcp", "::", KEY[2], KEY[3]] = EndpointPolicy(False, "denied")
    elif fault == "publication":
        observed.publication_deadlines[GROUP] = 2**62
    elif fault == "delete":
        proof.return_value = None
        gate._publish_join.side_effect = OSError("cannot remove old proof")
    gate.confirm(snap, observed, desired, result)
    if fault in {"publication", "denied", "delete"}:
        gate._publish_join.assert_called_once_with(GROUP[1], None)
    else:
        gate._publish_join.assert_not_called()
    if fault == "delete":
        assert not gate.current(GROUP) and result.unconfirmed
    else:
        proof.assert_not_called()


def test_failure_to_update_join_removes_old_proof(gate, monkeypatch):
    gate.join_fd = 100
    remove = Mock()
    monkeypatch.setattr(gate_module, "bpf", remove)
    monkeypatch.setattr(gate_module, "_element", Mock(side_effect=OSError("memory pressure")))
    gate._publish_join(GROUP[1], b"proof")
    remove.assert_called_once()
    assert remove.call_args.args[0] == gate_module.BPF_MAP_DELETE_ELEM


@pytest.mark.parametrize("fault", ["changed", "wrong_ns", "zero_cookie", "retired", "partial", "unrelated"])
def test_incomplete_proof_never_reopens_a_closed_group(gate, fault):
    snap = gate.snapshot({("udp", 8443)} if fault == "unrelated" else {GROUP})
    observed, desired, result = sample(FIRST)
    if fault == "changed":
        advance(gate, 1)
    if fault == "wrong_ns":
        gate.netns += 1
    if fault == "zero_cookie":
        observed.sockets[GROUP] = [replace(FIRST, cookie=0)]
    if fault == "retired":
        gate._retired.return_value = True
    if fault == "partial":
        result.unconfirmed["scopes"] = "unknown"
    gate.confirm(snap, observed, desired, result)
    assert not gate.current(GROUP)
    assert result.unconfirmed and result.applied.endpoint_admission[KEY] == "closed"


def test_publication_is_closed_during_apply_and_cached_copy_cannot_extend_lease(gate, monkeypatch):
    clock = [100]
    monkeypatch.setattr(gate_module.time, "monotonic_ns", lambda: clock[0])
    observed, desired, result = sample()
    observed.publication_deadlines[GROUP] = 115
    # No kernel event occurs on a NAT-only publication.
    _SLOT.pack_into(gate.slots, _offset(GROUP), 0, 0, 0)
    snap = gate.snapshot(None)
    gate.prepare(observed)
    assert not gate.current(GROUP)
    gate.confirm(snap, observed, desired, result)
    assert gate.current(GROUP)
    clock[0] = 115
    assert not gate.current(GROUP)
    gate.confirm(snap, observed, desired, result)
    assert not gate.current(GROUP)
    gate.confirm(gate.snapshot(None), *sample(FIRST))
    assert gate.current(GROUP)
    assert _SLOT.unpack_from(gate.slots, _offset(GROUP))[2] == 0


def make_registry(*members):
    registry = ListenerRegistry(lambda: 100.0)
    registry.source(True)
    observed, desired, result = sample(*members)
    registry.remember(observed, desired, result)
    return registry


def test_listener_uses_native_events_and_immediate_controller_suspension_for_nft():
    registry = make_registry(FIRST)
    assert registry.next_check is None
    assert not registry.events((Change(3001, 2, GROUP, 2),), kernel_gate=False)
    assert registry.due == 100 and registry.pending
    backend = Mock()
    registry.suspend(backend)
    backend.suspend_admission.assert_called_once_with({GROUP})
    assert registry.take_delta()[1] == {GROUP}
    assert registry.due is None


def test_diagnostic_fallback_is_rearmed_after_source_failure():
    registry = make_registry(FIRST)
    registry.source(False)
    assert registry.next_check == 100
    assert registry.poll(lambda **kw: frozenset())
    assert registry.pending


def test_short_lived_udp_is_coalesced_but_different_members_require_discovery():
    registry = make_registry(FIRST)
    group = ("udp", 43000)
    assert not registry.events((Change(1, 1, group, 1),), kernel_gate=True)
    assert registry.due == 100 + SETTLE_SECONDS
    assert not registry.events((Change(1, 2, group, 2),), kernel_gate=True)
    assert registry.take_delta() is None
    registry.events((Change(1, 3, group, 1), Change(2, 4, group, 2)), kernel_gate=True)
    assert registry.take_delta()[1] == {group}


def test_event_overflow_discards_delta_and_requests_a_baseline():
    registry = make_registry(FIRST)
    changes = tuple(Change(n, n, ("udp", n), 1) for n in range(1, MAX_DIRTY + 2))
    assert registry.events(changes, kernel_gate=True)
    assert registry.take_delta() is None


def test_receiver_keeps_multi_member_evidence_and_publication_hint_across_wakeups():
    receiver = NotificationReceiver("")
    try:
        receiver._notify(immediate=False, changes={GROUP: Change(3, 100, GROUP, 1)})
        receiver._notify(immediate=False, publication=True)
        receiver._notify(immediate=False, changes={GROUP: Change(4, 101, GROUP, 2)})
        event = receiver.wait(0)
        assert event.publication and not event.full and event.changes[0].multiple
        receiver._notify(immediate=False, changes={GROUP: Change(5, 102, GROUP, 1)})
        receiver._notify(immediate=True)
        event = receiver.wait(0)
        assert event.immediate and event.full
    finally:
        receiver.close()


def test_control_ring_cookie_scope_and_loss(monkeypatch):
    feed = object.__new__(ListenerFeed)
    feed.netns = 10
    feed.lost = 3
    feed.directory = None
    rows = [listener.EVENT.pack(cookie, 1, 10, 8443, 6, action) for cookie, action in [(1, 1), (2, 2)]]
    feed.ring = SimpleNamespace(invalid_records=0, drain=lambda: iter(rows))
    monkeypatch.setattr(listener, "_config", lambda _: 3)
    changes, lost = feed.drain()
    assert not lost and changes[GROUP].multiple
    rows[:] = [listener.EVENT.pack(1, 1, 11, 8443, 6, 1)]
    assert feed.drain() == ({}, True)
    rows.clear()
    monkeypatch.setattr(listener, "_config", lambda _: 4)
    assert feed.drain() == ({}, True)
    assert feed.drain() == ({}, False)


def test_status_separates_diagnostics_nft_guard_and_broken_pins(tmp_path, monkeypatch):
    assert listener.listener_status(tmp_path, "disabled").source == "inactive"
    assert listener.listener_status(tmp_path, "xdp").source == "SOCK_DIAG"
    (tmp_path / "lifecycle").mkdir()
    verify = Mock(return_value=(1, 2))
    monkeypatch.setattr(listener, "_verify", verify)
    monkeypatch.setattr(listener, "_config", lambda _: 9)
    monkeypatch.setattr(listener, "netns_id", lambda: 71)
    assert listener.listener_status(tmp_path, "xdp").source == "unverified"
    assert listener.listener_status(tmp_path, "nftables") == listener.ListenerStatus("events", False, 71, 9)
    (tmp_path / "listen_gate").touch()
    assert listener.listener_status(tmp_path, "xdp") == listener.ListenerStatus("events", True, 71, 9)
    verify.side_effect = OSError("wrong generation")
    assert listener.listener_status(tmp_path, "xdp").source == "unverified"
    assert listener.listener_status(tmp_path, "nftables").source == "unverified"


def test_targeted_read_keeps_other_groups_and_replaces_both_families(monkeypatch):
    observed = sample(FIRST)[0]
    observed.tcp.add(8443)
    observed.udp.add(4040)
    observed.udp_processes[4040] = "other"
    observed.publication_deadlines[("udp", 4040)] = 50
    queried = []
    def dump(family, protocol, states, *, port):
        queried.append((family, protocol, port))
        return iter(())

    monkeypatch.setattr(discovery, "_IS_LINUX", True)
    monkeypatch.setattr(discovery, "_CONTAINER_PORTS", {})
    monkeypatch.setattr(discovery, "_nldiag_dump", dump)
    fresh = discovery.refresh_groups(observed, {GROUP}, config=cfg.snapshot_config())
    assert queried == [(family, socket.IPPROTO_TCP, 8443) for family in (socket.AF_INET, socket.AF_INET6)]
    assert fresh.tcp == set() and not fresh.sockets and fresh.udp_processes == {4040: "other"}
    assert fresh.publication_deadlines == {("udp", 4040): 50}
    assert observed.tcp == {8443} and GROUP in observed.sockets


def test_activation_distinguishes_address_transport_and_non_internet_sockets(monkeypatch):
    records = (b"vsock::22 Stream sshd-vsock.socket sshd.service\n"
               b"0.0.0.0:443 Stream web.socket web.front.service\n"
               b"0.0.0.0:443 Datagram quic.socket quic.service\n"
               b"[::]:443 Stream web6.socket web6.service\n"
               b"*:123 Datagram one.socket one.service\n"
               b"*:123 Datagram two.socket two.service\n")
    monkeypatch.setattr(discovery.subprocess, "check_output", lambda *a, **kw: records)
    units = discovery._socket_units()
    assert discovery._socket_unit(units, "tcp", 443, "0.0.0.0") == "web.front"
    assert discovery._socket_unit(units, "tcp", 443, "::") == "web6"
    assert discovery._socket_unit(units, "udp", 443, "0.0.0.0") == "quic"
    assert discovery._socket_unit(units, "udp", 123, "::") == ""
    assert discovery._build_systemd_socket_map("udp") == {443: "quic"}
    assert not discovery._build_systemd_socket_map("tcp")


def test_config_withdrawal_fences_only_the_selected_group_until_fresh_proof(gate):
    gate.confirm(gate.snapshot(None), *sample(FIRST))
    assert gate.current(GROUP)
    gate.suspend({GROUP, ("sctp", 8443)})
    assert not gate.current(GROUP) and gate.current(("udp", 8443))
    observed, desired, result = sample(FIRST)
    result.unconfirmed["scopes"] = "write failed"
    gate.confirm(gate.snapshot(None), observed, desired, result)
    assert not gate.current(GROUP)
    gate.confirm(gate.snapshot({GROUP}), *sample(FIRST))
    assert gate.current(GROUP)
    gate.writable = False
    with pytest.raises(RuntimeError, match="read-only"):
        gate.suspend({GROUP})


@pytest.mark.parametrize("kernel_gate", [True, False])
def test_event_loss_rebuilds_the_inventory_and_fences_controller_only_grants(kernel_gate):
    registry = make_registry(FIRST)
    registry.events((Change(7, 1, ("udp", 4444), 1),), kernel_gate=kernel_gate)
    registry.lost(kernel_gate=kernel_gate)
    assert registry.take_delta() is None
    assert registry.events((Change(9, 2, GROUP, 1),), kernel_gate=kernel_gate)
    assert registry.pending is (not kernel_gate)
    backend = Mock()
    registry.suspend(backend)
    if kernel_gate:
        backend.suspend_admission.assert_not_called()
    else:
        backend.suspend_admission.assert_called_once_with({GROUP})


def test_owner_poll_detects_exec_inherited_fd_and_renumber_without_rebind(monkeypatch):
    from auto_xdp.discovery import ownership

    watched = ownership.OwnerWatch()
    observed = sample(FIRST)[0]
    pids = ["22"]
    contents = {"/proc/22/fd/3": "socket:[401]", "/proc/71/fd/6": "socket:[401]"}
    entries = Mock()
    entries.__enter__ = Mock(return_value=iter(()))
    entries.__exit__ = Mock(return_value=False)
    probe = Mock(return_value=entries)
    proc = SimpleNamespace(listdir=lambda _: pids, scandir=probe, readlink=contents.__getitem__)
    monkeypatch.setattr(ownership, "os", proc)
    monkeypatch.setattr(ownership, "_container_from_pid", lambda _: None)
    monkeypatch.setattr(ownership, "_pid_systemd_unit", lambda _: "")
    monkeypatch.setattr(ownership, "_pid_comm", lambda _: "web")
    assert not watched.changed(observed)
    assert not watched.changed(observed)
    probe.assert_called_once_with("/proc/22/fd")
    entries.__enter__.return_value = iter([SimpleNamespace(path="/proc/71/fd/6")])
    pids.append("71")
    assert watched.changed(observed)
    pids.pop()
    monkeypatch.setattr(ownership, "_pid_comm", lambda _: "changed")
    assert watched.changed(observed)
    monkeypatch.setattr(ownership, "_pid_comm", lambda _: "web")
    contents["/proc/22/fd/3"] = "socket:[777]"
    assert watched.changed(observed)
    assert not watched.changed(ObservedState())


def test_nat_hints_only_consume_kernel_updates_to_publication_tables():
    from auto_xdp.discovery import publications

    def event(table, kind=6):
        name = table + b"\0"
        attr = struct.pack("=HH", len(name) + 4, 1) + name
        body = bytes(4) + attr + bytes(-len(attr) % 4)
        return struct.pack("=IHHII", len(body) + 16, (10 << 8) | kind, 0, 1, 0) + body

    unrelated = event(b"auto_xdp")
    assert not publications._publication_change(unrelated)
    for table in (b"nat", b"netavark", b"docker-bridges"):
        assert publications._publication_change(unrelated + event(table))
    assert publications._publication_change(unrelated[:-1])
    sock = Mock()
    sock.recvfrom.side_effect = [(event(b"nat"), (77, 0)), (unrelated, (0, 0)), BlockingIOError()]
    assert not publications.drain_publications(sock)
    sock.recvfrom.side_effect = [(event(b"nat"), (0, 0)), BlockingIOError()]
    assert publications.drain_publications(sock)
