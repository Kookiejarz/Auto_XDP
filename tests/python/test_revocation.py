"""An admitted listener must not inherit ordinary listener churn backoff."""
from __future__ import annotations

import errno
import socket
import struct
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from auto_xdp import config as cfg, syncer
from auto_xdp.discovery import listeners
from auto_xdp.discovery.registry import CHECK_SECONDS, ListenerRegistry
from auto_xdp.policy import resolve_desired_state
from auto_xdp.state import AppliedState, ApplyResult, ObservedState, RuntimeEndpoint
from test_xdp_port_sync import FakeDiagSocket


TCP = ("tcp", 443, ("::", "0.0.0.0"), 42)
UDP = ("udp", 53, ("0.0.0.0",), 43)


def configuration(tcp=True):
    return cfg.parse_toml_config({
        "policy": {"mode": "enforce"},
        "zones": {"public": {"interfaces": []}},
        "subjects": {"web": {
            "resolve": {"systemd_unit": "web.service"},
            "exposure": {"public": {"tcp": {"ports": [443 if tcp else 444]}, "udp": {"ports": [53]}}},
        }},
    })


def sample(sockets=(TCP, UDP)):
    observed = ObservedState(listener_sockets=set(sockets))
    for proto, port, addresses, inode in sockets:
        for address in addresses:
            observed.endpoints.append(RuntimeEndpoint(
                proto, address, port, "wildcard", subject="web.service",
                attribution_state="exact", instance_id=str(inode)))
    desired = resolve_desired_state(observed, config=configuration())
    assert all(policy.allow for key, policy in desired.endpoint_policies.items() if key[3] == "public")
    admission = {key: "admitted" if p.allow else "closed" for key, p in desired.endpoint_policies.items()}
    return observed, desired, ApplyResult(applied=AppliedState(endpoint_admission=admission))


@pytest.mark.parametrize("sockets,groups", [
    ({UDP}, {("tcp", 443)}),                                       # close
    ({TCP, (*UDP[:3], 67)}, {("udp", 53)}),                        # rebinding
    ({TCP, UDP, (*TCP[:3], 64)}, {("tcp", 443)}),                  # new reuseport peer
    ({UDP, ("tcp", 443, ("::",), 42)}, {("tcp", 443)}),             # bind scope
    ({TCP, UDP, ("udp", 21000, ("0.0.0.0",), 90)}, set()),         # unrelated client
    (set(), {("tcp", 443), ("udp", 53)}),
])
def test_first_read_detects_only_changes_to_admitted_groups(sockets, groups):
    now = 0.0
    watch = ListenerRegistry(lambda: now)
    watch.remember(*sample())
    backend = Mock()
    read = Mock(return_value=frozenset(sockets))
    assert not watch.poll(read)
    read.assert_not_called()
    now += CHECK_SECONDS
    assert watch.poll(read) == bool(groups)
    assert read.call_args.kwargs["groups"] == {("tcp", 443), ("udp", 53)}
    watch.suspend(backend)
    watch.compare(frozenset(sockets))
    watch.suspend(backend)
    if groups:
        backend.suspend_admission.assert_called_once_with(groups)
    else:
        backend.suspend_admission.assert_not_called()


def test_missing_diagnostic_data_does_not_revoke_or_lose_a_later_close():
    now = 0.0
    watch = ListenerRegistry(lambda: now)
    watch.remember(*sample())
    read = Mock(side_effect=[None, OSError(errno.ENOBUFS, "full"), listeners.DiscoveryError("bad"), frozenset([TCP])])
    for expected in (False, False, False, True):
        now += CHECK_SECONDS
        assert watch.poll(read) is expected
    backend = Mock()
    watch.suspend(backend)
    backend.suspend_admission.assert_called_once_with({("udp", 53)})


def test_connected_udp_and_nat_only_publications_have_no_listener_poll():
    watch = ListenerRegistry(lambda: 0.0)
    observed, desired, result = sample()
    observed.listener_sockets.clear()
    watch.remember(observed, desired, result)
    assert watch.next_check is None
    watch.compare(frozenset())
    watch.grants_changed(configuration())
    assert not watch.pending
    watch.grants_changed(configuration(tcp=False))
    backend = Mock()
    watch.suspend(backend)
    backend.suspend_admission.assert_called_once_with({("tcp", 443)})


def test_suspension_failure_survives_partial_reconciliation():
    watch = ListenerRegistry(lambda: 0.0)
    watch.remember(*sample())
    watch.compare(frozenset([TCP]))
    backend = Mock()
    backend.suspend_admission.side_effect = [OSError("cannot write"), None]
    with pytest.raises(OSError):
        watch.suspend(backend)
    observed, desired, result = sample([TCP])
    result.unconfirmed["policy"] = "read failed"
    watch.remember(observed, desired, result)
    assert watch.pending
    watch.suspend(backend)
    assert not watch.pending
    assert backend.suspend_admission.call_count == 2
    backend.suspend_admission.assert_called_with({("udp", 53)})


@pytest.mark.parametrize("mode,dry_run", [("enforce", False), ("enforce", True), ("audit", False)])
def test_watch_suspends_before_discovery_and_never_uses_old_state_for_admission(monkeypatch, mode, dry_run):
    now = 0.0
    order = []
    observed, desired, result = sample()
    backend = SimpleNamespace(name="nftables", close=Mock(), last_apply_result=None,
                              suspend_admission=lambda groups: order.append(groups))
    receiver = Mock()

    def wait(timeout):
        nonlocal now
        assert timeout > 0
        now += timeout
        if now >= 1.5:
            raise KeyboardInterrupt()

    def sync(*args, **kwargs):
        order.append("discovery")
        if len(order) > 1:
            raise listeners.DiscoveryError("truncated dump")
        return {"observed": observed, "desired": desired, "apply_result": result}

    receiver.wait.side_effect = wait
    monkeypatch.setattr(syncer, "NotificationReceiver", lambda *a, **kw: receiver)
    monkeypatch.setattr(syncer, "open_backend", lambda *_: backend)
    monkeypatch.setattr(syncer, "listening_sockets", lambda **kw: frozenset([UDP, TCP] if now == 0 else [UDP]))
    monkeypatch.setattr(syncer, "container_listing_refresh_in", lambda: None)
    monkeypatch.setattr(syncer, "publication_refresh_in", lambda: None)
    monkeypatch.setattr(syncer, "sync_once", sync)
    monkeypatch.setattr(cfg, "DEBOUNCE_SECONDS", 0.4)
    syncer.watch(dry_run, "nftables", mode=mode, monotonic=lambda: now)
    if mode == "enforce" and not dry_run:
        assert order == ["discovery", {("tcp", 443)}, "discovery", "discovery"]
    else:
        assert order == ["discovery"]


@pytest.mark.parametrize("flags,payload", [(16, b""), (0, b"\x01"), (0, struct.pack("=i", -errno.ENOENT))])
def test_interrupted_dump_never_implies_an_empty_socket_table(monkeypatch, flags, payload):
    data = struct.pack("=IHHII", 16 + len(payload), 3, flags, 1, 0) + payload
    monkeypatch.setattr(socket, "AF_NETLINK", 16, raising=False)
    monkeypatch.setattr(socket, "socket", lambda *args: FakeDiagSocket(data))
    with pytest.raises(listeners.DiscoveryError):
        list(listeners._nldiag_dump(socket.AF_INET, socket.IPPROTO_TCP, 1))


def test_partial_apply_does_not_resuspend_a_confirmed_replacement():
    watch = ListenerRegistry(lambda: 0.0)
    watch.remember(*sample())
    replacement = (*UDP[:3], 999)
    watch.compare(frozenset([TCP, replacement]))
    assert watch.pending
    observed, desired, result = sample([TCP, replacement])
    result.unconfirmed["other"] = "unrelated map"
    watch.remember(observed, desired, result)
    watch.compare(frozenset([TCP, replacement]))
    assert not watch.pending


def test_admitted_sctp_is_rechecked_even_when_module_list_is_missing(monkeypatch):
    from auto_xdp.discovery import listener_check
    monkeypatch.setattr(listener_check, "sctp_diag_present", lambda: False)
    watch = ListenerRegistry(lambda: 0.0)
    observed, desired, result = sample([TCP])
    key = ("sctp", "0.0.0.0", 9000, "public")
    desired.endpoint_policies[key] = desired.endpoint_policies[("tcp", "0.0.0.0", 443, "public")]
    result.applied.endpoint_admission[key] = "admitted"
    observed.listener_sockets.add(("sctp", 9000, ("0.0.0.0",), 789))
    watch.remember(observed, desired, result)
    read = Mock(return_value=frozenset(observed.listener_sockets))
    check = listener_check.ListenerCheck(read)
    watch.compare(check.reconcile_started(require_sctp=watch.tracks_sctp))
    assert read.call_args.kwargs["sctp"] is True
    assert not watch.pending
