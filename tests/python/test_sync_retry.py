"""Watch must recover on an idle machine, even before its first notification."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from auto_xdp import config as cfg, syncer
from auto_xdp.state import AppliedState, ApplyResult


def watch_rounds(monkeypatch, sync, *, mode="enforce", backend=None, opener=None, limit=4):
    now = 0.0
    calls = []
    receiver = Mock()

    def wait(timeout):
        nonlocal now
        if len(calls) >= limit or now >= 100:
            raise KeyboardInterrupt
        assert timeout > 0
        now += timeout

    def sync_once(active, *args, **kwargs):
        if len(calls) >= limit:
            raise KeyboardInterrupt
        calls.append(now)
        sync(active, len(calls))

    receiver.wait.side_effect = wait
    monkeypatch.setattr(syncer, "NotificationReceiver", lambda *a, **kw: receiver)
    monkeypatch.setattr(syncer, "listening_sockets", lambda **kw: frozenset())
    monkeypatch.setattr(syncer, "container_listing_refresh_in", lambda: None)
    monkeypatch.setattr(syncer, "open_backend", opener or (lambda name: backend))
    monkeypatch.setattr(syncer, "sync_once", sync_once)
    monkeypatch.setattr(cfg, "DEBOUNCE_SECONDS", 0.5)
    syncer.watch(False, "auto", mode=mode, monotonic=lambda: now)
    return calls


@pytest.mark.parametrize("mode", ["enforce", "observe", "audit"])
def test_discovery_failure_waits_and_recovers_from_startup(monkeypatch, mode):
    backend = SimpleNamespace(close=Mock())

    def sync(active, attempt):
        assert active is (backend if mode == "enforce" else None)
        if attempt < 3:
            raise syncer.DiscoveryError("truncated dump")

    assert watch_rounds(monkeypatch, sync, mode=mode, backend=backend) == [0, 0.5, 1.5, 31.5]
    assert backend.close.call_count == int(mode == "enforce")


@pytest.mark.parametrize("during_open", [True, False])
def test_backend_error_closes_failed_instance_and_reopens(monkeypatch, during_open):
    first = SimpleNamespace(close=Mock())
    if during_open:
        first.start_background_refresh = Mock(side_effect=RuntimeError("cannot start"))
    second = SimpleNamespace(close=Mock())
    opener = Mock(side_effect=[first, second])

    def sync(active, attempt):
        if active is first:
            raise OSError("lost file descriptor")
        assert active is second

    calls = watch_rounds(monkeypatch, sync, opener=opener, limit=2)
    assert calls == ([5, 35] if during_open else [0, 0.5])
    first.close.assert_called_once()
    second.close.assert_called_once()


def test_first_transaction_failure_retries_without_an_optional_verifier(monkeypatch):
    backend = SimpleNamespace(close=Mock())

    def sync(active, attempt):
        active.last_apply_result = ApplyResult(unconfirmed={"target": "transaction failed"} if attempt < 3 else {})

    assert watch_rounds(monkeypatch, sync, backend=backend) == [0, 0.5, 1.5, 31.5]


def test_do_not_repeat_completed_map_readback_after_failure_or_periodic_sync(monkeypatch):
    backend = SimpleNamespace(close=Mock(), is_stale=Mock(return_value=False), verify_kernel_state=Mock())

    def sync(active, attempt):
        active.last_apply_result = ApplyResult(
            applied=AppliedState(evidence={"tcp_map": "confirmed", "udp_map": "confirmed",
                                           "endpoint_map": "confirmed"}),
            unconfirmed={"tcp_map": "corrected drift"} if attempt == 1 else {},
        )

    assert watch_rounds(monkeypatch, sync, backend=backend) == [0, 0.5, 30.5, 60.5]
    backend.verify_kernel_state.assert_not_called()
    assert backend.is_stale.called


def test_partial_readback_still_needs_verification(monkeypatch):
    backend = SimpleNamespace(close=Mock(), verify_kernel_state=Mock(return_value=0))

    def sync(active, attempt):
        active.last_apply_result = ApplyResult(
            applied=AppliedState(evidence={"tcp_map": "cached", "udp_map": "confirmed",
                                           "endpoint_map": "confirmed"}),
            unconfirmed={"tcp_map": "cached"} if attempt == 1 else {},
        )

    assert watch_rounds(monkeypatch, sync, backend=backend, limit=2) == [0, 0.5]
    backend.verify_kernel_state.assert_called_once()


@pytest.mark.parametrize("apply_failed", [True, False])
def test_verifier_read_error_schedules_retry_without_killing_watch(monkeypatch, apply_failed):
    backend = SimpleNamespace(close=Mock(), verify_kernel_state=Mock(side_effect=OSError("read failed")))

    def sync(active, attempt):
        active.last_apply_failures = int(apply_failed and attempt == 1)

    calls = watch_rounds(monkeypatch, sync, backend=backend, limit=3)
    assert calls == ([0, 0.5, 30.5] if apply_failed else [0, 30, 30.5])
    backend.close.assert_called_once()
