"""A reconcile that reused a container listing is followed by one that takes its own."""
from __future__ import annotations

from unittest import mock

import pytest

from auto_xdp import config as cfg, syncer as syncer_mod
from auto_xdp.discovery import listeners
from auto_xdp.discovery.notifications import Notification


@pytest.fixture
def runtimes(monkeypatch):
    """Counts the listings taken; each test says which runtimes are installed."""
    listings: list[str] = []
    installed = {"podman"}
    monkeypatch.setattr(listeners, "_CONTAINER_METADATA_UNTIL", 0.0)
    monkeypatch.setattr(listeners, "_container_inspect", lambda runtime: listings.append(runtime) or [])
    monkeypatch.setattr(listeners.shutil, "which", lambda name: f"/usr/bin/{name}" if name in installed else None)
    return listings, installed


def test_a_discovery_that_takes_its_own_listing_needs_no_other(runtimes):
    listings, _ = runtimes
    listeners._container_metadata()
    assert listings == ["docker", "podman"]
    assert listeners.container_listing_refresh_in() is None


def test_a_discovery_that_reuses_a_listing_says_when_it_ages_out(runtimes, monkeypatch):
    listings, _ = runtimes
    clock = [1000.0]
    monkeypatch.setattr(listeners.time, "monotonic", lambda: clock[0])
    listeners._container_metadata()
    clock[0] += 1.5
    listeners._container_metadata()
    assert len(listings) == 2
    assert listeners.container_listing_refresh_in() == pytest.approx(listeners._CONTAINER_METADATA_TTL - 1.5)
    clock[0] += 10.0
    assert listeners.container_listing_refresh_in() == 0.0
    # The discovery that follows lists again, and that settles it.
    listeners._container_metadata()
    assert len(listings) == 4
    assert listeners.container_listing_refresh_in() is None


def test_without_a_runtime_there_is_nothing_to_list_again(runtimes):
    listings, installed = runtimes
    installed.clear()
    listeners._container_metadata()
    listeners._container_metadata()
    assert listeners.container_listing_refresh_in() is None


def watch_sync_times(stale_for: list[float | None], *, seconds: float, events: tuple[float, ...] = (),
                     failing_round: int | None = None) -> list[float]:
    """When the daemon reconciles, in seconds after its first round.

    *stale_for* is what discovery reports after each round in turn, then None.
    """
    backend = mock.MagicMock()
    backend.last_apply_failures = 0
    backend.last_apply_result = None
    backend.is_stale.return_value = False
    backend.verify_kernel_state.return_value = 0
    backend.ensure_conntrack_activation.return_value = False
    clock = [100.0]
    synced: list[float] = []
    answers = iter(stale_for)

    def sync(*args, **kwargs):
        synced.append(round(clock[0] - 100.0, 3))
        if len(synced) == failing_round:
            raise syncer_mod.DiscoveryError("truncated dump")

    def wait(timeout):
        if clock[0] - 100.0 >= seconds:
            raise KeyboardInterrupt()
        before = clock[0] - 100.0
        clock[0] += max(timeout, 0.001)
        if any(before < at <= clock[0] - 100.0 for at in events):
            return Notification(clock[0], clock[0], True)
        return None

    notifications = mock.MagicMock()
    notifications.wait.side_effect = wait
    with mock.patch.object(syncer_mod, "open_backend", return_value=backend), \
         mock.patch.object(syncer_mod, "NotificationReceiver", return_value=notifications), \
         mock.patch.object(syncer_mod, "sync_once", side_effect=sync), \
         mock.patch.object(syncer_mod, "container_listing_refresh_in", side_effect=lambda: next(answers, None)), \
         mock.patch.object(cfg, "DEBOUNCE_SECONDS", 0.4):
        syncer_mod.watch(dry_run=False, backend_name="xdp", monotonic=lambda: clock[0], mode="enforce")
    return synced


def test_the_daemon_reconciles_again_when_a_reused_listing_has_aged_out():
    # Rounds: opening the backend (own listing), the event at 2 s (reused a
    # listing 3 s short of its age), the follow-up (own listing), then only
    # the periodic rounds.
    times = watch_sync_times([None, 3.0, None], seconds=70.0, events=(2.0,))
    assert times[:3] == [0.0, pytest.approx(2.0, abs=0.01), pytest.approx(5.0, abs=0.01)]
    assert [round(later - earlier) for earlier, later in zip(times[2:], times[3:])] == [30, 30]


def test_a_round_with_its_own_listing_schedules_nothing():
    times = watch_sync_times([None, None], seconds=40.0, events=(2.0,))
    assert times == [0.0, pytest.approx(2.0, abs=0.01), pytest.approx(32.0, abs=0.01)]


def test_a_failed_follow_up_is_retried_after_the_debounce_and_not_at_once():
    # A failed round reports nothing, so the follow-up must not stay due.
    times = watch_sync_times([None, 3.0], seconds=20.0, events=(2.0,), failing_round=3)
    assert times == [0.0, pytest.approx(2.0, abs=0.01), pytest.approx(5.0, abs=0.01), pytest.approx(5.4, abs=0.01)]
