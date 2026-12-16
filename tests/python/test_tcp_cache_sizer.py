"""Deterministic clock and per-CPU activity for the TCP cache controller."""
from unittest.mock import Mock

import pytest

from auto_xdp.backends.tcp_cache import TcpCacheSizer


def activity(value, n=64):
    return ((value,) * n + (0,) * (64 - n), (0,) * 64)


def start(slots=256):
    cache = Mock()
    cache.sample_activity.return_value = activity(0)
    sizer = TcpCacheSizer(slots)
    sizer.confirmed(cache, 0)
    return sizer, cache


def test_cache_pressure_requires_two_full_intervals_and_an_acknowledged_resize():
    sizer, cache = start()
    cache.sample_activity.return_value = activity(1, 16)
    assert not sizer.poll(cache, 4.99)
    cache.sample_activity.assert_called_once_with(256)
    assert not sizer.poll(cache, 5)
    assert not sizer.poll(cache, 10)  # unchanged counters interrupt a spike
    cache.sample_activity.return_value = activity(2, 16)
    assert not sizer.poll(cache, 15)
    cache.sample_activity.return_value = activity(3, 16)
    assert sizer.poll(cache, 20) and sizer.slots == 512
    # An allocation retry must not collect from the wrong hash width.
    assert not sizer.poll(cache, 25) and cache.sample_activity.call_count == 5
    sizer.confirmed(cache, 26)
    cache.sample_activity.assert_called_with(512)
    cache.sample_activity.return_value = activity(4, 16)
    assert not sizer.poll(cache, 31)


def test_cache_activity_counts_slots_even_at_wrap_and_ignores_a_single_hot_flow():
    sizer, cache = start()
    for tick in range(1, 15):
        cache.sample_activity.return_value = activity(tick * 1000000, 1)
        assert not sizer.poll(cache, tick * 5)
    cache.sample_activity.return_value = activity(0xffffffff, 16)
    assert not sizer.poll(cache, 75)
    cache.sample_activity.return_value = activity(0, 16)
    assert sizer.poll(cache, 80) and sizer.slots == 512


def test_low_activity_needs_a_continuous_minute_and_never_drops_below_minimum():
    sizer, cache = start(512)
    for tick in range(1, 12):
        cache.sample_activity.return_value = activity(tick, 4)
        assert not sizer.poll(cache, tick * 5)
    cache.sample_activity.return_value = activity(12, 5)  # break the quiet interval
    assert not sizer.poll(cache, 60)
    for tick in range(13, 24):
        assert not sizer.poll(cache, tick * 5)
    assert sizer.poll(cache, 120) and sizer.slots == 256
    sizer.confirmed(cache, 120)
    for tick in range(25, 45):
        assert not sizer.poll(cache, tick * 5)


@pytest.mark.parametrize("fault", [OSError("missing page"), ValueError("CPU mask")])
def test_bad_reads_or_long_gaps_never_count_as_idle_or_preserve_old_pressure(fault):
    sizer, cache = start(1024)
    cache.sample_activity.return_value = activity(1)
    assert not sizer.poll(cache, 5)
    cache.sample_activity.side_effect = fault
    assert not sizer.poll(cache, 10)
    cache.sample_activity.side_effect = None
    cache.sample_activity.return_value = activity(2)
    assert not sizer.poll(cache, 15)
    cache.sample_activity.return_value = activity(3)
    assert not sizer.poll(cache, 20)
    assert not sizer.poll(cache, 25)
    assert not sizer.poll(cache, 100)
    assert not sizer.poll(cache, 105)
    assert sizer.slots == 1024


def test_growth_is_bounded_under_sustained_load():
    sizer, cache = start(4096)
    for tick in range(1, 10):
        cache.sample_activity.return_value = activity(tick)
        assert not sizer.poll(cache, tick * 5)
    assert sizer.slots == 4096
