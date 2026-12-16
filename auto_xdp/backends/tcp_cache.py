"""Size the TCP scope cache from sampled per-CPU slot activity."""
from __future__ import annotations

from dataclasses import dataclass, field
import logging

from auto_xdp import config as cfg
from auto_xdp.bpf.maps import BpfTcpCacheMap

log = logging.getLogger(__name__)

_SAMPLE_SECONDS = 5.0
_QUIET_SECONDS = 60.0


@dataclass
class TcpCacheSizer:
    """Only count changed slots. A single busy flow cannot fill the sample."""

    slots: int
    _previous: tuple[tuple[int, ...], ...] = field(default=(), repr=False)
    _last: float | None = None
    _quiet_since: float | None = None
    _busy: bool = False
    _ready: bool = False
    _error: str | None = None

    def confirmed(self, cache: BpfTcpCacheMap, now: float) -> None:
        # A new hash width selects different slots. Never compare samples
        # across two sizes, or restart the window on unrelated reconciles.
        if not self._ready:
            self._ready = True
            self.poll(cache, now)

    def poll(self, cache: BpfTcpCacheMap, now: float) -> bool:
        """Return true only when a new target needs normal reconciliation."""
        if not self._ready or (self._last is not None and now - self._last < _SAMPLE_SECONDS):
            return False
        last, self._last = self._last, now
        try:
            sample = cache.sample_activity(self.slots)
        except (OSError, ValueError) as exc:
            if self._error != str(exc):
                log.warning("Cannot sample TCP cache, retaining %d slots per CPU: %s", self.slots, exc)
            self._error = str(exc)
            self._previous = ()
            self._busy = False
            self._quiet_since = None
            return False
        self._error = None
        previous, self._previous = self._previous, sample
        if last is None or now - last > 2 * _SAMPLE_SECONDS or len(previous) != len(sample):
            self._busy = False
            self._quiet_since = None
            return False

        # All CPUs use the same hash width. Averages hide a saturated RX queue.
        active = max(sum(a != b for a, b in zip(old, new))
                     for old, new in zip(previous, sample))
        width = len(sample[0])
        busy = active * 4 >= width
        if active * 16 > width:
            self._quiet_since = None
        elif self._quiet_since is None:
            self._quiet_since = last

        if busy and self._busy and self.slots < cfg.TCP_CACHE_SIZES[-1]:
            target = self.slots * 2
        elif (self._quiet_since is not None and now - self._quiet_since >= _QUIET_SECONDS
              and self.slots > cfg.TCP_CACHE_SIZES[0]):
            target = self.slots // 2
        else:
            self._busy = busy
            return False

        log.info("TCP cache auto target %d -> %d slots per CPU, busiest sample %d/%d",
                 self.slots, target, active, width)
        self.slots = target
        self._previous = ()
        self._last = None
        self._ready = False
        return True
