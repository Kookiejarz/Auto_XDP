"""Bounded, read-only interface sampling for the terminal dashboard."""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from dataclasses import dataclass, replace
from pathlib import Path


NETWORK_HISTORY_SAMPLES = 240
MIN_GRAPH_INTERVAL = 0.1


def graph_interval_seconds(value: str | float) -> float:
    message = f"Graph interval must be a finite number of at least {MIN_GRAPH_INTERVAL:g} seconds"
    try:
        seconds = float(value)
    except ValueError:
        raise ValueError(message) from None
    if not math.isfinite(seconds) or seconds < MIN_GRAPH_INTERVAL:
        raise ValueError(message)
    return seconds


@dataclass(frozen=True)
class NetworkMetrics:
    iface: str = ""
    rx_bytes: int | None = None
    tx_bytes: int | None = None
    rx_bytes_rate: float | None = None
    tx_bytes_rate: float | None = None
    rx_packets_rate: float | None = None
    tx_packets_rate: float | None = None
    speed_mbps: int | None = None
    rx_history: tuple[float | None, ...] = ()
    tx_history: tuple[float | None, ...] = ()
    interval: float = 2.0


class NetworkSampler:
    def __init__(self, net_root: Path = Path("/sys/class/net")) -> None:
        self.net_root = net_root
        self._network: tuple[tuple[str, str], float, tuple[int, ...]] | None = None
        self._rx: deque[float | None] = deque(maxlen=NETWORK_HISTORY_SAMPLES)
        self._tx: deque[float | None] = deque(maxlen=NETWORK_HISTORY_SAMPLES)

    def _read(self, path: Path) -> str:
        return path.read_text(encoding="utf-8").strip()

    def sample(self, iface: str, now: float) -> NetworkMetrics:
        path = self.net_root / iface
        rates: tuple[float | None, ...] = (None,) * 4
        values: tuple[int, ...] | None = None
        speed = None
        try:
            identity = (iface, self._read(path / "ifindex"))
            values = tuple(int(self._read(path / "statistics" / name)) for name in (
                "rx_bytes", "tx_bytes", "rx_packets", "tx_packets",
            ))
            if min(values) < 0:
                raise ValueError("negative interface counter")
            previous = self._network
            if previous is not None and previous[0] == identity and now > previous[1]:
                elapsed = now - previous[1]
                rates = tuple((value - old) / elapsed if value >= old else None
                              for value, old in zip(values, previous[2]))
                if any(value is None for value in rates):
                    self._rx.clear()
                    self._tx.clear()
            else:
                self._rx.clear()
                self._tx.clear()
            self._network = (identity, now, values)
        except (OSError, ValueError):
            values = None
            self._network = None
        try:
            candidate = int(self._read(path / "speed"))
            if candidate > 0:
                speed = candidate
        except (OSError, ValueError):
            pass
        self._rx.append(rates[0])
        self._tx.append(rates[1])
        return NetworkMetrics(
            iface, values[0] if values else None, values[1] if values else None,
            rates[0], rates[1], rates[2], rates[3], speed, tuple(self._rx), tuple(self._tx),
        )


class NetworkMonitor:
    """Sample interface counters independently of the dashboard's inventory collector."""

    def __init__(self, interval: float) -> None:
        self._changed = threading.Condition()
        self._latest = NetworkMetrics(interval=graph_interval_seconds(interval))
        self._sampler = NetworkSampler()
        self._stopped = False
        self._thread = threading.Thread(target=self._run, name="auto-xdp-tui-network", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        with self._changed:
            self._stopped = True
            self._changed.notify()
        self._thread.join(timeout=1.0)

    def latest(self) -> NetworkMetrics:
        with self._changed:
            return self._latest

    def configure(self, *, iface: str | None = None, interval: float | None = None) -> None:
        with self._changed:
            current = self._latest
            iface = current.iface if iface is None else iface
            interval = current.interval if interval is None else interval
            if (iface, interval) != (current.iface, current.interval):
                # Each horizontal step represents the same interval on the same interface.
                self._latest = NetworkMetrics(iface=iface, interval=interval)
                self._sampler = NetworkSampler()
                self._changed.notify()

    def _run(self) -> None:
        while True:
            with self._changed:
                self._changed.wait_for(lambda: self._stopped or bool(self._latest.iface))
                if self._stopped:
                    return
                sampler, current = self._sampler, self._latest
            started = time.monotonic()
            reading = sampler.sample(current.iface, started)
            with self._changed:
                if sampler is self._sampler:
                    self._latest = replace(reading, interval=current.interval)
                    remaining = current.interval - (time.monotonic() - started)
                    self._changed.wait_for(lambda: self._stopped or sampler is not self._sampler,
                                           timeout=min(remaining, threading.TIMEOUT_MAX / 2))
