"""Dashboard chart and navigation. Drawing uses snapshots only."""
from __future__ import annotations

import curses
from dataclasses import dataclass
from typing import Any, Sequence

from auto_xdp.admin.formatting import human_bytes
from auto_xdp.tui.metrics import NETWORK_HISTORY_SAMPLES, NetworkMetrics
from auto_xdp.tui.traffic import _events_suppressed
from auto_xdp.tui.widgets import (
    _add, _box, _clip, _color, _panel_footer, _CP_BLUE, _CP_BORDER, _CP_CYAN, _CP_GREEN,
    _CP_MUTED, _CP_RED, _CP_YELLOW, graph_cell, selected_attr, _CP_GRAPH_RX, _CP_GRAPH_TX,
)


def _number(value: float | int | None) -> str:
    if value is None or value < 0:
        return "--"
    for divisor, suffix in ((1e9, "G"), (1e6, "M"), (1e3, "k")):
        if value >= divisor:
            return f"{value / divisor:.2f}{suffix}"
    return f"{value:.0f}"


def _bits(rate: float | None) -> str:
    if rate is None or rate < 0:
        return "--"
    bits = rate * 8
    for divisor, suffix in ((1e9, "Gb/s"), (1e6, "Mb/s"), (1e3, "kb/s")):
        if bits >= divisor:
            return f"{bits / divisor:.2f} {suffix}"
    return f"{bits:.0f} b/s"


SCROLL_STEPS = 4
SCROLL_FRAME_MS = 60


def _one_new_sample(old: tuple[float | None, ...], new: tuple[float | None, ...]) -> bool:
    retained = len(new) - 1
    return (retained > 0 and len(new) == min(len(old) + 1, NETWORK_HISTORY_SAMPLES)
            and new[:-1] == old[-retained:])


@dataclass
class TrafficScroll:
    current: NetworkMetrics | None = None
    previous: NetworkMetrics | None = None
    started: float = 0.0

    def frame(self, network: NetworkMetrics | None, now: float) -> int:
        """Animate a single appended reading. A reset, page change or missed sample jumps to live."""
        if network is not self.current:
            old = self.current
            self.previous = None
            # Fast sampling can deliver the next point before a full slide would finish.
            if (old is not None and network is not None and old.iface == network.iface
                    and old.interval == network.interval and network.interval >= SCROLL_STEPS * SCROLL_FRAME_MS / 1000
                    and (old.rx_history != network.rx_history or old.tx_history != network.tx_history)
                    and _one_new_sample(old.rx_history, network.rx_history)
                    and _one_new_sample(old.tx_history, network.tx_history)
                    and (network.rx_history[-1] is not None or network.tx_history[-1] is not None)):
                self.previous = old
            self.current = network
            self.started = now
        if self.previous is None:
            return SCROLL_STEPS
        step = min(SCROLL_STEPS, int((now - self.started) * 1000 / SCROLL_FRAME_MS))
        if step == SCROLL_STEPS:
            self.previous = None
        return step


def _dot_heights(history: tuple[float | None, ...], dots: int, height: int) -> tuple[list[int], float | None]:
    window = min(NETWORK_HISTORY_SAMPLES, dots)
    recent = history[-window:]
    peak = max((value for value in recent if value is not None), default=None)
    heights = [0] * (window - len(recent))
    for value in recent:
        # A measured zero draws one baseline dot; zero height means no reading.
        levels = round(value / peak * height * 4) if value is not None and peak else 0
        heights.append(max(1, levels) if value is not None else 0)
    if dots > window:
        # A fully populated history spans even an ultrawide terminal.
        heights = [heights[i * window // dots] for i in range(dots)]
    return heights, peak


def _scroll_height(old: int, new: int, step: int) -> int:
    # Each measured dot belongs to the nearest column while sliding. Paint its
    # full height there so a one-dot spike survives on the intermediate frames.
    nearest = old if step * 2 < SCROLL_STEPS else new
    if not old or not new:
        return nearest  # A missing sample moves as a gap.
    edge = round((old * (SCROLL_STEPS - step) + new * step) / SCROLL_STEPS)
    return max(nearest, edge)


def _graph(win: Any, y: int, width: int, height: int, history: tuple[float | None, ...],
           color: int, accent: int, *, downward: bool, previous: tuple[float | None, ...] = (),
           step: int = SCROLL_STEPS) -> float | None:
    """Draw two chronological samples per cell. The label always uses the measured peak."""
    if width < 1 or height < 1:
        return None
    dots = width * 2
    heights, peak = _dot_heights(history, dots, height)
    if previous and step < SCROLL_STEPS:
        old, _ = _dot_heights(previous, dots, height)
        heights = [_scroll_height(a, b, step) for a, b in zip(old, heights)]
    for row in range(height):
        distance = row if downward else height - 1 - row
        floor = distance * 4
        line = "".join(graph_cell(min(4, max(0, heights[i] - floor)), min(4, max(0, heights[i + 1] - floor)),
                                  downward=downward) for i in range(0, dots, 2))
        ink = accent if distance * 2 >= height - 1 else color
        _add(win, y + row, 2, line, _color(ink))
    return peak


def _draw_network(win: Any, network: NetworkMetrics, snap: Any, *,
                  previous: NetworkMetrics | None = None, step: int = SCROLL_STEPS) -> None:
    h, w = win.getmaxyx()
    # Between full frames this panel is repainted alone, over itself, and its
    # labels change width with the reading.
    win.erase()
    link = f" · {network.speed_mbps / 1000:g} Gb/s link" if network.speed_mbps else ""
    _box(win, f"Network / {network.iface or snap.iface}{link}", accent=_CP_CYAN)
    width = max(0, w - 4)
    plot_rows = max(0, h - 5)
    rx_h = (plot_rows + 1) // 2
    axis_y = 2 + rx_h
    rx_peak = _graph(win, 2, width, rx_h, network.rx_history, _CP_GRAPH_RX, _CP_CYAN, downward=False,
                     previous=previous.rx_history if previous else (), step=step)
    tx_peak = _graph(win, axis_y + 1, width, plot_rows - rx_h, network.tx_history,
                     _CP_GRAPH_TX, _CP_BLUE, downward=True, previous=previous.tx_history if previous else (), step=step)
    _add(win, axis_y, 2, "─" * width, _color(_CP_BORDER))
    _add(win, axis_y, 2, "0 ", _color(_CP_MUTED))
    _add(win, axis_y, w - 6, " now", _color(_CP_MUTED))
    for y, label, rate, pps, total, peak, color in (
        (1, "RX", network.rx_bytes_rate, network.rx_packets_rate, network.rx_bytes, rx_peak, _CP_CYAN),
        (h - 2, "TX", network.tx_bytes_rate, network.tx_packets_rate, network.tx_bytes, tx_peak, _CP_BLUE),
    ):
        _add(win, y, 2, f"{label}  {_bits(rate):>13}", _color(color) | curses.A_BOLD)
        if w >= 58:
            _add(win, y, 23, f"{_number(pps):>7} pps", _color(_CP_MUTED))
        if w >= 78:
            size = human_bytes(total) if total is not None else "--"
            _add(win, y, w - 20, f"total {size}", _color(_CP_MUTED))
            _add(win, y, 38, _clip(f"peak {_bits(peak)}", w - 58), _color(_CP_MUTED))
        else:
            label_peak = f"peak {_bits(peak)}"
            _add(win, y, w - 2 - len(label_peak), label_peak, _color(_CP_MUTED))
    samples = min(max(len(network.rx_history), len(network.tx_history)), NETWORK_HISTORY_SAMPLES, width * 2)
    note = f"g interval {network.interval:g}s · {samples} {'sample' if samples == 1 else 'samples'}"
    _panel_footer(win, note, key="v", action="sources", attr=_color(_CP_MUTED))


_PAGES = (
    ("o", "Overview", "overview"), ("v", "Sources", "traffic"),
    ("e", "Events", "events"), ("c", "Health", "cookie"),
    ("m", "Maps", "maps"), ("a", "Audit", "audit"), ("p", "Requests", "approvals"),
    ("h", "Handlers", "handlers"),
)


def page_tabs(width: int) -> list[tuple[int, str, str]]:
    short = {"Overview": "Home", "Requests": "Reqs"} if width < 90 else {}
    result = []
    x = 1
    texts = [f" {key} {short.get(label, label)} " for key, label, _ in _PAGES]
    for (_, _, target), text in zip(_PAGES, texts):
        result.append((x, text, target))
        x += len(text)
    return result


def _policy_badge(snap: Any) -> tuple[str, int]:
    mode = snap.policy_mode
    if mode in {"audit", "observe"}:
        if snap.backend == "inactive":
            return f"Mode {mode.upper()} | not filtering", _CP_YELLOW
        return f"Mode {mode.upper()} | check backend", _CP_RED
    if mode == "enforce":
        active = snap.backend == "nftables" or (
            snap.backend == "xdp" and bool(snap.attach_targets)
            and all(value in {"xdp native", "xdp generic", "xdp offload"} for _, value in snap.attach_targets)
        )
        return ("Mode ENFORCE | filtering", _CP_GREEN) if active else ("Mode ENFORCE | not active", _CP_RED)
    return "Mode UNKNOWN | check config", _CP_RED


def health_issues(snap: Any, relay: Any = None) -> list[str]:
    """What an operator should look at, most serious first. Empty means nothing known is wrong.

    The mode badge already says whether filtering is active; this covers what
    it cannot: protection that failed to come up, and views that are blind.
    """
    issues: list[str] = []
    if getattr(snap, "protection_error", ""):
        issues.append(snap.protection_error)
    for row in getattr(getattr(snap, "handlers", None), "rows", ()):
        module = getattr(row, "module", None)
        if module is not None and (module.error or module.build_error):
            issues.append(f"module {row.name}: last build or check failed")
    runtime = getattr(snap, "cookie_runtime", None)
    if getattr(snap, "cookie_configured", None) and runtime is not None and not runtime[0]:
        issues.append("SYN cookie configured but not active")
    if getattr(snap, "audit_status", ""):
        issues.append(snap.audit_status)
    if _events_suppressed(snap):
        issues.append("packet events off")
    elif snap.backend == "xdp":
        lost = snap.rates.get("EVENT_LOST", (None, None))[0]
        if lost:
            issues.append("packet events are being lost")
        # Counters stay exact under a flood; the drop list is then a sample.
        # Sampled allow events are normal on a busy server and not reported.
        if snap.rates.get("EVENT_RATE_LIMITED", (None, None))[0]:
            issues.append("packet events are rate-limited")
        status = getattr(relay, "status", "relay: connected")
        if status != "relay: connected":
            issues.append("relay " + status.removeprefix("relay: "))
    return issues


def _draw_header(stdscr: Any, snap: Any, page: str, clock: str, issues: Sequence[str] | None = None) -> None:
    _, w = stdscr.getmaxyx()
    _add(stdscr, 0, 1, "AUTO XDP", _color(_CP_CYAN) | curses.A_BOLD)
    badge, badge_color = _policy_badge(snap)
    _add(stdscr, 0, 12, badge, _color(badge_color) | curses.A_BOLD)
    identity = snap.hostname or snap.attach_target or snap.iface
    identity_x = 14 + len(badge)
    right = w - len(clock) - 4
    if issues is None:
        issues = health_issues(snap)
    # One place answers "is anything wrong?": the first issue and how many there are.
    # "OK" is claimed only next to a green badge; a host that is not filtering
    # (by design in audit mode, or by fault) is not described as fine.
    health = (f"▲ {issues[0]}" + (f" (+{len(issues) - 1} more)" if len(issues) > 1 else "") if issues
              else "● OK" if badge_color == _CP_GREEN else "")
    health = _clip(health, max(0, right - identity_x) + 1)
    health_x = right - len(health)
    if health:
        serious = bool(getattr(snap, "protection_error", ""))
        color = _CP_GREEN if not issues else _CP_RED if serious else _CP_YELLOW
        _add(stdscr, 0, health_x, health, _color(color) | (curses.A_BOLD if issues else 0))
    _add(stdscr, 0, identity_x, identity[:max(0, health_x - 2 - identity_x)], _color(_CP_MUTED))
    _add(stdscr, 0, max(0, w - len(clock) - 2), clock, _color(_CP_MUTED))
    for x, text, target in page_tabs(w):
        active = target == page
        _add(stdscr, 1, x, text, (selected_attr() | curses.A_BOLD) if active else _color(_CP_MUTED))


def _draw_footer(stdscr: Any, snap: Any, error: str, focus: str, page: str, *,
                 mouse_enabled: bool = False, copy_mode: bool = False) -> None:
    h, w = stdscr.getmaxyx()
    if copy_mode:
        text = " COPY MODE · screen paused · drag to select · F2 resume · q quit"
        _add(stdscr, h - 1, 0, text.ljust(max(0, w - 1)), selected_attr())
        return
    if error:
        _add(stdscr, h - 1, 1, error, _color(_CP_RED) | curses.A_BOLD)
        return
    if page == "overview":
        text = f" tab focus: {focus}  ↑↓ scroll  enter filter  F2 copy  q quit"
    else:
        text = " ↑↓ scroll  PgUp/PgDn page  F2 copy  o overview  q quit"
    if mouse_enabled:
        text = (f" tab focus: {focus}  click tabs  wheel/↑↓  F2 copy  q quit" if page == "overview"
                else " click tabs  wheel/↑↓  F2 copy  o overview  q quit")
    _add(stdscr, h - 1, 0, text, _color(_CP_MUTED))
    if w >= 110:
        status = snap.status or "collecting"
        _add(stdscr, h - 1, max(0, w - len(status) - 2), status, _color(_CP_MUTED))
