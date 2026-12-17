"""Dashboard chart and navigation. Drawing uses snapshots only."""
from __future__ import annotations

import curses
import os
import platform
from dataclasses import dataclass
from typing import Any, Sequence

from auto_xdp.admin.formatting import human_bytes
from auto_xdp.tui.health import cookie_scroll_limit
from auto_xdp.tui.layout import header_rows
from auto_xdp.tui.maps import _cells, _field
from auto_xdp.tui.metrics import NETWORK_HISTORY_SAMPLES, NetworkMetrics
from auto_xdp.tui.traffic import _events_suppressed
from auto_xdp.tui.widgets import (
    _add, _box, _clip, _color, _panel_footer, _CP_BLUE, _CP_BORDER, _CP_CYAN, _CP_GREEN,
    _CP_BAR, _CP_BAR_OK, _CP_BAR_WARN, _CP_BAR_ERROR, bar_end,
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
    note = f"{network.interval:g}s · {samples} {'sample' if samples == 1 else 'samples'}"
    _panel_footer(win, note, attr=_color(_CP_MUTED))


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


_ATTACHED_MODES = {"xdp native", "xdp generic", "xdp offload"}
_BINDING_ISSUES = {
    "incomplete": "incomplete binding", "unverified": "unverified binding", "unknown": "binding state unknown",
    "configured": "configured without a live binding", "no map": "dispatch map missing",
}


def _policy_badge(snap: Any) -> tuple[str, int]:
    mode = snap.policy_mode
    if mode in {"audit", "observe"}:
        if snap.backend == "inactive":
            return f"Mode {mode.upper()} | not filtering", _CP_YELLOW
        return f"Mode {mode.upper()} | check backend", _CP_RED
    if mode == "enforce":
        active = snap.backend == "nftables" or (
            snap.backend == "xdp" and bool(snap.attach_targets)
            and all(value in _ATTACHED_MODES for _, value in snap.attach_targets)
        )
        return ("Mode ENFORCE | filtering", _CP_GREEN) if active else ("Mode ENFORCE | not active", _CP_RED)
    return "Mode UNKNOWN | check config", _CP_RED


@dataclass(frozen=True)
class HealthItem:
    text: str
    page: str
    hint: str
    module_id: str = ""


def health_items(snap: Any, relay: Any = None) -> list[HealthItem]:
    """Rank observations from the current snapshot. Each destination is a read-only first step."""
    issues: list[HealthItem] = []
    backend = snap.backend
    mode = getattr(snap, "policy_mode", "unknown")
    if getattr(snap, "protection_error", ""):
        issues.append(HealthItem(snap.protection_error, "overview", "Check the backend and interfaces in Protection."))
    elif mode == "enforce" and backend == "xdp":
        targets = getattr(snap, "attach_targets", ())
        uncertain = [f"{name} ({state})" for name, state in targets if state not in _ATTACHED_MODES]
        if uncertain or not targets:
            detail = ", ".join(uncertain) or "no interfaces reported"
            issues.append(HealthItem(f"XDP attachment unconfirmed: {detail}", "overview",
                                     "Check the attachment mode on each managed interface."))
    elif mode == "enforce" and backend == "inactive":
        issues.append(HealthItem(_policy_badge(snap)[0], "overview", "Check the controller and configured interfaces."))
    elif mode in {"audit", "observe"} and backend in {"xdp", "nftables"}:
        issues.append(HealthItem(f"{backend} detected in {mode} mode", "overview",
                                 "Compare the configured mode with the backend in Protection."))

    # One module may have several bindings. An available module, an unbound
    # program pin or an inactive backend alone does not imply a failed load.
    reported: set[str] = set()
    for row in getattr(getattr(snap, "handlers", None), "rows", ()):
        module = getattr(row, "module", None)
        if module is None or module.id in reported:
            continue
        if module.error or module.build_error:
            issues.append(HealthItem(f"module {module.name}: last build or check failed", "handlers",
                                     "Open the module and press e to read the error.", module.id))
        elif backend == "xdp" and mode == "enforce" and row.state in _BINDING_ISSUES:
            issues.append(HealthItem(f"{module.name}: {_BINDING_ISSUES[row.state]}", "handlers",
                                     "Refresh with r and check the hook and program ID.", module.id))
        else:
            continue
        reported.add(module.id)
    runtime = getattr(snap, "cookie_runtime", None)
    if getattr(snap, "cookie_configured", None) and runtime is not None and not runtime[0]:
        issues.append(HealthItem("SYN cookie configured but not active", "cookie",
                                 "Compare the runtime and saved settings, then check both hooks in Handlers."))
    if getattr(snap, "audit_status", ""):
        if snap.audit_status.startswith("approvals:"):
            issues.append(HealthItem(snap.audit_status, "approvals", "Check access to the request store."))
        else:
            issues.append(HealthItem(snap.audit_status, "audit", "Check listener discovery and workload identity."))
    if backend == "xdp" and _events_suppressed(snap):
        issues.append(HealthItem("packet events off", "events",
                                 "Check the packet recording setting and under-attack mode."))
    elif backend == "xdp":
        lost = snap.rates.get("EVENT_LOST", (None, None))[0]
        if lost:
            issues.append(HealthItem("packet events are being lost", "cookie",
                                     "Compare BPF event loss and relay queue loss."))
        # Counters stay exact under a flood; the drop list is then a sample.
        # Sampled allow events are normal on a busy server and not reported.
        if snap.rates.get("EVENT_RATE_LIMITED", (None, None))[0]:
            issues.append(HealthItem("packet events are rate-limited", "cookie",
                                     "Use packet counters for totals during sampling."))
        status = getattr(relay, "status", "relay: connected")
        if status != "relay: connected":
            issues.append(HealthItem("relay " + status.removeprefix("relay: "), "events",
                                     "Check the event relay and its socket connection."))
    return issues


def health_issues(snap: Any, relay: Any = None) -> list[str]:
    return [item.text for item in health_items(snap, relay)]


def system_label() -> str:
    """Identify the machine running the TUI, even outside a terminal multiplexer."""
    try:
        release = platform.freedesktop_os_release()
    except OSError:
        return platform.system() or "Host"
    name = "RHEL" if release.get("ID") == "rhel" else release.get("NAME", "Linux")
    return f"{name} {release.get('VERSION_ID', '')}".strip()


_ACTIONS = (("/ Find", ord("/")), ("! Issues", ord("!")), ("F2 Copy", curses.KEY_F2), ("q Quit", ord("q")))
_ACTION_TEXT = "  ".join(label for label, _ in _ACTIONS)


def action_position(width: int) -> tuple[int, int]:
    """Share hit boxes with the mouse handler. Wide terminals fit a clock to the right."""
    wide = header_rows(width) == 2
    return (0 if wide else 2), width - len(_ACTION_TEXT) - (11 if wide else 2)


def action_key(width: int, x: int, y: int) -> int | None:
    row, start = action_position(width)
    if y == row:
        for text, key in _ACTIONS:
            if start <= x < start + len(text):
                return key
            start += len(text) + 2
    return None


def _shortcuts(page: str, focus: str, filtered: bool, detail: bool, map_bytes: bool,
               all_handlers: bool, readonly: bool) -> tuple[str, ...]:
    if page == "overview":
        action = "Enter clear" if filtered else "Enter events"
        if focus == "ports":
            return ("Tab focus", "↑↓", action, "t/u TCP/UDP", "g interval")
        if focus == "events" and filtered:
            return ("Tab focus", "↑↓ scroll", "Enter clear", "g interval")
        return ("Tab focus", "↑↓ scroll", "g interval")
    if page == "handlers":
        return ("f active" if all_handlers else "f show all", "Enter open", "r refresh",
                "" if readonly else "i install", "↑↓ select")
    if page == "approvals":
        if readonly:
            return ("Read-only", "↑↓ select", "PgUp/PgDn")
        return ("Enter approve", "d reject", "x revoke", "n new")
    if page == "audit":
        return ("Read-only" if readonly else "Enter approve", "↑↓ select", "PgUp/PgDn")
    if page == "events":
        return ("d compact" if detail else "d details", "Enter clear" if filtered else "", "↑↓ scroll", "PgUp/PgDn")
    if page == "maps":
        return ("b units" if map_bytes else "b bytes", "↑↓ scroll", "PgUp/PgDn")
    return ("↑↓ scroll", "PgUp/PgDn")


def _draw_header(stdscr: Any, snap: Any, page: str, clock: str, issues: Sequence[str] | None = None,
                 *, focus: str = "ports", filtered: bool = False, detail: bool = False, map_bytes: bool = False,
                 all_handlers: bool = False, message: str = "") -> None:
    """One status strip, one navigation row, and a separate key row only on narrow terminals."""
    h, w = stdscr.getmaxyx()
    action_y, action_x = action_position(w)
    preview = getattr(snap, "preview", False)
    readonly = preview or os.geteuid() != 0
    bar = _color(_CP_BAR)
    badge, color = _policy_badge(snap)
    if issues is None:
        issues = health_issues(snap)
    more = f" (+{len(issues) - 1} more)" if len(issues) > 1 else ""
    problem = (f"▲ {issues[0]}" if issues and issues[0] != badge else "")
    health = problem or ("● OK" if color == _CP_GREEN and not issues else "")
    badge = badge.removeprefix("Mode ")
    # Keep the interface and read-only marker visible before optional host details.
    end = action_x - 2 if action_y == 0 else w - 11
    host = snap.hostname.split(".")[0] if not preview and w >= 140 else ""
    iface = _field(snap.iface or "-", 15).rstrip()
    identity = [getattr(snap, "system", "") or "Linux", iface]
    if host:
        identity.insert(1, host)
    label = " | ".join(identity)
    suffix = " | READ-ONLY PREVIEW" if preview else " | READ-ONLY" if readonly else ""
    budget = end - len(badge) - len(suffix) - len(more) - 6
    reserve = min(21 if problem else 5, _cells(health))
    if preview and budget < _cells(iface) + reserve:
        suffix = " | RO PREVIEW"
        budget += 7
    if host and _cells(label) > budget - reserve:
        label = " | ".join((identity[0], iface))
    if _cells(label) > budget - reserve:
        label = iface
    label = _field(label, max(1, budget - min(9, reserve))).rstrip() + suffix
    colors = {_CP_GREEN: _CP_BAR_OK, _CP_YELLOW: _CP_BAR_WARN, _CP_RED: _CP_BAR_ERROR}
    x = 0

    def segment(text: str, attr: int = bar) -> None:
        nonlocal x
        if text:
            _add(stdscr, 0, x, text, attr)
            x += _cells(text)

    segment(f" {label}  ", bar | curses.A_BOLD)
    segment(badge, _color(colors[color]) | curses.A_BOLD)
    segment("  ")
    health = _field(health, max(0, end - x - len(more))).rstrip() + more
    tint = _CP_BAR_ERROR if getattr(snap, "protection_error", "") or color == _CP_RED else _CP_BAR_WARN if issues else _CP_BAR_OK
    segment(health, _color(tint) | curses.A_BOLD)
    if action_y == 0:
        segment(" " * (action_x - x))
        segment(_ACTION_TEXT, bar | curses.A_BOLD)
    segment(" " * (w - 9 - x))
    bar_end(stdscr, w - 9, clock + " ", bar)
    tabs = page_tabs(w)
    for start, text, target in tabs:
        active = target == page
        _add(stdscr, 1, start, text, (selected_attr() | curses.A_BOLD) if active else _color(_CP_MUTED))
    start = 1 if action_y else tabs[-1][0] + len(tabs[-1][1]) + 1
    right = action_x - 2 if action_y else w - 1
    if action_y:
        _add(stdscr, action_y, action_x, _ACTION_TEXT, _color(_CP_CYAN) | curses.A_BOLD)
    if page == "cookie" and not message and not cookie_scroll_limit(snap, h - header_rows(w)):
        return
    hints = ""
    for label in _shortcuts(page, focus, filtered, detail, map_bytes, all_handlers, readonly):
        candidate = (hints + "  " + label).strip()
        if _cells(candidate) <= right - start:
            hints = candidate
    if message:
        _add(stdscr, action_y or 1, start, _field(message, right - start), _color(_CP_YELLOW) | curses.A_BOLD)
    else:
        _add(stdscr, action_y or 1, start if action_y else right - _cells(hints), hints, _color(_CP_CYAN))


def _draw_copy_bar(stdscr: Any) -> None:
    width = stdscr.getmaxyx()[1]
    text = " COPY MODE · screen paused · drag to select · F2 resume · q quit"
    if width >= 80:
        bar_end(stdscr, 0, text.ljust(width), selected_attr())
