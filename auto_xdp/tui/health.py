"""Runtime switches and observation health from the current snapshot only."""
from __future__ import annotations

import curses
from typing import Any

from auto_xdp.telemetry.relay_client import RelayClient
from auto_xdp.telemetry.traffic import cookie_counters, counter_value
from auto_xdp.tui.layout import Column, table_columns, table_line
from auto_xdp.tui.maps import _field
from auto_xdp.tui.widgets import (
    _add, _add_whole, _box, _color, _CP_BLACK_ON_GREEN, _CP_BLACK_ON_YELLOW, _CP_BORDER, _CP_CYAN,
    _CP_MUTED, _CP_WHITE_ON_RED, _CP_YELLOW, selected_attr,
)


_COOKIE_LABELS = {
    "CHALLENGE": "Challenges started", "SENT": "SYN-ACKs sent", "VALID": "Valid ACKs",
    "INVALID": "Invalid ACKs", "BUDGET_DROP": "Combined budget drops", "HELPER_ERROR": "Generation errors",
    "TAILCALL_MISS": "Tail-call misses", "SYN_GUARD_SHED_ENTER": "Load shedding entries",
    "PORT_BUDGET_DROP": "Port budget drops", "ACK_BUDGET_DROP": "ACK budget drops",
    "PACKET_INVALID": "Invalid packets", "ADJUST_ERROR": "Resize errors",
    "STATE_STORE_ERROR": "State storage errors", "HANDOFF_ATTEMPT": "TC handoff attempts",
    "HANDOFF_SUCCESS": "TC handoffs assigned", "HANDOFF_NO_LISTENER": "No matching listener",
    "HANDOFF_ERROR": "TC handoff errors",
}


def _cookie_capacity(height: int, snap: Any = None) -> int:
    # Keep the status row visible even on the smallest scrollable health page.
    observer = getattr(snap, "listeners", None)
    reserve = int(observer is not None and observer.source != "inactive")
    return max(1, height - 15 - reserve)


def cookie_scroll_limit(snap: Any, height: int) -> int:
    runtime = getattr(snap, "cookie_runtime", None)
    if not runtime or not runtime[0]:
        return 0
    return max(0, len(cookie_counters(snap.stats)) - _cookie_capacity(height, snap))


def _switch(value: bool | None) -> str:
    return "UNKNOWN" if value is None else "ON" if value else "OFF"


def _status(win: Any, y: int, label: str, state: str, note: str, *, alert: bool = False) -> None:
    w = win.getmaxyx()[1]
    _add(win, y, 2, label, _color(_CP_CYAN) | curses.A_BOLD)
    healthy = state in {"ON", "CONNECTED", "READY", "KERNEL", "EVENTS"} or state.endswith(" LOADED")
    attr = (_color(_CP_WHITE_ON_RED) if alert else _color(_CP_BLACK_ON_GREEN) if healthy
            else selected_attr() if state == "OFF" else _color(_CP_BLACK_ON_YELLOW))
    _add(win, y, 23, f" {_field(state, 12).rstrip()} ", attr | curses.A_BOLD)
    _add(win, y, 38, _field(note, w - 40).rstrip(), _color(_CP_YELLOW if alert else _CP_MUTED))


def _metrics(win: Any, y: int, items: list[tuple[str, Any]], step: int) -> None:
    """Two columns of readings. Keep the right edges of counts aligned."""
    w = win.getmaxyx()[1]
    width = min(48, (w - 10) // 2)
    for i, (label, raw) in enumerate(items):
        x = w // 2 + 2 if i % 2 else 3
        digits = str(raw)
        value = f"{int(digits):,}" if len(digits) <= 20 and digits.isdecimal() else "unknown"
        cells = min(len(value), width - 12)
        line = _field(label, width - cells - 1) + " " + _field(value, cells, right=True)
        _add(win, y + (i // 2) * step, x, line)


def _draw_counters(win: Any, snap: Any, scroll: int) -> int:
    """Draw active guard settings and counters. Return the first free row."""
    h, w = win.getmaxyx()
    runtime = snap.cookie_runtime
    adaptive = getattr(snap, "cookie_adaptive", None)
    mode = "nominal" if adaptive is None else "adaptive" if adaptive else "static"
    _add_whole(win, 3, 2, (f"Auto {mode}  challenge {'<=' if adaptive else ''}{runtime[1]}%",
                          f"  shed {runtime[2]}%", f"  ACK {runtime[3]}/s", f"  cooldown {runtime[4] / 1e9:g}s"),
               _color(_CP_MUTED))
    columns = table_columns(w - 4, (Column("name", 27, 4), Column("count", 21, 1, True), Column("rate", 12, 1, True)))
    _add(win, 4, 2, table_line(columns, dict(name="SYN COOKIE", count="COUNT", rate="RATE")), _color(_CP_MUTED))
    rows = cookie_counters(snap.stats)
    visible = min(len(rows), _cookie_capacity(h, snap))
    scroll = min(max(scroll, 0), max(0, len(rows) - visible))
    for i, (name, count, rate) in enumerate(rows[scroll:scroll + visible], 5):
        key = name.removeprefix("SYN_COOKIE_")
        _add(win, i, 2, table_line(columns, dict(name=_COOKIE_LABELS.get(key, key),
                                                count=str(count) if count is not None else "unknown", rate=rate)))
    _add(win, h - 1, 2, f" {scroll + 1}-{scroll + visible}/{len(rows)} · Counts overlap · "
         "VALID and TC assignment != application accept ", _color(_CP_MUTED))
    return 5 + visible


def _draw_cookie(win: Any, snap: Any, relay: RelayClient, scroll: int = 0, geoip: Any = None) -> None:
    h, w = win.getmaxyx()
    _box(win, f"Health / {snap.backend.upper()}")
    runtime = getattr(snap, "cookie_runtime", None)
    actual = None if runtime is None else bool(runtime[0])
    config = getattr(snap, "cookie_configured", None)
    conflict = actual is not None and config is not None and actual != config
    note = f"Config {_switch(config)}"
    if conflict:
        note += " · Kernel mismatch"
    elif actual is None:
        note += " · Runtime unavailable"
    elif config is not None:
        note = ""
    top = 2 if not actual and h >= 24 else 1
    _status(win, top, "SYN Cookie   Runtime", _switch(actual), note, alert=conflict)
    inventory = getattr(snap, "handlers", None)
    handlers = inventory.loaded_modules() if inventory is not None else []
    if handlers:
        _status(win, top + 1, "Handlers", f"{len(handlers)} LOADED", " · ".join(handlers))
    first_free = _draw_counters(win, snap, scroll) if actual else top + 2
    observer = getattr(snap, "listeners", None)
    if observer and observer.source != "inactive" and first_free + 11 <= h:
        state = "KERNEL" if observer.kernel_guard else observer.source.upper()
        detail = (f"TCP / UDP · netns {observer.netns} · Lost {observer.lost}"
                  if observer.source == "events" else "Cannot verify listener hooks"
                  if observer.source == "unverified" else "Socket diagnostics and periodic inventory")
        _status(win, first_free, "Listeners", state, detail, alert=observer.source == "unverified")
        first_free += 1

    # The three groups need nine rows plus the frame. Share any remaining
    # space between their dividers and, on taller screens, the six metric rows.
    spare = max(0, h - first_free - 10)
    step = 2 if spare >= 10 else 1
    gap = min(5, (spare - 6 * (step - 1)) // 3)
    y = first_free + gap

    def divider(row: int) -> None:
        if gap:
            _add(win, row - (gap + 1) // 2, 2, "─" * (w - 4), _color(_CP_BORDER))

    divider(y)
    records = getattr(snap, "packet_events_enabled", None)
    _status(win, y, "Packet events", _switch(records),
            "BPF · Counters still active" if records is False else "BPF · Cumulative events")
    # Drop and allow events have separate budgets. A missing half is unknown.
    limited = [counter_value(snap.stats, name) for name in ("EVENT_RATE_LIMITED", "EVENT_ALLOW_RATE_LIMITED")]
    _metrics(win, y + step, [
        ("Emitted", counter_value(snap.stats, "EVENT_EMITTED")), ("Lost", counter_value(snap.stats, "EVENT_LOST")),
        ("Suppressed", counter_value(snap.stats, "EVENT_SUPPRESSED")),
        ("Rate limited", None if "unknown" in limited else sum(map(int, limited))),
    ], step)
    y += 1 + 2 * step + gap
    divider(y)
    connected = relay.status == "relay: connected"
    status = relay.status.removeprefix("relay: ").split(";", 1)[0]
    _status(win, y, "Event relay", "CONNECTED" if connected else "CHECK",
            ("History truncated" if relay.history_truncated else "Bounded history") if connected else status)
    health = relay.telemetry_status
    _metrics(win, y + step, [(label, health.get(key)) for label, key in (
        ("Decoded", "decoded_events"), ("Invalid", "invalid_records"),
        ("Queue depth", "queue_depth"), ("Queue loss", "queue_dropped"),
        ("Retained", "retained_events"), ("Port event loss", "port_events_dropped"),
        ("Disconnects", "client_disconnects"),
    )] + [("History available", relay.history_available)], step)
    y += 1 + 4 * step + gap
    divider(y)
    geo_status = getattr(geoip, "status", "unavailable")
    state, _, detail = (geo_status if isinstance(geo_status, str) else "unknown").partition(": ")
    if state == "ready":
        detail = " · ".join(filter(None, (detail, "Approximate location")))
    _status(win, y, "GeoIP", "OFF" if state == "disabled" else state.upper(), detail)
