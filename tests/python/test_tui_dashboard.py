import curses
from dataclasses import replace
from types import SimpleNamespace
import unicodedata
from unittest import mock

import pytest

from auto_xdp.telemetry.relay_client import RelayClient
from auto_xdp.tui.app import (
    MapUsage, TuiSnapshot, _draw, _draw_maps, _draw_ports, _initial_tui_page, _make_win_set,
)
from auto_xdp.tui.layout import header_rows
from auto_xdp.tui.metrics import NetworkMetrics, NetworkSampler
from auto_xdp.tui.traffic import _draw_events, _event_bottom_top, _resize_event_top
from auto_xdp.tui.traffic import _event_capacity, _event_columns, _events_suppressed
from auto_xdp.tui.mouse import _mouse_action, _port_window_start, _enable_mouse, _disable_mouse
from auto_xdp.tui.services import EventServices
from auto_xdp.tui.dashboard import page_tabs
from auto_xdp.tui.handlers import HandlerInventory, HandlerRow, draw_handlers


@pytest.fixture(autouse=True)
def no_loaded_programs(monkeypatch):
    # The handler list must not come from the programs this machine has loaded.
    monkeypatch.setattr("auto_xdp.tui.handlers._query", lambda *args: [])


def _cell_width(char):
    return 0 if unicodedata.combining(char) else 2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1


class Canvas:
    """A strict terminal grid: unlike curses, clipping errors fail the test.

    `calls` lists what was written since the window was erased. `cells` is what
    the terminal would then show: a cell keeps its character until another is
    written over it, or its window is erased.
    """
    def __init__(self, h, w, *, root=None, y=0, x=0):
        self.h, self.w, self.y, self.x = h, w, y, x
        self.root = root or self
        if root is None:
            self.calls = []
            self.rects = []
            self.cells = {}

    def getmaxyx(self):
        return self.h, self.w

    def getbegyx(self):
        return self.y, self.x

    def derwin(self, h, w, y, x):
        assert h > 0 and w > 0
        assert 0 <= y and y + h <= self.h
        assert 0 <= x and x + w <= self.w
        self.root.rects.append((self.y + y, self.x + x, h, w))
        return Canvas(h, w, root=self.root, y=self.y + y, x=self.x + x)

    def addstr(self, y, x, text, attr=0):
        cells = sum(_cell_width(c) for c in text)
        assert 0 <= y < self.h and 0 <= x < self.w
        assert x + cells <= self.w, (self.h, self.w, y, x, text)
        assert all(c.isprintable() for c in text)
        self.root.calls.append((self.y + y, self.x + x, text, attr))
        column = self.x + x
        for char in text:
            if _cell_width(char):
                self.root.cells[self.y + y, column] = char
                column += _cell_width(char)

    def shown(self):
        """The rows of this window as the terminal shows them."""
        return ["".join(self.root.cells.get((row, column), " ") for column in range(self.x, self.x + self.w)).rstrip()
                for row in range(self.y, self.y + self.h)]

    def border(self, *args):
        pass

    def box(self):
        pass

    def refresh(self):
        pass

    def _holds(self, y, x):
        return self.y <= y < self.y + self.h and self.x <= x < self.x + self.w

    def erase(self):
        # A window clears its own cells and no other window's.
        self.root.calls[:] = [call for call in self.root.calls if not self._holds(call[0], call[1])]
        for cell in [cell for cell in self.root.cells if self._holds(*cell)]:
            del self.root.cells[cell]


def _snapshot():
    return TuiSnapshot(
        backend="xdp", policy_mode="enforce", iface="enp1s0", attach_mode="xdp native", attach_target="enp1s0",
        attach_targets=[("enp1s0", "xdp native")], status="updated 12:34:56",
        rates={"XDP_TOTAL": (1500000, None), "XDP_DROP_TOTAL": (1400000, None)},
        hostname="perf", system="RHEL 10.3",
        network=NetworkMetrics(
            iface="enp1s0", rx_bytes=10**10, tx_bytes=10**9,
            rx_bytes_rate=10**8, tx_bytes_rate=10**7, rx_packets_rate=1500000,
            tx_packets_rate=12000, speed_mbps=10000,
            rx_history=tuple([None, 10**6, 10**7, 10**8] * 40),
            tx_history=tuple([0, 10**5, 10**6, 10**7] * 40),
        ),
        ports=[("TCP", port, "https", "server", "syn 100/s") for port in range(443, 460)],
        maps=[MapUsage("tcp_port_cfg", "hash", 10, 100, 10.0, map_id=4, memlock=4096)],
    )


@pytest.mark.parametrize("width,height", [(80, 20), (80, 24), (100, 30), (140, 42), (200, 50),
                                         (80, 80), (120, 20), (240, 70), (320, 90), (360, 24), (160, 90)])
@pytest.mark.parametrize("page", ["overview", "maps", "events", "traffic", "cookie", "audit", "approvals", "handlers"])
def test_all_pages_fit_supported_terminal_sizes(width, height, page):
    screen = Canvas(height, width)
    snap = _snapshot()
    relay = RelayClient("/unused", max_events=3)
    relay._append({"src": "2001:db8::1", "sport": 12345, "dport": 443,
                   "proto": "TCP", "verdict": "DROP", "reason": "TCP_DROP"})
    wins = _make_win_set(screen)
    with mock.patch("curses.color_pair", side_effect=lambda pair: pair << 8):
        _draw(screen, snap, relay, "", 0, 0, "ports", {}, wins, "all", page=page)
    rendered = "\n".join(call[2] for call in screen.calls)
    top = header_rows(width)
    status, tabs = screen.shown()[:2]
    assert "AUTO XDP" not in rendered
    assert "enp1s0" in status and "ENFORCE | filtering" in status
    if width >= 140:
        assert "RHEL 10.3 | perf | enp1s0" in status
    assert ("o Home" if width < 90 else "o Overview") in tabs and "c Health" in tabs
    if page == "maps":
        for column in ("TYPE", "USED", "MAX", "MEMORY"):
            assert column in rendered
    if page == "overview":
        for title in ("Network", "Protection", "ports / services", "BPF maps", "Recent events"):
            assert title in rendered
        assert "Host resources" not in rendered
        assert wins.network.getbegyx() == (top, 0)
        top_h, left_w = wins.network.getmaxyx()
        middle_h, _ = wins.ports.getmaxyx()
        assert wins.summary.getbegyx() == (top, left_w + 1)
        assert wins.ports.getbegyx() == (top + top_h, 0)
        assert wins.maps.getbegyx() == (top + top_h, left_w + 1)
        assert wins.events.getbegyx() == (top + top_h + middle_h, 0)
        assert wins.events.getmaxyx() == (height - top - top_h - middle_h, width)
        assert len(screen.rects) == 5
        for index, (y, x, h, w) in enumerate(screen.rects):
            assert y >= top and y + h <= height
            for other_y, other_x, other_h, other_w in screen.rects[index + 1:]:
                assert y + h <= other_y or other_y + other_h <= y or x + w <= other_x or other_x + other_w <= x


def test_small_terminal_shows_resize_message():
    screen = Canvas(12, 45)
    relay = RelayClient("/unused")
    _draw(screen, TuiSnapshot(), relay, "", 0, 0, "ports", {}, None, "all")
    assert any("80x20" in call[2] for call in screen.calls)


@pytest.mark.parametrize("focus,title", [("ports", "ports / services"), ("maps", "BPF maps"),
                                         ("events", "Recent events")])
def test_small_overview_scrolls_the_table_under_the_pointer(focus, title):
    screen = Canvas(20, 80)
    wins = _make_win_set(screen)
    with mock.patch("curses.color_pair", side_effect=lambda pair: pair << 8):
        _draw(screen, _snapshot(), RelayClient("/unused"), "", 0, 0, focus, {}, wins, "all")
    top, left = getattr(wins, focus).getbegyx()
    assert any((y, x) == (top, left + 2) and title in value for y, x, value, _ in screen.calls)
    wheel = _mouse_action(screen, wins, "overview", left + 2, top + 2, curses.BUTTON4_PRESSED)
    assert wheel is not None and (wheel.kind, wheel.target) == ("scroll", focus)


@pytest.mark.parametrize("downward,expected", [
    (False, [" ⡇ ", "⢀⣿⣄"]),
    (True, ["⠈⣿⠋", " ⡇ "]),
])
def test_mirrored_graph_keeps_each_half_cell_and_unknown_samples(downward, expected):
    from auto_xdp.tui.dashboard import _graph
    screen = Canvas(2, 10)
    peak = _graph(screen, 0, 3, 2, (None, 0.0, 8.0, 4.0, 2.0, 1.0), 2, 3, downward=downward)
    assert peak == 8.0
    assert [value for _, _, value, _ in screen.calls] == expected


def test_ultrawide_graph_spans_the_retained_history_and_keeps_startup_blank():
    from auto_xdp.tui.dashboard import _graph
    screen = Canvas(1, 310)
    peak = _graph(screen, 0, 300, 1, (10.0,) * 240, 2, 3, downward=False)
    assert peak == 10.0
    assert screen.calls[-1][2] == "⣿" * 300
    _graph(screen, 0, 300, 1, (10.0,), 2, 3, downward=False)
    assert screen.calls[-1][2].startswith(" " * 298)
    assert screen.calls[-1][2].endswith("⣿")


def test_scrolling_braille_keeps_a_single_sample_spike_and_a_gap_in_every_frame():
    from auto_xdp.tui.dashboard import SCROLL_STEPS, _graph
    old = (None, 0., 8., 0., None, 2.)
    new = (0., 8., 0., None, 2., 3.)
    frames = []
    for step in range(SCROLL_STEPS + 1):
        screen = Canvas(2, 10)
        assert _graph(screen, 0, 3, 2, new, 2, 3, downward=False, previous=old, step=step) == 8.
        pixels = [0] * 6
        for _, _, line, _ in screen.calls:
            for i, char in enumerate(line):
                mask = ord(char) - 0x2800 if char != " " else 0
                pixels[i*2] += (mask & 0x47).bit_count()
                pixels[i*2+1] += (mask & 0xb8).bit_count()
        early = step * 2 < SCROLL_STEPS
        assert pixels[2 if early else 1] == 8
        assert pixels[4 if early else 3] == 0
        frames.append(tuple(pixels))
    assert len(set(frames)) == SCROLL_STEPS + 1


def test_scroll_requires_one_contiguous_sample_and_resets_when_hidden():
    from auto_xdp.tui.dashboard import SCROLL_STEPS, TrafficScroll
    scroll = TrafficScroll()

    def sample(values, iface="eth0"):
        return NetworkMetrics(iface=iface, rx_history=values, tx_history=values)

    history = (0., 4., 1.) * 80
    first = sample(history)
    second = sample(history[1:] + (2.,))
    assert scroll.frame(first, 10.) == SCROLL_STEPS
    assert scroll.frame(second, 11.) == 0
    assert scroll.frame(second, 11.125) == 2
    assert scroll.frame(second, 12.) == SCROLL_STEPS
    assert scroll.previous is None
    assert scroll.frame(sample(history), 13.) == SCROLL_STEPS  # skipped updates
    assert scroll.frame(None, 14.) == SCROLL_STEPS
    assert scroll.frame(second, 15.) == SCROLL_STEPS
    assert scroll.frame(sample((None,)), 16.) == SCROLL_STEPS  # counter reset
    assert scroll.frame(sample((None, 8.), "eth1"), 17.) == SCROLL_STEPS


def test_ascii_mode_draws_distinct_traffic_levels_and_sample_count(monkeypatch):
    from auto_xdp.tui import widgets
    from auto_xdp.tui.dashboard import _draw_network
    snap = _snapshot()
    monkeypatch.setattr(widgets, "_ascii_glyphs", True)
    screen = Canvas(12, 80)
    _draw_network(screen, snap.network, snap)
    assert all(line.isascii() for _, _, line, _ in screen.calls)
    assert any("#" in line for _, _, line, _ in screen.calls)
    assert any("." in line and set(line) <= set(" .:=#") for _, _, line, _ in screen.calls)
    assert any(y == 11 and "samples" in line for y, _, line, _ in screen.calls)
    assert " v " not in screen.shown()[-1]


def test_overview_keeps_selection_on_a_monochrome_terminal(monkeypatch):
    from auto_xdp.tui import widgets
    monkeypatch.setattr(widgets, "_MISSING_PAIRS", set())
    monkeypatch.setattr(widgets, "_ascii_glyphs", True)
    monkeypatch.setattr(curses, "has_colors", lambda: False)
    monkeypatch.setattr(curses, "curs_set", mock.Mock(side_effect=curses.error))
    monkeypatch.setattr(curses, "color_pair", mock.Mock(side_effect=AssertionError("no colour pairs")))
    widgets.set_cursor(0)
    widgets._init_colors()
    screen = Canvas(30, 120)
    snap = _snapshot()
    relay = RelayClient("/unused")
    relay._append(dict(src="192.0.2.1", dport=443, proto="TCP", verdict="ALLOW"))
    _draw(screen, snap, relay, "", 0, 0, "ports", {}, _make_win_set(screen), "all", port_cursor=0)
    # Without colour, reverse video belongs to the selection: the focused
    # table is known by its marker and bold title.
    assert [attr for _, _, line, attr in screen.calls if line.startswith(" > ports / services")] == [curses.A_BOLD]
    assert [line.split()[1] for y, _, line, attr in screen.calls if attr & curses.A_REVERSE and y > 1] == ["443"]
    assert any("LIMIT" in line for _, _, line, _ in screen.calls)


def test_map_fixed_capacity_is_not_a_pressure_alarm():
    screen = Canvas(8, 45)
    rows = [MapUsage("pkt_counters", "percpu_array", 66, 66, 100.0)]
    with mock.patch("curses.color_pair", side_effect=lambda pair: pair << 8):
        _draw_maps(screen, rows, 0, False)
    body = [call for call in screen.calls if call[0] == 2 and "pkt_counters" in call[2]]
    assert body and "fixed" in body[0][2]
    assert body[0][3] == curses.A_NORMAL


@pytest.mark.parametrize("width", [80, 96, 99, 100, 119, 120, 140, 179, 180, 200, 280])
def test_maps_table_uses_available_width_without_losing_numeric_columns(width):
    screen = Canvas(12, width)
    rows = [MapUsage("large_connection_tracking_map_v6", "lru_percpu_hash", 2147483647,
                     4294967295, 50.0, "cached", map_id=1234567, memlock=8 * 1024**3)]
    _draw_maps(screen, rows, 0, True, expanded=True)
    line = next(text for y, x, text, _ in screen.calls if y == 2 and x == 2)
    cells = sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in {"W", "F"} else 1 for c in line)
    assert cells == width - 4
    assert "~2147483647" in line and "4294967295" in line
    assert "50.0%" in line and "8.00 GiB" in line
    header = next(text for y, x, text, _ in screen.calls if y == 1 and x == 2)
    assert all(column in header.split() for column in ("MAP", "TYPE", "USED", "MAX", "USAGE", "MEMORY"))
    if width >= 140:
        assert "large_connection_tracking_map_v6" in line
        assert "lru_percpu_hash" in line
        assert "1234567" in line
        assert "COUNT SOURCE" in header and "cached" in line
    if width == 80:
        assert "ID" not in header.split() and "COUNT SOURCE" not in header


def test_wide_maps_show_usage_bars_and_preserve_skip_and_fixed_meanings():
    screen = Canvas(12, 160)
    rows = [MapUsage("tracked_connections", "hash", 90, 100, 90.0, "sampled"),
            MapUsage("pkt_counters", "percpu_array", 66, 66, 100.0, "array"),
            MapUsage("udp_hv4", "lru_hash", None, 49152, None, "attack skip"),
            MapUsage("pkt_ringbuf", "ringbuf", None, 262144, None)]
    with mock.patch("curses.color_pair", side_effect=lambda pair: pair << 8):
        _draw_maps(screen, rows, 0, True, expanded=True)
    assert any(y == 2 and "━" in text for y, _, text, _ in screen.calls)
    assert not any(y in {3, 4, 5} and "━" in text for y, _, text, _ in screen.calls)
    fixed = next(call for call in screen.calls if call[0] == 3 and "pkt_counters" in call[2])
    skipped = next(call[2] for call in screen.calls if call[0] == 4 and "udp_hv4" in call[2])
    assert "fixed" in fixed[2] and fixed[3] == curses.A_NORMAL
    assert "skip" in skipped and "skipped (attack)" in skipped
    ringbuf = next(call[2] for call in screen.calls if call[0] == 5 and "pkt_ringbuf" in call[2])
    assert "not counted" in ringbuf and "fixed" not in ringbuf


@pytest.mark.parametrize("width", [30, 45, 56])
def test_overview_map_panel_expands_names_and_marks_truncation(width):
    screen = Canvas(8, width)
    name = "connection_tracking_pending_ipv6"
    _draw_maps(screen, [MapUsage(name, "lru_hash", None, 49152, None, "attack skip")], 0, False)
    line = next(text for y, x, text, _ in screen.calls if y == 2 and x == 2)
    assert "skip/49k" in line
    if width == 56:
        assert "MEMORY" in "".join(text for y, _, text, _ in screen.calls if y == 1)
    assert "…" in line


def test_map_names_with_wide_characters_do_not_shift_numeric_columns():
    screen = Canvas(8, 140)
    _draw_maps(screen, [MapUsage("地图_" * 12, "hash", 12, 100, 12.0)], 0, False, expanded=True)
    line = next(text for y, x, text, _ in screen.calls if y == 2 and x == 2)
    cells = sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in {"W", "F"} else 1 for c in line)
    assert cells == 136
    assert "12.0%" in line and "100" in line


@pytest.mark.parametrize("width", [80, 140, 200])
def test_exact_map_bytes_and_total_do_not_double_count_aliases_or_hide_unknown_memory(width):
    rows = [MapUsage("state", "hash", 0, 20, 0.0, map_id=7, memlock=4096),
            MapUsage("state_alias", "hash", 0, 20, 0.0, map_id=7, memlock=4096),
            MapUsage("unreadable", "hash", None, 20, None, map_id=8)]
    screen = Canvas(12, width)
    _draw_maps(screen, rows, 0, True, expanded=True, exact_bytes=True)
    rendered = "\n".join(text for _, _, text, _ in screen.calls)
    assert "4096 B" in rendered
    footer = "".join(text for y, _, text, _ in screen.calls if y == 11)
    assert "4,096 B" in footer and "≥4.00 KiB" in footer


def test_compact_map_panel_shows_each_map_memory_when_it_fits():
    screen = Canvas(8, 56)
    _draw_maps(screen, [MapUsage("state", "hash", 0, 20, 0.0, memlock=4096)], 0, False)
    assert "MEMORY" in "".join(text for y, _, text, _ in screen.calls if y == 1)
    assert "4.00 KiB" in "".join(text for y, _, text, _ in screen.calls if y == 2)


@pytest.mark.parametrize("memory,total", [
    ((4096,), "4.00 KiB"), ((4096, None), "≥4.00 KiB"), ((None,), "--"), ((5 * 1024**3,) * 12, "60.00 GiB"),
])
def test_compact_map_footer_shows_the_whole_memory_total_or_none_of_it(memory, total):
    rows = [MapUsage(f"map{index}", "hash", 0, 20, 0.0, map_id=index, memlock=size) for index, size in enumerate(memory)]
    position = f" 1-{min(len(rows), 5)}/{len(rows)}"
    shown = set()
    for width in range(12, 50):
        screen = Canvas(8, width)
        _draw_maps(screen, rows, 0, False)
        footer, = [text for y, x, text, _ in screen.calls if (y, x) == (7, 2)]
        # "4.00 Ki" or "60.0" at the border would be read as the total.
        fits = 2 + len(f"{position} · {total}") < width     # up to the corner of the frame
        assert footer == (f"{position} · {total}" if fits else position)
        shown.add(fits)
    assert shown == {False, True}


def _longest_whole(parts, width):
    """The line a footer made of these parts shows in a window this wide: as many leading parts as fit whole."""
    lines = ["".join(parts[:count]) for count in range(1, len(parts) + 1)]
    return max((line for line in lines if 2 + len(line) < width), key=len)     # from column 2 up to the corner


def test_expanded_map_footer_ends_with_a_whole_reading():
    rows = [MapUsage(f"map{index}", "hash", 0, 20, 0.0, map_id=index, memlock=None if index < 2 else 107374182)
            for index in range(123)]
    parts = [" 101-117/123", " · reported ≥12.10 GiB", " (12,992,276,022 B)", " + 2 unknown"]
    shown = set()
    for width in range(len("".join(parts[:3])) + 3, 112):
        screen = Canvas(20, width)
        _draw_maps(screen, rows, 100, True, expanded=True, exact_bytes=True)
        footer, = [text for y, x, text, _ in screen.calls if (y, x) == (19, 2)]
        assert footer == _longest_whole(parts, width)
        shown.add(footer)
    assert shown == {"".join(parts[:3]), "".join(parts)}


@pytest.mark.parametrize("focused", [False, True])
@pytest.mark.parametrize("observed", [False, True])
def test_port_footer_shows_each_status_whole_or_not_at_all(focused, observed):
    rows = [("TCP", port, "https", "server", "syn 100/s") for port in range(443, 460)]
    shown = set()
    for width in range(46, 170):
        parts = [" 1-5/17 "]
        if observed:
            parts += ["· not filtering "]
        if width >= 100:
            parts += ["  excluded: 12 ports, 34 src CIDRs", "  (axdp exclude list)"]
        screen = Canvas(8, width)
        _draw_ports(screen, rows, {}, focused=focused, observed=observed, excluded=(12, 34))
        footer, = [text for y, x, text, _ in screen.calls if (y, x) == (7, 2)]
        # "excluded: 1" at the frame would be eleven ports short.
        assert footer == _longest_whole(parts, width)
        shown.add(footer)
    assert len(shown) >= 2      # the line grows with the panel


def test_sources_footer_gives_the_day_each_database_was_built_or_leaves_it_out():
    from auto_xdp.tui.traffic import _draw_top_traffic
    relay = RelayClient("/unused")
    relay._append({"src": "2001:db8::1", "sport": 12345, "dport": 443, "proto": "TCP", "verdict": "DROP"})
    built = "country=2026-11-01T00:00:00+00:00; asn=2026-11-03T12:30:00.5+00:00"    # as GeoIPResolver.lookup reports it
    for status in ("ready: country, asn", "degraded: asn: lookups of IPv6 addresses need an IPv6 database"):
        geo = SimpleNamespace(status=status, databases=("country", "asn"),
                              lookup=lambda ip: {"country_code": "US", "db_updated_at": built})
        screen = Canvas(12, 80)
        _draw_top_traffic(screen, relay, geo)
        footer, = [text for y, x, text, _ in screen.calls if (y, x) == (11, 2)]
        # Cut at the frame, "asn=2026-11" names a month and "as" names nothing.
        assert footer == _longest_whole([f"GeoIP: {status}", "; DB updated: country=2026-11-01; asn=2026-11-03"], 80)
    assert footer == f"GeoIP: {status}"


@pytest.mark.parametrize("width,height", [(80, 17), (140, 39), (200, 47)])
def test_handler_page_shows_live_ids_separately_from_configured_and_pin_only_entries(width, height):
    screen = Canvas(height, width)
    inventory = HandlerInventory([
        HandlerRow("SLOT", 47, 15, "custom_gre", "loaded", "protocol_handlers/47/prog", "/custom/gre.c"),
        HandlerRow("UDP", 30120, 16, "private_udp", "pin only", "port_handlers/udp/30120/prog"),
        HandlerRow("TCP", 8080, None, "-", "configured", source="/srv/custom\nhandler.c"),
    ])
    draw_handlers(screen, inventory, 0)
    rendered = "\n".join(text for _, _, text, _ in screen.calls)
    assert "1 loaded" in rendered and "47/GRE" in rendered
    assert "15" in rendered and "custom_gre" in rendered
    assert "pin only" in rendered and "configured" in rendered
    assert "config=/custom/gre.c" in rendered and "pin=protocol_handlers/47/prog" in rendered


def test_port_selection_scrolls_into_view_and_filter_is_applied():
    screen = Canvas(7, 80)
    rows = [("TCP", i, "service", "worker", "-") for i in range(20)]
    rows.append(("UDP", 53, "domain", "named", "-"))
    _draw_ports(screen, rows, {}, "TCP", cursor=18, focused=True)
    body = [call[2] for call in screen.calls if 2 <= call[0] < 6]
    assert any("   18" in line for line in body)
    assert not any("UDP" in line for line in body)
    selected = [call for call in screen.calls if 2 <= call[0] < 6 and call[3] & curses.A_BOLD]
    assert selected and "   18" in selected[0][2]


def test_opening_dashboard_does_not_mark_unseen_audit_as_reviewed(tmp_path):
    args = SimpleNamespace(config=str(tmp_path / "missing.toml"), run_state_dir=str(tmp_path))
    assert _initial_tui_page(args) == "overview"
    assert not (tmp_path / "axdp_audit_tui.json").exists()


@pytest.mark.parametrize("old_visible,visible", [(10, 1), (1, 10), (10, 18), (18, 4)])
def test_resizing_or_switching_pages_preserves_live_event_tail(old_visible, visible):
    relay = RelayClient("/unused", max_events=40)
    for index in range(55):
        relay._append({"id": index})
    top = _event_bottom_top(relay, old_visible)
    assert _resize_event_top(relay, old_visible, visible, top) == _event_bottom_top(relay, visible)


def test_resizing_preserves_manual_event_scroll_within_retained_history():
    relay = RelayClient("/unused", max_events=40)
    for index in range(55):
        relay._append({"id": index})
    assert _resize_event_top(relay, 10, 1, 30) == 30
    assert _resize_event_top(relay, 10, 18, 30) == 30
    assert _resize_event_top(relay, 10, 18, 0) == relay.events_offset


@pytest.mark.parametrize("follow,label", [(False, "PAUSED"), (True, "LIVE")])
def test_event_suppression_keeps_live_or_paused_state_visible(follow, label):
    relay = RelayClient("/unused")
    for _ in range(30):
        relay._append({"type": "port_change", "proto": "tcp", "port": 22})
    screen = Canvas(6, 49)
    visible = _event_capacity(6, compact=True, suppressed=True, port_only=True)
    top = _event_bottom_top(relay, visible) if follow else 0
    _draw_events(screen, relay, TuiSnapshot(under_attack=True, packet_events_enabled=False), top, False, compact=True)
    footer = "".join(text for y, _, text, _ in screen.calls if y == 5)
    assert label in footer and "packet records OFF" in footer
    assert any("under_attack=true" in text for y, _, text, _ in screen.calls if y == 1)


@pytest.mark.parametrize("configured,enabled,suppressed", [(True, True, False), (False, False, True), (True, None, True)])
def test_packet_recording_uses_runtime_flag_before_config(configured, enabled, suppressed):
    snap = TuiSnapshot(under_attack=configured, packet_events_enabled=enabled)
    assert _events_suppressed(snap) == suppressed


def test_socket_notices_are_dense_and_packet_recording_reason_is_visible():
    relay = RelayClient("/unused")
    for _ in range(3):
        relay._append({"type": "port_change", "action": "close", "proto": "tcp", "port": 22})
    screen = Canvas(14, 90)
    _draw_events(screen, relay, TuiSnapshot(under_attack=True, packet_events_enabled=False), 0, False)
    rendered = "\n".join(text for _, _, text, _ in screen.calls)
    assert "Packet records OFF" in rendered and "axdp under-attack off" in rendered
    assert "SOCKET EVENTS" in rendered and "global trace" in rendered
    assert [y for y, _, text, _ in screen.calls if "SOCKET close" in text] == [4, 5, 6]


def test_same_second_socket_events_keep_address_family_and_unique_identity_visible():
    relay = RelayClient("/unused")
    for seq, family in [(1, 4), (2, 6)]:
        relay._append(dict(type="port_change", proto="tcp", port=22, action="open", family=family,
                           seen_at=1700000000, session_id="test-relay", seq=seq))
    screen = Canvas(12, 140)
    _draw_events(screen, relay, TuiSnapshot(), 0, False)
    rendered = "\n".join(text for _, _, text, _ in screen.calls)
    assert "TCP4" in rendered and "TCP6" in rendered
    assert "id=test-r:1" in rendered and "id=test-r:2" in rendered
    assert len(relay.events) == 2


def _service_snapshot():
    return TuiSnapshot(
        ports=[("TCP", 22, "ssh", "sshd", "-"), ("UDP", 53, "domain", "resolver", "-")],
        audit_rows=[
            dict(protocol="tcp", port=22, address="0.0.0.0", subject="ssh", attribution="exact"),
            dict(protocol="tcp", port=22, address="::", subject="ssh", attribution="exact"),
            dict(protocol="tcp", port=8080, address="192.0.2.1", subject="web-a", attribution="shared"),
            dict(protocol="tcp", port=8080, address="192.0.2.2", subject="web-b", attribution="shared"),
            dict(protocol="tcp", port=8081, address="::1", subject="v6-only", attribution="exact"),
            dict(protocol="tcp", port=8082, address="0.0.0.0", subject="unknown", attribution="ambiguous"),
        ],
    )


@pytest.mark.parametrize("event,label", [
    (dict(proto="TCP", dport=22, dst="192.0.2.100"), "ssh"),
    (dict(proto="tcp", dport="22", dst="2001:db8::100"), "ssh"),
    (dict(proto="TCP", dport=22, dst="::ffff:192.0.2.100"), "ssh"),
    (dict(type="port_change", proto="tcp", port=22), "ssh"),
    (dict(proto="UDP", dport=22), "unknown"),
    (dict(proto="UDP", dport=53), "port:domain"),
    (dict(proto="TCP", dport=8080, dst="192.0.2.1"), "web-a"),
    (dict(proto="TCP", dport=8080, dst="192.0.2.2"), "web-b"),
    (dict(proto="TCP", dport=8080, dst="192.0.2.3"), "unknown"),
    (dict(type="port_change", proto="tcp", port=8080), "ambiguous"),
    (dict(proto="TCP", dport=8081, dst="127.0.0.1"), "unknown"),
    (dict(proto="TCP", dport=8082, dst="192.0.2.1"), "unknown"),
    (dict(proto="TCP", sport=22, dport=54321), "unknown"),
    (dict(proto="ICMP", dport=22), "-"),
    (dict(proto="TCP", dport=True), "-"),
    (dict(proto="TCP", dport=22.5), "-"),
    (dict(proto="TCP", dport=0), "-"),
])
def test_event_service_matches_destination_without_inventing_ownership(event, label):
    assert EventServices(_service_snapshot()).label(event) == label


def test_colliding_wildcard_and_address_specific_owners_are_ambiguous():
    snap = _service_snapshot()
    snap.audit_rows.append(dict(protocol="tcp", port=22, address="192.0.2.1",
                                subject="other-service", attribution="shared"))
    services = EventServices(snap)
    assert services.label(dict(proto="TCP", dport=22, dst="192.0.2.1")) == "ambiguous"
    assert services.label(dict(proto="TCP", dport=22, dst="192.0.2.2")) == "ssh"


@pytest.mark.parametrize("compact,width", [(True, 49), (True, 92), (False, 80), (False, 140)])
def test_packet_recording_on_renders_current_service_in_both_event_views(compact, width):
    relay = RelayClient("/unused")
    relay._append(dict(proto="TCP", src="198.51.100.1", sport=54321, dst="192.0.2.1",
                       dport=22, verdict="ALLOW", reason="TCP_NEW_ALLOW", ifindex=3, pkt_len=60))
    snap = _service_snapshot()
    snap.packet_events_enabled = True
    screen = Canvas(12, width)
    with mock.patch("curses.color_pair", return_value=0):
        _draw_events(screen, relay, snap, 0, False, compact=compact, detail=True)
    rendered = "\n".join(text for _, _, text, _ in screen.calls)
    assert "SERVICE" in rendered  # every table uses the same header style
    assert "ssh" in rendered
    assert "records OFF" not in rendered
    if not compact:
        assert "dst=192.0.2.1" in rendered
        assert "service(current)=ssh" in rendered
        assert "if=3 len=60" in rendered


def test_socket_service_inventory_is_visible_even_when_packets_are_suppressed():
    snap = _service_snapshot()
    snap.packet_events_enabled = False
    relay = RelayClient("/unused")
    relay._append(dict(type="port_change", proto="tcp", port=22, action="open"))
    screen = Canvas(12, 90)
    _draw_events(screen, relay, snap, 0, False)
    rendered = "\n".join(text for _, _, text, _ in screen.calls)
    assert "Packet records OFF" in rendered
    assert "svc(current)=ssh" in rendered


@pytest.mark.parametrize("target", ["overview", "traffic", "events", "cookie", "maps", "audit", "approvals", "handlers"])
@pytest.mark.parametrize("width,height", [(80, 20), (140, 42)])
def test_clickable_tabs_match_visible_header(target, width, height):
    screen = Canvas(height, width)
    x, text, _ = next(tab for tab in page_tabs(width) if tab[2] == target)
    assert x + len(text) <= width - 1
    x += 2
    action = _mouse_action(screen, _make_win_set(screen), target, x, 1, curses.BUTTON1_CLICKED)
    assert action is not None and action.kind == "page" and action.target == target


@pytest.mark.parametrize("target", ["ports", "maps", "events"])
def test_mouse_focus_and_wheel_target_the_panel_under_pointer(target):
    screen = Canvas(42, 140)
    wins = _make_win_set(screen)
    win = getattr(wins, target)
    y, x = win.getbegyx()
    action = _mouse_action(screen, wins, "overview", x + 3, y + 2, curses.BUTTON1_CLICKED)
    assert action is not None and action.target == target
    wheel = _mouse_action(screen, wins, "overview", x + 3, y + 2, curses.BUTTON4_PRESSED)
    assert wheel is not None and wheel.kind == "scroll" and wheel.target == target
    assert wheel.key == curses.KEY_UP


def test_double_click_port_opens_events_and_scrolled_row_offset_is_stable():
    screen = Canvas(24, 80)
    wins = _make_win_set(screen)
    y, x = wins.ports.getbegyx()
    action = _mouse_action(screen, wins, "overview", x + 2, y + 3, curses.BUTTON1_DOUBLE_CLICKED)
    assert action is not None and action.kind == "port_events" and action.index == 1
    assert _port_window_start(18, 20, 4) + action.index == 16


def test_mouse_ignores_releases_outside_content_and_small_terminals():
    screen = Canvas(24, 80)
    wins = _make_win_set(screen)
    assert _mouse_action(screen, wins, "overview", 7, 1, curses.BUTTON1_RELEASED) is None
    assert _mouse_action(screen, wins, "overview", 80, 1, curses.BUTTON1_CLICKED) is None
    assert _mouse_action(Canvas(12, 45), None, "overview", 7, 1, curses.BUTTON1_CLICKED) is None


def test_terminal_without_mouse_keeps_keyboard_available():
    with mock.patch("curses.mousemask", side_effect=curses.error):
        assert _enable_mouse() is False


def test_releasing_mouse_clears_terminal_reporting_and_reports_failure():
    with mock.patch("curses.mousemask", return_value=(0, curses.ALL_MOUSE_EVENTS)) as mask:
        assert _disable_mouse() is True
        mask.assert_called_once_with(0)
    with mock.patch("curses.mousemask", side_effect=curses.error):
        assert _disable_mouse() is False


@pytest.fixture
def mouse_main(monkeypatch, tmp_path):
    from auto_xdp.tui import app

    def run(snap, clicks=(), initial="overview", *, keys_override=None, mouse_available=True,
            poll_callback=None, get_snapshot=None, size=(42, 140), databases=()):
        class Screen(Canvas):
            def bkgd(self, *args):
                pass

            def nodelay(self, *args):
                pass

            def timeout(self, *args):
                pass

            def clear(self):
                self.erase()

            def getch(self):
                return next(keys)

            def get_wch(self):
                return next(keys)

        keys = iter((list(keys_override) if keys_override is not None
                     else [curses.KEY_MOUSE] * len(clicks)) + [ord("q")])
        events = iter(clicks)
        worker, resolver, draw = mock.Mock(), mock.Mock(databases=databases), mock.Mock()
        worker.get.return_value = (snap, "")
        if get_snapshot is not None:
            worker.get.side_effect = lambda: (get_snapshot(), "")
        relay = RelayClient("/unused")
        monkeypatch.setattr(relay, "poll", mock.Mock(
            side_effect=(lambda: poll_callback(relay)) if poll_callback is not None else None))
        monkeypatch.setattr(app, "RelayClient", lambda *args, **kwargs: relay)
        monkeypatch.setattr(app, "SnapshotWorker", lambda args: worker)
        monkeypatch.setattr(app.GeoIPResolver, "from_config", lambda config: resolver)
        monkeypatch.setattr(app, "_init_colors", lambda: None)
        enable_mouse = mock.Mock(return_value=mouse_available)
        disable_mouse = mock.Mock(return_value=True)
        monkeypatch.setattr(app, "_enable_mouse", enable_mouse)
        monkeypatch.setattr(app, "_disable_mouse", disable_mouse)
        monkeypatch.setattr(app, "_initial_tui_page", lambda args: initial)
        monkeypatch.setattr(app.curses, "curs_set", lambda value: None)
        monkeypatch.setattr(app.curses, "getmouse", lambda: next(events))
        monkeypatch.setattr(app, "_draw", draw)
        args = SimpleNamespace(config=str(tmp_path / "config.toml"), run_state_dir=str(tmp_path),
                               socket="/unused", tui_max_events=500, bpf_pin_dir=str(tmp_path / "bpffs"),
                               handlers_dir=str(tmp_path / "handlers"), install_dir=str(tmp_path / "release"))
        assert app._curses_main(Screen(*size), args) == 0
        draw.worker, draw.relay = worker, relay
        draw.enable_mouse, draw.disable_mouse = enable_mouse, disable_mouse
        return draw

    return run


def test_tab_moves_the_highlight_to_exactly_one_table(mouse_main, monkeypatch):
    from auto_xdp.tui import widgets
    monkeypatch.setattr(curses, "color_pair", lambda pair: pair << 8)
    draws = mouse_main(_snapshot(), keys_override=[-1, 9, 9, 9], size=(20, 80)).call_args_list
    assert len(draws) == 4
    for draw, active in zip(draws, ("ports", "maps", "events", "ports")):
        _draw(*draw.args, **draw.kwargs)
        screen, wins = draw.args[0], draw.args[8]
        for table in ("ports", "maps", "events"):
            y, x = getattr(wins, table).getbegyx()
            border_attr = next(attr for row, col, _, attr in screen.calls if (row, col) == (y, x))
            title, title_attr = next((text, attr) for row, col, text, attr in screen.calls
                                     if (row, col) == (y, x + 2))
            focused = table == active
            assert border_attr == widgets._color(widgets._CP_FOCUS if focused else widgets._CP_BORDER)
            assert title.startswith(" › ") == focused
            assert bool(title_attr & curses.A_REVERSE) == focused


@pytest.mark.parametrize("size", [(20, 80), (30, 120)])
def test_port_enter_filters_the_visible_events_and_keeps_port_focus(mouse_main, size):
    draw = mouse_main(_snapshot(), keys_override=[curses.KEY_DOWN, 10], size=size)
    assert draw.call_args.args[6] == "ports"
    assert draw.call_args.args[10] == "overview"
    assert draw.call_args.args[13] == 444


def test_only_the_network_pane_redraws_between_real_samples(mouse_main, monkeypatch):
    from auto_xdp.tui import app
    snap = _snapshot()
    first = NetworkMetrics(iface="eth0", rx_history=(1., 10.), tx_history=(2., 5.))
    second = NetworkMetrics(iface="eth0", rx_history=(1., 10., 3.), tx_history=(2., 5., 9.))
    ticks = iter([10., 11., 11.065, 11.125, 11.185, 11.245, 11.445])
    now = 10.

    def read():
        nonlocal now
        now = next(ticks)
        snap.network = first if now == 10. else second
        snap.collected_at = 10. if now == 10. else 11.
        return snap

    chart = mock.Mock()
    monkeypatch.setattr(app, "_draw_network", chart)
    monkeypatch.setattr(app.time, "monotonic", lambda: now)
    dashboard = mouse_main(snap, get_snapshot=read, keys_override=[-1] * 7)
    assert [call.kwargs["chart_frame"] for call in dashboard.call_args_list] == [4, 0]
    assert [call.kwargs["step"] for call in chart.call_args_list] == [1, 2, 3, 4]
    dashboard.worker.wakeup.assert_not_called()


@pytest.mark.parametrize("answer,expected", [("0.5", 0.5), ("5", 5), ("", None), ("nan", None), ("bad", None)])
def test_overview_edits_graph_interval_only(mouse_main, monkeypatch, answer, expected):
    from auto_xdp.tui import app
    prompt = mock.Mock(return_value=answer)
    monkeypatch.setattr(app, "_tui_prompt", prompt)
    draw = mouse_main(_snapshot(), keys_override=[ord("g")])
    assert "currently 2s" in prompt.call_args.args[1]
    if expected is not None:
        draw.worker.network.configure.assert_called_once_with(interval=expected)
    else:
        draw.worker.network.configure.assert_not_called()
    assert bool(draw.call_args.args[3]) == (answer in {"nan", "bad"})
    draw.worker.wakeup.assert_not_called()


def test_a_new_graph_interval_withdraws_only_the_complaint_about_the_last_one(mouse_main, monkeypatch):
    from auto_xdp.tui import app
    refused = "Graph interval must be a finite number of at least 0.1 seconds"
    answers = iter(["bad", "0", "5", "1"])
    monkeypatch.setattr(app, "_tui_prompt", lambda screen, label: next(answers))
    monkeypatch.setattr(app, "edit_handler", mock.Mock(return_value="Configuration saved, but activation failed"))
    snap = _snapshot()
    snap.handlers = HandlerInventory([HandlerRow("SLOT", 47, 15, "gre", "loaded")])
    # A failed Apply leaves its message; then two refused intervals and two accepted ones.
    draw = mouse_main(snap, keys_override=[ord("h"), 10, ord("o"), ord("g"), ord("g"), ord("g"), ord("g")])
    assert [call.args[3] for call in draw.call_args_list] == [
        "", "Configuration saved, but activation failed", "Configuration saved, but activation failed",
        refused, refused, "Configuration saved, but activation failed", "Configuration saved, but activation failed"]
    assert [call.kwargs for call in draw.worker.network.configure.call_args_list] == [dict(interval=5), dict(interval=1)]


def test_fast_graph_repaints_new_readings_without_inventory_or_animation(mouse_main, monkeypatch):
    from auto_xdp.tui import app
    snap = _snapshot()
    readings = iter((NetworkMetrics(iface="eth0", interval=0.1, rx_history=values, tx_history=values)
                     for values in ((1.,), (1., 2.), (1., 2., 3.))))

    def read():
        snap.network = next(readings)
        return snap

    chart = mock.Mock()
    monkeypatch.setattr(app, "_draw_network", chart)
    monkeypatch.setattr(app.time, "monotonic", lambda: 10.)
    draw = mouse_main(snap, get_snapshot=read, keys_override=[-1] * 3)
    assert draw.call_count == 1
    assert [call.kwargs["step"] for call in chart.call_args_list] == [4, 4]


def test_minimum_overview_shows_event_source_port_and_reason_together():
    screen = Canvas(20, 80)
    relay = RelayClient("/unused")
    relay._append(dict(src="198.51.100.222", sport=65535, dport=9443, proto="TCP",
                       verdict="DROP", reason="PORT_NOT_AUTHORIZED"))
    wins = _make_win_set(screen)
    _draw(screen, _snapshot(), relay, "", 0, 0, "ports", {}, wins, "all")
    event_y, _ = wins.events.getbegyx()
    data = next(text for y, x, text, _ in screen.calls if (y, x) == (event_y + 2, 2))
    assert all(value in data for value in ("DROP", "198.51.100.222/65535", "9443", "PORT_NOT_AUTHORIZED"))


def _geoip(*databases, **location):
    """A resolver with these databases open; one with none is GeoIP as shipped: disabled."""
    geoip = mock.Mock(databases=databases)
    geoip.lookup.return_value = location
    return geoip


@pytest.mark.parametrize("page", ["overview", "events"])
@pytest.mark.parametrize("databases", [("country", "asn"), ("country",), ("asn",), ()])
@pytest.mark.parametrize("width,extra", [
    (80, {"CC"}), (83, {"CC"}), (84, {"CC"}), (96, {"CC", "BYTES"}), (112, {"CC", "BYTES", "DESTINATION"}),
    (136, {"CC", "ASN", "BYTES", "DESTINATION"}), (156, {"CC", "ASN", "BYTES", "DESTINATION"}),
])
def test_event_tables_show_the_same_fields_and_right_align_headers_and_values(page, databases, width, extra):
    relay = RelayClient("/unused")
    relay._append(dict(src="198.51.100.222", sport=65535, dst="192.0.2.10", dport=49873, proto="TCP",
                       pkt_len=74, verdict="DROP", reason="PORT_NOT_AUTHORIZED"))
    relay._append(dict(src="192.0.2.1", sport=55, dst="192.0.2.10", dport=22, proto="TCP",
                       bytes=0, verdict="ALLOW", reason="TCP_NEW_ALLOW"))
    geoip = _geoip(*databases, country_code="CA", asn=64500)
    # A column only a database can fill is shown only while that database is open.
    extra = extra - {label for label, kind in (("CC", "country"), ("ASN", "asn")) if kind not in databases}
    screen = Canvas(30, width)
    wins = _make_win_set(screen)
    _draw(screen, _service_snapshot(), relay, "", 0, 0, "events", {}, wins, "all", page=page, geoip=geoip)
    top = wins.events.getbegyx()[0] if page == "overview" else header_rows(width)
    header, row, second = [text for y, x, text, _ in screen.calls if x == 2 and top < y <= top + 3]
    fields = dict(zip(header.split(), row.split(), strict=True))
    expected = {"CC": "CA", "ASN": "AS64500", "BYTES": "74", "DESTINATION": "192.0.2.10"}
    assert fields.keys() & expected.keys() == extra
    assert all(fields[key] == expected[key] for key in extra)
    assert fields["SOURCE"] == "198.51.100.222/65535"
    assert len(header) == width - 4 and header.endswith("REASON")
    # Below 84 columns the country code is paid for by the verdict and the service.
    tight = "CC" in extra and width < 84
    service = "SVC" if tight else "SERVICE"
    aligned = {"PORT": ("49873", "22"), service: ("?" if tight else "unknown", "ssh"),
               "REASON": ("PORT_NOT_AUTHORIZED", "TCP_NEW_ALLOW")}
    if "BYTES" in extra:
        aligned["BYTES"] = ("74", "0")
    for label, (first_value, second_value) in aligned.items():
        end = header.index(label) + len(label)
        assert row[:end].endswith(first_value) and second[:end].endswith(second_value)
    assert dict(zip(header.split(), second.split(), strict=True))["ACT"] == (
        "PASS" if tight or page == "overview" else "ALLOW")
    # Only an address whose location has a column to go in is looked up.
    assert geoip.lookup.call_args_list == (
        [mock.call("198.51.100.222"), mock.call("192.0.2.1")] if extra & {"CC", "ASN"} else [])


@pytest.mark.parametrize("width", [80, 96, 112, 136, 156, 240])
@pytest.mark.parametrize("databases", [("country", "asn"), ("country",), ("asn",), ()])
def test_event_columns_always_fit_and_never_squeeze_the_source_or_the_reason(width, databases):
    columns = _event_columns(width, databases)
    sizes = {column.key: size for column, size in columns}
    assert sum(sizes.values()) + len(columns) - 1 == width - 4
    assert sizes["source"] >= len("198.51.100.222/65535") and sizes["reason"] >= len("PORT_NOT_AUTHORIZED")
    assert ("country" in sizes, "asn" in sizes) == ("country" in databases, "asn" in databases and width >= 136)


def test_recent_events_distinguish_missing_bytes_zero_and_socket_changes():
    relay = RelayClient("/unused")
    relay._append(dict(src="192.0.2.5", dport=22, proto="TCP", reason="TCP_PASS", verdict="ALLOW"))
    relay._append(dict(src="192.0.2.6", dport=22, proto="TCP", reason="TCP_PASS", verdict="ALLOW", bytes=0))
    relay._append(dict(type="port_change", action="open", proto="udp", family=4, port=53))
    screen = Canvas(8, 156)
    # Both databases are open and neither knows these addresses.
    _draw_events(screen, relay, _snapshot(), 0, False, compact=True, geoip=_geoip("country", "asn"))
    header, first, second, socket = [text for y, x, text, _ in screen.calls if x == 2 and 1 <= y <= 4]
    fields = dict(zip(header.split(), first.split(), strict=True))
    assert [fields[key] for key in ("CC", "ASN", "BYTES", "DESTINATION")] == ["-"] * 4
    assert dict(zip(header.split(), second.split(), strict=True))["BYTES"] == "0"
    assert socket[header.index("CC"):header.index("PORT")].isspace()
    assert socket[header.index("BYTES"):header.index("BYTES") + len("BYTES")].isspace()
    assert socket.endswith("SOCKET open")
    assert "SOCK" in socket and "UDP4" in socket and "53" in socket and "SOCKET open" in socket


@pytest.mark.parametrize("width", [80, 112, 156])
def test_geoip_as_shipped_costs_the_event_table_no_columns_and_no_detail_line(width):
    from auto_xdp.telemetry.geoip import GeoIPResolver
    disabled = GeoIPResolver.from_config({})
    unusable = GeoIPResolver.from_config({"geoip": {"enabled": True}})      # enabled, with no database
    assert (disabled.status, disabled.databases) == ("disabled", ())
    assert unusable.status.startswith("unavailable") and unusable.databases == ()
    relay = RelayClient("/unused")
    relay._append(dict(src="198.51.100.222", sport=65535, dst="192.0.2.10", dport=22, proto="TCP",
                       pkt_len=74, verdict="DROP", reason="PORT_NOT_AUTHORIZED", ifindex=3))
    shown = []
    for geoip in (None, disabled, unusable):
        screen = Canvas(12, width)
        _draw_events(screen, relay, _service_snapshot(), 0, True, detail=True, geoip=geoip)
        shown.append([text for _, x, text, _ in screen.calls if x == 2])
    assert shown[0] == shown[1] == shown[2]
    header, row, *detail, footer = shown[0][1:]
    assert not {"CC", "ASN"} & set(header.split())
    assert [line.split()[0] for line in detail] == ["src=198.51.100.222:65535", "dst=192.0.2.10:22", "Reason"]


def test_a_usable_geoip_database_is_reported_until_the_resolver_is_closed():
    from auto_xdp.telemetry.geoip import GeoIPResolver
    reader = mock.Mock()
    reader.metadata.return_value = SimpleNamespace(ip_version=6, build_epoch=0)
    module = mock.Mock()
    module.open_database.side_effect = [reader, FileNotFoundError("no such database")]
    with mock.patch("auto_xdp.telemetry.geoip.importlib.import_module", return_value=module):
        resolver = GeoIPResolver.from_config({"geoip": {"enabled": True, "country_db": "/country.mmdb",
                                                        "asn_db": "/missing.mmdb"}})
    assert resolver.databases == ("country",) and resolver.status.startswith("degraded")
    assert [column.key for column, _ in _event_columns(156, resolver.databases)].count("country") == 1
    resolver.close()
    assert resolver.databases == ()


def test_a_missing_geoip_reader_says_how_to_get_it_on_one_line_of_the_smallest_terminal():
    from auto_xdp.telemetry.geoip import GeoIPResolver
    from auto_xdp.tui.traffic import _draw_top_traffic
    config = {"geoip": {"enabled": True, "country_db": "/usr/share/GeoIP/GeoLite2-Country.mmdb"}}
    absent = ModuleNotFoundError("No module named 'maxminddb'", name="maxminddb")
    with mock.patch("auto_xdp.telemetry.geoip.importlib.import_module", side_effect=absent):
        resolver = GeoIPResolver.from_config(config)
    assert resolver.status == "unavailable: reader: maxminddb unavailable; rerun setup_xdp.sh for it"
    assert resolver.databases == ()
    screen = Canvas(12, 80)
    _draw_top_traffic(screen, RelayClient("/unused"), resolver)
    assert screen.shown()[11].strip("╰─╯") == "GeoIP: " + resolver.status
    # A reader that is installed and does not load is a different fault, and says which.
    broken = OSError("libmaxminddb.so.0: cannot open shared object file")
    with mock.patch("auto_xdp.telemetry.geoip.importlib.import_module", side_effect=broken):
        status = GeoIPResolver.from_config(config).status
    assert status.endswith("rerun setup_xdp.sh for it (libmaxminddb.so.0: cannot open shared object file)")


@pytest.mark.parametrize("detail,width", [(False, 156), (True, 156), (True, 80)])
@pytest.mark.parametrize("sockets_only", [False, True])
def test_event_fields_sent_as_null_read_as_missing_ones_do(detail, width, sockets_only):
    packet = ("src", "sport", "dst", "dport", "proto", "verdict", "reason", "reason_detail", "ifindex", "pkt_len")
    socket = ("action", "proto", "family", "port", "session_id", "seq")

    def shown(value):
        relay = RelayClient("/unused")
        if not sockets_only:
            relay._append({key: value for key in packet if value is not ...})
        relay._append(dict(type="port_change", **{key: value for key in socket if value is not ...}))
        for record in relay.events:
            record["seen_at"] = 0       # no clock in the comparison
        screen = Canvas(12, width)
        _draw_events(screen, relay, _snapshot(), 0, True, detail=detail, geoip=_geoip("country", "asn"))
        return screen.shown()

    nulls, absent = shown(None), shown(...)
    assert nulls == absent and "None" not in "\n".join(nulls)
    if sockets_only:
        assert nulls[2].split()[1:-1] == ["--:--:--", "SOCKET", "change", "-?", "local:-", "svc(current)=-",
                                          "id=unknown"][:7 if width >= 110 else 6]
    else:
        row = nulls[2].split()[1:-1]
        assert row[:6] == ["--:--:--", "-", "-", "-/-", "-", "-"] and row[-1] == "unknown" and set(row[6:-1]) == {"-"}
        assert nulls[3 + 4 * detail].split()[1:-1] == ["--:--:--", "SOCK", "-?", "-", "-", "SOCKET", "change"]
        if detail:
            assert [" ".join(line.split()[1:-1]) for line in nulls[3:7]] == [
                "src=? if=? len=?", "dst=? service(current)=-", "Source network unavailable",
                "Reason Unknown reason; producer may use a newer event catalogue"]


def test_recent_socket_trace_shows_its_history_id_without_a_geoip_lookup():
    relay = RelayClient("/unused")
    relay._append(dict(type="port_change", action="open", proto="tcp", family=4, port=22,
                       session_id="abcdef123456", seq=17))
    geoip = mock.Mock()
    screen = Canvas(8, 156)
    _draw_events(screen, relay, _snapshot(), 0, False, compact=True, geoip=geoip)
    header, row = [text for y, x, text, _ in screen.calls if x == 2 and y in (1, 2)]
    assert "HISTORY ID" in header.upper() and "id=abcdef:17" in row
    geoip.lookup.assert_not_called()


def test_expanded_events_show_ipv6_endpoints_and_recorded_details_at_minimum_width():
    relay = RelayClient("/unused")
    src = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
    dst = "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff"
    relay._append(dict(proto="UDP", dport=53, src="192.0.2.9"))
    relay._append(dict(type="port_change", port=22, proto="tcp", action="open"))
    relay._append(dict(proto="TCP", src=src, sport=65535, dst=dst, dport=22, pkt_len=0,
                       ifindex=3, reason="TCP_NEW_ALLOW", reason_detail="Recorded policy explanation"))
    geoip = _geoip("country", "asn", country_name="Canada", asn=64500, network="2001:db8::/32", as_org="Example Net")
    screen = Canvas(12, 80)
    _draw_events(screen, relay, _service_snapshot(), 0, True, dport_filter=22, detail=True, geoip=geoip)
    rows = [text for _, x, text, _ in screen.calls if x == 2]
    assert f"src=[{src}]:65535  if=3 len=0 B" in rows
    assert f"dst=[{dst}]:22  service(current)=ssh" in rows
    assert "Source network  Canada · AS64500 · 2001:db8::/32 · Example Net" in rows
    assert "Reason  Recorded policy explanation" in rows
    assert rows[-1].startswith("1 retained matches · ")
    geoip.lookup.assert_called_once_with(src)


# A packet's details take five lines where a GeoIP database names its source network, four elsewhere.
@pytest.mark.parametrize("databases,tops,pages", [
    (("country", "asn"), [11, 15, 13, 15, 20, 12], [(13, "14-19/26 [PAUSED]"), (20, "21-26/26 [LIVE]")]),
    (("asn",), [11, 15, 13, 15, 20, 12], [(13, "14-19/26 [PAUSED]"), (20, "21-26/26 [LIVE]")]),
    ((), [11, 15, 12, 15, 18, 12], [(12, "13-17/26 [PAUSED]"), (18, "19-26/26 [LIVE]")]),
])
def test_expanded_events_page_by_record_height_and_follow_incoming_traffic(mouse_main, databases, tops, pages):
    packet = dict(proto="TCP", src="198.51.100.1", dport=22, verdict="ALLOW")
    socket = dict(type="port_change", port=22, proto="tcp", action="open")
    batches = iter(([socket] * 9 + [packet] * 6 + [socket] * 9 + [packet], [], [], [], [packet], []))

    def poll(relay):
        for record in next(batches):
            relay._append(record)

    draw = mouse_main(_snapshot(), poll_callback=poll, size=(20, 80), databases=databases,
                      keys_override=[ord("e"), ord("d"), curses.KEY_PPAGE, curses.KEY_NPAGE, -1, ord("d")])
    assert [(call.args[5], call.kwargs["event_detail"]) for call in draw.call_args_list] == list(
        zip(tops, [False, True, True, True, True, False]))
    for top, expected in pages:
        screen = Canvas(17, 80)
        _draw_events(screen, draw.relay, _snapshot(), top, True, detail=True, geoip=_geoip(*databases))
        rows = [(y, text) for y, x, text, _ in screen.calls if x == 2 and y > 1]
        assert [y for y, _ in rows] == list(range(2, 17))
        assert expected in rows[-1][1]


def test_copy_mode_freezes_display_drains_relay_and_restores_clicks(mouse_main):
    x, label, _ = next(tab for tab in page_tabs(140) if tab[2] == "events")
    draw = mouse_main(TuiSnapshot(), [(0, x + len(label) // 2, 1, 0, curses.BUTTON1_CLICKED)],
                      keys_override=[-1, curses.KEY_F2, -1, ord("e"), curses.KEY_DOWN,
                                     -1, curses.KEY_F2, curses.KEY_MOUSE])
    assert [call.args[10] for call in draw.call_args_list] == ["overview", "overview", "overview", "events"]
    assert [call.args[18] for call in draw.call_args_list] == [True, False, True, True]
    assert draw.relay.poll.call_count == 8
    assert draw.worker.get.call_count == 4
    assert draw.enable_mouse.call_count == 2
    assert draw.disable_mouse.call_count == 2  # enter copy mode, then exit cleanup
    draw.worker.stop.assert_called_once_with()


def test_copy_mode_preserves_mouse_disabled_on_unsupported_terminal(mouse_main):
    draw = mouse_main(TuiSnapshot(), keys_override=[-1, curses.KEY_F2, -1, curses.KEY_F2],
                      mouse_available=False)
    assert [call.args[18] for call in draw.call_args_list] == [False, False, False]
    draw.enable_mouse.assert_called_once_with()


def test_copy_mode_resumes_live_tail_after_events_arrive_while_paused(mouse_main):
    def packets(relay):
        for _ in range(50):
            relay._append(dict(proto="TCP", dport=22, verdict="ALLOW", reason="TCP_NEW_ALLOW"))
    draw = mouse_main(TuiSnapshot(), poll_callback=packets,
                      keys_override=[ord("e"), curses.KEY_F2, -1, -1, curses.KEY_F2])
    assert draw.call_count == 3
    visible = _event_capacity(40)
    assert draw.call_args.args[5] == _event_bottom_top(draw.relay, visible)


def test_copy_mode_keeps_manual_event_scroll_when_resuming(mouse_main):
    def packets(relay):
        for _ in range(50):
            relay._append(dict(proto="TCP", dport=22, verdict="ALLOW", reason="TCP_NEW_ALLOW"))
    draw = mouse_main(TuiSnapshot(), poll_callback=packets,
                      keys_override=[ord("e"), curses.KEY_UP, curses.KEY_F2, -1, curses.KEY_F2])
    assert draw.call_args.args[5] < _event_bottom_top(draw.relay, _event_capacity(40))


def test_copy_mode_ignores_approval_actions_and_quit_still_works(mouse_main, monkeypatch):
    from auto_xdp.admin import approvals
    mutations = []
    for name in ("approve_request", "reject_request", "revoke_request", "create_request", "reload_daemon"):
        action = mock.Mock()
        monkeypatch.setattr(approvals, name, action)
        mutations.append(action)
    draw = mouse_main(TuiSnapshot(approval_rows=[{"id": 7, "status": "pending"}]),
                      initial="approvals",
                      keys_override=[curses.KEY_F2, 10, ord("d"), ord("x"), ord("n"), -1])
    assert draw.call_count == 1
    assert draw.relay.poll.call_count == 6
    for action in mutations:
        action.assert_not_called()
    draw.worker.stop.assert_called_once_with()


@pytest.mark.parametrize("state", [curses.BUTTON1_CLICKED, curses.BUTTON1_DOUBLE_CLICKED])
def test_mouse_can_select_approval_but_never_approve_or_revoke(mouse_main, monkeypatch, state):
    from auto_xdp.admin import approvals
    mutations = []
    for name in ("approve_request", "reject_request", "revoke_request", "create_request", "reload_daemon"):
        action = mock.Mock()
        monkeypatch.setattr(approvals, name, action)
        mutations.append(action)
    snap = TuiSnapshot(approval_rows=[{"id": 7, "status": "pending"}])
    draw = mouse_main(snap, [(0, 5, 4, 0, state)], initial="approvals")
    assert draw.call_args.args[16] == 0
    for action in mutations:
        action.assert_not_called()


def test_clicking_current_tab_does_not_toggle_to_overview(mouse_main):
    x, label, _ = next(tab for tab in page_tabs(140) if tab[2] == "events")
    clicks = [(0, x + len(label) // 2, 1, 0, curses.BUTTON1_CLICKED)] * 2
    draw = mouse_main(TuiSnapshot(), clicks, initial="events")
    assert [call.args[10] for call in draw.call_args_list] == ["events", "events"]


def test_double_click_port_filters_full_events_page(mouse_main):
    screen = Canvas(42, 140)
    wins = _make_win_set(screen)
    y, x = wins.ports.getbegyx()
    draw = mouse_main(_snapshot(), [(0, x + 3, y + 2, 0, curses.BUTTON1_DOUBLE_CLICKED),
                                   (0, 10, 2, 0, curses.BUTTON1_CLICKED)])
    assert [call.args[10] for call in draw.call_args_list] == ["events", "events"]
    assert [call.args[13] for call in draw.call_args_list] == [443, None]


@pytest.mark.skipif(not hasattr(curses, "BUTTON5_PRESSED"), reason="terminal build has no wheel-down constant")
def test_mouse_wheel_scrolls_full_maps_page(mouse_main):
    snap = TuiSnapshot(maps=[MapUsage(str(i), "hash", 0, 10, 0.0) for i in range(100)])
    draw = mouse_main(snap, [(0, 5, 5, 0, curses.BUTTON5_PRESSED)], initial="maps")
    assert draw.call_args.args[4] == 3


def test_handler_page_keyboard_requests_inventory_and_scrolls_it(mouse_main):
    rows = [HandlerRow("UDP", index + 1, index + 100, "handler", "loaded") for index in range(40)]
    draw = mouse_main(TuiSnapshot(handlers=HandlerInventory(rows)), keys_override=[ord("h"), curses.KEY_DOWN])
    draw.worker.show_handlers.assert_called_once_with(True)
    assert draw.call_args.args[10] == "handlers"
    assert draw.call_args.kwargs["handler_cursor"] == 1
    assert draw.call_args.kwargs["handler_scroll"] == 0


@pytest.mark.parametrize("width,height", [(80, 20), (157, 42)])
def test_health_keeps_handlers_tab_without_active_modules(width, height):
    snap = _snapshot()
    snap.preview = True
    snap.cookie_runtime = (0, 90, 200, 1000, 0)
    snap.cookie_configured = False
    snap.handlers = HandlerInventory([HandlerRow("AVAILABLE", 0, None, "disabled-module", "available")],
                                     status="Live dispatch + local module catalog")
    screen = Canvas(height, width)
    relay = RelayClient("/unused")
    relay.status = "relay: connected"
    for page in ("cookie", "handlers"):
        _draw(screen, snap, relay, "", 0, 0, "ports", {}, _make_win_set(screen), "all", page=page)
        rows = screen.shown()
        assert "h Handlers" in rows[1]
        if page == "cookie":
            assert "disabled-module" not in "".join(rows)
            assert "Handlers" not in "".join(rows[header_rows(width):])
            assert "PgUp" not in "".join(rows)
        else:
            assert "disabled-module" in "".join(rows) and "available" in "".join(rows)
            assert "f active" in "".join(rows[:header_rows(width)])
    _draw(screen, snap, relay, "", 0, 0, "ports", {}, _make_win_set(screen), "all",
          page="handlers", all_handlers=False)
    filtered = "".join(screen.shown())
    assert "disabled-module" not in filtered
    assert "No active handlers" in filtered and "f show all" in filtered


def test_handler_active_filter_opens_the_visible_row_and_keeps_the_catalog(mouse_main, monkeypatch):
    from auto_xdp.tui import app
    rows = [HandlerRow("AVAILABLE", 0, None, "inactive", "available"),
            HandlerRow("TCP", 443, 12, "live", "loaded")]
    editor = mock.Mock(return_value="")
    monkeypatch.setattr(app, "edit_handler", editor)
    draw = mouse_main(TuiSnapshot(handlers=HandlerInventory(rows)),
                      keys_override=[ord("h"), 10, ord("f"), 10, ord("f"), 10])
    assert [call.args[1].name for call in editor.call_args_list] == ["inactive", "live", "inactive"]
    assert draw.call_args.kwargs["all_handlers"] and draw.call_args.args[1].handlers.rows == rows
    draw.worker.refresh_handlers.assert_not_called()


def test_find_handlers_page_reopens_the_full_catalog(mouse_main):
    snap = TuiSnapshot(handlers=HandlerInventory([HandlerRow("AVAILABLE", 0, None, "demo", "available")]))
    draw = mouse_main(snap, keys_override=[ord("h"), ord("f"), ord("/"), *"handlers", "\n"])
    assert [call.kwargs["all_handlers"] for call in draw.call_args_list] == [True, False, True]
    assert draw.call_args.args[10] == "handlers"
    draw.worker.refresh_handlers.assert_not_called()


def test_reopening_handlers_only_forces_refresh_on_explicit_request(mouse_main):
    snap = TuiSnapshot(handlers=HandlerInventory([HandlerRow("AVAILABLE", 0, None, "demo", "available")]))
    draw = mouse_main(snap, keys_override=[ord("h"), ord("o"), ord("h"), ord("r")])
    assert [call.kwargs["all_handlers"] for call in draw.call_args_list if call.args[10] == "handlers"] == [True] * 3
    draw.worker.refresh_handlers.assert_called_once_with()


@pytest.mark.parametrize("page", ["handlers", "cookie"])
def test_live_bindings_redraw_before_the_next_dashboard_sample(mouse_main, monkeypatch, page):
    from auto_xdp.admin.handler_catalog import Module
    from auto_xdp.tui import app
    module = Module("icmp", "ICMP", "/icmp.o", "icmp", 1)
    local = HandlerInventory([HandlerRow("AVAILABLE", 1, None, "ICMP", "available", module=module)])
    live = HandlerInventory([HandlerRow("ICMP", 1, 57, "ICMP", "loaded", module=module)])
    first = TuiSnapshot(handlers=local, collected_at=10.)
    second = replace(first, handlers=live)
    snapshots = iter([first, second, second])
    # No timer, user input or network refresh to trigger a redraw.
    monkeypatch.setattr(app.time, "monotonic", lambda: 10.)
    draw = mouse_main(first, initial=page, get_snapshot=lambda: next(snapshots), keys_override=[-1] * 3)
    assert [call.args[1].handlers for call in draw.call_args_list] == [local, live]
    draw.worker.refresh_handlers.assert_not_called()


def test_handler_selection_opens_editor_and_refreshes_inventory(mouse_main, monkeypatch):
    from auto_xdp.tui import app
    rows = [HandlerRow("UDP", port, port, "handler", "loaded") for port in (8080, 9090)]
    editor = mock.Mock(return_value="Configuration saved")
    monkeypatch.setattr(app, "edit_handler", editor)
    draw = mouse_main(TuiSnapshot(handlers=HandlerInventory(rows)),
                      keys_override=[ord("h"), curses.KEY_DOWN, 10])
    assert editor.call_args.args[1] == rows[1]
    draw.worker.refresh_handlers.assert_called_once()


@pytest.mark.parametrize("state,opens", [(curses.BUTTON1_CLICKED, False), (curses.BUTTON1_DOUBLE_CLICKED, True)])
def test_handler_mouse_selects_or_opens_without_applying(mouse_main, monkeypatch, state, opens):
    from auto_xdp.tui import app
    editor = mock.Mock(return_value="")
    monkeypatch.setattr(app, "edit_handler", editor)
    rows = [HandlerRow("UDP", port, port, "handler", "loaded") for port in (8080, 9090)]
    draw = mouse_main(TuiSnapshot(handlers=HandlerInventory(rows)), [(0, 10, 7, 0, state)], initial="handlers")
    assert draw.call_args.kwargs["handler_cursor"] == 1
    assert editor.called == opens


@pytest.mark.parametrize("width,height", [(80, 20), (80, 24), (100, 30), (140, 42), (200, 50)])
def test_handler_configuration_pages_fit_terminal_and_show_module_options(width, height, tmp_path):
    from auto_xdp.admin import handler_catalog as catalog
    from auto_xdp.tui.handler_editor import draw_form
    context = catalog.Context(tmp_path / "config", tmp_path, tmp_path / "custom", tmp_path / "bpf", tmp_path / "run")
    module = catalog.select(context, "syncookie")
    row = HandlerRow("AVAILABLE", 0, None, module.name, "available", module=module)
    screen = Canvas(height, width)
    fields = catalog.fields_for(module)
    draw_form(screen, row, fields, catalog.settings(module, {}), 2)
    output = "\n".join(item[2] for item in screen.calls)
    assert "SYN Cookie" in output and "Activation threshold" in output
    assert "TC ingress" in output
    draw_form(screen, row, fields, catalog.settings(module, {}), len(fields) - 1)
    assert "Port SYN/s by service" in "\n".join(item[2] for item in screen.calls)


@pytest.mark.parametrize("keys,expected", [([ord(" "), 27], []), ([ord("s"), ord("a"), 27], [False, True])])
def test_handler_editor_save_apply_and_cancel_are_distinct(tmp_path, monkeypatch, keys, expected):
    from auto_xdp.admin import handler_catalog as catalog
    from auto_xdp.tui.handler_editor import edit_handler
    context = catalog.Context(tmp_path / "config", tmp_path, tmp_path / "custom", tmp_path / "bpf", tmp_path / "run")
    module = catalog.select(context, "gre")
    class EditorScreen(Canvas):
        def timeout(self, value):
            pass
        def nodelay(self, value):
            pass
        def getch(self):
            return next(sequence)
    sequence = iter(keys)
    configure = mock.Mock(return_value="Saved")
    monkeypatch.setattr(catalog, "configure", configure)
    edit_handler(EditorScreen(24, 80), HandlerRow("AVAILABLE", 47, None, "GRE", "available", module=module), context, lambda *args: "")
    assert [call.kwargs["apply"] for call in configure.call_args_list] == expected


@pytest.mark.component
def test_handler_editor_rejects_a_form_opened_before_another_edit(tmp_path, monkeypatch):
    import os
    from auto_xdp.admin import config_file, handler_catalog as catalog
    from auto_xdp.tui.handler_editor import edit_handler
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "fchown", lambda *args: None)
    context = catalog.Context(tmp_path / "config", tmp_path, tmp_path / "custom", tmp_path / "bpf", tmp_path / "run")
    config_file.write_toml(context.config, {"modules": {"icmp": {"enabled": False}}})
    module = catalog.select(context, "icmp")
    keys = iter([ord("s"), 27])
    class EditorScreen(Canvas):
        def timeout(self, value):
            pass
        def getch(self):
            key = next(keys)
            if key == ord("s"):
                document = config_file.read_snapshot(context.config)
                document.data["modules"]["icmp"]["enabled"] = True
                document.save()
            return key
    result = edit_handler(EditorScreen(24, 80), HandlerRow("AVAILABLE", 1, None, "ICMP", "available", module=module),
                          context, lambda *args: "")
    assert "Configuration changed" in result
    assert config_file.load_toml(context.config) == {"modules": {"icmp": {"enabled": True}}}


def test_runtime_row_edits_its_binding_instead_of_last_saved_target():
    from auto_xdp.admin import handler_catalog as catalog
    from auto_xdp.tui.handler_editor import form_values
    module = catalog.Module("custom", "Custom", "/custom.o")
    row = HandlerRow("TC_UDP", 5353, 10, "egress", "loaded", module=module)
    values = form_values(row, {"modules": {"custom": {"draft": {"target": 80, "kind": "tcp"}}}})
    assert values["target"] == 5353 and values["kind"] == "udp"


def test_unbound_runtime_program_does_not_invent_a_dispatch_target():
    screen = Canvas(24, 100)
    draw_handlers(screen, HandlerInventory([HandlerRow("PROGRAM", 1234, 1234, "unbound", "pin only")]), 0)
    line = next(text for _, _, text, _ in screen.calls if text.startswith("unbound"))
    assert line.split() == ["unbound", "pin", "only", "-", "1234"]


@pytest.mark.parametrize("width,height", [(80, 20), (80, 24), (100, 30), (140, 42), (200, 50)])
def test_handler_build_warning_keeps_live_id_and_exposes_scrollable_diagnostics(width, height):
    from auto_xdp.admin import handler_catalog as catalog
    from auto_xdp.tui.handler_editor import draw_form, draw_errors
    error = "source.c:7: error: expected expression\n" + "long compiler diagnostic " * 30 + "\nLAST ERROR LINE"
    module = catalog.Module("failed", "Failed rebuild", "/source.c", "tcp", 8080, build_error=error)
    row = HandlerRow("TCP", 8080, 42, module.name, "loaded", module=module)
    screen = Canvas(height, width)
    draw_handlers(screen, HandlerInventory([row]), 0)
    output = "\n".join(text for _, _, text, _ in screen.calls)
    assert "⚠" in output and "loaded" in output and "42" in output and "Last build/check failed" in output
    draw_form(screen, row, catalog.fields_for(module), catalog.settings(module, {}), 0)
    assert "e errors" in "\n".join(text for _, _, text, _ in screen.calls)
    draw_errors(screen, row, 0)
    assert "source.c:7: error: expected expression" in "\n".join(text for _, _, text, _ in screen.calls)
    draw_errors(screen, row, 10000)
    assert "LAST ERROR LINE" in "\n".join(text for _, _, text, _ in screen.calls)


def test_handler_error_view_returns_to_form_without_applying(tmp_path, monkeypatch):
    from auto_xdp.admin import handler_catalog as catalog
    from auto_xdp.tui import handler_editor
    context = catalog.Context(tmp_path / "config", tmp_path, tmp_path / "custom", tmp_path / "bpf", tmp_path / "run")
    module = catalog.Module("failed", "Failed", "/source.c", build_error="compiler error")
    sequence = iter([ord("e"), curses.KEY_NPAGE, 27, ord("s"), 27])
    class EditorScreen(Canvas):
        def timeout(self, value):
            pass
        def nodelay(self, value):
            pass
        def getch(self):
            return next(sequence)
    configure = mock.Mock(return_value="Saved")
    monkeypatch.setattr(catalog, "configure", configure)
    with mock.patch.object(handler_editor, "draw_errors", wraps=handler_editor.draw_errors) as diagnostics:
        handler_editor.edit_handler(EditorScreen(20, 80), HandlerRow("AVAILABLE", 0, None, "Failed", "build fail", module=module),
                                    context, lambda *args: "")
    assert diagnostics.called
    configure.assert_called_once()
    assert configure.call_args.kwargs["apply"] is False


@pytest.mark.parametrize("width,height", [(80, 20), (140, 42), (280, 70)])
def test_activation_errors_are_scrollable_without_build_failures(tmp_path, monkeypatch, width, height):
    from auto_xdp.admin import handler_catalog as catalog
    from auto_xdp.tui import handler_editor
    context = catalog.Context(tmp_path / "config", tmp_path, tmp_path / "custom", tmp_path / "bpf", tmp_path / "run")
    module = catalog.Module("minecraft", "Minecraft Java", "/minecraft.o", "minecraft", 1)
    error = "Configuration saved, but activation failed:\ntracepoint fallback warning\n" + "detail line\n" * 100 + "ACTUAL FAILURE AT END"
    sequence = iter([ord("a"), ord("e"), *([curses.KEY_NPAGE] * 30), 27, ord("s"), ord("e"), 27, ord("a"), 27])
    class EditorScreen(Canvas):
        def timeout(self, value):
            pass
        def getch(self):
            return next(sequence)
    configure = mock.Mock(side_effect=[RuntimeError(error), "Saved draft", "Applied"])
    monkeypatch.setattr(catalog, "configure", configure)
    monkeypatch.setattr(catalog, "discover", lambda *args: [module])
    screen = EditorScreen(height, width)
    with mock.patch.object(handler_editor, "draw_errors", wraps=handler_editor.draw_errors) as diagnostics, \
            mock.patch.object(handler_editor, "draw_form", wraps=handler_editor.draw_form) as forms:
        result = handler_editor.edit_handler(screen, HandlerRow("AVAILABLE", 1, None, module.name, "available", module=module),
                                            context, lambda *args: "")
    assert result == "Applied"
    assert any(call.kwargs.get("operation_error") == error for call in diagnostics.call_args_list)
    assert forms.call_args.kwargs["operation_error"] == ""
    assert [call.kwargs["apply"] for call in configure.call_args_list] == [True, False, True]
    handler_editor.draw_errors(screen, HandlerRow("AVAILABLE", 1, None, module.name, "available", module=module),
                               10000, operation_error=error)
    assert "ACTUAL FAILURE AT END" in "\n".join(text for _, _, text, _ in screen.calls)


def test_maps_byte_toggle_is_available_from_keyboard(mouse_main):
    draw = mouse_main(TuiSnapshot(), initial="maps", keys_override=[ord("b")])
    assert draw.call_args.kwargs["map_bytes"] is True


def _network_fixture(root, *, index=2, values=(1000, 2000, 10, 20)):
    path = root / "eth0"
    (path / "statistics").mkdir(parents=True, exist_ok=True)
    (path / "ifindex").write_text(str(index))
    (path / "speed").write_text("10000")
    for name, value in zip(("rx_bytes", "tx_bytes", "rx_packets", "tx_packets"), values):
        (path / "statistics" / name).write_text(str(value))


def test_network_sampling_uses_counter_deltas(tmp_path):
    net = tmp_path / "net"
    _network_fixture(net)
    sampler = NetworkSampler(net)
    assert sampler.sample("eth0", 10).rx_bytes_rate is None
    _network_fixture(net, values=(3000, 2600, 14, 24))
    network = sampler.sample("eth0", 12)
    assert network.rx_bytes_rate == 1000
    assert network.tx_bytes_rate == 300
    assert network.rx_packets_rate == 2
    assert network.speed_mbps == 10000


def test_counter_reset_and_interface_replacement_do_not_spike_graph(tmp_path):
    net = tmp_path / "net"
    _network_fixture(net)
    sampler = NetworkSampler(net)
    sampler.sample("eth0", 1)
    _network_fixture(net, values=(3000, 3000, 30, 30))
    sampler.sample("eth0", 2)
    _network_fixture(net, values=(100, 100, 1, 1))
    network = sampler.sample("eth0", 3)
    assert network.rx_bytes_rate is None
    assert network.rx_history == (None,)
    _network_fixture(net, index=3, values=(10000000, 10000000, 1000, 1000))
    network = sampler.sample("eth0", 4)
    assert network.rx_bytes_rate is None and network.rx_history == (None,)


def test_unavailable_metrics_are_unknown_and_history_is_bounded(tmp_path):
    sampler = NetworkSampler(tmp_path / "net")
    network = sampler.sample("eth0", 1)
    assert network.rx_bytes_rate is None and network.rx_bytes is None
    _network_fixture(tmp_path / "net")
    for tick in range(2, 270):
        network = sampler.sample("eth0", tick)
    assert len(network.rx_history) == 240
    assert len(network.tx_history) == 240


@pytest.mark.parametrize("mode,backend,expected", [
    ("audit", "inactive", "AUDIT | not filtering"),
    ("observe", "inactive", "OBSERVE | not filtering"),
    ("enforce", "xdp", "ENFORCE | filtering"),
    ("enforce", "inactive", "ENFORCE | not active"),
    ("audit", "xdp", "AUDIT | check backend"),
    ("unknown", "xdp", "UNKNOWN | check config"),
])
def test_overview_mode_badge_separates_policy_from_active_backend(mode, backend, expected):
    from auto_xdp.tui.dashboard import _draw_header
    snap = _snapshot()
    snap.policy_mode, snap.backend = mode, backend
    snap.under_attack, snap.packet_events_enabled = True, False
    for width in (80, 140, 240):
        screen = Canvas(24, width)
        with mock.patch("curses.color_pair", side_effect=lambda pair: pair << 8):
            _draw_header(screen, snap, "overview", "12:34:56")
        assert any(y == 0 and text == expected for y, _, text, _ in screen.calls)


def test_handlers_put_program_name_first_and_omit_role_column():
    screen = Canvas(24, 100)
    draw_handlers(screen, HandlerInventory([HandlerRow("PROGRAM", 1234, 1234, "unbound", "pin only")]), 0)
    header = next(text for y, x, text, _ in screen.calls if y == 2 and x == 2)
    assert header.startswith("PROGRAM") and "ROLE" not in header
    assert next(text for y, x, text, _ in screen.calls if y == 3 and x == 2).startswith("unbound")


@pytest.mark.parametrize("answer,approved", [("y", True), ("", False), ("n", False)])
def test_audit_enter_requires_confirmation(mouse_main, monkeypatch, answer, approved):
    from auto_xdp.tui import app
    snap = _snapshot()
    snap.audit_rows = [{"action": "drop", "subject": "sshd.service", "port": 22, "protocol": "tcp", "zone": "public",
                        "attribution": "exact", "reason": "unknown or unapproved workload ownership",
                        "approval": {"subject": "sshd", "resolve": {"systemd_unit": "sshd.service"}}}]
    approve = mock.Mock(return_value="approved")
    monkeypatch.setattr(app.os, "geteuid", lambda: 0)
    monkeypatch.setattr(app, "_tui_prompt", lambda *args: answer)
    monkeypatch.setattr(app, "_approve_audit_row", approve)
    mouse_main(snap, initial="audit", keys_override=[10])
    assert approve.call_count == int(approved)


def test_audit_mouse_selects_without_approving(mouse_main, monkeypatch):
    from auto_xdp.tui import app
    snap = _snapshot()
    snap.audit_rows = [{"action": "drop"}, {"action": "drop"}]
    approve = mock.Mock()
    monkeypatch.setattr(app, "_approve_audit_row", approve)
    draw = mouse_main(snap, [(0, 10, 5, 0, curses.BUTTON1_DOUBLE_CLICKED)], initial="audit")
    approve.assert_not_called()
    assert draw.call_args.args[15] == 1


@pytest.mark.component
@pytest.mark.parametrize("intervening_edit", [False, True])
def test_retry_after_saved_activation_failure(tmp_path, monkeypatch, intervening_edit):
    import os
    from auto_xdp.admin import config_file, handler_catalog as catalog
    from auto_xdp.tui.handler_editor import edit_handler

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "fchown", lambda *args: None)
    context = catalog.Context(tmp_path / "config", tmp_path, tmp_path / "custom", tmp_path / "bpf", tmp_path / "run")
    config_file.write_toml(context.config, {"policy": {"mode": "audit"}})
    module = catalog.select(context, "icmp")
    activate = mock.Mock(side_effect=[RuntimeError("activation deferred"), {}])
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", activate)
    keys = iter([ord("a"), ord("a"), 27])

    class EditorScreen(Canvas):
        def timeout(self, value):
            self.delay = value

        def getch(self):
            key = next(keys)
            if key == ord("a") and activate.call_count and intervening_edit:
                other = config_file.read_snapshot(context.config)
                other.data["daemon"] = {"log_level": "debug"}
                other.save()
            return key

    screen = EditorScreen(24, 90)
    result = edit_handler(screen, HandlerRow("AVAILABLE", 1, None, "ICMP", "available", module=module),
                          context, lambda *args: "")
    # Real curses windows have no getdelay(); the main loop's poll delay is restored explicitly.
    assert not hasattr(screen, "getdelay") and screen.delay == 200
    if intervening_edit:
        assert "Configuration changed" in result
        assert config_file.load_toml(context.config)["daemon"]["log_level"] == "debug"
        assert activate.call_count == 1
    else:
        assert "Configuration saved" in result
        assert activate.call_count == 2


def _pair(attr):
    """The colour pair of a call drawn while color_pair is patched to `pair << 8`."""
    return (attr >> 8) & 0xFF


def _header_text(snap, relay=None, width=120):
    from auto_xdp.tui.dashboard import _draw_header, health_issues
    screen = Canvas(24, width)
    with mock.patch("curses.color_pair", side_effect=lambda pair: pair << 8):
        _draw_header(screen, snap, "overview", "12:34:56", health_issues(snap, relay))
    return screen, next(((text, attr) for y, _, text, attr in screen.calls if y == 0 and text[:1] in ("●", "▲")),
                        ("", 0))


def test_header_states_health_once_and_names_the_first_issue():
    from auto_xdp.tui.widgets import _CP_BAR_OK, _CP_BAR_ERROR, _CP_BAR_WARN
    relay = RelayClient("/unused")
    relay.status = "relay: connected"
    snap = _snapshot()
    _, (text, attr) = _header_text(snap, relay)
    assert text == "● OK" and _pair(attr) == _CP_BAR_OK

    relay.status = "relay: disconnected"
    _, (text, attr) = _header_text(snap, relay)
    assert text == "▲ relay disconnected" and _pair(attr) == _CP_BAR_WARN

    snap.rates["EVENT_LOST"] = (12.0, None)
    snap.cookie_configured, snap.cookie_runtime = True, (0, 50, 80, 1000, 10**9)
    _, (text, _) = _header_text(snap, relay)
    assert text == "▲ SYN cookie configured but not active (+2 more)"

    # Protection that failed to come up outranks everything and is shown in red.
    snap.protection_error = "Protection inactive: maps missing"
    _, (text, attr) = _header_text(snap, relay)
    assert text.startswith("▲ Protection inactive: maps missing") and _pair(attr) == _CP_BAR_ERROR

    # Recording switched off on purpose is one issue, not a lost relay as well.
    quiet = _snapshot()
    quiet.under_attack, quiet.packet_events_enabled = True, False
    quiet.rates["EVENT_RATE_LIMITED"] = (900.0, None)
    _, (text, _) = _header_text(quiet, relay)
    assert text == "▲ packet events off"

    # Audit and observe modes run no XDP program, so there is no relay to miss;
    # but a host that is not filtering is never labelled OK.
    audit = _snapshot()
    audit.policy_mode, audit.backend = "audit", "inactive"
    relay.status = "relay: disconnected"
    _, (text, _) = _header_text(audit, relay)
    assert text == ""
    broken = _snapshot()
    broken.backend, broken.attach_targets = "inactive", []
    relay.status = "relay: connected"
    _, (text, _) = _header_text(broken, relay)
    assert text == ""  # the red "not active" badge speaks for itself


def test_health_says_when_the_event_list_is_only_a_sample():
    from auto_xdp.tui.dashboard import health_issues
    relay = RelayClient("/unused")
    relay.status = "relay: connected"
    snap = _snapshot()
    for idle in ((None, None), (0.0, None)):
        snap.rates["EVENT_RATE_LIMITED"] = idle
        assert health_issues(snap, relay) == []
    # A flood spends the per-CPU event budget: counters stay exact, events are sampled.
    snap.rates["EVENT_RATE_LIMITED"] = (120000.0, None)
    assert health_issues(snap, relay) == ["packet events are rate-limited"]
    snap.rates["EVENT_LOST"] = (3.0, None)
    assert health_issues(snap, relay) == ["packet events are being lost", "packet events are rate-limited"]
    # Admitted connections are sampled on any busy server; that is not a fault.
    busy = _snapshot()
    busy.rates["EVENT_ALLOW_RATE_LIMITED"] = (5000.0, None)
    assert health_issues(busy, relay) == []


def test_health_items_have_specific_destinations_and_keep_the_header_order():
    from auto_xdp.admin.handler_catalog import Module
    from auto_xdp.tui.dashboard import health_items, health_issues
    snap = _snapshot()
    snap.attach_targets += [("eth1", "xdp off"), ("eth2", "unknown")]
    failed = Module("demo", "Demo", "/demo.c", build_error="bad object")
    cookie = Module("syncookie", "SYN Cookie", "/guard.c", kind="syncookie")
    snap.handlers.rows = [
        HandlerRow("TCP", 80, 2, "web", "loaded", module=failed),
        HandlerRow("TC_TCP", 80, 3, "web", "loaded", module=failed),
        HandlerRow("SYNCOOKIE", 0, 5, "guard", "incomplete", module=cookie),
    ]
    snap.audit_status = "audit: cannot read listeners"
    snap.rates["EVENT_LOST"] = (3.0, None)
    relay = SimpleNamespace(status="relay: disconnected")
    items = health_items(snap, relay)
    assert [(item.page, item.module_id) for item in items] == [
        ("overview", ""), ("handlers", "demo"), ("handlers", "syncookie"),
        ("audit", ""), ("cookie", ""), ("events", ""),
    ]
    assert "eth1 (xdp off)" in items[0].text and "eth2 (unknown)" in items[0].text
    assert "enp1s0" not in items[0].text
    assert all(item.hint.strip() for item in items)
    assert health_issues(snap, relay) == [item.text for item in items]
    snap.protection_error = "Protection inactive: missing maps"
    snap.audit_status = "approvals: request store unreadable"
    refreshed = health_items(snap, relay)
    assert refreshed[0].text == snap.protection_error and len(refreshed) == len(items)
    assert refreshed[3].page == "approvals"


def test_health_items_only_report_observed_or_expected_bindings():
    from auto_xdp.admin.handler_catalog import Module
    from auto_xdp.tui.dashboard import health_items
    snap = _snapshot()
    module = Module("local", "Local", "/local.c")
    snap.handlers.rows = [
        HandlerRow("AVAILABLE", 0, None, "local", "available", module=module),
        HandlerRow("PROGRAM", 23, 23, "orphan", "pin only"),
    ]
    assert not health_items(snap)
    snap.handlers.rows.append(HandlerRow("TCP", 1234, None, "local", "configured", module=module))
    assert [item.module_id for item in health_items(snap)] == ["local"]
    snap.backend, snap.attach_targets = "nftables", []
    assert not health_items(snap)
    snap.backend = "inactive"
    assert [item.page for item in health_items(snap)] == ["overview"]
    snap.policy_mode = "audit"
    assert not health_items(snap)


@pytest.mark.parametrize("width", [80, 110, 127, 128, 132, 157, 180])
@pytest.mark.parametrize("page,preview", [("overview", False), ("overview", True), ("handlers", True), ("maps", False)])
def test_header_shortcuts_fit_and_are_clickable_beside_wide_characters(width, page, preview):
    from auto_xdp.tui.dashboard import _draw_header
    snap = _snapshot()
    snap.preview = preview
    snap.hostname = "主机" * 25
    snap.audit_status = "audit: " + "出错" * 40
    snap.rates["EVENT_LOST"] = (1.0, None)
    screen = Canvas(24, width)
    _draw_header(screen, snap, page, "12:34:56", focus="events")
    rows = screen.shown()
    assert "(+1 more)" in rows[0] and "12:34:56" in rows[0]
    assert ("PREVIEW" in rows[0]) == preview
    if preview and width >= 140:
        assert "RHEL 10.3 | enp1s0 | READ-ONLY PREVIEW" in rows[0]
        assert "主机" not in rows[0].replace(" ", "")
    shortcuts = rows[1 if width >= 128 else 2]
    assert {"overview": "Tab focus", "maps": "b bytes", "handlers": "f active"}[page] in shortcuts
    assert all(y < header_rows(width) for y, _, _, _ in screen.calls)
    for line in range(header_rows(width)):
        spans = sorted((x, x + sum(map(_cell_width, text))) for y, x, text, _ in screen.calls if y == line and text)
        assert all(end <= start for (_, end), (start, _) in zip(spans, spans[1:]))
    y = 0 if width >= 128 else 2
    for label, key in (("/ Find", ord("/")), ("! Issues", ord("!")), ("F2 Copy", curses.KEY_F2), ("q Quit", ord("q"))):
        start = rows[y].index(label)
        for x in (start, start + len(label) - 1):
            action = _mouse_action(screen, None, page, x, y, curses.BUTTON1_CLICKED)
            assert action and action.kind == "shortcut" and action.key == key
        assert _mouse_action(screen, None, page, start + len(label), y, curses.BUTTON1_CLICKED) is None


@pytest.mark.parametrize("width,row", [(80, 2), (128, 0), (157, 0)])
def test_clicking_copy_then_quit_runs_the_keyboard_actions(mouse_main, width, row):
    snap = _snapshot()
    screen, _ = _header_text(snap, width=width)
    strip = screen.shown()[row]
    clicks = [(0, strip.index(label), row, 0, curses.BUTTON1_CLICKED) for label in ("F2 Copy", "q Quit")]
    draw = mouse_main(snap, clicks, size=(24, width),
                      keys_override=[curses.KEY_MOUSE, curses.KEY_F2, curses.KEY_MOUSE, ord("e")])
    assert [call.args[18] for call in draw.call_args_list] == [False, True]
    assert draw.disable_mouse.call_count == 2  # Enter copy mode, then exit cleanup.


@pytest.mark.parametrize("width", [80, 81, 96, 120, 240])
def test_header_health_never_overlaps_the_badge_or_the_clock(width):
    snap = _snapshot()
    snap.protection_error = "Protection inactive: " + "a very long reason " * 12
    snap.hostname = "a-rather-long-hostname.example.internal"
    screen, (text, _) = _header_text(snap, None, width)
    row = sorted((x, x + sum(map(_cell_width, body))) for y, x, body, _ in screen.calls if y == 0)
    assert all(end <= start for (_, end), (start, _) in zip(row, row[1:])), row
    assert text.startswith("▲ Protection")
    assert text.startswith("▲ Protection inactive") or (width < 96 and text.endswith("…"))


def test_events_page_shows_one_packet_per_line_until_details_are_asked_for():
    assert _event_capacity(23) == 20
    assert _event_capacity(23, detail=True) == 5 and _event_capacity(23, detail=True, located=True) == 4
    # The overview panel and socket-only traces were always one line each.
    assert _event_capacity(23, compact=True, detail=True, located=True) == 20
    assert _event_capacity(23, port_only=True, detail=True, located=True) == 20
    relay = RelayClient("/unused")
    for index in range(12):
        relay._append(dict(proto="TCP", src="198.51.100.1", sport=50000 + index, dst="192.0.2.1", dport=22,
                           verdict="DROP", reason="PORT_NOT_AUTHORIZED", ifindex=3, pkt_len=60))
    def rows(detail, geoip=None):
        screen = Canvas(15, 120)
        with mock.patch("curses.color_pair", return_value=0):
            _draw_events(screen, relay, _snapshot(), 0, False, detail=detail, geoip=geoip)
        texts = [text for _, _, text, _ in screen.calls]
        return (sum("PORT_NOT_AUTHORIZED" in text for text in texts), sum("if=3" in text for text in texts),
                sum(text.startswith("Source network") for text in texts))
    assert rows(False) == (12, 0, 0) and rows(True) == (3, 3, 0)
    assert rows(False, _geoip("country")) == (12, 0, 0) and rows(True, _geoip("country")) == (2, 2, 2)


def test_handler_rows_are_coloured_by_state_and_show_paths_only_when_selected():
    from auto_xdp.tui.widgets import _CP_GREEN, _CP_SELECTED, _CP_TEXT, _CP_YELLOW
    inventory = HandlerInventory([
        HandlerRow("SLOT", 47, 15, "gre", "loaded", "protocol_handlers/47/prog", "/custom/gre.c", "gre detail"),
        HandlerRow("SLOT", 50, None, "esp", "available", source="/custom/esp.c", detail="esp detail"),
        HandlerRow("PROGRAM", 0, None, "cookie", "missing", source="/custom/cookie.o", detail="cookie detail"),
    ])
    screen = Canvas(24, 120)
    with mock.patch("curses.color_pair", side_effect=lambda pair: pair << 8):
        draw_handlers(screen, inventory, 0, cursor=1)
    by_row = {y: (text, attr) for y, x, text, attr in screen.calls if x in (2, 4)}
    assert _pair(by_row[3][1]) == _CP_GREEN       # serving traffic
    assert _pair(by_row[5][1]) == _CP_SELECTED    # the cursor
    assert _pair(by_row[7][1]) == _CP_YELLOW      # needs attention
    assert "config=" not in by_row[4][0] and by_row[4][0] == "gre detail"
    assert by_row[6][0].startswith("config=/custom/esp.c")
    screen = Canvas(24, 120)
    with mock.patch("curses.color_pair", side_effect=lambda pair: pair << 8):
        draw_handlers(screen, inventory, 0, cursor=0)
    assert _pair(next(attr for y, x, _, attr in screen.calls if (y, x) == (5, 2))) == _CP_TEXT  # merely on offer


def test_compact_map_panel_reports_whole_percentages():
    rows = [MapUsage("idle", "hash", 0, 1000, 0.0), MapUsage("light", "hash", 2, 1000, 0.2),
            MapUsage("busy", "hash", 615, 1000, 61.5), MapUsage("fixed", "array", 16, 16, 100.0)]
    screen = Canvas(8, 44)
    _draw_maps(screen, rows, 0, False)
    lines = [text for y, x, text, _ in screen.calls if 2 <= y < 6 and x == 2]
    assert [line.split()[-1] for line in lines] == ["0%", "<1%", "62%", "fixed"]


@pytest.mark.parametrize("width", [49, 57, 58, 77, 78, 120])
def test_network_graphs_state_their_scale(width):
    from auto_xdp.tui.dashboard import _draw_network
    snap = _snapshot()
    screen = Canvas(12, width)
    _draw_network(screen, snap.network, snap)
    labels = [(x, text) for _, x, text, _ in screen.calls if text.startswith("peak ")]
    assert [text for _, text in labels] == ["peak 800.00 Mb/s", "peak 80.00 Mb/s"]
    # Beside the totals where those fit, at the right edge of a narrower panel.
    assert [x for x, _ in labels] == ([38, 38] if width >= 78 else [width - 18, width - 17])
    for row, rate, peak, packets in ((1, "RX 800.00 Mb/s", "peak 800.00 Mb/s", "1.50M pps"),
                                     (10, "TX 80.00 Mb/s", "peak 80.00 Mb/s", "12.00k pps")):
        line = " ".join(screen.shown()[row].split())
        assert rate in line and peak in line                    # neither label is written over the other
        assert (packets in line) is (width >= 58)
        assert ("total" in line) is (width >= 78)


def _reading(snap, rate, total):
    return replace(snap.network, rx_history=(rate,), tx_history=(rate,), rx_bytes_rate=rate, tx_bytes_rate=rate,
                   rx_bytes=total, tx_bytes=total)


@pytest.mark.parametrize("width", [49, 57, 58, 77, 78, 120])
@pytest.mark.parametrize("ascii_mode", [False, True])
def test_the_network_panel_redrawn_over_itself_shows_only_the_new_reading(monkeypatch, width, ascii_mode):
    """Between full frames only this panel is drawn again; a terminal keeps every cell that is not rewritten."""
    from auto_xdp.tui import widgets
    from auto_xdp.tui.dashboard import _draw_network
    monkeypatch.setattr(widgets, "_ascii_glyphs", ascii_mode)
    snap = _snapshot()
    # Each pair of readings makes a label shorter: a longer one would cover the old text by itself.
    readings = [_reading(snap, 124998.75, 1023 * 2**20), _reading(snap, 125000.0, 2**30),      # 999.99 kb/s, 1.00 Mb/s
                snap.network, _reading(snap, None, None), _reading(snap, 1.0, 1)]
    screen = Canvas(12, width)
    for reading in readings:
        _draw_network(screen, reading, snap)
        fresh = Canvas(12, width)
        _draw_network(fresh, reading, snap)
        assert screen.shown() == fresh.shown()
    assert "peak 8 b/s" in " ".join(screen.shown())


def test_the_network_panel_redrawn_alone_leaves_the_other_panels_as_they_were():
    from auto_xdp.tui.dashboard import _draw_network
    snap, relay = _snapshot(), RelayClient("/unused")
    snap.network = _reading(snap, 124998.75, 1023 * 2**20)
    screen = Canvas(24, 100)
    wins = _make_win_set(screen)
    _draw(screen, snap, relay, "", 0, 0, "ports", {}, wins, "all")
    assert "peak 999.99 kb/s" in " ".join(screen.shown())
    later = replace(snap, network=_reading(snap, 125000.0, 2**30))
    _draw_network(wins.network, later.network, later)      # the frame between two full ones
    fresh = Canvas(24, 100)
    _draw(fresh, later, relay, "", 0, 0, "ports", {}, _make_win_set(fresh), "all")
    assert screen.shown() == fresh.shown()


@pytest.mark.parametrize("query,page", [("tcp/451", "overview"), ("tcp_port_cfg", "maps"),
                                       ("nginx", "audit"), ("#29", "approvals"), ("draft", "handlers")])
def test_find_selects_without_activating(mouse_main, monkeypatch, query, page):
    from auto_xdp.tui import app
    from auto_xdp.admin.handler_catalog import Module
    snap = _snapshot()
    snap.handlers = HandlerInventory([
        HandlerRow("UDP", 80, 4, "old", "loaded"),
        HandlerRow("SYNCOOKIE", 0, 5, "guard", "loaded", module=Module("syncookie", "SYN Cookie", "", "syncookie"),
                   draft=True)])
    snap.audit_rows = [dict(subject="nginx", address="::", port=451, protocol="tcp", zone="public")]
    snap.approval_rows = [dict(id=29, subject="web", status="pending", zone="public", protocol="tcp", ports=[451])]
    for name in ("edit_handler", "_approve_tui_request", "_approve_audit_row", "_tui_prompt"):
        monkeypatch.setattr(app, name, mock.Mock(side_effect=AssertionError(name)))
    draw = mouse_main(snap, initial="approvals" if page == "approvals" else "overview",
                      keys_override=[ord("/"), *query, "\n"])
    assert draw.call_count == 1 and draw.call_args.args[10] == page
    if page == "handlers":
        assert draw.call_args.kwargs["all_handlers"]
        assert draw.call_args.kwargs["handler_cursor"] == 1
    elif page == "maps":
        assert draw.call_args.kwargs["map_highlight"] == "tcp_port_cfg"
    elif page == "overview":
        assert draw.call_args.args[12:14] == (8, 451)
    assert draw.relay.poll.call_count >= len(query)


def test_issue_jump_and_cancel_preserve_context(mouse_main):
    snap = _snapshot()
    snap.cookie_configured = True
    snap.cookie_runtime = (0, 90, 200, 1000, 0)
    draw = mouse_main(snap, keys_override=[ord("!"), "\n", ord("/"), "q", "\x1b"])
    assert [c.args[10] for c in draw.call_args_list] == ["cookie", "cookie"]
    # Health uses the handler inventory too. Cancelling Find must leave it active.
    draw.worker.show_handlers.assert_called_once_with(True)


@pytest.mark.parametrize("key", [10, ord("x"), ord("d")])
def test_request_refresh_cannot_change_target_under_keystroke(mouse_main, monkeypatch, key):
    from auto_xdp.tui import app
    selected = dict(id=1, subject="web", status="pending")
    other = dict(id=2, subject="db", status="approved" if key == ord("x") else "pending")
    snapshots = iter([TuiSnapshot(approval_rows=[selected]), TuiSnapshot(approval_rows=[other])])
    monkeypatch.setattr(app.os, "geteuid", lambda: 0)
    for owner, action in ((app, "_approve_tui_request"), (app, "_tui_prompt"), (app.approvals, "revoke_request")):
        monkeypatch.setattr(owner, action, mock.Mock(side_effect=AssertionError(action)))
    draw = mouse_main(None, initial="approvals", keys_override=[-1, key], get_snapshot=lambda: next(snapshots))
    assert "Selection changed" in draw.call_args.args[3]


def test_handler_reordering_keeps_the_editor_on_the_visible_target(mouse_main, monkeypatch):
    from auto_xdp.tui import app
    rows = [HandlerRow("UDP", port, port, "demo", "loaded") for port in (4000, 4001)]
    old = TuiSnapshot(handlers=HandlerInventory(rows))
    new = TuiSnapshot(handlers=HandlerInventory(rows[::-1]))
    snapshots = iter([old, new, new])
    editor = mock.Mock(return_value="")
    monkeypatch.setattr(app, "edit_handler", editor)
    draw = mouse_main(old, initial="handlers", keys_override=[-1, 10], get_snapshot=lambda: next(snapshots))
    assert editor.call_args.args[1].key == 4000
    assert draw.call_args.kwargs["handler_cursor"] == 1
