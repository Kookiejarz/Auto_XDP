"""Limited terminals: no cursor control, no colour, no UTF-8, or not a terminal at all."""
import ast
import curses
from dataclasses import replace
import fcntl
import functools
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time
from types import SimpleNamespace
from unittest import mock

import pytest

from auto_xdp.admin import handler_catalog as catalog
from auto_xdp.telemetry.relay_client import RelayClient
from auto_xdp.tui import app, widgets
from auto_xdp.tui.app import MapUsage, _draw, _make_win_set
from auto_xdp.tui.dashboard import _draw_footer, page_tabs
from auto_xdp.tui.handler_editor import Outcome, busy_text, draw_busy, draw_errors, draw_form
from auto_xdp.tui.handlers import HandlerInventory, HandlerRow
from auto_xdp.tui.maps import _cells
from auto_xdp.tui.widgets import ASCII_GLYPHS, GRAPH_ASCII, GRAPH_CELLS, SPINNER, _CP_GREEN, _CP_FOCUS, _CP_SELECTED
from test_tui_dashboard import Canvas, _snapshot

TUI_SOURCES = sorted(Path(app.__file__).parent.glob("*.py"))
PAGES = ["overview", "maps", "events", "traffic", "cookie", "audit", "approvals", "handlers"]


def _refuse(*args):
    raise curses.error("returned ERR")


@pytest.fixture
def palette(monkeypatch):
    """Run the real colour setup against a terminal with the given limits."""
    def init(*, colors=256, pairs=32767, refuse=None):
        monkeypatch.setattr(widgets, "_MISSING_PAIRS", set())
        monkeypatch.setattr(curses, "has_colors", lambda: colors > 0)
        monkeypatch.setattr(curses, "start_color", lambda: None)
        monkeypatch.setattr(curses, "COLORS", colors, raising=False)

        def init_pair(pair, foreground, background):
            if refuse is not None:
                raise refuse
            if pair >= pairs or max(foreground, background) >= colors:
                raise ValueError("Color pair or number is out of range")
        monkeypatch.setattr(curses, "init_pair", init_pair)
        monkeypatch.setattr(curses, "color_pair", lambda pair: pair << 8)
        widgets._init_colors()
    return init


@pytest.fixture
def ascii_glyphs(monkeypatch):
    monkeypatch.setattr(widgets, "_ascii_glyphs", True)


def _busy_snapshot():
    """Every glyph the dashboard can draw: warnings, truncation, unknown sizes, a full graph."""
    snap = _snapshot()
    failed = catalog.Module("failed", "Failed rebuild", "/source.c", "tcp", 8080, build_error="source.c:7: error")
    snap.handlers = HandlerInventory(
        [HandlerRow("TC_SYNCOOKIE", 0, 211, "xdp_syncookie", "loaded", "modules/syncookie/prog", "builtin:syncookie",
                    "TC ingress program 212 · eth0"),
         HandlerRow("TCP", 8080, 42, failed.name, "loaded", module=failed),
         HandlerRow("SLOT", 50, None, "esp", "available", source="/custom/esp.c", detail="esp detail")],
        [("SLOT", "ready", 1), ("TCP", "missing", None)], "Kernel dispatch tables · read only")
    snap.audit_rows = [dict(action="drop" if index % 2 else "allow", protocol="tcp", bind_scope="exact",
                            address="2001:db8::1", port=443 + index, zone="public", subject="web",
                            attribution="process", reason="reason_" * 40) for index in range(4)]
    snap.approval_rows = [dict(id=index, status="pending", protocol="tcp", subject="web", zone="public",
                               ports=[443, 8443], reason="reason_" * 40) for index in range(4)]
    snap.maps = [MapUsage("large_connection_tracking_map_v6_with_a_long_name", "lru_hash", 90, 100, 90.0, "sampled",
                          map_id=1, memlock=4096),
                 MapUsage("pkt_ringbuf", "ringbuf", None, 262144, None, map_id=2)]
    snap.stats = [("SYN_COOKIE_HANDOFF_SUCCESS", 123456, -1, "123 pps")]
    snap.protection_error = "Protection inactive"
    return snap


def _relay():
    relay = RelayClient("/unused", max_events=8)
    for index in range(6):
        relay._append({"src": "2001:db8:85a3::8a2e:370:7334", "sport": 12345, "dport": 443, "dst": "192.0.2.1",
                       "proto": "TCP", "verdict": "DROP" if index % 2 else "ALLOW", "reason": "TCP_DROP"})
    relay.status = "relay: connected"
    return relay


def _render(page, width, height, snap=None, **cursors):
    screen = Canvas(height, width)
    with mock.patch("curses.color_pair", side_effect=lambda pair: pair << 8):
        _draw(screen, snap or _busy_snapshot(), _relay(), "", 0, 0, "ports", {}, _make_win_set(screen), "all",
              page=page, **cursors)
    return list(screen.calls)


def _editor_screens(width, height):
    failed = catalog.Module("failed", "Failed rebuild", "/source.c", "tcp", 8080,
                            build_error="source.c:7: error\n" + "long compiler diagnostic " * 30)
    row = HandlerRow("TCP", 8080, 42, failed.name, "loaded", module=failed)
    calls = []
    pending = replace(row, state="configured", program_id=None, module=replace(failed, build_error=""))
    for draw in (lambda screen: draw_form(screen, row, catalog.fields_for(failed), catalog.settings(failed, {}), 0),
                 lambda screen: draw_form(screen, row, catalog.fields_for(failed), catalog.settings(failed, {}), 0,
                                          "Applying…"),
                 *(lambda screen, frame=frame: draw_form(
                     screen, row, catalog.fields_for(failed), catalog.settings(failed, {}), 0,
                     working=busy_text(frame, 7, "Applying Failed rebuild", "saving")) for frame in range(len(SPINNER))),
                 *(lambda screen, seen=seen: draw_form(
                     screen, seen, catalog.fields_for(failed), catalog.settings(failed, {}), 0, "Applied.",
                     outcome=Outcome(seen, "reason"), settling=True) for seen in (row, pending)),
                 lambda screen: draw_busy(screen, busy_text(3, 61, "Installing demo", "building and checking main.c"), 4),
                 lambda screen: draw_errors(screen, row, 0),
                 lambda screen: _draw_footer(screen, _snapshot(), "", "ports", "overview", copy_mode=True)):
        screen = Canvas(height, width)
        draw(screen)
        calls += screen.calls
    return calls


def _prompt_screen(monkeypatch, keys, width=140, height=42):
    keys = iter(keys)

    class InputScreen(Canvas):
        def nodelay(self, value):
            pass

        def timeout(self, value):
            pass

        def move(self, y, x):
            pass

        def clearok(self, value):
            pass

        def get_wch(self):
            return next(keys)
    monkeypatch.setattr(curses, "noecho", lambda: None)
    monkeypatch.setattr(curses, "mousemask", lambda value: (0, 0))
    screen = InputScreen(height, width)
    return screen, app._tui_prompt(screen, "Source path:")


def _run_dashboard_until_quit(monkeypatch, tmp_path, key=lambda: ord("q")):
    class Screen(Canvas):
        def bkgd(self, *args):
            pass

        def nodelay(self, *args):
            pass

        def timeout(self, *args):
            pass

        def clear(self):
            pass

        def getch(self):
            return key()
    worker, geoip, mouse_released = mock.Mock(), mock.Mock(databases=()), mock.Mock(return_value=True)
    worker.get.return_value = (_snapshot(), "")
    monkeypatch.setattr(app, "SnapshotWorker", lambda args: worker)
    monkeypatch.setattr(app.GeoIPResolver, "from_config", lambda config: geoip)
    monkeypatch.setattr(app, "_init_colors", lambda: None)
    monkeypatch.setattr(app, "_enable_mouse", lambda: False)
    monkeypatch.setattr(app, "_disable_mouse", mouse_released)
    args = SimpleNamespace(config=str(tmp_path / "config.toml"), socket="/unused", tui_max_events=500)
    try:
        assert app._curses_main(Screen(24, 80), args) == 0
    finally:
        # However the dashboard is left, nothing it started is left behind.
        worker.stop.assert_called_once_with()
        geoip.close.assert_called_once_with()
        mouse_released.assert_called_once_with()


# -- cursor ------------------------------------------------------------------

def test_prompt_works_where_the_cursor_cannot_be_shown_or_hidden(monkeypatch):
    monkeypatch.setattr(curses, "curs_set", _refuse)
    assert _prompt_screen(monkeypatch, ["a", "b", "\n"])[1] == "ab"


def test_dashboard_starts_where_the_cursor_cannot_be_hidden(monkeypatch, tmp_path):
    monkeypatch.setattr(curses, "curs_set", _refuse)
    _run_dashboard_until_quit(monkeypatch, tmp_path)


def test_cursor_is_still_hidden_and_shown_where_the_terminal_can(monkeypatch, tmp_path):
    requested = []
    monkeypatch.setattr(curses, "curs_set", requested.append)
    _run_dashboard_until_quit(monkeypatch, tmp_path)
    assert requested == [0]                     # hidden for the dashboard
    del requested[:]
    assert _prompt_screen(monkeypatch, ["a", "\n"])[1] == "a"
    assert requested == [1, 0]                  # shown while typing, hidden again afterwards


def test_ctrl_c_leaves_the_dashboard_as_q_does_and_is_passed_on(monkeypatch, tmp_path):
    keys = iter([-1, -1])

    def key():
        for value in keys:
            return value
        raise KeyboardInterrupt     # as SIGINT does, while the dashboard waits for a key
    with pytest.raises(KeyboardInterrupt):
        _run_dashboard_until_quit(monkeypatch, tmp_path, key)


# -- colour ------------------------------------------------------------------

def test_full_palette_keeps_the_highlight_colour(palette):
    palette()
    assert widgets._MISSING_PAIRS == set()
    assert widgets.selected_attr() == _CP_SELECTED << 8


def test_before_colour_setup_the_highlight_is_its_colour_pair():
    with mock.patch("curses.color_pair", side_effect=lambda pair: pair << 8):
        assert widgets.selected_attr() == _CP_SELECTED << 8


def test_monochrome_terminal_selects_in_reverse_video(palette):
    palette(colors=0)
    assert widgets.selected_attr() == curses.A_REVERSE
    assert {widgets._color(pair) for pair in range(_CP_GREEN, _CP_FOCUS + 1)} == {curses.A_NORMAL}


@pytest.mark.parametrize("colors,pairs,usable", [(8, 8, {2, 3, 4, 5, 6, 7}), (2, 64, {3, 7}), (8, 64, set(range(2, 18)))])
def test_small_palette_uses_the_pairs_it_has(palette, colors, pairs, usable):
    palette(colors=colors, pairs=pairs)
    assert set(range(_CP_GREEN, _CP_FOCUS + 1)) - widgets._MISSING_PAIRS == usable
    for pair in range(_CP_GREEN, _CP_FOCUS + 1):
        assert widgets._color(pair) == (pair << 8 if pair in usable else curses.A_NORMAL)
    assert widgets.selected_attr() == (_CP_SELECTED << 8 if _CP_SELECTED in usable else curses.A_REVERSE)


def test_colour_setup_survives_a_terminal_that_refuses_it(palette, monkeypatch):
    palette(refuse=curses.error("init_pair() returned ERR"))
    assert widgets.selected_attr() == curses.A_REVERSE
    monkeypatch.setattr(curses, "start_color", _refuse)
    widgets._init_colors()
    assert widgets.selected_attr() == curses.A_REVERSE


# Reverse video has one meaning on each kind of terminal. With colour the
# selection has a colour of its own, and reverse video is the title of the
# panel that has the focus. Without colour it is the selection (a row, the
# active tab, a field, typed input), and the focused title is bold behind its marker.

@pytest.mark.parametrize("page,cursors,selected,focused", [
    ("overview", dict(port_cursor=1), "444", " › ports / services / limits [all] "),
    ("audit", dict(audit_cursor=1), "444", None), ("approvals", dict(approval_cursor=1), "pending", None),
    ("handlers", dict(handler_cursor=1), "Failed rebuild", " › Handlers & slots / 2 loaded "),
    ("maps", {}, None, " › BPF maps / 2 pinned "), ("events", {}, None, " › Packet events "),
])
def test_selected_row_and_active_tab_are_reverse_video_without_colour(palette, page, cursors, selected, focused):
    def drawn(attribute):
        return [(y, text) for y, _, text, attr in _render(page, 140, 42, **cursors) if attr & attribute]
    palette()
    assert [text for _, text in drawn(curses.A_REVERSE)] == ([focused] if focused else [])
    palette(colors=0)
    marked = drawn(curses.A_REVERSE)
    tab = next(text for _, text, target in page_tabs(140) if target == page)
    assert (1, tab) in marked
    rows = [text for y, text in marked if y != 1]
    assert len(rows) == (1 if selected else 0)
    if selected:
        assert selected in rows[0]
    if focused:
        assert focused in [text for _, text in drawn(curses.A_BOLD)]


@pytest.mark.parametrize("colors,pairs,reverse", [(256, 32767, True), (8, 64, True), (8, 8, False), (0, 0, False)])
def test_focused_title_is_reverse_video_only_in_its_own_colour(palette, colors, pairs, reverse):
    palette(colors=colors, pairs=pairs)
    assert (_CP_FOCUS in widgets._MISSING_PAIRS) is not reverse
    screen = Canvas(6, 40)
    widgets._box(screen, "Focused", focused=True)
    widgets._box(screen.derwin(3, 30, 2, 2), "Other")
    (focused,), (other,) = ([attr for _, _, text, attr in screen.calls if text == title]
                            for title in (" › Focused ", " Other "))
    assert focused == (_CP_FOCUS << 8 | curses.A_BOLD | curses.A_REVERSE if reverse else curses.A_BOLD)
    assert not other & (curses.A_REVERSE | curses.A_BOLD)


def _titles(calls):
    return [(text, attr) for _, _, text, attr in calls if text.startswith(" › ")]


def test_editor_field_copy_footer_and_input_are_reverse_video_without_colour(palette, monkeypatch):
    palette(colors=0)
    screens = _editor_screens(140, 42)
    marked = [text for _, _, text, attr in screens if attr & curses.A_REVERSE]
    form, footer = marked[0], marked[-1]
    others = [text for text in marked[:-1] if text != form]
    assert form.strip() and len(marked) - len(others) - 1 == 12     # the field under the cursor, in every form state
    # The state observed after Apply, for the moment it settles; its mark tells the two apart.
    assert others == ["● loaded · program 42 · reason", "▲ configured · reason"]
    assert footer.lstrip().startswith("COPY MODE")
    screen, _ = _prompt_screen(monkeypatch, ["a", "b", "\n"])
    assert [text for _, _, text, attr in screen.calls if attr & curses.A_REVERSE] == ["ab"]
    # Every one of these screens has the focus: its title says so in bold.
    titles = _titles(screens + screen.calls)
    assert {text.split(" /")[0] for text, _ in titles} == {" › Handler configuration", " › ⚠ Handler diagnostics", " › Input "}
    assert {attr for _, attr in titles} == {curses.A_BOLD}


def test_editor_and_input_titles_are_reverse_video_with_colour(palette, monkeypatch):
    palette()
    screens = _editor_screens(140, 42) + _prompt_screen(monkeypatch, ["a", "b", "\n"])[0].calls
    titles = _titles(screens)
    assert len(titles) == 14 and {attr for _, attr in titles} == {_CP_FOCUS << 8 | curses.A_BOLD | curses.A_REVERSE}
    # Nothing else is: the selection has its colour, and only a state that has just settled flashes.
    assert [text for _, _, text, attr in screens if attr & curses.A_REVERSE and not text.startswith(" › ")] == [
        "● loaded · program 42 · reason", "▲ configured · reason"]


@pytest.mark.parametrize("colors,reverse", [(256, True), (0, False)])
def test_install_panel_title_follows_the_same_rule(palette, monkeypatch, tmp_path, colors, reverse):
    from auto_xdp.tui import handler_editor
    palette(colors=colors)
    installed = catalog.Module("demo", "Demo", str(tmp_path / "main.c"), "slot", 47)
    monkeypatch.setattr(catalog, "install", lambda context, source, name="": installed)

    class Screen(Canvas):
        def clearok(self, value):
            pass
    screen = Screen(24, 100)
    context = SimpleNamespace(bpf_pin_dir=tmp_path, run_state_dir=tmp_path, config=tmp_path / "config.toml")
    assert handler_editor.install_handler(screen, context, tmp_path / "main.c", "demo") is installed
    (title, attr), = _titles(screen.calls)
    assert title == " › Install handler / demo "
    assert attr == (_CP_FOCUS << 8 | curses.A_BOLD | curses.A_REVERSE if reverse else curses.A_BOLD)


# -- glyphs ------------------------------------------------------------------

def test_every_ascii_substitute_is_one_visible_ascii_cell():
    assert ASCII_GLYPHS
    for glyph, substitute in ASCII_GLYPHS.items():
        assert len(glyph) == 1 and not glyph.isascii() and _cells(glyph) == 1
        assert len(substitute) == 1 and substitute.isascii() and substitute.isprintable() and substitute != " "


def test_unicode_is_drawn_untouched_unless_ascii_was_selected(monkeypatch):
    screen = Canvas(4, 40)
    widgets._add(screen, 1, 2, "▲ a · b…")
    assert screen.calls == [(1, 2, "▲ a · b…", 0)]
    monkeypatch.setattr(widgets, "_ascii_glyphs", True)
    widgets._add(screen, 2, 2, "▲ a · b…")
    assert screen.calls[-1] == (2, 2, "! a | b+", 0)


@pytest.mark.parametrize("text,expected", [
    ("plain", "plain"), ("caf\u00e9", "caf?"), ("\u670d\u52a1 ok", "???? ok"),
    ("e\u0301x", "ex"),     # combining mark: no cell of its own
    ("a\u200bb", "ab"),     # zero-width space: not printable
    ("↑↓ ←→", "^v <>"), ("› a · b…", "> a | b+"), ("● ok ≥5 ⚠ ▲", "* ok >5 ! !"),
])
def test_ascii_rendering_keeps_the_cell_width_of_data(text, expected):
    assert widgets._ascii(text) == expected
    assert _cells(expected) == _cells("".join(char for char in text if char.isprintable()))


def _all_screens(monkeypatch, width, height):
    calls = []
    for page in PAGES:
        calls += _render(page, width, height, port_cursor=1, audit_cursor=1, approval_cursor=1, handler_cursor=1)
    calls += _render("overview", width, height, snap=_snapshot())   # the "● OK" header
    calls += _render("overview", 60, 12)                           # too small
    calls += _editor_screens(width, height)
    calls += _prompt_screen(monkeypatch, ["a", "\n"], width, height)[0].calls
    return calls


@pytest.mark.parametrize("width,height", [(80, 24), (140, 40)])
def test_ascii_glyphs_leave_no_other_character_on_any_page(monkeypatch, width, height):
    unicode_calls = _all_screens(monkeypatch, width, height)
    drawn = {char for _, _, text, _ in unicode_calls for char in text if not char.isascii()}
    # The fixture exercises the whole table, so the ASCII half is not vacuous
    # and the table lists nothing the TUI has stopped drawing. Only the wide
    # maps page has room for a meter.
    assert set(ASCII_GLYPHS) - set("" if width >= 140 else "━") <= drawn <= set(ASCII_GLYPHS) | GRAPH_CELLS
    assert drawn & GRAPH_CELLS - set(SPINNER)                    # the traffic graph, which has its own ASCII form
    monkeypatch.setattr(widgets, "_ascii_glyphs", True)
    ascii_calls = _all_screens(monkeypatch, width, height)
    assert all(text.isascii() for _, _, text, _ in ascii_calls)
    # Same cells, same attributes: only the glyphs differ.
    assert ([(y, x, len(text), attr) for y, x, text, attr in ascii_calls]
            == [(y, x, len(text), attr) for y, x, text, attr in unicode_calls])
    assert any(text.startswith("+-") and text.endswith("-+") for _, _, text, _ in ascii_calls)


@pytest.mark.parametrize("page", PAGES)
def test_each_page_is_ascii_only_when_asked(ascii_glyphs, page):
    calls = _render(page, 100, 30, port_cursor=1, audit_cursor=1, approval_cursor=1, handler_cursor=1)
    assert calls and all(text.isascii() for _, _, text, _ in calls)


@pytest.mark.parametrize("downward", [False, True])
def test_every_graph_cell_has_an_ascii_form_of_the_same_width(monkeypatch, downward):
    heights = [(left, right) for left in range(5) for right in range(5)]
    braille = [widgets.graph_cell(left, right, downward=downward) for left, right in heights]
    monkeypatch.setattr(widgets, "_ascii_glyphs", True)
    plain = [widgets.graph_cell(left, right, downward=downward) for left, right in heights]
    assert braille[0] == plain[0] == " " and set(braille[1:]) <= GRAPH_CELLS and len(set(braille)) == 25
    assert all(len(cell) == 1 and _cells(cell) == 1 for cell in braille + plain)
    # The taller of the two samples, so that a level reads the same in either direction.
    assert plain == [GRAPH_ASCII[max(pair)] for pair in heights]
    assert GRAPH_ASCII.isascii() and len(set(GRAPH_ASCII)) == 5


def test_graph_cells_are_the_only_glyphs_outside_the_table_and_some_are_spinner_frames():
    # Why they cannot be listed there: "⣾" is a full sample beside one of three dots, and a spinner frame.
    assert set(SPINNER) & GRAPH_CELLS
    assert all(0x2800 < ord(cell) <= 0x28FF for cell in GRAPH_CELLS) and len(GRAPH_CELLS) == 45
    assert not (GRAPH_CELLS - set(SPINNER)) & set(ASCII_GLYPHS)


def test_ascii_meter_tells_filled_from_empty(ascii_glyphs):
    screen = Canvas(3, 40)
    widgets._meter(screen, 1, 2, 10, 50.0)
    assert [text for _, _, text, _ in screen.calls] == ["#####", "-----"]


@pytest.mark.parametrize("ascii_mode,top,side,bottom", [(False, "╭────────╮", "│", "╰────────╯"),
                                                        (True, "+--------+", "|", "+--------+")])
def test_frame_survives_the_error_curses_reports_for_its_last_cell(monkeypatch, ascii_mode, top, side, bottom):
    class Window(Canvas):
        boxed = 0

        def addstr(self, y, x, text, attr=0):
            super().addstr(y, x, text, attr)
            if y == self.h - 1 and x + len(text) == self.w:
                raise curses.error("addwstr() returned ERR")     # written, but the cursor cannot advance

        def box(self):
            self.boxed += 1
    monkeypatch.setattr(widgets, "_ascii_glyphs", ascii_mode)
    window = Window(4, 10)
    widgets._box(window, "T")
    assert window.boxed == 0
    assert [text for _, _, text, _ in window.calls] == [top, side, side, side, side, bottom, " T "]


@pytest.mark.parametrize("failure", [curses.error("addwstr() returned ERR"),
                                     UnicodeEncodeError("ascii", "╭", 0, 1, "ordinal not in range(128)")])
def test_frame_falls_back_to_curses_box_when_the_terminal_refuses_its_glyphs(failure):
    class Window(Canvas):
        boxed = 0

        def addstr(self, y, x, text, attr=0):
            if not text.isascii():
                raise failure
            super().addstr(y, x, text, attr)

        def box(self):
            self.boxed += 1
    window = Window(6, 30)
    widgets._box(window, "Title")
    assert window.boxed == 1
    assert [text for _, _, text, _ in window.calls] == [" Title "]


@pytest.mark.parametrize("codeset,environ,expected", [
    ("UTF-8", {"LANG": "en_US.UTF-8"}, False),
    ("utf8", {"LC_ALL": "C.utf8"}, False),
    ("ANSI_X3.4-1968", {"LC_ALL": "C"}, True),
    ("US-ASCII", {"LC_ALL": "POSIX"}, True),
    ("ISO-8859-1", {"LANG": "de_DE"}, True),
    ("UTF-8", {"LANG": "en_US.UTF-8", "AUTO_XDP_TUI_GLYPHS": "ascii"}, True),
    ("UTF-8", {"LANG": "en_US.UTF-8", "AUTO_XDP_TUI_GLYPHS": " ASCII "}, True),
    # Only "ascii" is a choice: curses cannot encode the glyphs outside UTF-8.
    ("UTF-8", {"LANG": "en_US.UTF-8", "AUTO_XDP_TUI_GLYPHS": "unicode"}, False),
    ("ANSI_X3.4-1968", {"LC_ALL": "C", "AUTO_XDP_TUI_GLYPHS": "unicode"}, True),
    # What Python leaves of an unset or C locale (PEP 538): UTF-8, drawn as before.
    ("UTF-8", {"LC_CTYPE": "C.UTF-8"}, False),
    ("UTF-8", {"LANG": "C", "LC_CTYPE": "C.UTF-8"}, False),
    ("UTF-8", {"LANG": "POSIX", "LC_CTYPE": "C.utf8"}, False),
])
def test_glyph_set_follows_locale_and_override(monkeypatch, codeset, environ, expected):
    monkeypatch.setattr(widgets.locale, "nl_langinfo", lambda item: codeset)
    assert widgets.ascii_glyphs_wanted(environ) is expected


@pytest.mark.parametrize("value,expected", [("ascii", True), (None, False)])
def test_override_is_read_from_the_process_environment(monkeypatch, value, expected):
    monkeypatch.setattr(widgets.locale, "nl_langinfo", lambda item: "UTF-8")
    if value is None:
        monkeypatch.delenv(widgets.GLYPHS_ENV, raising=False)
    else:
        monkeypatch.setenv(widgets.GLYPHS_ENV, value)
    assert widgets.ascii_glyphs_wanted() is expected


# -- source guards -----------------------------------------------------------

def _literals(tree):
    docstrings = {id(node.value) for node in ast.walk(tree)
                  if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)}
    return [node for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings]


def test_every_non_ascii_literal_in_the_tui_has_an_ascii_substitute():
    assert len(TUI_SOURCES) >= 10
    unknown = {(path.name, node.lineno, char)
               for path in TUI_SOURCES for node in _literals(ast.parse(path.read_text(encoding="utf-8")))
               for char in node.value if not char.isascii() and char not in ASCII_GLYPHS}
    assert unknown == set(), "add these glyphs to widgets.ASCII_GLYPHS"


def test_the_glyph_set_is_chosen_in_widgets_alone():
    # One switch draws a session in ASCII. A module that read the switch, or
    # built characters from code points, would draw what the table cannot see.
    direct = set()
    for path in TUI_SOURCES:
        if path.name == "widgets.py":
            continue
        source = path.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if "_ascii_glyphs" in (getattr(node, "id", None), getattr(node, "attr", None), getattr(node, "name", None)):
                direct.add((path.name, node.lineno, "_ascii_glyphs"))
            elif getattr(node, "id", None) == "chr":     # called, or handed to map()
                direct.add((path.name, node.lineno, "chr"))
    assert direct == set()


def test_text_colour_and_cursor_reach_curses_only_through_widgets():
    # The glyph table and the palette fallbacks live at these call sites;
    # a direct call elsewhere would bypass them on a limited terminal.
    drawing = {"addstr", "addnstr", "addch", "insstr", "insnstr", "insch", "echochar", "hline", "vline", "border",
               "curs_set", "color_pair", "init_pair"}
    direct = set()
    for path in TUI_SOURCES:
        if path.name == "widgets.py":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            found = None
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                blank = bool(node.args) and isinstance(node.args[0], ast.Constant) and node.args[0].value == " "
                if node.func.attr in drawing or (node.func.attr in {"bkgd", "bkgdset"} and not blank):
                    found = node.func.attr
            elif isinstance(node, ast.ImportFrom) and node.module == "curses":
                found = "from curses import"     # would hide the calls above behind bare names
            elif "_CP_SELECTED" in (getattr(node, "id", None), getattr(node, "attr", None), getattr(node, "name", None)):
                found = "_CP_SELECTED: use widgets.selected_attr()"
            if found:
                direct.add((path.name, node.lineno, found))
    assert direct == set()


# -- startup -----------------------------------------------------------------

@pytest.fixture
def terminal(monkeypatch):
    state = SimpleNamespace(not_a_tty=set(), setupterm=None, cup=b"\x1b[%i%p1%d;%p2%dH", wrapper=mock.Mock(return_value=0))

    def setupterm(term=None, fd=-1):
        state.term = term
        if state.setupterm is not None:
            raise state.setupterm
    monkeypatch.setattr(app.os, "isatty", lambda fd: fd not in state.not_a_tty)
    monkeypatch.setattr(curses, "setupterm", setupterm)
    monkeypatch.setattr(curses, "tigetstr", lambda name: state.cup if name == "cup" else None)
    monkeypatch.setattr(curses, "wrapper", state.wrapper)
    monkeypatch.setattr(app, "ascii_glyphs_wanted", lambda: False)
    monkeypatch.setattr(widgets, "_ascii_glyphs", False)
    monkeypatch.setenv("TERM", "vt100")
    state.args = SimpleNamespace(config="/nonexistent/config.toml", socket="/unused", tui_max_events=None)
    return state


def test_tui_starts_on_a_usable_terminal_with_the_glyph_set_chosen_once(terminal, monkeypatch):
    monkeypatch.setattr(app, "ascii_glyphs_wanted", lambda: True)
    assert app.run_tui(terminal.args) == 0
    terminal.wrapper.assert_called_once_with(app._curses_main, terminal.args)
    assert terminal.term == "vt100"
    assert widgets._ascii_glyphs is True


@pytest.mark.parametrize("problem,term,message", [
    ("pipe", "xterm", "TUI requires an interactive terminal: stdout is not a terminal"),
    ("unknown", "nosuchterm", "TERM=nosuchterm; set TERM to your terminal's type"),
    ("unset", None, "TERM=(unset); set TERM to your terminal's type"),
    ("dumb", "dumb", "TERM=dumb cannot position the cursor; set TERM to your terminal's type"),
])
def test_unusable_terminal_is_refused_with_one_actionable_line(terminal, monkeypatch, problem, term, message):
    if term is None:
        monkeypatch.delenv("TERM")
    else:
        monkeypatch.setenv("TERM", term)
    if problem == "pipe":
        terminal.not_a_tty = {1}
    elif problem == "dumb":
        terminal.cup = None
    else:
        terminal.setupterm = curses.error("setupterm: could not find terminal")
    with pytest.raises(RuntimeError) as failure:
        app.run_tui(terminal.args)
    assert message in str(failure.value) and "\n" not in str(failure.value)
    terminal.wrapper.assert_not_called()


def test_keys_may_come_from_a_pipe(terminal):
    terminal.not_a_tty = {0}
    assert app.run_tui(terminal.args) == 0
    terminal.wrapper.assert_called_once_with(app._curses_main, terminal.args)


def test_refused_terminal_exits_non_zero_without_a_traceback(terminal, capsys):
    from auto_xdp.admin import cli
    terminal.cup = None
    assert cli._cmd_tui(terminal.args) == 1
    captured = capsys.readouterr()
    assert captured.err.count("\n") == 1 and "cannot position the cursor" in captured.err
    assert "Traceback" not in captured.err + captured.out


def test_terminal_error_during_the_session_is_reported_as_what_it_was(terminal):
    terminal.wrapper.side_effect = curses.error("cbreak() returned ERR")
    with pytest.raises(RuntimeError, match=r"terminal error: cbreak\(\) returned ERR"):
        app.run_tui(terminal.args)


# -- real curses -------------------------------------------------------------

# The dashboard as `axdp tui` runs it, fed by a collector and a relay that need
# no kernel. It notes each full frame it draws, for the test to follow.
_DASHBOARD = """
import os
import sys
from types import SimpleNamespace
from unittest import mock
from auto_xdp.admin import cli
from auto_xdp.telemetry.relay_client import RelayClient
from auto_xdp.tui import app
from test_tui_dashboard import _snapshot
worker = mock.Mock()
worker.get.return_value = (_snapshot(), "")
app.SnapshotWorker = lambda args: worker
relay = RelayClient("/nonexistent/relay.sock")
relay.poll = lambda: None
for port in (22, 9090):
    relay._append(dict(src="198.51.100.7", sport=40000 + port, dst="192.0.2.1", dport=port, proto="TCP",
                       verdict="DROP", reason="PORT_NOT_AUTHORIZED", ifindex=2, pkt_len=60))
relay._append(dict(type="port_change", action="open", proto="tcp", family=4, port=8080))
app.RelayClient = lambda *args, **kwargs: relay
draw, frames = app._draw, open(os.environ["AUTO_XDP_TEST_FRAMES"], "w", buffering=1)

def noted(*args, **kwargs):
    draw(*args, **kwargs)
    frames.write(args[10] + (" detail" if args[10] == "events" and kwargs["event_detail"] else "") + "\\n")
app._draw = noted
sys.exit(cli._cmd_tui(SimpleNamespace(config="/nonexistent/config.toml", socket="/nonexistent/relay.sock",
                                      tui_max_events=500)))
"""
# Every page, and the packet details on the Events page.
_TOUR = [b"v", b"e", b"d", b"c", b"m", b"a", b"p", b"h", b"o"]
_TOUR_FRAMES = ["overview", "traffic", "events", "events detail", "cookie", "maps", "audit", "approvals", "handlers",
                "overview"]


def _frames(trace):
    """The frames noted so far, a run of the same page counted once."""
    noted = trace.read_text().split("\n")[:-1]
    return [frame for index, frame in enumerate(noted) if not index or frame != noted[index - 1]]


def _session(tmp_path, term, locale_name, rows, columns, keys=(), ending=b"q"):
    """Run the dashboard under real curses on a pty of that size, press the keys and end it.

    Each key must lead to another page or view. `ending` is a last key, or a
    signal to send instead. Returns the exit status, every byte written to the
    terminal and the frames drawn.
    """
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
    trace = tmp_path / "frames"
    trace.touch()
    env = {name: value for name, value in os.environ.items()
           if name != "LANG" and not name.startswith("LC_") and name not in {"LINES", "COLUMNS", widgets.GLYPHS_ENV}}
    env.update(TERM=term, LC_ALL=locale_name, PYTHONDONTWRITEBYTECODE="1", AUTO_XDP_TEST_FRAMES=str(trace),
               PYTHONPATH=os.pathsep.join([str(Path(app.__file__).parents[2]), str(Path(__file__).parent)]))
    child = subprocess.Popen([sys.executable, "-c", _DASHBOARD], stdin=slave, stdout=slave, stderr=slave, env=env,
                             start_new_session=True)
    os.close(slave)
    output = bytearray()
    # The keys are typed once the first frame is drawn; the terminal holds them
    # until they are read, one a frame. The ending waits for the last of those frames.
    steps = [(1, b"".join(keys)), (1 + len(keys), ending)]
    deadline = time.monotonic() + 60
    try:
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.05)[0]:
                try:
                    chunk = os.read(master, 65536)
                except OSError:      # how Linux reports that the child closed the terminal
                    break
                if not chunk:
                    break
                output += chunk
            elif child.poll() is not None:
                break
            if steps and len(_frames(trace)) >= steps[0][0]:
                _, step = steps.pop(0)
                if isinstance(step, bytes):
                    os.write(master, step)
                else:
                    os.kill(child.pid, step)
    finally:
        try:
            status = child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            status = child.wait()
        os.close(master)
    if b"no usable description of TERM=" in output:
        pytest.skip(f"no {term} terminfo entry on this machine")
    return status, bytes(output), _frames(trace)


@functools.cache
def _utf8_locale():
    """A locale this machine has in which curses writes UTF-8, or None."""
    probe = "import locale; locale.setlocale(locale.LC_ALL, ''); print(locale.nl_langinfo(locale.CODESET))"
    for name in ("C.UTF-8", "en_US.UTF-8"):
        asked = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True,
                               env={**os.environ, "LC_ALL": name})
        if asked.returncode == 0 and asked.stdout.strip().upper().replace("-", "") == "UTF8":
            return name
    return None


_SGR = rb"(?:\x1b\[[0-9;]*m|\x0f)*"


def test_dashboard_runs_under_real_curses_on_a_vt100_in_the_c_locale(tmp_path):
    """The serial-console case end to end: no cursor control, no colour, no UTF-8."""
    status, output, frames = _session(tmp_path, "vt100", "C", 24, 80)
    assert status == 0, output[-400:]
    assert frames == ["overview"]
    assert max(output) < 0x80
    assert re.search(rb"-{8,}\+", output), "ASCII frame"
    assert re.search(rb"\x1b\[[0-9;]*\b7m" + _SGR + rb" . Home ", output), "active tab in reverse video"
    # No colour: the focused table is marked and bold, and reverse video is left to the selected row.
    assert re.search(rb"\x1b\[[0-9;]*\b1m" + _SGR + rb" > ports / services", output), "focused title in bold"
    assert not re.search(rb"\x1b\[[0-9;]*\b7m" + _SGR + rb" > ports", output)
    assert re.search(rb"\x1b\[[0-9;]*\b7m" + _SGR + rb"TCP +443 ", output), "selected row in reverse video"


@pytest.mark.parametrize("term,utf8,rows,columns", [
    ("vt100", False, 24, 80), ("linux", False, 24, 80), ("linux", False, 40, 140),
    ("xterm-256color", True, 24, 80), ("xterm-256color", True, 40, 140), ("xterm-256color", False, 20, 80),
])
def test_every_page_is_shown_under_real_curses(tmp_path, term, utf8, rows, columns):
    locale_name = _utf8_locale() if utf8 else "C"
    if locale_name is None:
        pytest.skip("no UTF-8 locale on this machine")
    status, output, frames = _session(tmp_path, term, locale_name, rows, columns, _TOUR)
    assert status == 0, output[-400:]
    assert b"Traceback" not in output
    assert frames == _TOUR_FRAMES
    if utf8:
        text = output.decode("utf-8")       # every byte belongs to a complete character
        assert "╭" in text and re.search("[⠁-⣿]", text), "frames and the Braille graph"
    else:
        assert max(output) < 0x80
        assert b"+-" in output, "ASCII frame"       # the run of dashes after it may be sent as a repeat count


@pytest.mark.parametrize("term,locale_name", [("vt100", "C"), ("xterm-256color", "C")])
def test_a_terminal_that_is_too_small_is_told_so_on_every_page(tmp_path, term, locale_name):
    status, output, frames = _session(tmp_path, term, locale_name, 12, 60, _TOUR)
    assert status == 0, output[-400:]
    assert frames == _TOUR_FRAMES
    assert b"resize to at least 80x20" in output and b"Traceback" not in output
    assert max(output) < 0x80


@pytest.mark.parametrize("keys", [(), (b"e", b"d")])
def test_ctrl_c_under_real_curses_ends_with_status_130_and_no_traceback(tmp_path, keys):
    status, output, frames = _session(tmp_path, "vt100", "C", 24, 80, keys, ending=signal.SIGINT)
    assert status == 130, output[-400:]
    assert frames[-1] == ("events detail" if keys else "overview")
    assert b"Traceback" not in output and b"KeyboardInterrupt" not in output
