"""Small shared curses primitives; all rendering clips to its own window."""
from __future__ import annotations

import curses
import locale
import os
import unicodedata
from itertools import accumulate
from typing import Any, Iterable, Mapping

_CP_GREEN = 2
_CP_RED = 3
_CP_YELLOW = 4
_CP_BLACK_ON_GREEN = 5
_CP_BLACK_ON_YELLOW = 6
_CP_WHITE_ON_RED = 7
_CP_CYAN = 8
_CP_BLACK_ON_CYAN = 9
_CP_BORDER = 10
_CP_MUTED = 11
_CP_BLUE = 12
_CP_TEXT = 13
_CP_SELECTED = 14
_CP_GRAPH_RX = 15
_CP_GRAPH_TX = 16
_CP_FOCUS = 17
_CP_BAR = 18
_CP_BAR_OK = 19
_CP_BAR_WARN = 20
_CP_BAR_ERROR = 21

# The main loop waits this long for a key. Python's curses windows cannot report
# their current delay, so a prompt or editor that changed it restores this value.
POLL_DELAY_MS = 200

# Pairs this terminal could not provide: all of them on a monochrome terminal,
# some where it has fewer colours or pairs than the palette. They draw in the
# default attribute.
_MISSING_PAIRS: set[int] = set()

# Set to "ascii" for a terminal whose locale is UTF-8 but whose font is not up
# to it, such as the Linux console.
GLYPHS_ENV = "AUTO_XDP_TUI_GLYPHS"

# Every non-ASCII character the TUI draws, graph cells apart (see graph_cell),
# and the ASCII character that stands in for it where the terminal cannot show
# it. Each substitute occupies one cell, as the original does, so no layout
# depends on the glyph set.
ASCII_GLYPHS = {
    "╭": "+", "╮": "+", "╰": "+", "╯": "+", "─": "-", "│": "|",  # frames; "─" is also an empty meter
    "━": "#",  # filled part of a meter
    "↑": "^", "↓": "v", "←": "<", "→": ">", "›": ">",
    "·": "|",  # separator
    "…": "+",  # truncated, as in top(1)
    "≥": ">", "⚠": "!", "▲": "!", "●": "*",
    "⣾": "|", "⣽": "/", "⣻": "-", "⢿": "\\", "⡿": "|", "⣟": "/", "⣯": "-", "⣷": "\\",  # one turn of the spinner
}
# Eight frames, so that the four ASCII ones keep turning the same way.
SPINNER = "⣾⣽⣻⢿⡿⣟⣯⣷"
# A graph cell is a Braille character holding two samples side by side, each
# zero to four dots high. Its dot bits, left and right half, top to bottom:
_BRAILLE_DOTS = ((1, 2, 4, 64), (8, 16, 32, 128))
_FILL_DOWN = tuple(tuple(accumulate(dots, initial=0)) for dots in _BRAILLE_DOTS)
_FILL_UP = tuple(tuple(accumulate(reversed(dots), initial=0)) for dots in _BRAILLE_DOTS)
# In ASCII a cell shows its taller sample. That depends on the heights, and
# some cells are also spinner frames, so these stay out of ASCII_GLYPHS.
GRAPH_ASCII = " .:=#"
GRAPH_CELLS = frozenset(chr(0x2800 + (left | right)) for fill_left, fill_right in (_FILL_DOWN, _FILL_UP)
                        for left in fill_left for right in fill_right if left | right)
_ascii_glyphs = False


def ascii_glyphs_wanted(environ: Mapping[str, str] | None = None) -> bool:
    """Whether this session should be drawn in ASCII; asked once, at startup."""
    env = os.environ if environ is None else environ
    if env.get(GLYPHS_ENV, "").strip().lower() == "ascii":
        return True
    # curses encodes with the locale: where that is not UTF-8 the glyphs come
    # out blank. Python turns an unset or C locale into C.UTF-8 before the
    # program starts (PEP 538) unless LC_ALL names it, so LANG=C alone is a
    # UTF-8 session here, as it was before there was a choice.
    return locale.nl_langinfo(locale.CODESET).upper().replace("-", "") != "UTF8"


def use_ascii_glyphs(enabled: bool) -> None:
    global _ascii_glyphs
    _ascii_glyphs = enabled


def _ascii(text: str) -> str:
    """Text as an ASCII-only terminal can show it, cell for cell."""
    if text.isascii():
        return text
    result = []
    for char in text:
        if char.isascii():
            result.append(char)
        elif char in ASCII_GLYPHS:
            result.append(ASCII_GLYPHS[char])
        elif char.isprintable() and not unicodedata.combining(char):
            # Data, such as a UTF-8 process name: unreadable here, but the
            # line it is part of keeps its width instead of vanishing.
            result.append("??" if unicodedata.east_asian_width(char) in {"W", "F"} else "?")
    return "".join(result)


def _glyphs(text: str) -> str:
    return _ascii(text) if _ascii_glyphs else text


def graph_cell(left: int, right: int, *, downward: bool) -> str:
    """One graph cell: two samples, `left` and `right` dots (0-4) high, drawn down from the top or up from the bottom."""
    if _ascii_glyphs:
        return GRAPH_ASCII[max(left, right)]
    fill_left, fill_right = _FILL_DOWN if downward else _FILL_UP
    mask = fill_left[left] | fill_right[right]
    return chr(0x2800 + mask) if mask else " "


def _color(pair: int) -> int:
    if pair in _MISSING_PAIRS:
        return curses.A_NORMAL
    try:
        return curses.color_pair(pair)
    except curses.error:
        return curses.A_NORMAL


def selected_attr() -> int:
    """Highlight for the selected row or the active tab.

    Without its colour pair the highlight would be bold alone, which a DROP
    row also is, so such terminals get reverse video.
    """
    return curses.A_REVERSE if _CP_SELECTED in _MISSING_PAIRS else _color(_CP_SELECTED)


def spinner(frame: int) -> str:
    return SPINNER[frame % len(SPINNER)]


def flush_input() -> None:
    """Discard what was typed while nothing was reading the keyboard."""
    try:
        curses.flushinp()
    except curses.error:
        pass


def set_cursor(visibility: int) -> None:
    # vt100, ansi and other plain terminals cannot hide or show the cursor.
    try:
        curses.curs_set(visibility)
    except curses.error:
        pass


def _init_colors() -> None:
    _MISSING_PAIRS.clear()
    _MISSING_PAIRS.update(range(_CP_GREEN, _CP_BAR_ERROR + 1))
    try:
        if not curses.has_colors():
            return
        curses.start_color()
    except curses.error:
        return
    rich = curses.COLORS >= 256
    # Explicit backgrounds keep text readable with either light or dark
    # terminal defaults. Large charts use quieter colors than their labels.
    background = 234 if rich else curses.COLOR_BLACK
    text = 252 if rich else curses.COLOR_WHITE
    surface = 238 if rich else curses.COLOR_BLUE
    badge = 236 if rich else curses.COLOR_BLACK
    bar = 24 if rich else curses.COLOR_BLUE
    green, red, yellow, cyan, blue = (108, 174, 180, 109, 110) if rich else (
        curses.COLOR_GREEN, curses.COLOR_RED, curses.COLOR_YELLOW, curses.COLOR_CYAN, curses.COLOR_BLUE,
    )
    pairs = {
        _CP_GREEN: (green, background), _CP_RED: (red, background),
        _CP_YELLOW: (yellow, background), _CP_CYAN: (cyan, background),
        _CP_BLACK_ON_GREEN: (green, badge),
        _CP_BLACK_ON_YELLOW: (yellow, badge),
        _CP_WHITE_ON_RED: (red, badge),
        _CP_BLACK_ON_CYAN: (cyan, badge),
        _CP_BORDER: (240 if rich else curses.COLOR_BLUE, background),
        _CP_MUTED: (248 if rich else curses.COLOR_WHITE, background),
        _CP_BLUE: (blue, background),
        _CP_TEXT: (text, background),
        _CP_SELECTED: (text, surface),
        _CP_GRAPH_RX: (66 if rich else curses.COLOR_CYAN, background),
        _CP_GRAPH_TX: (67 if rich else curses.COLOR_BLUE, background),
        _CP_FOCUS: (116 if rich else curses.COLOR_CYAN, background),
        _CP_BAR: (231 if rich else curses.COLOR_WHITE, bar),
        _CP_BAR_OK: (157 if rich else curses.COLOR_GREEN, bar),
        _CP_BAR_WARN: (229 if rich else curses.COLOR_YELLOW, bar),
        _CP_BAR_ERROR: (231 if rich else curses.COLOR_WHITE, 124 if rich else curses.COLOR_RED),
    }
    for pair, (foreground, back) in pairs.items():
        try:
            curses.init_pair(pair, foreground, back)
        except (curses.error, ValueError):
            continue
        _MISSING_PAIRS.discard(pair)


def _clip(text: str, width: int) -> str:
    remaining = max(0, width - 1)
    result = []
    for char in text:
        if not char.isprintable():
            continue
        cells = 0 if unicodedata.combining(char) else 2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1
        if cells > remaining:
            break
        result.append(char)
        remaining -= cells
    return "".join(result)


def _add(win: Any, y: int, x: int, text: str, attr: int = 0) -> None:
    h, w = win.getmaxyx()
    if 0 <= y < h and 0 <= x < w:
        try:
            win.addstr(y, x, _clip(_glyphs(text), w - x), attr)
        except curses.error:
            pass


def _add_whole(win: Any, y: int, x: int, parts: Iterable[str], attr: int = 0) -> None:
    """Write the first part and those after it that fit, each whole or not at all.

    For a line that ends in readings or shortcuts: "4.00 Ki" or "+ 2" cut off
    at the frame reads as another value.
    """
    _, w = win.getmaxyx()
    text = ""
    for part in parts:
        if text and _clip(text + part, w - x) != text + part:
            break
        text += part
    _add(win, y, x, text, attr)


def _box(win: Any, title: str, *, focused: bool = False, accent: int = _CP_BORDER) -> None:
    h, w = win.getmaxyx()
    if hasattr(win, "bkgdset"):
        win.bkgdset(" ", _color(_CP_TEXT))
    if h >= 2 and w >= 2:
        color = _color(_CP_FOCUS if focused else _CP_BORDER)
        if not hasattr(win, "border"):
            win.box()
        else:
            try:
                win.addstr(0, 0, _glyphs("╭" + "─" * (w - 2) + "╮"), color)
            except (curses.error, UnicodeError):
                # The top row always fits, so it was the glyphs that were
                # refused; curses draws the frame with what the terminal has.
                win.box()
            else:
                try:
                    for row in range(1, h - 1):
                        win.addstr(row, 0, _glyphs("│"), color)
                        win.addstr(row, w - 1, _glyphs("│"), color)
                    # ncurses can report an error after writing this last cell.
                    win.addstr(h - 1, 0, _glyphs("╰" + "─" * (w - 2) + "╯"), color)
                except curses.error:
                    pass
        if focused:
            label = f" › {title} "
            # Without its colour the title keeps the marker and bold: there,
            # reverse video is what tells a selection apart (selected_attr).
            title_attr = color | curses.A_BOLD | (0 if _CP_FOCUS in _MISSING_PAIRS else curses.A_REVERSE)
        else:
            label = f" {title} "
            title_attr = _color(accent if accent != _CP_BORDER else _CP_TEXT)
        _add(win, 0, 2, _clip(label, w - 4), title_attr)


def _panel_footer(win: Any, note: str, *, attr: int) -> None:
    """Reserve the panel border for data about this panel."""
    height, width = win.getmaxyx()
    label = f" {note} "
    _add(win, height - 1, 2, _clip(label, width - 3), attr)


def bar_end(win: Any, x: int, text: str, attr: int) -> None:
    """The status strip can use the final column because it is never the last row."""
    try:
        win.addstr(0, x, _glyphs(text), attr)
    except curses.error:
        pass


def _meter(win: Any, y: int, x: int, width: int, value: float | None, color: int = _CP_GREEN) -> None:
    width = max(0, width)
    filled = round(width * max(0.0, min(100.0, value)) / 100) if value is not None else 0
    _add(win, y, x, "━" * filled, _color(color))
    _add(win, y, x + filled, "─" * (width - filled), _color(_CP_BORDER))
