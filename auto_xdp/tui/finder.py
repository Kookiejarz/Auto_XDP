"""Read-only navigation over the same snapshots as the dashboard."""
from __future__ import annotations

import curses
from dataclasses import dataclass
from typing import Any, Iterator, TYPE_CHECKING

from auto_xdp.tui.dashboard import _PAGES, health_items
from auto_xdp.tui.handlers import handler_labels
from auto_xdp.tui.layout import wrap_cells
from auto_xdp.tui.maps import _cells, _field
from auto_xdp.tui.selection import reselect
from auto_xdp.tui.widgets import (
    _add, _box, _color, _CP_CYAN, _CP_MUTED, _CP_YELLOW, POLL_DELAY_MS, selected_attr,
)

if TYPE_CHECKING:
    from auto_xdp.tui.app import SnapshotWorker, TuiSnapshot

_NAMES = {page: name for _, name, page in _PAGES}


@dataclass(frozen=True)
class Target:
    page: str
    kind: str
    title: str
    detail: str
    index: int = -1
    alias: str = ""

    def locate(self, shown: TuiSnapshot, current: TuiSnapshot) -> int:
        """Resolve what was shown, even if a refresh landed just before Enter."""
        if self.index < 0:
            return 0
        if self.page == "maps":
            return next((i for i, row in enumerate(current.maps) if row.name == self.title), -1)
        page = "ports" if self.page == "overview" else self.page

        def rows(snap: TuiSnapshot) -> list:
            if page == "handlers":
                return snap.handlers.rows
            if page == "audit":
                return snap.audit_rows
            if page == "approvals":
                return snap.approval_rows
            return snap.ports

        return reselect(page, rows(shown), rows(current), self.index)


def targets(snap: TuiSnapshot, relay: Any, issues_only: bool) -> Iterator[Target]:
    for issue in health_items(snap, relay):
        index = -1
        if issue.module_id:
            index = next((i for i, row in enumerate(snap.handlers.rows)
                          if row.module and row.module.id == issue.module_id), -1)
        yield Target(issue.page, "Issue", issue.text, issue.hint, index, issue.module_id)
    if issues_only:
        return
    for i, row in enumerate(snap.handlers.rows):
        name = row.module.name if row.module else row.name
        binding = handler_labels(row)[1]
        detail = ("Draft · " if row.draft else "") + f"{row.state} · {binding}"
        yield Target("handlers", "Handler", name, detail, i,
                     f"{row.name} {row.module.id if row.module else ''}")
    for key, name, page in _PAGES:
        yield Target(page, "Page", name, f"Shortcut  {key}", alias=page)
    for i, (proto, port, service, proc, limit) in enumerate(snap.ports):
        yield Target("overview", "Port", f"{proto}/{port}  {service}", f"{proc} · {limit}", i, str(port))
    for i, item in enumerate(snap.audit_rows):
        endpoint = f"{str(item.get('protocol', '')).upper()}/{item.get('port')}  {item.get('subject')}"
        detail = f"{item.get('action')} · {item.get('zone')} · {item.get('address')}"
        yield Target("audit", "Audit", endpoint, detail, i, str(item.get("reason", "")))
    for i, request in enumerate(snap.approval_rows):
        title = f"#{request['id']}  {request['subject']}"
        ports = ",".join(map(str, request.get("ports", [])))
        detail = f"{request['status']} · {request['zone']} · {request['protocol']}/{ports}"
        yield Target("approvals", "Request", title, detail, i, str(request.get("reason", "")))
    for i, usage in enumerate(snap.maps):
        yield Target("maps", "Map", usage.name, usage.kind, i)


def find(items: list[Target], query: str) -> list[Target]:
    """Prefer exact names and ports. Preserve display order inside each rank."""
    query = query.casefold().strip()
    if not query:
        return items
    words = query.split()
    exact, prefix, other = [], [], []
    for item in items:
        title = item.title.casefold()
        if query in (title, item.alias.casefold(), title.split("  ")[0]):
            exact.append(item)
        elif title.startswith(query):
            prefix.append(item)
        else:
            content = f"{item.kind} {title} {item.alias} {item.detail}".casefold()
            if all(word in content for word in words):
                other.append(item)
    return exact + prefix + other


def draw_finder(screen: Any, matches: list[Target], cursor: int, query: str, issues_only: bool,
                error: str = "") -> None:
    screen.erase()
    h, w = screen.getmaxyx()
    if h < 20 or w < 80:
        _add(screen, 0, 0, "Resize to 80x20 · Esc back")
        screen.refresh()
        return
    _box(screen, "Health issues" if issues_only else "Find & open", focused=True)
    count = f"{cursor + 1 if matches else 0} / {len(matches)}"
    _add(screen, 1, w - len(count) - 3, count, _color(_CP_MUTED))
    if issues_only:
        _add(screen, 1, 3, "Current observations · select an issue to see the next step", _color(_CP_MUTED))
    else:
        available = w - len(count) - 11
        while _cells(query) >= available:
            query = query[1:]
        _add(screen, 1, 3, "/ " + (query + "_" if query else "port, service, handler, draft, map or page"),
             _color(_CP_CYAN) | curses.A_BOLD)
    visible = h - 9
    start = max(0, min(cursor - visible // 2, len(matches) - visible))
    for y, item in enumerate(matches[start:start + visible], 3):
        width = w - 17
        if issues_only:
            line = _field(item.title, width)
        else:
            left = max(26, width * 9 // 20)
            line = _field(item.title, left) + "  " + _field(item.detail, width - left - 2)
        attr = selected_attr() if y - 3 + start == cursor else _color(_CP_YELLOW if item.kind == "Issue" else _CP_MUTED)
        category = _NAMES[item.page] if issues_only else item.kind
        _add(screen, y, 3, _field(category, 9) + "  " + line, attr)
    if matches:
        selected = matches[cursor]
        _add(screen, h - 6, 3, _field("Enter → " + _NAMES[selected.page], w - 6), _color(_CP_CYAN) | curses.A_BOLD)
        description = (selected.detail + " · " + selected.title if issues_only
                       else selected.title + " · " + selected.detail)
        for y, line in enumerate(wrap_cells(description, w - 6)[:3], h - 5):
            _add(screen, y, 3, line)
    else:
        empty = "No issues reported in this snapshot." if issues_only else "No matches · shorten the search or press Ctrl-U to clear."
        _add(screen, 3, 3, empty, _color(_CP_MUTED))
    if error:
        _add(screen, h - 2, 3, _field(error, w - 6), _color(_CP_YELLOW))
    keys = " ↑↓ select · PgUp/PgDn · Enter open · Esc back "
    _add(screen, h - 1, 2, keys if issues_only else keys + "· Ctrl-U clear ", _color(_CP_MUTED))
    screen.refresh()


def choose(screen: Any, worker: SnapshotWorker, relay: Any, issues_only: bool) -> tuple[Target, TuiSnapshot] | None:
    """Use the existing collector and keep draining events while the finder is open."""
    query = ""
    cursor = 0
    stamp: tuple | None = None
    shown: TuiSnapshot
    items: list[Target] = []
    matches: list[Target] = []
    dirty = True
    screen.timeout(POLL_DELAY_MS)
    while True:
        relay.poll()
        if relay.ports_dirty:
            relay.ports_dirty = False
            worker.wakeup()
        snap, error = worker.get()
        signature = (snap.collected_at, id(snap.handlers), relay.status, error)
        if signature != stamp:
            old = matches[cursor] if matches else None
            stamp = signature
            items = list(targets(snap, relay, issues_only))
            matches = find(items, query)
            if old and old.index >= 0:
                index = old.locate(shown, snap)
                cursor = next((i for i, t in enumerate(matches)
                               if index >= 0 and (t.kind, t.index) == (old.kind, index)), 0)
            elif old and old in matches:
                cursor = matches.index(old)
            else:
                cursor = 0
            shown = snap
            dirty = True
        if dirty:
            draw_finder(screen, matches, cursor, query, issues_only, error)
            dirty = False
        try:
            key = screen.get_wch()
        except curses.error:
            continue
        if key == "\x1b" or issues_only and key in ("q", "!"):
            return None
        h, w = screen.getmaxyx()
        if key == curses.KEY_RESIZE:
            dirty = True
        elif h < 20 or w < 80:
            continue
        elif key in ("\n", "\r", curses.KEY_ENTER) and matches:
            return matches[cursor], shown
        elif key in (curses.KEY_UP, curses.KEY_DOWN, curses.KEY_PPAGE, curses.KEY_NPAGE):
            step = h - 9 if key in (curses.KEY_PPAGE, curses.KEY_NPAGE) else 1
            cursor = max(0, min(len(matches) - 1, cursor + (-step if key in (curses.KEY_UP, curses.KEY_PPAGE) else step)))
            dirty = True
        elif not issues_only:
            if key in ("\b", "\x7f", curses.KEY_BACKSPACE):
                query = query[:-1]
            elif key == "\x15":
                query = ""
            elif isinstance(key, str) and key.isprintable() and len(query) < 128:
                query += key
            else:
                continue
            cursor = 0
            matches = find(items, query)
            dirty = True
