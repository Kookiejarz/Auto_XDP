"""Search is a navigation operation, even on a privileged terminal."""
from dataclasses import replace
from unittest import mock
import curses

import pytest

from auto_xdp.admin.handler_catalog import Module
from auto_xdp.tui import finder
from auto_xdp.tui.app import TuiSnapshot
from auto_xdp.tui.handlers import HandlerInventory, HandlerRow
from test_tui_dashboard import Canvas, _snapshot

pytestmark = pytest.mark.component


def test_exact_port_precedes_partial_matches_and_multiword_queries_narrow_the_result():
    snap = _snapshot()
    snap.ports = [("TCP", 4430, "web", "edge", "-"), ("UDP", 443, "https", "服务", "-")]
    items = list(finder.targets(snap, None, False))
    assert [row.index for row in finder.find(items, "443")] == [1, 0]
    assert [row.index for row in finder.find(items, "udp 服务")] == [1]
    assert [row.index for row in finder.find(items, "WEB edge")] == [0]
    assert not finder.find(items, "no-such-target")


@pytest.mark.parametrize("width,height", [(80, 20), (96, 24), (112, 32), (156, 40)])
def test_wide_input_and_no_results_stay_within_borders(width, height):
    screen = Canvas(height, width)
    row = finder.Target("handlers", "Handler", "数据库" * 40, "Draft · TCP/443")
    finder.draw_finder(screen, [row], 0, "服务" * 64, False)
    text = "\n".join(screen.shown())
    assert "1 / 1" in text and "Enter → Handlers" in screen.shown()[2]
    assert "Ctrl-U clear" in screen.shown()[2] and "Esc back" in screen.shown()[2]
    assert not any("Enter" in line or "Esc" in line for line in screen.shown()[3:])
    finder.draw_finder(screen, [], 0, "unmatched", False)
    assert "No matches" in "\n".join(screen.shown())
    finder.draw_finder(screen, [], 0, "", True)
    assert "No issues reported" in "\n".join(screen.shown())
    assert "Esc back" in screen.shown()[2] and "Ctrl-U" not in screen.shown()[2]


def test_issue_resolves_module_in_new_inventory_and_fails_closed_if_removed():
    snap = _snapshot()
    row = HandlerRow("TCP", 80, 4, "obj", "loaded",
                     module=Module("demo", "Demo", "/demo.c", build_error="broken"))
    snap.handlers = HandlerInventory([row])
    issue, = finder.targets(snap, None, True)
    assert issue.page == "handlers" and "Demo" in issue.title and "press e" in issue.detail
    reordered = replace(snap, handlers=HandlerInventory([HandlerRow("UDP", 89, 5, "other", "loaded"), row]))
    assert issue.locate(snap, reordered) == 1
    assert issue.locate(snap, TuiSnapshot()) == -1


def test_search_keeps_matching_row_through_reorder_without_stopping_the_relay():
    screen = Canvas(20, 80)
    screen.timeout = mock.Mock()
    screen.get_wch = mock.Mock(side_effect=["u", "x", curses.KEY_BACKSPACE, "\x15", "服", curses.KEY_RESIZE, "\n"])
    worker = mock.Mock()
    first = _snapshot()
    first.ports = [("UDP", 443, "https", "服务", "-")]
    second = replace(first, collected_at=1, ports=[("TCP", 80, "http", "服务", "-"), *first.ports])
    worker.get.side_effect = [(first, "")] * 5 + [(second, "")] * 2
    relay = mock.Mock(status="relay: connected", ports_dirty=True)
    item, shown = finder.choose(screen, worker, relay, False)
    assert shown is second and item.index == 1 and item.title.startswith("UDP/443")
    assert relay.poll.call_count == 7 and not relay.ports_dirty
    worker.wakeup.assert_called_once()
