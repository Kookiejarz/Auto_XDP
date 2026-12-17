"""Review, navigate and undo changes in a minimum-size Handlers form."""
import curses
from unittest import mock

import pytest

from auto_xdp.admin import config_file, handler_catalog as catalog
from auto_xdp.tui import handler_editor
from auto_xdp.tui.handlers import HandlerInventory, HandlerRow
from test_tui_apply import Screen

pytestmark = pytest.mark.component


@pytest.fixture
def cookie(tmp_path):
    context = catalog.Context(tmp_path / "config.toml", tmp_path, tmp_path / "custom", tmp_path / "bpf",
                              tmp_path / "run")
    config_file.write_toml(context.config, {
        "policy": {"mode": "enforce"},
        "modules": {"syncookie": {"enabled": True, "activation_percent": 90,
                                  "draft": {"activation_percent": 75, "port_rate_by_service": {"web": 400}}}},
    })
    module = catalog.select(context, "syncookie")
    row = HandlerRow("SYNCOOKIE", 0, 17, module.name, "loaded", module=module)

    def edit(keys, answer=""):
        screen = Screen(20, 80, keys=[*keys, 27])
        handler_editor.edit_handler(screen, row, context, lambda *_: answer, observe=lambda: HandlerInventory([row]))
        return screen

    return context.config, edit


def test_jump_cycles_through_a_draft_across_pages_without_writing(cookie):
    path, edit = cookie
    before = config_file.read_snapshot(path)
    screen = edit([ord("n")] * 3)
    assert all(key in screen.line(1) for key in ("Enter edit", "n next", "u undo", "a apply", "Esc back"))
    assert "n next" not in screen.line(4) and screen.line(19) == ""
    assert "Draft saved · 2 changed" in screen.line(4)
    assert "Try live update" in screen.line(4)
    assert any("Port SYN/s by service" in text and "400" in text for text, _ in screen.adds(13))
    assert "Config 90" in screen.line(12)
    assert "Activation threshold" in screen.line(11) and "75" in screen.line(11)
    assert config_file.read_snapshot(path) == before


def test_undo_restores_draft_then_config_in_memory_and_keeps_other_edits(cookie):
    path, edit = cookie
    before = config_file.read_snapshot(path)
    screen = edit([ord(" "), ord("n"), 10, ord("u"), ord("u")], "68")
    assert "Normal activation" in screen.line(4) and "2 unsaved" in screen.line(4)
    assert "false" in screen.line(5)
    thresholds = [text.split()[-1] for text, _ in screen.adds(11) if "Activation threshold" in text]
    assert thresholds[-3:] == ["68", "75", "90"]
    assert "Draft 75" in screen.line(12)
    assert config_file.read_snapshot(path) == before


def test_blank_and_same_value_do_not_announce_unsaved_changes(cookie):
    _, edit = cookie
    for answer in ("", "75"):
        screen = edit([ord("n"), curses.KEY_ENTER], answer)
        assert "unsaved" not in screen.line(4) and "Unsaved" not in screen.line(17)


@pytest.mark.parametrize("failure", [False, True])
def test_save_and_apply_advance_the_review_baseline_separately(cookie, monkeypatch, failure):
    path, edit = cookie
    monkeypatch.setattr(catalog.os, "geteuid", lambda: 0)
    monkeypatch.setattr(catalog.os, "fchown", lambda *_: None)
    activate = mock.Mock(return_value="Updated live", side_effect=RuntimeError("No reply") if failure else None)
    monkeypatch.setattr(catalog, "_update_syncookie", activate)
    screen = edit([ord("n"), 10, ord("s")], "66")
    assert "Draft saved" in screen.line(4) and "unsaved" not in screen.line(4)
    assert "Config 90" in screen.line(12)
    activate.assert_not_called()
    screen = edit([ord("a")])
    activate.assert_called_once()
    assert ("Operation failed" in screen.line(17)) is failure
    assert "Draft" not in screen.line(4) and "changed" not in screen.line(4)
    assert "Config 90" not in screen.line(12)
    saved = config_file.read_snapshot(path).data["modules"]["syncookie"]
    assert saved["activation_percent"] == 66 and "draft" not in saved
