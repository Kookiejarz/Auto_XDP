"""Applying or installing a handler from the dashboard: alive while it runs, ending on what was observed.

No test here waits on a timer: a slow operation is held open until the fake
screen has shown the frames the test asks for, and the clock is a counter.
"""
import collections
import contextvars
import curses
import fcntl
import itertools
import os
import re
import subprocess
import threading
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from auto_xdp.admin import config_file
from auto_xdp.admin import handler_catalog as catalog
from auto_xdp.admin import handlers as loader
from auto_xdp.admin import module_runtime
from auto_xdp.tui import app, busy, handler_editor, widgets
from auto_xdp.tui.app import TuiSnapshot
from auto_xdp.tui.handlers import HandlerInventory, HandlerRow, module_row
from auto_xdp.tui.widgets import _CP_GREEN, _CP_TEXT, _CP_YELLOW, SPINNER
from test_tui_dashboard import Canvas, _pair

MAIN = threading.get_ident()
APPLIED = "ICMP applied; program 57 protects IPv4 and IPv6 Echo Replies."
# As shipped: the fixture below shortens the frame for every test.
FRAME_SECONDS, REPAINT_FRAMES = busy.FRAME_SECONDS, busy.REPAINT_FRAMES


class Screen(Canvas):
    """A strict canvas with a keyboard, recording every call and the thread that made it."""

    def __init__(self, h, w, keys=()):
        super().__init__(h, w)
        self.keys = iter(keys)
        self.typed = collections.deque()      # typeahead the terminal is holding
        self.read, self.log, self.threads = [], [], set()
        self.refreshes = 0
        self.on_refresh = lambda: None

    def _note(self, *event):
        self.threads.add(threading.get_ident())
        self.log.append(event)

    def getmaxyx(self):
        self.threads.add(threading.get_ident())
        return self.h, self.w

    def addstr(self, y, x, text, attr=0):
        super().addstr(y, x, text, attr)
        self._note("add", y, x, text, attr)

    def erase(self):
        super().erase()
        self._note("erase")

    def refresh(self):
        self._note("refresh")
        self.refreshes += 1
        self.on_refresh()

    def timeout(self, value):
        self._note("timeout", value)

    def clearok(self, flag):
        self._note("clearok")

    def redrawwin(self):
        self._note("redrawwin")

    def getch(self):
        self._note("getch")
        key = self.typed.popleft() if self.typed else next(self.keys)
        self.read.append(key)
        return key

    def adds(self, y, since=0):
        return [(text, attr) for kind, *rest in self.log[since:] if kind == "add"
                for row, _, text, attr in [rest] if row == y]

    def line(self, y):
        """What stands inside the frame on this row, left to right."""
        return "".join(text for row, x, text, _ in sorted(self.calls, key=lambda call: call[1])
                       if row == y and 0 < x < self.w - 1)


class Slow:
    """An operation that stays open until the screen has drawn `frames` more frames."""

    def __init__(self, screen, frames=6, result=APPLIED, phases=("loading programs and syncing policy",),
                 error=None, during=lambda: None):
        self.screen, self.frames, self.result, self.phases, self.error = screen, frames, result, phases, error
        self.during = during
        self.calls, self.thread, self.finished = [], None, False

    def hold(self, frames=None):
        target = self.screen.refreshes + (self.frames if frames is None else frames)
        reached = threading.Event()
        self.screen.on_refresh = lambda: reached.set() if self.screen.refreshes >= target else None
        assert reached.wait(20), "the screen stopped animating"

    def __call__(self, context, module, values, *, apply=False, expected_revision=None):
        self.thread = threading.get_ident()
        self.calls.append(SimpleNamespace(values=dict(values), apply=apply, revision=expected_revision))
        for phase in self.phases:
            catalog._phase(phase)
        self.hold()
        self.during()
        self.finished = True
        if self.error is not None:
            raise self.error
        return self.result


@pytest.fixture(autouse=True)
def instant(monkeypatch):
    """Frames follow one another at once and each look at the clock is one second later."""
    ticks = itertools.count(1000)      # like time.monotonic(), not counted from zero
    monkeypatch.setattr(busy, "FRAME_SECONDS", 0.001)
    monkeypatch.setattr(busy, "clock", lambda: float(next(ticks)))
    monkeypatch.setattr(widgets, "_MISSING_PAIRS", set())
    monkeypatch.setattr(curses, "color_pair", lambda pair: pair << 8)


@pytest.fixture
def form(tmp_path, monkeypatch):
    context = catalog.Context(tmp_path / "config.toml", tmp_path / "release", tmp_path / "custom", tmp_path / "bpf",
                              tmp_path / "run", "eth0")
    state = SimpleNamespace(context=context, observer_threads=[], before_observe=lambda: None)

    def setup(name="icmp", *, mode="enforce", enabled=True, rows=None):
        context.config.write_text(f'[policy]\nmode = "{mode}"\n\n[modules.{name}]\nenabled = {str(enabled).lower()}\n')
        state.module = catalog.select(context, name)
        state.rows = rows
        return state.module

    def observe():
        state.observer_threads.append(threading.get_ident())
        state.before_observe()
        if isinstance(state.rows, Exception):
            raise state.rows
        return HandlerInventory(list(state.rows))

    def edit(screen, row=None, **kwargs):
        module = state.module
        row = row or HandlerRow("AVAILABLE", module.target, None, module.name, "available", source=module.path, module=module)
        kwargs.setdefault("observe", None if state.rows is None else observe)
        return handler_editor.edit_handler(screen, row, context, lambda *args: "", **kwargs)

    def configure(operation):
        monkeypatch.setattr(catalog, "configure", operation)
        return operation
    state.setup, state.edit, state.configure = setup, edit, configure
    return state


def loaded(module, program=57):
    return HandlerRow("ICMP", 1, program, "ICMP", "loaded", "modules/icmp/prog", "builtin:icmp",
                      "IPv4 + IPv6 Echo Reply protection · kernel dependency axdp_icmp", module)


def working(screen, y=None):
    """(log index, text) of every frame of the moving status line."""
    y = screen.h - 3 if y is None else y
    return [(index, event[3]) for index, event in enumerate(screen.log)
            if event[0] == "add" and event[1] == y and re.match(r". (Applying|Saving|Installing) ", event[3])]


# -- while it runs -----------------------------------------------------------

def test_apply_animates_with_its_phase_and_elapsed_time_and_repaints_only_the_status_line(form, monkeypatch):
    monkeypatch.setattr(busy, "REPAINT_FRAMES", 10)
    module = form.setup(rows=[])
    form.rows = [loaded(module)]
    screen = Screen(24, 80, [ord("a"), 27])
    slow = form.configure(Slow(screen, frames=23))
    form.before_observe = lambda: slow.hold(3)
    assert form.edit(screen) == APPLIED
    frames = working(screen)
    assert len(frames) >= 24
    texts = [text.rstrip() for _, text in frames]
    assert texts[0] == f"{SPINNER[0]} Applying ICMP… 0s"
    assert [text[0] for text in texts[:17]] == list(SPINNER * 2) + [SPINNER[0]]
    seconds = [int(re.search(r"… (\d+)s$", text).group(1)) for text in texts]
    assert seconds == list(range(len(texts)))                # one frame, one look at the clock
    assert texts[-1] == f"{SPINNER[(len(texts) - 1) % 8]} Applying ICMP · checking what is loaded… {len(texts) - 1}s"
    assert f"Applying ICMP · loading programs and syncing policy… {seconds[10]}s" in texts[10]
    first, last = frames[0][0], frames[-1][0]
    # The form was painted once, with the controls replaced by the reason keys do nothing ...
    controls = [event[3] for event in screen.log[:last] if event[0] == "add" and event[1] == 1]
    assert controls[-1] == "Working · keys are ignored until this finishes"
    assert not any(event[0] == "erase" for event in screen.log[first:last])
    # ... and after that a frame is the status line alone, cleared to its end and never past the frame.
    painted = first + screen.log[first:].index(("refresh",))
    between = [event for event in screen.log[painted:last + 1] if event[0] != "refresh"]
    assert {event[0] for event in between} == {"add", "redrawwin"}
    assert all(event[1:3] == (21, 2) and len(event[3]) == 77 for event in between if event[0] == "add")
    # Loader output written over the screen is rewritten in place, every tenth frame here.
    assert sum(event[0] == "redrawwin" for event in between) == (len(frames) - 1) // 10 >= 2
    assert slow.calls[0].apply is True


def test_the_animation_runs_at_about_ten_frames_a_second_and_seldom_rewrites_the_screen():
    assert 0.08 <= FRAME_SECONDS <= 0.125
    # A whole screen a second is more than a 9600-baud console carries beside the frames.
    assert REPAINT_FRAMES * FRAME_SECONDS >= 5


def test_elapsed_time_counts_from_the_start_of_the_operation(form):
    assert busy.clock() >= 1000              # like time.monotonic(), the clock here does not start at zero
    form.setup(rows=[])
    screen = Screen(24, 80, [ord("s"), 27])
    form.configure(Slow(screen, result="saved", phases=()))
    form.edit(screen)
    assert [text.rstrip()[-4:] for _, text in working(screen)[:4]] == ["… 0s", "… 1s", "… 2s", "… 3s"]


def test_curses_is_called_by_the_ui_thread_only_and_the_work_is_done_elsewhere(form):
    module = form.setup(rows=[])
    form.rows = [loaded(module)]
    screen = Screen(24, 80, [ord("a"), 27])
    slow = form.configure(Slow(screen))
    form.edit(screen)
    assert screen.threads == {MAIN}
    assert slow.thread not in (None, MAIN)
    assert form.observer_threads == [slow.thread]


def test_keys_typed_during_the_operation_are_discarded_and_cannot_leave_the_form(form, monkeypatch):
    module = form.setup(rows=[])
    form.rows = [loaded(module)]
    screen = Screen(24, 80, [ord("a"), curses.KEY_DOWN, 27])
    flushed, flushers = [], []
    monkeypatch.setattr(curses, "flushinp", lambda: (flushers.append(threading.get_ident()), flushed.extend(screen.typed),
                                                     screen.typed.clear()))
    # Esc, q and h each leave the form; a second "a" would apply again.
    slow = Slow(screen, during=lambda: screen.typed.extend([ord("q"), ord("h"), ord("a")]))

    def configure(*args, **kwargs):
        screen.typed.append(27)          # typed at once, and still there when the operation ends
        return slow(*args, **kwargs)
    form.configure(configure)
    assert form.edit(screen) == APPLIED
    assert flushed == [27, ord("q"), ord("h"), ord("a")] and flushers == [MAIN]
    assert screen.read == [ord("a"), curses.KEY_DOWN, 27]
    assert len(slow.calls) == 1
    frames = working(screen)
    assert not any(event[0] == "getch" for event in screen.log[frames[0][0]:frames[-1][0]])
    # The form is still there afterwards, showing the result.
    assert "● loaded" in screen.line(21)


def test_save_is_animated_too_and_leaves_the_observed_state_alone(form):
    form.setup(rows=[])
    screen = Screen(24, 80, [ord("s"), 27])
    slow = form.configure(Slow(screen, result="Configuration saved; select Apply to activate it.", phases=()))
    assert form.edit(screen) == "Configuration saved; select Apply to activate it."
    assert working(screen)[3][1].startswith(f"{SPINNER[3]} Saving ICMP… 3s")
    assert slow.calls[0].apply is False and form.observer_threads == []
    assert screen.line(3).endswith("observed available · program -")
    assert screen.line(21) == "Configuration saved; select Apply to activate it."


def test_a_long_name_gives_way_to_the_elapsed_time():
    screen = Screen(24, 80)
    slow = Slow(screen, frames=12)

    def operation(report, cancelled):
        report("building and checking main.c")
        slow.hold()
    handler_editor._animated(screen, "Applying " + "n" * 90, operation, lambda status: handler_editor.draw_busy(screen, status))
    frames = [text for _, text in working(screen)]
    assert len(frames) >= 12 and all(len(text) == 77 for text in frames)
    assert all(re.fullmatch(rf". Applying n+… {second}s", text) for second, text in enumerate(frames))     # to the frame
    # A line with room is not cut, and neither is one whose width is not asked about.
    assert handler_editor.busy_text(3, 75.9, "Applying ICMP", "saving configuration", 77) == \
        handler_editor.busy_text(3, 75.9, "Applying ICMP", "saving configuration") == \
        f"{SPINNER[3]} Applying ICMP · saving configuration… 75s"


@pytest.mark.parametrize("size,status_row,text", [((30, 100), 27, "Applying ICMP"),
                                                  ((10, 60), 0, "Working… ")])
def test_a_resize_during_the_operation_repaints_the_form_at_the_new_size(form, size, status_row, text):
    module = form.setup(rows=[])
    form.rows = [loaded(module)]
    screen = Screen(24, 80, [ord("a"), 27, 27])

    def resize():
        screen.h, screen.w = size     # what curses does on SIGWINCH while refreshing
        slow.hold(4)
    slow = form.configure(Slow(screen, during=resize))
    form.edit(screen)
    frames = [(index, event[3]) for index, event in enumerate(screen.log)
              if event[:3] == ("add", status_row, 2) and text in event[3]]
    assert len(frames) >= 4
    if size[0] < 20:
        assert all(re.fullmatch(r". Working… \d+s · resize to at least 80x20 *", frame) for _, frame in frames)
    repaint = max(index for index, event in enumerate(screen.log[:frames[-1][0]]) if event[0] == "erase")
    assert repaint > working(screen, 21)[-1][0]       # one repaint, after the frames at the old size
    if size[0] >= 20:
        assert any(event[:3] == ("add", 0, 0) and len(event[3]) == 100 for event in screen.log[repaint:frames[0][0]])
    assert screen.threads == {MAIN}


def _ctrl_c_after(screen, refreshes=0, when=lambda: True):
    """Raise KeyboardInterrupt on the UI thread, as SIGINT does: once, after that many refreshes and when() holds."""
    refresh, seen, sent = screen.refresh, itertools.count(1), []

    def interrupted_refresh():
        refresh()
        if next(seen) >= refreshes and when() and not sent:
            sent.append(True)
            raise KeyboardInterrupt
    screen.refresh = interrupted_refresh


def test_ctrl_c_lets_a_change_that_has_begun_finish_and_carries_out_how_it_ended(form):
    module = form.setup(rows=[])
    form.rows = [loaded(module)]
    screen = Screen(24, 80, [ord("a")])
    slow = form.configure(Slow(screen, frames=8))
    _ctrl_c_after(screen, 4)
    with pytest.raises(KeyboardInterrupt) as raised:
        form.edit(screen)
    assert slow.finished
    # The status no longer says what will be done, only that the dashboard leaves afterwards.
    assert "Applying ICMP · leaving when this ends (Ctrl-C)… " in working(screen)[-1][1]
    assert type(raised.value) is busy.Interrupted and raised.value.__cause__ is None
    assert raised.value.result[0][0] == APPLIED
    assert raised.value.ending == "Applying ICMP finished: " + APPLIED
    assert form.observer_threads == []           # nobody is left to read the form


def test_ctrl_c_does_not_lose_a_change_that_failed(form):
    form.setup(rows=[])
    screen = Screen(24, 80, [ord("a")])
    # The same Ctrl-C reaches the launcher: this is how an interrupted Apply of a built-in module ends.
    failure = catalog.ActivationError(RuntimeError("Runtime command failed (exit 130): bash auto_xdp_start.sh --sync-once"), "rev-2")
    form.configure(Slow(screen, frames=8, error=failure))
    _ctrl_c_after(screen, 4)
    with pytest.raises(busy.Interrupted) as raised:
        form.edit(screen)
    assert raised.value.__cause__ is failure and raised.value.result == []
    assert raised.value.ending == ("Applying ICMP did not complete: Configuration saved, but activation failed: "
                                   "Runtime command failed (exit 130): bash auto_xdp_start.sh --sync-once")
    assert form.observer_threads == []


def test_ctrl_c_while_another_change_holds_the_handler_lock_leaves_at_once_with_nothing_changed(form, monkeypatch):
    form.setup(rows=[])
    before = form.context.config.read_text()
    form.context.handlers_dir.mkdir(parents=True)
    monkeypatch.setattr(catalog, "LOCK_RETRY_SECONDS", 0.001)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "fchown", lambda *args: None)
    activated = mock.Mock(return_value={})
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", activated)
    # Another axdp (a CLI apply, a second dashboard) is in the middle of a handler change.
    other = os.open(form.context.handlers_dir, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(other, fcntl.LOCK_EX)
    # Were the wait not given up, this would let the test fail instead of hang.
    release = threading.Timer(10, lambda: fcntl.flock(other, fcntl.LOCK_UN))
    release.start()
    attempts = []
    lock = loader._handler_lock
    monkeypatch.setattr(loader, "_handler_lock", lambda root: (attempts.append(loader._NONBLOCKING_LOCKS.get()), lock(root))[1])
    try:
        screen = Screen(24, 80, [ord("a")])
        _ctrl_c_after(screen, when=lambda: len(attempts) >= 3)       # it has found the lock taken, and looked again
        with pytest.raises(busy.Interrupted) as raised:
            form.edit(screen)
        held = release.is_alive()
    finally:
        release.cancel()
        os.close(other)
    assert held and all(attempts)                                   # it did not wait for the other change
    monkeypatch.setattr(loader, "_handler_lock", lock)
    frames = [text for _, text in working(screen)]
    assert any("Applying ICMP · waiting for other handler changes… " in text for text in frames)
    assert isinstance(raised.value.__cause__, loader.HandlerBusy)
    assert raised.value.ending == ("Applying ICMP did not complete: "
                                   "Cancelled before the handler change began; nothing was saved or loaded")
    assert form.context.config.read_text() == before and not activated.called
    # The lock is free again: the same change now goes through, and the waiting is not left non-blocking.
    with catalog.progress_to(lambda text: None, threading.Event()), \
            mock.patch.object(catalog, "_managed_result", lambda *args: loader._NONBLOCKING_LOCKS.get()):
        assert catalog.configure(form.context, form.module, {"enabled": True}, apply=True) is False
    assert activated.call_count == 1


def test_ctrl_c_during_an_install_skips_the_list_and_says_what_was_installed(form, monkeypatch):
    screen = Screen(24, 80)
    installed = catalog.Module("demo", "Demo", "/etc/auto_xdp/handlers/catalog/demo/main.c", "slot", 47)
    slow = Slow(screen, frames=8)
    told = []

    def install(context, source, *, name=""):
        told.append(catalog._PROGRESS.cancelled)     # what lets install give up its wait for the handler lock
        slow.hold()
        return installed
    monkeypatch.setattr(catalog, "install", install)
    observed = mock.Mock()
    _ctrl_c_after(screen, 4)
    with pytest.raises(busy.Interrupted) as raised:
        handler_editor.install_handler(screen, form.context, Path("/src/demo/main.c"), "", observed)
    assert raised.value.ending == "Installing main.c finished: installed as demo; it is not loaded until you choose Apply"
    assert told[0].is_set()
    observed.assert_not_called()


@pytest.mark.parametrize("ending", ["Applying ICMP did not complete: Configuration saved, but activation failed: exit 130", ""])
def test_the_dashboard_says_how_an_interrupted_change_ended_once_the_screen_is_gone(monkeypatch, capsys, tmp_path, ending):
    from auto_xdp.admin import cli

    def wrapper(main, args):
        raised = busy.Interrupted([])
        raised.ending = ending
        raise raised
    monkeypatch.setattr(app, "_check_terminal", lambda: None)
    monkeypatch.setattr(app.curses, "wrapper", wrapper)
    args = SimpleNamespace(config=str(tmp_path / "config.toml"), socket="/unused", tui_max_events=500)
    with pytest.raises(KeyboardInterrupt):
        app.run_tui(args)
    assert capsys.readouterr().err == (f"Interrupted. {ending}\n" if ending else "")
    # The command then ends as it does for Ctrl-C at any other moment: status 130, and no traceback after the line.
    assert cli._cmd_tui(args) == 130
    assert capsys.readouterr().err == (f"Interrupted. {ending}\n" if ending else "")


def test_ctrl_c_on_the_dashboard_ends_the_command_with_status_130_and_says_nothing(monkeypatch, capsys, tmp_path):
    from auto_xdp.admin import cli
    monkeypatch.setattr(app, "_check_terminal", lambda: None)
    monkeypatch.setattr(app.curses, "wrapper", mock.Mock(side_effect=KeyboardInterrupt))
    args = SimpleNamespace(config=str(tmp_path / "config.toml"), socket="/unused", tui_max_events=500)
    assert cli._cmd_tui(args) == 130
    assert capsys.readouterr() == ("", "")


def test_a_display_fault_does_not_abandon_the_operation():
    screen = Screen(24, 80)
    done = []

    def operation(report):
        gate.wait(20)
        done.append(True)
        return "result"

    def draw(frame, elapsed, phase, everything):
        screen.refresh()
        if frame == 3:
            gate.set()
            raise curses.error("addwstr() returned ERR")
    gate = threading.Event()
    with pytest.raises(curses.error):
        busy.run_busy(screen, operation, draw)
    assert done == [True]


def test_ctrl_c_after_a_display_fault_still_waits_for_the_operation_and_cancels_what_can_be(monkeypatch):
    class Thread(threading.Thread):
        interrupts = iter([KeyboardInterrupt()])

        def join(self, timeout=None):
            for interrupt in self.interrupts:      # Ctrl-C lands while the UI thread waits for the worker
                raise interrupt
            super().join(timeout)
    monkeypatch.setattr(busy.threading, "Thread", Thread)
    cancelled, done, gate = threading.Event(), [], threading.Event()

    def operation(report):
        gate.wait(20)
        cancelled.wait(20)
        done.append(cancelled.is_set())

    def draw(frame, elapsed, phase, everything):
        if frame == 3:
            gate.set()
            raise curses.error("addwstr() returned ERR")
    with pytest.raises(curses.error):
        busy.run_busy(Screen(24, 80), operation, draw, cancelled)
    assert done == [True]


def test_standard_error_on_the_terminal_stays_off_the_screen_until_the_operation_ends(capfd, monkeypatch):
    # libbpf is called in this process and reports there; on the terminal its text lands in the frame.
    on_terminal = os.isatty
    monkeypatch.setattr(os, "isatty", lambda fd: fd == 2 or on_terminal(fd))

    def operation(report, fail=False):
        os.write(2, b"libbpf: elf: skipping unrecognized data section(5) .axdp_state\n")
        if fail:
            raise RuntimeError("load failed")
        return "done"
    os.write(2, b"before\n")
    assert busy.run_busy(Screen(24, 80), operation, lambda *args: None) == "done"
    os.write(2, b"between\n")
    with pytest.raises(RuntimeError):
        busy.run_busy(Screen(24, 80), lambda report: operation(report, fail=True), lambda *args: None)
    os.write(2, b"after\n")
    assert capfd.readouterr().err == "before\nbetween\nafter\n"


def test_standard_error_sent_to_a_file_is_left_alone(capfd):
    assert not os.isatty(2)       # as under `axdp tui 2>log`

    def operation(report):
        os.write(2, b"libbpf: kept for the log\n")
    busy.run_busy(Screen(24, 80), operation, lambda *args: None)
    assert capfd.readouterr().err == "libbpf: kept for the log\n"


def test_the_operation_sees_the_context_variables_of_the_ui_thread():
    # Lock and build policy travel in context variables; a new thread starts without them.
    with loader.nonblocking_locks():
        assert busy.run_busy(Screen(24, 80), lambda report: loader._NONBLOCKING_LOCKS.get(), lambda *args: None) is True
    assert busy.run_busy(Screen(24, 80), lambda report: loader._NONBLOCKING_LOCKS.get(), lambda *args: None) is False
    assert contextvars.copy_context().get(loader._NONBLOCKING_LOCKS, False) is False


# -- how it ends -------------------------------------------------------------

def _row(kind, key, program, state, detail=""):
    return lambda module: HandlerRow(kind, key, program, module.name, state, detail=detail, module=module)


OUTCOMES = {
    "loaded": dict(rows=[lambda module: loaded(module)], result=APPLIED,
                   header=("● loaded", _CP_GREEN, True, " · program 57"),
                   line="● loaded · program 57 · IPv4 + IPv6 Echo Reply protection · kernel dependency axdp_icmp"),
    "disabled": dict(enabled=False, result="ICMP reply protection disabled; both module bindings were removed.",
                     rows=[lambda module: HandlerRow("AVAILABLE", 1, None, module.name, "available", source=module.path,
                                                     detail="icmp · XDP / ICMP + ICMPv6", module=module)],
                     header=("available", _CP_TEXT, False, " · program -"), line="available · not loaded"),
    "audit": dict(mode="audit", result="Configuration saved; policy mode audit does not activate protection.",
                  rows=[_row("ICMP", 1, None, "no map")],
                  header=("▲ no map", _CP_YELLOW, False, " · program -"),
                  line="▲ no map · not loaded in policy mode audit"),
    "pending": dict(rows=[_row("ICMP", 1, None, "configured")], result=APPLIED,
                    degraded={"icmp": "enabled but not active, Echo Replies are not validated: the daemon log has the cause"},
                    header=("▲ configured", _CP_YELLOW, False, " · program -"),
                    line="▲ configured · enabled but not active, Echo Replies are not validated: the daemon log has the cause"),
    "pending, reason unreadable": dict(rows=[_row("ICMP", 1, None, "configured")], result=APPLIED,
                                       degraded=OSError("xdp_runtime_cfg: Input/output error"),
                                       header=("▲ configured", _CP_YELLOW, False, " · program -"), line="▲ configured"),
    "cookie inactive": dict(name="syncookie", result="SYN Cookie applied; program 61 and TC ingress are active.",
                            rows=[_row("SYNCOOKIE", 0, 61, "incomplete", "TC ingress companion is missing")],
                            degraded={"syncookie": "module not active: SYN Cookie TC ingress is not attached on eth0"},
                            header=("▲ incomplete", _CP_YELLOW, False, " · program 61"),
                            line="▲ incomplete · program 61 · module not active: SYN Cookie TC ingress is not attached on eth0"),
    "claimed, not observed": dict(rows=[_row("ICMP", 1, 57, "incomplete", "ICMP IPv4/IPv6 bindings do not match")],
                                  result=APPLIED, degraded={}, header=("▲ incomplete", _CP_YELLOW, False, " · program 57"),
                                  line="▲ incomplete · program 57 · ICMP IPv4/IPv6 bindings do not match"),
    "list unreadable": dict(rows=RuntimeError("bpftool is missing"), result=APPLIED,
                            header=("▲ unknown", _CP_YELLOW, False, " · program -"),
                            line="▲ unknown · the handler list could not be read: bpftool is missing"),
    "not in the list": dict(rows=[], result=APPLIED, header=("▲ not listed", _CP_YELLOW, False, " · program -"),
                            line="▲ not listed · the handler list has no entry for this binding"),
}


@pytest.mark.parametrize("case", OUTCOMES)
def test_a_successful_apply_ends_on_the_observed_state_in_the_colours_of_the_list(form, monkeypatch, case):
    spec = OUTCOMES[case]
    module = form.setup(spec.get("name", "icmp"), mode=spec.get("mode", "enforce"), enabled=spec.get("enabled", True))
    form.rows = spec["rows"] if isinstance(spec["rows"], Exception) else [make(module) for make in spec["rows"]]
    reasons = spec.get("degraded", {})
    degraded = mock.Mock(side_effect=reasons) if isinstance(reasons, Exception) else mock.Mock(return_value=reasons)
    monkeypatch.setattr(module_runtime, "degraded_modules", degraded)
    screen = Screen(24, 80, [ord("a"), -1, 27])
    form.configure(Slow(screen, result=spec["result"]))
    assert form.edit(screen) == spec["result"]

    state, pair, bold, program = spec["header"]
    header = [(text, attr) for _, x, text, attr in sorted(screen.calls, key=lambda call: call[1])
              if _ == 3 and x > 0 and x < 79]
    assert [text for text, _ in header][1:] == [state, program] and header[0][0].endswith(" · observed ")
    assert (_pair(header[1][1]), bool(header[1][1] & curses.A_BOLD)) == (pair, bold)
    line, attr = screen.adds(21)[-1]
    assert line == spec["line"][:77]             # clipped at the frame on an 80-column terminal
    assert (_pair(attr), bool(attr & curses.A_BOLD), bool(attr & curses.A_REVERSE)) == (pair, bold, False)
    assert screen.line(22) == spec["result"]                 # what was done, under what is now true
    assert not any("Operation failed" in call[2] for call in screen.calls)
    # Green and the word "loaded" as a state are reserved for a module observed loaded.
    since = working(screen)[-1][0]
    green = [event[3] for event in screen.log[since:] if event[0] == "add" and _pair(event[4]) == _CP_GREEN]
    assert bool(green) == (case == "loaded")
    assert any("● loaded" in event[3] for event in screen.log[since:] if event[0] == "add") == (case == "loaded")
    # The reason of a module that is enabled but not active comes from the code behind `axdp status`.
    if "degraded" in spec:
        degraded.assert_called_once_with(form.context.bpf_pin_dir, form.context.run_state_dir, form.context.config, ["eth0"])
    else:
        degraded.assert_not_called()


def test_the_final_state_is_shown_reversed_for_a_moment_while_keys_are_read(form, monkeypatch):
    module = form.setup(rows=[])
    form.rows = [loaded(module)]
    now = [0.0]
    monkeypatch.setattr(busy, "clock", lambda: now[0])
    screen = Screen(24, 80, [ord("a"), -1, -1, -1, 27])
    getch = screen.getch

    def timed_getch():
        now[0] += 0.25
        return getch()
    screen.getch = timed_getch
    form.configure(Slow(screen))
    form.edit(screen)
    since = working(screen)[-1][0]
    drawn = [bool(attr & curses.A_REVERSE) for text, attr in screen.adds(21, since) if text.startswith("● loaded")]
    assert drawn == [True, True, False, False]       # 0 s and 0.25 s after Apply, then steady
    delays = [event[1] for event in screen.log[since:] if event[0] == "timeout"]
    assert delays == [50, 50, 150, 150, widgets.POLL_DELAY_MS]
    # A key is read at once: the first read after Apply came while the line was still reversed.
    first_read = next(index for index, event in enumerate(screen.log[since:]) if event[0] == "getch")
    assert sum(event[0] == "erase" for event in screen.log[since:since + first_read]) == 1


def test_editing_after_apply_drops_the_stale_result_line(form):
    module = form.setup(rows=[])
    form.rows = [loaded(module)]
    screen = Screen(24, 80, [ord("a"), ord(" "), 27])
    form.configure(Slow(screen))
    form.edit(screen)
    assert "1 unsaved" in screen.line(4) and "● loaded" not in screen.line(21)
    assert screen.line(22) == ""
    assert screen.line(3).endswith("observed ● loaded · program 57")     # still what was last observed


def _follow(form, monkeypatch, screen, published, first, **kwargs):
    """Apply with `first` read back, then let the collector publish `published`, one list per key read after that."""
    shown = [HandlerInventory([first])]         # what the collector showed before the change
    form.rows = [first]
    getch = screen.getch
    later = iter(published)

    def observe():
        form.observer_threads.append(threading.get_ident())
        shown[0] = HandlerInventory(list(form.rows))
        return shown[0]

    def publishing_getch():
        key = getch()
        if key == -1:
            shown[0] = HandlerInventory([next(later)])
        return key
    screen.getch = publishing_getch
    listed = mock.Mock(wraps=handler_editor.listed_module)
    monkeypatch.setattr(handler_editor, "listed_module", listed)
    form.edit(screen, observe=observe, shown=lambda: shown[0], **kwargs)
    return listed


def _headers(screen):
    """Each state the header has shown, with its program, in order and without repeats."""
    seen = []
    for index, event in enumerate(screen.log):
        if event[0] == "add" and event[1] == 3 and event[3].startswith(" · program "):
            state = screen.log[index - 1][3] + event[3]
            if not seen or seen[-1] != state:
                seen.append(state)
    return seen


def _results(screen):
    """Each text the result line has shown since the operation ended, in order and without repeats."""
    return list(dict.fromkeys(text for text, _ in screen.adds(21, working(screen)[-1][0] + 1) if text != "│"))


def test_after_apply_the_form_follows_the_list_as_the_restarted_controller_loads_the_module_again(form, monkeypatch):
    # Apply of a built-in module starts the policy controller again, which loads the module once more:
    # the program read back at the end of Apply is replaced a few seconds later.
    module = form.setup(rows=[])
    # The collector reads the catalog for itself: its rows carry its own copy of the module.
    collected = replace(module, build_error="main.c:7: error, as the collector last read it")
    swapping = replace(loaded(collected, 58), state="incomplete", detail="pin refers to program 57")
    screen = Screen(24, 80, [ord("a"), -1, -2, -1, -2, 27])
    slow = form.configure(Slow(screen))
    degraded = mock.Mock(return_value={})
    monkeypatch.setattr(module_runtime, "degraded_modules", degraded)
    with mock.patch.object(handler_editor, "draw_form", wraps=handler_editor.draw_form) as forms:
        listed = _follow(form, monkeypatch, screen, [swapping, loaded(collected, 58)], loaded(module, 57))
    assert _headers(screen) == ["available · program -", "● loaded · program 57", "▲ incomplete · program 58",
                                "● loaded · program 58"]
    assert [line[:52] for line in _results(screen)] == ["● loaded · program 57 · IPv4 + IPv6 Echo Reply prote",
                                                        "▲ incomplete · program 58 · pin refers to program 57",
                                                        "● loaded · program 58 · IPv4 + IPv6 Echo Reply prote"]
    assert {(text[0], _pair(attr)) for text, attr in screen.adds(21) if text[0] in "●▲"} == {("●", _CP_GREEN), ("▲", _CP_YELLOW)}
    # What Apply said names program 57: it stays for as long as that is what the list shows, and no longer.
    under = list(dict.fromkeys(text for text, _ in screen.adds(22, working(screen)[-1][0] + 1) if text != "│"))
    assert under == [APPLIED, "The handler list has changed since Apply; this is what it shows now."]
    # Only a newly published list is looked at, on the UI thread, and the kernel is never asked from there.
    assert listed.call_count == 3 and form.observer_threads == [slow.thread]
    assert [call.args[3].rows[0].program_id for call in listed.call_args_list] == [57, 58, 58]
    degraded.assert_not_called()
    # The row keeps the form's own module: its diagnostics are the ones the e key opens.
    assert not any(call.args[1].module.build_error for call in forms.call_args_list)


def test_the_form_follows_nothing_until_an_apply_has_been_read_back(form, monkeypatch):
    module = form.setup(rows=[])
    screen = Screen(24, 80, [-1, ord("s"), -1, 27])
    form.configure(Slow(screen, result="Configuration saved; select Apply to activate it."))
    listed = _follow(form, monkeypatch, screen, [loaded(module, 58), loaded(module, 59)], loaded(module, 57))
    assert _headers(screen) == ["available · program -"] and not listed.called


def test_a_reason_read_from_the_kernel_is_kept_only_while_the_state_it_explains_lasts(form, monkeypatch):
    module = form.setup(rows=[])
    pending = _row("ICMP", 1, None, "configured")(module)
    reason = "enabled but not active, Echo Replies are not validated: the daemon log has the cause"
    monkeypatch.setattr(module_runtime, "degraded_modules", mock.Mock(return_value={"icmp": reason}))
    screen = Screen(24, 80, [ord("a"), -1, -2, -1, -2, 27])
    form.configure(Slow(screen))
    _follow(form, monkeypatch, screen, [replace(pending), loaded(module, 58)], pending)
    assert _results(screen) == [("▲ configured · " + reason)[:77],
                                "● loaded · program 58 · IPv4 + IPv6 Echo Reply protection · kernel dependency"]
    # A list that says the same again leaves what Apply said where it was.
    under = [text for text, _ in screen.adds(22, working(screen)[-1][0] + 1) if text != "│"]
    assert under[:3] == [APPLIED] * 3 and under[3] != APPLIED


@pytest.mark.parametrize("error", [None, catalog.ActivationError(RuntimeError("exit 1"), "rev-2")], ids=["applied", "failed"])
def test_a_list_from_before_the_change_is_not_followed_when_the_readback_failed(form, monkeypatch, error):
    module = form.setup(rows=[])
    screen = Screen(24, 80, [ord("a"), -2, -2, -1, -2, 27])
    form.configure(Slow(screen, error=error))
    before = replace(loaded(module, 41), state="pin only")
    shown = [HandlerInventory([before])]
    getch = screen.getch

    def publishing_getch():
        key = getch()
        if key == -1:
            shown[0] = HandlerInventory([loaded(module, 58)])
        return key
    screen.getch = publishing_getch
    form.edit(screen, observe=mock.Mock(side_effect=RuntimeError("bpftool is missing")), shown=lambda: shown[0])
    assert _headers(screen) == ["available · program -", "▲ unknown · program -", "● loaded · program 58"]


def test_an_apply_that_failed_after_saving_is_followed_in_the_header_too(form, monkeypatch):
    module = form.setup(rows=[])
    screen = Screen(24, 80, [ord("a"), -1, -2, 27])
    form.configure(Slow(screen, error=catalog.ActivationError(RuntimeError("exit 1"), "rev-2")))
    _follow(form, monkeypatch, screen, [loaded(module, 58)], _row("ICMP", 1, None, "configured")(module))
    assert _headers(screen) == ["available · program -", "▲ configured · program -", "● loaded · program 58"]
    assert screen.adds(21)[-1][0] == "⚠ Operation failed"      # the notice stays


def test_a_published_list_that_cannot_be_searched_leaves_the_form_as_it_is(form, monkeypatch):
    module = form.setup(rows=[])
    screen = Screen(24, 80, [ord("a"), -1, -2, 27])
    form.configure(Slow(screen))
    search = handler_editor.listed_module

    def listed(module, row, data, inventory):
        if threading.get_ident() == MAIN:
            raise KeyError("target")
        return search(module, row, data, inventory)
    monkeypatch.setattr(handler_editor, "listed_module", listed)
    shown = [HandlerInventory()]
    form.rows = [loaded(module)]
    getch = screen.getch
    screen.getch = lambda: (shown.__setitem__(0, HandlerInventory([loaded(module, 58)])), getch())[1]
    assert form.edit(screen, shown=lambda: shown[0]) == APPLIED
    assert _headers(screen) == ["available · program -", "● loaded · program 57"] and screen.line(22) == APPLIED


def test_without_a_collector_the_form_reads_the_list_itself(form, monkeypatch):
    module = form.setup()                                # rows=None: no observer is given to the form
    collect = mock.Mock(return_value=HandlerInventory([loaded(module)]))
    monkeypatch.setattr(handler_editor, "collect_handlers", collect)
    screen = Screen(24, 80, [ord("a"), 27])
    slow = form.configure(Slow(screen))
    form.edit(screen)
    (pin_dir, data, cache), keywords = collect.call_args
    assert pin_dir == str(form.context.bpf_pin_dir) and data["modules"]["icmp"] == {"enabled": True}
    assert cache.refreshed_at is None and keywords == {"context": form.context}
    assert screen.line(3).endswith("observed ● loaded · program 57") and slow.thread != MAIN


def test_the_form_the_real_collector_and_the_real_list_agree_on_a_built_in_module(form, monkeypatch, tmp_path):
    """Nothing here is a hand-made row: the form shows what collect_handlers derives from bpftool's output."""
    from auto_xdp.tui import handlers as listing
    module = form.setup(rows=[])
    context = form.context
    context.bpf_pin_dir.mkdir()
    for name, _ in listing._TABLES:
        (context.bpf_pin_dir / name).touch()
    kernel = SimpleNamespace(program=None, verified=True)

    def query(*args):
        if args[0] == "-f":
            return [dict(id=kernel.program, name="xdp_icmp_handler", pinned=[str(context.bpf_pin_dir / "modules/icmp/prog")])
                    ] if kernel.program else []
        return [{"key": key, "value": kernel.program} for key in (1, 58)
                ] if kernel.program and args[-1].endswith("/proto_handlers") else []

    def verify(root):
        if not kernel.verified:
            raise RuntimeError("ICMPv6 Echo Reply binding is missing")
        return kernel.program
    monkeypatch.setattr(listing, "_query", query)
    monkeypatch.setattr(module_runtime, "verify_icmp", verify)
    args = SimpleNamespace(config=str(context.config), interval=2, bpf_pin_dir=str(context.bpf_pin_dir),
                           run_state_dir=str(context.run_state_dir), install_dir=str(context.install_dir),
                           handlers_dir=str(context.handlers_dir), iface="eth0")
    worker = app.SnapshotWorker(args)
    worker._snapshot = TuiSnapshot(backend="xdp", map_id="12")
    opened = worker.observe_handlers().rows
    assert [(row.kind, row.state) for row in opened if row.module and row.module.id == "icmp"] == [("ICMP", "configured")]

    def cycle():
        """What one pass of the collector publishes."""
        epoch = worker._handler_epoch
        worker._set_result(replace(worker.get()[0], handlers=app._handler_inventory(args, "xdp", "12", listing.HandlerCache())),
                           "", epoch)

    def configure(*args, **kwargs):
        kernel.program = 57
        return APPLIED
    form.configure(configure)
    screen = Screen(24, 80, [ord("a"), -1, -2, -1, -2, 27])
    getch = screen.getch
    restarts = iter([lambda: setattr(kernel, "verified", False), lambda: (setattr(kernel, "program", 58),
                                                                           setattr(kernel, "verified", True))])

    def restarting_getch():
        key = getch()
        if key == -1:
            next(restarts)()             # the controller, started again, is loading the module once more
            cycle()
        return key
    screen.getch = restarting_getch
    row = next(row for row in opened if row.module and row.module.id == "icmp")
    form.edit(screen, row=row, observe=worker.observe_handlers, shown=worker.handlers)
    assert _headers(screen) == ["▲ configured · program -", "● loaded · program 57", "▲ incomplete · program 57",
                                "● loaded · program 58"]
    assert _results(screen) == ["● loaded · program 57 · IPv4 + IPv6 Echo Reply protection · kernel dependency",
                                "▲ incomplete · program 57 · ICMPv6 Echo Reply binding is missing",
                                "● loaded · program 58 · IPv4 + IPv6 Echo Reply protection · kernel dependency"]
    final = module_row(worker.get()[0].handlers, module)
    assert (final.kind, final.state, final.program_id) == ("ICMP", "loaded", 58)


def test_the_row_of_the_binding_just_applied_is_the_one_observed():
    module = catalog.Module("custom", "Custom", "/custom.o")
    other = catalog.Module("other", "Other", "/other.o")
    rows = [HandlerRow("TCP", 8080, 41, "a", "loaded", module=module), HandlerRow("TC_TCP", 9090, 43, "c", "loaded", module=module),
            HandlerRow("TCP", 9090, 42, "b", "loaded", module=module), HandlerRow("UDP", 9090, 44, "d", "loaded", module=other)]
    inventory = HandlerInventory(rows)
    assert module_row(inventory, module, ("TCP", 9090)) is rows[2]
    assert module_row(inventory, module) is rows[0]
    # Taken off udp/53 while loaded elsewhere: its other bindings do not speak for this one.
    assert module_row(inventory, module, ("UDP", 53)) is None
    offer = HandlerRow("AVAILABLE", 53, None, "Custom", "available", module=module)
    assert module_row(HandlerInventory(rows + [offer]), module, ("UDP", 53)) is offer
    assert module_row(HandlerInventory([rows[1]]), module) is rows[1]
    assert module_row(inventory, catalog.Module("absent", "Absent", "/absent.o")) is None


def test_the_policy_mode_explains_only_an_enabled_built_in_module_that_is_not_loaded(form):
    icmp = form.setup(mode="audit")
    held = _row("ICMP", 1, None, "no map")(icmp)
    audit = {"policy": {"mode": "audit"}, "modules": {"icmp": {"enabled": True}}}

    def reason(module, row, data):
        return handler_editor.listed_module(module, row, data, HandlerInventory([row])).reason
    assert reason(icmp, held, audit) == "not loaded in policy mode audit"
    assert reason(icmp, held, {"modules": {"icmp": {"enabled": True}}}) == "not loaded in policy mode audit"   # the default mode
    assert reason(icmp, held, {**audit, "policy": {"mode": "enforce"}}) == ""
    assert reason(icmp, held, {**audit, "modules": {"icmp": {"enabled": False}}}) == ""     # it was not asked to load
    assert reason(icmp, loaded(icmp), audit) == ""                                          # it is loaded, whatever the mode
    # A custom handler is loaded by Apply in every policy mode.
    custom = catalog.Module("custom", "Custom", "/custom.o")
    data = {**audit, "modules": {"custom": {"enabled": True, "kind": "udp", "target": 5353}}}
    assert reason(custom, HandlerRow("UDP", 5353, None, "x", "configured", module=custom), data) == ""


def test_a_custom_handler_is_observed_at_the_target_that_was_saved(form):
    context = form.context
    context.config.write_text('[modules.custom]\nenabled = true\nkind = "udp"\ntarget = 5353\n')
    module = catalog.Module("custom", "Custom", "/custom.o")
    row = HandlerRow("AVAILABLE", 0, None, "Custom", "available", module=module)
    data = {"modules": {"custom": {"enabled": True, "kind": "udp", "target": 5353}}}
    elsewhere = HandlerRow("TCP", 80, 7, "x", "loaded", module=module)
    here = HandlerRow("UDP", 5353, 9, "x", "loaded", module=module)
    assert handler_editor.observe_module(context, module, row, data, HandlerInventory([elsewhere, here])).row is here
    absent = handler_editor.observe_module(context, module, row, data, HandlerInventory([elsewhere]))
    assert (absent.row.state, absent.row.program_id) == ("not listed", None)


# -- failure -----------------------------------------------------------------

def test_a_failed_apply_reads_as_before_and_keeps_the_revision_it_saved(form):
    module = form.setup(rows=[])
    form.rows = [loaded(module)]
    screen = Screen(24, 80, [ord("a"), ord("e"), ord("e"), ord("a"), 27])
    failure = catalog.ActivationError(RuntimeError("kernel module axdp_icmp is not available"), "revision-after-save")
    attempts = iter([Slow(screen, error=failure), Slow(screen)])
    calls = []

    def configure(*args, **kwargs):
        calls.append(kwargs["expected_revision"])
        return next(attempts)(*args, **kwargs)
    form.configure(configure)
    with mock.patch.object(handler_editor, "draw_errors", wraps=handler_editor.draw_errors) as diagnostics, \
            mock.patch.object(handler_editor, "draw_form", wraps=handler_editor.draw_form) as forms:
        assert form.edit(screen) == APPLIED
    message = "Configuration saved, but activation failed: kernel module axdp_icmp is not available"
    failed = next(call for call in forms.call_args_list if call.kwargs.get("operation_error"))
    assert failed.kwargs["operation_error"] == message and failed.kwargs["outcome"] is None
    assert failed.args[5] == message
    assert diagnostics.call_args.kwargs["operation_error"] == message
    assert calls[1] == "revision-after-save" != calls[0]


def test_an_apply_that_failed_after_saving_shows_the_state_read_back_in_the_header_only(form):
    module = form.setup(rows=[])
    # The launcher took the ICMP bindings away, then starting the controller again failed.
    form.rows = [HandlerRow("AVAILABLE", 1, None, module.name, "available", source=module.path, module=module)]
    screen = Screen(24, 80, [ord(" "), ord("a"), 27])
    failure = catalog.ActivationError(RuntimeError("Runtime command failed (exit 1): systemctl start xdp-port-sync"), "rev-2")
    slow = form.configure(Slow(screen, error=failure))
    form.before_observe = lambda: slow.hold(3)
    message = "Configuration saved, but activation failed: Runtime command failed (exit 1): systemctl start xdp-port-sync"
    assert form.edit(screen, row=loaded(module)) == message
    header = [text for y, x, text, _ in sorted(screen.calls, key=lambda call: call[1]) if y == 3 and 0 < x < 79]
    assert header[1:] == ["available", " · program -"]           # not the "● loaded · program 57" it was opened with
    assert not any(_pair(attr) == _CP_GREEN for y, _, _, attr in screen.calls if y == 3)
    assert form.observer_threads == [slow.thread]                # read off the UI thread, like a success
    assert "Applying ICMP · checking what is loaded… " in working(screen)[-1][1]
    # Everything else about a failure is as it was.
    notice, attr = screen.adds(21)[-1]
    assert notice == "⚠ Operation failed" and _pair(attr) == _CP_YELLOW
    assert screen.line(22) == "" and "e errors  Esc back" in screen.line(1)


def test_a_failed_apply_whose_readback_fails_too_reports_the_failure(form):
    module = form.setup(rows=[])
    form.rows = RuntimeError("bpftool is missing")
    screen = Screen(24, 80, [ord("a"), 27])
    form.configure(Slow(screen, error=catalog.ActivationError(RuntimeError("exit 1"), "rev-2")))
    assert form.edit(screen, row=loaded(module)) == "Configuration saved, but activation failed: exit 1"
    assert screen.line(3).endswith("observed ▲ unknown · program -")
    assert screen.adds(21)[-1][0] == "⚠ Operation failed"


def test_a_failed_apply_whose_saved_configuration_cannot_be_read_back_reports_the_failure(form, monkeypatch):
    module = form.setup(rows=[])
    form.rows = [loaded(module)]
    screen = Screen(24, 80, [ord("a"), 27])
    unreadable = lambda: monkeypatch.setattr(config_file, "read_snapshot", mock.Mock(side_effect=OSError(5, "Input/output error")))
    form.configure(Slow(screen, error=catalog.ActivationError(RuntimeError("exit 1"), "rev-2"), during=unreadable))
    assert form.edit(screen) == "Configuration saved, but activation failed: exit 1"
    assert screen.line(3).endswith("observed available · program -") and form.observer_threads == []


def test_the_failure_notice_is_never_covered_by_an_observed_state(form):
    module = form.setup(rows=[])
    screen = Screen(24, 80)
    handler_editor.draw_form(screen, loaded(module), catalog.fields_for(module), {"enabled": True}, 0, "exit 1",
                             operation_error="exit 1", outcome=handler_editor.Outcome(loaded(module)))
    assert screen.line(21) == "⚠ Operation failed" and screen.line(22) == ""


def test_keys_typed_during_an_operation_that_fails_are_discarded_too(form, monkeypatch):
    form.setup(rows=[])
    screen = Screen(24, 80, [ord("a"), curses.KEY_DOWN, 27])
    flushed = []
    monkeypatch.setattr(curses, "flushinp", lambda: (flushed.extend(screen.typed), screen.typed.clear()))
    form.configure(Slow(screen, error=RuntimeError("load failed"), during=lambda: screen.typed.extend([27, ord("q")])))
    assert form.edit(screen) == "load failed"
    assert flushed == [27, ord("q")] and screen.read == [ord("a"), curses.KEY_DOWN, 27]
    # The failure notice was on screen when the next key was read, not skipped by a typed Esc.
    assert any(text == "⚠ Operation failed" for text, _ in screen.adds(21))


def test_the_failure_notice_keeps_diagnostic_controls_at_the_top(form):
    form.setup(rows=[])
    screen = Screen(24, 80, [ord("a"), 27])
    form.configure(Slow(screen, error=RuntimeError("Runtime command failed (exit 1): bash auto_xdp_start.sh")))
    assert form.edit(screen) == "Runtime command failed (exit 1): bash auto_xdp_start.sh"
    notice, attr = screen.adds(21)[-1]
    assert notice == "⚠ Operation failed" and _pair(attr) == _CP_YELLOW
    assert screen.line(22) == ""
    assert screen.line(1).endswith("e errors  Esc back") and "a apply" in screen.line(1)
    assert screen.line(23) == ""
    assert screen.line(3).endswith("observed available · program -")
    assert form.observer_threads == []           # nothing was saved: the state from before still holds


@pytest.mark.parametrize("failure", [catalog.ActivationError(OSError(5, "Input/output error"), "revision-7"),
                                     SystemExit(3)], ids=["ActivationError", "SystemExit"])
def test_an_exception_reaches_the_ui_thread_as_the_object_that_was_raised(failure):
    def operation(report):
        assert threading.get_ident() != MAIN
        raise failure
    with pytest.raises(type(failure)) as raised:
        busy.run_busy(Screen(24, 80), operation, lambda *args: None)
    assert raised.value is failure and getattr(raised.value, "revision", "revision-7") == "revision-7"
    assert raised.value.__traceback__ is not None


def test_an_error_the_form_never_handled_still_leaves_it(form):
    form.setup(rows=[])
    screen = Screen(24, 80, [ord("a"), 27])
    form.configure(Slow(screen, error=subprocess.TimeoutExpired(["bash"], 120)))
    with pytest.raises(subprocess.TimeoutExpired):
        form.edit(screen)
    assert screen.log[-1] == ("timeout", widgets.POLL_DELAY_MS)


# -- limited terminals -------------------------------------------------------

def test_ascii_terminals_get_a_turning_bar_and_an_ascii_mark(form, monkeypatch):
    monkeypatch.setattr(widgets, "_ascii_glyphs", True)
    module = form.setup(rows=[])
    form.rows = [loaded(module)]
    screen = Screen(24, 80, [ord("a"), 27])
    form.configure(Slow(screen, frames=10))
    form.edit(screen)
    drawn = [event[3] for event in screen.log if event[0] == "add"]
    assert all(text.isascii() for text in drawn)
    frames = [text for _, text in working(screen)]
    assert "".join(text[0] for text in frames[:9]) == "|/-\\|/-\\|"
    assert frames[5].rstrip() == "/ Applying ICMP | loading programs and syncing policy+ 5s"
    assert screen.line(21).startswith("* loaded | program 57 | ")
    assert screen.line(3).endswith("observed * loaded | program 57")


@pytest.mark.parametrize("case,attr,mark", [("loaded", curses.A_BOLD, "●"), ("audit", curses.A_NORMAL, "▲")])
def test_without_colour_the_status_is_bold_and_the_final_state_carries_a_mark(form, monkeypatch, case, attr, mark):
    monkeypatch.setattr(widgets, "_MISSING_PAIRS", set(range(1, 32)))
    spec = OUTCOMES[case]
    module = form.setup(mode=spec.get("mode", "enforce"))
    form.rows = [make(module) for make in spec["rows"]]
    screen = Screen(24, 80, [ord("a"), -1, 27])
    form.configure(Slow(screen, result=spec["result"]))
    form.edit(screen)
    assert {event[4] for index, event in enumerate(screen.log) if index in dict(working(screen))} == {curses.A_BOLD}
    assert screen.adds(21)[-1] == (spec["line"][:77], attr) and spec["line"].startswith(mark)


# -- install -----------------------------------------------------------------

def test_install_is_animated_in_its_own_panel_and_refreshes_the_list_off_the_ui_thread(form, monkeypatch):
    screen = Screen(24, 80)
    installed = catalog.Module("demo", "Demo", "/etc/auto_xdp/handlers/catalog/demo/main.c", "slot", 47)
    threads = []

    def install(context, source, *, name=""):
        threads.append(threading.get_ident())
        catalog._phase("building and checking " + source.name)
        slow.hold()
        return installed
    slow = Slow(screen, frames=5)
    monkeypatch.setattr(catalog, "install", install)
    observed = mock.Mock(side_effect=lambda: (threads.append(threading.get_ident()), slow.hold(3)))
    result = handler_editor.install_handler(screen, form.context, Path("/src/demo/main.c"), "", observed)
    assert result is installed
    frames = [text.rstrip() for _, text in working(screen, 4)]
    assert frames[0] == f"{SPINNER[0]} Installing main.c… 0s"
    assert frames[3] == f"{SPINNER[3]} Installing main.c · building and checking main.c… 3s"
    assert frames[-1].startswith(f"{SPINNER[(len(frames) - 1) % 8]} Installing main.c · refreshing the handler list… ")
    drawn = "\n".join(event[3] for event in screen.log if event[0] == "add")
    assert " Install handler / main.c " in drawn and "Source: /src/demo/main.c" in drawn
    assert "Nothing is loaded until you choose Apply." in drawn
    assert "Working · keys are ignored" in screen.line(1) and screen.line(23) == ""
    assert frames[-1].endswith("s") and "refreshing the handler list" in frames[-1]
    assert sum(event[0] == "erase" for event in screen.log) == 1
    assert screen.threads == {MAIN} and len(set(threads)) == 1 and MAIN not in threads
    observed.assert_called_once_with()
    assert screen.log[-1] == ("clearok",)        # the compiler may have written over the screen


def test_a_failed_install_raises_what_install_raised_and_reads_no_list(form, monkeypatch):
    failure = RuntimeError("main.c:7:1: error: expected expression")
    monkeypatch.setattr(catalog, "install", mock.Mock(side_effect=failure))
    observed = mock.Mock()
    with pytest.raises(RuntimeError) as raised:
        handler_editor.install_handler(Screen(24, 80), form.context, Path("/src/demo"), "demo", observed)
    assert raised.value is failure
    observed.assert_not_called()


def test_a_list_that_cannot_be_refreshed_does_not_fail_an_install(form, monkeypatch):
    installed = catalog.Module("demo", "Demo", "/demo.c")
    monkeypatch.setattr(catalog, "install", lambda *args, **kwargs: installed)
    result = handler_editor.install_handler(Screen(24, 80), form.context, Path("/src/demo"), "demo",
                                            mock.Mock(side_effect=OSError("bpftool")))
    assert result is installed


# -- the list behind the form ------------------------------------------------

class Worker:
    """The collector as the main loop sees it; observe_handlers publishes like the real one."""

    def __init__(self, snap, after):
        self.snap, self.after, self.calls = snap, after, []

    def __getattr__(self, name):
        return lambda *args: self.calls.append(name)

    def get(self):
        return self.snap, ""

    def handlers(self):
        return self.snap.handlers

    def observe_handlers(self):
        self.calls.append("observe_handlers")
        self.snap = replace(self.snap, handlers=self.after)
        return self.after


def _dashboard(monkeypatch, tmp_path, keys, worker):
    class Dashboard(Canvas):
        def bkgd(self, *args):
            pass

        def nodelay(self, *args):
            pass

        def timeout(self, *args):
            pass

        def clear(self):
            pass

        def clearok(self, flag):
            pass

        def getch(self):
            return next(keys)
    keys = iter(keys)
    draw = mock.Mock()
    monkeypatch.setattr(app, "SnapshotWorker", lambda args: worker)
    monkeypatch.setattr(app.GeoIPResolver, "from_config", lambda config: mock.Mock())
    monkeypatch.setattr(app, "_init_colors", lambda: None)
    monkeypatch.setattr(app, "_enable_mouse", lambda: False)
    monkeypatch.setattr(app, "_disable_mouse", lambda: True)
    monkeypatch.setattr(app, "_initial_tui_page", lambda args: "handlers")
    monkeypatch.setattr(app.curses, "curs_set", lambda value: None)
    monkeypatch.setattr(app, "_draw", draw)
    args = SimpleNamespace(config=str(tmp_path / "config.toml"), run_state_dir=str(tmp_path), socket="/unused",
                           tui_max_events=500, bpf_pin_dir=str(tmp_path / "bpffs"),
                           handlers_dir=str(tmp_path / "handlers"), install_dir=str(tmp_path / "release"))
    assert app._curses_main(Dashboard(42, 140), args) == 0
    return draw


def test_the_list_shows_the_new_state_in_the_first_frame_after_the_form_closes(monkeypatch, tmp_path):
    module = catalog.Module("icmp", "ICMP", "/icmp.o", "icmp", 1)
    before = HandlerInventory([HandlerRow("AVAILABLE", 1, None, "ICMP", "available", module=module)])
    after = HandlerInventory([loaded(module)])
    worker = Worker(TuiSnapshot(handlers=before), after)

    def editor(screen, row, context, prompt, *, observe=None, shown=None, message=""):
        assert row is before.rows[0] and shown() is before
        observe()       # what an Apply in the form does, off the UI thread
        assert shown() is after
        return APPLIED
    monkeypatch.setattr(app, "edit_handler", editor)
    draw = _dashboard(monkeypatch, tmp_path, [ord("f"), 10, ord("q")], worker)
    first = draw.call_args_list[1]
    assert first.args[1].handlers is after and first.args[3] == APPLIED
    assert worker.calls.index("observe_handlers") < worker.calls.index("refresh_handlers")
    # The page itself then draws the row as loaded, in green.
    canvas = Canvas(39, 140)
    app.draw_handlers(canvas, first.args[1].handlers, 0, 0)
    assert any("loaded" in text and "57" in text for _, _, text, _ in canvas.calls)


def test_install_from_the_list_is_animated_and_opens_the_form_saying_nothing_is_loaded(monkeypatch, tmp_path):
    installed = catalog.Module("demo", "Demo", "/etc/auto_xdp/handlers/catalog/demo/main.c", "slot", 47)
    after = HandlerInventory([HandlerRow("AVAILABLE", 47, None, "Demo", "available", module=installed)])
    worker = Worker(TuiSnapshot(), after)
    answers = iter(["/src/demo", "demo"])
    monkeypatch.setattr(app, "_tui_prompt", lambda screen, label: next(answers))

    def install(screen, context, source, name, observe):
        assert (source, name) == (Path("/src/demo"), "demo") and context.handlers_dir == tmp_path / "handlers"
        observe()
        return installed
    editor = mock.Mock(return_value="")
    monkeypatch.setattr(app, "install_handler", install)
    monkeypatch.setattr(app, "edit_handler", editor)
    draw = _dashboard(monkeypatch, tmp_path, [ord("i"), ord("q")], worker)
    row = editor.call_args.args[1]
    assert (row.kind, row.key, row.state, row.module) == ("AVAILABLE", 47, "available", installed)
    assert editor.call_args.kwargs["message"] == "Installed demo; it is not loaded until you choose Apply."
    assert editor.call_args.kwargs["observe"] == worker.observe_handlers
    assert editor.call_args.kwargs["shown"]() is after
    first = draw.call_args_list[0]
    assert first.args[1].handlers is after and first.args[3] == "Installed demo."


@pytest.mark.parametrize("key", [10, ord("i")])
def test_a_resize_made_in_the_form_or_during_the_operation_is_adopted_by_the_dashboard(monkeypatch, tmp_path, key):
    # The main loop compares sizes on every pass; that is what makes discarding KEY_RESIZE with the typeahead harmless.
    module = catalog.Module("icmp", "ICMP", "/icmp.o", "icmp", 1)
    listed = HandlerInventory([HandlerRow("AVAILABLE", 1, None, "ICMP", "available", module=module)])
    monkeypatch.setattr(app, "_tui_prompt", lambda screen, label: "/src/demo")

    def resized(screen, *args, **kwargs):
        screen.h, screen.w = 50, 160      # its KEY_RESIZE went to the form, or was discarded with the typeahead
        return module if key == ord("i") else ""
    monkeypatch.setattr(app, "install_handler", resized)
    monkeypatch.setattr(app, "edit_handler", resized if key == 10 else lambda *args, **kwargs: "")
    keys = [ord("f"), key] if key == 10 else [key]
    draw = _dashboard(monkeypatch, tmp_path, [*keys, ord("q")], Worker(TuiSnapshot(handlers=listed), listed))
    wins = draw.call_args_list[-1].args[8]
    assert (wins.h, wins.w) == (50, 160)


def test_the_form_opens_with_the_message_it_was_given(form):
    form.setup(rows=[])
    screen = Screen(24, 80, [27])
    form.edit(screen, message="Installed demo; it is not loaded until you choose Apply.")
    assert screen.line(21) == "Installed demo; it is not loaded until you choose Apply."


@pytest.fixture
def collector(monkeypatch, tmp_path):
    args = SimpleNamespace(config=str(tmp_path / "config.toml"), interval=2, bpf_pin_dir=str(tmp_path / "bpffs"),
                           run_state_dir=str(tmp_path), iface="eth0")
    worker = app.SnapshotWorker(args)
    module = catalog.Module("icmp", "ICMP", "/icmp.o", "icmp", 1)
    worker.stale = HandlerInventory([HandlerRow("AVAILABLE", 1, None, "ICMP", "available", module=module)])
    worker.fresh = HandlerInventory([loaded(module)], status="Live dispatch + local module catalog")
    worker._snapshot = TuiSnapshot(backend="xdp", map_id="12", handlers=worker.stale)
    worker.collect = mock.Mock(return_value=worker.fresh)
    monkeypatch.setattr(app, "collect_handlers", worker.collect)
    return worker


def test_observing_reads_the_list_afresh_and_publishes_it_at_once(collector):
    collector._handler_cache.refreshed_at = 123.0
    assert collector.observe_handlers() is collector.fresh
    assert collector.get()[0].handlers is collector.fresh
    cache = collector.collect.call_args.args[2]
    assert cache is not collector._handler_cache and cache.refreshed_at is None      # never a cached list
    assert collector.collect.call_args.kwargs["generation"] == "12"
    assert collector._handler_cache.refreshed_at is None and collector._wakeup.is_set()
    # A cycle that does not read the list (another page is shown) repeats the collector's copy.
    assert collector._handler_cache.inventory is collector.fresh
    collector._snapshot = TuiSnapshot(backend="inactive", handlers=collector.stale)
    assert collector.observe_handlers().status.startswith("XDP backend inactive · ")


def test_a_collection_begun_before_the_change_cannot_put_the_old_list_back(collector, monkeypatch):
    monkeypatch.setattr(app.time, "sleep", lambda seconds: None)
    cycles = []

    def collect_snapshot(*args, **kwargs):
        cycles.append(kwargs["include_handlers"])
        cache = kwargs["handler_cache"]
        if len(cycles) == 1:
            # Apply finishes, and reads the list back, while this cycle is under way.
            collector.observe_handlers()
            cache.inventory, cache.refreshed_at = collector.stale, 99.0        # the cycle's own, older reading
            return TuiSnapshot(handlers=collector.stale), {}, 0.0
        collector._stop.set()
        collector._wakeup.set()
        return TuiSnapshot(handlers=cache.inventory), {}, 0.0     # as a cycle that leaves the list alone does
    monkeypatch.setattr(app, "_collect_snapshot", collect_snapshot)
    published = []
    set_result = collector._set_result

    def record(snapshot, error, epoch=None):
        set_result(snapshot, error, epoch)
        published.append((collector.get()[0].handlers, collector._handler_cache.refreshed_at))
    collector._set_result = record
    collector._run()
    assert published[0] == (collector.fresh, None)      # the stale reading was dropped and will be redone
    assert len(cycles) == 2                             # at once, not after the interval
    assert published[1][0] is collector.fresh           # nor does it come back from the collector's own copy


def test_a_readback_that_fails_still_keeps_a_collection_under_way_from_showing_the_old_list(collector):
    collector._handler_cache.refreshed_at = 99.0
    under_way = collector._handler_epoch
    collector.collect.side_effect = OSError("bpftool is missing")
    with pytest.raises(OSError):
        collector.observe_handlers()
    assert collector._handler_cache.refreshed_at is None            # read again on the next cycle
    older = HandlerInventory()
    collector._set_result(TuiSnapshot(handlers=older), "", under_way)
    assert collector.handlers() is collector.stale is collector.get()[0].handlers


def test_the_list_now_shown_is_one_object_until_a_newer_one_is_published(collector):
    assert collector.handlers() is collector.handlers() is collector.stale
    collector._set_result(TuiSnapshot(handlers=collector.fresh), "", collector._handler_epoch)
    assert collector.handlers() is collector.fresh


def test_refresh_requests_survive_a_collection_already_under_way(collector):
    before = collector._handler_epoch
    collector.refresh_handlers()
    assert collector._handler_epoch == before + 1
    collector._handler_cache.refreshed_at = 99.0
    collector._set_result(TuiSnapshot(handlers=collector.fresh), "", before)
    assert collector._handler_cache.refreshed_at is None
    collector._set_result(TuiSnapshot(handlers=collector.fresh), "", collector._handler_epoch)
    assert collector.get()[0].handlers is collector.fresh
