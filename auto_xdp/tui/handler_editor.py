"""Schema-driven handler configuration page; mutations share the CLI service."""
from __future__ import annotations

import curses
import json
import threading
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

from auto_xdp.admin import config_file, handler_catalog, module_runtime
from auto_xdp.tui import busy
from auto_xdp.tui.handlers import (
    HandlerCache, HandlerInventory, HandlerRow, collect_handlers, module_row, runtime_interfaces, state_color,
    state_mark,
)
from auto_xdp.tui.layout import wrap_cells
from auto_xdp.tui.maps import _cells, _field
from auto_xdp.tui.widgets import _add, _box, _clip, _color, _CP_MUTED, _CP_YELLOW, POLL_DELAY_MS, selected_attr, spinner

# The observed state is drawn reversed this long after Apply, to be noticed;
# keys are read meanwhile.
SETTLE_SECONDS = 0.4
_WORKING = " Working · keys are ignored until this finishes "
_MOVED_ON = "The handler list has changed since Apply; this is what it shows now."


@dataclass(frozen=True)
class Outcome:
    """What the handler list shows for the module once Apply has returned, and why if it knows."""
    row: HandlerRow
    reason: str = ""


def format_value(value: Any) -> str:
    if isinstance(value, (dict, bool)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def form_values(row: HandlerRow, data: dict[str, Any]) -> dict[str, Any]:
    if row.module is None:
        return {}
    values = handler_catalog.settings(row.module, data)
    kind = row.kind.removeprefix("TC_")
    if kind in {"TCP", "UDP", "SLOT"}:
        values["target"] = row.key
        if row.module.kind == "custom":
            values["kind"] = "slot" if kind == "SLOT" else kind.lower()
    return values


def _state(row: HandlerRow) -> tuple[str, int]:
    """A row's state as the handler list colours it, with a mark that needs no colour."""
    mark = state_mark(row)
    return f"{mark} {row.state}".lstrip(), _color(state_color(row)) | (curses.A_BOLD if row.state == "loaded" else 0)


def busy_text(frame: int, elapsed: float, action: str, phase: str = "", cells: int = 0) -> str:
    """Spinner, what is being done and for how long; on a line of `cells` a long name gives way, not the time."""
    head, tail = f"{spinner(frame)} {action}{' · ' + phase if phase else ''}", f"… {int(elapsed)}s"
    return (_clip(head, cells - _cells(tail) + 1) if cells else head) + tail


def draw_busy(screen: Any, text: str, y: int | None = None) -> None:
    """Repaint the one line that moves while an operation runs, up to the frame."""
    height, width = screen.getmaxyx()
    _add(screen, height - 3 if y is None else y, 2, text + " " * max(0, width - 3 - _cells(text)),
         _color(_CP_YELLOW) | curses.A_BOLD)
    screen.refresh()


def draw_form(screen: Any, row: HandlerRow, fields: tuple[handler_catalog.Field, ...],
              values: dict[str, Any], cursor: int, message: str = "", *, operation_error: str = "",
              outcome: Outcome | None = None, settling: bool = False, working: str = "") -> None:
    screen.erase()
    height, width = screen.getmaxyx()
    module = row.module
    _box(screen, f"Handler configuration / {module.name if module else row.name}", focused=True)
    _add(screen, 1, 2, module.description if module else "Runtime program; no matching local module metadata.", _color(_CP_MUTED))
    _add(screen, 2, 2, f"Source: {module.path if module else row.source or row.pin or 'unavailable'}", _color(_CP_MUTED))
    observed, state_attr = _state(row)
    x = 2
    for text, attr in ((f"{module.hooks if module else row.kind} · observed ", _color(_CP_MUTED)), (observed, state_attr),
                       (f" · program {row.program_id or '-'}", _color(_CP_MUTED))):
        _add(screen, 3, x, text, attr)
        x += _cells(text)
    if fields:
        _add(screen, 4, 2, "Saved settings below may differ from the running program until Apply succeeds.", _color(_CP_MUTED))
    visible = max(1, (height - 9) // 2)
    start = max(0, min(cursor - visible + 1, max(0, len(fields) - visible)))
    label_width = max(18, (width - 6) * 2 // 5)
    for index, item in enumerate(fields[start:start + visible], start):
        y = 5 + (index - start) * 2
        _add(screen, y, 2, _field(item.label, label_width) + " " + _field(format_value(values.get(item.name, "")), max(1, width - label_width - 5)),
             selected_attr() if index == cursor else _color(_CP_MUTED))
        hint = "Fixed by this module" if item.readonly else item.help or ("Options: " + ", ".join(map(str, item.choices)) if item.choices else
                            "true / false" if item.type == "bool" else
                            f"{item.type}" + (f" · minimum {item.minimum}" if item.minimum is not None else "") +
                            (f" · maximum {item.maximum}" if item.maximum is not None else ""))
        _add(screen, y + 1, 4, hint, _color(_CP_MUTED))
    if not fields:
        _add(screen, 6, 2, row.detail or "Install the original .c/.o or a module manifest to enable configuration.", _color(_CP_YELLOW))
    warning = (module.error or module.build_error) if module else ""
    notice = "⚠ Operation failed · e shows full error" if operation_error else message
    if working:
        _add(screen, height - 3, 2, working, _color(_CP_YELLOW) | curses.A_BOLD)
    elif outcome is not None and not operation_error:
        # What was done goes under what is now true.
        observed, state_attr = _state(outcome.row)
        why = outcome.reason or ("not loaded" if outcome.row.kind == "AVAILABLE" else outcome.row.detail)
        _add(screen, height - 3, 2, " · ".join(part for part in (
            observed, f"program {outcome.row.program_id}" if outcome.row.program_id else "", why) if part),
            state_attr | (curses.A_REVERSE if settling else 0))
        _add(screen, height - 2, 2, message, _color(_CP_MUTED))
    else:
        _add(screen, height - 3, 2, notice or ("⚠ Last check failed · e shows full errors" if warning else "") or "Saved settings are activated only when you choose Apply.", _color(_CP_YELLOW))
    footer = " ↑↓ select · Enter edit · ←→ change · s save · a apply · Esc back " if fields else " Esc back "
    if warning or operation_error:
        footer = " ↑↓ select · Enter edit · s save · a apply · e errors · Esc back " if fields else " e errors · Esc back "
    _add(screen, height - 1, 2, _WORKING if working else footer, _color(_CP_MUTED))
    screen.refresh()


def draw_errors(screen: Any, row: HandlerRow, scroll: int, *, operation_error: str = "") -> int:
    """Scrollable diagnostics preserve compiler output that cannot fit a footer."""
    screen.erase()
    height, width = screen.getmaxyx()
    module = row.module
    error = operation_error or ((module.error or module.build_error) if module else row.detail)
    _box(screen, f"⚠ Handler diagnostics / {module.name if module else row.name}", focused=True)
    _add(screen, 1, 2, "Last failed operation; saved configuration may remain. Fix the cause before retrying Apply."
         if operation_error else "Last failed build/check; retry Apply after fixing the source or settings.", _color(_CP_YELLOW))
    lines = wrap_cells(error, max(1, width - 5))
    visible = max(1, height - 5)
    scroll = max(0, min(scroll, max(0, len(lines) - visible)))
    for offset, line in enumerate(lines[scroll:scroll + visible]):
        _add(screen, 3 + offset, 2, line, _color(_CP_MUTED))
    _add(screen, height - 1, 2, f" {scroll + bool(lines)}-{min(scroll + visible, len(lines))}/{len(lines)} · ↑↓ / PgUp PgDn scroll · e / Esc back ", _color(_CP_MUTED))
    screen.refresh()
    return scroll


def _too_small(screen: Any) -> bool:
    return screen.getmaxyx()[0] < 20 or screen.getmaxyx()[1] < 80


def _animated(screen: Any, action: str, operation: Callable[[Callable[[str], None], threading.Event], Any],
              page: Callable[[str], None], y: int | None = None, said: Callable[[Any], str] = str) -> Any:
    """Run a handler change beside its page; page(status) paints all of it, a frame only the status.

    The operation is also given the event that Ctrl-C sets. If Ctrl-C came,
    said(result) or the error is left on the exception for after the screen.
    """
    cancelled = threading.Event()

    def draw(frame: int, elapsed: float, phase: str, everything: bool) -> None:
        text = busy_text(frame, elapsed, action, phase, screen.getmaxyx()[1] - 3)
        if _too_small(screen):
            if everything:
                screen.erase()
            draw_busy(screen, busy_text(frame, elapsed, "Working") + " · resize to at least 80x20", 0)
        elif everything:
            page(text)
        else:
            draw_busy(screen, text, y)
    try:
        return busy.run_busy(screen, lambda report: operation(report, cancelled), draw, cancelled)
    except busy.Interrupted as exc:
        exc.ending = (f"{action} did not complete: {exc.__cause__}" if exc.__cause__ is not None
                      else f"{action} finished: {said(exc.result[0])}")
        raise
    finally:
        # libbpf can write directly to the terminal while checking or
        # loading an object. Repaint from a known cursor position.
        if hasattr(screen, "clearok"):
            screen.clearok(True)


_MANAGED = frozenset({"minecraft", "syncookie", "icmp"})


def _binding(module: handler_catalog.Module, data: dict[str, Any]) -> tuple[dict[str, Any], str]:
    settings = handler_catalog.settings(module, data)
    return settings, str(settings.get("kind", module.kind))


def listed_module(module: handler_catalog.Module, row: HandlerRow, data: dict[str, Any],
                  inventory: HandlerInventory) -> Outcome:
    """Find the module in a handler list read after Apply; never claims more than that list does.

    Asks nothing of the kernel, so the UI thread may call it for every list
    the collector publishes.
    """
    settings, kind = _binding(module, data)
    seen = module_row(inventory, module, (kind.upper(), int(settings["target"])) if kind in {"slot", "tcp", "udp"} else None)
    if seen is None:
        return Outcome(replace(row, state="not listed", program_id=None, detail=""),
                       "the handler list has no entry for this binding")
    mode = data.get("policy", {}).get("mode", "audit")
    held = seen.state != "loaded" and settings.get("enabled") and kind in _MANAGED and mode != "enforce"
    return Outcome(seen, f"not loaded in policy mode {mode}" if held else "")


def observe_module(context: handler_catalog.Context, module: handler_catalog.Module, row: HandlerRow,
                   data: dict[str, Any], inventory: HandlerInventory) -> Outcome:
    """listed_module, with the reason `axdp status` gives for an enabled module that is not active.

    That reason is read from the kernel: not for the UI thread.
    """
    outcome = listed_module(module, row, data, inventory)
    settings, kind = _binding(module, data)
    if (not outcome.reason and outcome.row.state != "loaded" and settings.get("enabled")
            and kind in module_runtime.DEGRADABLE_MODULES):
        try:
            return replace(outcome, reason=module_runtime.degraded_modules(
                context.bpf_pin_dir, context.run_state_dir, context.config, runtime_interfaces(context)).get(kind, ""))
        except Exception:
            pass  # The observed state stands without its explanation.
    return outcome


def install_handler(screen: Any, context: handler_catalog.Context, source: Path, name: str,
                    observe: Callable[[], Any] | None = None) -> handler_catalog.Module:
    """Install a local handler with the same moving status as Apply; raises what install raises."""
    def page(status: str) -> None:
        screen.erase()
        _box(screen, f"Install handler / {name or source.name}", focused=True)
        _add(screen, 1, 2, f"Source: {source}", _color(_CP_MUTED))
        _add(screen, 2, 2, "Copied, built and checked here. Nothing is loaded until you choose Apply.",
             _color(_CP_MUTED))
        _add(screen, screen.getmaxyx()[0] - 1, 2, _WORKING, _color(_CP_MUTED))
        draw_busy(screen, status, 4)

    def operation(report: Callable[[str], None], cancelled: threading.Event) -> handler_catalog.Module:
        with handler_catalog.progress_to(report, cancelled):
            module = handler_catalog.install(context, source, name=name)
        if observe is not None and not cancelled.is_set():
            report("refreshing the handler list")
            try:
                observe()
            except Exception:
                pass  # The list catches up on its own; the install has succeeded.
        return module
    installed: handler_catalog.Module = _animated(
        screen, "Installing " + (name or source.name), operation, page, 4,
        lambda module: f"installed as {module.id}; it is not loaded until you choose Apply")
    return installed


def edit_handler(screen: Any, row: HandlerRow, context: handler_catalog.Context,
                 prompt: Callable[[Any, str], str], *, observe: Callable[[], HandlerInventory] | None = None,
                 shown: Callable[[], HandlerInventory] | None = None, message: str = "") -> str:
    """Edit, save and apply one module.

    observe() reads the handler list afresh after an Apply. shown() is the
    list the collector shows meanwhile, at no cost: after an Apply the form
    follows it, because the policy controller, started again by the Apply of a
    built-in module, loads that module once more a few seconds later.
    """
    document = config_file.read_snapshot(context.config)
    revision = document.revision
    data = document.data
    module = row.module
    fields = handler_catalog.fields_for(module) if module else ()
    # Existing subjects are a finite selection, without creating exposure grants.
    fields = tuple(replace(item, choices=tuple(sorted(data.get("subjects", {}))))
                   if item.name == "subject" else item for item in fields)
    values = form_values(row, data)
    cursor = 0
    result = ""
    diagnostics = False
    operation_error = ""
    error_scroll = 0
    outcome: Outcome | None = None
    settled_at = 0.0
    # The configuration saved by the last Apply and the list its state was taken from.
    applied: dict[str, Any] | None = None
    listed: HandlerInventory | None = None

    def unread() -> HandlerInventory | None:
        # The readback failed: the list shown is from before the change, and only one after it is followed.
        return shown() if shown is not None else None
    if hasattr(screen, "clearok"):
        screen.clearok(True)
    try:
        while True:
            if shown is not None and applied is not None and module is not None:
                inventory = shown()
                if inventory is not listed:
                    listed = inventory
                    try:
                        seen: Outcome | None = listed_module(module, row, applied, inventory)
                    except Exception:
                        seen = None  # As for the readback: a list the module cannot be found in changes nothing here.
                    if seen is not None:
                        row = replace(seen.row, module=module)
                    if seen is not None and outcome is not None:
                        same = (row.state, row.program_id) == (outcome.row.state, outcome.row.program_id)
                        if not same:
                            # What Apply reported names the program it loaded.
                            message = _MOVED_ON
                        # The reason asked of the kernel holds for as long as the state it explains.
                        outcome = Outcome(row, seen.reason or (outcome.reason if same else ""))
            settling = outcome is not None and busy.clock() < settled_at
            screen.timeout(50 if settling else 150)
            if _too_small(screen):
                screen.erase()
                _add(screen, 0, 0, "Handler configuration · resize to at least 80x20")
                screen.refresh()
                ch = screen.getch()
                if ch in (27, ord("q"), ord("h")):
                    return result
                continue
            if diagnostics:
                error_scroll = draw_errors(screen, row, error_scroll, operation_error=operation_error)
            else:
                draw_form(screen, row, fields, values, cursor, message, operation_error=operation_error,
                          outcome=outcome, settling=settling)
            ch = screen.getch()
            if diagnostics:
                if ch in (27, ord("q"), ord("h"), ord("e")):
                    diagnostics = False
                elif ch in (curses.KEY_UP, curses.KEY_DOWN, curses.KEY_PPAGE, curses.KEY_NPAGE):
                    step = max(1, screen.getmaxyx()[0] - 5) if ch in (curses.KEY_PPAGE, curses.KEY_NPAGE) else 1
                    error_scroll += -step if ch in (curses.KEY_UP, curses.KEY_PPAGE) else step
                continue
            if ch in (27, ord("q"), ord("h")):
                return result
            if ch == ord("e") and (operation_error or module and (module.error or module.build_error)):
                diagnostics = True
                continue
            if not fields:
                continue
            if ch in (curses.KEY_UP, curses.KEY_DOWN):
                cursor = max(0, min(len(fields) - 1, cursor + (-1 if ch == curses.KEY_UP else 1)))
            elif ch in (curses.KEY_PPAGE, curses.KEY_NPAGE):
                cursor = max(0, min(len(fields) - 1, cursor + (-5 if ch == curses.KEY_PPAGE else 5)))
            elif ch in (10, 13, curses.KEY_ENTER, ord(" "), curses.KEY_LEFT, curses.KEY_RIGHT):
                item = fields[cursor]
                outcome = None
                if item.readonly:
                    message = "This value is fixed by the module."
                    continue
                current = values[item.name]
                try:
                    choices = (False, True) if item.type == "bool" else item.choices
                    if choices:
                        index = choices.index(current) if current in choices else -1
                        values[item.name] = choices[(index + (-1 if ch == curses.KEY_LEFT else 1)) % len(choices)]
                    else:
                        text = prompt(screen, f"{item.name} (blank keeps current): ")
                        if text:
                            values[item.name] = item.parse(text)
                    message = "Unsaved changes. s saves; a saves and applies."
                except (ValueError, TypeError) as exc:
                    message = str(exc)
            elif ch in (ord("s"), ord("a")) and module is not None:
                applying = ch == ord("a")
                outcome = None

                # What an Apply that failed after saving left behind, read back like a success.
                failed: list[tuple[dict[str, Any], Outcome, HandlerInventory | None]] = []

                def operation(report: Callable[[str], None], cancelled: threading.Event,
                              module: handler_catalog.Module = module, row: HandlerRow = row,
                              values: dict[str, Any] = values, revision: str = revision, applying: bool = applying,
                              failed: list[tuple[dict[str, Any], Outcome, HandlerInventory | None]] = failed,
                              ) -> tuple[str, config_file.ConfigDocument, Outcome | None, HandlerInventory | None]:
                    def readback(data: dict[str, Any]) -> tuple[Outcome, HandlerInventory | None]:
                        report("checking what is loaded")
                        try:
                            inventory = observe() if observe is not None else collect_handlers(
                                str(context.bpf_pin_dir), data, HandlerCache(), context=context)
                            return observe_module(context, module, row, data, inventory), inventory
                        except Exception as exc:  # Only the readback is unknown.
                            return Outcome(replace(row, state="unknown", program_id=None, detail=""),
                                           f"the handler list could not be read: {exc}"), None
                    try:
                        with handler_catalog.progress_to(report, cancelled):
                            text = handler_catalog.configure(context, module, values, apply=applying,
                                                             expected_revision=revision)
                    except handler_catalog.ActivationError:
                        # The configuration is saved and the kernel may hold part of
                        # the change: the state from before is no longer the observed one.
                        if not cancelled.is_set():
                            try:
                                data = config_file.read_snapshot(context.config).data
                                failed.append((data, *readback(data)))
                            except Exception:
                                pass  # The failure itself is what must be reported.
                        raise
                    # Pair the next edit's values with the version actually read,
                    # including a concurrent change made after our successful save.
                    saved = config_file.read_snapshot(context.config)
                    # After Ctrl-C nobody is left to read the form: do not keep them for the list.
                    if not applying or cancelled.is_set():
                        return text, saved, None, None
                    return (text, saved, *readback(saved.data))
                try:
                    result, document, outcome, seen_in = _animated(
                        screen, ("Applying " if applying else "Saving ") + module.name, operation,
                        lambda status: draw_form(screen, row, fields, values, cursor, working=status),
                        said=lambda ended: str(ended[0]))
                    revision = document.revision
                    values = handler_catalog.settings(module, document.data)
                    fields = tuple(replace(item, choices=tuple(sorted(document.data.get("subjects", {}))))
                                   if item.name == "subject" else item for item in fields)
                    message = result
                    # Saving a draft does not resolve a failed activation.
                    if outcome is not None:
                        operation_error = ""
                        row = outcome.row
                        applied, listed = document.data, seen_in or unread()
                        settled_at = busy.clock() + SETTLE_SECONDS
                except (OSError, RuntimeError, ValueError) as exc:
                    if isinstance(exc, handler_catalog.ActivationError):
                        revision = exc.revision
                        if failed:
                            # Only the header changes: it must not go on showing the state from before.
                            applied, after, seen_in = failed[0]
                            row, listed = after.row, seen_in or unread()
                    message = str(exc)
                    result = message
                    operation_error = message
                    error_scroll = 0
                # Reload only diagnostics, retaining the user's unsaved form.
                fresh = next((item for item in handler_catalog.discover(context) if item.path == module.path), None)
                if fresh is not None:
                    module = fresh
                    row = replace(row, module=fresh)
                    if outcome is not None:
                        outcome = replace(outcome, row=row)
    finally:
        if hasattr(screen, "clearok"):
            screen.clearok(True)
        screen.timeout(POLL_DELAY_MS)
