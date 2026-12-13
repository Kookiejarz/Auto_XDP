"""One slow operation beside the screen: a thread works, the UI thread animates."""
from __future__ import annotations

import contextvars
import os
import threading
import time
from contextlib import contextmanager
from typing import Any, Callable, Iterator, TypeVar

from auto_xdp.tui.widgets import flush_input

T = TypeVar("T")

FRAME_SECONDS = 0.1
# Whatever still reaches the terminal behind curses (a child that opens the
# terminal itself, the kernel console) is removed by rewriting the screen in
# place, without the flash of clearing it. Every five seconds: a whole screen
# each second is more than a 9600-baud console carries beside the frames.
REPAINT_FRAMES = 50
clock = time.monotonic


class Interrupted(KeyboardInterrupt):
    """Ctrl-C during an operation, raised once the operation has ended.

    How it ended is not lost with the screen: `result` holds what it returned,
    or what it raised is the cause. `ending` is that in a line, for whoever
    prints after curses; the caller that knows the operation writes it.
    """

    def __init__(self, result: list[Any]) -> None:
        super().__init__()
        self.result = result
        self.ending = ""


@contextmanager
def _terminal_stderr_discarded() -> Iterator[None]:
    """Keep standard error off the screen while it is drawn frame by frame.

    libbpf, called in this process, reports on standard error, and so does a
    child that inherits it. On the terminal that text lands at the cursor and
    the frames after it are drawn a line off. Errors travel as exceptions, so
    nothing that is shown is lost. A standard error that was sent elsewhere
    (a file, a pipe) is left as it is.
    """
    saved = None
    try:
        if os.isatty(2):
            saved = os.dup(2)
            null = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(null, 2)
            finally:
                os.close(null)
    except OSError:
        pass  # No spare descriptor: draw over whatever is written, as before.
    try:
        yield
    finally:
        if saved is not None:
            try:
                os.dup2(saved, 2)
            finally:
                os.close(saved)


def run_busy(screen: Any, operation: Callable[[Callable[[str], None]], T],
             draw: Callable[[int, float, str, bool], None], cancelled: threading.Event | None = None) -> T:
    """Return operation(report), or raise what it raised, having run it off this thread.

    Only this thread draws: draw(frame, elapsed, phase, everything) paints the
    whole screen when everything is set (the first frame, and after a resize)
    and otherwise only what moves. The keyboard is not read meanwhile, so no
    key can leave the page while a change is half made; what was typed is
    discarded at the end. Ctrl-C sets `cancelled`, for an operation that can
    still stop before it changes anything, and is honoured when the operation
    has ended, as Interrupted.
    """
    phase = [""]
    result: list[T] = []
    failure: list[BaseException] = []
    done = threading.Event()

    def work() -> None:
        try:
            result.append(operation(lambda text: phase.__setitem__(0, text)))
        except BaseException as exc:  # raised again, as it is, on the UI thread
            failure.append(exc)
        finally:
            done.set()

    # A new thread starts with empty context variables; the operation must see
    # the caller's (lock and build policy), as it did when it ran here.
    thread = threading.Thread(target=contextvars.copy_context().run, args=(work,), name="auto-xdp-tui-operation")
    started = clock()
    size = screen.getmaxyx()
    draw(0, 0.0, "", True)
    interrupted: KeyboardInterrupt | None = None
    frame = 0
    with _terminal_stderr_discarded():
        thread.start()
        try:
            while True:
                try:
                    if done.wait(FRAME_SECONDS):
                        break
                    frame += 1
                    # curses adopts a resize while refreshing, so the previous frame saw it.
                    everything = screen.getmaxyx() != size
                    if everything:
                        size = screen.getmaxyx()
                    elif frame % REPAINT_FRAMES == 0 and hasattr(screen, "redrawwin"):
                        screen.redrawwin()
                    draw(frame, clock() - started, "leaving when this ends (Ctrl-C)" if interrupted else phase[0], everything)
                except KeyboardInterrupt as exc:
                    interrupted = exc
                    if cancelled is not None:
                        cancelled.set()
        finally:
            # Whatever happened to the display, a change that has begun is seen through.
            while thread.is_alive():
                try:
                    thread.join()
                except KeyboardInterrupt as exc:
                    interrupted = exc
                    if cancelled is not None:
                        cancelled.set()
            flush_input()
    if interrupted is not None:
        raise Interrupted(result) from (failure[0] if failure else None)
    if failure:
        raise failure[0]
    return result[0]
