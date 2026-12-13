from __future__ import annotations

import functools
import os
import re
import socket
import sys
import threading
import traceback
from pathlib import PurePath

import pytest

from auto_xdp import syncer
from auto_xdp.discovery import links, listeners

# Where the machine that runs the tests keeps its own Auto XDP installation.
# /var/run is /run, and macOS keeps /etc and /var under /private.
_INSTALLATION = (
    "/etc/auto_xdp", "/usr/local/lib/auto_xdp", "/usr/local/bin/axdp",
    "/run/auto_xdp", "/var/run/auto_xdp", "/sys/fs/bpf/xdp_fw",
    "/private/etc/auto_xdp", "/private/var/run/auto_xdp",
)
# Audit events that name paths, and which of their arguments are paths.
_PATH_ARGUMENTS = {
    "open": (0,), "os.listdir": (0,), "os.scandir": (0,), "os.mkdir": (0,), "os.rmdir": (0,),
    "os.remove": (0,), "os.truncate": (0,), "os.chmod": (0,), "os.chown": (0,), "os.utime": (0,),
    "os.rename": (0, 1), "os.symlink": (0, 1), "os.link": (0, 1),
    "glob.glob": (0,), "glob.glob/2": (0, 2),
    "shutil.copyfile": (0, 1), "shutil.copytree": (0, 1), "shutil.move": (0, 1), "shutil.rmtree": (0,),
    "socket.bind": (1,), "socket.connect": (1,),
    # Python raises no audit event for these; the wrappers below do.
    "tests.os.stat": (0,), "tests.os.lstat": (0,), "tests.os.access": (0,), "tests.os.readlink": (0,),
}
# Events whose arguments carry text that may hold a path anywhere: a command
# line, its environment, or a buffer handed to C (a pinned BPF map is opened
# through the bpf() system call, with no event of its own).
_TEXT_EVENTS = frozenset({"subprocess.Popen", "ctypes.create_string_buffer", "ctypes.call_function"})
_PATH_IN_TEXT = re.compile(r"(?<![\w.-])/[^\s\"'=:;,\x00]*")


def _is_installation_path(path: str) -> bool:
    if not path.startswith("/"):
        try:
            path = os.path.join(os.getcwd(), path)
        except OSError:
            return False
    # Every installation path has "xdp" in it; this keeps the check cheap.
    if "xdp" not in path:
        return False
    path = "/" + os.path.normpath(path).lstrip("/")
    return any(path == prefix or path.startswith(prefix + "/") for prefix in _INSTALLATION)


def _text_of(value) -> list[str]:
    if isinstance(value, (str, bytes, PurePath)):
        try:
            return [os.fsdecode(value)]
        except (TypeError, UnicodeDecodeError):
            return []
    if isinstance(value, dict):
        return [text for item in value.items() for part in item for text in _text_of(part)]
    if isinstance(value, (list, tuple)):
        return [text for item in value for text in _text_of(item)]
    return []


# The accesses of the running test, and of everything outside a test.
_touched: list[tuple[str, str, traceback.StackSummary | None]] | None = None
_outside: list[tuple[str, str, traceback.StackSummary | None]] = []
_in_hook = threading.local()


def _record_installation_access(event: str, args: tuple) -> None:
    # Never raise here: the code under test might catch the error and carry on.
    if getattr(_in_hook, "active", False):
        return
    positions = _PATH_ARGUMENTS.get(event)
    if positions is None and event not in _TEXT_EVENTS:
        return
    _in_hook.active = True
    try:
        if positions is not None:
            paths = [
                text for i in positions if i < len(args) and isinstance(args[i], (str, bytes, PurePath))
                for text in _text_of(args[i])
            ]
        else:
            paths = [
                match.group() for text in _text_of(args) if "xdp" in text
                for match in _PATH_IN_TEXT.finditer(text)
            ]
        hits = [path for path in paths if _is_installation_path(path)]
        if hits:
            record = _touched if _touched is not None else _outside
            # Where the first access came from; source lines are read only for the report.
            stack = None if record else traceback.StackSummary.extract(traceback.walk_stack(None), lookup_lines=False)
            record.extend((event, path, stack) for path in hits)
    except Exception:  # noqa: BLE001 - a failure here must not change the test
        pass
    finally:
        _in_hook.active = False


def _watch_os_function(name: str) -> None:
    original = getattr(os, name)

    @functools.wraps(original)
    def watched(path, *args, **kwargs):
        # Skip the audit for the many absolute paths that cannot be the installation.
        if not (isinstance(path, str) and path.startswith("/") and "xdp" not in path):
            sys.audit(f"tests.os.{name}", path)
        return original(path, *args, **kwargs)

    # Code that asks whether os.stat takes dir_fd or follow_symlinks must get
    # the same answer for the wrapper.
    for supported in (os.supports_dir_fd, os.supports_fd, os.supports_follow_symlinks, os.supports_effective_ids):
        if original in supported:
            supported.add(watched)
    setattr(os, name, watched)


# An audit hook cannot be removed, so it is added once for the whole session.
sys.addaudithook(_record_installation_access)
# Python raises no audit event for a stat, so asking whether a file of the
# installation exists would go unnoticed. (Python 3.10's pathlib keeps its own
# reference to os.stat; there only os.path and direct calls are seen.)
for _name in ("stat", "lstat", "access", "readlink"):
    _watch_os_function(_name)


def _report(accesses) -> str:
    lines = sorted({f"{event.removeprefix('tests.')} {path}" for event, path, _ in accesses})
    stack = next((stack for _, _, stack in accesses if stack is not None), None)
    if stack is not None:
        # The frames after pytest's own: the test, and what it called.
        frames = list(reversed(stack))
        start = max(
            (i + 1 for i, frame in enumerate(frames)
             if "/_pytest/" in frame.filename or "/pluggy/" in frame.filename),
            default=0,
        )
        frames = [frame for frame in frames[start:] if frame.filename != __file__]
        lines.append("first access from:")
        lines.extend(line.rstrip() for line in traceback.format_list(frames))
    return "\n  ".join(lines)


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "installation_path(*paths): the test may touch these paths of the machine's Auto XDP installation",
    )


@pytest.fixture(autouse=True)
def the_installation_is_left_alone(request):
    """A test must not read or change the machine's own Auto XDP installation.
    Python reports each path before it opens it, so a test that tries fails
    even on a machine without an installation. What a child process does is
    not seen; only the command line, working directory and environment it is
    given are checked."""
    global _touched
    allowed = tuple(path for mark in request.node.iter_markers("installation_path") for path in mark.args)
    _touched = []
    yield
    touched, _touched = _touched, None
    touched = [
        access for access in touched
        if not any(access[1] == path or access[1].startswith(path.rstrip("/") + "/") for path in allowed)
    ]
    if touched:
        pytest.fail("the test touched the Auto XDP installation:\n  " + _report(touched), pytrace=False)


def pytest_sessionfinish(session, exitstatus):
    """Accesses outside any test (an import, a fixture of wider scope, a thread
    left running) fail the session too."""
    if _outside:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter):
    if _outside:
        terminalreporter.section("Auto XDP installation", red=True)
        terminalreporter.write_line(
            "outside any test, the Auto XDP installation was touched:\n  " + _report(_outside), red=True
        )


@pytest.fixture(autouse=True)
def interfaces_come_from_the_socket_module(monkeypatch):
    """Tests describe the host's interfaces by patching socket.if_nametoindex
    and socket.if_nameindex. The backend resolves names over rtnetlink, which
    those patches do not reach; routed through the socket module here, a test
    that fakes an interface never reads the machine's real ones instead."""
    monkeypatch.setattr(links, "link_index", lambda name: socket.if_nametoindex(name))


@pytest.fixture(autouse=True)
def no_container_listing_is_left_reused(monkeypatch):
    """Discovery remembers whether it reused a container listing, and the
    daemon's loop schedules another round on it. A test that discovers twice
    must not hand that to the next test's loop."""
    monkeypatch.setattr(listeners, "_CONTAINER_LISTING_REUSED", False)


@pytest.fixture(autouse=True)
def the_daemon_loop_reads_no_real_socket_tables(monkeypatch):
    """The loop reads the socket tables every second for listeners that came
    without an event. A test that runs it on its own clock describes those
    tables itself, and must not reconcile because the machine running it
    opened or closed a socket."""
    monkeypatch.setattr(syncer, "listening_sockets", lambda **_: frozenset())
