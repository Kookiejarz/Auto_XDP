"""Find the SSH session an administrative command is running in.

``axdp enable`` must not cut off the SSH session it was typed into, and the
inherited environment is not enough to tell: sudo's ``env_reset`` and ``su -``
drop ``SSH_CONNECTION``. The login shell that sshd started is still an
ancestor of the command, though, and so is a tmux server that was first
started from an SSH session, so the variable is read from the ancestors'
``/proc/<pid>/environ``.

A terminal multiplexer started somewhere else (local console, boot service)
and attached over SSH later leaves no trace in the ancestry at all. For a
command on a pseudo-terminal that cannot be traced to a console login, every
SSH session on the host is therefore treated as the one to protect.

Only ``SSH_CONNECTION`` is ever extracted; no other variable is kept or shown.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

_VARIABLE = b"SSH_CONNECTION="
# Deep enough for login shell -> sudo -> su -> multiplexer -> shell chains.
_MAX_ANCESTORS = 64


@dataclass(frozen=True)
class SshSession:
    """``kind`` is "none", "listener" or "unknown".

    ``listeners`` holds the local (address, port) pairs the sessions arrived
    at. The address matters: a grant applies per ingress zone, and the zone
    follows from the local address.
    """

    kind: str
    listeners: tuple[tuple[str, int], ...] = ()
    detail: str = ""


def server_listener(value: str) -> tuple[str, int] | None:
    """Return the local (address, port) of an SSH_CONNECTION value, None if malformed."""
    fields = value.split()
    if len(fields) != 4:
        return None
    port = fields[3]
    if not (port.isascii() and port.isdigit() and len(port) <= 5):
        return None
    if not 1 <= int(port) <= 65535:
        return None
    try:
        address = ipaddress.ip_address(fields[2].split("%", 1)[0])
    except ValueError:
        return None
    return str(getattr(address, "ipv4_mapped", None) or address), int(port)


def _environ_value(path: Path) -> str:
    """Return SSH_CONNECTION from a /proc/<pid>/environ file, "" when unset."""
    for entry in path.read_bytes().split(b"\0"):
        if entry.startswith(_VARIABLE):
            return entry[len(_VARIABLE):].decode("ascii", "replace").strip()
    return ""


def _parent_and_tty(proc_root: Path, pid: int) -> tuple[int, int] | None:
    try:
        raw = (proc_root / str(pid) / "stat").read_bytes()
    except OSError:
        return None
    # The command name may itself contain spaces, parentheses and bytes that
    # are not valid text.
    fields = raw.rpartition(b")")[2].split()
    try:
        return int(fields[1]), int(fields[4])
    except (IndexError, ValueError):
        return None


def _is_pseudo_terminal(tty_nr: int) -> bool:
    major = (tty_nr >> 8) & 0xFFF
    return major == 3 or 136 <= major <= 143


def _host_session_listeners(proc_root: Path) -> tuple[tuple[str, int], ...]:
    listeners: set[tuple[str, int]] = set()
    try:
        entries = [entry for entry in proc_root.iterdir() if entry.name.isdigit()]
    except OSError:
        return ()
    for entry in entries:
        try:
            listener = server_listener(_environ_value(entry / "environ"))
        except OSError:
            continue
        if listener is not None:
            listeners.add(listener)
    return tuple(sorted(listeners))


def _from_value(value: str, source: str) -> SshSession:
    listener = server_listener(value)
    if listener is None:
        return SshSession(
            "unknown",
            detail=f"SSH_CONNECTION of {source} is malformed; cannot identify the SSH listener.",
        )
    return SshSession("listener", (listener,))


def find_ssh_session(environ: Mapping[str, str], proc_root: Path, pid: int) -> SshSession:
    inherited = environ.get("SSH_CONNECTION", "").strip()
    if inherited:
        return _from_value(inherited, "this shell")

    console = pseudo_terminal = False
    unreadable: list[int] = []
    seen: set[int] = set()
    current = pid
    while current > 0 and current not in seen and len(seen) < _MAX_ANCESTORS:
        seen.add(current)
        stat = _parent_and_tty(proc_root, current)
        if stat is None:
            if current == pid:
                # No /proc, or one that does not describe this process: nothing
                # was inspected, which is not the same as finding no session.
                return SshSession(
                    "unknown",
                    detail=f"Cannot inspect process {pid} under {proc_root}; "
                    "an SSH session cannot be ruled out.",
                )
            break
        parent, tty_nr = stat
        if tty_nr:
            if _is_pseudo_terminal(tty_nr):
                pseudo_terminal = True
            else:
                console = True
        try:
            value = _environ_value(proc_root / str(current) / "environ")
        except PermissionError:
            unreadable.append(current)
            value = ""
        except OSError:
            # The process exited meanwhile; its parent is already known.
            value = ""
        if value:
            return _from_value(value, f"ancestor process {current}")
        current = parent

    if unreadable:
        pids = ", ".join(str(item) for item in unreadable)
        return SshSession(
            "unknown",
            detail=f"Cannot read the environment of ancestor process {pids}; "
            "an SSH session cannot be ruled out.",
        )
    # A console login (also behind sudo's own pseudo-terminal) is not SSH, and
    # without any terminal (cron, a service) there is no session to protect.
    if console or not pseudo_terminal:
        return SshSession("none")
    listeners = _host_session_listeners(proc_root)
    if not listeners:
        return SshSession("none")
    return SshSession(
        "listener",
        listeners,
        detail="This terminal cannot be traced to a login (tmux, screen or similar); "
        "checking every SSH session on this host: "
        + ", ".join(f"tcp/{port} at {address}" for address, port in listeners) + ".",
    )
