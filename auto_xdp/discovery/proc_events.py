"""Linux Netlink Process Connector — event-driven sync trigger."""
from __future__ import annotations

import logging
import os
import select
import socket
import struct
from collections.abc import Callable, Iterable, Iterator

log = logging.getLogger(__name__)

_NETLINK_CONNECTOR = 11
_CN_IDX_PROC = 1
_NLMSG_HDRLEN = 16
_CN_MSG_HDRLEN = 20
_NLMSG_MIN_TYPE = 0x10
_PROC_CN_MCAST_LISTEN = 1
_PROC_EVENT_FORK = 0x00000001
_PROC_EVENT_EXEC = 0x00000002
_PROC_EVENT_EXIT = 0x80000000
# struct proc_event: what, cpu and timestamp_ns precede the per-event IDs.
_PROC_EVENT_HDRLEN = 16
# Fork: parent pid, parent tgid, child pid, child tgid. Exec and exit: pid, tgid.
_EVENT_IDS = {_PROC_EVENT_FORK: 4, _PROC_EVENT_EXEC: 2, _PROC_EVENT_EXIT: 2}
_PF_KTHREAD = 0x00200000
# Not named by the socket module; this is its number on x86 and arm.
_SO_RCVBUFFORCE = 33
# The default buffer (net.core.rmem_default, 212992 bytes) holds 221 events:
# 70 short-lived processes starting while the daemon is not reading overflow
# it, and an overflow costs the lost events, five seconds without a
# connector and two reconciles. Measured on a 2-CPU host, a burst of
# processes queued up to 1 MiB of events behind a reconcile that kept the
# interpreter for a second. The kernel doubles the request; the resulting
# 8 MiB hold about 8,700 events, one second of the highest rate that host
# produced with nobody reading at all. Only queued events take memory.
_RECEIVE_BUFFER_BYTES = 4 << 20

_PROC_ROOT = "/proc"

_OWN, _KERNEL, _KERNEL_HELPER = range(3)


def _make_subscribe_msg(pid: int) -> bytes:
    op = struct.pack("I", _PROC_CN_MCAST_LISTEN)
    cn = struct.pack("IIIIHH", _CN_IDX_PROC, 1, 0, 0, len(op), 0) + op
    hdr = struct.pack("IHHII", _NLMSG_HDRLEN + len(cn), _NLMSG_MIN_TYPE, 0, 0, pid)
    return hdr + cn


def _kernel_threads() -> Iterator[int]:
    """PIDs of the kernel's own threads, read from /proc."""
    try:
        entries = os.scandir("/proc")
    except OSError:
        return
    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                with open(f"/proc/{entry.name}/stat", "rb") as stat:
                    # The command may contain spaces and parentheses; the
                    # flags are the seventh field after its closing one.
                    flags = int(stat.read().rsplit(b")", 1)[1].split()[6])
            except (OSError, IndexError, ValueError):
                continue
            if flags & _PF_KTHREAD:
                yield int(entry.name)


def _leader_has_exited(process: int) -> bool:
    """Whether a thread group's leader has exited, or the group is gone.

    A leader that exits before the other threads stays a zombie until the
    last of them is gone. Only the leader's own stat file is read: the
    process's /proc/PID/stat would also add up the counters of every thread.
    Whatever cannot be read counts as exited.
    """
    try:
        fd = os.open(f"{_PROC_ROOT}/{process}/task/{process}/stat", os.O_RDONLY | os.O_CLOEXEC)
        try:
            stat = os.read(fd, 1024)
        finally:
            os.close(fd)
        # The command may contain spaces and parentheses; the state follows its closing one.
        state = stat.rsplit(b")", 1)[1].split(None, 1)[0]
    except (OSError, IndexError):
        return True
    return state in (b"Z", b"X")


class ProcessOrigins:
    """Tells the processes that cannot be a service starting or stopping.

    Two kinds qualify. The first is whatever this process starts, with all
    of its descendants: nft, bpftool, a container runtime's CLI. The second
    is a program the kernel runs for itself, such as modprobe after a lookup
    of a module or interface that does not exist. A reconcile causes both,
    so waking for them makes every reconcile schedule the next one.

    Fork events name the parent, which keeps this exact instead of a guess
    by timing: a process is followed from its fork until its last thread
    exits, so its PID is forgotten before the kernel can hand it out again,
    and a service that starts in the same instant is still seen.

    Any other process wakes the daemon when it execs or exits, but not
    every time one of its threads ends. Thread pools (.NET, Java, Python
    workers in containers) end threads all the time, while the process's
    sockets stay open as long as any thread holds its file table, which the
    threads of pthread_create, the Go runtime and io_uring all share. The
    kernel reports a task's exit only after the task has let go of its files
    and, if it leads the process, become a zombie. So the leader's exit
    always wakes the daemon, and a thread that exits after it (the other
    threads of an exit_group(), or all of them after pthread_exit() in main)
    finds the leader a zombie or gone and wakes it too. A listener held only
    in a thread's private file table (clone without CLONE_FILES, or
    unshare(CLONE_FILES)) is left to the socket-state events and the
    periodic reconcile, like one that a running process closes.
    """

    def __init__(
        self,
        own_pid: int,
        kernel_threads: Iterable[int] = (),
        *,
        leader_has_exited: Callable[[int], bool] = _leader_has_exited,
    ) -> None:
        self._own_pid = own_pid
        self._origin: dict[int, int] = dict.fromkeys(kernel_threads, _KERNEL)
        # Live threads per followed process: the leader may exit first.
        self._threads: dict[int, int] = dict.fromkeys(self._origin, 1)
        self._leader_has_exited = leader_has_exited

    def observe(self, what: int, ids: tuple[int, ...], *, woken: bool = False) -> bool:
        """Record one event; True when it may mean a listener came or went.

        *woken* says the caller wakes the daemon anyway: nothing is then
        looked up only to answer.
        """
        if what == _PROC_EVENT_FORK:
            _, parent, child_pid, child = ids
            if child_pid != child:
                if child in self._threads:
                    self._threads[child] += 1
                return False
            origin = _OWN if parent == self._own_pid else self._origin.get(parent)
            # What a kernel helper starts after its exec is an ordinary process.
            if origin in (_OWN, _KERNEL):
                self._origin[child] = origin
                self._threads[child] = 1
            else:
                self._forget(child)
            return False
        process = ids[1]
        if process == self._own_pid:
            return False
        origin = self._origin.get(process)
        if origin is None:
            if what == _PROC_EVENT_EXIT and ids[0] != process:
                return not woken and self._leader_has_exited(process)
            return True
        if what == _PROC_EVENT_EXEC:
            if origin == _KERNEL:
                self._origin[process] = _KERNEL_HELPER
        else:
            self._threads[process] -= 1
            if self._threads[process] <= 0:
                self._forget(process)
        return False

    def _forget(self, process: int) -> None:
        self._origin.pop(process, None)
        self._threads.pop(process, None)


class ProcConnector:
    """The kernel's process events, reduced to those worth a reconcile."""

    def __init__(self, sock: socket.socket, processes: ProcessOrigins) -> None:
        self._sock = sock
        self._processes = processes

    def fileno(self) -> int:
        return self._sock.fileno()

    def close(self) -> None:
        self._sock.close()

    def feed(self, data: bytes, woken: bool = False) -> bool:
        """Account for every event in one datagram; True if any calls for a sync.

        *woken* is True when an earlier datagram of the same read already does.
        """
        wake = woken
        offset = 0
        while offset + _NLMSG_HDRLEN <= len(data):
            nl_len = struct.unpack_from("I", data, offset)[0]
            if nl_len < _NLMSG_HDRLEN:
                break
            end = min(offset + nl_len, len(data))
            cn_off = offset + _NLMSG_HDRLEN
            event = cn_off + _CN_MSG_HDRLEN
            if event + 4 <= end and struct.unpack_from("I", data, cn_off)[0] == _CN_IDX_PROC:
                what = struct.unpack_from("I", data, event)[0]
                count = _EVENT_IDS.get(what)
                if count is not None:
                    ids_off = event + _PROC_EVENT_HDRLEN
                    if ids_off + 4 * count <= end:
                        ids = struct.unpack_from(f"={count}i", data, ids_off)
                        if self._processes.observe(what, ids, woken=wake):
                            wake = True
                    elif what != _PROC_EVENT_FORK:
                        # Without its IDs the process cannot be told apart.
                        wake = True
            offset += (nl_len + 3) & ~3
        return wake

    def drain(self) -> bool:
        """Read a bounded batch so a proc storm cannot starve other event sources.

        A receive error (ENOBUFS when events were lost) is the caller's to
        handle by reopening: the origins recorded here are then incomplete.
        """
        wake = False
        for _ in range(8):
            try:
                rdy, _, _ = select.select([self._sock], [], [], 0)
                if not rdy:
                    break
                data = self._sock.recv(4096)
            except BlockingIOError:
                break
            wake = self.feed(data, wake)
        return wake


def _enlarge_receive_buffer(sock: socket.socket) -> None:
    """Make room for the events of a burst; the default size if that fails."""
    # The forced size is not capped by net.core.rmem_max but needs
    # CAP_NET_ADMIN; the plain request needs nothing and is capped.
    for option in (_SO_RCVBUFFORCE, socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, option, _RECEIVE_BUFFER_BYTES)
        except OSError:
            continue
        return


def open_proc_connector() -> ProcConnector | None:
    sock = None
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, _NETLINK_CONNECTOR)
        _enlarge_receive_buffer(sock)
        sock.bind((os.getpid(), _CN_IDX_PROC))
        sock.send(_make_subscribe_msg(os.getpid()))
        sock.setblocking(False)
        # Listed only after subscribing: a kernel thread created in between
        # is then in the listing, in the queued events, or both.
        connector = ProcConnector(sock, ProcessOrigins(os.getpid(), _kernel_threads()))
        log.info("Netlink proc connector active -> event-driven mode.")
        return connector
    except OSError as exc:
        if sock is not None:
            sock.close()
        log.warning(
            "Netlink unavailable (%s); using relay and periodic reconciliation.",
            exc,
        )
        return None
