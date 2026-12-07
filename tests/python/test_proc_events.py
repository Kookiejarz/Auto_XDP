"""Process events that must, and must not, wake the daemon for a reconcile."""
from __future__ import annotations

import os
import platform
import select
import socket
import subprocess
import sys
import time

import pytest

from auto_xdp.discovery import notifications as events, proc_events
from auto_xdp.discovery.proc_events import ProcConnector, ProcessOrigins
from test_xdp_port_sync import make_proc_event_message


FORK, EXEC, EXIT = proc_events._PROC_EVENT_FORK, proc_events._PROC_EVENT_EXEC, proc_events._PROC_EVENT_EXIT
DAEMON, SYSTEMD, KTHREADD, KWORKER = 1000, 1, 2, 50


def fork(parent: int, child: int, *, thread: int | None = None, parent_thread: int | None = None) -> bytes:
    """A new process, or with *thread* a new thread of process *child*."""
    return make_proc_event_message(FORK, parent_thread or parent, parent, thread or child, child)


def exec_(process: int) -> bytes:
    return make_proc_event_message(EXEC, process, process)


def exit_(process: int, *, thread: int | None = None) -> bytes:
    return make_proc_event_message(EXIT, thread or process, process, 0, 17, SYSTEMD, SYSTEMD)


class Proc:
    """What /proc shows: the leaders of the processes in *exited* have exited."""

    def __init__(self, exited=()) -> None:
        self.exited = set(exited)
        self.asked: list[int] = []

    def __call__(self, process: int) -> bool:
        self.asked.append(process)
        return process in self.exited


def connector(kernel_threads=(KTHREADD, KWORKER), *, proc: Proc | None = None) -> ProcConnector:
    return ProcConnector(None, ProcessOrigins(DAEMON, kernel_threads, leader_has_exited=proc or Proc()))


def wakes(conn: ProcConnector, *datagrams: bytes) -> list[bool]:
    return [conn.feed(datagram) for datagram in datagrams]


def test_a_service_starting_or_stopping_wakes_the_daemon():
    conn = connector()
    assert wakes(conn, fork(SYSTEMD, 300), exec_(300), exit_(300)) == [False, True, True]


def test_the_daemons_own_helper_never_wakes_it():
    conn = connector()
    # subprocess.run(["podman", "ps", "-q"]), forked by the notification thread or any other.
    assert wakes(conn, fork(DAEMON, 300, parent_thread=1003), exec_(300), exit_(300)) == [False] * 3


def test_everything_a_helper_starts_is_followed_past_the_helpers_exit():
    conn = connector()
    assert wakes(
        conn,
        fork(DAEMON, 300), exec_(300),
        fork(300, 301), exit_(300),           # the helper leaves its child behind
        exec_(301), fork(301, 302), exec_(302), exit_(302), exit_(301),
    ) == [False] * 9


def test_a_service_is_seen_while_a_helper_runs():
    conn = connector()
    assert wakes(
        conn,
        fork(DAEMON, 300), fork(SYSTEMD, 400), exec_(300), exec_(400), exit_(300), exit_(400),
    ) == [False, False, False, True, False, True]


def test_a_helper_is_forgotten_only_when_its_last_thread_exits():
    conn = connector()
    assert wakes(
        conn,
        fork(DAEMON, 300), exec_(300),
        fork(DAEMON, 300, thread=305), fork(DAEMON, 300, thread=306),
        exit_(300),                            # the leader goes first
        exit_(300, thread=305), exit_(300, thread=306),
    ) == [False] * 7
    # The PID is free again: whoever gets it next is a stranger.
    assert wakes(conn, fork(SYSTEMD, 300), exec_(300), exit_(300)) == [False, True, True]


def test_a_helper_that_execs_from_another_thread_is_followed_to_its_end():
    conn = connector()
    assert wakes(
        conn,
        fork(DAEMON, 300), fork(DAEMON, 300, thread=305), fork(DAEMON, 300, thread=306),
        # Thread 306 execs: the kernel ends the others and 306 goes on as 300.
        exit_(300), exit_(300, thread=305), exec_(300),
        fork(300, 301), exit_(300), exec_(301), exit_(301),
    ) == [False] * 10


def test_nothing_is_kept_of_a_process_that_has_exited():
    conn = connector()
    origins = conn._processes
    at_start = dict(origins._origin)
    wakes(
        conn,
        # A helper with a thread and a child that outlives it.
        fork(DAEMON, 300), exec_(300), fork(DAEMON, 300, thread=305), fork(300, 301),
        exit_(300, thread=305), exit_(300), exec_(301), exit_(301),
        # A program the kernel ran, and a kernel thread that came and went.
        fork(KWORKER, 900), exec_(900), exit_(900),
        fork(KTHREADD, 60), exit_(60),
    )
    # The daemon runs for months: an entry left per helper would never go away.
    assert origins._origin == at_start
    assert origins._threads == dict.fromkeys(at_start, 1)


def test_a_reused_pid_does_not_inherit_the_helpers_origin():
    conn = connector()
    assert wakes(conn, fork(DAEMON, 300), exit_(300)) == [False, False]
    assert wakes(conn, fork(SYSTEMD, 300), exec_(300)) == [False, True]
    # Even if the helper's exit was never delivered, a fork by a stranger resets it.
    assert wakes(conn, fork(DAEMON, 310), fork(SYSTEMD, 310), exec_(310)) == [False, False, True]


def test_the_daemons_own_threads_do_not_wake_it():
    conn = connector()
    assert wakes(
        conn,
        fork(SYSTEMD, DAEMON, thread=1005),    # a thread's parent is the process's parent
        exit_(DAEMON, thread=1005),
    ) == [False, False]


def test_a_program_the_kernel_runs_for_itself_does_not_wake_the_daemon():
    conn = connector()
    # request_module(): a kworker forks, and the child execs modprobe.
    assert wakes(conn, fork(KWORKER, 900), exec_(900), exit_(900)) == [False] * 3
    # A helper that could not exec still exits as a kernel task.
    assert wakes(conn, fork(KWORKER, 901), exit_(901)) == [False, False]


def test_kernel_threads_created_later_are_recognised():
    conn = connector(kernel_threads=(KTHREADD,))
    assert wakes(conn, fork(KTHREADD, 60), fork(60, 900), exec_(900), exit_(900), exit_(60)) == [False] * 5
    # The worker is gone; its PID now belongs to an ordinary process.
    assert wakes(conn, fork(SYSTEMD, 60), fork(60, 910), exec_(910)) == [False, False, True]


def test_what_a_kernel_helper_starts_is_an_ordinary_process():
    conn = connector()
    assert wakes(conn, fork(KWORKER, 900), exec_(900), fork(900, 901), exec_(901), exit_(901)) == [
        False, False, False, True, True]


def test_a_thread_ending_in_a_running_process_does_not_wake_the_daemon():
    proc = Proc()
    conn = connector(proc=proc)
    # A .NET, Java or Python thread pool lets idle workers go every few seconds.
    assert wakes(
        conn,
        fork(SYSTEMD, 400), exec_(400),
        fork(SYSTEMD, 400, thread=405), fork(SYSTEMD, 400, thread=406),
        exit_(400, thread=405), exit_(400, thread=406),
    ) == [False, True, False, False, False, False]
    assert proc.asked == [400, 400]
    # The process ending still does, without asking /proc.
    assert wakes(conn, exit_(400)) == [True]
    assert proc.asked == [400, 400]


def test_the_last_thread_of_a_process_whose_leader_left_first_wakes_the_daemon():
    proc = Proc()
    conn = connector(proc=proc)
    assert wakes(conn, fork(SYSTEMD, 400), exec_(400), fork(SYSTEMD, 400, thread=405)) == [False, True, False]
    # pthread_exit() in main, or exit_group() with 405 still on its way out:
    # the leader is a zombie, and the process's sockets close with 405.
    proc.exited.add(400)
    assert wakes(conn, exit_(400), exit_(400, thread=405)) == [True, True]


def test_threads_of_the_daemon_and_of_followed_processes_never_ask_proc():
    proc = Proc(exited={DAEMON, 300, 900})
    conn = connector(proc=proc)
    assert wakes(
        conn,
        fork(SYSTEMD, DAEMON, thread=1005), exit_(DAEMON, thread=1005),
        fork(DAEMON, 300), exec_(300), fork(DAEMON, 300, thread=305), exit_(300, thread=305), exit_(300),
        fork(KWORKER, 900), fork(KWORKER, 900, thread=905), exit_(900, thread=905), exit_(900),
    ) == [False] * 11
    assert proc.asked == []


def test_a_thread_exit_after_a_wake_in_the_same_read_is_not_looked_up():
    proc = Proc()
    conn = connector(proc=proc)
    assert conn.feed(exec_(410) + exit_(400, thread=405)) is True
    assert conn.feed(exit_(400, thread=406), woken=True) is True
    assert proc.asked == []
    # Before the wake it must be: the answer depends on it.
    assert conn.feed(exit_(400, thread=407) + exec_(420)) is True
    assert proc.asked == [400]


def test_a_drain_looks_up_thread_exits_only_until_something_wakes_the_daemon():
    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    reader.setblocking(False)
    proc = Proc()
    conn = ProcConnector(reader, ProcessOrigins(DAEMON, (KTHREADD, KWORKER), leader_has_exited=proc))
    try:
        for datagram in (exit_(400, thread=405), exec_(410), exit_(400, thread=406), exit_(500, thread=505)):
            writer.send(datagram)
        assert conn.drain() is True
        assert proc.asked == [400]
        writer.send(exit_(400, thread=407))
        assert conn.drain() is False
        assert proc.asked == [400, 400]
    finally:
        reader.close()
        writer.close()


def test_every_event_of_a_datagram_is_accounted_for():
    conn = connector()
    # The stranger's exec already decides the answer; the fork after it must still be recorded.
    assert conn.feed(exec_(400) + fork(DAEMON, 300))
    assert wakes(conn, exec_(300), exit_(300)) == [False, False]
    assert conn.feed(exec_(300) + exit_(400)) is True
    assert conn.feed(fork(DAEMON, 320) + exec_(320) + exit_(320)) is False


def test_events_without_their_ids_wake_and_other_messages_do_not():
    conn = connector()
    bare_exec = make_proc_event_message(EXEC)
    assert conn.feed(bare_exec) is True
    assert conn.feed(make_proc_event_message(EXIT, 300)) is True
    assert conn.feed(make_proc_event_message(FORK, DAEMON, DAEMON)) is False
    assert conn.feed(make_proc_event_message(0x200, 300, 300)) is False     # PROC_EVENT_COMM
    other_connector = bytearray(exec_(400))
    other_connector[proc_events._NLMSG_HDRLEN] = 9                          # not CN_IDX_PROC
    assert conn.feed(bytes(other_connector)) is False
    assert conn.feed(exec_(400)[:-9]) is True                               # cut off inside the IDs
    assert conn.feed(b"\x05\x00\x00\x00" + bytes(40)) is False              # impossible length


def test_kernel_threads_are_read_from_proc(monkeypatch, tmp_path):
    stats = {
        "2": "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0",
        "50": "50 (kworker/u8:3-events_unbound) I 2 0 0 0 -1 69238880 0 0",
        "77": "77 (odd) name (x) S 2 0 0 0 -1 2097216 0 0",
        "1": "1 (systemd) S 0 1 1 0 -1 4194560 0 0",
        "300": "300 (python3) S 1 300 300 0 -1 4194304 0 0",
        "301": "garbage",
    }
    for pid, text in stats.items():
        (tmp_path / pid).mkdir()
        (tmp_path / pid / "stat").write_text(text)
    (tmp_path / "302").mkdir()                                              # exited meanwhile
    (tmp_path / "self").mkdir()
    scandir = os.scandir
    monkeypatch.setattr(proc_events.os, "scandir", lambda path: scandir(tmp_path))
    monkeypatch.setattr(proc_events, "open",
                        lambda path, mode: open(str(tmp_path) + path.removeprefix("/proc"), mode), raising=False)
    assert sorted(proc_events._kernel_threads()) == [2, 50, 77]


def test_a_host_without_proc_has_no_kernel_threads(monkeypatch):
    def missing(path):
        raise FileNotFoundError(path)

    monkeypatch.setattr(proc_events.os, "scandir", missing)
    assert list(proc_events._kernel_threads()) == []


def test_proc_tells_a_running_leader_from_one_that_exited(monkeypatch, tmp_path):
    stats = {
        "400": "400 (dotnet) S 1 400 400 0 -1 4194560 0 0",
        "401": "401 (odd) name (x) R 1 401 401 0 -1 4194560 0 0",
        "402": "402 (python3) D 1 402 402 0 -1 4194560 0 0",
        "403": "403 (python3) Z 1 403 403 0 -1 4227076 0 0",
        "404": "404 (python3) X 1 404 404 0 -1 4227076 0 0",
        "405": "garbage",
        "406": "406 (cut off) ",
    }
    for pid, text in stats.items():
        (tmp_path / pid / "task" / pid).mkdir(parents=True)
        (tmp_path / pid / "task" / pid / "stat").write_text(text)
    # Only the leader's own stat file counts, not the process's.
    (tmp_path / "408" / "task").mkdir(parents=True)
    (tmp_path / "408" / "stat").write_text("408 (python3) S 1 408 408 0 -1 4194560 0 0")
    monkeypatch.setattr(proc_events, "_PROC_ROOT", str(tmp_path))
    # Whatever cannot be read as running counts as exited: waking once too often is cheap.
    exited = [pid for pid in range(400, 409) if proc_events._leader_has_exited(pid)]
    assert exited == [403, 404, 405, 406, 407, 408]


def _stat_state(pid: int) -> str:
    with open(f"/proc/{pid}/stat") as stat:
        return stat.read().rsplit(")", 1)[1].split()[0]


def _wait_for_state(pid: int, state: str) -> None:
    deadline = time.monotonic() + 10
    while True:
        try:
            if _stat_state(pid) == state:
                return
        except FileNotFoundError:
            pytest.fail(f"process {pid} was reaped before it reached state {state} (is SIGCHLD ignored?)")
        if time.monotonic() > deadline:
            pytest.fail(f"process {pid} never reached state {state}")
        time.sleep(0.01)


@pytest.mark.skipif(sys.platform != "linux", reason="reads the running kernel's /proc")
def test_the_running_kernel_shows_a_process_ending():
    assert not proc_events._leader_has_exited(os.getpid())
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    try:
        _wait_for_state(child.pid, "Z")                 # exited, not reaped yet
        assert proc_events._leader_has_exited(child.pid)
    finally:
        child.wait()
    assert proc_events._leader_has_exited(child.pid)


_SYS_EXIT = {"x86_64": 60, "aarch64": 93}.get(platform.machine())


@pytest.mark.skipif(sys.platform != "linux" or _SYS_EXIT is None, reason="ends a thread of the running kernel")
def test_the_running_kernel_keeps_a_leader_that_left_first_a_zombie():
    # exit(2), not exit_group(2): only the main thread ends, the process goes on.
    code = (
        "import ctypes, threading, time\n"
        "threading.Thread(target=time.sleep, args=(60,)).start()\n"
        "print('started', flush=True)\n"
        f"ctypes.CDLL(None).syscall({_SYS_EXIT}, 0)\n"
    )
    child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    try:
        ready, _, _ = select.select([child.stdout], [], [], 10)
        assert ready and child.stdout.readline() == "started\n"
        _wait_for_state(child.pid, "Z")
        threads = [tid for tid in os.listdir(f"/proc/{child.pid}/task") if tid != str(child.pid)]
        assert threads and child.poll() is None          # the other thread still runs
        assert proc_events._leader_has_exited(child.pid)
    finally:
        child.kill()
        child.wait()
        child.stdout.close()


@pytest.mark.skipif(sys.platform != "linux", reason="reads the running kernel's /proc")
def test_the_running_kernels_threads_are_found():
    threads = set(proc_events._kernel_threads())
    assert 2 in threads
    assert 1 not in threads and os.getpid() not in threads


def test_the_receiver_notifies_for_a_service_but_not_for_a_helper(monkeypatch):
    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    reader.setblocking(False)
    conn = ProcConnector(reader, ProcessOrigins(DAEMON, (KTHREADD, KWORKER), leader_has_exited=Proc()))
    monkeypatch.setattr(events, "open_proc_connector", lambda: conn)
    monkeypatch.setattr(events, "_open_relay_client", lambda path: None)
    receiver = events.NotificationReceiver("unused")
    receiver.start()
    try:
        opened = receiver.wait(2)
        assert opened is not None and opened.immediate

        for datagram in (fork(DAEMON, 300), exec_(300), exit_(300),
                         fork(KWORKER, 900), exec_(900), exit_(900),
                         fork(DAEMON, 399)):
            writer.send(datagram)
        # The last fork is on record once the receiver has read them all.
        for _ in range(200):
            if 399 in conn._processes._origin:
                break
            assert receiver.wait(0.01) is None
        else:
            pytest.fail("the receiver did not read the helpers' events")
        assert receiver.wait(0.3) is None

        writer.send(exec_(400))
        hint = receiver.wait(2)
        assert hint is not None and not hint.immediate
    finally:
        receiver.close()
        writer.close()
    assert reader.fileno() == -1


class RecordingSocket:
    """A socket that records what is asked of it, refusing the options listed."""

    def __init__(self, refused: tuple[int, ...] = ()) -> None:
        self.calls: list[tuple] = []
        self._refused = refused

    def setsockopt(self, level: int, option: int, value: int) -> None:
        self.calls.append(("setsockopt", level, option, value))
        if option in self._refused:
            raise PermissionError(1, "Operation not permitted")

    def bind(self, address: tuple[int, int]) -> None:
        self.calls.append(("bind", address))

    def send(self, data: bytes) -> int:
        self.calls.append(("send",))
        return len(data)

    def setblocking(self, flag: bool) -> None:
        self.calls.append(("setblocking", flag))


def open_with(monkeypatch, sock: RecordingSocket) -> ProcConnector | None:
    monkeypatch.setattr(proc_events.socket, "AF_NETLINK", 16, raising=False)
    monkeypatch.setattr(proc_events.socket, "socket", lambda *args: sock)
    monkeypatch.setattr(proc_events, "_kernel_threads", lambda: iter(()))
    return proc_events.open_proc_connector()


FORCED = ("setsockopt", socket.SOL_SOCKET, proc_events._SO_RCVBUFFORCE, proc_events._RECEIVE_BUFFER_BYTES)
PLAIN = ("setsockopt", socket.SOL_SOCKET, socket.SO_RCVBUF, proc_events._RECEIVE_BUFFER_BYTES)


def test_the_receive_buffer_is_enlarged_before_any_event_can_be_queued(monkeypatch):
    sock = RecordingSocket()
    conn = open_with(monkeypatch, sock)
    assert conn is not None
    assert conn._processes._leader_has_exited is proc_events._leader_has_exited
    # Forced: the plain request is capped by net.core.rmem_max, the default size.
    assert sock.calls[:3] == [FORCED, ("bind", (os.getpid(), 1)), ("send",)]
    assert proc_events._RECEIVE_BUFFER_BYTES >= 1 << 20


def test_without_the_privilege_to_force_it_the_buffer_is_asked_for_plainly(monkeypatch):
    sock = RecordingSocket(refused=(proc_events._SO_RCVBUFFORCE,))
    assert open_with(monkeypatch, sock) is not None
    assert sock.calls[:3] == [FORCED, PLAIN, ("bind", (os.getpid(), 1))]


def test_a_buffer_that_cannot_be_enlarged_at_all_still_gives_a_connector(monkeypatch, caplog):
    sock = RecordingSocket(refused=(proc_events._SO_RCVBUFFORCE, socket.SO_RCVBUF))
    with caplog.at_level("WARNING"):
        assert open_with(monkeypatch, sock) is not None
    assert sock.calls[:4] == [FORCED, PLAIN, ("bind", (os.getpid(), 1)), ("send",)]
    assert caplog.records == []


@pytest.mark.skipif(sys.platform != "linux", reason="asks the running kernel")
def test_the_running_kernel_grants_a_larger_buffer_or_keeps_its_own():
    size = proc_events._RECEIVE_BUFFER_BYTES
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as probe:
        try:
            probe.setsockopt(socket.SOL_SOCKET, proc_events._SO_RCVBUFFORCE, size)
            may_force = True
        except PermissionError:
            may_force = False
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        before = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        proc_events._enlarge_receive_buffer(sock)
        after = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    # The kernel reports twice what it was asked for, to cover its bookkeeping.
    assert after == 2 * size if may_force else after >= before
