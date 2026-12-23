"""Live veth proof of lifecycle enforcement independent of the controller."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import ctypes
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import sys
import time

from auto_xdp.admin.ports import read_xdp_ports
from auto_xdp.bpf.gate import ListenerGate, _offset, _SLOT
from auto_xdp.bpf.listener import install, listener_status
from auto_xdp.discovery.listeners import _pid_comm, _pid_systemd_unit


PORT = 26441


@contextmanager
def peer_namespace(namespace):
    setns = ctypes.CDLL(None, use_errno=True).setns
    origin = os.open("/proc/self/ns/net", os.O_RDONLY)
    target = os.open(f"/run/netns/{namespace}", os.O_RDONLY)
    try:
        if setns(target, 0):
            raise OSError(ctypes.get_errno(), "setns(peer)")
        try:
            yield
        finally:
            if setns(origin, 0):
                raise OSError(ctypes.get_errno(), "setns(server)")
    finally:
        os.close(target)
        os.close(origin)


def server(proto, family, *, v6only=False, address=None):
    sock = socket.socket(family, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(v6only))
    sock.bind((address or ("::" if family == socket.AF_INET6 else "0.0.0.0"), PORT))
    if proto == "tcp":
        sock.listen()
    return sock


def check_join(gate, proc, wait, namespace, host, case, family=socket.AF_INET, v6only=False):
    group = ("tcp", PORT)
    with ExitStack() as opened:
        a = opened.enter_context(server("tcp", family, v6only=v6only))
        cookie = int.from_bytes(a.getsockopt(socket.SOL_SOCKET, 57, 8), sys.byteorder)  # SO_COOKIE
        anchor = {f"net:{gate.netns}:socket:{cookie}"}
        wait(lambda: gate.certified_join(PORT, anchor))
        proc.send_signal(signal.SIGSTOP)
        assert os.WIFSTOPPED(os.waitpid(proc.pid, os.WUNTRACED)[1])
        try:
            if case == "process":
                # Same uid, unit and binary. The child has no listener FDs.
                code = f"""
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
s.bind(('0.0.0.0', {PORT}))
s.listen()
print("ready", flush=True)
sys.stdin.readline()
"""
                with subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE) as child:
                    assert select.select([child.stdout], [], [], 3)[0] and child.stdout.readline() == b"ready\n"
                    assert not gate.current(group)
                    assert not delivered(namespace, host, "tcp", [a])
                    child.communicate(b"\n", timeout=3)
                    assert child.returncode == 0
            else:
                if case == "shared":
                    opened.enter_context(a.dup())
                if case == "withdrawn":
                    gate.suspend({group})
                if case == "same":
                    with peer_namespace(namespace):
                        client = opened.enter_context(socket.socket(family))
                    client.settimeout(0.5)
                    client.connect((host, PORT))
                    session = opened.enter_context(a.accept()[0])
                    session.settimeout(0.5)
                    client.sendall(b"part")
                    assert session.recv(4) == b"part"
                if case == "shared_new":
                    b = opened.enter_context(socket.socket(family))
                    b.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                    b.bind(("0.0.0.0", PORT))
                    opened.enter_context(b.dup())
                    b.listen()
                else:
                    b = opened.enter_context(server(
                        "tcp", family, v6only=False if case == "dual" else v6only,
                        address=host if case == "address" else None))
                if case == "same":
                    assert gate.current(group) and gate.certified_join(PORT, anchor)
                    client.sendall(b"two.")
                    assert session.recv(4) == b"two."
                    assert delivered(namespace, host, "tcp", [a, b])
                    a.close()
                    assert gate.current(group) and delivered(namespace, host, "tcp", [b])
                    client.sendall(b"live")
                    assert session.recv(4) == b"live"
                    b.close()
                    assert not gate.current(group)
                elif case == "rollback":
                    assert gate.current(group)
                    b.close()
                    assert gate.current(group) and delivered(namespace, host, "tcp", [a])
                    with server("tcp", family) as retry:
                        assert gate.current(group) and delivered(namespace, host, "tcp", [a, retry])
                        a.close()
                        assert not gate.current(group)  # the original close was already spent
                    assert not gate.current(group)
                elif case in {"late_dup", "late_withdrawal", "second_join"}:
                    assert gate.current(group)
                    if case == "late_dup":
                        opened.enter_context(b.dup())
                    elif case == "late_withdrawal":
                        gate.suspend({group})
                    a.close()
                    if case == "second_join":
                        assert gate.current(group)
                        opened.enter_context(server("tcp", family))
                    assert not gate.current(group)
                    assert not delivered(namespace, host, "tcp", [b])
                else:
                    assert not gate.current(group)
                    assert not delivered(namespace, host, "tcp", [a, b])
            print(f"paused TCP join {case} {family.name} v6only={v6only} passed")
        finally:
            proc.send_signal(signal.SIGCONT)
    wait(lambda: not gate.current(group))


@contextmanager
def fork_worker(*, keep_inherited=False, duplicate=False):
    """Independent listener, responsive while the policy controller is frozen."""
    control, child = socket.socketpair()
    pid = os.fork()
    if not pid:
        try:
            control.close()
            if not keep_inherited:
                os.closerange(3, child.fileno())
                os.closerange(child.fileno() + 1, 65536)
            with server("tcp", socket.AF_INET) as listener, ExitStack() as held:
                if duplicate:
                    held.enter_context(listener.dup())
                child.sendall(listener.getsockopt(socket.SOL_SOCKET, 57, 8))
                while True:
                    ready = select.select([child, listener], [], [], 10)[0]
                    if not ready or child in ready:
                        break
                    with listener.accept()[0] as session:
                        session.settimeout(1)
                        session.sendall(session.recv(4))
            os._exit(0)
        except BaseException:
            os._exit(1)
    child.close()
    try:
        control.settimeout(4)
        cookie = control.recv(8, socket.MSG_WAITALL)
        assert len(cookie) == 8
        yield int.from_bytes(cookie, sys.byteorder)
    finally:
        control.close()
        assert os.waitpid(pid, 0)[1] == 0


def check_workers(gate, proc, wait, namespace, host, case, *, lookup=True):
    group = "tcp", PORT
    with ExitStack() as old:
        if case == "siblings":
            first = old.enter_context(fork_worker())
        else:
            listener = old.enter_context(server("tcp", socket.AF_INET))
            first = int.from_bytes(listener.getsockopt(socket.SOL_SOCKET, 57, 8), sys.byteorder)
        anchor = f"net:{gate.netns}:socket:{first}"
        wait(lambda: gate.certified_join(PORT, {anchor}))
        proc.send_signal(signal.SIGSTOP)
        assert os.WIFSTOPPED(os.waitpid(proc.pid, os.WUNTRACED)[1])
        try:
            with fork_worker(keep_inherited=case == "inherited", duplicate=case == "dup_poll") as second:
                if case == "inherited" or (case == "siblings" and not lookup):
                    assert not gate.current(group)
                else:
                    assert gate.current(group)
                    time.sleep(0.02)  # exercise a new worker asleep in select()
                    old.close()
                    if case == "dup_poll" or not lookup:
                        assert not gate.current(group)
                    else:
                        assert gate.certified_handoff(PORT, anchor, f"net:{gate.netns}:socket:{second}")
                        with peer_namespace(namespace):
                            client = socket.socket()
                        with client:
                            client.settimeout(0.5)
                            client.connect((host, PORT))
                            client.sendall(b"live")
                            assert client.recv(4) == b"live"
            assert not gate.current(group)
            with server("tcp", socket.AF_INET) as replacement:
                assert not gate.current(group)
                assert not delivered(namespace, host, "tcp", [replacement])
            print(f"paused TCP worker {case} passed")
        finally:
            proc.send_signal(signal.SIGCONT)


def delivered(namespace, host, proto, listeners):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with peer_namespace(namespace):
        client = socket.socket(family, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    with client:
        client.settimeout(0.5)
        try:
            client.connect((host, PORT))
            client.sendall(b"check")
        except socket.timeout:
            return False
        ready = select.select(listeners, [], [], 0.5)[0]
        if not ready:
            return False
        if proto == "udp":
            return ready[0].recv(64) == b"check"
        with ready[0].accept()[0] as session:
            session.settimeout(1)
            return session.recv(64) == b"check"


def run(pin, work, namespace, host4, host6):
    assert listener_status(pin, "xdp").kernel_guard
    gate = ListenerGate(pin, writable=True)
    unit = _pid_systemd_unit(os.getpid())
    kind = "systemd_unit" if unit else "process_name"
    owner = unit or _pid_comm(os.getpid())
    assert owner
    config = work / "listener.toml"
    config.write_text(f"""[firewall]
bogon_filter = false
[policy]
mode = "enforce"
[zones.public]
interfaces = []
[xdp]
bpf_pin_dir = "{pin}"
[daemon]
log_level = "debug"
preferred_backend = "xdp"
[subjects.local.resolve]
{kind} = {json.dumps(owner)}
[subjects.local.exposure.public.tcp]
ports = [{PORT}]
[subjects.local.exposure.public.udp]
ports = [{PORT}]
""")
    # Never enumerate the host's container engines in this fixture.
    tools = work / "tools"
    tools.mkdir()
    for tool in ("ip", "nft", "bpftool"):
        (tools / tool).symlink_to(shutil.which(tool))
    log = work / "controller.log"
    entrypoint = Path(__file__).resolve().parents[2] / "xdp_port_sync.py"
    with log.open("w") as output:
        proc = subprocess.Popen(
            [sys.executable, str(entrypoint), "--watch", "--config", str(config), "--mode", "enforce",
             "--backend", "xdp"], stdout=output, stderr=output, env={**os.environ, "PATH": str(tools)})

    def wait(until):
        deadline = time.monotonic() + 12
        while not until():
            assert proc.poll() is None and time.monotonic() < deadline, "listener controller timeout"
            time.sleep(0.01)

    try:
        wait(lambda: "Listener hooks ready" in log.read_text())
        if Path("/sys/fs/cgroup/cgroup.controllers").exists():
            for case in ("same", "process", "address", "shared", "shared_new", "withdrawn",
                         "rollback", "late_dup", "late_withdrawal", "second_join"):
                check_join(gate, proc, wait, namespace, host4, case)
            # Kernels without virtual-PID lookup can still verify a direct
            # parent. Verify the conservative fallback for sibling workers.
            btf = subprocess.check_output(["bpftool", "btf", "dump", "file",
                                           "/sys/kernel/btf/vmlinux", "format", "raw"], timeout=15)
            for case in ("child", "siblings", "inherited", "dup_poll"):
                lookup = b"FUNC 'bpf_task_from_pid'" in btf and b"FUNC 'bpf_task_release'" in btf
                if case == "siblings":
                    lookup = lookup and b"FUNC 'bpf_task_from_vpid'" in btf
                check_workers(gate, proc, wait, namespace, host4, case, lookup=lookup)
            for case, v6only in (("same", False), ("same", True), ("dual", True)):
                check_join(gate, proc, wait, namespace, host6, case, socket.AF_INET6, v6only)
        else:
            print("[WARNING] SKIP TCP join optimization requires cgroup v2")
        for idx, proto in enumerate(("tcp", "udp")):
            group = proto, PORT
            for family, v6only in ((socket.AF_INET, False), (socket.AF_INET6, True), (socket.AF_INET6, False)):
                primary = host4 if family == socket.AF_INET else host6
                with ExitStack() as opened:
                    a = opened.enter_context(server(proto, family, v6only=v6only))
                    b = opened.enter_context(server(proto, family, v6only=v6only))
                    def both_confirmed():
                        serial, limit, _ = _SLOT.unpack_from(gate.slots, _offset(group))
                        return (limit == serial + gate.departure_step(group) and gate.current(group)
                                and PORT in read_xdp_ports(str(pin))[idx])

                    wait(both_confirmed)
                    proc.send_signal(signal.SIGSTOP)
                    assert os.WIFSTOPPED(os.waitpid(proc.pid, os.WUNTRACED)[1])
                    assert delivered(namespace, primary, proto, [a, b])
                    if family == socket.AF_INET6:
                        assert delivered(namespace, host4, proto, [a, b]) is not v6only
                    with peer_namespace(namespace), server(proto, family, v6only=v6only):
                        pass
                    a.close()
                    assert gate.current(group) and delivered(namespace, primary, proto, [b])
                    b.close()
                    assert not gate.current(group)
                    assert PORT not in read_xdp_ports(str(pin))[idx]
                    with server(proto, family, v6only=v6only) as replacement:
                        assert not delivered(namespace, primary, proto, [replacement])
                        proc.send_signal(signal.SIGCONT)
                        wait(lambda: gate.current(group))
                        assert delivered(namespace, primary, proto, [replacement])
                    wait(lambda: PORT not in read_xdp_ports(str(pin))[idx])
                    print(f"{proto}/{family.name} v6only={v6only}: peer survived, last close and takeover denied, revalidated")
        group = "tcp", PORT
        with server("tcp", socket.AF_INET) as first:
            wait(lambda: PORT in read_xdp_ports(str(pin))[0] and gate.current(group))
            original = config.read_text()
            config.write_text(original.replace(f"ports = [{PORT}]", f"ports = [{PORT + 1}]"))
            proc.send_signal(signal.SIGHUP)
            wait(lambda: not gate.current(group) and PORT not in read_xdp_ports(str(pin))[0])
            with server("tcp", socket.AF_INET) as second:
                assert not gate.current(group)
                assert not delivered(namespace, host4, "tcp", [first, second])
                config.write_text(original)
                proc.send_signal(signal.SIGHUP)
                wait(lambda: PORT in read_xdp_ports(str(pin))[0] and gate.current(group))
                assert delivered(namespace, host4, "tcp", [first, second])
                print("TCP policy withdrawal across join and explicit reauthorization passed")
    except BaseException:
        print(log.read_text()[-4000:], file=sys.stderr)
        raise
    finally:
        gate.close()
        if proc.poll() is None:
            proc.send_signal(signal.SIGCONT)
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    root, runtime = Path(sys.argv[1]), Path(sys.argv[2])
    try:
        install(root, runtime / "listener.o", "bpftool")
    except (OSError, subprocess.SubprocessError) as error:
        if os.environ.get("REQUIRE_LISTENER_HOOKS") == "1":
            raise
        print(f"[WARNING] SKIP native listener links unavailable: {error}")
    else:
        run(root, runtime, *sys.argv[3:])
