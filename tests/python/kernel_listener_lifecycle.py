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
from auto_xdp.bpf.gate import ListenerGate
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


def server(proto, family, *, v6only=False):
    sock = socket.socket(family, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(v6only))
    sock.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", PORT))
    if proto == "tcp":
        sock.listen()
    return sock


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
    gate = ListenerGate(pin)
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
        for idx, proto in enumerate(("tcp", "udp")):
            group = proto, PORT
            for family, v6only in ((socket.AF_INET, False), (socket.AF_INET6, True), (socket.AF_INET6, False)):
                primary = host4 if family == socket.AF_INET else host6
                with ExitStack() as opened:
                    a = opened.enter_context(server(proto, family, v6only=v6only))
                    b = opened.enter_context(server(proto, family, v6only=v6only))
                    wait(lambda: PORT in read_xdp_ports(str(pin))[idx] and gate.current(group))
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
