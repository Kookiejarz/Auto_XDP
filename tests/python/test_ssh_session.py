from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import auto_xdp.admin.cli as admin_cli
import auto_xdp.admin.main as admin_main
from auto_xdp.admin.runtime import BackendReport, render_backend_text
from auto_xdp.admin.ssh_session import SshSession, find_ssh_session, server_listener
from auto_xdp.discovery import listeners as discovery
from auto_xdp.state import ObservedState, RuntimeEndpoint

REPO_ROOT = Path(__file__).resolve().parents[2]
SSH = "198.51.100.4 40000 203.0.113.2 22"
SSH_2222 = "198.51.100.4 40000 203.0.113.2 2222"
PORT_22 = SshSession("listener", (("203.0.113.2", 22),))
PTS0 = (136 << 8) | 0
TTY1 = (4 << 8) | 1
TTYS0 = (4 << 8) | 64


def add_process(
    proc: Path,
    pid: int,
    parent: int,
    *,
    comm: str | bytes = "bash",
    tty: int = 0,
    env: dict[str, str] | None = None,
    raw_env: bytes | None = None,
) -> Path:
    directory = proc / str(pid)
    directory.mkdir(parents=True)
    name = comm if isinstance(comm, bytes) else comm.encode()
    (directory / "stat").write_bytes(
        b"%d (%s) S %d %d %d %d -1 4194560 0 0\n" % (pid, name, parent, pid, pid, tty)
    )
    if raw_env is None:
        raw_env = b"".join(f"{key}={value}".encode() + b"\0" for key, value in (env or {}).items())
    (directory / "environ").write_bytes(raw_env)
    return directory


def unreadable(monkeypatch: pytest.MonkeyPatch, *paths: Path) -> None:
    """Deny reads like the kernel does for another user's process, also for root."""
    denied = {str(path) for path in paths}
    real = Path.read_bytes

    def read_bytes(self: Path) -> bytes:
        if str(self) in denied:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)


@pytest.mark.parametrize("value,expected", [
    (SSH, ("203.0.113.2", 22)),
    ("2001:db8::4 40000 2001:db8::2 2222", ("2001:db8::2", 2222)),
    ("198.51.100.4 40000 203.0.113.2 65535", ("203.0.113.2", 65535)),
    # The zone is looked up by address: one spelling per address.
    ("fe80::1%eth0 40000 fe80::2%eth0 22", ("fe80::2", 22)),
    ("::ffff:198.51.100.4 40000 ::ffff:203.0.113.2 22", ("203.0.113.2", 22)),
    ("2001:db8::4 40000 2001:0DB8:0::2 22", ("2001:db8::2", 22)),
    ("198.51.100.4 40000 sshd.example 22", None),
    ("198.51.100.4 40000 203.0.113.2;id 22", None),
    ("198.51.100.4 40000 UNKNOWN 22", None),
    ("", None),
    ("203.0.113.2 22", None),
    ("198.51.100.4 40000 203.0.113.2 22 extra", None),
    ("198.51.100.4 40000 203.0.113.2 ssh", None),
    ("198.51.100.4 40000 203.0.113.2 -22", None),
    ("198.51.100.4 40000 203.0.113.2 22;id", None),
    ("198.51.100.4 40000 203.0.113.2 ２２", None),
    ("198.51.100.4 40000 203.0.113.2 0", None),
    ("198.51.100.4 40000 203.0.113.2 65536", None),
    pytest.param("198.51.100.4 40000 203.0.113.2 " + "9" * 5000, None, id="overlong-port"),
])
def test_server_listener_accepts_only_a_well_formed_address_and_port(value, expected):
    assert server_listener(value) == expected


def test_inherited_variable_is_honoured_without_looking_at_proc(tmp_path):
    assert find_ssh_session({"SSH_CONNECTION": SSH}, tmp_path / "absent", 100) == PORT_22


@pytest.mark.parametrize("value", ["garbage", "198.51.100.4 40000 203.0.113.2 ssh", "198.51.100.4 40000 host 22"])
def test_malformed_inherited_variable_is_unknown_not_absent(tmp_path, value):
    session = find_ssh_session({"SSH_CONNECTION": value}, tmp_path, 100)
    assert session.kind == "unknown" and session.listeners == ()
    assert "malformed" in session.detail


def test_sudo_and_su_do_not_hide_the_login_shell(tmp_path):
    # sshd -> login shell (has the variable) -> sudo -> su - -> shell -> axdp
    proc = tmp_path / "proc"
    add_process(proc, 1, 0, comm="systemd")
    add_process(proc, 50, 1, comm="sshd-session")
    add_process(proc, 60, 50, tty=PTS0, env={"HOME": "/home/op", "SSH_CONNECTION": SSH, "TERM": "xterm"})
    add_process(proc, 70, 60, comm="sudo", tty=PTS0, env={"SUDO_USER": "op"})
    add_process(proc, 80, 70, comm="su", tty=PTS0)
    add_process(proc, 90, 80, tty=PTS0, env={"HOME": "/root"})
    add_process(proc, 100, 90, comm="axdp", tty=PTS0, env={"SUDO_USER": "op"})
    assert find_ssh_session({}, proc, 100) == PORT_22
    # An empty inherited value is the same as none.
    assert find_ssh_session({"SSH_CONNECTION": " "}, proc, 100) == PORT_22


def test_command_name_with_spaces_and_parentheses_does_not_break_the_walk(tmp_path):
    # tmux started from SSH: its server kept the variable and is the parent of the pane shell.
    proc = tmp_path / "proc"
    add_process(proc, 1, 0, comm="systemd")
    add_process(proc, 40, 1, comm="tmux: server (1) x", env={"SSH_CONNECTION": SSH_2222})
    add_process(proc, 100, 40, tty=PTS0)
    assert find_ssh_session({}, proc, 100) == SshSession("listener", (("203.0.113.2", 2222),))


def test_command_name_that_is_not_text_does_not_break_the_walk(tmp_path):
    proc = tmp_path / "proc"
    add_process(proc, 1, 0, comm="systemd")
    add_process(proc, 60, 1, tty=PTS0, env={"SSH_CONNECTION": SSH})
    add_process(proc, 100, 60, comm=b"caf\xe9 sh", tty=PTS0)
    assert find_ssh_session({}, proc, 100) == PORT_22


@pytest.mark.parametrize("value", [
    "oops", "198.51.100.4 40000 203.0.113.2 port", "198.51.100.4 40000 203.0.113.2 70000",
    "198.51.100.4 40000 not-an-address 22",
])
def test_malformed_ancestor_variable_is_unknown(tmp_path, value):
    proc = tmp_path / "proc"
    add_process(proc, 1, 0)
    add_process(proc, 60, 1, env={"SSH_CONNECTION": value})
    add_process(proc, 100, 60)
    session = find_ssh_session({}, proc, 100)
    assert session.kind == "unknown"
    assert "ancestor process 60" in session.detail
    assert value not in session.detail


def test_similar_variable_names_and_other_variables_are_ignored(tmp_path):
    proc = tmp_path / "proc"
    add_process(proc, 1, 0)
    add_process(proc, 60, 1, tty=TTY1, env={
        "NOT_SSH_CONNECTION": SSH, "SSH_CONNECTION_OLD": SSH, "SSH_CLIENT": "198.51.100.4 40000 22",
        "SECRET": "SSH_CONNECTION=" + SSH,
    })
    add_process(proc, 100, 60, tty=TTY1)
    assert find_ssh_session({}, proc, 100) == SshSession("none")


def test_local_console_is_not_ssh_even_with_other_sessions_on_the_host(tmp_path):
    # Console login -> sudo (own pseudo-terminal) -> axdp, while somebody else is on SSH.
    proc = tmp_path / "proc"
    add_process(proc, 1, 0, comm="systemd")
    add_process(proc, 60, 1, tty=TTYS0, env={"HOME": "/root"})
    add_process(proc, 70, 60, comm="sudo", tty=TTYS0)
    add_process(proc, 100, 70, comm="axdp", tty=PTS0)
    add_process(proc, 500, 1, tty=PTS0 + 1, env={"SSH_CONNECTION": SSH})
    assert find_ssh_session({}, proc, 100) == SshSession("none")


def test_no_terminal_and_no_ssh_ancestor_is_not_ssh(tmp_path):
    proc = tmp_path / "proc"
    add_process(proc, 1, 0, comm="systemd")
    add_process(proc, 60, 1, comm="crond")
    add_process(proc, 100, 60)
    add_process(proc, 500, 1, tty=PTS0, env={"SSH_CONNECTION": SSH})
    assert find_ssh_session({}, proc, 100) == SshSession("none")


def test_untraceable_pseudo_terminal_falls_back_to_every_ssh_session(tmp_path):
    # tmux started on the console and attached over SSH later: nothing in the ancestry says SSH.
    proc = tmp_path / "proc"
    add_process(proc, 1, 0, comm="systemd")
    add_process(proc, 40, 1, comm="tmux: server")
    add_process(proc, 100, 40, tty=PTS0 + 3)
    assert find_ssh_session({}, proc, 100) == SshSession("none")

    add_process(proc, 500, 1, tty=PTS0, env={"SSH_CONNECTION": SSH_2222})
    add_process(proc, 501, 1, tty=PTS0 + 1, env={"SSH_CONNECTION": SSH})
    add_process(proc, 502, 1, tty=PTS0 + 2, env={"SSH_CONNECTION": SSH})
    # The same port reached through another local address may be another zone.
    add_process(proc, 504, 1, env={"SSH_CONNECTION": "100.64.0.9 40000 100.64.0.5 22"})
    add_process(proc, 503, 1, env={"SSH_CONNECTION": "not a session"})
    (proc / "self").mkdir()
    (proc / "meminfo").write_text("")
    session = find_ssh_session({}, proc, 100)
    assert session.kind == "listener"
    assert session.listeners == (("100.64.0.5", 22), ("203.0.113.2", 22), ("203.0.113.2", 2222))
    assert "tcp/22 at 100.64.0.5, tcp/22 at 203.0.113.2, tcp/2222 at 203.0.113.2" in session.detail


@pytest.mark.parametrize("major,pseudo", [
    (3, True), (136, True), (137, True), (143, True),
    (4, False), (5, False), (135, False), (144, False), (204, False),
])
def test_only_pty_majors_count_as_pseudo_terminals(tmp_path, major, pseudo):
    # Unix98 pty slaves use majors 136-143 (one per 256 devices), BSD ones 3;
    # serial and virtual consoles (4, 204, ...) are local logins.
    proc = tmp_path / "proc"
    add_process(proc, 1, 0, comm="systemd")
    add_process(proc, 100, 1, tty=(major << 8) | 7)
    add_process(proc, 500, 1, env={"SSH_CONNECTION": SSH})
    session = find_ssh_session({}, proc, 100)
    assert (session.kind, session.listeners) == (
        ("listener", (("203.0.113.2", 22),)) if pseudo else ("none", ())
    )


def test_unreadable_ancestor_environment_is_unknown(tmp_path, monkeypatch):
    proc = tmp_path / "proc"
    add_process(proc, 1, 0, comm="systemd")
    hidden = add_process(proc, 60, 1, tty=TTY1, env={"SSH_CONNECTION": SSH})
    add_process(proc, 100, 60, tty=TTY1)
    unreadable(monkeypatch, hidden / "environ")
    session = find_ssh_session({}, proc, 100)
    assert session.kind == "unknown"
    assert "ancestor process 60" in session.detail


def test_readable_ancestor_wins_over_an_unreadable_one(tmp_path, monkeypatch):
    # The unreadable process sits between the command and the login shell.
    proc = tmp_path / "proc"
    add_process(proc, 1, 0, comm="systemd")
    add_process(proc, 60, 1, env={"SSH_CONNECTION": SSH})
    hidden = add_process(proc, 70, 60, comm="su", env={"SSH_CONNECTION": SSH_2222})
    add_process(proc, 100, 70)
    unreadable(monkeypatch, hidden / "environ")
    assert find_ssh_session({}, proc, 100) == PORT_22


def test_unreadable_processes_are_skipped_in_the_host_wide_check(tmp_path, monkeypatch):
    proc = tmp_path / "proc"
    add_process(proc, 1, 0, comm="systemd")
    add_process(proc, 100, 1, tty=PTS0)
    hidden = add_process(proc, 500, 1, env={"SSH_CONNECTION": SSH})
    add_process(proc, 501, 1, env={"SSH_CONNECTION": SSH_2222})
    unreadable(monkeypatch, hidden / "environ")
    assert find_ssh_session({}, proc, 100).listeners == (("203.0.113.2", 2222),)


@pytest.mark.parametrize("stat", [None, b"", b"100 (bash) S", b"100 (bash) S one 100 100 x"])
def test_a_process_that_cannot_be_inspected_itself_is_unknown(tmp_path, stat):
    # No /proc (chroot) or one from another PID namespace: nothing was looked
    # at, so "no SSH session" would be a guess. Somebody else is on SSH here.
    proc = tmp_path / "proc"
    add_process(proc, 500, 1, tty=PTS0, env={"SSH_CONNECTION": SSH})
    if stat is not None:
        add_process(proc, 100, 60, tty=PTS0)
        (proc / "100" / "stat").write_bytes(stat)
    session = find_ssh_session({}, proc, 100)
    assert session.kind == "unknown" and session.listeners == ()
    assert "Cannot inspect process 100" in session.detail
    assert find_ssh_session({}, tmp_path / "absent", 100).kind == "unknown"


def test_vanished_ancestors_and_parent_loops_end_the_walk(tmp_path):
    proc = tmp_path / "proc"
    add_process(proc, 100, 60, tty=TTY1)
    assert find_ssh_session({}, proc, 100) == SshSession("none")
    add_process(proc, 60, 100, tty=TTY1)
    (proc / "60" / "environ").unlink()
    assert find_ssh_session({}, proc, 100) == SshSession("none")
    (proc / "60" / "stat").write_text("60 (bash) S")
    assert find_ssh_session({}, proc, 100) == SshSession("none")


@pytest.mark.component
def test_subcommand_prints_ports_and_keeps_explanations_off_stdout(tmp_path, monkeypatch, capsys):
    proc = tmp_path / "proc"
    add_process(proc, 1, 0, comm="systemd")
    add_process(proc, 60, 1, env={"SSH_CONNECTION": SSH, "SECRET": "hunter2"})
    add_process(proc, 100, 60)
    argv = ["ssh-session", "--proc-root", str(proc), "--pid", "100"]

    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    assert admin_main.main(argv) == 0
    assert capsys.readouterr().out == "listener 203.0.113.2 22\n"

    monkeypatch.setenv("SSH_CONNECTION", "2001:db8::4 40000 2001:db8::2 2222")
    assert admin_main.main(argv) == 0
    assert capsys.readouterr().out == "listener 2001:db8::2 2222\n"

    monkeypatch.setenv("SSH_CONNECTION", "broken")
    assert admin_main.main(argv) == 0
    captured = capsys.readouterr()
    assert captured.out == "unknown\n"
    assert "malformed" in captured.err
    assert "hunter2" not in captured.out + captured.err

    monkeypatch.delenv("SSH_CONNECTION")
    assert admin_main.main(["ssh-session", "--proc-root", str(proc), "--pid", "999"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "unknown\n"
    assert "Cannot inspect process 999" in captured.err
    add_process(proc, 200, 1, tty=TTY1)
    assert admin_main.main(["ssh-session", "--proc-root", str(proc), "--pid", "200"]) == 0
    assert capsys.readouterr().out == "none\n"
    # Without --pid the walk starts at the CLI process itself.
    add_process(proc, os.getpid(), 60)
    assert admin_main.main(["ssh-session", "--proc-root", str(proc)]) == 0
    assert capsys.readouterr().out == "listener 203.0.113.2 22\n"

    # Every listener of the host-wide check is printed, the note is not.
    add_process(proc, 300, 1, tty=PTS0)
    add_process(proc, 500, 1, env={"SSH_CONNECTION": SSH_2222})
    assert admin_main.main(["ssh-session", "--proc-root", str(proc), "--pid", "300"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "listener 203.0.113.2 22\nlistener 203.0.113.2 2222\n"
    assert "cannot be traced to a login" in captured.err


# check-ingress: the verdict `axdp enable` takes for each listener found above.

SSHD_PUBLIC = """
[subjects.sshd.resolve]
systemd_unit = "sshd.service"
[subjects.sshd.exposure.public.tcp]
ports = [22]
"""
SSHD_TRUSTED = """
[subjects.sshd.exposure.trusted.tcp]
ports = [22]
"""
# ens5 belongs to no zone (public by default), tailscale0 to the shipped "trusted" zone.
HOST_ADDRESSES = [
    {"ifname": "lo", "addr_info": [{"local": "127.0.0.1"}, {"local": "::1"}]},
    {"ifname": "ens5", "addr_info": [{"local": "203.0.113.2"}, {"local": "2001:db8::2"}]},
    {"ifname": "tailscale0", "addr_info": [{"local": "100.64.0.5"}]},
]


def sshd(address: str, zone: str = "public", unit: str = "sshd.service") -> RuntimeEndpoint:
    scope = "wildcard" if address in ("0.0.0.0", "::") else "specific"
    return RuntimeEndpoint("tcp", address, 22, scope, zone, unit, "exact", "systemd-cgroup")


@pytest.fixture
def check_ingress(tmp_path, monkeypatch, capsys):
    """Run check-ingress on the shipped config.toml plus grants, with a fake socket inventory."""

    def run(grants: str, endpoints: list[RuntimeEndpoint] | Exception, address: str, endpoint: str = "tcp/22"):
        config = tmp_path / "config.toml"
        config.write_text((REPO_ROOT / "config.toml").read_text() + grants)

        def inventory(**kwargs) -> ObservedState:
            if isinstance(endpoints, Exception):
                raise endpoints
            return ObservedState(endpoints=list(endpoints))

        monkeypatch.setattr(discovery, "_LOCAL_ADDRESS_ZONES", None)
        monkeypatch.setattr(
            discovery.subprocess, "check_output",
            lambda *args, **kwargs: json.dumps(HOST_ADDRESSES).encode(),
        )
        monkeypatch.setattr(discovery, "get_listening_ports", inventory)
        status = admin_cli.main(["--config", str(config), "check-ingress", endpoint, address])
        return status, capsys.readouterr()

    return run


def test_wildcard_sshd_granted_in_public_is_reachable_on_a_public_address(check_ingress):
    # What a default install looks like: `explain tcp/22` prints ALLOW for the
    # public zone and BLOCK for the trusted one, per bind address.
    wildcard = [sshd("0.0.0.0"), sshd("::")]
    status, captured = check_ingress(SSHD_PUBLIC, wildcard, "203.0.113.2")
    assert (status, captured.out, captured.err) == (0, "", "")
    assert check_ingress(SSHD_PUBLIC, wildcard, "2001:db8::2")[0] == 0
    # An address no interface or zone CIDR claims arrives as public as well.
    assert check_ingress(SSHD_PUBLIC, wildcard, "198.51.100.77")[0] == 0
    # The same port number under another protocol is another endpoint.
    unowned_udp = RuntimeEndpoint("udp", "0.0.0.0", 22, "wildcard", "public", "", "unknown", "")
    assert check_ingress(SSHD_PUBLIC, wildcard + [unowned_udp], "203.0.113.2")[0] == 0


def test_wildcard_sshd_without_a_public_grant_is_refused(check_ingress):
    status, captured = check_ingress("", [sshd("0.0.0.0")], "203.0.113.2")
    assert status == 1 and captured.out == ""
    assert "tcp/22 at 203.0.113.2 (public zone): 0.0.0.0:22 is blocked" in captured.err

    # Granted, but only where this session does not come in.
    status, captured = check_ingress(
        SSHD_PUBLIC.replace("exposure.public", "exposure.trusted"), [sshd("0.0.0.0")], "203.0.113.2"
    )
    assert status == 1
    assert "(public zone)" in captured.err and "port is not listed" in captured.err


def test_the_zone_of_the_session_address_decides(check_ingress):
    wildcard = [sshd("0.0.0.0")]
    status, captured = check_ingress(SSHD_PUBLIC, wildcard, "100.64.0.5")
    assert status == 1
    assert "tcp/22 at 100.64.0.5 (trusted zone): 0.0.0.0:22 is blocked" in captured.err
    assert check_ingress(SSHD_PUBLIC + SSHD_TRUSTED, wildcard, "100.64.0.5")[0] == 0
    assert check_ingress(SSHD_PUBLIC + SSHD_TRUSTED, wildcard, "203.0.113.2")[0] == 0


def test_a_mixed_result_inside_the_zone_is_refused(check_ingress):
    # Two owners behind one port and zone: the policy drops both.
    shared = [sshd("0.0.0.0"), sshd("::", unit="dropbear.service")]
    status, captured = check_ingress(SSHD_PUBLIC, shared, "203.0.113.2")
    assert status == 1
    assert "0.0.0.0:22 is blocked" in captured.err and "[::]:22 is blocked" in captured.err

    # A listener bound to the session address itself counts next to the wildcard.
    bound = [sshd("0.0.0.0"), sshd("203.0.113.2", zone="unknown")]
    status, captured = check_ingress(SSHD_PUBLIC, bound, "203.0.113.2")
    assert status == 1
    assert "203.0.113.2:22 is blocked" in captured.err and "0.0.0.0:22" not in captured.err
    # ...and one bound to another address does not.
    assert check_ingress(SSHD_PUBLIC, [sshd("0.0.0.0"), sshd("198.51.100.9", zone="unknown")], "203.0.113.2")[0] == 0


def test_nothing_listening_or_unusable_arguments_are_refused(check_ingress):
    status, captured = check_ingress(SSHD_PUBLIC, [sshd("0.0.0.0")], "203.0.113.2", "tcp/2222")
    assert status == 1 and "no live runtime endpoint" in captured.err
    status, captured = check_ingress(SSHD_PUBLIC, [sshd("198.51.100.9")], "203.0.113.2")
    assert status == 1 and "no live runtime endpoint" in captured.err
    for endpoint, address in (("tcp/ssh", "203.0.113.2"), ("22", "203.0.113.2"), ("tcp/0", "203.0.113.2"),
                              ("tcp/22", "sshd.example"), ("tcp/22", "")):
        status, captured = check_ingress(SSHD_PUBLIC, [sshd("0.0.0.0")], address, endpoint)
        assert status == 1 and captured.out == "" and captured.err


def test_a_failed_socket_inventory_is_refused(check_ingress):
    status, captured = check_ingress(
        SSHD_PUBLIC, discovery.DiscoveryError("socket inventory incomplete"), "203.0.113.2"
    )
    assert status == 1 and captured.out == ""
    assert "socket inventory incomplete" in captured.err


def test_backend_report_labels_that_axdp_enable_reads():
    # run_enable recognises an automatic fallback by these two lines.
    report = BackendReport(
        backend="nftables", preferred_backend="auto", interfaces=["ens5"], xdp_mode="-", xdp_attach={},
        generation="g", healthy=True, fallback_reason="XDP load failed", degraded={},
        excluded_interfaces={}, policy="enforce", release="r", install_transition=None,
    )
    lines = render_backend_text(report).splitlines()
    assert "Backend   : nftables" in lines
    assert "Preferred : auto" in lines
