"""What `axdp` tells an operator who is waiting, on a terminal and without one."""
from __future__ import annotations

import errno
import fcntl
import importlib.util
import os
import pty
import re
import select
import struct
import subprocess
import sys
import termios
from pathlib import Path

import pytest

pytestmark = pytest.mark.component
REPO = Path(__file__).resolve().parents[2]
AXDP = REPO / "axdp"
INSTALLER = REPO / "setup_xdp.sh"

# Whether this interpreter, which the installer is given, can read a TOML file.
TOML_READER = any(importlib.util.find_spec(name) for name in ("tomllib", "tomli"))

REPORT = "Backend   : xdp\nPreferred : auto\nHealth    : healthy\n"
PLAIN = "Loading the firewall and waiting for its backend to settle (up to 90 seconds)...\n"

# `axdp enable` with the service stubbed out: the launcher settles during the
# seventh poll and the backend reports healthy from the twelfth. Five polls
# make a second, as with the real 0.2 s sleep.
ENABLE = r'''
source "$1"
set +e
TOML_CONFIG="$2/config.toml"; : > "$TOML_CONFIG"
RUN_STATE_DIR="$2/run"; AUTO_XDP_PROC_ROOT="$2/proc"
mkdir -p "$RUN_STATE_DIR" "$AUTO_XDP_PROC_ROOT/4243"
require_root() { :; }
run_admin_config() { :; }
run_service_cmd() { :; }
polls=0
run_backend() { (( polls >= 12 )) || return 1; printf 'Backend   : xdp\nPreferred : auto\nHealth    : healthy\n'; }
sleep() {
    polls=$((polls + 1))
    (( polls % 5 )) || SECONDS=$((SECONDS + 1))
    (( polls != 7 )) || echo 4243 > "$RUN_STATE_DIR/backend_settled"
}
run_enable --force
'''


def _run_on_terminal(script: str, tmp_path: Path, term: str, columns: int = 0) -> tuple[int, str, bytes]:
    """Standard error on a terminal, standard output on a pipe."""
    master, slave = pty.openpty()
    if columns:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, columns, 0, 0))
    child = subprocess.Popen(
        ["bash", "-c", script, "bash", str(AXDP), str(tmp_path)], cwd=tmp_path,
        env={**os.environ, "TERM": term}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=slave,
    )
    os.close(slave)
    shown = b""
    try:
        while True:
            assert select.select([master], [], [], 20)[0], shown
            try:
                chunk = os.read(master, 8192)
            except OSError as exc:
                if exc.errno != errno.EIO:  # Linux reports terminal closure this way.
                    raise
                break
            if not chunk:
                break
            shown += chunk
        assert child.stdout is not None
        stdout = child.stdout.read().decode()
        return child.wait(timeout=20), stdout, shown
    finally:
        os.close(master)
        child.kill()
        child.wait(timeout=5)


def test_enable_keeps_one_updating_status_line_on_a_terminal(tmp_path: Path) -> None:
    status, stdout, shown = _run_on_terminal(ENABLE, tmp_path, "xterm-256color")
    assert status == 0, shown
    # What scripts parse is untouched by the wait.
    assert stdout == "Auto XDP enforcement enabled.\n" + REPORT
    text = shown.decode()
    # One line throughout: rewritten in place, never an escape sequence.
    assert "\n" not in text and "\x1b" not in text, shown
    frames = [frame for frame in text.split("\r") if frame.strip()]
    selecting = [f for f in frames if re.fullmatch(r"Loading the firewall and selecting its backend\.\.\. \d+s *", f)]
    healthy = [f for f in frames if re.fullmatch(r"Waiting for the backend to report healthy\.\.\. \d+s *", f)]
    assert selecting and healthy and len(selecting) + len(healthy) == len(frames), frames
    assert frames.index(healthy[0]) > frames.index(selecting[-1]), frames
    # The elapsed seconds move, so a slow start is seen to be alive.
    seconds = [int(re.search(r"(\d+)s *$", frame).group(1)) for frame in frames]  # type: ignore[union-attr]
    assert seconds == sorted(seconds) and seconds[0] == 0 and seconds[-1] >= 2, frames
    # No frame leaves the tail of a longer one behind, and the line is blank
    # again when the result is printed.
    widths = [len(frame) for frame in frames]
    assert widths == sorted(widths), frames
    assert text.endswith("\r" + " " * widths[-1] + "\r"), shown


def test_enable_status_line_stays_on_one_row_of_a_narrow_terminal(tmp_path: Path) -> None:
    # A text wider than the terminal wraps; the carriage return then rewrites
    # only its last row and every update leaves a row of text behind.
    status, stdout, shown = _run_on_terminal(ENABLE, tmp_path, "xterm-256color", columns=30)
    assert status == 0, shown
    assert stdout == "Auto XDP enforcement enabled.\n" + REPORT
    text = shown.decode()
    assert "\n" not in text and "\x1b" not in text, shown
    frames = [frame for frame in text.split("\r") if frame.strip()]
    # The last column stays free, and the seconds survive the shortening.
    assert frames and all(len(frame) <= 29 for frame in frames), frames
    selecting = [f for f in frames if re.fullmatch(r"Loading the firewall an\.\.\. \d+s", f)]
    healthy = [f for f in frames if re.fullmatch(r"Waiting for the backend\.\.\. \d+s", f)]
    assert selecting and healthy and len(selecting) + len(healthy) == len(frames), frames
    assert text.endswith("\r" + " " * 29 + "\r"), shown


def test_enable_prints_one_plain_line_on_a_dumb_terminal(tmp_path: Path) -> None:
    status, stdout, shown = _run_on_terminal(ENABLE, tmp_path, "dumb")
    assert status == 0, shown
    assert stdout == "Auto XDP enforcement enabled.\n" + REPORT
    # The terminal itself turns the newline into CR LF.
    assert shown.decode().replace("\r\n", "\n") == PLAIN


def test_enable_prints_one_plain_line_without_a_terminal(tmp_path: Path) -> None:
    result = subprocess.run(
        ["bash", "-c", ENABLE, "bash", str(AXDP), str(tmp_path)], cwd=tmp_path,
        env={**os.environ, "TERM": "xterm-256color"}, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=30,
    )
    assert (result.returncode, result.stdout, result.stderr) == (
        0, "Auto XDP enforcement enabled.\n" + REPORT, PLAIN)


# `axdp check-update` runs the installer it downloads. This stand-in for curl
# hands it the installer of this checkout, stopped at its first privileged
# step as in test_installer_confirmation.py.
CURL = r'''#!/bin/bash
out="" url=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
if [ "$url" = "https://api.github.com/repos/Kookiejarz/Auto_XDP/commits/main" ]; then
    printf '{"sha":"%040d"}\n' 0
    exit 0
fi
cat > "$out" <<'EOF_INSTALLER'
# The checkout stands in for the pinned GitHub sources.
unset AUTO_XDP_FORCE_REMOTE AUTO_XDP_SOURCE_REF
source "$AXDP_TEST_INSTALLER"
# The machine that runs the tests may carry an installation of its own.
CONFIG_DIR="$PWD/etc" TOML_CONFIG="$PWD/etc/config.toml" CONFIG_FILE="$PWD/etc/auto_xdp.env"
INSTALL_TRANSACTION_FILE="$PWD/etc/install-transaction.json" MACHINE_STATE="$PWD/etc/machine-state.json"
RUNTIME_STATE="$PWD/etc/runtime-state.json" APPROVAL_STORE="$PWD/etc/approval_requests.json"
INSTALL_ROOT="$PWD/runtime" RELEASES_DIR="$PWD/runtime/releases" CURRENT_LINK="$PWD/runtime/current"
INSTALL_DIR="$PWD/runtime/current" PYTHON_LIB_DIR="$PWD/runtime/current/python" AXDP_CMD="$PWD/axdp"
INSTALL_LOCK_DIR="$PWD/lock" RUN_STATE_DIR="$PWD/run" BPF_PIN_DIR="$PWD/bpf"
SYSTEMD_UNIT_DIR="$PWD/systemd" OPENRC_INIT_DIR="$PWD/init.d"
PYTHON3_BIN="$AXDP_TEST_PYTHON"
detect_privilege_mode() { PRIV_MODE=root; }
detect_environment() { PKG_MANAGER=dnf; INIT_SYSTEM=systemd; return "${AXDP_TEST_DETECT_STATUS:-0}"; }
existing_install_detected() { return 1; }
priv_init() { printf 'priv_init force=%s\n' "$FORCE"; exit 0; }
as_root() { printf 'unexpected privilege request: %s\n' "$*" >&2; exit 90; }
main "$@" eth-test
EOF_INSTALLER
'''


def _check_update(tmp_path: Path, *flags: str, detect_status: int = 0) -> subprocess.CompletedProcess[str]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    (bindir / "curl").write_text(CURL)
    (bindir / "curl").chmod(0o755)
    scratch = tmp_path / "tmp"
    scratch.mkdir(exist_ok=True)
    if TOML_READER:
        # A policy no default has: the plan can only state it from this file.
        (tmp_path / "etc").mkdir(exist_ok=True)
        (tmp_path / "etc" / "config.toml").write_text('[policy]\nmode = "observe"\n')
    env = {**os.environ, "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}", "TMPDIR": str(scratch),
           "AXDP_TEST_INSTALLER": str(INSTALLER), "AXDP_TEST_PYTHON": sys.executable,
           "AXDP_TEST_DETECT_STATUS": str(detect_status)}
    # A new session has no controlling terminal: nobody can be asked.
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; CONFIG_FILE="$2/absent.env"; shift 2; main check-update "$@"',
         "bash", str(AXDP), str(tmp_path), *flags],
        cwd=tmp_path, env=env, start_new_session=True, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=60,
    )
    assert not list(scratch.iterdir()), "the downloaded installer was left behind"
    return result


def test_check_update_without_a_terminal_says_what_to_type(tmp_path: Path) -> None:
    result = _check_update(tmp_path)
    output = result.stdout + result.stderr
    # The installer's own status for "nobody to ask" (setup_xdp.sh --help).
    assert result.returncode == 66, output
    # The plan is shown, nothing is installed, and the hint is axdp's own.
    assert "Auto XDP Transaction Summary" in result.stdout
    assert "priv_init" not in output and "[1/5]" not in output
    # The plan is about the test's own tree, not an installation of this machine.
    assert "eth-test" in result.stdout and "Install (no existing runtime detected)" in result.stdout, output
    if TOML_READER:
        assert "Observe (enforcement stays off)" in result.stdout and "Not known yet" not in result.stdout, output
    installer_hint = "No terminal for confirmation. Use --yes for unattended installation."
    axdp_hint = "The installation was not changed. To update without a terminal, run: axdp check-update --yes"
    assert installer_hint in result.stderr and axdp_hint in result.stderr, output
    assert result.stderr.index(installer_hint) < result.stderr.index(axdp_hint)


# Without a terminal too, a command of the installer that fails ends the run
# with its own status (2 for a usage error or a missing file). That is not
# "nobody to ask", wherever it happened, and the installer never lets such a
# command end the run with the status it keeps for that.
@pytest.mark.parametrize(("failure", "status"), [(2, 2), (66, 1)])
def test_check_update_does_not_take_another_failure_for_nobody_to_ask(
    failure: int, status: int, tmp_path: Path,
) -> None:
    result = _check_update(tmp_path, detect_status=failure)
    output = result.stdout + result.stderr
    assert result.returncode == status, output
    assert "Transaction Summary" not in output
    assert "not changed" not in output and "check-update --yes" not in output, output


@pytest.mark.parametrize(("flags", "force"), [(["--yes"], 0), (["-y"], 0), (["--force"], 1), (["--yes", "--force"], 1)])
def test_check_update_passes_the_approval_to_the_installer(flags: list[str], force: int, tmp_path: Path) -> None:
    result = _check_update(tmp_path, *flags)
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "Auto XDP Transaction Summary" in output and f"priv_init force={force}" in output
    # Approved: the installer goes on to its first phase.
    assert "eth-test" in output and "Auto XDP [1/5]" in output
    assert "axdp check-update --yes" not in output and "unbound variable" not in output
