"""Exercise the installer's approval boundary with a terminal and in unattended jobs."""

import errno
import os
import pty
import select
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.component
INSTALLER = Path(__file__).resolve().parents[2] / "setup_xdp.sh"

ISOLATED = r'''
source "$1"
shift
# The machine that runs the tests may carry an installation of its own.
CONFIG_DIR="$PWD/etc" TOML_CONFIG="$PWD/etc/config.toml" CONFIG_FILE="$PWD/etc/auto_xdp.env"
INSTALL_TRANSACTION_FILE="$PWD/etc/install-transaction.json" MACHINE_STATE="$PWD/etc/machine-state.json"
RUNTIME_STATE="$PWD/etc/runtime-state.json" APPROVAL_STORE="$PWD/etc/approval_requests.json"
INSTALL_ROOT="$PWD/runtime" RELEASES_DIR="$PWD/runtime/releases" CURRENT_LINK="$PWD/runtime/current"
INSTALL_DIR="$PWD/runtime/current" PYTHON_LIB_DIR="$PWD/runtime/current/python" AXDP_CMD="$PWD/axdp"
INSTALL_LOCK_DIR="$PWD/lock" RUN_STATE_DIR="$PWD/run" BPF_PIN_DIR="$PWD/bpf"
SYSTEMD_UNIT_DIR="$PWD/systemd" OPENRC_INIT_DIR="$PWD/init.d"
detect_privilege_mode() { PRIV_MODE=root; }
detect_environment() { PKG_MANAGER=dnf; INIT_SYSTEM=systemd; DISTRO_NAME=TestOS; DISTRO_FAMILY=rpm; }
existing_install_detected() { return 1; }
_scan_attached_xdp() { read -ra XDP_PREVIOUS_IFACES <<< "${TEST_ATTACHED_XDP:-}"; }
'''

# Stop at the first privilege request. A refusal must never reach this point,
# and consenting to the plan alone must never force other replacement decisions.
HARNESS = ISOLATED + r'''
priv_init() { printf 'priv_init force=%s\n' "$FORCE"; exit 0; }
as_root() { printf 'unexpected privilege request: %s\n' "$*" >&2; exit 90; }
main "$@" eth-test
'''


# The installer keeps this exit status for a question that nobody could be
# asked: `axdp check-update` answers it with "not changed, use --yes".
NOBODY_TO_ASK = 66


@pytest.mark.parametrize(("flags", "status", "force"), [
    ([], NOBODY_TO_ASK, None), (["--yes"], 0, 0), (["-y"], 0, 0), (["--force"], 0, 1),
])
def test_noninteractive_approval(flags, status, force, tmp_path):
    result = subprocess.run(
        ["bash", "-c", HARNESS, "bash", str(INSTALLER), *flags],
        cwd=tmp_path, start_new_session=True, input="y\n", capture_output=True, text=True, timeout=10,
    )
    output = result.stdout + result.stderr
    assert result.returncode == status, output
    assert "Auto XDP Transaction Summary" in output and "eth-test" in output
    assert output.index("Auto XDP Installer") < output.index("Auto XDP Transaction Summary")
    if force is None:
        assert "--yes" in output
        assert "priv_init" not in output and "[1/5]" not in output
    else:
        assert f"priv_init force={force}" in output
    assert "install_result=complete" not in output


# The installer runs under set -e, so a command that fails ends the run with
# that command's status, whatever it is and wherever the run had got to. None
# of them may pass for "nobody to ask": the caller would report that nothing
# was changed.
@pytest.mark.parametrize(("failure", "status"), [(2, 2), (NOBODY_TO_ASK, 1)])
def test_no_other_failure_ends_with_the_status_of_an_unanswered_question(failure, status, tmp_path):
    script = ISOLATED + f'detect_environment() {{ return {failure}; }}\nmain "$@" eth-test\n'
    result = subprocess.run(
        ["bash", "-c", script, "bash", str(INSTALLER)],
        cwd=tmp_path, start_new_session=True, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == status, result.stdout + result.stderr
    assert "Transaction Summary" not in result.stdout and "No terminal" not in result.stderr


# An upgrade started without root: the plan cannot read the saved settings,
# the prerequisites run, and what was resolved with privileges is put to the
# operator before anything else changes. The lock is taken and released for
# real, in this directory.
RESOLVED_LATER = ISOLATED + r'''
priv_init() { :; }
as_root() { "$@"; }
recover_interrupted_install_step() { :; }
check_required_tools_step() { :; }
resolve_install_plan() { PLAN_IFACES="" PLAN_POLICY="" PLAN_GEOIP_READER=""; }
load_effective_config() { CONFIG_POLICY_MODE=enforce CONFIG_GEOIP_ENABLED=0; }
resolve_target_interfaces() { IFACES=(eth-resolved); IFACE_SOURCE="existing install"; }
check_github_updates_once() { printf 'reached the runtime, lock %s\n' "$(ls -d "$INSTALL_LOCK_DIR" >/dev/null 2>&1 && echo held)"; exit 0; }
main "$@"
'''


# --yes approves what the plan states. An XDP program of another origin that
# the plan could not list (here: the plan could not read the policy) is not
# in it; unloading it takes an answer or --force.
@pytest.mark.parametrize(("flag", "status"), [("--yes", 1), ("--force", 0)])
def test_yes_stops_at_an_xdp_program_the_plan_did_not_state(flag, status, tmp_path):
    result = subprocess.run(
        ["bash", "-c", RESOLVED_LATER, "bash", str(INSTALLER), flag],
        cwd=tmp_path, env={**os.environ, "TEST_ATTACHED_XDP": "eth-other"}, start_new_session=True,
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
    )
    output = result.stdout + result.stderr
    assert result.returncode == status, output
    assert "attached XDP   : Unload the XDP program found on eth-other" in result.stdout, output
    assert ("reached the runtime, lock held" in output) == (status == 0), output
    if status:
        assert "--yes approves only what the plan states" in result.stderr and "--force" in result.stderr, output
        assert "the services were not changed" in output and "Transaction failed" not in output, output
        assert not ((tmp_path / "lock").exists() or (tmp_path / "runtime").exists())


linux_terminal = pytest.mark.skipif(
    sys.platform != "linux", reason="a session leader gets its controlling terminal by opening it only on Linux",
)


# redirect: what the operator pointed away from the terminal. With "controlling"
# the question is asked through /dev/tty, otherwise on the inherited terminal.
@pytest.mark.parametrize(("reply", "approved", "redirect", "controlling"), [
    (b"y\n", True, None, False), (b"n\n", False, None, False), (b"\n", False, None, False),
    (b"y\n", True, "stdout", False), (b"n\n", False, "stdout", False),
    pytest.param(b"y\n", True, "stdin", True, marks=linux_terminal),
    pytest.param(b"y\n", True, "stdout", True, marks=linux_terminal),
    pytest.param(b"n\n", False, "stdout", True, marks=linux_terminal),
])
def test_terminal_lists_plan_before_accepting_input(reply, approved, redirect, controlling, tmp_path):
    master, slave = pty.openpty()
    redirected = tmp_path / "redirected-output"
    # Opening the terminal in a new Linux session makes it the controlling
    # one, which lets the installer reach the operator through /dev/tty
    # whatever was redirected.
    prefix = 'exec 7<>"$1"\n' if controlling else ""
    prefix += {None: "", "stdin": "exec </dev/null\n", "stdout": 'exec >"$2"\n'}[redirect]
    child = subprocess.Popen(
        ["bash", "-c", prefix + "shift 2\n" + HARNESS, "bash", os.ttyname(slave), str(redirected), str(INSTALLER)],
        cwd=tmp_path, start_new_session=True, stdin=slave, stdout=slave, stderr=slave,
    )
    os.close(slave)
    output = b""
    answered = False
    try:
        while True:
            assert select.select([master], [], [], 5)[0], output
            try:
                chunk = os.read(master, 8192)
            except OSError as exc:
                if exc.errno != errno.EIO:  # Linux reports terminal closure this way.
                    raise
                break
            if not chunk:
                break
            output += chunk
            if not answered and b"[y/N]" in output:
                # The operator answers what the terminal shows, wherever
                # standard output was sent.
                assert b"Auto XDP Transaction Summary" in output and b"eth-test" in output
                assert b"priv_init" not in output and b"[1/5]" not in output
                os.write(master, reply)
                answered = True
        # A declined plan ends like a failed command: "setup_xdp.sh && next"
        # must not run next.
        assert answered and child.wait(timeout=5) == (0 if approved else 1), output
        # What became of a refusal is said where it was typed.
        assert (b"Transaction cancelled." in output) != approved, output
        if redirect == "stdout":
            written = redirected.read_bytes()
            assert b"Auto XDP Transaction Summary" in written and b"eth-test" in written
            assert (b"Transaction cancelled." in written) != approved, written
            output += written
        assert (b"priv_init force=0" in output) == approved, output
    finally:
        os.close(master)
        child.kill()
        child.wait(timeout=5)


# replies: what the operator types at each question; none with a flag that
# approves in advance, which must not be asked even on a terminal.
@pytest.mark.parametrize(("flags", "replies", "status", "redirect", "controlling"), [
    ([], (b"y\n", b"y\n"), 0, None, False), ([], (b"y\n", b"n\n"), 1, None, False),
    ([], (b"y\n", b"\n"), 1, None, False),
    ([], (b"y\n", b"n\n"), 1, "stdout", False), ([], (b"y\n", b"y\n"), 0, "stdout", False),
    pytest.param([], (b"y\n", b"n\n"), 1, "stdout", True, marks=linux_terminal),
    (["--yes"], (), 0, None, False), (["--force"], (), 0, None, False), (["--yes"], (), 0, "stdout", False),
])
def test_settings_the_plan_could_not_state_are_put_to_the_operator(
    flags, replies, status, redirect, controlling, tmp_path,
):
    master, slave = pty.openpty()
    redirected = tmp_path / "redirected-output"
    prefix = 'exec 7<>"$1"\n' if controlling else ""
    prefix += 'exec >"$2"\n' if redirect else ""
    child = subprocess.Popen(
        ["bash", "-c", prefix + "shift 2\n" + RESOLVED_LATER, "bash", os.ttyname(slave), str(redirected),
         str(INSTALLER), *flags],
        cwd=tmp_path, start_new_session=True, stdin=slave, stdout=slave, stderr=slave,
    )
    os.close(slave)
    output = b""
    asked = 0
    try:
        while True:
            assert select.select([master], [], [], 5)[0], output
            try:
                chunk = os.read(master, 8192)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            output += chunk
            if output.count(b"[y/N]") > asked:
                assert asked < len(replies), output
                if asked == 0:
                    # Nothing the plan could not read is claimed by it.
                    assert b"Not known yet: interfaces, firewall policy" in output, output
                    assert b"eth-resolved" not in output and b"Enforce" not in output, output
                else:
                    # The terminal shows what the second answer is about.
                    assert b"eth-resolved" in output and b"Enforce configured rules" in output, output
                    assert b"not part of the approved plan" in output, output
                    assert b"reached the runtime" not in output, output
                os.write(master, replies[asked])
                asked += 1
        assert asked == len(replies) and child.wait(timeout=5) == status, output
        # A refusal is answered where it was typed, with what it leaves behind.
        assert (b"Transaction cancelled." in output) == (status == 1), output
        assert (b"the services were not changed" in output) == (status == 1), output
        if redirect:
            written = redirected.read_bytes()
            assert (b"Transaction cancelled." in written) == (status == 1), written
            output += written
        assert (b"reached the runtime, lock held" in output) == (status == 0), output
        if flags:
            # Nobody was asked; the log says what the plan had not covered.
            assert b"Not known yet: interfaces, firewall policy" in output, output
            assert b"eth-resolved" in output and b"Enforce configured rules" in output, output
            assert b"not part of the approved plan. Continuing because --yes or --force was given." in output
        # Declined is not failed: nothing of the runtime was created, and the
        # next run must find no lock.
        assert b"Transaction failed" not in output, output
        assert status == 0 or not ((tmp_path / "lock").exists() or (tmp_path / "runtime").exists())
    finally:
        os.close(master)
        child.kill()
        child.wait(timeout=5)
