#!/usr/bin/env bash

set -uo pipefail

TESTS_RUN=0
TESTS_FAILED=0

listener_resolver() {
    # A runner's child process inherits its service cgroup; use that identity
    # before falling back to the process name, as runtime discovery does.
    python3 - "$1" <<'PY'
from pathlib import Path
import sys

process = Path('/proc') / str(int(sys.argv[1]))
for line in (process / 'cgroup').read_text().splitlines():
    for component in reversed(line.rsplit(':', 1)[-1].split('/')):
        if component.endswith('.service'):
            print('systemd_unit', component)
            raise SystemExit(0)
name = (process / 'comm').read_text().strip()
if not name:
    raise SystemExit('listener process identity is unavailable')
print('process_name', name)
PY
}

test_log_info() {
    printf '[INFO] %s\n' "$*"
}

test_log_warning() {
    printf '[WARNING] %s\n' "$*"
}

test_log_error() {
    printf '[ERROR] %s\n' "$*" >&2
}

_test_format_command() {
    local argument="" quoted="" rendered=""
    for argument in "$@"; do
        printf -v quoted '%q' "$argument"
        rendered+="${rendered:+ }$quoted"
    done
    printf '%s\n' "$rendered"
}

_test_emit_success_output() {
    local output="$1" line=""
    [[ -n "$output" ]] || return 0
    while IFS= read -r line || [[ -n "$line" ]]; do
        case "$line" in
            *[Ww][Aa][Rr][Nn][Ii][Nn][Gg]*|[Ss][Kk][Ii][Pp]:*)
                test_log_warning "OUTPUT $line"
                ;;
            *)
                test_log_info "OUTPUT $line"
                ;;
        esac
    done <<<"$output"
}

_test_emit_failure_diagnostics() {
    local name="$1" status="$2" command_line="$3" output="$4" line=""
    test_log_error "FAIL $name"
    test_log_error "command: $command_line"
    test_log_error "exit_status: $status"
    test_log_error "working_directory: $PWD"
    test_log_error "bash_version: ${BASH_VERSION:-unknown}"
    if [[ -n "$output" ]]; then
        test_log_error "captured_output_begin"
        while IFS= read -r line || [[ -n "$line" ]]; do
            test_log_error "| $line"
        done <<<"$output"
        test_log_error "captured_output_end"
    else
        test_log_error "captured_output: <empty>"
    fi
}

run_test() {
    local name="$1"
    shift

    TESTS_RUN=$((TESTS_RUN + 1))

    local output=""
    local status=0
    local had_errexit=0
    local command_line=""
    local work_dir=""

    command_line=$(_test_format_command "$@")
    test_log_info "START $name"
    test_log_info "command: $command_line"

    if [[ $- == *e* ]]; then
        had_errexit=1
        set +e
    fi

    # Each test gets a work directory of its own, removed when it ends.
    work_dir=$(mktemp -d "${TMPDIR:-/tmp}/auto-xdp-test.XXXXXX") || work_dir=""
    output=$(export TEST_WORK_DIR="$work_dir"; "$@" 2>&1)
    status=$?
    if [[ -n "$work_dir" ]]; then
        chmod -R u+rwx "$work_dir" 2>/dev/null
        rm -rf "$work_dir"
    fi

    if [[ $had_errexit -eq 1 ]]; then
        set -e
    fi

    if [[ $status -eq 0 ]]; then
        _test_emit_success_output "$output"
        test_log_info "PASS $name"
        return 0
    fi

    TESTS_FAILED=$((TESTS_FAILED + 1))
    _test_emit_failure_diagnostics "$name" "$status" "$command_line" "$output"
    return 0
}

discover_test_functions() {
    sed -nE \
        's/^[[:space:]]*(test_[[:alnum:]_]+)\(\)[[:space:]]*[({].*/\1/p' \
        "$1"
}

run_discovered_tests() {
    local source_file="$1"
    local label_prefix="${2:-}"
    local function_name="" label=""
    local discovered=0

    while IFS= read -r function_name; do
        [[ -n "$function_name" ]] || continue
        if ! declare -F "$function_name" >/dev/null 2>&1; then
            TESTS_FAILED=$((TESTS_FAILED + 1))
            test_log_error "discovered test function is not loaded: $function_name"
            test_log_error "source_file: $source_file"
            continue
        fi

        label="${function_name#test_}"
        label="${label//_/ }"
        [[ -n "$label_prefix" ]] && label="${label_prefix}: ${label}"
        run_test "$label" "$function_name"
        discovered=$((discovered + 1))
    done < <(discover_test_functions "$source_file")

    if [[ $discovered -eq 0 ]]; then
        TESTS_FAILED=$((TESTS_FAILED + 1))
        test_log_error "no test functions discovered in $source_file"
    fi
}

assert_eq() {
    local actual="${1-}"
    local expected="${2-}"
    local message="${3:-}"

    if [[ "$actual" == "$expected" ]]; then
        return 0
    fi

    printf 'expected [%s], got [%s]' "$expected" "$actual"
    if [[ -n "$message" ]]; then
        printf ' (%s)' "$message"
    fi
    printf '\n'
    return 1
}

assert_contains() {
    local haystack="${1-}"
    local needle="${2-}"
    local message="${3:-}"

    if [[ "$haystack" == *"$needle"* ]]; then
        return 0
    fi

    printf 'missing substring [%s]' "$needle"
    if [[ -n "$message" ]]; then
        printf ' (%s)' "$message"
    fi
    printf '\n'
    printf 'haystack was:\n%s\n' "$haystack"
    return 1
}

assert_file_contains() {
    local file="$1"
    local needle="$2"
    local message="${3:-}"

    [[ -f "$file" ]] || {
        printf 'missing file [%s]\n' "$file"
        return 1
    }

    local content
    content=$(<"$file")
    assert_contains "$content" "$needle" "$message"
}

# The installation paths of setup_xdp.sh, axdp and the runtime library, named
# by the variables that hold them. use_test_install_paths moves each of them;
# a test checks that sourcing the scripts leaves no other variable pointing at
# the machine's own installation.
TEST_INSTALL_PATH_VARIABLES=(
    INSTALL_ROOT RELEASES_DIR CURRENT_LINK INSTALL_DIR PYTHON_LIB_DIR AUTO_XDP_PACKAGE_DIR
    SYNC_SCRIPT RELAY_SCRIPT RUNNER_SCRIPT BPF_HELPER_INSTALLED XDP_OBJ_INSTALLED
    SYNCOOKIE_OBJ_INSTALLED TC_SYNCOOKIE_OBJ_INSTALLED TC_EGRESS_OBJ_INSTALLED LISTENER_OBJ_INSTALLED SOCK_STATE_OBJ_INSTALLED
    CONFIG_DIR CONFIG_FILE TOML_CONFIG INSTALL_TRANSACTION_FILE MACHINE_STATE RUNTIME_STATE
    APPROVAL_STORE RELAY_GROUP_MARKER HANDLERS_DIR
    RUN_STATE_DIR INSTALL_LOCK_DIR BPF_PIN_DIR AXDP_CMD SYSTEMD_UNIT_DIR OPENRC_INIT_DIR
)

# Point every installation path into an empty directory of its own, so a test
# sees a machine without Auto XDP (as CI does) and never reads or changes the
# installation of the machine running it. Call it right after sourcing the
# script under test; a test that needs a path of its own sets it afterwards.
# It needs the work directory run_test gives each test, and stops the test
# when there is none rather than fall back to the real paths.
use_test_install_paths() {
    if [[ -z "${TEST_WORK_DIR:-}" || ! -d "$TEST_WORK_DIR" ]]; then
        printf 'use_test_install_paths: no test work directory; run the test with run_test\n' >&2
        exit 1
    fi
    local root
    root=$(mktemp -d "$TEST_WORK_DIR/install.XXXXXX") || exit 1
    INSTALL_ROOT="$root/usr/local/lib/auto_xdp"
    RELEASES_DIR="$INSTALL_ROOT/releases"
    CURRENT_LINK="$INSTALL_ROOT/current"
    INSTALL_DIR="$CURRENT_LINK"
    PYTHON_LIB_DIR="$INSTALL_DIR/python"
    AUTO_XDP_PACKAGE_DIR="$PYTHON_LIB_DIR/auto_xdp"
    SYNC_SCRIPT="$INSTALL_DIR/xdp_port_sync.py"
    RELAY_SCRIPT="$INSTALL_DIR/pkt_relay.py"
    RUNNER_SCRIPT="$INSTALL_DIR/auto_xdp_start.sh"
    BPF_HELPER_INSTALLED="$INSTALL_DIR/auto_xdp_bpf_helpers.py"
    XDP_OBJ_INSTALLED="$INSTALL_DIR/xdp_firewall.o"
    SYNCOOKIE_OBJ_INSTALLED="$INSTALL_DIR/xdp_syncookie.o"
    TC_SYNCOOKIE_OBJ_INSTALLED="$INSTALL_DIR/tc_syncookie_handoff.o"
    TC_EGRESS_OBJ_INSTALLED="$INSTALL_DIR/tc_egress_dispatch.o"
    LISTENER_OBJ_INSTALLED="$INSTALL_DIR/listener_watch.o"
    SOCK_STATE_OBJ_INSTALLED="$INSTALL_DIR/sock_state_track.o"
    CONFIG_DIR="$root/etc/auto_xdp"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    INSTALL_TRANSACTION_FILE="$CONFIG_DIR/install-transaction.json"
    MACHINE_STATE="$CONFIG_DIR/machine-state.json"
    RUNTIME_STATE="$CONFIG_DIR/runtime-state.json"
    APPROVAL_STORE="$CONFIG_DIR/approval_requests.json"
    RELAY_GROUP_MARKER="$CONFIG_DIR/.relay-group-created"
    HANDLERS_DIR="$CONFIG_DIR/handlers"
    RUN_STATE_DIR="$root/run/auto_xdp"
    INSTALL_LOCK_DIR="$RUN_STATE_DIR/install.lock"
    BPF_PIN_DIR="$root/sys/fs/bpf/xdp_fw"
    AXDP_CMD="$root/usr/local/bin/axdp"
    SYSTEMD_UNIT_DIR="$root/etc/systemd/system"
    OPENRC_INIT_DIR="$root/etc/init.d"
}

finish_tests() {
    if [[ $TESTS_FAILED -ne 0 ]]; then
        test_log_error "SUMMARY failed=$TESTS_FAILED total=$TESTS_RUN"
        return 1
    fi
    if [[ $TESTS_RUN -eq 0 ]]; then
        test_log_error "SUMMARY failed=0 total=0"
        test_log_error "no tests ran"
        return 1
    fi

    test_log_info "SUMMARY passed=$TESTS_RUN failed=0 total=$TESTS_RUN"
}
