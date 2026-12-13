#!/usr/bin/env bash
# auto-xdp-test-suite: unit

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]:-}")/../.." && pwd)
# shellcheck source=tests/bash/testlib.sh
source "$REPO_ROOT/tests/bash/testlib.sh"

test_discovers_functions_in_definition_order() (
    local tmpdir fixture output
    tmpdir=$(mktemp -d)
    fixture="$tmpdir/fixture.sh"
    {
        printf '#!/usr/bin/env bash\n'
        printf 'source %q\n' "$REPO_ROOT/tests/bash/testlib.sh"
        printf 'test_second_name() ( :; )\n'
        printf 'test_first_name() { :; }\n'
        printf 'run_discovered_tests "$0" "fixture"\n'
        printf 'finish_tests\n'
    } >"$fixture"

    output=$(bash "$fixture")
    assert_contains "$output" "[INFO] START fixture: second name" || return 1
    assert_contains "$output" "[INFO] PASS fixture: second name" || return 1
    assert_contains "$output" "[INFO] START fixture: first name" || return 1
    assert_contains "$output" "[INFO] PASS fixture: first name" || return 1
    assert_contains "$output" "[INFO] SUMMARY passed=2 failed=0 total=2"
)

test_rejects_a_test_program_without_tests() (
    local tmpdir fixture output status
    tmpdir=$(mktemp -d)
    fixture="$tmpdir/empty.sh"
    {
        printf '#!/usr/bin/env bash\n'
        printf 'source %q\n' "$REPO_ROOT/tests/bash/testlib.sh"
        printf 'run_discovered_tests "$0" "empty"\n'
        printf 'finish_tests\n'
    } >"$fixture"

    set +e
    output=$(bash "$fixture" 2>&1)
    status=$?
    set -e
    [[ $status -ne 0 ]] || return 1
    assert_contains "$output" "no test functions discovered"
)

test_finish_tests_fails_when_nothing_ran() (
    local tmpdir fixture output status
    tmpdir=$(mktemp -d)
    fixture="$tmpdir/none.sh"
    {
        printf '#!/usr/bin/env bash\n'
        printf 'source %q\n' "$REPO_ROOT/tests/bash/testlib.sh"
        printf 'finish_tests\n'
    } >"$fixture"

    set +e
    output=$(bash "$fixture" 2>&1)
    status=$?
    set -e
    [[ $status -ne 0 ]] || return 1
    assert_contains "$output" "no tests ran"
)

test_prints_info_and_warning_output_for_success() (
    local tmpdir fixture output
    tmpdir=$(mktemp -d)
    fixture="$tmpdir/output.sh"
    {
        printf '#!/usr/bin/env bash\n'
        printf 'source %q\n' "$REPO_ROOT/tests/bash/testlib.sh"
        printf 'test_output() ( printf "normal detail\\nwarning: expected warning\\n"; )\n'
        printf 'run_discovered_tests "$0" "fixture"\n'
        printf 'finish_tests\n'
    } >"$fixture"

    output=$(bash "$fixture")
    assert_contains "$output" "[INFO] OUTPUT normal detail" || return 1
    assert_contains "$output" "[WARNING] OUTPUT warning: expected warning"
)

test_failure_prints_command_context_and_complete_output() (
    local tmpdir fixture output status
    tmpdir=$(mktemp -d)
    fixture="$tmpdir/failure.sh"
    {
        printf '#!/usr/bin/env bash\n'
        printf 'source %q\n' "$REPO_ROOT/tests/bash/testlib.sh"
        printf 'test_failure() ( printf "first diagnostic\\nsecond diagnostic\\n"; return 7; )\n'
        printf 'run_discovered_tests "$0" "fixture"\n'
        printf 'finish_tests\n'
    } >"$fixture"

    set +e
    output=$(bash "$fixture" 2>&1)
    status=$?
    set -e
    [[ $status -ne 0 ]] || return 1
    assert_contains "$output" "[ERROR] FAIL fixture: failure" || return 1
    assert_contains "$output" "[ERROR] command: test_failure" || return 1
    assert_contains "$output" "[ERROR] exit_status: 7" || return 1
    assert_contains "$output" "[ERROR] working_directory:" || return 1
    assert_contains "$output" "[ERROR] captured_output_begin" || return 1
    assert_contains "$output" "[ERROR] | first diagnostic" || return 1
    assert_contains "$output" "[ERROR] | second diagnostic" || return 1
    assert_contains "$output" "[ERROR] captured_output_end"
)

test_unhandled_error_trap_prints_command_stack_and_environment() (
    local tmpdir fixture output status
    tmpdir=$(mktemp -d)
    fixture="$tmpdir/unhandled.sh"
    {
        printf '#!/usr/bin/env bash\n'
        printf 'set -Eeuo pipefail\n'
        printf 'source %q\n' "$REPO_ROOT/tests/bash/diagnostics.sh"
        printf 'enable_test_error_diagnostics\n'
        printf 'failing_stage() { false; }\n'
        printf 'failing_stage\n'
    } >"$fixture"

    set +e
    output=$(bash "$fixture" 2>&1)
    status=$?
    set -e
    [[ $status -ne 0 ]] || return 1
    assert_contains "$output" "[ERROR] UNHANDLED TEST COMMAND FAILURE" || return 1
    assert_contains "$output" "[ERROR] command: false" || return 1
    assert_contains "$output" "[ERROR] exit_status: 1" || return 1
    assert_contains "$output" "[ERROR] source:" || return 1
    assert_contains "$output" "[ERROR] host:" || return 1
    assert_contains "$output" "[ERROR] call_stack_begin" || return 1
    assert_contains "$output" "failing_stage" || return 1
    assert_contains "$output" "[ERROR] call_stack_end"
)

# A path variable added to a script without a place in use_test_install_paths
# would let tests read the machine's installation again.
test_test_install_paths_leave_no_installation_path_behind() (
    local checker="$TEST_WORK_DIR/check_paths.sh"
    # Variables are listed with the moved root replaced, so only a path of the
    # machine's own installation is left to find, wherever it is in a value.
    cat >"$checker" <<'EOF'
source "$1" >/dev/null 2>&1
# The script may have turned on errexit; a grep that finds nothing must not end
# the check before it prints that it ran.
set +e +u +o pipefail
trap - ERR EXIT
[[ "${!3}" == "$4" ]] || echo "sourcing $1 did not set $3 to $4"
source "$2"
use_test_install_paths
root=${INSTALL_ROOT%/usr/local/lib/auto_xdp}
[[ "$root" == "$TEST_WORK_DIR"/install.* ]] || echo "INSTALL_ROOT outside the work directory: $INSTALL_ROOT"
# BASH_ARGV holds this checker's own arguments.
dump=$(declare -p | grep -v '^declare -[a-zA-Z]* BASH_ARG[VC]=')
dump=${dump//"$root"/MOVED}
printf '%s\n' "$dump" |
    grep -E '(^|[^[:alnum:]_./-])(/etc/auto_xdp|/usr/local/lib/auto_xdp|/usr/local/bin/axdp|/var/run/auto_xdp|/run/auto_xdp|/sys/fs/bpf/xdp_fw|/etc/systemd/system|/etc/init\.d)([^[:alnum:]_.-]|$)'
find "$root" -mindepth 1 | sed 's/^/created by the helper: /'
echo "checked"
EOF
    local script default output
    for script in setup_xdp.sh:INSTALL_ROOT=/usr/local/lib/auto_xdp \
            axdp:INSTALL_ROOT=/usr/local/lib/auto_xdp \
            runtime/auto_xdp_runtime_common.sh:AUTO_XDP_RUNTIME_COMMON_DIR="$REPO_ROOT/runtime" \
            runtime/auto_xdp_start.sh:CONFIG_FILE=/etc/auto_xdp/auto_xdp.env; do
        default=${script#*:}
        script=${script%%:*}
        output=$(bash "$checker" "$REPO_ROOT/$script" "$REPO_ROOT/tests/bash/testlib.sh" \
            "${default%%=*}" "${default#*=}" 2>&1) || true
        assert_eq "$output" "checked" "$script" || return 1
    done
    local variable
    for variable in "${TEST_INSTALL_PATH_VARIABLES[@]}"; do
        unset "$variable"
    done
    use_test_install_paths
    for variable in "${TEST_INSTALL_PATH_VARIABLES[@]}"; do
        [[ "${!variable:-}" == "$TEST_WORK_DIR"/install.* ]] || {
            printf '%s is not moved: [%s]\n' "$variable" "${!variable:-}"
            return 1
        }
    done
)

test_each_test_gets_a_work_directory_that_is_removed_after_it() (
    local record="$TEST_WORK_DIR/inner-work-dir" inner
    note_work_dir() {
        printf '%s\n' "$TEST_WORK_DIR" >"$record"
        touch "$TEST_WORK_DIR/left-by-the-test"
    }
    run_test "inner" note_work_dir >/dev/null 2>&1
    inner=$(<"$record")
    [[ -n "$inner" && "$inner" != "$TEST_WORK_DIR" ]] || {
        printf 'the inner test did not get a work directory of its own: [%s]\n' "$inner"
        return 1
    }
    [[ ! -e "$inner" ]] || {
        printf 'run_test left %s behind\n' "$inner"
        return 1
    }
)

test_test_install_paths_stop_a_test_without_a_work_directory() (
    local output
    output=$(
        exec 2>&1
        unset TEST_WORK_DIR
        use_test_install_paths
        echo "kept running with INSTALL_ROOT=${INSTALL_ROOT:-}"
    ) || true
    assert_contains "$output" "no test work directory" || return 1
    [[ "$output" != *"kept running"* ]] || {
        printf 'the helper let the test go on: %s\n' "$output"
        return 1
    }
)

run_discovered_tests "${BASH_SOURCE[0]}" "testlib"
finish_tests
