#!/usr/bin/env bash
# auto-xdp-test-suite: component

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]:-}")/../.." && pwd)
BASE_PATH="${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"
# shellcheck source=tests/bash/testlib.sh
source "$REPO_ROOT/tests/bash/testlib.sh"

# NOTE: stats/ports formatting, flag parsing, and csv helpers migrated to
# Python (auto_xdp/admin/cli.py); covered by tests/python/test_admin_cli.py.

test_run_log_level_reads_and_updates_config() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    TOML_CONFIG="$tmpdir/config.toml"
    PYTHON_LIB_DIR="$REPO_ROOT"
    require_root() { :; }
    cat >"$TOML_CONFIG" <<'EOF_CFG'
[daemon]
log_level = "info"
EOF_CFG

    PATH="$tmpdir/empty-bin:$BASE_PATH"
    mkdir -p "$tmpdir/empty-bin"
    reload_daemon() { :; }

    assert_eq "$(run_log_level)" "info" || return 1

    local output
    output=$(run_log_level DEBUG 2>&1) || return 1
    assert_contains "$output" "daemon.log_level=debug" || return 1
    assert_file_contains "$TOML_CONFIG" "[daemon]"
    assert_file_contains "$TOML_CONFIG" 'log_level = "debug"'
)

test_run_under_attack_reads_and_updates_config() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    TOML_CONFIG="$tmpdir/config.toml"
    PYTHON_LIB_DIR="$REPO_ROOT"
    require_root() { :; }
    cat >"$TOML_CONFIG" <<'EOF_CFG'
[under_attack]
enabled = false
EOF_CFG

    PATH="$tmpdir/empty-bin:$BASE_PATH"
    mkdir -p "$tmpdir/empty-bin"
    reload_daemon() { :; }

    assert_eq "$(run_under_attack)" "off" || return 1

    local output
    output=$(run_under_attack on 2>&1) || return 1
    assert_contains "$output" "under_attack.enabled=true" || return 1
    assert_file_contains "$TOML_CONFIG" "[under_attack]"
    assert_file_contains "$TOML_CONFIG" "enabled = true"
)

test_main_dispatches_under_attack_command() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local called=""
    run_under_attack() {
        called="yes:$*"
    }

    main under-attack on || return 1
    assert_eq "$called" "yes:on"
)

test_handler_catalog_wrapper_forwards_arguments_and_tui_directory() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    local called="" arguments=""
    require_admin_cli_runtime() { called="$1"; }
    run_admin_config() { arguments="$*"; }
    main handler install '/tmp/my handler.c' --name example --kind udp --target 1234 || return 1
    assert_eq "$called" handler || return 1
    assert_eq "$arguments" 'handler install /tmp/my handler.c --name example --kind udp --target 1234' || return 1
    HANDLERS_DIR='/tmp/custom handlers'
    run_py_module() { printf '%s\n' "$@"; }
    local output
    output=$(run_tui) || return 1
    assert_contains "$output" '--handlers-dir' || return 1
    assert_contains "$output" '/tmp/custom handlers'
)

test_main_dispatches_integrated_policy_commands() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local calls=""
    run_exposure() { calls+="discover:$*|"; }
    run_allow() { calls+="allow:$*|"; }
    run_deny() { calls+="deny:$*|"; }
    run_mode() { calls+="mode:$*|"; }

    main discover || return 1
    main allow paper.service tcp/25565 --profile minecraft || return 1
    main deny paper.service tcp/25565 || return 1
    main mode enforce || return 1
    assert_eq "$calls" "discover:|allow:paper.service tcp/25565 --profile minecraft|deny:paper.service tcp/25565|mode:enforce|"
)

test_enable_refuses_ungranted_remote_ssh() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    TOML_CONFIG="$tmpdir/config.toml"
    : > "$TOML_CONFIG"
    PYTHON_LIB_DIR="$REPO_ROOT"
    require_root() { :; }
    run_admin_config() {
        printf '%s\n' "$*" >> "$tmpdir/calls"
        [[ "$*" != "check-ingress tcp/22 203.0.113.2" ]]
    }
    SSH_CONNECTION="198.51.100.4 40000 203.0.113.2 22"
    local output status
    output=$(run_enable 2>&1)
    status=$?
    [[ $status -ne 0 ]] || return 1
    assert_contains "$output" "current SSH listener has no matching grant" || return 1
    # Refused before anything was changed.
    assert_eq "$(cat "$tmpdir/calls")" "check-ingress tcp/22 203.0.113.2"
)

# Lay out /proc the way `sudo axdp enable` over SSH looks: sudo dropped
# SSH_CONNECTION, the login shell above it still has it.
_fake_ssh_ancestry() {
    local proc="$1" ssh_connection="$2"
    mkdir -p "$proc/$$" "$proc/700" "$proc/600"
    printf '%s (axdp) S 700 %s %s 34816 -1 0\n' "$$" "$$" "$$" > "$proc/$$/stat"
    printf 'SUDO_USER=op\0HOME=/root\0' > "$proc/$$/environ"
    printf '700 (sudo) S 600 700 600 34816 -1 0\n' > "$proc/700/stat"
    printf 'HOME=/home/op\0' > "$proc/700/environ"
    printf '600 (bash) S 1 600 600 34816 -1 0\n' > "$proc/600/stat"
    if [[ -n "$ssh_connection" ]]; then
        printf 'HOME=/home/op\0SSH_CONNECTION=%s\0TERM=xterm\0' "$ssh_connection" > "$proc/600/environ"
    else
        printf 'HOME=/home/op\0TERM=xterm\0' > "$proc/600/environ"
    fi
}

test_remote_ssh_guard_finds_the_session_behind_sudo() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir verdict output status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    TOML_CONFIG="$tmpdir/config.toml"
    : > "$TOML_CONFIG"
    PYTHON_LIB_DIR="$REPO_ROOT"
    AUTO_XDP_PROC_ROOT="$tmpdir/proc"
    # run_enable --force below must not reach for the live marker under /run.
    RUN_STATE_DIR="$tmpdir/run"
    mkdir -p "$RUN_STATE_DIR"
    require_root() { :; }
    run_admin_config() {
        printf '%s\n' "$*" >> "$tmpdir/explained"
        [[ "$*" != "check-ingress tcp/2222 203.0.113.2" ]] || return "$verdict"
    }
    # The suite itself may run inside an SSH session.
    unset SSH_CONNECTION

    _fake_ssh_ancestry "$AUTO_XDP_PROC_ROOT" "198.51.100.4 40000 203.0.113.2 2222"
    verdict=1
    output=$(run_enable 2>&1)
    status=$?
    assert_eq "$status" 1 "$output" || return 1
    assert_contains "$output" "current SSH listener has no matching grant" || return 1
    assert_eq "$(cat "$tmpdir/explained")" "check-ingress tcp/2222 203.0.113.2" || return 1

    verdict=0
    remote_access_is_granted || { printf 'granted listener was refused\n'; return 1; }

    # An inherited value still decides before any ancestor is consulted.
    : > "$tmpdir/explained"
    SSH_CONNECTION="198.51.100.4 40000 192.0.2.7 22" remote_access_is_granted
    assert_eq "$(cat "$tmpdir/explained")" "check-ingress tcp/22 192.0.2.7" || return 1

    local malformed
    for malformed in "garbage" "198.51.100.4 40000 203.0.113.2 ssh" "198.51.100.4 40000 203.0.113.2 2222 x" \
            "198.51.100.4 40000 sshd.example 2222"; do
        rm -rf "$AUTO_XDP_PROC_ROOT"
        : > "$tmpdir/explained"
        _fake_ssh_ancestry "$AUTO_XDP_PROC_ROOT" "$malformed"
        if output=$(remote_access_is_granted 2>&1); then
            printf 'malformed SSH_CONNECTION [%s] passed the guard\n' "$malformed"
            return 1
        fi
        assert_contains "$output" "malformed" || return 1
        assert_eq "$(cat "$tmpdir/explained")" "" || return 1
    done

    # No SSH session anywhere: local use is not blocked and nothing is looked up.
    rm -rf "$AUTO_XDP_PROC_ROOT"
    _fake_ssh_ancestry "$AUTO_XDP_PROC_ROOT" ""
    remote_access_is_granted || { printf 'local session was refused\n'; return 1; }
    assert_eq "$(cat "$tmpdir/explained")" "" || return 1

    # --force never consults the guard.
    remote_access_is_granted() { printf 'guard consulted\n' >> "$tmpdir/explained"; return 1; }
    run_service_cmd() { return 1; }
    run_enable --force >/dev/null 2>&1
    assert_eq "$(cat "$tmpdir/explained")" "policy mode enforce
policy mode audit"
)

test_remote_ssh_guard_requires_every_reported_listener() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    # Not `session`: the guard's own local of that name would shadow it.
    local reported
    # The verdict is the exit status alone: the zone of the address decides,
    # and that is not something to read back out of printed text.
    run_admin_config() {
        printf 'ALLOW\n'
        case "$*" in
            "check-ingress tcp/22 203.0.113.2"|"check-ingress tcp/22 2001:db8::2") return 0 ;;
            *) return 1 ;;
        esac
    }
    run_admin_runtime() { [[ "$reported" != fail ]] && printf '%b' "$reported"; }

    reported='listener 203.0.113.2 22\n';  remote_access_is_granted >/dev/null || return 1
    reported='none\n';                     remote_access_is_granted >/dev/null || return 1
    reported='listener 203.0.113.2 22\nlistener 2001:db8::2 22\n'
    remote_access_is_granted >/dev/null || return 1
    # Same port, but reached through an address whose zone has no grant.
    reported='listener 203.0.113.2 22\nlistener 100.64.0.5 22\n'
    ! remote_access_is_granted >/dev/null || return 1
    reported='listener 203.0.113.2 2222\nlistener 203.0.113.2 22\n'
    ! remote_access_is_granted >/dev/null || return 1
    reported='unknown\n';                  ! remote_access_is_granted >/dev/null || return 1
    reported='port 22\n';                  ! remote_access_is_granted >/dev/null || return 1
    reported='listener 203.0.113.2 ssh\n'; ! remote_access_is_granted >/dev/null || return 1
    reported='listener 203.0.113.2 22 22\n'; ! remote_access_is_granted >/dev/null || return 1
    reported='listener 22\n';              ! remote_access_is_granted >/dev/null || return 1
    reported='';                           ! remote_access_is_granted >/dev/null || return 1
    reported=fail;                         ! remote_access_is_granted >/dev/null
)

test_service_command_propagates_primary_daemon_failure() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    SYSTEMD_RUN_DIR="$tmpdir"
    RUN_STATE_DIR="$tmpdir"
    systemctl() {
        [[ "$1" == "list-unit-files" ]] && return 0
        [[ "$2" == "$RELAY_SERVICE_NAME" ]]
    }

    run_service_cmd restart
    [[ $? -ne 0 ]]
)

# The relay unit is PartOf the sync service, so systemd restarts a running
# relay together with it. A restart of its own on top started the relay twice
# per command, and systemd refuses a unit its sixth start in ten seconds:
# `axdp restart`, `axdp enable` and `axdp mode enforce` in a row left the relay
# failed. `start` adds nothing to a relay that is already being restarted and
# starts one that was not running.
test_restart_does_not_restart_the_relay_a_second_time() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir action
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    SYSTEMD_RUN_DIR="$tmpdir"
    RUN_STATE_DIR="$tmpdir"
    systemctl() {
        case "$1" in list-unit-files|is-active) return 0 ;; esac
        printf '%s\n' "$*" >> "$tmpdir/calls"
    }

    run_service_cmd restart || return 1
    assert_eq "$(cat "$tmpdir/calls")" \
        "restart $SERVICE_NAME"$'\n'"start $RELAY_SERVICE_NAME" "restart" || return 1
    for action in start stop status; do
        : > "$tmpdir/calls"
        run_service_cmd "$action" || return 1
        assert_eq "$(cat "$tmpdir/calls")" \
            "$action $SERVICE_NAME"$'\n'"$action $RELAY_SERVICE_NAME" "$action" || return 1
    done
)

# The relay unit comes with the installer. The hint names the run that shows
# its plan and asks: --force would also answer every other question of the
# installer and stop irqbalance.
test_missing_relay_service_hint_names_the_plain_installer() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    SYSTEMD_RUN_DIR="$tmpdir"
    RUN_STATE_DIR="$tmpdir"
    systemctl() { [[ "$1" != "list-unit-files" ]]; }
    output=$(run_service_cmd status 2>&1) || return 1
    assert_eq "$output" "Relay service not installed yet. Re-run setup_xdp.sh to install ${RELAY_SERVICE_NAME}." "systemd" || return 1

    SYSTEMD_RUN_DIR="$tmpdir/absent"
    rc-service() { [[ "$1" == "$SERVICE_NAME" ]]; }
    output=$(run_service_cmd status 2>&1) || return 1
    assert_eq "$output" "Relay service not installed yet. Re-run setup_xdp.sh to install ${RELAY_SERVICE_NAME}." "OpenRC"
)

test_operator_start_and_restart_release_the_held_fallback() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir action running=0
    tmpdir=$(mktemp -d)
    SYSTEMD_RUN_DIR="$tmpdir"
    RUN_STATE_DIR="$tmpdir/run"
    mkdir -p "$RUN_STATE_DIR"
    _log_call() {
        if [[ -e "$RUN_STATE_DIR/xdp_fallback" ]]; then
            printf '%s:held\n' "$1" >>"$tmpdir/calls"
        else
            printf '%s:released\n' "$1" >>"$tmpdir/calls"
        fi
    }
    systemctl() {
        if [[ "$1" == "is-active" ]]; then [[ $running -eq 1 ]]; return; fi
        [[ "$2" == "$SERVICE_NAME" ]] || return 0
        _log_call "$1"
    }
    _run_actions() {
        : >"$tmpdir/calls"
        for action in "$@"; do
            touch "$RUN_STATE_DIR/xdp_fallback"
            run_service_cmd "$action" >/dev/null 2>&1 || return 1
        done
    }

    # The launcher keeps an automatic nftables fallback while this marker
    # exists. Only a start the operator asked for removes it, and does so
    # before the service manager runs the launcher.
    _run_actions status stop start restart || return 1
    assert_eq "$(cat "$tmpdir/calls")" $'status:held\nstop:held\nstart:released\nrestart:released' || return 1

    # `start` on a running service starts no launcher. Released there, the
    # attempt would be made by the next automatic restart.
    running=1
    _run_actions start restart || return 1
    assert_eq "$(cat "$tmpdir/calls")" $'start:held\nrestart:released' || return 1

    # The same under OpenRC, which reports a running service through status.
    SYSTEMD_RUN_DIR="$tmpdir/absent"
    rc-service() {
        [[ "$1" == "$SERVICE_NAME" ]] || return 0
        if [[ "$2" == "status" ]]; then [[ $running -eq 1 ]]; return; fi
        _log_call "$2"
    }
    _run_actions start restart || return 1
    assert_eq "$(cat "$tmpdir/calls")" $'start:held\nrestart:released' || return 1
    running=0
    _run_actions stop start || return 1
    assert_eq "$(cat "$tmpdir/calls")" $'stop:held\nstart:released' || return 1
    SYSTEMD_RUN_DIR="$tmpdir"

    # Nothing to release, and a state directory that does not exist, are fine.
    RUN_STATE_DIR="$tmpdir/absent"
    run_service_cmd restart >/dev/null 2>&1 || return 1

    # A marker that cannot be removed does not stop the command either: axdp
    # runs under set -e. (chmod does not bind root.)
    [[ ${EUID:-$(id -u)} -ne 0 ]] || return 0
    RUN_STATE_DIR="$tmpdir/run"
    touch "$RUN_STATE_DIR/xdp_fallback"
    chmod 555 "$RUN_STATE_DIR"
    ( set -e; run_service_cmd restart >/dev/null 2>&1 )
    action=$?
    chmod 755 "$RUN_STATE_DIR"
    assert_eq "$action" 0
)

test_enable_failure_restores_audit_discovery() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir calls="" output status
    tmpdir=$(mktemp -d)
    TOML_CONFIG="$tmpdir/config.toml"
    : > "$TOML_CONFIG"
    RUN_STATE_DIR="$tmpdir/run"
    mkdir -p "$RUN_STATE_DIR"
    echo 4242 > "$RUN_STATE_DIR/backend_settled"
    require_root() { :; }
    remote_access_is_granted() { return 0; }
    run_admin_config() { calls+="config:$*|"; }
    run_service_cmd() {
        calls+="service:$*|"
        [[ "$1" != "restart" ]]
    }

    run_enable >/dev/null 2>&1
    [[ $? -ne 0 ]] || return 1
    assert_eq "$calls" "config:policy mode enforce|service:restart|config:policy mode audit|service:start|" || return 1
    [[ ! -e "$RUN_STATE_DIR/backend_settled" ]] || return 1

    # A marker that cannot be cleared stops enable while the policy is still
    # untouched: past that point a failure would leave enforce in the config
    # with the running daemon in audit and no rollback.
    run_admin_config() { printf 'config:%s\n' "$*" >> "$tmpdir/calls"; }
    run_service_cmd() { printf 'service:%s\n' "$*" >> "$tmpdir/calls"; }
    rm() { printf 'rm: cannot remove %s\n' "${!#}" >&2; return 1; }
    output=$( (set -e; run_enable) 2>&1 )
    status=$?
    unset -f rm
    assert_eq "$status" 1 "$output" || return 1
    assert_contains "$output" "Enable failed: cannot clear $RUN_STATE_DIR/backend_settled; policy mode left unchanged." || return 1
    [[ ! -e "$tmpdir/calls" ]] || { printf 'enable went on without clearing the marker:\n%s\n' "$(cat "$tmpdir/calls")"; return 1; }
)

test_enable_reports_the_backend_the_launcher_settled_on() (
    local scenario
    for scenario in xdp fallback nftables unhealthy unsettled; do
        (
            source "$REPO_ROOT/axdp"
            use_test_install_paths
            set +e
            local tmpdir attempts=0 output status
            # A cold XDP load alone took about 15 s on a 2-vCPU host and a
            # fallback comes on top of it; the earlier 40 s was too tight.
            assert_eq "$ENABLE_TIMEOUT" 90 "default enable timeout" || exit 1
            tmpdir=$(mktemp -d)
            trap 'rm -rf "$tmpdir"' EXIT
            TOML_CONFIG="$tmpdir/config.toml"
            touch "$TOML_CONFIG"
            RUN_STATE_DIR="$tmpdir/run"
            AUTO_XDP_PROC_ROOT="$tmpdir/proc"
            mkdir -p "$RUN_STATE_DIR" "$AUTO_XDP_PROC_ROOT/4242"
            # Left by the launch that enable replaces; that process is still listed.
            echo 4242 > "$RUN_STATE_DIR/backend_settled"
            require_root() { :; }
            remote_access_is_granted() { return 0; }
            run_admin_config() {
                printf 'config:%s\n' "$*" >> "$tmpdir/calls"
                [[ "$*" != 'policy mode' ]] || printf 'enforce\n'
            }
            run_service_cmd() {
                printf 'service:%s\n' "$*" >> "$tmpdir/calls"
                [[ "$1" != restart || ! -e "$RUN_STATE_DIR/backend_settled" ]] \
                    || printf 'restart saw the previous marker\n' >> "$tmpdir/calls"
                [[ "$1" != status ]] || printf 'pager:%s:%s\n' "${SYSTEMD_PAGER:-}" "${PAGER:-}" >> "$tmpdir/calls"
            }
            run_admin_runtime() { printf 'runtime:%s\n' "$*" >> "$tmpdir/calls"; }
            # What the previous launch left behind looks healthy until the
            # launcher has settled; it must never be the reported backend.
            run_backend() {
                if (( attempts < 2 )) || [[ "$scenario" == unsettled ]]; then
                    printf 'Backend   : leftover\nPreferred : auto\nHealth    : healthy\n'
                    return 0
                fi
                if (( attempts == 2 )) || [[ "$scenario" == unhealthy ]]; then
                    printf 'Health    : degraded\n'
                    return 1
                fi
                case "$scenario" in
                    xdp) printf 'Backend   : xdp\nPreferred : auto\nHealth    : healthy\n' ;;
                    fallback) printf 'Backend   : nftables\nPreferred : auto\nHealth    : healthy\nFallback  : XDP load failed\n' ;;
                    nftables) printf 'Backend   : nftables\nPreferred : nftables\nHealth    : healthy\n' ;;
                esac
            }
            sleep() {
                attempts=$((attempts + 1))
                if [[ "$scenario" == unsettled ]]; then
                    # A launcher that settled and died again is not a running backend.
                    echo 4244 > "$RUN_STATE_DIR/backend_settled"
                elif (( attempts == 2 )); then
                    mkdir -p "$AUTO_XDP_PROC_ROOT/4243"
                    echo 4243 > "$RUN_STATE_DIR/backend_settled"
                fi
                if (( attempts >= 4 )); then
                    SECONDS=$((SECONDS + ENABLE_TIMEOUT))
                fi
                echo "$attempts" > "$tmpdir/attempts"
            }
            output=$(run_enable --force 2>&1)
            status=$?
            [[ "$output" != *"restart saw the previous marker"* ]] || exit 1
            case "$scenario" in
                unhealthy|unsettled)
                    assert_eq "$status" 1 "$output" || exit 1
                    [[ "$output" != *'Auto XDP enforcement enabled.'* ]] || exit 1
                    # Given up as soon as ENABLE_TIMEOUT seconds had passed.
                    assert_eq "$(cat "$tmpdir/attempts")" 4 "polls before the timeout" || exit 1
                    if [[ "$scenario" == unhealthy ]]; then
                        assert_contains "$output" "backend did not become healthy within $ENABLE_TIMEOUT seconds" || exit 1
                        assert_contains "$output" 'Health    : degraded' || exit 1
                    else
                        assert_contains "$output" "launcher did not finish selecting a backend within $ENABLE_TIMEOUT seconds" || exit 1
                        # The leftover is shown for diagnosis, never as the result.
                        assert_contains "$output" $'not selected by this launch):\nBackend   : leftover' || exit 1
                    fi
                    assert_file_contains "$tmpdir/calls" 'pager:cat:cat' || exit 1
                    assert_file_contains "$tmpdir/calls" $'config:policy mode audit\nservice:stop\nruntime:deactivate\nservice:start' || exit 1
                    ;;
                *)
                    assert_eq "$status" 0 "$output" || exit 1
                    assert_contains "$output" 'Auto XDP enforcement enabled.' || exit 1
                    [[ "$output" != *leftover* && "$output" != *degraded* ]] || {
                        printf 'reported a backend the launcher had not settled on:\n%s\n' "$output"
                        exit 1
                    }
                    assert_eq "$(cat "$tmpdir/calls")" $'config:policy mode enforce\nservice:restart' || exit 1
                    case "$scenario" in
                        xdp)
                            assert_contains "$output" 'Backend   : xdp' || exit 1
                            [[ "$output" != *'Note:'* ]] || exit 1
                            ;;
                        fallback)
                            assert_contains "$output" 'Note: XDP is not active. Backend preference "auto" settled on the nftables fallback.' || exit 1
                            assert_contains "$output" 'Fallback  : XDP load failed' || exit 1
                            ;;
                        nftables)
                            assert_contains "$output" 'Backend   : nftables' || exit 1
                            [[ "$output" != *'Note:'* ]] || exit 1
                            ;;
                    esac
                    ;;
            esac
        ) || { printf 'enable scenario failed: %s\n' "$scenario"; return 1; }
    done
)

# The wait for the launcher lasts many seconds. Scripts read standard output,
# so what is said about the wait goes to standard error only.
test_enable_reports_its_wait_on_stderr_and_leaves_stdout_alone() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e
    local tmpdir polls=0 report status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    TOML_CONFIG="$tmpdir/config.toml"
    touch "$TOML_CONFIG"
    RUN_STATE_DIR="$tmpdir/run"
    AUTO_XDP_PROC_ROOT="$tmpdir/proc"
    mkdir -p "$RUN_STATE_DIR" "$AUTO_XDP_PROC_ROOT/4243"
    require_root() { :; }
    run_admin_config() { :; }
    run_service_cmd() { :; }
    # The rollback after the timeout below deactivates the data plane.
    run_admin_runtime() { :; }
    report=$'Backend   : xdp\nPreferred : auto\nHealth    : healthy'
    # Settled after three polls, healthy two polls later.
    run_backend() { (( polls >= 5 )) || return 1; printf '%s\n' "$report"; }
    sleep() {
        polls=$((polls + 1))
        (( polls != 3 )) || echo 4243 > "$RUN_STATE_DIR/backend_settled"
        SECONDS=$((SECONDS + 1))
    }

    run_enable --force >"$tmpdir/stdout" 2>"$tmpdir/stderr"
    status=$?
    assert_eq "$status" 0 "$(<"$tmpdir/stderr")" || return 1
    assert_eq "$(<"$tmpdir/stdout")" $'Auto XDP enforcement enabled.\n'"$report" || return 1
    # Not a terminal: said once, however long and through whichever phases the
    # wait goes, and without a control character.
    assert_eq "$(<"$tmpdir/stderr")" \
        "Loading the firewall and waiting for its backend to settle (up to $ENABLE_TIMEOUT seconds)..." || return 1
    assert_eq "$(wc -l < "$tmpdir/stderr" | tr -d ' ')" 1 || return 1

    # A wait that ends in the timeout says the same, then why it failed.
    polls=-1000
    run_enable --force >"$tmpdir/stdout" 2>"$tmpdir/stderr"
    status=$?
    assert_eq "$status" 1 || return 1
    assert_eq "$(head -n 2 "$tmpdir/stderr")" \
        "Loading the firewall and waiting for its backend to settle (up to $ENABLE_TIMEOUT seconds)...
Enable failed: the launcher did not finish selecting a backend within $ENABLE_TIMEOUT seconds." || return 1
    assert_eq "$(grep -c 'Loading the firewall' "$tmpdir/stderr")" 1 || return 1

    # With nowhere to write it, the wait itself goes on (axdp runs under set -e).
    polls=0
    rm -f "$RUN_STATE_DIR/backend_settled"
    ( set -e; run_enable --force >"$tmpdir/stdout" 2>&- )
    status=$?
    assert_eq "$status" 0 "standard error closed" || return 1
    assert_eq "$(<"$tmpdir/stdout")" $'Auto XDP enforcement enabled.\n'"$report" || return 1

    # Nothing to wait for: nothing is said.
    polls=5
    run_service_cmd() { [[ "$1" != restart ]] || echo 4243 > "$RUN_STATE_DIR/backend_settled"; }
    run_enable --force >"$tmpdir/stdout" 2>"$tmpdir/stderr"
    status=$?
    assert_eq "$status" 0 || return 1
    assert_eq "$(<"$tmpdir/stderr")" "" || return 1
    assert_eq "$(<"$tmpdir/stdout")" $'Auto XDP enforcement enabled.\n'"$report"
)

test_launcher_marks_the_backend_settled_only_after_selecting_it() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e

    local tmpdir status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    RUN_STATE_DIR="$tmpdir/run"
    mkdir -p "$RUN_STATE_DIR"
    echo 1 > "$RUN_STATE_DIR/backend_settled"
    select_backend() {
        [[ ! -e "$RUN_STATE_DIR/backend_settled" ]] || printf 'marker present during selection\n' >> "$tmpdir/log"
        printf 'selected\n' >> "$tmpdir/log"
    }
    run_sync_script() { printf 'daemon:%s:%s\n' "$1" "$(cat "$RUN_STATE_DIR/backend_settled")" >> "$tmpdir/log"; }

    start_enforcing || return 1
    # The daemon replaces the launcher in place, so the recorded PID is the launcher's own.
    assert_eq "$(cat "$tmpdir/log")" "selected
daemon:watch:$$"
)

# Runs the real launcher script; only its collaborators are stand-ins.
_run_stubbed_launcher() {
    local tmpdir="$1" policy_mode="$2"
    mkdir -p "$tmpdir/run"
    local preferred="${3:-xdp}"
    cat > "$tmpdir/python3" <<EOF_PY
#!/bin/sh
[ "\$1" = "-c" ] && { printf '%s\n' "$policy_mode"; exit 0; }
[ "\$1" = "-m" ] && exit 0
printf 'daemon pid=%s %s\n' "\$\$" "\$*" >> "$tmpdir/daemon.log"
EOF_PY
    chmod +x "$tmpdir/python3"
    cat > "$tmpdir/common.sh" <<EOF_COMMON
_auto_xdp_resolve_preferred_backend() { printf '%s\n' "$preferred"; }
_auto_xdp_resolve_bpftool() { return 1; }
_auto_xdp_any_target_has_xdp() { return 1; }
_auto_xdp_runtime_generation() { printf 'test\n'; }
EOF_COMMON
    cat > "$tmpdir/auto_xdp.env" <<EOF_ENV
IFACES="lan0"
PYTHON3_BIN="$tmpdir/python3"
SYNC_SCRIPT="$tmpdir/xdp_port_sync.py"
TOML_CONFIG="$tmpdir/config.toml"
EOF_ENV
    CONFIG_FILE="$tmpdir/auto_xdp.env" RUN_STATE_DIR="$tmpdir/run" \
    RUNTIME_COMMON_SCRIPT="$tmpdir/common.sh" PYTHON_LIB_DIR="$REPO_ROOT" \
    INSTALL_TRANSACTION_FILE="$tmpdir/absent.json" \
    RUNTIME_STATE="$tmpdir/runtime-state.json" MACHINE_STATE="$tmpdir/machine-state.json" \
        bash "$REPO_ROOT/runtime/auto_xdp_start.sh"
}

test_launcher_hands_its_settled_marker_to_the_daemon() (
    set +e
    local tmpdir output daemon_pid
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT

    # nftables is the configured backend and its table is already loaded, so
    # the real select_backend succeeds with nothing but an nft stand-in.
    mkdir -p "$tmpdir/run" "$tmpdir/bin"
    printf '#!/bin/sh\necho "table inet auto_xdp { set tcp_ports { } chain input { } }"\n' > "$tmpdir/bin/nft"
    chmod +x "$tmpdir/bin/nft"
    echo 4242 > "$tmpdir/run/backend_settled"
    output=$(PATH="$tmpdir/bin:$PATH" _run_stubbed_launcher "$tmpdir" enforce nftables 2>&1) \
        || { printf '%s\n' "$output"; return 1; }
    assert_file_contains "$tmpdir/daemon.log" "--watch --backend nftables" || return 1
    # The daemon was exec'd in place of the launcher: the PID in the marker is
    # the PID `axdp enable` finds alive.
    daemon_pid=$(sed -n 's/^daemon pid=\([0-9]*\) .*--watch.*/\1/p' "$tmpdir/daemon.log")
    assert_eq "$(cat "$tmpdir/run/backend_settled")" "$daemon_pid" "$output"
)

test_launcher_leaves_no_settled_marker_without_a_selected_backend() (
    set +e
    local tmpdir output status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT

    # Enforce: XDP is required here and cannot load, so the launch fails. The
    # marker of the previous launch must be gone and no new one written.
    mkdir -p "$tmpdir/run"
    echo 4242 > "$tmpdir/run/backend_settled"
    output=$(_run_stubbed_launcher "$tmpdir" enforce 2>&1)
    status=$?
    assert_eq "$status" 1 "$output" || return 1
    assert_contains "$output" "XDP activation blocked" || return 1
    [[ ! -e "$tmpdir/run/backend_settled" && ! -e "$tmpdir/daemon.log" ]] || {
        printf 'failed launch left a settled marker or started the daemon\n'
        return 1
    }

    # Outside enforce mode there is no backend to settle on.
    echo 4242 > "$tmpdir/run/backend" && echo 4242 > "$tmpdir/run/backend_settled"
    output=$(_run_stubbed_launcher "$tmpdir" audit 2>&1) || { printf '%s\n' "$output"; return 1; }
    assert_file_contains "$tmpdir/daemon.log" "--watch --backend xdp" || return 1
    [[ ! -e "$tmpdir/run/backend_settled" && ! -e "$tmpdir/run/backend" ]]
)

test_status_combines_service_and_backend_health() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    run_service_cmd() { printf 'service active\n'; }
    run_backend() { printf 'Backend   : xdp\nHealth    : healthy\n'; }

    local output
    output=$(run_status) || return 1
    assert_contains "$output" "service active" || return 1
    assert_contains "$output" "Auto XDP protection health" || return 1
    assert_contains "$output" "Health    : healthy"
)

test_check_update_propagates_main_ref_to_downloaded_installer() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/bin"
    cat > "$tmpdir/bin/curl" <<'EOF_CURL'
#!/bin/sh
out=""
url=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
if [ "$url" = "https://api.github.com/repos/Kookiejarz/Auto_XDP/commits/main" ]; then
    printf '{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}\n'
    exit 0
fi
cat > "$out" <<'EOF_INSTALLER'
#!/bin/bash
printf '%s|%s|%s\n' "$AUTO_XDP_SOURCE_REF" "$AUTO_XDP_FORCE_REMOTE" "$*" > "$AXDP_UPDATE_TEST_LOG"
EOF_INSTALLER
EOF_CURL
    chmod +x "$tmpdir/bin/curl"

    PATH="$tmpdir/bin:$BASE_PATH"
    AXDP_UPDATE_TEST_LOG="$tmpdir/update.log"
    export AXDP_UPDATE_TEST_LOG

    run_check_update --force || return 1
    assert_file_contains "$tmpdir/update.log" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|1|--check-update --force"
)

# A stand-in for curl: the commit of main, then an installer that records its
# arguments and exits with AXDP_UPDATE_TEST_STATUS.
_check_update_fixture() {
    local tmpdir="$1"
    mkdir -p "$tmpdir/bin" "$tmpdir/tmp"
    cat > "$tmpdir/bin/curl" <<'EOF_CURL'
#!/bin/sh
out=""
url=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
if [ "$url" = "https://api.github.com/repos/Kookiejarz/Auto_XDP/commits/main" ]; then
    printf '{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}\n'
    exit 0
fi
cat > "$out" <<'EOF_INSTALLER'
#!/bin/bash
printf '%s\n' "$*" > "$AXDP_UPDATE_TEST_LOG"
[ "${AXDP_UPDATE_TEST_STATUS:-0}" != 66 ] \
    || printf 'No terminal for confirmation. Use --yes for unattended installation.\n' >&2
exit "${AXDP_UPDATE_TEST_STATUS:-0}"
EOF_INSTALLER
EOF_CURL
    chmod +x "$tmpdir/bin/curl"
    PATH="$tmpdir/bin:$BASE_PATH"
    export AXDP_UPDATE_TEST_LOG="$tmpdir/update.log" AXDP_UPDATE_TEST_STATUS=0
    export TMPDIR="$tmpdir/tmp"
}

test_check_update_passes_the_approval_flags_to_the_installer() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e
    local tmpdir flags expected output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    _check_update_fixture "$tmpdir"

    while IFS='|' read -r flags expected; do
        # shellcheck disable=SC2086
        run_check_update $flags >/dev/null || { printf 'check-update %s failed\n' "$flags"; return 1; }
        assert_eq "$(<"$tmpdir/update.log")" "$expected" "check-update $flags" || return 1
    done <<'EOF'
|--check-update
--yes|--check-update --yes
-y|--check-update --yes
--force|--check-update --force
-f|--check-update --force
--yes --force|--check-update --yes --force
EOF

    output=$(run_check_update --help)
    assert_contains "$output" "Usage: axdp check-update [--yes] [--force]" || return 1
    # The installer may ask twice: about its plan, and about settings it could
    # only resolve after the prerequisites. --yes answers both.
    assert_contains "$output" "  -y, --yes     Approve the installation plan, and the settings resolved after" || return 1
    output=$(usage)
    assert_contains "$output" "check-update [--yes] [--force]" || return 1
    assert_contains "$output" "  -y, --yes            Approve the installation plan, and the settings resolved after" || return 1
    # A caller that runs check-update unattended has to know the one status
    # that means "nobody was asked, nothing was installed".
    assert_contains "$(usage | tr -s ' \n' ' ')" "the installer asks nobody: it leaves the installation as it is and check-update exits with status 66." || return 1
    assert_contains "$(run_check_update --help | tr -s ' \n' ' ')" "66 means it had a question and no terminal to ask on; the installation was not changed. Use --yes." || return 1
    output=$( (run_check_update --yse) 2>&1 ) && return 1
    assert_contains "$output" "Unknown option: --yse"
)

test_check_update_without_a_terminal_names_the_flag_axdp_takes() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e
    local tmpdir output status hint="To update without a terminal, run: axdp check-update --yes"
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    _check_update_fixture "$tmpdir"

    # The installer found nobody to ask: it ends with the status it keeps for
    # that, and its own hint names a setup_xdp.sh flag.
    AXDP_UPDATE_TEST_STATUS=66
    output=$(run_check_update 2>&1 >/dev/null)
    status=$?
    assert_eq "$status" 66 "the installer's status is kept" || return 1
    assert_contains "$output" "Use --yes for unattended installation." || return 1
    assert_contains "$output" "The installation was not changed. $hint" || return 1

    # Any other failure is not answered with "not changed, use --yes": a
    # command of the installer that fails with status 2 (a usage error, a
    # missing file) ends the run with 2 wherever it had got to.
    for status in 1 2 127; do
        AXDP_UPDATE_TEST_STATUS=$status
        output=$(run_check_update 2>&1 >/dev/null)
        assert_eq "$?" "$status" || return 1
        [[ "$output" != *"$hint"* && "$output" != *"not changed"* ]] \
            || { printf 'hint after the installer failed with status %s\n' "$status"; return 1; }
    done
)

# The downloaded installer is removed by an EXIT trap, which runs after
# run_check_update has returned: a successful update must still exit 0.
test_check_update_exits_cleanly_and_removes_the_downloaded_installer() (
    set +e
    local tmpdir output status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    _check_update_fixture "$tmpdir"

    output=$(bash -c 'source "$1"; CONFIG_FILE="$2/absent.env"; main check-update --force' \
        axdp "$REPO_ROOT/axdp" "$tmpdir" 2>&1)
    status=$?
    assert_eq "$status" 0 "$output" || return 1
    [[ "$output" != *"unbound variable"* ]] || { printf '%s\n' "$output"; return 1; }
    assert_eq "$(<"$tmpdir/update.log")" "--check-update --force" || return 1
    assert_eq "$(ls -A "$tmpdir/tmp")" "" "downloaded installer left behind"
)

test_main_defaults_to_tui_with_configured_ifaces() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    CONFIG_FILE="$tmpdir/auto_xdp.env"
    cat >"$CONFIG_FILE" <<'EOF_CFG'
IFACES="lan0 lan1"
IFACE="lan0"
EOF_CFG

    PYTHON_LIB_DIR="$REPO_ROOT"
    run_py_module() {
        PYTHONPATH="$REPO_ROOT" python3 - "$@" <<'PY'
import sys
from auto_xdp.admin.cli import build_parser

args = build_parser().parse_args(sys.argv[2:])
print(args.command, args.iface)
PY
    }

    local output
    output=$(main) || return 1
    assert_eq "$output" "tui lan0 lan1" || return 1
    output=$(main tui) || return 1
    assert_eq "$output" "tui lan0 lan1" || return 1
    output=$(main handler list --json) || return 1
    assert_eq "$output" "handler lan0 lan1" || return 1
    output=$(main stats) || return 1
    assert_eq "$output" "stats lan0 lan1" || return 1
    output=$(main --rates) || return 1
    assert_eq "$output" "stats lan0 lan1"
)

test_only_the_bare_installed_dashboard_can_use_passwordless_sudo() (
    python3 - "$REPO_ROOT/axdp" "$TEST_WORK_DIR" <<'PY'
import os
from pathlib import Path
import shlex
import subprocess
import sys

source, root = map(Path, sys.argv[1:])
config, installed, checkout = root / "config.env", root / "axdp", root / "checkout"
sudo, log = root / "sudo", root / "calls"
config.touch(mode=0)
if os.access(config, os.R_OK):
    print("SKIP: mode-000 files are readable for this user")
    sys.exit(0)

# All commands and settings are local to this test, including sudo.
script = (source.read_text().replace("/etc/auto_xdp/auto_xdp.env", str(config))
          .replace("/usr/local/bin/axdp", str(installed)).replace("/usr/bin/sudo", shlex.quote(str(sudo))))
installed.write_text(script)
checkout.write_text(script)
sudo.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$LOG"
if [ "$3" = "-l" ]; then exit "$POLICY"; fi
exit 42
''')
sudo.chmod(0o700)
master, tty = os.openpty()

def run(*args, command=installed, policy=0, stdin=tty, stdout=tty, status=77):
    log.write_text("")
    result = subprocess.run(["bash", command, *args], stdin=stdin, stdout=stdout, stderr=subprocess.PIPE,
                            env=dict(os.environ, LOG=str(log), POLICY=str(policy)), timeout=5)
    assert result.returncode == status, result
    if status == 77:
        assert b"needs root" in result.stderr, result
    return log.read_text().splitlines()

probe = f"-n -k -l -- {installed} tui"
assert run(status=42) == [probe, f"-n -k -- {installed} tui"]
assert run(policy=1) == [probe]
assert run(command=checkout) == []
assert run(stdin=subprocess.DEVNULL) == []
assert run(stdout=subprocess.DEVNULL) == []
assert run("tui") == []
assert run("stats") == []
assert run("--help", stdout=subprocess.PIPE, status=0) == []
os.close(tty)
os.close(master)
PY
)

test_main_reports_stale_admin_cli_for_tui() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir output status
    tmpdir=$(mktemp -d)
    PYTHON_LIB_DIR="$tmpdir/python"
    # Keep a real installed /etc/auto_xdp/auto_xdp.env from overriding the fake
    # PYTHON_LIB_DIR when this suite runs on a host with Auto XDP installed.
    CONFIG_FILE="$tmpdir/absent.env"
    mkdir -p "$PYTHON_LIB_DIR/auto_xdp/admin"
    touch "$PYTHON_LIB_DIR/auto_xdp/__init__.py"
    cat >"$PYTHON_LIB_DIR/auto_xdp/admin/cli.py" <<'EOF_PY'
import argparse


def build_parser():
    parser = argparse.ArgumentParser(prog="python -m auto_xdp.admin.cli")
    parser.add_argument("--config", required=True)
    parser.add_argument("--bpf-pin-dir", default="/sys/fs/bpf/xdp_fw")
    parser.add_argument("--install-dir", default="/usr/local/lib/auto_xdp/current")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("config")
    return parser
EOF_PY

    # The refresh hint is spelled the way sudo on this host finds the command
    # (see test_require_root_hint_names_a_command_sudo_can_run).
    OS_RELEASE_FILE="$tmpdir/os-release"
    printf 'ID=ubuntu\nID_LIKE=debian\n' > "$OS_RELEASE_FILE"
    output=$(main tui 2>&1)
    status=$?

    [[ $status -ne 0 ]] || {
        printf 'expected stale admin_cli guard to fail\n'
        return 1
    }
    assert_contains "$output" "Installed auto_xdp Python support package is too old for: axdp tui" || return 1
    # The commands are the ones that show their plan and ask. --force would
    # also answer every later question of the installer and stop irqbalance.
    assert_contains "$output" "Refresh the installed package and wrapper with: sudo axdp check-update"$'\n' || return 1
    assert_contains "$output" "Or reinstall from this checkout with: bash setup_xdp.sh"$'\n' || return 1
    assert_contains "$output" "add --yes to run them unattended." || return 1
    [[ "$output" != *--force* ]] || { printf 'the refresh hint recommends --force\n'; return 1; }

    printf 'ID="rhel"\nID_LIKE="centos fedora"\n' > "$OS_RELEASE_FILE"
    output=$(main tui 2>&1)
    assert_contains "$output" "Refresh the installed package and wrapper with: sudo $AXDP_CMD check-update"$'\n' || return 1
    [[ "$output" != *"sudo axdp "* ]] || { printf 'a hint sudo cannot run was printed\n'; return 1; }
)

# sudoers on RHEL-family hosts set a secure_path without /usr/local/bin, so
# "sudo axdp" is "command not found" there. An ordinary user cannot ask sudo
# without a password prompt or a logged refusal, so the hint is chosen from
# the distro family and sudo is never run.
test_require_root_hint_names_a_command_sudo_can_run() (
    source "$REPO_ROOT/axdp"
    # The full path in the hints is where the installer puts the command.
    assert_eq "$AXDP_CMD" "/usr/local/bin/axdp" || return 1
    use_test_install_paths
    set +e

    local tmpdir output status release expected
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/bin"
    printf '#!/bin/sh\necho "sudo $*" >> "%s"\nexit 1\n' "$tmpdir/sudo.log" > "$tmpdir/bin/sudo"
    chmod +x "$tmpdir/bin/sudo"
    PATH="$tmpdir/bin:$BASE_PATH"
    OS_RELEASE_FILE="$tmpdir/os-release"

    while IFS='|' read -r expected release; do
        printf '%b' "$release" > "$OS_RELEASE_FILE"
        [[ "$expected" == full ]] && expected="$AXDP_CMD"
        assert_eq "$(sudo_axdp_command)" "$expected" "os-release: $release" || return 1
    done <<'EOF_CASES'
full|NAME="Red Hat Enterprise Linux"\nID="rhel"\nID_LIKE="centos fedora"\n
full|ID="rocky"\nID_LIKE="rhel centos fedora"\n
full|ID="almalinux"\nID_LIKE="rhel centos fedora"\n
full|ID=fedora\n
full|ID="amzn"\nID_LIKE="fedora"\n
full|ID=gentoo\n
full|
axdp|ID=debian\n
axdp|ID=ubuntu\nID_LIKE=debian\n
axdp|ID=linuxmint\nID_LIKE="ubuntu debian"\n
axdp|ID=arch\n
axdp|ID=manjaro\nID_LIKE=arch\n
axdp|ID="opensuse-leap"\nID_LIKE="suse opensuse"\n
axdp|ID="opensuse-tumbleweed"\n
axdp|ID="sles"\nID_LIKE="suse"\n
axdp|ID=alpine\n
EOF_CASES
    OS_RELEASE_FILE="$tmpdir/absent"
    assert_eq "$(sudo_axdp_command)" "$AXDP_CMD" "no os-release" || return 1

    # Every other hint that names the command after "sudo" is spelled the
    # same way.
    OS_RELEASE_FILE="$tmpdir/os-release"
    unset IFACES IFACE
    printf 'ID="rhel"\nID_LIKE="centos fedora"\n' > "$OS_RELEASE_FILE"
    output=$( (require_root() { :; }; run_uninstall) 2>&1 )
    status=$?
    assert_eq "$status" "1" "$output" || return 1
    assert_eq "$output" "Cannot determine protected interfaces. Retry with: sudo $AXDP_CMD uninstall IFACE..." || return 1
    printf 'ID=ubuntu\nID_LIKE=debian\n' > "$OS_RELEASE_FILE"
    output=$( (require_root() { :; }; run_uninstall) 2>&1 )
    assert_eq "$output" "Cannot determine protected interfaces. Retry with: sudo axdp uninstall IFACE..." || return 1

    # require_root only speaks to non-root callers.
    if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
        printf 'SKIP: running as root; require_root prints no hint\n'
        return 0
    fi

    printf 'ID="rhel"\nID_LIKE="centos fedora"\n' > "$OS_RELEASE_FILE"
    output=$( (require_root trust add 192.0.2.0/24) 2>&1 )
    status=$?
    assert_eq "$status" "77" || return 1
    assert_eq "$output" "axdp trust add 192.0.2.0/24 needs root; try: sudo $AXDP_CMD trust add 192.0.2.0/24" || return 1

    # Where sudo resolves the bare name the message is what it always was.
    printf 'ID=ubuntu\nID_LIKE=debian\n' > "$OS_RELEASE_FILE"
    output=$( (require_root status) 2>&1 )
    status=$?
    assert_eq "$status" "77" || return 1
    assert_eq "$output" "axdp status needs root; try: sudo axdp status" || return 1

    [[ ! -e "$tmpdir/sudo.log" ]] || { printf 'sudo was run to build a hint\n'; return 1; }
)

test_config_updates_preserve_unrelated_sections() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    TOML_CONFIG="$tmpdir/config.toml"
    PYTHON_LIB_DIR="$REPO_ROOT"
    require_root() { :; }
    reload_daemon() { :; }

    cat >"$TOML_CONFIG" <<'EOF_CFG'
[firewall]
bogon_filter = false

[trusted_ips]
"203.0.113.1/32" = "office"

[slots]
default_action = "drop"
enabled = ["sctp", { proto = 47, path = "/tmp/gre_handler.o" }]
EOF_CFG

    run_trust add "198.51.100.8/32" office >/dev/null || return 1

    assert_file_contains "$TOML_CONFIG" "[firewall]" || return 1
    assert_file_contains "$TOML_CONFIG" "bogon_filter = false" || return 1
    assert_file_contains "$TOML_CONFIG" "[slots]" || return 1
    assert_file_contains "$TOML_CONFIG" 'default_action = "drop"' || return 1
    assert_file_contains "$TOML_CONFIG" 'enabled = ["sctp", { proto = 47, path = "/tmp/gre_handler.o" }]' || return 1
    assert_file_contains "$TOML_CONFIG" '"198.51.100.8/32" = "office"'
)

_setup_reattach_test_env() {
    local tmpdir="$1"
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    BPF_PIN_DIR="$tmpdir/bpf"
    RUN_STATE_DIR="$tmpdir/run"
    XDP_OBJ_PATH="$tmpdir/xdp.o"
    mkdir -p "$BPF_PIN_DIR" "$RUN_STATE_DIR" "$tmpdir/bin"

    # satisfy ensure_xdp_loaded preconditions
    touch "$BPF_PIN_DIR/prog" "$XDP_OBJ_PATH"
    for _m in tcp_whitelist udp_whitelist pkt_counters syn_rate; do
        touch "$BPF_PIN_DIR/$_m"
    done

    # bpftool must exist in PATH for ensure_xdp_loaded to proceed
    printf '#!/bin/sh\nexit 0\n' >"$tmpdir/bin/bpftool"
    chmod +x "$tmpdir/bin/bpftool"
    printf '#!/bin/sh\nexit 0\n' >"$tmpdir/bin/tc"
    chmod +x "$tmpdir/bin/tc"

    PATH="$tmpdir/bin:$BASE_PATH"

    # stubs for functions from auto_xdp_runtime_common.sh (not loaded in tests)
    ensure_bpffs() { return 0; }
    ensure_linux_conntrack() { return 0; }
    load_sock_state_tracker() { return 0; }
    load_syncookie_program() { return 0; }
    load_tc_egress_dispatch() { return 0; }
    xdp_maps_ready() { return 0; }
    load_port_handlers() { return 0; }
    auto_tune_interface_parallelism() { return 0; }
    _TEST_XDP_ATTACHED=""
    _auto_xdp_verify_iface_program() {
        [[ " $_TEST_XDP_ATTACHED " == *" $1 "* ]] && return 0
        local mode
        mode=$(_auto_xdp_iface_xdp_mode "$1")
        [[ "$mode" == native || "$mode" == generic ]]
    }
    _auto_xdp_attach_candidate() {
        if ip link set dev "$1" xdp pinned "$2" 2>/dev/null; then
            AUTO_XDP_LAST_ATTACH_MODE="native"
            _TEST_XDP_ATTACHED="$_TEST_XDP_ATTACHED $1"
            return 0
        fi
        if ip link set dev "$1" xdpgeneric pinned "$2" 2>/dev/null; then
            AUTO_XDP_LAST_ATTACH_MODE="generic"
            _TEST_XDP_ATTACHED="$_TEST_XDP_ATTACHED $1"
            return 0
        fi
        return 1
    }
    _auto_xdp_record_xdp_state() { return 0; }
}

test_ensure_xdp_reattach_records_generic_mode_on_fallback() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _setup_reattach_test_env "$tmpdir"

    # eth0 has no xdp (needs re-attach); native fails, generic succeeds
    # eth1 already has native xdp
    cat >"$tmpdir/bin/ip" <<'EOF_IP'
#!/bin/sh
args="$*"
if echo "$args" | grep -q "show.*eth0\b\|show dev eth0"; then
    printf '%s\n' '[{"ifname":"eth0"}]'
elif echo "$args" | grep -q "show.*eth1\b\|show dev eth1"; then
    printf '%s\n' '[{"ifname":"eth1","xdp":{"mode":1,"prog":{"id":77}}}]'
elif echo "$args" | grep -q "set.*eth0.*xdpgeneric"; then
    exit 0
elif echo "$args" | grep -q "set.*eth0.*xdp "; then
    exit 1
fi
exit 0
EOF_IP
    chmod +x "$tmpdir/bin/ip"

    _IFACES=(eth0 eth1)
    ensure_xdp_loaded || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/xdp_mode")" "generic"
)

test_ensure_xdp_reattach_records_native_mode_when_all_native() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _setup_reattach_test_env "$tmpdir"

    # eth0 has no xdp; re-attach succeeds native. eth1 already has native xdp.
    cat >"$tmpdir/bin/ip" <<'EOF_IP'
#!/bin/sh
args="$*"
if echo "$args" | grep -q "show.*eth0\b\|show dev eth0"; then
    printf '%s\n' '[{"ifname":"eth0"}]'
elif echo "$args" | grep -q "show.*eth1\b\|show dev eth1"; then
    printf '%s\n' '[{"ifname":"eth1","xdp":{"mode":1,"prog":{"id":77}}}]'
elif echo "$args" | grep -q "set.*eth0.*xdp "; then
    exit 0
fi
exit 0
EOF_IP
    chmod +x "$tmpdir/bin/ip"

    _IFACES=(eth0 eth1)
    ensure_xdp_loaded || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/xdp_mode")" "native"
)

test_ensure_xdp_reattach_records_generic_when_existing_iface_is_generic() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _setup_reattach_test_env "$tmpdir"

    # Both interfaces already have xdp attached; eth1 is generic only
    cat >"$tmpdir/bin/ip" <<'EOF_IP'
#!/bin/sh
args="$*"
if echo "$args" | grep -q "show.*eth1\b\|show dev eth1"; then
    printf '%s\n' '[{"ifname":"eth1","xdp":{"mode":2,"prog":{"id":77}}}]'
else
    printf '%s\n' '[{"ifname":"eth0","xdp":{"mode":1,"prog":{"id":77}}}]'
fi
exit 0
EOF_IP
    chmod +x "$tmpdir/bin/ip"

    _IFACES=(eth0 eth1)
    ensure_xdp_loaded || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/xdp_mode")" "generic"
)

test_ensure_xdp_recovers_stable_generation_when_candidate_resume_fails() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _setup_reattach_test_env "$tmpdir"
    mkdir -p "${BPF_PIN_DIR}_next"
    touch "${BPF_PIN_DIR}_next/prog"
    _IFACES=(eth0)
    # The restored stable generation is still attached natively; nothing else may call ip.
    ip() {
        [[ "$*" == "-j -d link show dev eth0" ]] || return 1
        printf '%s\n' '[{"ifname":"eth0","xdp":{"mode":1,"prog":{"id":77}}}]'
    }

    _auto_xdp_finish_interrupted_reload() {
        printf 'resume\n' >> "$tmpdir/recovery.log"
        return 1
    }
    _auto_xdp_restore_interrupted_reload() {
        printf 'restore\n' >> "$tmpdir/recovery.log"
        rm -rf "${BPF_PIN_DIR}_next"
        return 0
    }
    _auto_xdp_verify_iface_program() { return 0; }

    ensure_xdp_loaded >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$tmpdir/recovery.log")" $'resume\nrestore' || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" ]]
)

test_ensure_xdp_healthy_path_discards_diagnostic_pins() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _setup_reattach_test_env "$tmpdir"
    # What the `bpftool -d` diagnostic of a killed launcher pinned after it.
    mkdir -p "${BPF_PIN_DIR}_verifier"
    touch "${BPF_PIN_DIR}_verifier/prog" "${BPF_PIN_DIR}_verifier/tcp_whitelist"
    _IFACES=(eth0)
    ip() {
        [[ "$*" == "-j -d link show dev eth0" ]] || return 1
        printf '%s\n' '[{"ifname":"eth0","xdp":{"mode":1,"prog":{"id":77}}}]'
    }
    _auto_xdp_verify_iface_program() { return 0; }
    # The healthy path reloads nothing, so the reload's own cleanup never runs.
    transactional_reload_xdp() {
        printf 'reload\n' >> "$tmpdir/reload.log"
        return 1
    }

    ensure_xdp_loaded >/dev/null 2>&1 || return 1
    [[ ! -e "$tmpdir/reload.log" ]] || {
        printf 'the healthy path reloaded the program\n'
        return 1
    }
    [[ ! -e "${BPF_PIN_DIR}_verifier" ]] || {
        printf 'stale diagnostic pins survived a healthy start\n'
        return 1
    }
    [[ -f "$BPF_PIN_DIR/prog" ]]
)

test_ensure_xdp_blocks_fallback_when_conntrack_is_unavailable() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir status
    tmpdir=$(mktemp -d)
    _setup_reattach_test_env "$tmpdir"
    ensure_linux_conntrack() { return 1; }
    _auto_xdp_any_target_has_xdp() { return 0; }
    ensure_xdp_loaded >/dev/null 2>&1
    status=$?
    assert_eq "$status" 2
)

test_ensure_xdp_blocks_fallback_when_required_syncookie_is_unavailable() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e

    local tmpdir status
    tmpdir=$(mktemp -d)
    _setup_reattach_test_env "$tmpdir"
    _IFACES=(eth0)
    _auto_xdp_verify_iface_program() { return 0; }
    # eth0 already runs the program natively, so only the SYN-cookie gate can fail.
    ip() { printf '%s\n' '[{"ifname":"eth0","xdp":{"mode":1,"prog":{"id":77}}}]'; }
    load_syncookie_program() { return 1; }

    ensure_xdp_loaded >/dev/null 2>&1
    status=$?
    assert_eq "$status" "2"
)

test_ensure_xdp_keeps_running_when_syncookie_module_cannot_activate() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e

    local tmpdir status path
    tmpdir=$(mktemp -d)
    _setup_reattach_test_env "$tmpdir"
    _IFACES=(eth0)
    TOML_CONFIG="$tmpdir/config.toml"
    # The start also applies the ICMP module. Without PYTHON_LIB_DIR the
    # runtime falls back to the auto_xdp package next to it, the checkout's.
    unset PYTHON_LIB_DIR
    printf '[modules.syncookie]\nenabled = true\ndefault_mode = "always"\n' >"$TOML_CONFIG"
    _auto_xdp_verify_iface_program() { return 0; }
    ip() { printf '%s\n' '[{"ifname":"eth0","xdp":{"mode":1,"prog":{"id":77}}}]'; }
    # Use the real loader wrapper (the shared setup stubs it); only the module
    # transaction is replaced. Strict activation is refused unless the runtime
    # allowed a degraded module.
    eval "$(source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
            declare -f load_syncookie_program _auto_xdp_load_syncookie_program)"
    _auto_xdp_syncookie_module() {
        printf '%s\n' "$*" >>"$tmpdir/module.log"
        [[ "$1" != apply || " $* " == *" --allow-degraded "* ]]
    }

    # Fast path: the attached generation keeps running, the service starts.
    ensure_xdp_loaded >/dev/null 2>&1
    status=$?
    assert_eq "$status" "0" || return 1
    assert_file_contains "$tmpdir/module.log" "--allow-degraded" || return 1

    # Outside runtime activation (installer, tests) the refusal stays a failure.
    : >"$tmpdir/module.log"
    if load_syncookie_program >/dev/null 2>&1; then
        printf 'load_syncookie_program degraded without the runtime opt-in\n'
        return 1
    fi
    if grep -q -e "--allow-degraded" "$tmpdir/module.log"; then return 1; fi

    # After a committed reload the candidate is already the only generation.
    : >"$tmpdir/module.log"
    rm -f "$BPF_PIN_DIR/prog"
    transactional_reload_xdp() { touch "$BPF_PIN_DIR/prog"; AUTO_XDP_SWITCH_MODE=native; }
    ensure_xdp_loaded >/dev/null 2>&1
    status=$?
    assert_eq "$status" "0" || return 1
    assert_file_contains "$tmpdir/module.log" "--allow-degraded"
)

test_ensure_xdp_keeps_running_when_icmp_module_cannot_load() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e

    local tmpdir status loader_status=0
    tmpdir=$(mktemp -d)
    _setup_reattach_test_env "$tmpdir"
    _IFACES=(eth0)
    TOML_CONFIG="$tmpdir/config.toml"
    printf '[modules.icmp]\nenabled = true\n' >"$TOML_CONFIG"
    _auto_xdp_verify_iface_program() { return 0; }
    # eth0 already runs this generation; restarting the service replaces nothing.
    ip() { printf '%s\n' '[{"ifname":"eth0","xdp":{"mode":1,"prog":{"id":77}}}]'; }
    python3() {
        if [[ "$*" == *"auto_xdp.admin.module_runtime unprotected icmp"* ]]; then
            # Only the fast path's explicit opt-in may allow the degrade here.
            printf 'queried\n' >>"$tmpdir/loader.log"
            return 1
        fi
        if [[ "$*" != *"auto_xdp.admin.module_runtime apply icmp"* ]]; then
            command python3 "$@"
            return
        fi
        printf '%s\n' "$*" >>"$tmpdir/loader.log"
        [[ $loader_status -eq 0 && " $* " == *" --allow-degraded "* ]]
    }

    # The handler cannot load: the attached generation keeps running, degraded.
    ensure_xdp_loaded >/dev/null 2>&1
    status=$?
    assert_eq "$status" "0" || return 1
    assert_file_contains "$tmpdir/loader.log" "--allow-degraded" || return 1
    if grep -q queried "$tmpdir/loader.log"; then
        printf 'the fast path asked for a decision instead of stating it\n'
        return 1
    fi
    assert_eq "$(cat "$RUN_STATE_DIR/xdp_mode")" "native" || return 1

    # Echo Replies could not be closed either: activation is still refused,
    # without an nftables fallback.
    loader_status=1
    ensure_xdp_loaded >/dev/null 2>&1
    status=$?
    assert_eq "$status" "2"
)

test_select_backend_refuses_nftables_while_xdp_remains_attached() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    RUN_STATE_DIR="$tmpdir/run"
    mkdir -p "$RUN_STATE_DIR"
    resolve_preferred_backend() { printf 'auto\n'; }
    ensure_xdp_loaded() { return 2; }

    select_backend >/dev/null 2>&1
    local status=$?
    assert_eq "$status" "1" || return 1
    [[ ! -e "$RUN_STATE_DIR/backend" ]]
)

# select_backend with the real state module: only the kernel-facing steps are
# stubbed. Call inside a test subshell after sourcing the launcher.
_setup_fallback_test_env() {
    tmpdir=$(mktemp -d)
    RUN_STATE_DIR="$tmpdir/run"
    RUNTIME_STATE="$tmpdir/runtime-state.json"
    MACHINE_STATE="$tmpdir/machine-state.json"
    TOML_CONFIG="$tmpdir/config.toml"
    SYNC_SCRIPT="$tmpdir/sync.py"
    PYTHON3_BIN=python3
    PYTHON_LIB_DIR="$REPO_ROOT"
    BPF_PIN_DIR="$tmpdir/bpf"
    _IFACES=(eth0)
    preferred=auto
    xdp_result=1
    mkdir -p "$RUN_STATE_DIR"
    : >"$tmpdir/attempts"
    : >"$tmpdir/nft.log"
    # The nftables sync builds the table; nft only reports and deletes it.
    printf '%s\n' 'import pathlib' \
        'root = pathlib.Path(__file__).parent' \
        '(root / "nft.log").open("a").write("sync\n")' \
        'if (root / "nft-broken").exists(): raise SystemExit(1)' \
        '(root / "nft-table").touch()' >"$SYNC_SCRIPT"
    nft() {
        case "$1 $2" in
            "list table")
                [[ -e "$tmpdir/nft-table" ]] || return 1
                printf 'table inet auto_xdp { set tcp_ports { } chain input { } }\n'
                ;;
            "delete table")
                printf 'delete\n' >>"$tmpdir/nft.log"
                rm -f "$tmpdir/nft-table"
                ;;
        esac
    }
    resolve_preferred_backend() { printf '%s\n' "$preferred"; }
    ensure_xdp_loaded() {
        local table=absent
        [[ ! -e "$tmpdir/nft-table" ]] || table=loaded
        printf 'stale=%s nftables=%s hold=%s\n' "${AUTO_XDP_STALE_GENERATION:-0}" "$table" \
            "$(cat "$RUN_STATE_DIR/xdp_fallback" 2>/dev/null)" >>"$tmpdir/attempts"
        [[ $xdp_result -eq 0 ]] && return 0
        auto_xdp_shared_warn "XDP attach failed on eth0: native [unsupported, exit 2]: no driver support"
        [[ $xdp_result -ne 2 ]] || touch "$tmpdir/xdp-attached"
        return "$xdp_result"
    }
    _auto_xdp_any_target_has_xdp() { [[ -e "$tmpdir/xdp-attached" ]]; }
    _auto_xdp_iface_xdp_mode() {
        if [[ -e "$tmpdir/xdp-attached" ]]; then printf 'native\n'; else printf 'none\n'; fi
    }
    _auto_xdp_detach_mode() { rm -f "$tmpdir/xdp-attached"; }
    _auto_xdp_verify_iface_program() { [[ ! -e "$tmpdir/xdp-detached" ]]; }
    _auto_xdp_runtime_generation() { printf 'test-release\n'; }
    cleanup_tc_egress_dispatch() { :; }
    _xdp_attempts() { wc -l <"$tmpdir/attempts" | tr -d ' '; }
    _state_field() {
        python3 -c 'import json, sys
print(json.load(open(sys.argv[1])).get(sys.argv[2]))' "$RUNTIME_STATE" "$1"
    }
    _record_state() {
        PYTHONPATH="$REPO_ROOT" python3 -m auto_xdp.install_state record \
            --machine-state "$MACHINE_STATE" --runtime-state "$RUNTIME_STATE" \
            --active-backend nftables "$@" >/dev/null
    }
}

test_automatic_fallback_records_its_reason_and_is_kept_until_released() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result reason
    _setup_fallback_test_env
    reason="XDP activation failed: XDP attach failed on eth0: native [unsupported, exit 2]: no driver support"

    select_backend >"$tmpdir/log" 2>&1 || { cat "$tmpdir/log"; return 1; }
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" nftables || return 1
    assert_eq "$(cat "$tmpdir/attempts")" "stale=0 nftables=absent hold=" || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/xdp_fallback")" "$reason" || return 1
    assert_eq "$(_state_field requested_backend)/$(_state_field active_backend)" auto/nftables || return 1
    assert_eq "$(_state_field fallback_origin)" runtime || return 1
    assert_eq "$(_state_field fallback_reason)" "$reason" || return 1
    assert_eq "$(_state_field healthy)" True || return 1
    assert_file_contains "$tmpdir/log" "$reason; using nftables" || return 1
    assert_file_contains "$tmpdir/log" "'axdp restart' or a reboot tries XDP again" || return 1

    # The service manager restarts a crashing service: XDP is not loaded
    # again, even once it would work, and the reason is still on record.
    xdp_result=0
    select_backend >"$tmpdir/log" 2>&1 || return 1
    select_backend >"$tmpdir/log" 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 1 || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" nftables || return 1
    assert_eq "$(_state_field fallback_origin)/$(_state_field fallback_reason)" "runtime/$reason" || return 1
    assert_file_contains "$tmpdir/log" "keeping the nftables fallback ($reason)" || return 1
    assert_eq "$(cat "$tmpdir/nft.log")" sync "the kept table must not be rebuilt or removed" || return 1

    # A marker that lost its text (an interrupted write, a full tmpfs) still
    # holds the fallback, and the cause on record is not replaced.
    : >"$RUN_STATE_DIR/xdp_fallback"
    select_backend >"$tmpdir/log" 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 1 || return 1
    assert_eq "$(_state_field fallback_origin)/$(_state_field fallback_reason)" "runtime/$reason" || return 1
    assert_file_contains "$tmpdir/log" "keeping the nftables fallback; 'axdp restart'" || return 1

    # A boot, `axdp disable` and `axdp restart` remove the marker: one attempt.
    rm -f "$RUN_STATE_DIR/xdp_fallback"
    select_backend >"$tmpdir/log" 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 2 || return 1
    assert_eq "$(tail -n 1 "$tmpdir/attempts")" \
        "stale=1 nftables=loaded hold=XDP activation is in progress or was interrupted" || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" xdp || return 1
    [[ ! -e "$RUN_STATE_DIR/xdp_fallback" ]] || { printf 'marker survived an XDP start\n'; return 1; }
    # The table was in place until XDP had been activated.
    assert_eq "$(cat "$tmpdir/nft.log")" $'sync\ndelete'
)

test_failed_xdp_reattempt_returns_to_nftables() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result status
    _setup_fallback_test_env

    select_backend >/dev/null 2>&1 || return 1
    rm -f "$RUN_STATE_DIR/xdp_fallback"

    # The second attempt fails in the way that blocks a first fallback and
    # leaves XDP attached. The host was on nftables: it returns there.
    xdp_result=2
    select_backend >"$tmpdir/log" 2>&1
    status=$?
    assert_eq "$status" 0 "$(cat "$tmpdir/log")" || return 1
    assert_eq "$(_xdp_attempts)" 2 || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" nftables || return 1
    [[ -e "$tmpdir/nft-table" && ! -e "$tmpdir/xdp-attached" ]] || return 1
    if grep -q delete "$tmpdir/nft.log"; then printf 'the nftables table was removed\n'; return 1; fi
    assert_file_contains "$RUN_STATE_DIR/xdp_fallback" "XDP activation failed: XDP attach failed on eth0" || return 1
    assert_eq "$(_state_field fallback_origin)" runtime || return 1

    # Not attempted again by the next automatic restart.
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 2 || return 1

    # A launcher killed while loading leaves the claim it wrote first.
    rm -f "$RUN_STATE_DIR/xdp_fallback"
    ensure_xdp_loaded() { printf 'killed\n' >>"$tmpdir/attempts"; exit 9; }
    ( select_backend >/dev/null 2>&1 )
    assert_eq "$(cat "$RUN_STATE_DIR/xdp_fallback")" "XDP activation is in progress or was interrupted" || return 1
    # `axdp backend` recognises this text to say that an attempt may be running.
    assert_eq "$(_state_field fallback_reason)" "$(PYTHONPATH="$REPO_ROOT" python3 -c \
        'from auto_xdp.install_state import XDP_ATTEMPT_UNFINISHED; print(XDP_ATTEMPT_UNFINISHED)')" || return 1
    ensure_xdp_loaded() { printf 'unexpected\n' >>"$tmpdir/attempts"; return 0; }
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 3 || return 1
    assert_eq "$(_state_field fallback_reason)" "XDP activation is in progress or was interrupted" || return 1

    # Nothing was running on nftables: the same failure still stops the start.
    rm -f "$RUNTIME_STATE" "$RUN_STATE_DIR/xdp_fallback" "$RUN_STATE_DIR/backend" "$tmpdir/nft-table"
    ensure_xdp_loaded() { return 2; }
    select_backend >/dev/null 2>&1
    status=$?
    assert_eq "$status" 1 || return 1
    [[ ! -e "$RUN_STATE_DIR/backend" && ! -e "$RUNTIME_STATE" && ! -e "$tmpdir/nft-table" ]]
)

test_deliberate_nftables_is_never_revised() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result status
    _setup_fallback_test_env
    xdp_result=0

    # The installer selected nftables: kept on every start, with its reason.
    _record_state --requested-backend auto --fallback-reason "compiled XDP object not found" \
        --fallback-origin installer || return 1
    select_backend >"$tmpdir/log" 2>&1 || { cat "$tmpdir/log"; return 1; }
    # No marker is involved: releasing one changes nothing, and one left by an
    # earlier automatic fallback does not outlive the installer's choice.
    rm -f "$RUN_STATE_DIR/xdp_fallback"
    select_backend >"$tmpdir/log" 2>&1 || return 1
    touch "$RUN_STATE_DIR/xdp_fallback"
    select_backend >"$tmpdir/log" 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 0 || return 1
    [[ ! -e "$RUN_STATE_DIR/xdp_fallback" ]] || { printf 'stale marker kept\n'; return 1; }
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" nftables || return 1
    assert_eq "$(_state_field fallback_origin)/$(_state_field fallback_reason)" \
        "installer/compiled XDP object not found" || return 1
    assert_eq "$(_state_field generation)" test-release || return 1
    assert_file_contains "$tmpdir/log" "nftables was selected by the installer" || return 1

    # preferred_backend = "nftables" never consults the record.
    preferred=nftables
    rm -f "$RUNTIME_STATE"
    touch "$RUN_STATE_DIR/xdp_fallback"
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 0 || return 1
    assert_eq "$(_state_field requested_backend)/$(_state_field fallback_origin)/$(_state_field fallback_reason)" \
        "nftables/None/None" || return 1
    [[ ! -e "$RUN_STATE_DIR/xdp_fallback" ]] || return 1

    # Once the operator asks for auto, that record no longer binds.
    preferred=auto
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 1 || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" xdp || return 1

    # preferred_backend = "xdp" has no fallback and leaves no marker behind.
    preferred=xdp
    xdp_result=1
    rm -f "$RUNTIME_STATE" "$RUN_STATE_DIR/backend" "$tmpdir/nft-table"
    select_backend >/dev/null 2>&1
    status=$?
    assert_eq "$status" 1 || return 1
    [[ ! -e "$RUN_STATE_DIR/backend" && ! -e "$RUN_STATE_DIR/xdp_fallback" && ! -e "$RUNTIME_STATE" ]]
)

test_schema1_fallback_is_revised_once() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result
    _setup_fallback_test_env
    _schema1_state() {
        printf '{"schema": 1, "requested_backend": "auto", "active_backend": "nftables", "xdp_mode": "none", "interfaces": {}, "generation": "old", "fallback_reason": %s, "healthy": true}\n' \
            "$1" >"$RUNTIME_STATE"
    }

    # Written by the previous launcher: who chose nftables is unknown.
    _schema1_state null
    touch "$tmpdir/nft-table"
    select_backend >/dev/null 2>&1 || return 1
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$tmpdir/attempts")" \
        "stale=1 nftables=loaded hold=XDP activation is in progress or was interrupted" || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" nftables || return 1
    assert_eq "$(_state_field schema)/$(_state_field fallback_origin)" 2/runtime || return 1
    assert_contains "$(_state_field fallback_reason)" "XDP activation failed: XDP attach failed on eth0" || return 1
    assert_eq "$(cat "$tmpdir/nft.log")" "" "the running table must be left alone" || return 1

    # The same record on a host where XDP works now.
    _schema1_state null
    rm -f "$RUN_STATE_DIR/xdp_fallback"
    xdp_result=0
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 2 || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" xdp || return 1

    # Only the installer recorded a reason in schema 1: its choice is kept.
    _schema1_state '"compiled XDP object not found"'
    touch "$tmpdir/nft-table"
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 2 || return 1
    assert_eq "$(_state_field fallback_origin)/$(_state_field fallback_reason)" \
        "installer/compiled XDP object not found"
)

test_sync_once_never_revises_a_fallback() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result
    _setup_fallback_test_env

    select_backend >/dev/null 2>&1 || return 1
    rm -f "$RUN_STATE_DIR/xdp_fallback"
    xdp_result=0
    # `axdp sync` runs beside the daemon, which keeps serving nftables.
    select_backend --keep-fallback >/dev/null 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 1 || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" nftables || return 1
    assert_eq "$(_state_field fallback_origin)" runtime || return 1
    assert_contains "$(_state_field fallback_reason)" "XDP activation failed" || return 1
    # It does not use up the next start's attempt either.
    [[ ! -e "$RUN_STATE_DIR/xdp_fallback" ]] || return 1
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 2 || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" xdp || return 1

    # Installed with preferred_backend = "nftables", then set to "auto": a sync
    # before the restart must not turn the old choice into one made for auto.
    _record_state --requested-backend nftables --fallback-origin installer \
        --fallback-reason "explicitly selected by daemon.preferred_backend" || return 1
    touch "$tmpdir/nft-table"
    select_backend --keep-fallback >/dev/null 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 2 || return 1
    assert_eq "$(_state_field requested_backend)/$(_state_field fallback_origin)/$(_state_field fallback_reason)" \
        "auto/None/None" || return 1
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 3 || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" xdp
)

# After a boot or `axdp disable` no nftables table is loaded. Before this
# launcher re-attempted XDP such a start loaded nftables at once; it still does.
test_xdp_reattempt_runs_under_nftables() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result status
    _setup_fallback_test_env

    select_backend >/dev/null 2>&1 || return 1
    _boot() { rm -f "$tmpdir/nft-table" "$RUN_STATE_DIR"/*; : >"$tmpdir/nft.log"; }

    # XDP still fails: nftables was loaded first, once, and stays. What that
    # step warned about is not why XDP failed.
    _boot
    cleanup_tc_egress_dispatch() { auto_xdp_shared_warn "no egress dispatcher to remove"; }
    select_backend >"$tmpdir/log" 2>&1 || { cat "$tmpdir/log"; return 1; }
    assert_eq "$(tail -n 1 "$tmpdir/attempts")" \
        "stale=1 nftables=loaded hold=XDP activation is in progress or was interrupted" || return 1
    assert_eq "$(cat "$tmpdir/nft.log")" sync || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" nftables || return 1
    assert_eq "$(_state_field fallback_origin)" runtime || return 1
    assert_eq "$(_state_field fallback_reason)" \
        "XDP activation failed: XDP attach failed on eth0: native [unsupported, exit 2]: no driver support" || return 1

    # A launcher killed during the attempt leaves the host on that table, with
    # a record that says so.
    _boot
    ensure_xdp_loaded() { exit 9; }
    ( select_backend >/dev/null 2>&1 )
    [[ -e "$tmpdir/nft-table" ]] || { printf 'no nftables table under the attempt\n'; return 1; }
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" nftables || return 1
    assert_eq "$(_state_field active_backend)/$(_state_field fallback_origin)/$(_state_field fallback_reason)" \
        "nftables/runtime/XDP activation is in progress or was interrupted" || return 1

    # XDP works: the table is removed only after XDP was activated.
    _boot
    ensure_xdp_loaded() { [[ -e "$tmpdir/nft-table" ]] && printf 'xdp\n' >>"$tmpdir/nft.log"; }
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$tmpdir/nft.log")" $'sync\nxdp\ndelete' || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" xdp || return 1

    # nftables cannot be loaded any more: XDP is still attempted, and a start
    # that gets neither backend fails as it did before.
    _record_state --requested-backend auto --fallback-reason "XDP activation failed: x" \
        --fallback-origin runtime || return 1
    _boot
    touch "$tmpdir/nft-broken"
    ensure_xdp_loaded() { printf 'xdp\n' >>"$tmpdir/nft.log"; }
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$tmpdir/nft.log")" $'sync\nxdp' || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" xdp || return 1
    _record_state --requested-backend auto --fallback-reason "XDP activation failed: x" \
        --fallback-origin runtime || return 1
    _boot
    ensure_xdp_loaded() { return 1; }
    select_backend >/dev/null 2>&1
    status=$?
    assert_eq "$status" 1 || return 1
    [[ ! -e "$RUN_STATE_DIR/backend" ]]
)

test_fallback_reason_names_the_cause_on_one_bounded_line() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result long_text
    # The launcher's own ensure_xdp_loaded, which the fixture replaces.
    eval "real_$(declare -f ensure_xdp_loaded)"
    _setup_fallback_test_env
    ensure_xdp_loaded() { real_ensure_xdp_loaded; }
    XDP_OBJ_PATH="$tmpdir/missing.o"

    _auto_xdp_resolve_bpftool() { return 1; }
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(_state_field fallback_reason)" \
        "XDP activation failed: no usable bpftool was found for the running kernel" || return 1

    rm -f "$RUN_STATE_DIR/xdp_fallback"
    _auto_xdp_resolve_bpftool() { return 0; }
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(_state_field fallback_reason)" \
        "XDP activation failed: compiled XDP object not found at $tmpdir/missing.o" || return 1

    # What a step that cannot fail the activation warns about (seen on the
    # host that prompted this: the tracepoint notice printed before the real
    # cause) is not part of the reason.
    rm -f "$RUN_STATE_DIR/xdp_fallback" "$RUNTIME_STATE"
    touch "$tmpdir/xdp.o"
    XDP_OBJ_PATH="$tmpdir/xdp.o"
    ensure_bpffs() { :; }
    ensure_linux_conntrack() { :; }
    xdp_maps_ready() { return 1; }
    transactional_reload_xdp() { AUTO_XDP_SWITCH_MODE=generic; }
    load_sock_state_tracker() { auto_xdp_shared_warn "bpftool link create unavailable"; }
    load_syncookie_program() { :; }
    load_tc_egress_dispatch() {
        auto_xdp_shared_warn "Failed to attach the Handler egress dispatcher on eth0: Permission denied."
        return 1
    }
    select_backend >"$tmpdir/log" 2>&1 || { cat "$tmpdir/log"; return 1; }
    assert_file_contains "$tmpdir/log" "warning: bpftool link create unavailable" || return 1
    assert_eq "$(_state_field fallback_reason)" \
        "XDP activation failed: Failed to attach the Handler egress dispatcher on eth0: Permission denied." || return 1

    # Outside an activation attempt warnings are only printed.
    auto_xdp_shared_warn "unrelated" 2>/dev/null
    assert_eq "${AUTO_XDP_ACTIVATION_NOTES-unset}" unset || return 1
    assert_eq "$(_auto_xdp_activation_failure)" \
        "XDP activation failed: no cause was reported; see the service log" || return 1
    # A step that fails without a warning leaves its error here.
    AUTO_XDP_LAST_ATTACH_ERRORS="ICMP module or its kernel dependency could not be activated"
    assert_eq "$(_auto_xdp_activation_failure)" \
        "XDP activation failed: ICMP module or its kernel dependency could not be activated" || return 1
    long_text=$(printf 'x%.0s' $(seq 1 400))
    AUTO_XDP_ACTIVATION_NOTES=$'first\tcause\nsecond\033line; '"$long_text"
    assert_contains "$(_auto_xdp_activation_failure)" "XDP activation failed: first cause second line; xxx" || return 1
    assert_eq "$(_auto_xdp_activation_failure | wc -l | tr -d ' ')" 1 || return 1
    assert_eq "$(_auto_xdp_activation_failure | wc -c | tr -d ' ')" 324 || return 1
    # Cut inside a multi-byte character (the launcher may run under a byte
    # locale), the reason is stored as text that `axdp backend` cannot print.
    AUTO_XDP_ACTIVATION_NOTES="eth0: $(printf '\344\270\255%.0s' $(seq 1 200))"
    assert_contains "$(_auto_xdp_activation_failure)" "XDP activation failed: eth0: ???" || return 1
    assert_eq "$(_auto_xdp_activation_failure | LC_ALL=C tr -d ' -~\n' | wc -c | tr -d ' ')" 0 || return 1
    assert_eq "$(_auto_xdp_activation_failure | wc -c | tr -d ' ')" 324 || return 1
    unset AUTO_XDP_ACTIVATION_NOTES AUTO_XDP_LAST_ATTACH_ERRORS

    # A tuning notice at the end of a load that worked is not why the
    # attempt was given up afterwards.
    _record_state --requested-backend auto --fallback-reason "XDP activation failed: x" \
        --fallback-origin runtime || return 1
    rm -f "$RUN_STATE_DIR/xdp_fallback"
    load_tc_egress_dispatch() { :; }
    auto_tune_interface_parallelism() { auto_xdp_shared_warn "ethtool not found"; }
    touch "$tmpdir/xdp-detached"
    select_backend >"$tmpdir/log" 2>&1 || { cat "$tmpdir/log"; return 1; }
    assert_eq "$(_state_field fallback_reason)" \
        "XDP activation failed: XDP was detached from an interface while it was being activated"
)

test_fallback_reason_on_the_reattach_path_names_only_the_cause() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir
    tmpdir=$(mktemp -d)
    _setup_reattach_test_env "$tmpdir"
    _IFACES=(eth0)
    ip() { printf '%s\n' '[{"ifname":"eth0"}]'; }
    _auto_xdp_attach_candidate() { AUTO_XDP_LAST_ATTACH_MODE=native; _TEST_XDP_ATTACHED=eth0; }
    load_icmp_module() { return 0; }
    # What select_backend would record for this start.
    _reason() {
        local AUTO_XDP_ACTIVATION_NOTES=""
        _TEST_XDP_ATTACHED=""
        if ensure_xdp_loaded >/dev/null 2>&1; then printf 'activated\n'; else _auto_xdp_activation_failure; fi
    }

    # Every step that cannot fail the activation has something to say.
    load_sock_state_tracker() { auto_xdp_shared_warn "bpftool link create unavailable"; }
    load_port_handlers() { auto_xdp_shared_warn "handler object missing"; return 1; }
    auto_tune_interface_parallelism() { auto_xdp_shared_warn "ethtool not found"; }
    assert_eq "$(_reason)" activated || return 1

    _auto_xdp_record_xdp_state() { return 1; }
    assert_eq "$(_reason)" \
        "XDP activation failed: could not persist verified per-interface XDP state" || return 1

    load_tc_egress_dispatch() {
        auto_xdp_shared_warn "Failed to attach the Handler egress dispatcher on eth0: Permission denied."
        return 1
    }
    assert_eq "$(_reason)" \
        "XDP activation failed: Failed to attach the Handler egress dispatcher on eth0: Permission denied." || return 1

    _auto_xdp_attach_candidate() { return 1; }
    assert_eq "$(_reason)" "XDP activation failed: could not re-attach XDP to eth0"
)

test_xdp_reattempt_loads_a_fresh_generation() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir
    tmpdir=$(mktemp -d)
    _setup_reattach_test_env "$tmpdir"
    _IFACES=(eth0)
    ip() { printf '%s\n' '[{"ifname":"eth0"}]'; }
    _auto_xdp_attach_candidate() { printf 'reattach\n' >>"$tmpdir/calls"; AUTO_XDP_LAST_ATTACH_MODE=native; _TEST_XDP_ATTACHED=eth0; }
    _auto_xdp_record_xdp_state() { return 0; }
    load_icmp_module() { return 0; }
    transactional_reload_xdp() { printf 'reload\n' >>"$tmpdir/calls"; AUTO_XDP_SWITCH_MODE=native; }

    # The pinned generation was detached by the fallback: its maps stopped
    # following the policy, so it is replaced instead of attached again.
    AUTO_XDP_STALE_GENERATION=1 ensure_xdp_loaded >"$tmpdir/log" 2>&1 || return 1
    assert_eq "$(cat "$tmpdir/calls")" reload || return 1
    assert_file_contains "$tmpdir/log" "replacing the XDP generation that the nftables fallback detached" || return 1

    # An ordinary start still re-attaches an interface that lost the program.
    : >"$tmpdir/calls"
    ensure_xdp_loaded >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$tmpdir/calls")" reattach
)

# `axdp sync` runs select_backend beside the service's launcher. Reached while
# that launcher is switching to XDP, it used to complete "the fallback" by
# detaching the program, and the launcher then deleted the nftables table.
test_one_shot_sync_leaves_an_xdp_attempt_to_the_service() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result unfinished
    _setup_fallback_test_env
    unfinished="XDP activation is in progress or was interrupted"

    select_backend >/dev/null 2>&1 || return 1
    rm -f "$RUN_STATE_DIR/xdp_fallback"
    xdp_result=0
    # The sync arrives when XDP is attached and nftables is still on record.
    # It runs inside this launcher here, as a step of it would, and so under
    # its lock: what is pinned is that it does no harm where the lock cannot
    # be had, and that a launcher's own steps do not wait for its lock.
    ensure_xdp_loaded() {
        touch "$tmpdir/xdp-attached"
        ( AUTO_XDP_SELECTION_LOCK_WAIT=0.2 select_backend --keep-fallback >"$tmpdir/sync.log" 2>&1
          printf '%s\n' "$?" >"$tmpdir/sync.status" )
    }
    select_backend >"$tmpdir/log" 2>&1 || { cat "$tmpdir/log"; return 1; }
    assert_eq "$(cat "$tmpdir/sync.status")" 0 "$(cat "$tmpdir/sync.log")" || return 1
    assert_file_contains "$tmpdir/sync.log" "a one-shot sync leaves both to the service" || return 1
    if grep -q "no lock on" "$tmpdir/sync.log"; then cat "$tmpdir/sync.log"; return 1; fi
    [[ -e "$tmpdir/xdp-attached" ]] || { printf 'the one-shot sync detached XDP\n'; return 1; }
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" xdp || return 1
    assert_eq "$(cat "$tmpdir/nft.log")" $'sync\ndelete' "the sync must not rebuild the table" || return 1

    # A launcher killed in an attempt can leave XDP attached under the table.
    # A one-shot sync leaves that alone as well.
    touch "$tmpdir/nft-table"
    : >"$tmpdir/nft.log"
    printf 'nftables\n' >"$RUN_STATE_DIR/backend"
    printf '%s\n' "$unfinished" >"$RUN_STATE_DIR/xdp_fallback"
    _record_state --requested-backend auto --fallback-reason "$unfinished" --fallback-origin runtime || return 1
    ensure_xdp_loaded() { printf 'unexpected\n' >>"$tmpdir/attempts"; }
    select_backend --keep-fallback >/dev/null 2>&1 || return 1
    [[ -e "$tmpdir/xdp-attached" ]] || { printf 'the one-shot sync detached XDP\n'; return 1; }
    assert_eq "$(cat "$tmpdir/nft.log")" "" || return 1
    # The same when nftables is the installer's choice.
    _record_state --requested-backend auto --fallback-reason "compiled XDP object not found" \
        --fallback-origin installer || return 1
    select_backend --keep-fallback >/dev/null 2>&1 || return 1
    [[ -e "$tmpdir/xdp-attached" ]] || { printf 'the one-shot sync detached XDP\n'; return 1; }

    # The next start of the service completes the fallback that is on record.
    _record_state --requested-backend auto --fallback-reason "$unfinished" --fallback-origin runtime || return 1
    printf '%s\n' "$unfinished" >"$RUN_STATE_DIR/xdp_fallback"
    select_backend >/dev/null 2>&1 || return 1
    [[ ! -e "$tmpdir/xdp-attached" ]] || { printf 'XDP left attached beside the kept fallback\n'; return 1; }
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" nftables || return 1
    assert_eq "$(_xdp_attempts)" 1 || return 1

    # preferred_backend = "nftables" is applied by a one-shot sync as before.
    preferred=nftables
    touch "$tmpdir/xdp-attached"
    select_backend --keep-fallback >/dev/null 2>&1 || return 1
    [[ ! -e "$tmpdir/xdp-attached" ]]
)

test_xdp_detached_during_a_reattempt_keeps_the_nftables_table() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result reason
    _setup_fallback_test_env
    reason="XDP activation failed: XDP was detached from an interface while it was being activated"

    select_backend >/dev/null 2>&1 || return 1
    rm -f "$RUN_STATE_DIR/xdp_fallback"
    # The load verified its attachment, and something removed the program
    # before the launcher came to delete the table.
    ensure_xdp_loaded() { printf 'attempt\n' >>"$tmpdir/attempts"; touch "$tmpdir/xdp-detached"; }
    # What the attempt loaded beside XDP goes as it does after a cutover, and
    # a notice from removing it is not the cause.
    cleanup_tc_egress_dispatch() {
        touch "$tmpdir/egress-removed"
        auto_xdp_shared_warn "no egress dispatcher to remove"
    }
    select_backend >"$tmpdir/log" 2>&1 || { cat "$tmpdir/log"; return 1; }
    [[ -e "$tmpdir/nft-table" ]] || { printf 'the table was deleted with no XDP attached\n'; return 1; }
    [[ -e "$tmpdir/egress-removed" ]] || { printf 'the egress dispatcher of the attempt was left\n'; return 1; }
    assert_eq "$(cat "$tmpdir/nft.log")" sync || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" nftables || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/xdp_fallback")" "$reason" || return 1
    assert_eq "$(_state_field active_backend)/$(_state_field fallback_origin)/$(_state_field fallback_reason)" \
        "nftables/runtime/$reason" || return 1

    # A first activation has no table to lose and is not checked a second time.
    rm -f "$RUNTIME_STATE" "$RUN_STATE_DIR"/* "$tmpdir/nft-table"
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" xdp
)

test_backend_selection_waits_for_another_launcher() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result holder
    _setup_fallback_test_env

    # Another launcher has the lock, as `axdp sync` has until its sync ended.
    python3 - "$RUN_STATE_DIR/select.lock" "$tmpdir" <<'PY' &
import fcntl, pathlib, sys, time
root = pathlib.Path(sys.argv[2])
with open(sys.argv[1], "w") as handle:
    fcntl.flock(handle, fcntl.LOCK_EX)
    (root / "held").touch()
    time.sleep(1)
    (root / "released").touch()
PY
    holder=$!
    while [[ ! -e "$tmpdir/held" ]]; do
        kill -0 "$holder" 2>/dev/null || { printf 'lock holder failed\n'; return 1; }
        sleep 0.05
    done
    resolve_preferred_backend() {
        [[ -e "$tmpdir/released" ]] || printf 'selected beside the other launcher\n' >>"$tmpdir/early"
        printf '%s\n' "$preferred"
    }
    select_backend >"$tmpdir/log" 2>&1 || { cat "$tmpdir/log"; return 1; }
    wait "$holder"
    [[ ! -e "$tmpdir/early" ]] || { cat "$tmpdir/early"; return 1; }

    if grep -q "no lock on" "$tmpdir/log"; then cat "$tmpdir/log"; return 1; fi

    # A lock that is not given up (a child of a killed launcher can keep the
    # descriptor; this shell holds it here) delays a start for a bounded time
    # and does not stop it. The launcher runs select_backend under set -e.
    rm -f "$RUN_STATE_DIR/backend"
    ( set -e
      AUTO_XDP_SELECTION_LOCKED="" AUTO_XDP_SELECTION_LOCK_WAIT=0.2
      select_backend >"$tmpdir/log" 2>&1 )
    assert_eq "$?" 0 "$(cat "$tmpdir/log")" || return 1
    assert_file_contains "$tmpdir/log" "no lock on $RUN_STATE_DIR/select.lock" || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" nftables
)

test_selection_lock_is_given_up_for_the_daemon_and_kept_for_a_one_shot_sync() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result
    _setup_fallback_test_env
    preferred=nftables
    # Stands in for the sync script: run_sync_script replaces the launcher with it.
    printf '%s\n' 'import os, pathlib, sys' \
        'root = pathlib.Path(__file__).parent' \
        '(root / "nft-table").touch()' \
        'if "--report" in sys.argv:' \
        '    try:' \
        '        os.fstat(9)' \
        '        state = "kept"' \
        '    except OSError:' \
        '        state = "given up"' \
        '    mode = "watch" if "--watch" in sys.argv else "once"' \
        '    (root / ("lock-" + mode)).write_text(state + "\n")' >"$SYNC_SCRIPT"

    # The daemon runs for days: with the descriptor it would keep every later
    # launcher waiting.
    ( select_backend >/dev/null 2>&1 && run_sync_script watch --report )
    assert_eq "$(cat "$tmpdir/lock-watch")" "given up" || return 1
    # A one-shot sync writes to the backend it was told: the service's
    # launcher must not replace that backend until the sync has ended.
    ( select_backend >/dev/null 2>&1 && run_sync_script once --report )
    assert_eq "$(cat "$tmpdir/lock-once")" "kept"
)

test_unwritable_run_directory_does_not_stop_nftables_from_loading() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result status
    _setup_fallback_test_env
    # chmod does not bind root.
    [[ ${EUID:-$(id -u)} -ne 0 ]] || return 0
    # The launcher runs select_backend under set -e.
    _start_with_full_run_dir() {
        chmod 555 "$RUN_STATE_DIR"
        ( set -e; select_backend ) >"$tmpdir/log" 2>&1
        status=$?
        chmod 755 "$RUN_STATE_DIR"
    }

    # A host on an automatic fallback after a boot, and /run takes no file.
    # The start fails as it did (no backend file), but behind a loaded table,
    # and without an attempt that every automatic restart would repeat.
    _record_state --requested-backend auto --fallback-reason "XDP activation failed: x" \
        --fallback-origin runtime || return 1
    _start_with_full_run_dir
    assert_eq "$status" 1 "$(cat "$tmpdir/log")" || return 1
    [[ -e "$tmpdir/nft-table" ]] || { printf 'stopped before nftables was loaded\n'; cat "$tmpdir/log"; return 1; }
    assert_eq "$(_xdp_attempts)" 0 || return 1
    assert_file_contains "$tmpdir/log" "XDP was not attempted: $RUN_STATE_DIR/xdp_fallback could not be written" || return 1

    # A first fallback: XDP has just failed and the marker cannot be written.
    rm -f "$RUNTIME_STATE" "$tmpdir/nft-table"
    _start_with_full_run_dir
    assert_eq "$(_xdp_attempts)" 1 || return 1
    [[ -e "$tmpdir/nft-table" ]] || { printf 'stopped before nftables was loaded\n'; cat "$tmpdir/log"; return 1; }
    assert_file_contains "$tmpdir/log" "xdp_fallback could not be written; the next start attempts XDP again"
)

test_committed_backend_query_ignores_the_working_directory_and_fails_closed() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    set +e
    local tmpdir preferred xdp_result status mode
    _setup_fallback_test_env
    xdp_result=0
    _fake_package() {
        mkdir -p "$1/auto_xdp"
        : >"$1/auto_xdp/__init__.py"
        printf '%s\n' 'def main(argv=None):' "    $2" '    return 0' \
            'if __name__ == "__main__":' '    raise SystemExit(main())' >"$1/auto_xdp/install_state.py"
    }
    _record_state --requested-backend auto --fallback-reason "compiled XDP object not found" \
        --fallback-origin installer || return 1
    touch "$tmpdir/nft-table"

    # `axdp sync` typed in a directory that holds another auto_xdp package
    # (a source checkout), here one that would answer "xdp".
    _fake_package "$tmpdir/checkout" 'print("xdp")'
    assert_eq "$(cd "$tmpdir/checkout" && resolve_committed_backend)" nftables || return 1
    # Nor is it handed the record to write.
    ( cd "$tmpdir/checkout" && select_backend --keep-fallback >"$tmpdir/log" 2>&1 ) \
        || { cat "$tmpdir/log"; return 1; }
    assert_eq "$(_xdp_attempts)" 0 || return 1
    assert_eq "$(_state_field generation)/$(_state_field fallback_origin)" test-release/installer || return 1
    rm -f "$RUN_STATE_DIR/backend"

    # A query without a usable answer is not "nothing committed": that would
    # turn the kept nftables choice into an XDP attempt.
    _fake_package "$tmpdir/odd" 'print("enforce")'
    _fake_package "$tmpdir/broken" 'raise RuntimeError("broken install")'
    for mode in odd broken; do
        PYTHON_LIB_DIR="$tmpdir/$mode"
        resolve_committed_backend >/dev/null 2>&1
        assert_eq "$?" 2 "$mode" || return 1
        for status in "" --keep-fallback; do
            # shellcheck disable=SC2086
            if select_backend $status >"$tmpdir/log" 2>&1; then
                printf 'a backend was selected without the record (%s)\n' "$mode"
                return 1
            fi
            assert_file_contains "$tmpdir/log" "could not be evaluated; no backend is selected without it" || return 1
        done
    done
    assert_eq "$(_xdp_attempts)" 0 || return 1
    [[ ! -e "$RUN_STATE_DIR/backend" ]] || return 1

    # A record that commits nothing is an answer, and leaves the choice open.
    PYTHON_LIB_DIR="$REPO_ROOT"
    printf '{"schema": 2, "active_backend": "nftables", "healthy": false}\n' >"$RUNTIME_STATE"
    resolve_committed_backend >/dev/null 2>&1
    assert_eq "$?" 1 || return 1
    select_backend >/dev/null 2>&1 || return 1
    assert_eq "$(_xdp_attempts)" 1 || return 1
    assert_eq "$(cat "$RUN_STATE_DIR/backend")" xdp
)

# The launcher script itself, on a host that holds a released automatic
# fallback: which of its two entries may attempt XDP.
test_only_a_service_start_revises_a_fallback() (
    set +e
    local tmpdir
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/run" "$tmpdir/bin"
    printf '[policy]\nmode = "enforce"\n[daemon]\npreferred_backend = "auto"\n' >"$tmpdir/config.toml"
    printf '#!/bin/sh\necho "table inet auto_xdp { set tcp_ports { } chain input { } }"\n' >"$tmpdir/bin/nft"
    chmod +x "$tmpdir/bin/nft"
    # An XDP attempt ends at its first step, which leaves a trace.
    cat >"$tmpdir/common.sh" <<EOF_COMMON
_auto_xdp_resolve_preferred_backend() { printf 'auto\n'; }
_auto_xdp_resolve_bpftool() { printf 'attempt\n' >>"$tmpdir/attempts"; return 1; }
_auto_xdp_any_target_has_xdp() { return 1; }
_auto_xdp_runtime_generation() { printf 'test\n'; }
EOF_COMMON
    printf '%s\n' 'import pathlib, sys' \
        'log = pathlib.Path(__file__).parent / "daemon.log"' \
        'log.open("a").write(" ".join(sys.argv[1:]) + "\n")' >"$tmpdir/sync.py"
    cat >"$tmpdir/auto_xdp.env" <<EOF_ENV
IFACES="lan0"
PYTHON3_BIN="python3"
SYNC_SCRIPT="$tmpdir/sync.py"
TOML_CONFIG="$tmpdir/config.toml"
EOF_ENV
    _launcher() {
        : >"$tmpdir/daemon.log"
        CONFIG_FILE="$tmpdir/auto_xdp.env" RUN_STATE_DIR="$tmpdir/run" \
        RUNTIME_COMMON_SCRIPT="$tmpdir/common.sh" PYTHON_LIB_DIR="$REPO_ROOT" \
        INSTALL_TRANSACTION_FILE="$tmpdir/absent.json" PATH="$tmpdir/bin:$PATH" \
        RUNTIME_STATE="$tmpdir/runtime-state.json" MACHINE_STATE="$tmpdir/machine-state.json" \
            bash "$REPO_ROOT/runtime/auto_xdp_start.sh" "$@" >"$tmpdir/log" 2>&1 \
            || { cat "$tmpdir/log"; return 1; }
    }
    PYTHONPATH="$REPO_ROOT" python3 -m auto_xdp.install_state record \
        --machine-state "$tmpdir/machine-state.json" --runtime-state "$tmpdir/runtime-state.json" \
        --requested-backend auto --active-backend nftables \
        --fallback-reason "XDP activation failed: x" --fallback-origin runtime >/dev/null || return 1

    # `axdp sync`: one sync on the backend that is running, no attempt, and
    # the next start's attempt is not used up.
    _launcher --sync-once || return 1
    [[ ! -e "$tmpdir/attempts" ]] || { printf 'a one-shot sync attempted XDP\n'; return 1; }
    assert_eq "$(cat "$tmpdir/daemon.log")" "--config $tmpdir/config.toml --backend nftables" || return 1
    [[ ! -e "$tmpdir/run/xdp_fallback" ]] || return 1

    # The service start after a boot or `axdp restart` (no marker) does.
    _launcher || return 1
    assert_eq "$(cat "$tmpdir/attempts" 2>/dev/null)" attempt "$(cat "$tmpdir/log")" || return 1
    assert_eq "$(cat "$tmpdir/daemon.log")" "--config $tmpdir/config.toml --watch --backend nftables" || return 1
    assert_file_contains "$tmpdir/run/xdp_fallback" "no usable bpftool was found" || return 1

    # The service manager's next restart does not.
    _launcher || return 1
    assert_eq "$(cat "$tmpdir/attempts")" attempt || return 1
    assert_eq "$(cat "$tmpdir/daemon.log")" "--config $tmpdir/config.toml --watch --backend nftables"
)

test_cli_help_runs_without_runtime_state() (
    local output
    output=$(bash "$REPO_ROOT/axdp" help)
    assert_contains "$output" "Usage: axdp" || return 1
    assert_contains "$output" "With no arguments, axdp opens the live dashboard (axdp tui)." || return 1
    # The dashboard shows the firewall, not the host's CPU and memory.
    assert_contains "$output" "  tui [args...]          Open the live dashboard (" || return 1
    [[ "$output" != *htop* ]] || { printf 'the dashboard is still described as htop-like\n'; return 1; }
)

# main() as the installed command runs it, against another environment file
# and with a python3 that only records that it was started.
_axdp_main_with_config() {
    local tmpdir="$1" config_file="$2"
    shift 2
    mkdir -p "$tmpdir/bin"
    printf '#!/bin/sh\necho started >> "%s/python.log"\n' "$tmpdir" > "$tmpdir/bin/python3"
    chmod +x "$tmpdir/bin/python3"
    (
        source "$REPO_ROOT/axdp"
        use_test_install_paths
        CONFIG_FILE="$config_file"
        PATH="$tmpdir/bin:$BASE_PATH"
        main "$@"
    ) 2>&1
}

_assert_axdp_result() {
    local expected_status="$1" expected_output="$2" status="$3" output="$4"
    assert_eq "$status" "$expected_status" "$output" || return 1
    assert_contains "$output" "$expected_output" || return 1
    [[ "$output" != *"sourced by axdp"* && "$output" != *": Permission denied"* ]] || {
        printf 'the unreadable environment file was used:\n%s\n' "$output"
        return 1
    }
}

# The hint spells axdp the way sudo finds it on the host, which can be its
# full path; the command and its arguments are what is pinned here.
_assert_needs_root_hint() {
    local output="$1" invocation="$2" line
    while IFS= read -r line; do
        case "$line" in
            "axdp $invocation needs root; try: sudo axdp $invocation") return 0 ;;
            "axdp $invocation needs root; try: sudo /"*"/axdp $invocation") return 0 ;;
        esac
    done <<< "$output"
    printf 'no needs-root hint for [axdp %s] in:\n%s\n' "$invocation" "$output"
    return 1
}

test_unreadable_config_only_stops_commands_that_need_it() (
    set +e
    local tmpdir config output status arguments hinted
    tmpdir=$(mktemp -d)
    trap 'chmod -R u+rwx "$tmpdir"; rm -rf "$tmpdir"' EXIT
    mkdir "$tmpdir/etc" "$tmpdir/locked"
    printf 'echo "sourced by axdp"\nIFACES="lan0"\n' > "$tmpdir/etc/auto_xdp.env"
    cp "$tmpdir/etc/auto_xdp.env" "$tmpdir/locked/auto_xdp.env"
    # Help does not read the configuration at all, readable or not.
    output=$(_axdp_main_with_config "$tmpdir" "$tmpdir/etc/auto_xdp.env" help); status=$?
    _assert_axdp_result 0 "Usage: axdp" "$status" "$output" || return 1
    chmod 000 "$tmpdir/etc/auto_xdp.env" "$tmpdir/locked"
    if [[ -r "$tmpdir/etc/auto_xdp.env" ]]; then
        # Root reads a mode-000 file, so the installed permissions cannot be
        # reproduced; the deferred failure itself is covered by the next test.
        printf 'SKIP: file permissions do not apply to this user (uid %s)\n' "${EUID:-$(id -u)}"
        return 0
    fi

    for config in "$tmpdir/etc/auto_xdp.env" "$tmpdir/locked/auto_xdp.env"; do
        output=$(_axdp_main_with_config "$tmpdir" "$config" help); status=$?
        _assert_axdp_result 0 "Usage: axdp" "$status" "$output" || return 1
        output=$(_axdp_main_with_config "$tmpdir" "$config" config --help); status=$?
        _assert_axdp_result 0 "Usage: axdp config show|init" "$status" "$output" || return 1
        output=$(_axdp_main_with_config "$tmpdir" "$config" slot bogus); status=$?
        _assert_axdp_result 1 "Usage: axdp slot list" "$status" "$output" || return 1
        output=$(_axdp_main_with_config "$tmpdir" "$config" mode bogus); status=$?
        _assert_axdp_result 1 "Usage: axdp mode" "$status" "$output" || return 1

        # State-changing commands ask for root before anything looks at the
        # settings: the hint names the subcommand only and nothing is said
        # about the file.
        while IFS='|' read -r arguments hinted; do
            # shellcheck disable=SC2086
            output=$(_axdp_main_with_config "$tmpdir" "$config" $arguments); status=$?
            _assert_axdp_result 77 "needs root; try: sudo " "$status" "$output" || return 1
            _assert_needs_root_hint "$output" "$hinted" || return 1
            [[ "$output" != *"cannot read"* ]] || { printf '%s: %s\n' "$arguments" "$output"; return 1; }
        done <<'EOF_ROOT_COMMANDS'
enable|enable
restart|restart
allow sshd.service tcp/22|allow
deny sshd.service tcp/22|deny
approval list|approval list
approval approve 1|approval approve
approval-api --port 1|approval-api
EOF_ROOT_COMMANDS

        # Read-only commands need the settings too: no run on built-in defaults.
        output=$(_axdp_main_with_config "$tmpdir" "$config" explain tcp/22); status=$?
        _assert_axdp_result 77 "axdp: cannot read $config (permission denied)" "$status" "$output" || return 1
        _assert_needs_root_hint "$output" "explain tcp/22" || return 1
        output=$(_axdp_main_with_config "$tmpdir" "$config" status); status=$?
        _assert_axdp_result 77 "axdp: cannot read $config (permission denied)" "$status" "$output" || return 1
        _assert_needs_root_hint "$output" "status" || return 1
        output=$(_axdp_main_with_config "$tmpdir" "$config"); status=$?
        _assert_axdp_result 77 "axdp: cannot read $config (permission denied)" "$status" "$output" || return 1
        _assert_needs_root_hint "$output" "tui" || return 1
        [[ ! -e "$tmpdir/python.log" ]] || { printf 'a command ran without its configuration\n'; return 1; }
    done

    # A readable file and a missing one keep working as before.
    chmod 600 "$tmpdir/etc/auto_xdp.env"
    output=$(_axdp_main_with_config "$tmpdir" "$tmpdir/etc/auto_xdp.env" backend 2>&1)
    assert_contains "$output" "sourced by axdp" || return 1
    output=$(_axdp_main_with_config "$tmpdir" "$tmpdir/etc/absent.env" backend 2>&1)
    assert_file_contains "$tmpdir/python.log" "started
started"
)

test_commands_needing_config_fail_once_it_is_known_unreadable() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir output status command
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    CONFIG_FILE="$tmpdir/auto_xdp.env"
    # What load_config records for an ordinary user on an installed host.
    load_config() { CONFIG_UNREADABLE=1; }
    python3() { echo started >> "$tmpdir/python.log"; }
    systemctl() { echo started >> "$tmpdir/python.log"; }
    # A host with systemd, so that `status` would ask it first.
    SYSTEMD_RUN_DIR="$tmpdir"

    output=$( (main --help) 2>&1 ); status=$?
    assert_eq "$status" 0 "$output" || return 1
    assert_contains "$output" "Usage: axdp" || return 1
    output=$( (main port-handler bogus) 2>&1 ); status=$?
    assert_eq "$status" 1 "$output" || return 1
    assert_contains "$output" "Usage: axdp port-handler" || return 1

    for command in stats ports discover "explain tcp/22" backend status grants "config show" \
            "trust list" "acl list" "exclude list" "slot list" "handler list" log-level mode tui; do
        # shellcheck disable=SC2086
        output=$( (main $command) 2>&1 ); status=$?
        assert_eq "$status" 77 "$command: $output" || return 1
        # Nothing is printed or started before the failure.
        assert_eq "${output%%$'\n'*}" "axdp: cannot read $CONFIG_FILE (permission denied)" "$command" || return 1
        # require_root has nothing to say to root, who never gets this far
        # outside a test: load_config stops root at once.
        [[ ${EUID:-$(id -u)} -eq 0 ]] || _assert_needs_root_hint "$output" "$command" || return 1
    done
    [[ ! -e "$tmpdir/python.log" ]] || { printf 'a command ran without its configuration\n'; return 1; }
)

test_uninstall_removes_all_auto_xdp_artifacts() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir tc_scenario="${1:-success}" iface direction output status
    tmpdir=$(mktemp -d)
    local ops_log="$tmpdir/ops.log"

    BPF_PIN_DIR="$tmpdir/sys/fs/bpf/xdp_fw"
    INSTALL_ROOT="$tmpdir/usr/local/lib/auto_xdp"
    INSTALL_DIR="$INSTALL_ROOT/current"
    CONFIG_DIR="$tmpdir/etc/auto_xdp"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    RELAY_GROUP="auto-xdp"
    RELAY_GROUP_MARKER="$CONFIG_DIR/.relay-group-created"
    RUN_STATE_DIR="$tmpdir/run/auto_xdp"
    SYNC_SCRIPT="$INSTALL_DIR/xdp_port_sync.py"
    RELAY_SCRIPT="$INSTALL_DIR/pkt_relay.py"
    RUNNER_SCRIPT="$INSTALL_DIR/auto_xdp_start.sh"
    AXDP_CMD="$tmpdir/usr/local/bin/axdp"
    SYSTEMD_UNIT_DIR="$tmpdir/etc/systemd/system"
    SYSTEMD_RUN_DIR="$tmpdir/run/systemd/system"
    OPENRC_INIT_DIR="$tmpdir/etc/init.d"
    OPENRC_RUN_DIR="$tmpdir/run"
    AUTO_XDP_PROC_ROOT="$tmpdir/proc"
    IFACES="eth0 eth1"
    IFACE="eth0"

    mkdir -p \
        "$BPF_PIN_DIR" "${BPF_PIN_DIR}_next" "${BPF_PIN_DIR}_rollback" \
        "${BPF_PIN_DIR}_verifier" \
        "$INSTALL_ROOT" "$CONFIG_DIR" "$RUN_STATE_DIR" \
        "$(dirname "$SYNC_SCRIPT")" "$(dirname "$AXDP_CMD")" \
        "$SYSTEMD_UNIT_DIR" "$OPENRC_INIT_DIR"
    touch \
        "$SYNC_SCRIPT" "$RELAY_SCRIPT" "$RUNNER_SCRIPT" "$AXDP_CMD" \
        "$SYSTEMD_UNIT_DIR/xdp-port-sync.service" \
        "$SYSTEMD_UNIT_DIR/auto-xdp-relay.service" \
        "$OPENRC_INIT_DIR/xdp-port-sync" \
        "$OPENRC_INIT_DIR/auto-xdp-relay" \
        "$OPENRC_RUN_DIR/xdp-port-sync.pid" \
        "$OPENRC_RUN_DIR/auto-xdp-relay.pid" \
        "$CONFIG_FILE" "$TOML_CONFIG" "$RELAY_GROUP_MARKER"
    if [[ "$tc_scenario" != absent ]]; then
        for iface in eth0 eth1; do
            for direction in ingress egress; do
                touch "$tmpdir/tc-$iface-$direction"
            done
        done
    fi

    require_root() { return 0; }
    getent() {
        case "$1" in
            group) printf 'auto-xdp:x:991:\n'; return 0 ;;
            passwd) return 1 ;;
        esac
        return 1
    }
    groupdel() { printf 'groupdel %s\n' "$1" >>"$ops_log"; return 0; }
    systemctl() { printf 'systemctl %s\n' "$*" >>"$ops_log"; return 0; }
    rc-service() { printf 'rc-service %s\n' "$*" >>"$ops_log"; return 0; }
    rc-update() { printf 'rc-update %s\n' "$*" >>"$ops_log"; return 0; }
    ip() {
        printf 'ip %s\n' "$*" >>"$ops_log"
        case "$*" in
            "link show dev "*) return 0 ;;
            "-j -d link show dev "*) printf '[{"ifname":"%s"}]\n' "$6"; return 0 ;;
        esac
        return 0
    }
    command() {
        [[ "$tc_scenario:$*" != "missing_tc:-v tc" ]] || return 1
        builtin command "$@"
    }
    tc() {
        printf 'tc %s\n' "$*" >>"$ops_log"
        if [[ "$1" == -j ]]; then
            [[ "$tc_scenario" != query_failure ]] || return 1
            [[ "$tc_scenario" != invalid_json ]] || { printf 'invalid JSON\n'; return 0; }
            [[ "$*" == "-j filter show dev "* ]] || return 1
            if [[ -e "$tmpdir/tc-$5-$6" ]]; then
                printf '[{"kind":"bpf","options":{"handle":"0x2"}}]\n'
            else
                # Another handle at the same preference belongs to someone else.
                printf '[{"kind":"bpf","options":{"handle":"0x3"}}]\n'
            fi
            return 0
        fi
        [[ "$*" == "filter del dev "* && "${6:-}:${7:-}:${8:-}:${10:-}:${11:-}:${12:-}" \
            == "protocol:all:pref:handle:2:bpf" ]] || return 255
        case "$5:$9" in ingress:49151|egress:49153) ;; *) return 1 ;; esac
        [[ "$tc_scenario" != delete_failure ]] || return 2
        [[ "$tc_scenario" != residual_filter ]] || return 0
        [[ -e "$tmpdir/tc-$4-$5" ]] || return 2
        rm "$tmpdir/tc-$4-$5"
    }
    nft() {
        printf 'nft %s\n' "$*" >>"$ops_log"
        case "$*" in
            "list table "*) return 1 ;;
        esac
        return 0
    }
    python3() {
        if [[ "$1" == -c && "${*:3}" == 'auto_xdp.bpf.conntrack --remove' ]]; then
            printf 'conntrack remove\n' >> "$ops_log"
            [[ "$tc_scenario" != conntrack_failure ]]
            return
        fi
        command python3 "$@"
    }

    PYTHON_LIB_DIR="$REPO_ROOT"
    output=$(run_uninstall 2>&1)
    status=$?
    case "$tc_scenario" in
        delete_failure|query_failure|invalid_json|residual_filter|missing_tc|conntrack_failure)
            assert_eq "$status" 1 "$tc_scenario: $output" || return 1
            [[ -f "$AXDP_CMD" && -d "$INSTALL_ROOT" && -d "$BPF_PIN_DIR" && -d "$CONFIG_DIR" ]] \
                || { printf 'TC failure deleted retry assets\n'; return 1; }
            assert_contains "$output" "Uninstall stopped before deleting runtime files" || return 1
            if [[ "$tc_scenario" != conntrack_failure ]]; then
                ! grep -q 'conntrack remove' "$ops_log" || return 1
            fi
            [[ "$output" != *"completely uninstalled"* ]]
            return ;;
        *) assert_eq "$status" 0 "$output" || return 1 ;;
    esac
    for iface in eth0 eth1; do
        for direction in ingress egress; do
            [[ ! -e "$tmpdir/tc-$iface-$direction" ]] \
                || { printf 'TC filter remains on %s %s\n' "$iface" "$direction"; return 1; }
        done
    done

    local path
    for path in \
        "$BPF_PIN_DIR" "${BPF_PIN_DIR}_next" "${BPF_PIN_DIR}_rollback" \
        "${BPF_PIN_DIR}_verifier" \
        "$INSTALL_DIR" "$CONFIG_DIR" "$RUN_STATE_DIR" \
        "$SYNC_SCRIPT" "$RELAY_SCRIPT" "$RUNNER_SCRIPT" "$AXDP_CMD" \
        "$SYSTEMD_UNIT_DIR/xdp-port-sync.service" \
        "$SYSTEMD_UNIT_DIR/auto-xdp-relay.service" \
        "$OPENRC_INIT_DIR/xdp-port-sync" \
        "$OPENRC_INIT_DIR/auto-xdp-relay" \
        "$OPENRC_RUN_DIR/xdp-port-sync.pid" \
        "$OPENRC_RUN_DIR/auto-xdp-relay.pid"; do
        [[ ! -e "$path" ]] || {
            printf 'uninstall left artifact: %s\n' "$path"
            return 1
        }
    done

    assert_file_contains "$ops_log" "ip link set dev eth1 xdpgeneric off" || return 1
    assert_file_contains "$ops_log" "groupdel auto-xdp" || return 1
    assert_file_contains "$ops_log" "conntrack remove" || return 1
    if grep -q "qdisc del" "$ops_log"; then
        printf 'uninstall deleted the shared clsact qdisc\n'
        return 1
    fi
)

test_uninstall_verifies_tc_cleanup_before_removing_files() (
    local scenario
    for scenario in absent delete_failure query_failure invalid_json residual_filter missing_tc conntrack_failure; do
        test_uninstall_removes_all_auto_xdp_artifacts "$scenario" || return 1
    done
)

test_uninstall_systemd_lifecycle() (
    local scenario
    for scenario in success failed_unit missing_unit no_manager query_failure stop_failure \
        disable_failure still_running still_enabled reload_failure reload_retry reset_failure residual_unit; do
        (
            source "$REPO_ROOT/axdp"
            use_test_install_paths
            set +e
            local tmpdir unit output status
            tmpdir=$(mktemp -d)
            BPF_PIN_DIR="$tmpdir/bpf/xdp_fw"
            INSTALL_ROOT="$tmpdir/lib/auto_xdp"
            INSTALL_DIR="$INSTALL_ROOT/current"
            CONFIG_DIR="$tmpdir/etc/auto_xdp"
            RUN_STATE_DIR="$tmpdir/run/auto_xdp"
            AXDP_CMD="$tmpdir/bin/axdp"
            SYSTEMD_UNIT_DIR="$tmpdir/systemd/system"
            SYSTEMD_RUN_DIR="$tmpdir/run/systemd/system"
            OPENRC_INIT_DIR="$tmpdir/init.d"
            OPENRC_RUN_DIR="$tmpdir/run"
            AUTO_XDP_PROC_ROOT="$tmpdir/proc"
            RELAY_GROUP_MARKER="$CONFIG_DIR/.relay-group-created"
            mkdir -p "$BPF_PIN_DIR" "$INSTALL_ROOT" "$CONFIG_DIR" "$RUN_STATE_DIR" \
                "${AXDP_CMD%/*}" "$SYSTEMD_UNIT_DIR/multi-user.target.wants"
            [[ "$scenario" == no_manager ]] || mkdir -p "$SYSTEMD_RUN_DIR/multi-user.target.wants"
            touch "$AXDP_CMD"
            for unit in "$SERVICE_NAME.service" "$RELAY_SERVICE_NAME.service"; do
                [[ "$scenario:$unit" == "missing_unit:$RELAY_SERVICE_NAME.service" ]] \
                    || touch "$SYSTEMD_UNIT_DIR/$unit"
                ln -s "../$unit" "$SYSTEMD_UNIT_DIR/multi-user.target.wants/$unit"
                [[ "$scenario" == no_manager ]] || ln -s "$SYSTEMD_UNIT_DIR/$unit" \
                    "$SYSTEMD_RUN_DIR/multi-user.target.wants/$unit"
            done
            require_root() { :; }
            python3() {
                [[ "$1" != -c || "${*:3}" != 'auto_xdp.bpf.conntrack --remove' ]] || return 0
                command python3 "$@"
            }
            ip() { return 1; } # No real network interface is touched.
            nft() { return 1; }
            rc-service() { :; }
            rc-update() { :; }
            systemctl() {
                printf '%s\n' "$*" >> "$tmpdir/systemctl.log"
                [[ "$scenario" != no_manager ]] || return 1
                local action="$1" name="${*: -1}" links
                [[ "$name" == *.service ]] || name+=.service
                case "$action" in
                    show)
                        [[ "$scenario" != query_failure ]] || return 1
                        case "$*" in
                            *LoadState*)
                                if [[ -e "$SYSTEMD_UNIT_DIR/$name" || "$scenario" == residual_unit ]] \
                                    || { [[ "$scenario" == reload_retry ]] && [[ ! -e "$tmpdir/removed-reloaded" ]]; }; then
                                    printf 'loaded\n'
                                else
                                    printf 'not-found\n'
                                fi ;;
                            *ActiveState*)
                                if [[ "$scenario" == still_running ]]; then
                                    printf 'active\n'
                                elif [[ "$scenario" == failed_unit || "$scenario" == reset_failure ]] \
                                    && [[ ! -e "$tmpdir/reset-$name" ]]; then
                                    # A deleted failed unit must be reset explicitly.
                                    printf 'failed\n'
                                else
                                    printf 'inactive\n'
                                fi ;;
                            *) return 1 ;;
                        esac ;;
                    disable)
                        [[ "$scenario" != disable_failure ]] || return 1
                        [[ "$scenario:$*" != stop_failure:*--now* ]] || return 1
                        links="$SYSTEMD_UNIT_DIR"
                        [[ "$*" != *--runtime* ]] || links="$SYSTEMD_RUN_DIR"
                        shift
                        for name in "$@"; do
                            [[ "$name" != -* ]] || continue
                            [[ "$name" == *.service ]] || name+=.service
                            [[ -e "$SYSTEMD_UNIT_DIR/$name" ]] || return 1
                            [[ "$scenario" == still_enabled ]] \
                                || rm -f "$links/multi-user.target.wants/$name"
                        done ;;
                    stop) [[ "$scenario" != stop_failure ]] ;;
                    is-enabled)
                        if [[ -e "$SYSTEMD_UNIT_DIR/$name" ]]; then
                            if [[ -L "$SYSTEMD_UNIT_DIR/multi-user.target.wants/$name" ]]; then
                                printf 'enabled\n'; return 0
                            fi
                            if [[ -L "$SYSTEMD_RUN_DIR/multi-user.target.wants/$name" ]]; then
                                printf 'enabled-runtime\n'; return 0
                            fi
                            printf 'disabled\n'; return 1
                        fi
                        printf 'not-found\n'; return 4 ;;
                    daemon-reload)
                        if [[ ! -e "$SYSTEMD_UNIT_DIR/$SERVICE_NAME.service" ]]; then
                            [[ "$scenario" != reload_failure ]] || return 1
                            if [[ "$scenario" == reload_retry && ! -e "$tmpdir/reload-failed-once" ]]; then
                                touch "$tmpdir/reload-failed-once"
                                return 1
                            fi
                            touch "$tmpdir/removed-reloaded"
                        fi ;;
                    reset-failed)
                        [[ "$scenario" != reset_failure ]] || return 1
                        [[ ! -e "$SYSTEMD_UNIT_DIR/$name" ]] || return 1
                        touch "$tmpdir/reset-$name" ;;
                    *) return 1 ;;
                esac
            }
            output=$(run_uninstall eth0 2>&1)
            status=$?
            if [[ "$scenario" == reload_retry ]]; then
                [[ $status -ne 0 && -f "$AXDP_CMD" && -d "$BPF_PIN_DIR" ]] || exit 1
                output=$(run_uninstall eth0 2>&1)
                status=$?
            fi
            case "$scenario" in
                success|failed_unit|missing_unit|no_manager|reload_retry)
                    assert_eq "$status" 0 "$scenario: $output" || exit 1
                    for unit in "$SERVICE_NAME.service" "$RELAY_SERVICE_NAME.service"; do
                        [[ ! -e "$SYSTEMD_UNIT_DIR/$unit" && ! -L "$SYSTEMD_UNIT_DIR/$unit" ]] || exit 1
                        [[ ! -L "$SYSTEMD_UNIT_DIR/multi-user.target.wants/$unit" ]] || exit 1
                        [[ ! -L "$SYSTEMD_RUN_DIR/multi-user.target.wants/$unit" ]] || exit 1
                    done
                    [[ ! -e "$AXDP_CMD" ]] || exit 1
                    if [[ "$scenario" == no_manager ]]; then
                        [[ ! -e "$tmpdir/systemctl.log" ]] || exit 1
                    else
                        assert_file_contains "$tmpdir/systemctl.log" "daemon-reload" || exit 1
                        if [[ "$scenario" == failed_unit ]]; then
                            assert_file_contains "$tmpdir/systemctl.log" "reset-failed $SERVICE_NAME.service" || exit 1
                            assert_file_contains "$tmpdir/systemctl.log" "reset-failed $RELAY_SERVICE_NAME.service" || exit 1
                        fi
                    fi ;;
                *)
                    [[ $status -ne 0 ]] || { printf '%s falsely reported success\n' "$scenario"; exit 1; }
                    [[ -f "$AXDP_CMD" && -d "$INSTALL_ROOT" && -d "$BPF_PIN_DIR" && -d "$CONFIG_DIR" ]] \
                        || { printf '%s deleted retry assets\n' "$scenario"; exit 1; } ;;
            esac
        ) || { printf 'systemd uninstall scenario failed: %s\n' "$scenario"; return 1; }
    done
)

test_uninstall_preserves_used_relay_group() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir groupdel_called=0
    tmpdir=$(mktemp -d)
    CONFIG_DIR="$tmpdir/etc/auto_xdp"
    RELAY_GROUP="auto-xdp"
    RELAY_GROUP_MARKER="$CONFIG_DIR/.relay-group-created"
    mkdir -p "$CONFIG_DIR"
    touch "$RELAY_GROUP_MARKER"

    getent() {
        case "$1" in
            group) printf 'auto-xdp:x:991:operator\n'; return 0 ;;
            passwd) return 1 ;;
        esac
        return 1
    }
    groupdel() { groupdel_called=1; return 0; }

    _remove_owned_relay_group || return 1
    [[ $groupdel_called -eq 0 ]] || return 1
    [[ ! -e "$RELAY_GROUP_MARKER" ]] || return 1
)

test_uninstall_keeps_runtime_when_xdp_detach_fails() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/sys/fs/bpf/xdp_fw"
    INSTALL_ROOT="$tmpdir/usr/local/lib/auto_xdp"
    INSTALL_DIR="$INSTALL_ROOT/current"
    AUTO_XDP_PROC_ROOT="$tmpdir/proc"
    SYSTEMD_RUN_DIR="$tmpdir/run/systemd/system"
    IFACES="eth0"
    mkdir -p "$BPF_PIN_DIR" "$INSTALL_DIR"

    require_root() { return 0; }
    systemctl() { return 0; }
    # Keep the OpenRC services of the machine running the test alone.
    rc-service() { return 0; }
    rc-update() { return 0; }
    ip() {
        case "$*" in
            "link show dev eth0") return 0 ;;
            "-j -d link show dev eth0") printf '[{"ifname":"eth0","xdp":{"mode":1,"prog":{"id":42}}}]\n'; return 0 ;;
        esac
        return 0
    }
    tc() { return 0; }
    nft() { return 1; }
    PYTHON_LIB_DIR="$REPO_ROOT"

    run_uninstall >/dev/null 2>&1
    local status=$?
    assert_eq "$status" "1" || return 1
    [[ -d "$BPF_PIN_DIR" && -d "$INSTALL_DIR" ]] || {
        printf 'uninstall removed retry assets after detach verification failed\n'
        return 1
    }
)

test_uninstall_stops_only_exact_runtime_process_argv() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    AUTO_XDP_PROC_ROOT="$tmpdir/proc"
    SYNC_SCRIPT="/usr/local/lib/auto_xdp/current/xdp_port_sync.py"
    mkdir -p "$AUTO_XDP_PROC_ROOT/100" "$AUTO_XDP_PROC_ROOT/101"
    printf 'bash\0-lc\0test /usr/local/lib/auto_xdp/current/xdp_port_sync.py\0' \
        >"$AUTO_XDP_PROC_ROOT/100/cmdline"
    printf 'python3\0/usr/local/lib/auto_xdp/current/xdp_port_sync.py\0--watch\0' \
        >"$AUTO_XDP_PROC_ROOT/101/cmdline"

    local killed="$tmpdir/killed"
    kill() { printf '%s\n' "$1" >>"$killed"; rm -rf "$AUTO_XDP_PROC_ROOT/$1"; }

    _stop_runtime_processes

    assert_eq "$(<"$killed")" "101"
)

test_main_dispatches_uninstall_command() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    load_config() { return 0; }
    run_uninstall() { printf 'uninstall %s\n' "$*"; }

    assert_eq "$(main uninstall eth9)" "uninstall eth9"
)

# The shell contracts exercise the real loader and fake bpftool. Object and
# pinned-map inspection are isolated here; actual ELF/ABI checks run on Linux.
_mock_protocol_inspection() {
    local root="$1"
    cat >"$root/sitecustomize.py" <<'PY'
from auto_xdp.admin import handlers
abi = handlers.HandlerMapAbi(2, 4, 4, 1, 0)
def declarations(obj):
    names = ["slot_ctx_map"]
    if obj.name == "sctp_handler.o":
        names += ["sctp_whitelist", "pkt_counters", "byte_counters", "pkt_ringbuf", "evt_budget", "xdp_runtime_cfg"]
    return {name: abi for name in names}
handlers.handler_object_maps = declarations
handlers.pinned_handler_map_abi = lambda path: abi
handlers.handler_object_programs = lambda obj: ("entry", None)
handlers._pinned_u32_lookup = lambda path, key: handlers.prog_array_entry_id(path, int.from_bytes(key, "little"))
PY
    PYTHON_LIB_DIR="$root:$REPO_ROOT"
}

test_slot_load_sctp_reuses_shared_maps() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    INSTALL_DIR="$tmpdir/install"
    HANDLERS_DIR="$tmpdir/etc/handlers"
    TOML_CONFIG="$tmpdir/config.toml"
    PYTHON_LIB_DIR="$REPO_ROOT"
    require_root() { :; }
    mkdir -p "$BPF_PIN_DIR/handlers" "$INSTALL_DIR/handlers" "$HANDLERS_DIR" "$tmpdir/bin"
    touch \
        "$BPF_PIN_DIR/slot_ctx_map" \
        "$BPF_PIN_DIR/sctp_whitelist" \
        "$BPF_PIN_DIR/proto_handlers" \
        "$BPF_PIN_DIR/pkt_counters" \
        "$BPF_PIN_DIR/byte_counters" \
        "$BPF_PIN_DIR/pkt_ringbuf" \
        "$BPF_PIN_DIR/evt_budget" \
        "$BPF_PIN_DIR/xdp_runtime_cfg" \
        "$INSTALL_DIR/handlers/sctp_handler.o"
    cat >"$TOML_CONFIG" <<'EOF_CFG'
[slots]
enabled = []
EOF_CFG

    cat >"$tmpdir/bin/bpftool" <<EOF_BPFSH
#!/bin/sh
printf '%s\n' "\$*" >> "$tmpdir/bpftool.log"
if [ "\$1 \$2" = "prog load" ]; then
    : > "\$4"
elif [ "\$1 \$2 \$3" = "-j prog show" ]; then
    printf '%s\n' '{"id":132}'
elif [ "\$1 \$2" = "map update" ]; then
    printf '%s\n' 132 > "$tmpdir/active-id"
elif [ "\$1 \$2 \$3" = "-j map lookup" ]; then
    [ -f "$tmpdir/active-id" ] || exit 1
    printf '%s\n' '{"key":[132,0,0,0],"value":[132,0,0,0]}'
fi
exit 0
EOF_BPFSH
    chmod +x "$tmpdir/bin/bpftool"

    _mock_protocol_inspection "$tmpdir"
    PATH="$tmpdir/bin:$BASE_PATH"
    run_slot load sctp >/dev/null || return 1

    assert_file_contains "$tmpdir/bpftool.log" "map name slot_ctx_map pinned $BPF_PIN_DIR/slot_ctx_map" || return 1
    assert_file_contains "$tmpdir/bpftool.log" "map name sctp_whitelist pinned $BPF_PIN_DIR/sctp_whitelist" || return 1
    local map_name
    for map_name in pkt_counters byte_counters pkt_ringbuf evt_budget xdp_runtime_cfg; do
        assert_file_contains "$tmpdir/bpftool.log" "map name $map_name pinned $BPF_PIN_DIR/$map_name" || return 1
    done
)

test_slot_load_custom_c_compiles_and_persists_object_path() (
    source "$REPO_ROOT/axdp"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    INSTALL_DIR="$tmpdir/install"
    HANDLERS_DIR="$tmpdir/etc/handlers"
    TOML_CONFIG="$tmpdir/config.toml"
    PYTHON_LIB_DIR="$REPO_ROOT"
    require_root() { :; }
    mkdir -p "$BPF_PIN_DIR/handlers" "$INSTALL_DIR/handlers" "$HANDLERS_DIR" "$tmpdir/bin"
    touch \
        "$BPF_PIN_DIR/slot_ctx_map" \
        "$BPF_PIN_DIR/proto_handlers" \
        "$INSTALL_DIR/handlers/xdp_slot_ctx.h"
    cat >"$TOML_CONFIG" <<'EOF_CFG'
[slots]
enabled = []
EOF_CFG
    cat >"$tmpdir/custom_handler.c" <<'EOF_SRC'
// test source
EOF_SRC

    cat >"$tmpdir/bin/clang" <<EOF_CLANG
#!/bin/sh
out=""
prev=""
for arg in "\$@"; do
  if [ "\$prev" = "-o" ]; then
    out="\$arg"
    break
  fi
  prev="\$arg"
done
printf '%s\n' "\$*" >> "$tmpdir/clang.log"
: > "\$out"
exit 0
EOF_CLANG
    cat >"$tmpdir/bin/bpftool" <<EOF_BPFSH
#!/bin/sh
printf '%s\n' "\$*" >> "$tmpdir/bpftool.log"
if [ "\$1 \$2" = "prog load" ]; then
    : > "\$4"
elif [ "\$1 \$2 \$3" = "-j prog show" ]; then
    printf '%s\n' '{"id":99}'
elif [ "\$1 \$2" = "map update" ]; then
    printf '%s\n' 99 > "$tmpdir/active-id"
elif [ "\$1 \$2 \$3" = "-j map lookup" ]; then
    [ -f "$tmpdir/active-id" ] || exit 1
    printf '%s\n' '{"key":[99,0,0,0],"value":[99,0,0,0]}'
fi
exit 0
EOF_BPFSH
    chmod +x "$tmpdir/bin/clang" "$tmpdir/bin/bpftool"

    _mock_protocol_inspection "$tmpdir"
    PATH="$tmpdir/bin:$BASE_PATH"
    run_slot load 99 "$tmpdir/custom_handler.c" >/dev/null || return 1

    assert_file_contains "$tmpdir/clang.log" "$tmpdir/custom_handler.c" || return 1
    assert_file_contains "$tmpdir/bpftool.log" "$HANDLERS_DIR/custom_99_custom_handler.o" || return 1
    assert_file_contains "$TOML_CONFIG" "[[slots.enabled]]" || return 1
    assert_file_contains "$TOML_CONFIG" 'proto = 99' || return 1
    assert_file_contains "$TOML_CONFIG" 'path = "'"$HANDLERS_DIR"'/custom_99_custom_handler.o"'
)

run_discovered_tests "${BASH_SOURCE[0]}" "axdp"
finish_tests
