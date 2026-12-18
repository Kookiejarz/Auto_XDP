#!/usr/bin/env bash

set -Eeuo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]:-}")/../.." && pwd)
# shellcheck source=tests/bash/diagnostics.sh
source "$REPO_ROOT/tests/bash/diagnostics.sh"
enable_test_error_diagnostics

require_record() {
    local log="$1" record="$2"
    grep -qx "$record" "$log" || {
        printf '[ERROR] installer artifact check: missing %s in %s\n' "$record" "$log" >&2
        exit 1
    }
}

# The installer's own milestones, each exactly once and in order. They carry
# the product name because package managers write into the same log: dnf 4
# prints a bare "Transaction Summary" and dnf5 "[1/5] ..." progress lines.
require_transaction_progress() {
    local log="$1" milestones expected
    milestones=$(awk '$0 == "Auto XDP Transaction Summary" || $0 == "install_result=complete" { print; next }
                      /^Auto XDP \[[0-9]+\/[0-9]+\] / { print $3 }' "$log")
    expected=$'Auto XDP Transaction Summary\n[1/5]\n[2/5]\n[3/5]\n[4/5]\n[5/5]\ninstall_result=complete'
    [[ "$milestones" == "$expected" ]] || {
        printf '[ERROR] missing or out-of-order installer phases in %s:\n%s\n' "$log" "$milestones" >&2
        return 1
    }
}

main() {
    local install_log="" reinstall_log="" expected_status="fresh" module
    local usage="usage: assert_install_artifacts.sh INSTALL_LOG [--replace] [REINSTALL_LOG]"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --replace)
                expected_status="replace"
                shift
                ;;
            -*)
                printf '[ERROR] installer artifact check: %s\n' "$usage" >&2
                exit 1
                ;;
            *)
                if [[ -z "$install_log" ]]; then
                    install_log="$1"
                elif [[ -z "$reinstall_log" ]]; then
                    reinstall_log="$1"
                else
                    printf '[ERROR] installer artifact check: %s\n' "$usage" >&2
                    exit 1
                fi
                shift
                ;;
        esac
    done

    [[ -n "$install_log" ]] || {
        printf '[ERROR] installer artifact check: %s\n' "$usage" >&2
        exit 1
    }

    [[ -f "$install_log" ]] || {
        printf '[ERROR] installer artifact check: missing log %s\n' "$install_log" >&2
        exit 1
    }

    require_record "$install_log" "install_status=${expected_status}"
    require_transaction_progress "$install_log"

    test -x /usr/local/bin/axdp
    test -L /usr/local/lib/auto_xdp/current
    test -x /usr/local/lib/auto_xdp/current/auto_xdp_start.sh
    test -f /usr/local/lib/auto_xdp/current/auto_xdp_bpf_helpers.py
    test -f /usr/local/lib/auto_xdp/current/release.json
    # The active release, its rollback target and one more are all that stay.
    test "$(find /usr/local/lib/auto_xdp/releases -mindepth 1 -maxdepth 1 -type d | wc -l)" -le 3
    test -s /usr/local/lib/auto_xdp/current/xdp_firewall.o
    test -s /usr/local/lib/auto_xdp/current/tc_egress_dispatch.o
    test -s /usr/local/lib/auto_xdp/current/xdp_map_abi.txt
    for module in admin/cli.py admin/approvals.py admin/handler_catalog.py admin/ssh_session.py \
                  tui/app.py tui/busy.py tui/widgets.py tui/handler_editor.py \
                  telemetry/events.py telemetry/relay_client.py discovery/listeners.py discovery/listener_check.py \
                  discovery/registry.py discovery/ownership.py discovery/publications.py \
                  bpf/conntrack.py bpf/gate.py bpf/listener.py bpf/ring.py; do
        test -s "/usr/local/lib/auto_xdp/current/python/auto_xdp/$module"
    done
    test ! -e /usr/local/bin/auto_xdp_start.sh
    test ! -e /usr/local/bin/xdp_port_sync.py
    test ! -e /usr/local/bin/pkt_relay.py
    test -f /etc/auto_xdp/config.toml
    test -d /etc/auto_xdp/handlers
    # Builtins belong to the immutable release; /etc holds operator handlers.
    test -s /usr/local/lib/auto_xdp/current/handlers/minecraft_handler.o
    command -v clang >/dev/null
    command -v bpftool >/dev/null

    if [[ -n "$reinstall_log" ]]; then
        [[ -f "$reinstall_log" ]] || {
            printf '[ERROR] installer artifact check: missing reinstall log %s\n' "$reinstall_log" >&2
            exit 1
        }
        require_record "$reinstall_log" "install_status=replace"
        require_transaction_progress "$reinstall_log"
    fi

    printf '[INFO] installer artifacts: passed\n'
}

if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
    main "$@"
fi
