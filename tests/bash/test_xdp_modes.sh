#!/usr/bin/env bash
# auto-xdp-test-suite: component
set -euo pipefail
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
# shellcheck source=tests/bash/testlib.sh
source "$REPO_ROOT/tests/bash/testlib.sh"

test_xdp_mode_uses_json_and_ignores_names() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    local payload expected actual
    ip() {
        [[ "$*" == '-j -d link show dev xdpgeneric0' ]] || return 1
        printf '%s\n' "$payload"
    }
    while IFS='|' read -r expected payload; do
        actual=$(_auto_xdp_iface_xdp_mode xdpgeneric0)
        assert_eq "$actual" "$expected" "$payload" || return 1
    done <<'EOF'
none|[{"ifname":"xdpgeneric0","ifalias":"prog/xdp native"}]
native|[{"ifname":"xdpgeneric0","xdp":{"mode":1,"prog":{"id":77}}}]
generic|[{"ifname":"xdpgeneric0","xdp":{"mode":2,"prog":{"id":77}}}]
offload|[{"ifname":"xdpgeneric0","xdp":{"mode":3,"id":77}}]
multi|[{"ifname":"xdpgeneric0","xdp":{"mode":4,"attached":[{"mode":1},{"mode":3}]}}]
unknown|[{"ifname":"xdpgeneric0","xdp":{"mode":99}}]
unknown|7: xdpgeneric0: <UP> prog/xdp
EOF
)

test_xdp_mode_query_error_does_not_claim_no_attachment() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    ip() { printf 'Operation not permitted\n' >&2; return 1; }
    assert_eq "$(_auto_xdp_iface_xdp_mode eth0)" "unknown" || return 1
    ip() { printf 'Device "eth0" does not exist.\n' >&2; return 1; }
    assert_eq "$(_auto_xdp_iface_xdp_mode eth0)" "none"
)

test_xdp_mode_parser_works_from_installed_layout_outside_source_tree() (
    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    mkdir -p "$tmpdir/release/python/auto_xdp"
    cp "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh" "$tmpdir/release/auto_xdp_runtime_common.sh"
    cp "$REPO_ROOT/auto_xdp/"{__init__,xdp_link}.py "$tmpdir/release/python/auto_xdp/"
    source "$tmpdir/release/auto_xdp_runtime_common.sh"
    use_test_install_paths
    PYTHON_LIB_DIR="$tmpdir/missing"
    ip() { printf '[{"ifname":"xdpgeneric0","xdp":{"mode":1,"prog":{"id":77}}}]\n'; }
    cd / || return 1
    assert_eq "$(_auto_xdp_iface_xdp_mode xdpgeneric0)" native
)

test_xdp_auto_retries_after_unsupported_and_keeps_first_error() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    _auto_xdp_saved_iface_mode() { printf 'auto:auto\n'; }
    ip() { printf '[{"ifname":"eth0"}]\n'; }
    _auto_xdp_attach_mode() {
        printf '%s\n' "$3" >> "$tmpdir/modes"
        if [[ "$3" == native ]]; then
            printf 'Error: interface xdpdrv attach failed: Operation not supported\n' >&2
            return 1
        fi
    }
    _auto_xdp_attach_candidate eth0 /pins/prog 2> "$tmpdir/errors" || return 1
    assert_eq "$(cat "$tmpdir/modes")" $'native\ngeneric' || return 1
    assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" generic || return 1
    assert_eq "$AUTO_XDP_ATTACH_FATAL" 0 || return 1
    assert_contains "$AUTO_XDP_LAST_ATTACH_ERRORS" 'native [unsupported' || return 1
    assert_file_contains "$tmpdir/errors" 'Operation not supported'
)

test_xdp_auto_does_not_hide_fatal_errors_with_generic() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    local tmpdir error expected status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    _auto_xdp_saved_iface_mode() { printf 'auto:auto\n'; }
    ip() { printf '[{"ifname":"eth0"}]\n'; }
    _auto_xdp_attach_mode() {
        printf '%s\n' "$3" >> "$tmpdir/modes"
        if [[ "$3" == native ]]; then
            [[ "$LC_ALL" == C ]] || return 99
            printf '%s\n' "$error" >&2
            return 1
        fi
    }
    while IFS='|' read -r expected error; do
        : > "$tmpdir/modes"
        # Exercise the same locale contract as the real bpftool invocation.
        if LC_ALL=C _auto_xdp_attach_candidate eth0 /pins/prog 2> "$tmpdir/errors"; then
            printf 'fatal %s unexpectedly fell back\n' "$expected"
            return 1
        else
            status=$?
        fi
        assert_eq "$status" 1 || return 1
        assert_eq "$(cat "$tmpdir/modes")" native || return 1
        assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" '' || return 1
        assert_eq "$AUTO_XDP_LAST_ATTACH_ERROR_CLASS" "$expected" || return 1
        assert_eq "$AUTO_XDP_ATTACH_FATAL" 1 || return 1
        assert_file_contains "$tmpdir/errors" "$error" || return 1
    done <<'EOF'
permission|Error: interface xdpdrv attach failed: Operation not permitted
permission|Error: interface xdpdrv attach failed: Permission denied
resource|Error: interface xdpdrv attach failed: Cannot allocate memory
resource|Error: interface xdpdrv attach failed: No space left on device
resource|Error: interface xdpdrv attach failed: No buffer space available
configuration|Error: interface xdpdrv attach failed: Invalid argument
busy|Error: interface xdpdrv attach failed: Device or resource busy
device|Error: invalid devname eth0
tooling|bpftool: command not found
unknown|Error: can't get pinned program: Operation not supported
unknown|kernel rejected test candidate
EOF
)

test_xdp_auto_retains_both_errors_when_fallback_fails() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    local output
    _auto_xdp_saved_iface_mode() { printf 'auto:auto\n'; }
    ip() { printf '[{"ifname":"eth0"}]\n'; }
    _auto_xdp_attach_mode() {
        if [[ "$3" == native ]]; then
            printf 'Error: interface xdpdrv attach failed: Operation not supported\n' >&2
        else
            printf 'Error: interface xdpgeneric attach failed: Cannot allocate memory\n' >&2
        fi
        return 1
    }
    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    if _auto_xdp_attach_candidate eth0 /pins/prog 2> "$tmpdir/errors"; then return 1; fi
    output=$(cat "$tmpdir/errors")
    assert_contains "$output" 'native [unsupported' || return 1
    assert_contains "$output" 'generic [resource' || return 1
    assert_contains "$AUTO_XDP_LAST_ATTACH_ERRORS" 'Operation not supported' || return 1
    assert_contains "$AUTO_XDP_LAST_ATTACH_ERRORS" 'Cannot allocate memory' || return 1
    assert_eq "$AUTO_XDP_ATTACH_FATAL" 1
)

test_xdp_mode_conflict_requires_confirmed_existing_opposite_mode() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    local tmpdir active
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    _auto_xdp_saved_iface_mode() { printf 'auto:auto\n'; }
    ip() { printf '%s\n' "$active"; }
    _auto_xdp_attach_mode() {
        printf '%s\n' "$3" >> "$tmpdir/modes"
        if [[ "$3" == native ]]; then
            printf 'Error: interface xdpdrv attach failed: File exists\n' >&2
            return 1
        fi
    }
    active='[{"ifname":"eth0","xdp":{"mode":2,"prog":{"id":77}}}]'
    _auto_xdp_attach_candidate eth0 /pins/prog 2> "$tmpdir/errors" || return 1
    assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" generic || return 1
    assert_eq "$(cat "$tmpdir/modes")" $'native\ngeneric' || return 1
    : > "$tmpdir/modes"
    active='[{"ifname":"eth0"}]'
    if _auto_xdp_attach_candidate eth0 /pins/prog 2> "$tmpdir/errors"; then return 1; fi
    assert_eq "$(cat "$tmpdir/modes")" native || return 1
    assert_eq "$AUTO_XDP_ATTACH_FATAL" 1
)

test_xdp_explicit_mode_does_not_downgrade_on_unsupported() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    _auto_xdp_saved_iface_mode() { printf 'native:generic\n'; }
    ip() { printf '[{"ifname":"eth0"}]\n'; }
    _auto_xdp_attach_mode() {
        printf '%s\n' "$3" >> "$tmpdir/modes"
        printf 'Error: interface xdpdrv attach failed: Operation not supported\n' >&2
        return 1
    }
    if _auto_xdp_attach_candidate eth0 /pins/prog 2> "$tmpdir/errors"; then return 1; fi
    assert_eq "$(cat "$tmpdir/modes")" native || return 1
    assert_eq "$AUTO_XDP_ATTACH_FATAL" 1
)

test_fatal_attach_error_blocks_runtime_nftables_fallback() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    use_test_install_paths
    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    XDP_OBJ_PATH="$tmpdir/program.o"
    BPF_PIN_DIR="$tmpdir/pins"
    RUN_STATE_DIR="$tmpdir/run"
    _IFACES=(eth0)
    mkdir "$RUN_STATE_DIR"
    touch "$XDP_OBJ_PATH"
    _auto_xdp_resolve_bpftool() { return 0; }
    ensure_bpffs() { return 0; }
    ensure_linux_conntrack() { return 0; }
    _auto_xdp_any_target_has_xdp() { return 1; }
    resolve_preferred_backend() { printf 'auto'; }
    resolve_committed_backend() { return 1; }
    transactional_reload_xdp() { AUTO_XDP_ATTACH_FATAL=1; return 1; }
    activate_nftables_backend() { touch "$tmpdir/nft-started"; }
    if select_backend > "$tmpdir/errors" 2>&1; then return 1; fi
    [[ ! -e "$tmpdir/nft-started" ]] || return 1
    assert_file_contains "$tmpdir/errors" 'automatic backend fallback disabled' || return 1
    # Unsupported modes remain eligible for the existing backend fallback.
    transactional_reload_xdp() { AUTO_XDP_ATTACH_FATAL=0; return 1; }
    select_backend > "$tmpdir/errors" 2>&1 || return 1
    [[ -e "$tmpdir/nft-started" ]]
)

test_unknown_or_multiple_modes_block_reload_before_loading() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    local tmpdir current_mode
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    XDP_OBJ_PATH="$tmpdir/program.o"
    BPF_PIN_DIR="$tmpdir/pins"
    IFACES=(eth0)
    touch "$XDP_OBJ_PATH"
    ensure_linux_conntrack() { return 0; }
    _auto_xdp_iface_xdp_mode() { printf '%s' "$current_mode"; }
    bpftool() { touch "$tmpdir/program-loaded"; return 0; }
    for current_mode in unknown multi; do
        if transactional_reload_xdp > "$tmpdir/errors" 2>&1; then return 1; fi
        [[ ! -e "$tmpdir/program-loaded" && ! -e "${BPF_PIN_DIR}_next" ]] || return 1
        assert_eq "$AUTO_XDP_ATTACH_FATAL" 1 || return 1
        assert_file_contains "$tmpdir/errors" "Cannot confirm a single XDP mode" || return 1
    done
)

test_fatal_attach_error_blocks_installer_nftables_fallback() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    XDP_OBJ_INSTALLED="$tmpdir/program.o"
    IFACES=(eth0)
    touch "$XDP_OBJ_INSTALLED"
    ensure_bpffs() { return 0; }
    _scan_attached_xdp() { XDP_PREVIOUS_IFACES=(); }
    _auto_xdp_any_target_has_xdp() { return 1; }
    _auto_xdp_resolve_preferred_backend() { printf 'auto'; }
    transactional_reload_xdp() {
        AUTO_XDP_ATTACH_FATAL=1
        AUTO_XDP_LAST_ATTACH_ERRORS='native [permission]: Operation not permitted'
        return 1
    }
    ensure_nftables_available() { touch "$tmpdir/nft-started"; }
    if deploy_backend_step > "$tmpdir/errors" 2>&1; then return 1; fi
    [[ ! -e "$tmpdir/nft-started" ]] || return 1
    assert_eq "$XDP_FALLBACK_BLOCKED" 1 || return 1
    assert_contains "$XDP_FALLBACK_REASON" 'Operation not permitted' || return 1
    assert_file_contains "$tmpdir/errors" 'automatic nftables fallback disabled'
)

# A host for the queue tuning: interfaces with the given interrupts in
# sysfs and /proc/interrupts, and the given online CPUs.
_irq_host() {
    local root="$1" cpus="$2" spec iface irq
    shift 2
    export AUTO_XDP_SYS_CLASS_NET_DIR="$root/sys/class/net"
    export AUTO_XDP_PROC_IRQ_DIR="$root/proc/irq"
    export AUTO_XDP_PROC_INTERRUPTS="$root/proc/interrupts"
    export AUTO_XDP_CPU_ONLINE_FILE="$root/cpu_online"
    rm -rf "$root"
    mkdir -p "$AUTO_XDP_SYS_CLASS_NET_DIR" "$AUTO_XDP_PROC_IRQ_DIR"
    printf '%s\n' "$cpus" > "$AUTO_XDP_CPU_ONLINE_FILE"
    printf '           CPU0       CPU1\n  9:          0          0  IO-APIC   9-fasteoi   acpi\n' > "$AUTO_XDP_PROC_INTERRUPTS"
    for spec in "$@"; do
        iface=${spec%%:*}
        mkdir -p "$AUTO_XDP_SYS_CLASS_NET_DIR/$iface/device/msi_irqs"
        for irq in ${spec#*:}; do
            : > "$AUTO_XDP_SYS_CLASS_NET_DIR/$iface/device/msi_irqs/$irq"
            mkdir -p "$AUTO_XDP_PROC_IRQ_DIR/$irq"
            : > "$AUTO_XDP_PROC_IRQ_DIR/$irq/smp_affinity_list"
            printf ' %s:         10          0  PCI-MSI-edge  %s-Tx-Rx-%s\n' "$irq" "$iface" "$irq" >> "$AUTO_XDP_PROC_INTERRUPTS"
        done
    done
}

test_iface_irqs_are_found_in_one_pass_over_the_interrupt_table() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e
    local tmpdir iface irq
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT

    # The lookup as it was: one awk for every interrupt of the device.
    oracle_iface_irqs() {
        local iface="$1" irq irq_path
        local msi_dir="${AUTO_XDP_SYS_CLASS_NET_DIR}/${iface}/device/msi_irqs"
        if [[ -d "$msi_dir" ]]; then
            for irq_path in "$msi_dir"/*; do
                [[ -e "$irq_path" ]] || continue
                irq=${irq_path##*/}
                awk -v irq="$irq" -v iface="$iface" '
                    $1 == irq ":" && index($0, iface) { print irq; found=1; exit }
                    END { exit(found ? 0 : 1) }
                ' "$AUTO_XDP_PROC_INTERRUPTS" 2>/dev/null || continue
            done | sort -n -u
            return 0
        fi
        awk -v iface="$iface" '
            index($0, iface) {
                irq=$1
                sub(/:$/, "", irq)
                gsub(/^[[:space:]]+/, "", irq)
                if (irq ~ /^[0-9]+$/)
                    print irq
            }
        ' "$AUTO_XDP_PROC_INTERRUPTS" 2>/dev/null | sort -n -u
    }

    _irq_host "$tmpdir/host" 0-3 "eth0:140 32 33" "eth1:41" "eth10:50 51"
    # Interrupts of the device that the table lists under another name (9, 78)
    # or not at all (77), an interface without MSI interrupts, and one that
    # owns none.
    for irq in 9 77 78; do
        : > "$AUTO_XDP_SYS_CLASS_NET_DIR/eth0/device/msi_irqs/$irq"
    done
    printf ' 78:          3          0  PCI-MSI-edge  nvme0q1\n' >> "$AUTO_XDP_PROC_INTERRUPTS"
    printf ' 90:          3          0  PCI-MSI-edge  virtio0-input.0 lan7\nNMI:          0          0   lan7 counted\n' >> "$AUTO_XDP_PROC_INTERRUPTS"
    mkdir -p "$AUTO_XDP_SYS_CLASS_NET_DIR/lan7" "$AUTO_XDP_SYS_CLASS_NET_DIR/bare0/device/msi_irqs"
    for iface in eth0 eth1 eth10 lan7 bare0 absent0; do
        assert_eq "$(_auto_xdp_iface_irqs "$iface")" "$(oracle_iface_irqs "$iface")" "$iface" || return 1
    done
    assert_eq "$(_auto_xdp_iface_irqs eth0 | tr '\n' ' ')" "32 33 140 " || return 1
    assert_eq "$(_auto_xdp_iface_irqs lan7)" 90 || return 1

    awk() { printf 'awk\n' >> "$tmpdir/awk.calls"; command awk "$@"; }
    _auto_xdp_iface_irqs eth0 >/dev/null
    assert_eq "$(wc -l < "$tmpdir/awk.calls" | tr -d ' ')" 1 "awk processes for the six interrupts of eth0" || return 1
    unset -f awk
    rm -f "$AUTO_XDP_PROC_INTERRUPTS"
    assert_eq "$(_auto_xdp_iface_irqs eth0)" "$(oracle_iface_irqs eth0)" "no interrupt table"
)

# The launcher only reports irqbalance, which spreads NIC interrupts itself:
# nothing is wrong, so nothing is a warning (a warning also ends up among the
# reasons of a later nftables fallback). What is said has to be true and has
# to name a remedy that survives the next boot, when the service starts again.
test_irqbalance_report_is_accurate_and_names_a_lasting_remedy() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e
    local tmpdir messages
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    local -a _IFACES=(eth0)
    AUTO_TUNE_QUEUES=1
    unset FORCE
    ethtool() { return 1; }
    pgrep() { return 1; }
    systemctl() {
        printf '%s\n' "$*" >> "$tmpdir/systemctl.calls"
        [[ "$*" == "is-active --quiet irqbalance" ]] && return "$irqbalance_inactive"
        return 0
    }
    service() { printf 'service %s\n' "$*" >> "$tmpdir/systemctl.calls"; }
    auto_xdp_shared_warn() { printf 'warning: %s\n' "$*" >> "$tmpdir/messages"; }
    auto_xdp_shared_info() { printf 'info: %s\n' "$*" >> "$tmpdir/messages"; }
    _tune() {
        : > "$tmpdir/messages"
        : > "$tmpdir/systemctl.calls"
        auto_tune_interface_parallelism || return 1
        messages=$(<"$tmpdir/messages")
    }
    local irqbalance_inactive=0

    # The launcher: irqbalance runs and two queues are spread over two CPUs.
    _irq_host "$tmpdir/host" 0-1 "eth0:29 30"
    _tune || return 1
    assert_contains "$messages" "info: irqbalance is running and places NIC interrupts itself: it may replace the per-CPU placement applied at this start with its own. Packet filtering is not affected." || return 1
    assert_contains "$messages" "info: No action is needed. To keep this placement instead: 'systemctl disable --now irqbalance', then 'axdp restart' ('systemctl stop' alone lasts until the next boot)." || return 1
    assert_contains "$messages" "info: Balanced 2 IRQ(s) for eth0 across 2 CPU(s)" || return 1
    [[ "$messages" != *"warning:"* ]] || { printf 'irqbalance reported as a fault:\n%s\n' "$messages"; return 1; }
    # A start never changes a system service.
    assert_eq "$(<"$tmpdir/systemctl.calls")" "is-active --quiet irqbalance" || return 1

    # Nothing is spread, so nothing can be undone: one CPU, or an interface
    # without interrupts of its own.
    _irq_host "$tmpdir/host" 0 "eth0:29 30"
    _tune || return 1
    [[ "$messages" != *irqbalance* ]] || { printf 'reported with one CPU:\n%s\n' "$messages"; return 1; }
    _irq_host "$tmpdir/host" 0-1 "eth1:29 30"
    _tune || return 1
    [[ "$messages" != *irqbalance* ]] || { printf 'reported with no interrupt to place:\n%s\n' "$messages"; return 1; }
    assert_eq "$(<"$tmpdir/systemctl.calls")" "" || return 1

    # Not running: nothing to report.
    _irq_host "$tmpdir/host" 0-1 "eth0:29 30"
    irqbalance_inactive=3
    _tune || return 1
    [[ "$messages" != *irqbalance* ]] || { printf 'reported while inactive:\n%s\n' "$messages"; return 1; }
    irqbalance_inactive=0

    # The installer may stop it. That lasts until the next boot, and says so.
    FORCE=1
    _tune || return 1
    assert_file_contains "$tmpdir/systemctl.calls" "stop irqbalance" || return 1
    assert_contains "$messages" "info: irqbalance is stopped until the next boot; 'systemctl disable irqbalance' keeps it off." || return 1
    unset FORCE
    confirm_yes_no() { return 0; }
    _tune || return 1
    assert_file_contains "$tmpdir/systemctl.calls" "stop irqbalance" || return 1
    assert_contains "$messages" "info: irqbalance is stopped until the next boot" || return 1
    confirm_yes_no() { return 1; }
    _tune || return 1
    assert_eq "$(<"$tmpdir/systemctl.calls")" "is-active --quiet irqbalance" || return 1
    assert_contains "$messages" "info: irqbalance left running. To keep this placement later: 'systemctl disable --now irqbalance', then 'axdp restart'." || return 1

    # An installation approved in advance (--yes) has nobody to answer, and
    # its approval was of the plan: it is not asked and the service stays.
    confirm_yes_no() { printf 'asked: %s\n' "$*" >> "$tmpdir/messages"; return 0; }
    ASSUME_YES=1
    _tune || return 1
    [[ "$messages" != *"asked:"* ]] || { printf 'asked although the run was approved in advance:\n%s\n' "$messages"; return 1; }
    assert_eq "$(<"$tmpdir/systemctl.calls")" "is-active --quiet irqbalance" || return 1
    assert_contains "$messages" "info: irqbalance left running. To keep this placement later: 'systemctl disable --now irqbalance', then 'axdp restart'." || return 1
    unset ASSUME_YES
    unset -f confirm_yes_no

    # Not run by systemd: the remedy is not a systemctl command.
    irqbalance_inactive=3
    pgrep() { [[ "$*" == "-x irqbalance" ]]; }
    rc-update() { :; }
    _tune || return 1
    assert_contains "$messages" "info: No action is needed. To keep this placement instead: 'rc-service irqbalance stop' and 'rc-update del irqbalance', then 'axdp restart' (a stop alone lasts until the next boot)." || return 1
    [[ "$messages" != *systemctl* ]] || { printf 'systemctl advised where systemd does not run irqbalance:\n%s\n' "$messages"; return 1; }
    unset -f rc-update
    if ! command -v rc-update >/dev/null 2>&1; then
        _tune || return 1
        assert_contains "$messages" "info: No action is needed. To keep this placement instead: stopping irqbalance and keeping it from starting at boot, then 'axdp restart' (a stop alone lasts until the next boot)." || return 1
    fi
)

run_discovered_tests "${BASH_SOURCE[0]}" "xdp modes"
finish_tests
