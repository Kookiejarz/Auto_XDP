#!/usr/bin/env bash
# auto-xdp-test-suite: component

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]:-}")/../.." && pwd)
BASE_PATH="${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"
# shellcheck source=tests/bash/testlib.sh
source "$REPO_ROOT/tests/bash/testlib.sh"

# The XDP load turns off LRO on each interface it attaches to. No test may
# change a network card of the machine running it, so ethtool fails here as
# it does for a card that is not there; a test that needs answers stubs it.
ethtool() { return 1; }

test_optional_syncookie_handoff_requires_complete_kernel_btf_type() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir case_name output vmlinux_dir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BUILD_STAGING_DIR="$tmpdir/staging with spaces"
    vmlinux_dir="$tmpdir/kernel btf"
    mkdir -p "$BUILD_STAGING_DIR" "$vmlinux_dir"
    stage_build_source() {
        printf 'stage\n' >> "$tmpdir/calls"
        [[ "$case_name" != source_failure ]]
    }
    compile_bpf_object() {
        printf 'compile\n' >> "$tmpdir/calls"
        assert_eq "$1" "$BUILD_STAGING_DIR/$TC_SYNCOOKIE_SRC" || return 1
        assert_eq "$3" "$BUILD_STAGING_DIR" || return 1
        assert_eq "$4" "$vmlinux_dir" || return 1
        printf 'object\n' > "$2"
        [[ "$case_name" != compile_failure ]]
    }
    warn() { printf '%s\n' "$*"; }
    for case_name in no_btf missing_type forward_only supported source_failure compile_failure; do
        : > "$tmpdir/calls"
        printf 'stale object\n' > "$BUILD_STAGING_DIR/$TC_SYNCOOKIE_OBJ"
        case "$case_name" in
            no_btf) rm -f "$vmlinux_dir/vmlinux.h" ;;
            missing_type) printf 'struct other { int field; };\n' > "$vmlinux_dir/vmlinux.h" ;;
            forward_only) printf 'struct bpf_tcp_req_attrs;\n' > "$vmlinux_dir/vmlinux.h" ;;
            *) printf 'struct bpf_tcp_req_attrs;\nstruct bpf_tcp_req_attrs { int field; };\n' > "$vmlinux_dir/vmlinux.h" ;;
        esac
        output=$(compile_syncookie_handoff "$BUILD_STAGING_DIR" "$vmlinux_dir") || return 1
        if [[ "$case_name" == supported ]]; then
            assert_eq "$(cat "$tmpdir/calls")" $'stage\ncompile' || return 1
            assert_eq "$(cat "$BUILD_STAGING_DIR/$TC_SYNCOOKIE_OBJ")" object || return 1
            assert_eq "$output" '' || return 1
        else
            [[ ! -e "$BUILD_STAGING_DIR/$TC_SYNCOOKIE_OBJ" ]] || return 1
            case "$case_name" in
                no_btf|missing_type|forward_only)
                    [[ ! -s "$tmpdir/calls" ]] || return 1
                    assert_contains "$output" 'handoff skipped:' || return 1 ;;
                source_failure)
                    assert_eq "$(cat "$tmpdir/calls")" stage || return 1
                    assert_contains "$output" 'source could not be staged' || return 1 ;;
                compile_failure)
                    assert_eq "$(cat "$tmpdir/calls")" $'stage\ncompile' || return 1
                    assert_contains "$output" 'compilation failed' || return 1 ;;
            esac
        fi
    done
)

test_log_colors_disable_for_non_tty_and_no_color() (
    local output

    output=$(bash -c 'source "$1"; printf "%s" "$C_GREEN"' bash "$REPO_ROOT/setup_xdp.sh")
    assert_eq "$output" "" "non-TTY output"

    output=$(bash -c 'source "$1"; NO_COLOR=1; log_init_colors; log_printf "%b\\n" "${C_GREEN}✓ complete${C_RESET}"' bash "$REPO_ROOT/setup_xdp.sh")
    assert_eq "$output" "✓ complete" "NO_COLOR output"
)

test_tc_cleanup_uses_filter_kind_including_dispatcher_rollback() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e
    local tmpdir iface direction
    tmpdir=$(mktemp -d)
    local -a IFACES=(eth0 eth1)
    BPF_PIN_DIR="$tmpdir/pins"
    TC_EGRESS_OBJ_PATH="$tmpdir/dispatcher.o"
    mkdir "$BPF_PIN_DIR"
    touch "$TC_EGRESS_OBJ_PATH"
    while read -r name; do touch "$BPF_PIN_DIR/$name"; done < "$REPO_ROOT/auto_xdp/xdp_required_maps.txt"
    tc() {
        case "$1:$2" in
            filter:del)
                [[ "${6:-}:${7:-}:${8:-}:${10:-}:${11:-}:${12:-}" \
                    == "protocol:all:pref:handle:2:bpf" ]] || return 255
                case "$5:$9" in ingress:49151|egress:49153) ;; *) return 1 ;; esac
                rm -f "$tmpdir/tc-$4-$5" ;;
            filter:replace)
                printf '%s %s\n' "$4" "${@: -1}" >> "$tmpdir/tc-replace.log"
                printf 'tc wrote this to stdout\n'
                if [[ "$4" == eth1 ]]; then
                    [[ -n "${tc_silent:-}" ]] || printf \
                        "Couldn't retrieve pinned program: Permission denied\nUnable to parse bpf command line\n" >&2
                    return 1
                fi
                touch "$tmpdir/tc-$4-$5" ;;
            qdisc:add) return 0 ;;
            *) return 1 ;;
        esac
    }
    syncookie_sysctl_release() { touch "$tmpdir/sysctl-released"; }
    for iface in "${IFACES[@]}"; do
        for direction in ingress egress; do
            touch "$tmpdir/tc-$iface-$direction"
        done
    done
    cleanup_tc_egress_dispatch || return 1
    for iface in "${IFACES[@]}"; do
        for direction in egress; do
            [[ ! -e "$tmpdir/tc-$iface-$direction" ]] \
                || { printf 'runtime TC cleanup left %s %s\n' "$iface" "$direction"; return 1; }
        done
    done

    bpftool() { [[ "$1 $2" != "prog load" ]] || touch "$4"; }
    local output
    output=$(load_tc_egress_dispatch 2>&1)
    assert_eq "$?" 1 "second interface attach must fail" || return 1
    [[ ! -e "$tmpdir/tc-eth0-egress" ]] \
        || { printf 'Handler dispatcher rollback left the first interface attached\n'; return 1; }
    # The operator needs the interface that failed and tc's own reason: a
    # refusal by the host's security policy is otherwise indistinguishable
    # from a missing kernel feature.
    assert_contains "$output" "Failed to attach the Handler egress dispatcher on eth1: Couldn't retrieve pinned program: Permission denied." || return 1
    [[ "$output" != *"Unable to parse bpf command line"* ]] \
        || { printf 'attach warning repeats more than the first line of the tc error\n'; return 1; }
    [[ "$output" != *"tc wrote this to stdout"* ]] \
        || { printf 'attach leaked tc standard output\n'; return 1; }

    local tc_silent=1
    output=$(load_tc_egress_dispatch 2>&1)
    assert_eq "$?" 1 "silent attach failure must fail" || return 1
    assert_contains "$output" "Failed to attach the Handler egress dispatcher on eth1." || return 1

    # A reload finds a live dispatcher: the interfaces already switched go back
    # to it, and the interface that failed is not touched again.
    touch "$BPF_PIN_DIR/tc_egress_dispatch_prog"
    : > "$tmpdir/tc-replace.log"
    load_tc_egress_dispatch >/dev/null 2>&1
    assert_eq "$?" 1 "attach over a live dispatcher must fail" || return 1
    assert_eq "$(cat "$tmpdir/tc-replace.log")" \
        "eth0 $BPF_PIN_DIR/tc_egress_dispatch_next
eth1 $BPF_PIN_DIR/tc_egress_dispatch_next
eth0 $BPF_PIN_DIR/tc_egress_dispatch_prog" "rollback to the live dispatcher" || return 1
    [[ -e "$BPF_PIN_DIR/tc_egress_dispatch_prog" && ! -e "$BPF_PIN_DIR/tc_egress_dispatch_next" ]] \
        || { printf 'failed attach did not keep the live dispatcher pin and drop the candidate\n'; return 1; }
)

test_detect_os_release_maps_supported_families() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)

    local cases=(
        'ubuntu|Ubuntu|debian|debian'
        'fedora|Fedora Linux||rpm'
        'opensuse-leap|openSUSE Leap||suse'
        'arch|Arch Linux||arch'
        'alpine|Alpine Linux||alpine'
    )
    local entry id name like expected

    for entry in "${cases[@]}"; do
        IFS='|' read -r id name like expected <<<"$entry"
        cat >"$tmpdir/os-release" <<EOF_CASE
ID=$id
NAME="$name"
ID_LIKE="$like"
EOF_CASE
        OS_RELEASE_FILE="$tmpdir/os-release"
        DISTRO_ID=""
        DISTRO_NAME=""
        DISTRO_LIKE=""
        DISTRO_FAMILY=""
        detect_os_release
        assert_eq "$DISTRO_FAMILY" "$expected" "$id" || return 1
    done
)

test_detect_pkg_manager_prefers_family_order() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/bin"
    cat >"$tmpdir/os-release" <<'EOF_OS'
ID=fedora
NAME="Fedora Linux"
EOF_OS

    cat >"$tmpdir/bin/yum" <<'EOF_YUM'
#!/bin/sh
exit 0
EOF_YUM
    cat >"$tmpdir/bin/apt-get" <<'EOF_APT'
#!/bin/sh
exit 0
EOF_APT
    chmod +x "$tmpdir/bin/yum" "$tmpdir/bin/apt-get"

    PATH="$tmpdir/bin"
    OS_RELEASE_FILE="$tmpdir/os-release"
    PKG_MANAGER=""

    detect_pkg_manager || return 1
    assert_eq "$PKG_MANAGER" "yum"
)

test_detect_pkg_manager_fails_when_no_manager_exists() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/bin"

    PATH="$tmpdir/bin"
    OS_RELEASE_FILE="$tmpdir/missing-os-release"
    PKG_MANAGER=""

    detect_pkg_manager >/dev/null 2>&1
    local status=$?
    assert_eq "$status" "1"
)

test_detect_init_system_supports_systemd_and_openrc() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)

    mkdir -p "$tmpdir/bin-systemd" "$tmpdir/run-systemd/system"
    cat >"$tmpdir/bin-systemd/systemctl" <<'EOF_SYSTEMCTL'
#!/bin/sh
exit 0
EOF_SYSTEMCTL
    chmod +x "$tmpdir/bin-systemd/systemctl"

    PATH="$tmpdir/bin-systemd:$BASE_PATH"
    SYSTEMD_RUN_DIR="$tmpdir/run-systemd/system"
    INIT_SYSTEM="none"
    SYSTEMD_AVAILABLE=0
    OPENRC_AVAILABLE=0
    detect_init_system
    assert_eq "$INIT_SYSTEM" "systemd" || return 1
    assert_eq "$SYSTEMD_AVAILABLE" "1" || return 1

    mkdir -p "$tmpdir/bin-openrc"
    cat >"$tmpdir/bin-openrc/rc-service" <<'EOF_RCSERVICE'
#!/bin/sh
exit 0
EOF_RCSERVICE
    cat >"$tmpdir/bin-openrc/rc-update" <<'EOF_RCUPDATE'
#!/bin/sh
exit 0
EOF_RCUPDATE
    chmod +x "$tmpdir/bin-openrc/rc-service" "$tmpdir/bin-openrc/rc-update"

    PATH="$tmpdir/bin-openrc:$BASE_PATH"
    SYSTEMD_RUN_DIR="$tmpdir/missing-systemd"
    INIT_SYSTEM="none"
    SYSTEMD_AVAILABLE=0
    OPENRC_AVAILABLE=0
    detect_init_system
    assert_eq "$INIT_SYSTEM" "openrc" || return 1
    assert_eq "$OPENRC_AVAILABLE" "1"
)

test_package_lists_cover_all_supported_managers() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local managers=(apt-get dnf yum zypper pacman apk)
    local pm packages optional

    for pm in "${managers[@]}"; do
        PKG_MANAGER="$pm"
        packages=$(package_list_for_manager)
        optional=$(optional_package_list_for_manager)
        assert_contains "$packages" "curl" "$pm packages" || return 1
        assert_contains "$packages" "findutils" "$pm packages" || return 1
        assert_contains "$packages" "python" "$pm packages" || return 1
        case "$pm" in
            dnf|yum|zypper) assert_contains "$packages" "dwarves" "$pm BTF tooling" || return 1 ;;
            *) assert_contains "$packages" "pahole" "$pm BTF tooling" || return 1 ;;
        esac
        [[ -n "$optional" ]] || {
            printf 'optional package list empty for [%s]\n' "$pm"
            return 1
        }
    done
)

setup_rpm_repo_fixture() {
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    PKG_MANAGER=dnf
    DISTRO_ID=rhel
    DISTRO_LIKE=fedora
    RPM_TEST_DIR=$(mktemp -d)
    trap 'rm -rf "$RPM_TEST_DIR"' EXIT
    RPM_TEST_REPOS=""
    RPM_TEST_FAIL=""
    RPM_TEST_ENABLED=""
    dnf() { :; }
    as_root() {
        printf '%s\n' "$*" >>"$RPM_TEST_DIR/commands"
        if [[ "$*" == "$RPM_TEST_FAIL" ]]; then
            printf 'repository command failed\n' >&2
            return 1
        fi
        case "$*" in
            'env LC_ALL=C dnf -q repolist --all') printf '%s\n' "$RPM_TEST_REPOS" ;;
            'subscription-manager repos --enable '*) RPM_TEST_ENABLED="$4" ;;
            'dnf config-manager --set-enabled '*) RPM_TEST_ENABLED="$4" ;;
        esac
        return 0
    }
}

test_rhel_install_enables_subscription_build_repo_before_packages() (
    setup_rpm_repo_fixture
    RPM_TEST_REPOS='Updating Subscription Management repositories.
repo id repo name status
codeready-builder-for-rhel-10-x86_64-debug-rpms CodeReady Debug disabled
codeready-builder-for-rhel-10-x86_64-rpms CodeReady Builder disabled
codeready-builder-for-rhel-10-x86_64-source-rpms CodeReady Source disabled
rhel-10-for-x86_64-baseos-rpms RHEL 10 BaseOS enabled
rhui-codeready-builder-for-rhel-10-x86_64-rhui-rpms RHUI CodeReady disabled
rhui-rhel-10-for-x86_64-baseos-rhui-rpms RHUI BaseOS disabled'
    pkg_update() { :; }
    pkg_install() {
        [[ "$RPM_TEST_ENABLED" == codeready-builder-for-rhel-10-x86_64-rpms ]] || return 1
        printf '%s\n' "$*" >>"$RPM_TEST_DIR/packages"
    }
    install_packages >"$RPM_TEST_DIR/output" 2>&1 || return 1
    assert_contains "$(cat "$RPM_TEST_DIR/packages")" "libbpf-devel" || return 1
    assert_contains "$(cat "$RPM_TEST_DIR/commands")" \
        "subscription-manager repos --enable codeready-builder-for-rhel-10-x86_64-rpms" || return 1
    [[ "$(cat "$RPM_TEST_DIR/commands")" != *config-manager* ]]
)

test_rhel_cloud_build_repo_uses_actual_rhui_provider_and_architecture() (
    setup_rpm_repo_fixture
    local baseos builder commands
    while read -r baseos builder; do
        RPM_TEST_REPOS="repo id repo name status
$baseos RHEL BaseOS enabled
$builder CodeReady Builder disabled
codeready-builder-for-rhel-10-x86_64-rpms Subscription CodeReady disabled
rhel-10-for-x86_64-baseos-rpms Subscription BaseOS disabled
$builder-debug Debug disabled
$builder-source Source disabled"
        : >"$RPM_TEST_DIR/commands"
        enable_rpm_build_repos >/dev/null || return 1
        commands=$(cat "$RPM_TEST_DIR/commands")
        assert_contains "$commands" "dnf config-manager --set-enabled $builder" || return 1
        assert_eq "$RPM_TEST_ENABLED" "$builder" || return 1
        [[ "$commands" != *subscription-manager* && "$commands" != *--enable\ crb* ]] || return 1
    done <<'EOF_RHUI'
rhel-10-baseos-rhui-rpms codeready-builder-for-rhel-10-rhui-rpms
rhui-rhel-10-for-x86_64-baseos-rhui-rpms rhui-codeready-builder-for-rhel-10-x86_64-rhui-rpms
rhel-9-for-aarch64-baseos-rhui-rpms codeready-builder-for-rhel-9-aarch64-rhui-rpms
EOF_RHUI
)

test_rhel_build_repo_preserves_active_update_channel() (
    setup_rpm_repo_fixture
    RPM_TEST_REPOS='repo id repo name status
rhel-9-for-x86_64-baseos-eus-rpms BaseOS EUS enabled
codeready-builder-for-rhel-9-x86_64-eus-rpms CodeReady EUS disabled
codeready-builder-for-rhel-9-x86_64-rpms CodeReady disabled
codeready-builder-for-rhel-10-x86_64-rpms CodeReady 10 disabled
rhel-10-for-x86_64-baseos-rpms BaseOS 10 disabled'
    enable_rpm_build_repos >/dev/null || return 1
    assert_eq "$RPM_TEST_ENABLED" codeready-builder-for-rhel-9-x86_64-eus-rpms
)

test_rpm_derivatives_enable_available_crb_or_powertools() (
    setup_rpm_repo_fixture
    DISTRO_LIKE=""
    local distro builder
    while read -r distro builder; do
        DISTRO_ID="$distro"
        RPM_TEST_REPOS="repo id repo name status
baseos BaseOS enabled
$builder Build Repository disabled"
        enable_rpm_build_repos >/dev/null || return 1
        assert_eq "$RPM_TEST_ENABLED" "$builder" "$distro" || return 1
    done <<'EOF_DERIVATIVES'
almalinux crb
rocky powertools
centos PowerTools
EOF_DERIVATIVES
)

test_enabled_rpm_build_repo_does_not_mutate_configuration() (
    setup_rpm_repo_fixture
    RPM_TEST_REPOS='repo id repo name status
rhel-9-for-x86_64-baseos-rpms Old BaseOS enabled
codeready-builder-for-rhel-9-x86_64-rpms Old CodeReady disabled
rhel-10-baseos-rhui-rpms RHUI BaseOS enabled
codeready-builder-for-rhel-10-rhui-rpms RHUI CodeReady disabled
rhel-10-for-x86_64-baseos-rpms BaseOS enabled
codeready-builder-for-rhel-10-x86_64-rpms CodeReady enabled'
    enable_rpm_build_repos >/dev/null || return 1
    assert_eq "$(cat "$RPM_TEST_DIR/commands")" 'env LC_ALL=C dnf -q repolist --all'
)

test_missing_or_ambiguous_rpm_build_repo_is_reported_without_guessing() (
    setup_rpm_repo_fixture
    local output
    RPM_TEST_REPOS='repo id repo name status
rhel-10-for-x86_64-baseos-rpms BaseOS enabled
codeready-builder-for-rhel-10-x86_64-debug-rpms CodeReady Debug disabled
codeready-builder-for-rhel-10-x86_64-source-rpms CodeReady Source disabled'
    output=$(enable_rpm_build_repos) || return 1
    assert_contains "$output" 'No matching CodeReady Builder/CRB' || return 1
    assert_contains "$output" 'dnf repolist --all' || return 1
    RPM_TEST_REPOS+='
codeready-builder-for-rhel-10-x86_64-rpms CodeReady disabled
rhel-10-baseos-rhui-rpms RHUI BaseOS enabled
codeready-builder-for-rhel-10-rhui-rpms RHUI CodeReady disabled'
    output=$(enable_rpm_build_repos) || return 1
    assert_contains "$output" 'Multiple build repositories match' || return 1
    [[ "$(cat "$RPM_TEST_DIR/commands")" != *--enable* ]]
)

test_rpm_repo_failures_preserve_diagnostics_and_custom_package_install() (
    setup_rpm_repo_fixture
    RPM_TEST_REPOS='repo id repo name status
rhel-10-for-x86_64-baseos-rpms BaseOS enabled
codeready-builder-for-rhel-10-x86_64-rpms CodeReady disabled'
    pkg_update() { :; }
    pkg_install() { printf '%s\n' "$*" >>"$RPM_TEST_DIR/packages"; }
    local output
    for RPM_TEST_FAIL in 'env LC_ALL=C dnf -q repolist --all' \
        'subscription-manager repos --enable codeready-builder-for-rhel-10-x86_64-rpms'; do
        output=$(install_packages 2>&1) || return 1
        assert_contains "$output" 'repository command failed' || return 1
        assert_contains "$output" 'WARN' || return 1
        assert_contains "$(cat "$RPM_TEST_DIR/packages")" libbpf-devel || return 1
    done
)

test_rpm_build_repos_do_not_modify_other_distributions() (
    setup_rpm_repo_fixture
    DISTRO_ID=fedora
    DISTRO_LIKE=""
    enable_rpm_build_repos || return 1
    DISTRO_ID=ubuntu
    DISTRO_LIKE=debian
    PKG_MANAGER=apt-get
    enable_rpm_build_repos || return 1
    [[ ! -e "$RPM_TEST_DIR/commands" ]]
)

test_dry_run_report_emits_ci_fields() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    detect_pkg_manager() { PKG_MANAGER="apk"; }
    detect_init_system() { INIT_SYSTEM="openrc"; }
    package_list_for_manager() { echo "pkg-a pkg-b"; }
    optional_package_list_for_manager() { echo "pkg-opt"; }

    DISTRO_ID="alpine"
    DISTRO_NAME="Alpine Linux"
    DISTRO_FAMILY="alpine"
    IFACES=(eth9)

    local output
    output=$(dry_run_report)

    assert_contains "$output" "mode=dry-run" || return 1
    assert_contains "$output" "package_manager=apk" || return 1
    assert_contains "$output" "init_system=openrc" || return 1
    assert_contains "$output" "interfaces=eth9" || return 1
    assert_contains "$output" "planned_packages=pkg-a pkg-b" || return 1
    assert_contains "$output" "optional_downloads=maxminddb==${GEOIP_READER_VERSION} " || return 1
    assert_contains "$output" "planned_actions=check-dependencies,compile-xdp,deploy-backend,install-runtime,initial-sync,install-service"
)

# Without interface arguments the report follows the installer's own
# selection: a saved choice first, then discovery, and never a guess.
test_dry_run_report_selects_interfaces_like_an_install() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    detect_pkg_manager() { PKG_MANAGER="apk"; }
    detect_init_system() { INIT_SYSTEM="openrc"; }
    CONFIG_DIR="$tmpdir/etc"
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    as_root() { touch "$tmpdir/privilege-request"; return 1; }
    _stage_machine_interface_state() { touch "$tmpdir/staged"; }
    get_active_interfaces() { printf 'eth7\neth8\n'; }
    ip() { [[ "$*" == "link show eth7" || "$*" == "link show eth8" ]]; }
    IFACES=()

    output=$(dry_run_report) || return 1
    assert_contains "$output" "interfaces=eth7 eth8" || return 1

    mkdir "$CONFIG_DIR"
    printf 'IFACES="eth8"\n' > "$CONFIG_FILE"
    output=$(dry_run_report) || return 1
    assert_contains "$output" "interfaces=eth8" || return 1
    [[ "$output" != *eth7* ]] || { printf 'a saved selection was widened by discovery\n'; return 1; }

    rm "$CONFIG_FILE"
    get_active_interfaces() { return 1; }
    output=$(dry_run_report) || return 1
    assert_contains "$output" "interfaces=undetected" || return 1
    [[ ! -e "$tmpdir/privilege-request" && ! -e "$tmpdir/staged" ]]
)

test_confirm_yes_no_force_and_no_tty_abort_modes() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    FORCE=1
    confirm_yes_no "force prompt" || return 1

    FORCE=0
    confirm_yes_no "abort prompt" abort >/dev/null 2>&1
    local status=$?
    [[ $status -ne 0 ]] || {
        printf 'expected non-zero status when no confirmation input is available\n'
        return 1
    }
)

test_install_plan_reads_existing_policy_without_staging_or_privilege() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    CONFIG_DIR="$tmpdir"
    TOML_CONFIG="$tmpdir/config.toml"
    CONFIG_FILE="$tmpdir/auto_xdp.env"
    INSTALL_ROOT="$tmpdir/runtime"
    PKG_MANAGER=dnf
    INIT_SYSTEM=none
    sed -e 's/^mode = "audit"/mode = "enforce"/' \
        -e 's/^include = \[\]/include = ["en-test"]/' "$REPO_ROOT/config.toml" > "$TOML_CONFIG"
    ip() { [[ "$*" == 'link show en-test' ]]; }
    priv_test() { touch "$tmpdir/privilege-request"; return 1; }
    as_root() { touch "$tmpdir/privilege-request"; return 1; }
    _stage_machine_interface_state() { touch "$tmpdir/staged"; }

    mkdir -p "$tmpdir/auto_xdp"
    touch "$tmpdir/auto_xdp/__init__.py"
    cd "$tmpdir" || return 1
    resolve_install_plan || return 1
    output=$(print_install_plan) || return 1
    assert_contains "$output" 'Auto XDP Transaction Summary' || return 1
    assert_contains "$output" 'Replace existing runtime' || return 1
    assert_contains "$output" 'en-test' || return 1
    assert_contains "$output" 'Enforce' || return 1
    [[ "$output" != *'Not known yet'* ]] || { printf 'a complete plan was presented as conditional\n'; return 1; }
    [[ ! -e "$tmpdir/privilege-request" && ! -e "$tmpdir/staged" ]]
)

# The saved configuration of an installation is 0600 root:root. Without
# privileges the plan cannot state where the firewall will run or whether it
# enforces, so it must say exactly that, and the question is asked again once
# both are known.
test_plan_without_readable_config_is_conditional_and_confirmed_again() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir output status
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() { _as_root_over_locked "$@"; }
    CONFIG_DIR="$tmpdir/etc"
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    PKG_MANAGER=dnf
    INIT_SYSTEM=none
    mkdir "$CONFIG_DIR"
    INSTALL_ROOT="$tmpdir/runtime"
    printf '[policy]\nmode = "enforce"\n' > "$TOML_CONFIG"
    printf 'IFACES="eth7"\n' > "$CONFIG_FILE"
    _lock_root_only "$TOML_CONFIG" "$CONFIG_FILE"
    ip() { [[ "$*" == "link show eth7" ]]; }
    # The terminal that would be asked is the developer's own.
    _show_where_asked() { :; }
    IFACES=()

    resolve_install_plan || return 1
    output=$(print_install_plan) || return 1
    [[ ! -e "$_LOCKED_LOG" ]] || { printf 'the plan asked for privileges before it was approved\n'; return 1; }
    assert_eq "$PLAN_IFACES$PLAN_POLICY" "" "nothing readable, nothing claimed" || return 1
    assert_contains "$output" 'Not known yet: interfaces, firewall policy, GeoIP reader download.' || return 1
    assert_contains "$output" 'second' || return 1
    [[ "$output" != *eth7* && "$output" != *Enforce* && "$output" != *'Audit only'* ]] \
        || { printf 'the plan stated settings it could not read\n'; return 1; }
    output=$(ASSUME_YES=1; print_install_plan) || return 1
    assert_contains "$output" 'listed under' || return 1
    [[ "$output" != *'second'* ]] || { printf 'an unattended plan promised a question\n'; return 1; }

    # With privileges both are resolved; they were never approved, so ask.
    load_effective_config || return 1
    _select_target_interfaces || return 1
    _unlock_root_only
    assert_eq "${IFACES[*]} $CONFIG_POLICY_MODE" "eth7 enforce" || return 1
    DISTRO_NAME=TestOS DISTRO_FAMILY=rpm PRIV_MODE=sudo
    confirm_yes_no() { printf 'asked\n' >> "$tmpdir/questions"; return "$(<"$tmpdir/answer")"; }

    printf '0\n' > "$tmpdir/answer"
    print_transaction_phase 1 'Checking prerequisites' >/dev/null
    output=$(confirm_resolved_settings 2>&1) || { printf 'an approved second question stopped the run\n'; return 1; }
    assert_contains "$output" 'not part of the approved plan' || return 1
    assert_eq "$(cat "$tmpdir/questions")" asked || return 1

    printf '1\n' > "$tmpdir/answer"
    confirm_resolved_settings > "$tmpdir/declined" 2>&1
    status=$?
    assert_eq "$status" 1 "declining must stop the run" || return 1
    assert_file_contains "$tmpdir/declined" 'Transaction cancelled.' || return 1
    # By now the prerequisites were installed; say that this is all.
    assert_file_contains "$tmpdir/declined" 'the runtime, the firewall and the services were not changed' || return 1
    assert_eq "$(print_install_failure_summary 1 2>&1)" "" "a cancelled run is not a failed transaction" || return 1

    # Unattended runs are not asked, and what they resolved is on record.
    : > "$tmpdir/questions"
    print_transaction_phase 1 'Checking prerequisites' >/dev/null
    output=$(ASSUME_YES=1; confirm_resolved_settings 2>&1) || return 1
    assert_contains "$output" 'not part of the approved plan. Continuing because --yes or --force was given.' || return 1
    [[ "$output" != *'were not changed'* ]] || { printf 'an unattended run reported a cancellation\n'; return 1; }
    FORCE=1 confirm_resolved_settings >/dev/null 2>&1 || return 1
    [[ ! -s "$tmpdir/questions" ]] || { printf '%s\n' '--yes or --force was asked'; return 1; }
)

# The second question exists for what the plan did not state. A plan that
# stated all of it is approved once; one whose settings changed before they
# were applied is not.
test_resolved_settings_are_confirmed_again_only_when_not_approved() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    confirm_yes_no() { printf 'asked\n' >> "$tmpdir/questions"; return 0; }
    _show_where_asked() { :; }
    DISTRO_NAME=TestOS DISTRO_FAMILY=rpm PRIV_MODE=root PKG_MANAGER=dnf INIT_SYSTEM=none
    IFACES=(eth7 eth8)
    CONFIG_POLICY_MODE=enforce
    CONFIG_GEOIP_ENABLED=0
    PLAN_IFACES="eth7 eth8" PLAN_POLICY=enforce PLAN_GEOIP_READER=none

    output=$(confirm_resolved_settings 2>&1) || return 1
    assert_eq "$output" "" "an approved plan must not be discussed again" || return 1
    [[ ! -e "$tmpdir/questions" ]] || { printf 'asked twice about an approved plan\n'; return 1; }

    local changed
    for changed in 'IFACES=(eth7)' 'CONFIG_POLICY_MODE=audit' 'CONFIG_GEOIP_ENABLED=1; _geoip_reader_available() { return 1; }'; do
        : > "$tmpdir/questions"
        output=$(eval "$changed"; confirm_resolved_settings 2>&1) || return 1
        assert_contains "$output" 'differ from the approved plan' "$changed" || return 1
        assert_eq "$(cat "$tmpdir/questions")" asked "$changed" || return 1
    done
)

# A configuration that cannot be used is the operator's to correct: name the
# file and the reason, and stop before anything is asked or changed.
test_unusable_config_is_reported_by_name_without_a_traceback() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir output status content expected reader
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    CONFIG_DIR="$tmpdir"
    TOML_CONFIG="$tmpdir/config.toml"
    CONFIG_FILE="$tmpdir/auto_xdp.env"
    PKG_MANAGER=dnf
    INIT_SYSTEM=none
    IFACES=(eth9)
    as_root() { touch "$tmpdir/privilege-request"; return 1; }

    while IFS='|' read -r content expected; do
        printf '%b' "$content" > "$TOML_CONFIG"
        for reader in resolve_install_plan load_effective_config; do
            output=$( ("$reader"; printf 'continued\n') 2>&1 )
            status=$?
            assert_eq "$status" 1 "$reader: $output" || return 1
            assert_contains "$output" "[ERR ]  $TOML_CONFIG cannot be used: $expected" || return 1
            assert_contains "$output" "the current installation was not changed" || return 1
            [[ "$output" != *Traceback* && "$output" != *continued* ]] \
                || { printf '%s: %s\n' "$reader" "$output"; return 1; }
        done
    done <<'CASES'
[policy]\nmode "enforce"\n|Expected '=' after a key
[policy]\nmode = "block"\n|policy.mode must be one of observe, audit, enforce
interfaces = 3\n|[interfaces] must be a table
[interfaces]\ninclude = "eth0"\n|interfaces.include must be a list of interface names
CASES
    [[ ! -e "$tmpdir/privilege-request" ]] || { printf 'a readable file was read through sudo\n'; return 1; }

    # A first install reads the template shipped with the sources.
    rm "$TOML_CONFIG"
    SOURCE_ROOT="$tmpdir/source"
    mkdir "$SOURCE_ROOT"
    printf '[policy\n' > "$SOURCE_ROOT/config.toml"
    output=$( (resolve_install_plan) 2>&1 )
    assert_eq "$?" 1 "$output" || return 1
    assert_contains "$output" "$SOURCE_ROOT/config.toml cannot be used:" || return 1

    # A template that is not there is not a file the operator can correct:
    # the plan states no policy, and the run stops on what is really missing.
    rm "$SOURCE_ROOT/config.toml"
    output=$( (resolve_install_plan && printf 'policy=[%s]\n' "$PLAN_POLICY") 2>&1 )
    assert_eq "$output" "policy=[]" || return 1
    output=$( (load_effective_config; printf 'continued\n') 2>&1 )
    assert_eq "$?" 1 "$output" || return 1
    assert_contains "$output" "[ERR ]  The installer's sources are incomplete: $SOURCE_ROOT/config.toml is missing." || return 1
    [[ "$output" != *'Correct the file'* && "$output" != *continued* ]] || { printf '%s\n' "$output"; return 1; }

    # Validation of the candidate names the file as well.
    SOURCE_ROOT="$REPO_ROOT"
    printf '[icmp]\nenabled = true\n' > "$TOML_CONFIG"
    output=$( (prepare_candidate_config_step) 2>&1 )
    assert_eq "$?" 1 "$output" || return 1
    assert_contains "$output" 'Unsupported module configuration' || return 1
    assert_contains "$output" "Candidate config validation failed for $TOML_CONFIG. Current installation was not changed." || return 1
    [[ "$output" != *Traceback* ]] || { printf '%s\n' "$output"; return 1; }

    # A value of the wrong shape is the operator's mistake as well.
    printf 'daemon = 3\n' > "$TOML_CONFIG"
    output=$( (prepare_candidate_config_step) 2>&1 )
    assert_eq "$?" 1 "$output" || return 1
    assert_contains "$output" 'unexpected structure (' || return 1
    assert_contains "$output" "Candidate config validation failed for $TOML_CONFIG." || return 1
    [[ "$output" != *Traceback* ]] || { printf '%s\n' "$output"; return 1; }
)

# HEAD does not describe a checkout with edits in it; the plan and the record
# of what was installed must not claim that it does.
test_install_plan_says_when_the_checkout_differs_from_head() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    command -v git >/dev/null 2>&1 || { printf 'SKIP: git is not installed\n'; return 0; }

    local tmpdir checkout revision output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
    checkout="$tmpdir/checkout"
    git init -q "$checkout" || return 1
    mkdir "$checkout/auto_xdp" "$checkout/lib"
    printf 'one\n' > "$checkout/auto_xdp/tracked.py"
    printf 'notes\n' > "$checkout/NOTES.md"
    git -C "$checkout" add auto_xdp NOTES.md || return 1
    git -C "$checkout" -c user.name=test -c user.email=test@example.invalid commit -q -m initial || return 1
    revision=$(git -C "$checkout" rev-parse --short HEAD)
    BOOTSTRAP_LOCAL_ROOT="$checkout"
    CONFIG_DIR="$tmpdir/etc"
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    INSTALL_ROOT="$tmpdir/runtime"
    CURRENT_LINK="$INSTALL_ROOT/current"
    AXDP_CMD="$tmpdir/axdp"
    PKG_MANAGER=dnf
    INIT_SYSTEM=none
    PLAN_IFACES=eth9 PLAN_POLICY=audit PLAN_GEOIP_READER=none

    output=$(print_install_plan) || return 1
    assert_contains "$output" "local checkout (HEAD ${revision})" || return 1

    # Only what an installation copies counts: notes next to the sources do
    # not make the installed files differ from HEAD.
    printf 'more notes\n' >> "$checkout/NOTES.md"
    printf 'scratch\n' > "$checkout/scratch.txt"
    output=$(print_install_plan) || return 1
    assert_contains "$output" "local checkout (HEAD ${revision})" || return 1

    # Looking is all the plan does: git must not take the chance to rewrite
    # the index of a checkout whose owner has approved nothing yet. A file
    # that was only touched is what makes git want to.
    local index_before
    touch -t 203001010000 "$checkout/auto_xdp/tracked.py"
    index_before=$(sha256_of_file "$checkout/.git/index")
    output=$(print_install_plan) || return 1
    assert_contains "$output" "local checkout (HEAD ${revision})" || return 1
    assert_eq "$(sha256_of_file "$checkout/.git/index")" "$index_before" "the plan rewrote the checkout's index" || return 1

    printf 'two\n' > "$checkout/auto_xdp/tracked.py"
    output=$(print_install_plan) || return 1
    assert_contains "$output" "local checkout (HEAD ${revision}, with uncommitted changes)" || return 1

    # A new file is installed like an edited one.
    git -C "$checkout" checkout -q -- auto_xdp/tracked.py || return 1
    printf 'new\n' > "$checkout/lib/untracked.sh"
    output=$(print_install_plan) || return 1
    assert_contains "$output" "local checkout (HEAD ${revision}, with uncommitted changes)" || return 1

    SOURCE_REVISION=$(git -C "$checkout" rev-parse HEAD)
    SOURCE_CHECKOUT_NOTE=$(_local_checkout_note "$checkout")
    IFACES=(eth9)
    ACTIVE_BACKEND=nftables
    sudo_axdp_command() { printf 'axdp\n'; }
    output=$(print_deployment_summary) || return 1
    assert_contains "$output" "Source         : ${SOURCE_REVISION} (with uncommitted changes)" || return 1
    PYTHON3_BIN=$(command -v python3)
    as_root() { "$@"; }
    _write_release_metadata "$tmpdir" release-name || return 1
    assert_file_contains "$tmpdir/release.json" '"revision_note": "with uncommitted changes"'
)

test_failed_transaction_reports_phase_step_and_original_status() (
    local output status=0
    output=$(bash -c '
        source "$1"
        print_transaction_phase 3 "Switching releases"
        step_begin "Activating candidate"
        substep_run "Writing configuration" bash -c "exit 19"
    ' bash "$REPO_ROOT/setup_xdp.sh" 2>&1) || status=$?
    assert_eq "$status" 19 || return 1
    assert_contains "$output" "Transaction failed during [3/5] Switching releases / Activating candidate / Writing configuration (exit 19)" || return 1
    [[ "$output" != *'install_result=complete'* ]]
)

# A tool that is reported missing is an answer, not the failure: when the run
# stops later for another reason the failure line must not name that check.
test_failure_line_does_not_name_a_tolerated_substep() (
    local output status=0
    output=$(bash -c '
        source "$1"
        PKG_MANAGER=dnf
        _bpf_headers_present() { return 0; }
        _tool_present() { [[ "$1" != nft && "$1" != python3 ]]; }
        install_packages() { return 0; }
        print_transaction_phase 1 "Checking prerequisites"
        check_required_tools_step
    ' bash "$REPO_ROOT/setup_xdp.sh" 2>&1) || status=$?
    assert_eq "$status" 1 "$output" || return 1
    assert_contains "$output" "python3 not found after installation." || return 1
    assert_contains "$output" "Transaction failed during [1/5] Checking prerequisites / Checking required tools (exit 1)" || return 1

    # The sub-step a step depends on stays named when the caller aborts only
    # after trying the remaining ones.
    status=0
    output=$(bash -c '
        source "$1"
        print_transaction_phase 2 "Preparing runtime files"
        step_begin "Building release"
        rc=0
        substep_run "Installing sync daemon" false || rc=1
        substep_run "Installing relay helper" true || rc=1
        [[ $rc -eq 0 ]] || die "Runtime release validation failed."
    ' bash "$REPO_ROOT/setup_xdp.sh" 2>&1) || status=$?
    assert_eq "$status" 1 "$output" || return 1
    assert_contains "$output" "Transaction failed during [2/5] Preparing runtime files / Building release / Installing sync daemon (exit 1)" || return 1

    # A failure inside a running sub-step is that sub-step's.
    status=0
    output=$(bash -c '
        source "$1"
        print_transaction_phase 2 "Preparing runtime files"
        step_begin "Building release"
        substep_try "Installing optional part" die "download refused"
    ' bash "$REPO_ROOT/setup_xdp.sh" 2>&1) || status=$?
    assert_eq "$status" 1 "$output" || return 1
    assert_contains "$output" "/ Building release / Installing optional part (exit 1)"
)

# The installer's log also carries whatever the package manager prints. Only
# the installer's own plan header and phase lines count as milestones.
test_install_log_check_tells_installer_milestones_from_package_manager_output() (
    source "$REPO_ROOT/tests/bash/assert_install_artifacts.sh"
    set +eE
    trap - ERR

    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    installer_log() {
        local phase
        printf '\nAuto XDP Transaction Summary\n  Auto XDP           Install (no existing runtime detected)\n\n'
        for phase in "$@"; do
            printf '\nAuto XDP [%s/5] phase title\n  step\n' "$phase"
            # Printed while the installer is in its first phase.
            [[ "$phase" != 1 ]] || cat "$tmpdir/package-manager"
        done
        printf 'install_status=fresh\ninstall_result=complete\n\nComplete!\n'
    }

    # The transcripts are what the installer's own optional package step printed
    # in this project's CI on 2026-11-23, with trailing blanks removed.
    # dnf 4 on AlmaLinux 10: a line that reads exactly "Transaction Summary".
    cat > "$tmpdir/package-manager" <<'DNF4'
Dependencies resolved.
================================================================================
 Package           Arch       Version                       Repository     Size
================================================================================
Installing:
 kernel-devel      x86_64     6.12.0-264.19.1.el10_3        appstream      24 M
Installing dependencies:
 bison             x86_64     3.8.2-9.el10                  appstream     1.0 M
 flex              x86_64     2.6.4-19.el10                 appstream     301 k
 m4                x86_64     1.4.19-11.el10                appstream     309 k
 openssl-devel     x86_64     1:3.5.9-1.el10_3.alma.1       appstream     3.1 M

Transaction Summary
================================================================================
Install  5 Packages

Total download size: 28 M
Installed size: 88 M
Downloading Packages:
(1/5): flex-2.6.4-19.el10.x86_64.rpm            6.3 MB/s | 301 kB     00:00
(2/5): m4-1.4.19-11.el10.x86_64.rpm             9.1 MB/s | 309 kB     00:00
(3/5): bison-3.8.2-9.el10.x86_64.rpm            8.8 MB/s | 1.0 MB     00:00
(4/5): openssl-devel-3.5.9-1.el10_3.alma.1.x86_ 9.6 MB/s | 3.1 MB     00:00
(5/5): kernel-devel-6.12.0-264.19.1.el10_3.x86_  22 MB/s |  24 MB     00:01
--------------------------------------------------------------------------------
Total                                            26 MB/s |  28 MB     00:01
Running transaction check
Transaction check succeeded.
Running transaction test
Transaction test succeeded.
Running transaction
  Preparing        :                                                        1/1
  Installing       : m4-1.4.19-11.el10.x86_64                               1/5
  Installing       : bison-3.8.2-9.el10.x86_64                              2/5
  Installing       : flex-2.6.4-19.el10.x86_64                              3/5
  Installing       : openssl-devel-1:3.5.9-1.el10_3.alma.1.x86_64           4/5
  Installing       : kernel-devel-6.12.0-264.19.1.el10_3.x86_64             5/5
  Running scriptlet: kernel-devel-6.12.0-264.19.1.el10_3.x86_64             5/5

Installed:
  bison-3.8.2-9.el10.x86_64                        flex-2.6.4-19.el10.x86_64
  kernel-devel-6.12.0-264.19.1.el10_3.x86_64       m4-1.4.19-11.el10.x86_64
  openssl-devel-1:3.5.9-1.el10_3.alma.1.x86_64

Complete!
DNF4
    installer_log 1 2 3 4 5 > "$tmpdir/dnf4.log"
    require_transaction_progress "$tmpdir/dnf4.log" || { printf 'dnf 4 output was counted as installer milestones\n'; return 1; }

    # dnf5 on Fedora 41: five packages are downloaded as "[1/5]" to "[5/5]".
    cat > "$tmpdir/package-manager" <<'DNF5'
Repositories loaded.
Package        Arch   Version          Repository      Size
Installing:
 kernel-devel  x86_64 6.17.10-100.fc41 updates     80.1 MiB
Installing dependencies:
 bison         x86_64 3.8.2-9.fc41     fedora       3.5 MiB
 flex          x86_64 2.6.4-18.fc41    fedora     805.4 KiB
 m4            x86_64 1.4.19-10.fc41   fedora     592.9 KiB
 openssl-devel x86_64 1:3.2.6-2.fc41   updates      4.3 MiB

Transaction Summary:
 Installing:         5 packages

Total size of inbound packages is 26 MiB. Need to download 26 MiB.
After this operation, 89 MiB extra will be used (install 89 MiB, remove 0 B).
[1/5] flex-0:2.6.4-18.fc41.x86_64       100% | 703.2 KiB/s | 298.2 KiB |  00m00s
[2/5] m4-0:1.4.19-10.fc41.x86_64        100% |   3.4 MiB/s | 305.4 KiB |  00m00s
[3/5] bison-0:3.8.2-9.fc41.x86_64       100% |   1.7 MiB/s |   1.0 MiB |  00m01s
[4/5] kernel-devel-0:6.17.10-100.fc41.x 100% |  17.8 MiB/s |  22.0 MiB |  00m01s
[5/5] openssl-devel-1:3.2.6-2.fc41.x86_ 100% |   3.8 MiB/s |   2.8 MiB |  00m01s
--------------------------------------------------------------------------------
[5/5] Total                             100% |  15.1 MiB/s |  26.4 MiB |  00m02s
Running transaction
[1/7] Verify package files              100% |  68.0   B/s |   5.0   B |  00m00s
[2/7] Prepare transaction               100% |  24.0   B/s |   5.0   B |  00m00s
[3/7] Installing m4-0:1.4.19-10.fc41.x8 100% | 146.3 MiB/s | 599.2 KiB |  00m00s
[4/7] Installing bison-0:3.8.2-9.fc41.x 100% | 351.0 MiB/s |   3.5 MiB |  00m00s
[5/7] Installing flex-0:2.6.4-18.fc41.x 100% |  88.0 MiB/s | 811.4 KiB |  00m00s
[6/7] Installing openssl-devel-1:3.2.6- 100% |  69.2 MiB/s |   5.2 MiB |  00m00s
[7/7] Installing kernel-devel-0:6.17.10 100% |   4.1 MiB/s |  84.4 MiB |  00m21s
Complete!
DNF5
    installer_log 1 2 3 4 5 > "$tmpdir/dnf5.log"
    require_transaction_progress "$tmpdir/dnf5.log" || { printf 'dnf5 progress was counted as installer phases\n'; return 1; }

    # The noise cannot stand in for a phase the installer never reached, a
    # repeated one or a missing plan either.
    installer_log 1 2 3 5 > "$tmpdir/skipped.log"
    installer_log 1 2 2 3 4 5 > "$tmpdir/repeated.log"
    installer_log 1 2 3 4 5 | sed 's/^Auto XDP Transaction Summary$/Transaction Summary/' > "$tmpdir/no-plan.log"
    installer_log 1 2 3 4 5 | sed '/^install_result=complete$/d' > "$tmpdir/incomplete.log"
    local log
    for log in skipped repeated no-plan incomplete; do
        if require_transaction_progress "$tmpdir/$log.log" 2>/dev/null; then
            printf '%s log passed the milestone check\n' "$log"
            return 1
        fi
    done

    # What the installer prints is what the check looks for.
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    trap 'rm -rf "$tmpdir"' EXIT
    INSTALL_ROOT="$tmpdir/runtime" CONFIG_DIR="$tmpdir/etc" PKG_MANAGER=dnf INIT_SYSTEM=none
    TOML_CONFIG="$CONFIG_DIR/config.toml" CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    CURRENT_LINK="$INSTALL_ROOT/current" AXDP_CMD="$tmpdir/axdp"
    PLAN_IFACES=eth9 PLAN_POLICY=audit PLAN_GEOIP_READER=none
    {
        print_install_plan
        for log in 1 2 3 4 5; do print_transaction_phase "$log" 'phase title'; done
        printf 'install_result=complete\n'
    } > "$tmpdir/real.log"
    require_transaction_progress "$tmpdir/real.log"
)

# Anti-drift: installer output contract — logo and header first, then the plan
# and its approval, per-item checks, the resolved settings with their own
# approval where the plan could not state them, and the result summary last.
test_main_orders_basic_info_checks_then_summary() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local body prefix
    body=$(declare -f main)

    [[ "$body" != *print_installer_banner* ]] || {
        printf 'main must not print the old banner box\n'
        return 1
    }

    local -a ordered=(
        print_installer_logo
        resolve_install_plan
        print_install_plan
        confirm_install_plan
        priv_init
        check_required_tools_step
        print_basic_info
        confirm_resolved_settings
        commit_install_transaction_step
        prune_old_releases_step
        cleanup_build_artifacts_step
        print_deployment_summary
    )
    local prev_pos=-1 name pos
    for name in "${ordered[@]}"; do
        prefix=${body%%"$name"*}
        pos=${#prefix}
        [[ $pos -lt ${#body} ]] || {
            printf 'main no longer calls %s\n' "$name"
            return 1
        }
        [[ $pos -gt $prev_pos ]] || {
            printf 'main calls %s out of order\n' "$name"
            return 1
        }
        prev_pos=$pos
    done
)

test_installer_logo_and_header_are_printed() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local output
    output=$(print_installer_logo)
    assert_contains "$output" '█████████   █████  █████ ███████████' || return 1
    assert_contains "$output" 'Auto XDP Installer' || return 1
    assert_eq "$(printf '%s\n' "$output" | grep -c '[█▒]')" 8 "logo rows"
)

test_replace_existing_install_step_replaces_without_prompt() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir log status output
    tmpdir=$(mktemp -d)
    CONFIG_FILE="$tmpdir/auto_xdp.env"
    : >"$CONFIG_FILE"

    confirm_yes_no() { echo "PROMPTED"; return 1; }
    stop_existing_service() { :; }

    log="$tmpdir/output.log"
    set +e
    ( replace_existing_install_step ) >"$log" 2>&1
    status=$?
    set -e
    output=$(<"$log")

    [[ $status -eq 0 ]] || {
        printf 'expected replace_existing_install_step to proceed without prompting\n'
        return 1
    }
    assert_contains "$output" "Replacing existing installation" || return 1
    [[ "$output" != *PROMPTED* ]] || {
        printf 'unexpected confirmation prompt during existing-install replacement\n'
        return 1
    }
)

test_fetch_local_or_remote_uses_local_copy_without_network() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir src dst
    tmpdir=$(mktemp -d)
    src="$tmpdir/local.txt"
    dst="$tmpdir/target.txt"

    printf 'local copy\n' > "$src"

    PREFER_REMOTE_SOURCES=0
    CHECK_UPDATES=0
    fetch_local_or_remote "$src" "remote.txt" "$dst" || return 1

    assert_file_contains "$dst" "local copy"
)

test_prepare_source_tree_snapshots_local_repository_once() (
    local caller_dir
    caller_dir=$(mktemp -d)
    cd "$caller_dir" || return 1
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    assert_eq "$BOOTSTRAP_LOCAL_ROOT" "$REPO_ROOT" || return 1
    BUILD_STAGING_DIR=$(mktemp -d)
    SOURCE_ROOT=""
    PREFER_REMOTE_SOURCES=0
    prepare_source_tree || return 1
    [[ -f "$SOURCE_ROOT/setup_xdp.sh" ]] || return 1
    [[ -f "$SOURCE_ROOT/auto_xdp/install_state.py" ]] || return 1
    [[ -f "$SOURCE_ROOT/bpf/xdp_firewall.c" ]] || return 1
)

test_local_source_defaults_to_main_ref() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    assert_eq "$AUTO_XDP_SOURCE_REF" "refs/heads/main" || return 1
    assert_eq "$RAW_URL" "https://raw.githubusercontent.com/Kookiejarz/Auto_XDP/refs/heads/main"
)

test_explicit_source_ref_selects_matching_remote_tree() (
    AUTO_XDP_SOURCE_REF="refs/tags/v26.7.7a"
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    assert_eq "$RAW_URL" "https://raw.githubusercontent.com/Kookiejarz/Auto_XDP/refs/tags/v26.7.7a"
)

test_remote_stdin_install_requires_explicit_ref() (
    set +e

    local output status
    output=$(env -u AUTO_XDP_SOURCE_REF -u AUTO_XDP_FORCE_REMOTE \
        bash -s -- --help < "$REPO_ROOT/setup_xdp.sh" 2>&1)
    status=$?

    [[ $status -ne 0 ]] || {
        printf 'expected stdin install without a source ref to fail\n'
        return 1
    }
    assert_contains "$output" "Remote installation requires AUTO_XDP_SOURCE_REF"
)

test_backend_phase_dispatch_preserves_remote_ref_across_sudo() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    PREFER_REMOTE_SOURCES=1
    AUTO_XDP_SOURCE_REF="refs/tags/v26.7.7a"
    PRIV_MODE="sudo"
    IFACES=(eth0)
    FORCE=0

    _resolve_self_path() { printf '%s' "$tmpdir/setup_xdp.sh"; }
    as_root() {
        printf '%s\n' "$*" > "$tmpdir/as-root.log"
        local previous="" arg
        for arg in "$@"; do
            if [[ "$previous" == "--result-file" ]]; then
                printf 'ACTIVE_BACKEND=%q\n' "xdp" > "$arg"
                break
            fi
            previous="$arg"
        done
    }

    run_backend_phase_dispatch || return 1

    assert_file_contains "$tmpdir/as-root.log" "AUTO_XDP_SOURCE_REF=refs/tags/v26.7.7a" || return 1
    assert_file_contains "$tmpdir/as-root.log" "AUTO_XDP_FORCE_REMOTE=1"
)

test_backend_phase_dispatch_forwards_load_diagnostics_across_sudo() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir remote
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    AUTO_XDP_SOURCE_REF="main"
    SOURCE_ROOT="$tmpdir/source"
    RELEASE_NAME="test-release"
    PRIV_MODE="sudo"
    IFACES=(eth0)
    FORCE=0

    _resolve_self_path() { printf '%s' "$tmpdir/setup_xdp.sh"; }
    as_root() {
        printf '%s\n' "$@" > "$tmpdir/as-root.log"
        local previous="" arg
        for arg in "$@"; do
            if [[ "$previous" == "--result-file" ]]; then
                printf 'ACTIVE_BACKEND=%q\n' "xdp" > "$arg"
                break
            fi
            previous="$arg"
        done
    }

    for remote in 0 1; do
        PREFER_REMOTE_SOURCES=$remote
        unset AUTO_XDP_VERIFIER_SUMMARY AUTO_XDP_VERIFIER_LOG_LINES
        run_backend_phase_dispatch || return 1
        if grep -q '^AUTO_XDP_VERIFIER' "$tmpdir/as-root.log"; then
            printf 'unset diagnostics were forwarded (remote=%s)\n' "$remote"
            return 1
        fi

        AUTO_XDP_VERIFIER_SUMMARY=1 AUTO_XDP_VERIFIER_LOG_LINES=50 \
            run_backend_phase_dispatch || return 1
        assert_eq "$(grep '^AUTO_XDP_VERIFIER' "$tmpdir/as-root.log")" \
            "AUTO_XDP_VERIFIER_SUMMARY=1
AUTO_XDP_VERIFIER_LOG_LINES=50" "remote=$remote" || return 1
        # The variables are arguments of env, ahead of the command it runs.
        assert_eq "$(grep -n -m1 -e '^bash$' -e '^AUTO_XDP_VERIFIER_LOG_LINES' "$tmpdir/as-root.log" | cut -d: -f2)" \
            "AUTO_XDP_VERIFIER_LOG_LINES=50" "remote=$remote" || return 1
    done
)

test_usage_documents_load_diagnostic_variables() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local output
    output=$(usage)
    assert_contains "$output" "AUTO_XDP_VERIFIER_SUMMARY=1" || return 1
    assert_contains "$output" "AUTO_XDP_VERIFIER_LOG_LINES=N" || return 1
    # The installer does not write them to the service configuration.
    assert_contains "$output" "not saved for the service"
)

# An operator choosing between --yes and --force for an unattended run has to
# know what each approves, and a caller what "nobody to ask" exits with.
test_usage_states_what_yes_and_force_approve() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local output
    output=$(usage | tr -s ' \n' ' ')
    assert_contains "$output" "-y, --yes Approve the transaction summary without being asked" || return 1
    assert_contains "$output" "It approves what the summary states," || return 1
    assert_contains "$output" "and nothing else: local files that differ from GitHub and a running irqbalance are left as they are, and an XDP program of another origin that the summary could not list stops the run" || return 1
    assert_contains "$output" "--force Approve everything without being asked: the summary, and also replacing local files with the GitHub versions, unloading an XDP program of another origin and stopping irqbalance" || return 1
    assert_contains "$output" " 0 installed (or the requested report was printed) 1 the installation failed, or it was declined ${EXIT_NOBODY_TO_ASK} a question needs an answer and there is no terminal to ask on;" || return 1
    assert_eq "$EXIT_NOBODY_TO_ASK" 66
)

test_backend_phase_defers_activation_for_audit_policy() (
    source "$REPO_ROOT/setup_xdp.sh"
    # The runtime and axdp keep their state here too.
    assert_eq "$RUN_STATE_DIR" "/run/auto_xdp" || return 1
    use_test_install_paths
    set +e

    local calls="" run_state_dir="$RUN_STATE_DIR"
    configured_policy_mode() { printf 'audit\n'; }
    _auto_xdp_resolve_preferred_backend() { printf 'auto\n'; }
    step_begin() { :; }
    step_ok() { :; }
    deactivate_installed_runtime() { calls+="deactivate|"; }
    run_initial_sync_step() { calls+="sync|"; }
    install_runtime_service_step() { calls+="service|"; }
    deploy_backend_step() { calls+="deploy|"; }

    run_backend_phase || return 1
    assert_eq "$RUN_STATE_DIR" "$run_state_dir" || return 1
    assert_eq "$NFT_FAMILY/$NFT_TABLE" "inet/auto_xdp" || return 1
    assert_eq "$POLICY_DEFERRED" "1" || return 1
    assert_eq "$ACTIVE_XDP_MODE" "none" || return 1
    assert_eq "$calls" "deactivate|sync|service|"
)

test_readme_release_install_uses_one_local_archive_tree() (
    local readme
    readme=$(<"$REPO_ROOT/README.md")

    assert_contains "$readme" "Auto_XDP/archive/refs/tags/" || return 1
    assert_contains "$readme" 'cd "$auto_xdp_tmp"' || return 1
    [[ "$readme" != *"raw.githubusercontent.com/Kookiejarz/Auto_XDP/refs/tags/"* ]] || {
        printf 'README still recommends a raw tag entry script\n'
        return 1
    }
)

# A checkout whose axdp differs from GitHub's and whose config.toml does not,
# with a curl that serves "GitHub" from a directory. Leaves the caller in the
# checkout.
_github_update_fixture() {
    local tmpdir="$1" remote_root="$1/remote"
    mkdir -p "$tmpdir/bin" "$remote_root"

    cd "$tmpdir" || return 1
    printf 'local axdp\n' >axdp
    printf 'same config\n' >config.toml
    printf 'remote axdp\n' >"$remote_root/axdp"
    printf 'same config\n' >"$remote_root/config.toml"

    cat >"$tmpdir/bin/curl" <<'EOF_CURL'
#!/bin/sh
out=""
url=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o)
            out="$2"
            shift 2
            ;;
        -*)
            shift
            ;;
        *)
            url="$1"
            shift
            ;;
    esac
done
rel="${url#https://example.test/}"
cp "${REMOTE_ROOT}/${rel}" "$out"
EOF_CURL
    chmod +x "$tmpdir/bin/curl"

    PATH="$tmpdir/bin:$BASE_PATH"
    RAW_URL="https://example.test"
    REMOTE_ROOT="$remote_root"
    export REMOTE_ROOT
    CHECK_UPDATES=1
    PREFER_REMOTE_SOURCES=0
    FORCE=0
}

test_check_github_updates_lists_and_confirms_once() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir output
    tmpdir=$(mktemp -d)
    output=""
    _github_update_fixture "$tmpdir" || return 1
    confirm_yes_no() {
        output="${output}${1}"$'\n'
        return 0
    }

    check_github_updates_once || return 1
    assert_file_contains "$tmpdir/axdp" "remote axdp" || return 1
    assert_file_contains "$tmpdir/config.toml" "same config" || return 1
    assert_contains "$output" "Pull GitHub versions for all listed files? [y/N] " || return 1
    assert_eq "$(printf '%s' "$output" | grep -c 'Pull GitHub versions')" "1" || return 1
    assert_eq "$CHECK_UPDATES" "0"
)

# --yes approves the transaction summary. The summary names the checkout as
# the source and cannot list files that are only known to differ once they
# were downloaded, so an approved run is not asked about them and keeps them;
# the summary says so, and --force is what replaces them.
test_yes_keeps_local_files_that_differ_from_github() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir output
    tmpdir=$(mktemp -d)
    _github_update_fixture "$tmpdir" || return 1
    confirm_yes_no() { printf 'QUESTION %s\n' "$1"; return 0; }

    ASSUME_YES=1
    assert_eq "$(_source_update_plan)" \
        "Report local files that differ from GitHub and keep them (--force replaces them)" || return 1
    output=$(check_github_updates_once 2>&1) || return 1
    [[ "$output" != *QUESTION* ]] || { printf 'asked although --yes was given:\n%s\n' "$output"; return 1; }
    assert_file_contains "$tmpdir/axdp" "local axdp" || return 1
    assert_contains "$output" "  axdp" || return 1
    assert_contains "$output" "Not asked: --yes approves the plan, which keeps local files. --force replaces them." || return 1
    assert_contains "$output" "Keeping local files." || return 1
    # The single-file comparison follows the same rule.
    output=$(prompt_pull_github axdp 1111 2222 2>&1)
    assert_eq "$?" 1 "$output" || return 1
    [[ "$output" != *QUESTION* ]] || { printf 'asked about one file although --yes was given\n'; return 1; }

    # With --force the real confirm_yes_no answers for the operator.
    source "$REPO_ROOT/lib/setup/fetch.sh"
    FORCE=1
    assert_eq "$(_source_update_plan)" \
        "Replace local files that differ from GitHub with the GitHub versions" || return 1
    check_github_updates_once >/dev/null 2>&1 || return 1
    assert_file_contains "$tmpdir/axdp" "remote axdp" || return 1

    ASSUME_YES=0 FORCE=0 CHECK_UPDATES=1
    assert_eq "$(_source_update_plan)" "Compare local files with GitHub and ask before replacing any" || return 1
    CONFIG_DIR="$tmpdir/etc" TOML_CONFIG="$tmpdir/etc/config.toml" CONFIG_FILE="$tmpdir/etc/auto_xdp.env"
    INSTALL_ROOT="$tmpdir/runtime" CURRENT_LINK="$tmpdir/runtime/current" AXDP_CMD="$tmpdir/bin/axdp"
    PKG_MANAGER=dnf INIT_SYSTEM=none
    output=$(print_install_plan)
    assert_contains "$output" "Source updates     Compare local files with GitHub and ask before replacing any"
)

test_write_config_enables_queue_auto_tuning() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    CONFIG_DIR="$tmpdir/etc"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    # Not the default path: a host with a real install has a root-only config there.
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    IFACES=(eth0 eth1)
    SYNC_SCRIPT="/tmp/xdp_port_sync.py"
    PYTHON3_BIN="/usr/bin/python3"
    BPF_PIN_DIR="/sys/fs/bpf/xdp_fw"
    XDP_OBJ_INSTALLED="/tmp/xdp_firewall.o"
    BPF_HELPER_INSTALLED="/tmp/auto_xdp_bpf_helpers.py"
    INSTALL_DIR="/tmp/auto_xdp"
    CURRENT_LINK="/tmp/auto_xdp"
    PYTHON_LIB_DIR="/tmp/auto_xdp/python"
    CURRENT_LINK="/tmp/auto_xdp/current"
    RELEASE_NAME="test-release"

    write_config || return 1

    assert_file_contains "$CONFIG_FILE" 'AUTO_TUNE_QUEUES="1"'
    assert_file_contains "$CONFIG_FILE" 'PYTHON_LIB_DIR="/tmp/auto_xdp/current/python"'
    assert_file_contains "$CONFIG_FILE" 'RUNTIME_GENERATION="test-release"'
)

test_auto_tune_interface_parallelism_sets_combined_channels() (
    set +e

    local tmpdir log
    # Without this directory the tables below would be the machine's own.
    tmpdir=$(mktemp -d "${TEST_WORK_DIR:?}/irq.XXXXXX") || return 1
    log="$tmpdir/ethtool.log"

    export AUTO_XDP_CPU_ONLINE_FILE="$tmpdir/cpu_online"
    printf '0-5\n' > "$AUTO_XDP_CPU_ONLINE_FILE"
    # Only the channel count is under test, so eth0 gets no interrupts here.
    # With the machine's own tables, a real eth0 that has interrupts of its
    # own would have them moved to other CPUs, and irqbalance would be checked.
    export AUTO_XDP_SYS_CLASS_NET_DIR="$tmpdir/sys/class/net"
    export AUTO_XDP_PROC_IRQ_DIR="$tmpdir/proc/irq"
    export AUTO_XDP_PROC_INTERRUPTS="$tmpdir/proc/interrupts"

    # shellcheck disable=SC1090
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths

    IFACES=(eth0)
    AUTO_TUNE_QUEUES=1

    ethtool() {
        if [[ "$1" == "-l" ]]; then
            cat <<'EOF_ETHTOOL'
Channel parameters for eth0:
Pre-set maximums:
RX:             0
TX:             0
Other:          1
Combined:       4
Current hardware settings:
RX:             0
TX:             0
Other:          1
Combined:       1
EOF_ETHTOOL
            return 0
        fi
        if [[ "$1" == "-L" ]]; then
            printf '%s\n' "$*" > "$log"
            return 0
        fi
        return 1
    }

    auto_tune_interface_parallelism || return 1
    assert_file_contains "$log" "-L eth0 combined 4"
)

test_auto_tune_interface_parallelism_balances_irqs() (
    set +e

    local tmpdir irq
    # Without this directory the tables below would be the machine's own.
    tmpdir=$(mktemp -d "${TEST_WORK_DIR:?}/irq.XXXXXX") || return 1

    export AUTO_XDP_SYS_CLASS_NET_DIR="$tmpdir/sys/class/net"
    export AUTO_XDP_PROC_IRQ_DIR="$tmpdir/proc/irq"
    export AUTO_XDP_PROC_INTERRUPTS="$tmpdir/proc/interrupts"
    export AUTO_XDP_CPU_ONLINE_FILE="$tmpdir/sys/devices/system/cpu/online"

    mkdir -p "$AUTO_XDP_SYS_CLASS_NET_DIR/eth0/device/msi_irqs"
    mkdir -p "$AUTO_XDP_PROC_IRQ_DIR"
    mkdir -p "$(dirname "$AUTO_XDP_CPU_ONLINE_FILE")"

    printf '0-2\n' > "$AUTO_XDP_CPU_ONLINE_FILE"
    cat > "$AUTO_XDP_PROC_INTERRUPTS" <<'EOF_IRQS'
 32: 10 0 0 0 PCI-MSI  eth0-TxRx-0
 33: 0 10 0 0 PCI-MSI  eth0-TxRx-1
 34: 0 0 10 0 PCI-MSI  eth0-TxRx-2
EOF_IRQS

    for irq in 32 33 34; do
        : > "$AUTO_XDP_SYS_CLASS_NET_DIR/eth0/device/msi_irqs/$irq"
        mkdir -p "$AUTO_XDP_PROC_IRQ_DIR/$irq"
        : > "$AUTO_XDP_PROC_IRQ_DIR/$irq/smp_affinity_list"
    done

    # shellcheck disable=SC1090
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths

    IFACES=(eth0)
    AUTO_TUNE_QUEUES=1
    ethtool() { return 1; }
    # Placing interrupts first checks irqbalance, and with FORCE set it stops
    # the service. Here irqbalance is not running, whatever the machine runs,
    # and a FORCE left in the caller's environment is dropped.
    unset FORCE
    systemctl() { return 3; }
    service() { return 1; }
    pgrep() { return 1; }

    auto_tune_interface_parallelism || return 1

    assert_file_contains "$AUTO_XDP_PROC_IRQ_DIR/32/smp_affinity_list" "0" || return 1
    assert_file_contains "$AUTO_XDP_PROC_IRQ_DIR/33/smp_affinity_list" "1" || return 1
    assert_file_contains "$AUTO_XDP_PROC_IRQ_DIR/34/smp_affinity_list" "2"
)

test_bpf_header_exists_checks_multiple_include_roots() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/inc-a/linux" "$tmpdir/inc-b/bpf"
    : >"$tmpdir/inc-a/linux/bpf.h"
    : >"$tmpdir/inc-b/bpf/bpf_helpers.h"

    bpf_header_exists "linux/bpf.h" "$tmpdir/inc-b" "$tmpdir/inc-a" || return 1
    bpf_header_exists "bpf/bpf_helpers.h" "$tmpdir/inc-a" "$tmpdir/inc-b" || return 1

    bpf_header_exists "linux/missing.h" "$tmpdir/inc-a" "$tmpdir/inc-b" >/dev/null 2>&1
    local status=$?
    assert_eq "$status" "1"
)

test_warn_from_log_file_prefixes_and_truncates_output() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir log output
    tmpdir=$(mktemp -d)
    log="$tmpdir/handler.log"
    printf 'line one\nline two\nline three\n' >"$log"

    output=$(warn_from_log_file "$log" "handler build: " 2)

    assert_contains "$output" "handler build: line one" || return 1
    assert_contains "$output" "handler build: line two" || return 1
    assert_contains "$output" "handler build: (additional output truncated)"
)

test_prepare_slot_handler_sources_uses_staging_dir() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir fetched
    tmpdir=$(mktemp -d)
    fetched="$tmpdir/fetched.log"
    BUILD_STAGING_DIR="$tmpdir/stage"

    fetch_local_or_remote() {
        printf '%s -> %s\n' "$1" "$3" >>"$fetched"
        mkdir -p "$(dirname "$3")"
        : >"$3"
    }

    cd "$tmpdir" || return 1
    prepare_slot_handler_sources || return 1
    assert_file_contains "$fetched" "handlers/Makefile -> $BUILD_STAGING_DIR/handlers/Makefile" || return 1
    local handler_src
    handler_src=$(basename "$(printf '%s\n' "$REPO_ROOT"/handlers/*_handler.c | head -n 1)")
    assert_file_contains "$fetched" "handlers/${handler_src} -> $BUILD_STAGING_DIR/handlers/${handler_src}" || return 1
    [[ ! -e "$tmpdir/handlers/Makefile" ]] || {
        printf 'expected handlers/Makefile to stay out of the current working directory\n'
        return 1
    }
)

test_info_prints_within_active_step() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local output
    output=$(
        step_begin "Testing info output"
        info "Preparing runtime files"
        step_ok
    )

    assert_contains "$output" "[INFO]" || return 1
    assert_contains "$output" "Preparing runtime files"
)

test_substep_run_prints_success_and_failure_markers() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local success_output failure_output status

    success_output=$(
        step_begin "Testing substep success"
        substep_run "Installing thing" true
        step_ok
    )
    assert_contains "$success_output" "Installing thing" || return 1
    assert_contains "$success_output" "✓" || return 1

    local failure_log
    failure_log=$(mktemp)
    set +e
    (
        step_begin "Testing substep failure"
        substep_run "Installing broken thing" false
    ) >"$failure_log" 2>&1
    status=$?
    set -e
    failure_output=$(<"$failure_log")
    assert_eq "$status" "1" || return 1
    assert_contains "$failure_output" "Installing broken thing" || return 1
    assert_contains "$failure_output" "✗"
)

test_xdp_maps_ready_requires_all_expected_pins() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir map_name candidate
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir"
    # The pins are empty files that bpftool cannot describe. The host's real
    # bpftool would also list the maps of the machine's own installation.
    bpftool() { return 1; }

    map_name=""
    while IFS= read -r candidate; do
        [[ -n "$map_name" ]] || map_name="$candidate"
    done < <(xdp_required_map_names)
    [[ -n "$map_name" ]] || {
        printf 'expected shared XDP map manifest to be readable\n'
        return 1
    }

    touch "$tmpdir/$map_name"

    xdp_maps_ready >/dev/null 2>&1
    local status=$?
    assert_eq "$status" "1" || return 1

    while IFS= read -r map_name; do
        [[ -n "$map_name" ]] || continue
        touch "$tmpdir/$map_name"
    done < <(xdp_required_map_names)

    xdp_maps_ready >/dev/null 2>&1
    status=$?
    assert_eq "$status" "0"
)

# A generation loaded before the per-CPU event budget and ICMP shortcut existed
# has neither map pinned. It must be replaced, not kept and handed handlers
# that expect to share evt_budget.
test_xdp_maps_ready_replaces_a_generation_without_the_flood_path_maps() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir map_name status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BPF_PIN_DIR="$tmpdir"
    while IFS= read -r map_name; do
        [[ -n "$map_name" ]] && touch "$tmpdir/$map_name"
    done < <(xdp_required_map_names)
    bpftool() { return 1; }  # the pins are empty files, not maps on this host
    _xdp_map_abi_ready() { return 0; }

    for map_name in evt_budget icmp_deny; do
        rm -f "$tmpdir/$map_name"
        xdp_maps_ready >/dev/null 2>&1
        status=$?
        assert_eq "$status" "1" "$map_name missing" || return 1
        touch "$tmpdir/$map_name"
    done
    xdp_maps_ready >/dev/null 2>&1
    status=$?
    assert_eq "$status" "0"
)

test_xdp_maps_ready_rejects_endpoint_value_size_mismatch() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir map_name status
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir"
    while IFS= read -r map_name; do
        [[ -n "$map_name" ]] && touch "$tmpdir/$map_name"
    done < <(xdp_required_map_names)
    bpftool() { return 1; }  # the pins are empty files, not maps on this host
    _map_value_size_ok() { [[ "$1" != "$BPF_PIN_DIR/tcp_whitelist" ]]; }
    _xdp_map_abi_ready() { return 0; }

    xdp_maps_ready >/dev/null 2>&1
    status=$?
    assert_eq "$status" "1"
)

test_xdp_maps_ready_rejects_legacy_totals_even_with_old_manifest() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir map_name counter_size=8 counter_entries=4 status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BPF_PIN_DIR="$tmpdir"
    while IFS= read -r map_name; do
        [[ -n "$map_name" ]] && touch "$tmpdir/$map_name"
    done < <(xdp_required_map_names)
    printf '# Old generation did not declare the byte_counters ABI.\n' >"$tmpdir/xdp_map_abi.txt"
    bpftool() {
        [[ "$*" == "map show pinned $tmpdir/byte_counters" ]] || return 1
        printf '1: percpu_array name byte_counters flags 0x0\n'
        printf '    key 4B value %sB max_entries %s\n' "$counter_size" "$counter_entries"
    }

    xdp_maps_ready >/dev/null 2>&1
    status=$?
    assert_eq "$status" "1" || return 1
    counter_size=32
    xdp_maps_ready >/dev/null 2>&1
    status=$?
    assert_eq "$status" "1" || return 1
    counter_entries=1
    xdp_maps_ready >/dev/null 2>&1
    status=$?
    assert_eq "$status" "0"
)

test_xdp_required_map_manifest_matches_program_maps() (
    local manifest="$REPO_ROOT/auto_xdp/xdp_required_maps.txt"

    python3 - "$REPO_ROOT" "$manifest" <<'PY'
import re
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
manifest_path = Path(sys.argv[2])
sources = (
    repo_root / "bpf/include/common.h",
    repo_root / "bpf/include/counters.h",
    repo_root / "bpf/include/telemetry.h",
    repo_root / "bpf/include/maps.h",
    repo_root / "bpf/include/endpoint_maps.h",
    repo_root / "bpf/include/listener_gate.h",
    repo_root / "bpf/include/tcp_fast.h",
    repo_root / "bpf/include/handler_routing.h",
    repo_root / "handlers/tc_handler_ctx.h",
    repo_root / "bpf/include/syn_maps.h",
    repo_root / "bpf/include/syncookie_feedback.h",
    repo_root / "bpf/include/syncookie_maps.h",
    repo_root / "bpf/include/syncookie_dispatch.h",
    repo_root / "handlers/xdp_slot_ctx.h",
    repo_root / "handlers/xdp_profile_ctx.h",
)

declared = set()
for source in sources:
    text = source.read_text()
    declared.update(re.findall(r"}\s*([A-Za-z_][A-Za-z0-9_]*)\s+SEC\(\"\.maps\"\);", text))
    declared.update(re.findall(r"TC_HANDLER_TABLE\(([A-Za-z_][A-Za-z0-9_]*),", text))
    declared.discard("name")
    declared.update(re.findall(r"DEFINE_RATE_OUTER_V[46]\(([A-Za-z_][A-Za-z0-9_]*)\);", text))

manifest = {
    line.split("#", 1)[0].strip()
    for line in manifest_path.read_text().splitlines()
    if line.split("#", 1)[0].strip()
}
manifest.discard("prog")

missing = sorted(declared - manifest)
extra = sorted(manifest - declared)
if missing or extra:
    if missing:
        print("maps missing from xdp_required_maps.txt: " + ", ".join(missing))
    if extra:
        print("unknown maps in xdp_required_maps.txt: " + ", ".join(extra))
    raise SystemExit(1)
PY
)

test_xdp_required_map_fallback_matches_manifest() (
    local tmpdir
    tmpdir=$(mktemp -d)
    cp "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh" "$tmpdir/runtime_common.sh"

    XDP_REQUIRED_MAPS_FILE="$tmpdir/missing"
    source "$tmpdir/runtime_common.sh"
    use_test_install_paths

    diff -u \
        <(sed 's/#.*//; /^[[:space:]]*$/d' "$REPO_ROOT/auto_xdp/xdp_required_maps.txt") \
        <(xdp_required_map_names)
)

test_xdp_attach_mode_uses_atomic_bpftool_overwrite() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    bpftool() {
        [[ "${LC_ALL:-}" == C ]] || return 1
        printf '%s\n' "$*" >> "$tmpdir/ops.log"
        return 0
    }

    _auto_xdp_attach_mode eth0 /pins/prog native || return 1
    _auto_xdp_attach_mode eth1 /pins/prog generic || return 1
    _auto_xdp_attach_mode eth2 /pins/prog offload || return 1

    assert_file_contains "$tmpdir/ops.log" \
        "net attach xdpdrv pinned /pins/prog dev eth0 overwrite" || return 1
    assert_file_contains "$tmpdir/ops.log" \
        "net attach xdpgeneric pinned /pins/prog dev eth1 overwrite" || return 1
    assert_file_contains "$tmpdir/ops.log" \
        "net attach xdpoffload pinned /pins/prog dev eth2 overwrite"
)

test_xdp_iface_prog_id_reads_nested_iproute2_schema() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    ip() {
        printf '%s\n' '[{"ifname":"eth0","xdp":{"mode":2,"prog":{"id":303,"btf_id":432},"attached":[{"mode":2,"prog":{"id":303}}]}}]'
    }

    assert_eq "$(_auto_xdp_iface_prog_id eth0)" "303"
)

test_xdp_program_ids_reject_ambiguous_ownership() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    ip() {
        printf '%s\n' '[{"xdp":{"mode":2,"prog":{"id":303},"attached":[{"mode":2,"prog":{"id":404}}]}}]'
    }
    bpftool() { printf '%s\n' '[{"id":303},{"id":404}]'; }
    if _auto_xdp_iface_prog_id eth0; then
        printf 'conflicting program IDs were treated as one attachment\n'
        return 1
    fi
    if _auto_xdp_pinned_prog_id "$BPF_PIN_DIR/prog"; then
        printf 'ambiguous pinned program was accepted\n'
        return 1
    fi
)

test_xdp_attach_candidate_prefers_saved_per_interface_mode() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _auto_xdp_saved_iface_mode() { printf 'generic\n'; }
    _auto_xdp_attach_mode() {
        printf '%s\n' "$3" >> "$tmpdir/modes"
        [[ "$3" == "generic" ]]
    }

    _auto_xdp_attach_candidate eth1 /tmp/prog || return 1
    assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" "generic" || return 1
    assert_eq "$(head -n 1 "$tmpdir/modes")" "generic"
)

test_xdp_attach_candidate_ena_mtu_limit_only_allows_auto_native_fallback() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir test_requested diagnostic status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    _auto_xdp_saved_iface_mode() { printf '%s:auto\n' "$test_requested"; }
    _auto_xdp_iface_is_veth() { return 1; }
    _auto_xdp_attach_mode() {
        printf '%s\n' "$3" >> "$tmpdir/modes"
        if [[ "$3" == native || "$test_requested" == generic ]]; then
            printf '%s\n' "$diagnostic" >&2
            return 234
        fi
    }
    local ena_error='libbpf: Kernel error message: ena: Failed to set xdp program, the current MTU is larger than the maximum allowed MTU. Check the dmesg for more info; Error: interface xdpdrv attach failed: Invalid argument'
    for test_requested in auto native generic; do
        : > "$tmpdir/modes"
        diagnostic="$ena_error"
        _auto_xdp_attach_candidate ens5 /pins/prog > "$tmpdir/warnings" 2>&1
        status=$?
        if [[ "$test_requested" == auto ]]; then
            assert_eq "$status" 0 || return 1
            assert_eq "$(cat "$tmpdir/modes")" $'native\ngeneric' || return 1
            assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" generic || return 1
            assert_eq "$AUTO_XDP_ATTACH_FATAL" 0 || return 1
            assert_file_contains "$tmpdir/warnings" 'without changing the MTU' || return 1
        else
            assert_eq "$status" 1 || return 1
            assert_eq "$(cat "$tmpdir/modes")" "$test_requested" || return 1
            assert_eq "$AUTO_XDP_ATTACH_FATAL" 1 || return 1
        fi
    done
    test_requested=auto
    for diagnostic in 'Error: interface xdpdrv attach failed: Invalid argument' 'Error: Operation not permitted'; do
        : > "$tmpdir/modes"
        _auto_xdp_attach_candidate ens5 /pins/prog >/dev/null 2>&1
        assert_eq "$?" 1 || return 1
        assert_eq "$(cat "$tmpdir/modes")" native || return 1
        assert_eq "$AUTO_XDP_ATTACH_FATAL" 1 || return 1
    done
)

test_xdp_attach_candidate_auto_prefers_generic_for_renamed_veth() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _auto_xdp_saved_iface_mode() { printf 'auto:native\n'; }
    ip() {
        printf '%s\n' '[{"ifname":"eth1","linkinfo":{"info_kind":"veth"}}]'
    }
    bpftool() { printf '%s\n' "$*" >> "$tmpdir/ops.log"; }

    _auto_xdp_attach_candidate eth1 /tmp/prog || return 1
    assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" "generic" || return 1
    assert_eq "$(cat "$tmpdir/ops.log")" \
        "net attach xdpgeneric pinned /tmp/prog dev eth1 overwrite"
)

test_xdp_attach_candidate_auto_keeps_native_first_for_other_link_kinds() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _auto_xdp_saved_iface_mode() { printf 'auto:auto\n'; }
    # A prefix is not a reliable link-kind signal in either direction.
    ip() {
        printf '%s\n' '[{"ifname":"veth0","linkinfo":{"info_kind":"dummy"}}]'
    }
    bpftool() { printf '%s\n' "$*" >> "$tmpdir/ops.log"; }

    _auto_xdp_attach_candidate veth0 /tmp/prog || return 1
    assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" "native" || return 1
    assert_eq "$(cat "$tmpdir/ops.log")" \
        "net attach xdpdrv pinned /tmp/prog dev veth0 overwrite"
)

test_xdp_attach_candidate_unknown_link_kind_preserves_saved_mode() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _auto_xdp_saved_iface_mode() { printf 'auto:generic\n'; }
    ip() { printf 'invalid link JSON\n'; }
    bpftool() { printf '%s\n' "$*" >> "$tmpdir/ops.log"; }

    _auto_xdp_attach_candidate eth1 /tmp/prog || return 1
    assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" "generic" || return 1
    assert_eq "$(cat "$tmpdir/ops.log")" \
        "net attach xdpgeneric pinned /tmp/prog dev eth1 overwrite"
)

test_xdp_attach_candidate_honors_explicit_native_on_veth() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _auto_xdp_saved_iface_mode() { printf 'native:generic\n'; }
    ip() { printf '%s\n' '[{"linkinfo":{"info_kind":"veth"}}]'; }
    bpftool() { printf '%s\n' "$*" >> "$tmpdir/ops.log"; }

    _auto_xdp_attach_candidate eth1 /tmp/prog >"$tmpdir/warnings" 2>&1 || return 1
    assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" "native" || return 1
    assert_eq "$(cat "$tmpdir/ops.log")" \
        "net attach xdpdrv pinned /tmp/prog dev eth1 overwrite" || return 1
    assert_file_contains "$tmpdir/warnings" "can disable peer TSO"
)

test_xdp_attach_candidate_veth_fallback_warns_without_detaching() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _auto_xdp_saved_iface_mode() { printf 'auto:native\n'; }
    ip() {
        [[ "$*" == '-j -d link show dev eth1' ]] || return 1
        printf '%s\n' '[{"linkinfo":{"info_kind":"veth"},"xdp":{"mode":1,"prog":{"id":101}}}]'
    }
    bpftool() {
        printf '%s\n' "$*" >> "$tmpdir/ops.log"
        if [[ "$3" != "xdpdrv" ]]; then
            printf 'Error: interface xdpgeneric attach failed: File exists\n' >&2
            return 1
        fi
    }

    _auto_xdp_attach_candidate eth1 /tmp/prog >"$tmpdir/warnings" 2>&1 || return 1
    assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" "native" || return 1
    assert_eq "$(wc -l < "$tmpdir/ops.log" | tr -d ' ')" "2" || return 1
    assert_eq "$(head -n 1 "$tmpdir/ops.log")" \
        "net attach xdpgeneric pinned /tmp/prog dev eth1 overwrite" || return 1
    assert_file_contains "$tmpdir/warnings" "existing native attachment is preserved"
)

test_xdp_attach_candidate_honors_explicit_generic_without_native_fallback() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir status
    tmpdir=$(mktemp -d)
    _auto_xdp_saved_iface_mode() { printf 'generic:native\n'; }
    ip() { printf '%s\n' '[{"linkinfo":{"info_kind":"veth"}}]'; }
    bpftool() {
        printf '%s\n' "$*" >> "$tmpdir/ops.log"
        return 1
    }

    _auto_xdp_attach_candidate eth1 /tmp/prog >/dev/null 2>&1
    status=$?
    assert_eq "$status" "1" || return 1
    assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" "" || return 1
    assert_eq "$(cat "$tmpdir/ops.log")" \
        "net attach xdpgeneric pinned /tmp/prog dev eth1 overwrite"
)

test_xdp_switch_mode_reports_mixed_multi_interface_modes() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    AUTO_XDP_SWITCH_MODE=""
    _auto_xdp_record_switch_mode native
    _auto_xdp_record_switch_mode generic
    assert_eq "$AUTO_XDP_SWITCH_MODE" "mixed"
)

test_xdp_attach_candidate_honors_strict_saved_mode() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _auto_xdp_saved_iface_mode() { printf 'native:generic\n'; }
    _auto_xdp_attach_mode() {
        printf '%s\n' "$3" >> "$tmpdir/modes"
        printf 'kernel rejected test candidate\n' >&2
        return 1
    }

    local output status
    output=$(_auto_xdp_attach_candidate eth1 /tmp/prog 2>&1)
    status=$?
    assert_eq "$status" "1" || return 1
    assert_eq "$(cat "$tmpdir/modes")" "native" || return 1
    assert_contains "$output" "XDP attach failed on eth1: native [unknown, exit 1]: kernel rejected test candidate"
)

test_transactional_conntrack_failure_preserves_attachment() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir status
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=(eth0)
    mkdir -p "$BPF_PIN_DIR"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    touch "$XDP_OBJ_INSTALLED"
    ensure_linux_conntrack() { return 1; }
    bpftool() { touch "$tmpdir/unexpected-load"; }
    _auto_xdp_attach_candidate() { touch "$tmpdir/unexpected-attach"; }
    transactional_reload_xdp >/dev/null 2>&1
    status=$?
    assert_eq "$status" 1 || return 1
    assert_eq "$(<"$BPF_PIN_DIR/prog")" old || return 1
    [[ ! -e "$tmpdir/unexpected-load" && ! -e "$tmpdir/unexpected-attach" && ! -e "${BPF_PIN_DIR}_next" ]]
)

test_conntrack_activation_rejects_reserved_fallback_table() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    NFT_FAMILY=inet
    NFT_TABLE=auto_xdp_conntrack
    if ensure_linux_conntrack >/dev/null 2>&1; then
        return 1
    fi
)

test_required_icmp_module_failure_preserves_attachment() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BPF_PIN_DIR="$tmpdir/pins"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    TOML_CONFIG="$tmpdir/config.toml"
    IFACES=(eth0)
    mkdir -p "$BPF_PIN_DIR"
    touch "$TOML_CONFIG" "$XDP_OBJ_INSTALLED"
    printf 'old\n' >"$BPF_PIN_DIR/prog"
    ensure_linux_conntrack() { return 0; }
    xdp_maps_ready() { return 0; }
    preseed_xdp_candidate_policy() { return 0; }
    load_slot_handlers() { return 0; }
    python3() { return 1; } # dependency rejection in the ICMP module loader
    bpftool() { [[ "$1 $2" != "prog load" ]] || touch "$4"; }
    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    _auto_xdp_attach_candidate() { touch "$tmpdir/unexpected-attach"; }
    transactional_reload_xdp >/dev/null 2>&1
    status=$?
    assert_eq "$status" 1 || return 1
    assert_eq "$AUTO_XDP_ATTACH_FATAL" 1 || return 1
    assert_eq "$(<"$BPF_PIN_DIR/prog")" old || return 1
    [[ ! -e "$tmpdir/unexpected-attach" && ! -e "${BPF_PIN_DIR}_next" ]]
)

test_icmp_module_failure_degrades_only_a_cold_start() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir status attached
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    TOML_CONFIG="$tmpdir/config.toml"
    IFACES=(eth0)
    touch "$TOML_CONFIG" "$XDP_OBJ_INSTALLED"
    ensure_linux_conntrack() { return 0; }
    xdp_maps_ready() { return 0; }
    load_slot_handlers() { return 0; }
    load_port_handlers() { return 0; }
    # The handler cannot be loaded. The module loader only reports success
    # (gate published, Echo Replies dropped) when a degraded module is allowed.
    # `unprotected icmp` answers whether the generation at --root has no ICMP
    # handler bound (degraded, disabled, or never published).
    python3() {
        printf '%s\n' "$*" >>"$tmpdir/loader.log"
        if [[ " $* " == *" unprotected icmp "* ]]; then
            [[ -e "$tmpdir/live-degraded" ]]
            return
        fi
        [[ " $* " == *" --allow-degraded "* ]]
    }
    # The live generation's program is 7; `running` is what the interface runs.
    local running=""
    _auto_xdp_pinned_prog_id() { printf '7\n'; }
    _auto_xdp_prog_attached_anywhere() { [[ "$running" == "$1" ]]; }
    RUN_STATE_DIR="$tmpdir/run"
    preseed_xdp_candidate_policy() {
        _auto_xdp_icmp_degrade_ok && printf 'policy-degrade-ok\n' >>"$tmpdir/loader.log"
        return 0
    }
    bpftool() { printf 'new\n' >"$4"; }
    _auto_xdp_iface_xdp_mode() { printf '%s' "$attached"; }
    _auto_xdp_attach_candidate() { AUTO_XDP_LAST_ATTACH_MODE=native; touch "$tmpdir/attach"; }
    _auto_xdp_verify_iface_program() { return 0; }
    _auto_xdp_record_xdp_state() { return 0; }

    # Cold start: no XDP on any interface, so rejecting the candidate would
    # leave no firewall. It is attached without the ICMP handler.
    attached=none
    BPF_PIN_DIR="$tmpdir/cold"
    transactional_reload_xdp >/dev/null 2>&1
    status=$?
    assert_eq "$status" 0 || return 1
    assert_eq "$AUTO_XDP_ATTACH_FATAL" 0 || return 1
    assert_eq "$(<"$BPF_PIN_DIR/prog")" new || return 1
    [[ -e "$tmpdir/attach" && ! -e "${BPF_PIN_DIR}_next" ]] || return 1
    assert_file_contains "$tmpdir/loader.log" "policy-degrade-ok" || return 1
    assert_file_contains "$tmpdir/loader.log" "apply icmp --root ${BPF_PIN_DIR}_next" || return 1
    assert_file_contains "$tmpdir/loader.log" "--allow-degraded" || return 1

    # Reload: a working generation is attached and is never replaced by a
    # candidate whose requested ICMP handler cannot be loaded.
    rm -f "$tmpdir/attach" "$tmpdir/loader.log"
    attached=native
    running=7
    BPF_PIN_DIR="$tmpdir/live"
    mkdir -p "$BPF_PIN_DIR"
    printf 'old\n' >"$BPF_PIN_DIR/prog"
    transactional_reload_xdp >/dev/null 2>&1
    status=$?
    assert_eq "$status" 1 || return 1
    assert_eq "$AUTO_XDP_ATTACH_FATAL" 1 || return 1
    assert_eq "$(<"$BPF_PIN_DIR/prog")" old || return 1
    [[ ! -e "$tmpdir/attach" && ! -e "${BPF_PIN_DIR}_next" ]] || return 1
    if grep -q -e "--allow-degraded" -e "policy-degrade-ok" "$tmpdir/loader.log"; then
        printf 'a replacement candidate was allowed to degrade\n'
        return 1
    fi
    assert_file_contains "$tmpdir/loader.log" "unprotected icmp --root $BPF_PIN_DIR" || return 1

    # The attached generation is itself degraded (gate set, no handler):
    # refusing its replacement protects nothing and would freeze the policy,
    # e.g. on an upgrade that changes a map layout.
    rm -f "$tmpdir/loader.log"
    touch "$tmpdir/live-degraded"
    transactional_reload_xdp >/dev/null 2>&1
    status=$?
    assert_eq "$status" 0 || return 1
    assert_eq "$(<"$BPF_PIN_DIR/prog")" new || return 1
    assert_file_contains "$tmpdir/loader.log" "policy-degrade-ok" || return 1
    assert_file_contains "$tmpdir/loader.log" "--allow-degraded" || return 1

    # Pins without an attachment (left by an nftables cutover): the live
    # generation protects nothing, as on a cold start.
    rm -f "$tmpdir/loader.log" "$tmpdir/live-degraded"
    printf 'old\n' >"$BPF_PIN_DIR/prog"
    attached=none
    running=""
    transactional_reload_xdp >/dev/null 2>&1 || return 1
    assert_eq "$(<"$BPF_PIN_DIR/prog")" new || return 1
    if grep -q "unprotected icmp" "$tmpdir/loader.log"; then
        printf 'queried a generation that no interface runs\n'
        return 1
    fi

    # The installer refuses to install a degraded firewall where nothing runs
    # yet, but may upgrade a host whose attached generation is degraded.
    rm -f "$tmpdir/attach" "$tmpdir/loader.log"
    BPF_PIN_DIR="$tmpdir/install"
    AUTO_XDP_ICMP_STRICT_START=1 transactional_reload_xdp >/dev/null 2>&1
    status=$?
    assert_eq "$status" 1 || return 1
    [[ ! -e "$tmpdir/attach" && ! -e "$BPF_PIN_DIR/prog" ]] || return 1
    if grep -q -e "--allow-degraded" -e "policy-degrade-ok" "$tmpdir/loader.log"; then
        printf 'the installer was allowed to degrade a fresh install\n'
        return 1
    fi
    BPF_PIN_DIR="$tmpdir/live"
    printf 'old\n' >"$BPF_PIN_DIR/prog"
    attached=native
    running=7
    touch "$tmpdir/live-degraded"
    AUTO_XDP_ICMP_STRICT_START=1 transactional_reload_xdp >/dev/null 2>&1 || return 1
    assert_eq "$(<"$BPF_PIN_DIR/prog")" new || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/backend_xdp.sh" "AUTO_XDP_ICMP_STRICT_START=1 transactional_reload_xdp"
)

test_resuming_an_interrupted_first_start_may_degrade_icmp() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    RUN_STATE_DIR="$tmpdir/run"
    BPF_PIN_DIR="$tmpdir/bpf"
    TOML_CONFIG="$tmpdir/config.toml"
    IFACES=(eth0)
    touch "$TOML_CONFIG"
    # The first start attached its candidate and was killed before committing:
    # the only attached program is the candidate itself, nothing is committed.
    mkdir -p "${BPF_PIN_DIR}_next"
    printf 'candidate\n' >"${BPF_PIN_DIR}_next/prog"
    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    load_slot_handlers() { return 0; }
    load_port_handlers() { return 0; }
    python3() {
        printf '%s\n' "$*" >>"$tmpdir/loader.log"
        [[ " $* " == *" --allow-degraded "* ]]
    }
    _auto_xdp_attach_candidate() { AUTO_XDP_LAST_ATTACH_MODE=native; }
    _auto_xdp_verify_iface_program() { return 0; }
    _auto_xdp_record_xdp_state() { return 0; }
    _auto_xdp_finish_interrupted_reload >/dev/null 2>&1 || return 1
    assert_file_contains "$tmpdir/loader.log" "apply icmp --root ${BPF_PIN_DIR}_next" || return 1
    assert_file_contains "$tmpdir/loader.log" "--allow-degraded" || return 1
    assert_eq "$(<"$BPF_PIN_DIR/prog")" candidate || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" ]] || return 1
    # The decision does not leak out of the recovery.
    [[ -z "${AUTO_XDP_ICMP_DEGRADE_OK+set}" && -z "${AUTO_XDP_ICMP_PROTECTED+set}" ]] || return 1

    # Same, but an older generation is still pinned (no interface runs it, e.g.
    # after an nftables cutover): the resume reaches the decision the
    # interrupted reload made, instead of re-attaching that stale generation.
    rm -rf "$BPF_PIN_DIR" "$tmpdir/loader.log"
    mkdir -p "$BPF_PIN_DIR" "${BPF_PIN_DIR}_next"
    printf 'stale\n' >"$BPF_PIN_DIR/prog"
    printf 'candidate\n' >"${BPF_PIN_DIR}_next/prog"
    _auto_xdp_pinned_prog_id() { [[ "$(<"$1")" == stale ]] && printf '7\n' || printf '9\n'; }
    _auto_xdp_prog_attached_anywhere() { [[ "$1" == 9 ]]; }
    _auto_xdp_finish_interrupted_reload >/dev/null 2>&1 || return 1
    assert_file_contains "$tmpdir/loader.log" "--allow-degraded" || return 1
    if grep -q "unprotected icmp" "$tmpdir/loader.log"; then return 1; fi
    assert_eq "$(<"$BPF_PIN_DIR/prog")" candidate
)

test_resume_reuses_the_interrupted_reload_icmp_decision() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BPF_PIN_DIR="$tmpdir/bpf"
    RUN_STATE_DIR="$tmpdir/run"
    TOML_CONFIG="$tmpdir/config.toml"
    IFACES=(eth0)
    touch "$TOML_CONFIG"
    load_slot_handlers() { return 0; }
    load_port_handlers() { return 0; }
    python3() {
        printf '%s\n' "$*" >>"$tmpdir/loader.log"
        [[ " $* " == *" --allow-degraded "* ]]
    }
    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    _auto_xdp_pinned_prog_id() { printf '7\n'; }
    _auto_xdp_prog_attached_anywhere() { return 1; }  # only the candidate runs now
    _auto_xdp_attach_candidate() { AUTO_XDP_LAST_ATTACH_MODE=native; }
    _auto_xdp_verify_iface_program() { return 0; }
    _auto_xdp_record_xdp_state() { return 0; }

    # A non-strict reload decided to degrade, attached its candidate and was
    # killed. The installer (strict start) resumes it: the recorded decision
    # wins over its own flag, so it neither re-attaches the stale generation
    # nor reverses the decision.
    mkdir -p "$BPF_PIN_DIR" "${BPF_PIN_DIR}_next" "$RUN_STATE_DIR"
    printf 'stale\n' >"$BPF_PIN_DIR/prog"
    printf 'candidate\n' >"${BPF_PIN_DIR}_next/prog"
    printf '1\n' >"$RUN_STATE_DIR/icmp-reload-decision"
    AUTO_XDP_ICMP_STRICT_START=1 _auto_xdp_finish_interrupted_reload >/dev/null 2>&1 || return 1
    assert_file_contains "$tmpdir/loader.log" "--allow-degraded" || return 1
    assert_eq "$(<"$BPF_PIN_DIR/prog")" candidate || return 1
    # Committed: the record is gone, a later transaction decides afresh.
    [[ ! -e "$RUN_STATE_DIR/icmp-reload-decision" ]] || return 1

    # A strict decision is reused the same way.
    rm -f "$tmpdir/loader.log"
    mkdir -p "${BPF_PIN_DIR}_next"
    printf 'candidate2\n' >"${BPF_PIN_DIR}_next/prog"
    printf '0\n' >"$RUN_STATE_DIR/icmp-reload-decision"
    _auto_xdp_finish_interrupted_reload >/dev/null 2>&1
    if grep -q -e "--allow-degraded" "$tmpdir/loader.log"; then return 1; fi
    assert_file_contains "$RUN_STATE_DIR/icmp-reload-decision" "0"
)

test_reload_records_its_icmp_decision_and_scans_every_interface() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BPF_PIN_DIR="$tmpdir/bpf"
    RUN_STATE_DIR="$tmpdir/run"
    IFACES=(eth1)
    mkdir -p "$BPF_PIN_DIR"
    printf 'old\n' >"$BPF_PIN_DIR/prog"
    _auto_xdp_pinned_prog_id() { printf '7\n'; }
    # The protected generation runs on eth0 only, outside the new target set.
    ip() { printf '%s\n' '[{"ifname":"eth0","xdp":{"prog":{"id":7}}},{"ifname":"eth1"}]'; }
    python3() {
        # Module starts go through the working-directory-safe bootstrap.
        if [[ "$1" == "-c" && "$2" != "$AUTO_XDP_PY_MODULE" ]]; then command python3 "$@"; return; fi
        printf '%s\n' "${*:3}" >>"$tmpdir/query.log"
        return 0  # no working handler in the protected generation
    }
    _auto_xdp_icmp_protected_attached "$BPF_PIN_DIR" || return 1
    local AUTO_XDP_ICMP_PROTECTED="$BPF_PIN_DIR" AUTO_XDP_ICMP_DEGRADE_OK=""
    AUTO_XDP_ICMP_STRICT_START=1 _auto_xdp_icmp_degrade_ok || return 1
    assert_file_contains "$tmpdir/query.log" "unprotected icmp --root $BPF_PIN_DIR" || return 1
    assert_eq "$(<"$RUN_STATE_DIR/icmp-reload-decision")" 1 || return 1
    # Cached for the rest of the transaction: no second query.
    _auto_xdp_icmp_degrade_ok || return 1
    assert_eq "$(wc -l <"$tmpdir/query.log" | tr -d ' ')" 1 || return 1
    ip() { printf '%s\n' '[{"ifname":"eth0"},{"ifname":"eth1"}]'; }
    if _auto_xdp_icmp_protected_attached "$BPF_PIN_DIR"; then return 1; fi
    ip() { return 1; }
    _auto_xdp_icmp_protected_attached "$BPF_PIN_DIR"  # unreadable inventory: assume attached
)

test_boot_missing_icmp_module_blocks_automatic_fallback() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    # Without PYTHON_LIB_DIR the runtime falls back to the auto_xdp package
    # next to it, the checkout's.
    unset PYTHON_LIB_DIR
    local tmpdir status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    RUN_STATE_DIR="$tmpdir"
    TOML_CONFIG="$tmpdir/config.toml"
    printf '[modules.icmp]\nenabled=true\n' >"$TOML_CONFIG"
    ensure_xdp_loaded() { return 1; }
    activate_nftables_backend() { touch "$tmpdir/unexpected-fallback"; }
    status=0
    select_backend >/dev/null 2>&1 || status=$?
    assert_eq "$status" 1 || return 1
    [[ ! -e "$tmpdir/unexpected-fallback" ]]
)

test_runtime_module_switches_use_current_values_and_ignore_drafts() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    PYTHON_LIB_DIR="$REPO_ROOT"
    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    TOML_CONFIG="$tmpdir/config.toml"
    printf '[modules.syncookie]\nenabled=true\ndefault_mode="always"\n[modules.icmp]\nenabled=false\n[modules.icmp.draft]\nenabled=true\n' >"$TOML_CONFIG"
    output=$(_auto_xdp_syncookie_config_flags) || return 1
    assert_eq "$output" $'1\n1' || return 1
    output=$(_auto_xdp_resolve_preferred_backend "$TOML_CONFIG" auto) || return 1
    assert_eq "$output" auto || return 1
    printf '[syncookie]\nenabled=true\n' >"$TOML_CONFIG"
    if _auto_xdp_syncookie_config_flags >"$tmpdir/error" 2>&1; then return 1; fi
    assert_file_contains "$tmpdir/error" 'Unsupported module configuration' || return 1
    if _auto_xdp_resolve_preferred_backend "$TOML_CONFIG" auto >"$tmpdir/error" 2>&1; then return 1; fi
    assert_file_contains "$tmpdir/error" 'Unsupported module configuration'
)

test_candidate_uses_module_config_and_ignores_retired_enable_sources() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    CONFIG_DIR="$tmpdir/config"
    CURRENT_LINK="$tmpdir/current"
    SOURCE_ROOT="$REPO_ROOT"
    mkdir -p "$CONFIG_DIR" "$CURRENT_LINK"
    printf '[policy]\nmode="audit"\n[modules.icmp]\nenabled = false\n' >"$CONFIG_DIR/config.toml"
    touch "$CURRENT_LINK/icmp_conntrack.required"
    AUTO_XDP_ICMP_CT=1
    prepare_candidate_config || return 1
    cmp "$CONFIG_DIR/config.toml" "$CANDIDATE_TOML_CONFIG" || return 1
    printf '\n# keep this edit\n[daemon]\nlog_level="debug"\n' >>"$CONFIG_DIR/config.toml"
    as_root() { [[ "$1" == chown ]] || "$@"; }
    install_toml_config >/dev/null || return 1
    assert_file_contains "$CONFIG_DIR/config.toml" 'enabled = false' || return 1
    assert_file_contains "$CONFIG_DIR/config.toml" '# keep this edit' || return 1
    assert_file_contains "$CONFIG_DIR/config.toml" 'log_level="debug"' || return 1
    printf '[icmp]\nenabled = true\n' >"$CONFIG_DIR/config.toml"
    if prepare_candidate_config >"$tmpdir/error" 2>&1; then return 1; fi
    assert_file_contains "$tmpdir/error" 'Unsupported module configuration'
)


test_transactional_xdp_validation_failure_keeps_current_generation() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=("eth0")
    mkdir -p "$BPF_PIN_DIR"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    touch "$XDP_OBJ_INSTALLED"

    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    bpftool() { touch "${BPF_PIN_DIR}/prog"; return 0; }
    xdp_maps_ready() { return 0; }
    preseed_xdp_candidate_policy() { return 1; }
    ip() { printf 'unexpected ip mutation: %s\n' "$*" >> "$tmpdir/ip.log"; return 0; }

    transactional_reload_xdp >/dev/null 2>&1
    local status=$?
    assert_eq "$status" "1" || return 1
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" ]] || {
        printf 'candidate pins were not cleaned after validation failure\n'
        return 1
    }
    [[ ! -e "$tmpdir/ip.log" ]] || {
        printf 'validation failure mutated an active interface\n'
        return 1
    }
)

# Shared fixture for the candidate-load tests below: a committed generation, a
# private TMPDIR so leaked log files are visible, and a bpftool that records
# every invocation before handing over to the test's bpftool_load.
_transactional_load_fixture() {
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    export TMPDIR="$tmpdir/tmp"
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=("eth0")
    mkdir -p "$BPF_PIN_DIR" "$TMPDIR"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    touch "$XDP_OBJ_INSTALLED"
    unset AUTO_XDP_VERIFIER_SUMMARY AUTO_XDP_VERIFIER_LOG_LINES

    # BSD mktemp ignores TMPDIR; the runtime's files must land where
    # _assert_no_transaction_residue looks.
    mktemp() { command mktemp "$TMPDIR/tmp.XXXXXX"; }
    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    bpftool() {
        printf '%s\n' "$*" >> "$tmpdir/bpftool.calls"
        bpftool_load "$@"
    }
    xdp_maps_ready() { return 0; }
    preseed_xdp_candidate_policy() { return 0; }
    preseed_xdp_candidate_handlers() { return 0; }
    _auto_xdp_attach_candidate() { AUTO_XDP_LAST_ATTACH_MODE="native"; return 0; }
    _auto_xdp_verify_iface_program() { return 0; }
    _auto_xdp_record_xdp_state() { return 0; }
}

_assert_no_transaction_residue() {
    local leftover
    for leftover in "${BPF_PIN_DIR}_next" "${BPF_PIN_DIR}_rollback" "${BPF_PIN_DIR}_verifier"; do
        [[ ! -e "$leftover" ]] || {
            printf 'left behind: %s\n' "$leftover"
            return 1
        }
    done
    leftover=$(ls -A "$TMPDIR")
    assert_eq "$leftover" "" "temporary bpftool logs" || return 1
}

test_transactional_xdp_load_runs_once_without_verifier_log() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir output status
    _transactional_load_fixture
    bpftool_load() {
        printf 'new\n' > "${BPF_PIN_DIR}/prog"
        printf 'processed 456 insns (limit 1000000) max_states_per_insn 2 total_states 3 peak_states 4\n' >&2
    }
    # Pins of a diagnostic that was killed belong to no generation.
    mkdir -p "${BPF_PIN_DIR}_verifier"
    touch "${BPF_PIN_DIR}_verifier/prog"

    output=$(transactional_reload_xdp 2>&1)
    status=$?
    assert_eq "$status" "0" "$output" || return 1
    assert_eq "$(cat "$tmpdir/bpftool.calls")" \
        "prog load $XDP_OBJ_INSTALLED ${BPF_PIN_DIR}_next/prog type xdp pinmaps ${BPF_PIN_DIR}_next" || return 1
    [[ "$output" != *"verifier summary"* ]] || {
        printf 'a default load must not report a verifier summary: %s\n' "$output"
        return 1
    }
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "new" || return 1
    _assert_no_transaction_residue || return 1

    # Only a truthy AUTO_XDP_VERIFIER_SUMMARY pays for the verbose load.
    local value
    for value in "" 0 no false off; do
        : > "$tmpdir/bpftool.calls"
        printf 'old\n' > "$BPF_PIN_DIR/prog"
        output=$(AUTO_XDP_VERIFIER_SUMMARY="$value" transactional_reload_xdp 2>&1)
        status=$?
        assert_eq "$status" "0" "value '$value': $output" || return 1
        assert_eq "$(cat "$tmpdir/bpftool.calls")" \
            "prog load $XDP_OBJ_INSTALLED ${BPF_PIN_DIR}_next/prog type xdp pinmaps ${BPF_PIN_DIR}_next" \
            "value '$value'" || return 1
        [[ "$output" != *"verifier summary"* ]] || {
            printf "AUTO_XDP_VERIFIER_SUMMARY='%s' reported a verifier summary\n" "$value"
            return 1
        }
        assert_eq "$(cat "$BPF_PIN_DIR/prog")" "new" || return 1
        _assert_no_transaction_residue || return 1
    done
)

test_transactional_xdp_verifier_summary_is_opt_in() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir output status value
    _transactional_load_fixture
    bpftool_load() {
        printf 'new\n' > "${BPF_PIN_DIR}/prog"
        printf '%s\n' \
            "libbpf: sec 'xdp': found program 'xdp_port_whitelist' at insn offset 0 (0 bytes), code size 11699 insns (93592 bytes)" \
            'verification time 123 usec' \
            'stack depth 328+48' \
            'processed 456 insns (limit 1000000) max_states_per_insn 2 total_states 3 peak_states 4' >&2
    }

    for value in 1 yes; do
        : > "$tmpdir/bpftool.calls"
        printf 'old\n' > "$BPF_PIN_DIR/prog"
        output=$(AUTO_XDP_VERIFIER_SUMMARY="$value" transactional_reload_xdp 2>&1)
        status=$?
        assert_eq "$status" "0" "$output" || return 1
        assert_eq "$(cat "$tmpdir/bpftool.calls")" \
            "-d prog load $XDP_OBJ_INSTALLED ${BPF_PIN_DIR}_next/prog type xdp pinmaps ${BPF_PIN_DIR}_next" || return 1
        assert_contains "$output" \
            "verifier summary: static_insns=11699 processed_insns=456 max_states_per_insn=2 total_states=3 peak_states=4 verification_time_usec=123 stack_depth=328" || return 1
        assert_eq "$(cat "$BPF_PIN_DIR/prog")" "new" || return 1
        _assert_no_transaction_residue || return 1
    done

    # A failed opt-in load already carries the verbose log: no second load.
    bpftool_load() {
        printf 'processed 1000001 insns (limit 1000000) max_states_per_insn 9 total_states 8 peak_states 7\n' >&2
        return 1
    }
    : > "$tmpdir/bpftool.calls"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    output=$(AUTO_XDP_VERIFIER_SUMMARY=1 transactional_reload_xdp 2>&1)
    status=$?
    assert_eq "$status" "1" "$output" || return 1
    assert_eq "$(wc -l < "$tmpdir/bpftool.calls" | tr -d ' ')" "1" || return 1
    assert_contains "$output" "verifier summary: static_insns=- processed_insns=1000001" || return 1
    assert_contains "$output" "BPF verifier rejected candidate program" || return 1
    assert_contains "$output" "processed 1000001 insns (limit 1000000)" || return 1
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    _assert_no_transaction_residue
)

test_transactional_xdp_load_failure_reports_verifier_log() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir output status
    _transactional_load_fixture
    bpftool_load() {
        if [[ "$1" != "-d" ]]; then
            printf 'libbpf: prog xdp_port_whitelist: BPF program load failed: Argument list too long\n' >&2
            return 1
        fi
        # The transaction is unwound before the diagnostic runs.
        [[ ! -e "${BPF_PIN_DIR}_next" ]] || printf 'candidate still present\n' >> "$tmpdir/order"
        touch "${BPF_PIN_DIR}_verifier/prog" "${BPF_PIN_DIR}_verifier/tcp_whitelist"
        printf '%s\n' \
            "libbpf: sec 'xdp': found program 'xdp_port_whitelist' at insn offset 0 (0 bytes), code size 11699 insns (93592 bytes)" \
            'BPF program is too large. Processed 1000001 insn' \
            'verification time 123 usec' \
            'stack depth 328+48' \
            'processed 1000001 insns (limit 1000000) max_states_per_insn 9 total_states 8 peak_states 7' >&2
        return 1
    }

    output=$(transactional_reload_xdp 2>&1)
    status=$?
    assert_eq "$status" "1" "$output" || return 1
    assert_eq "$(cat "$tmpdir/bpftool.calls")" \
        "prog load $XDP_OBJ_INSTALLED ${BPF_PIN_DIR}_next/prog type xdp pinmaps ${BPF_PIN_DIR}_next
-d prog load $XDP_OBJ_INSTALLED ${BPF_PIN_DIR}_verifier/prog type xdp pinmaps ${BPF_PIN_DIR}_verifier" || return 1
    [[ ! -e "$tmpdir/order" ]] || {
        printf 'the diagnostic reload ran before the candidate was discarded\n'
        return 1
    }
    assert_contains "$output" "BPF verifier rejected candidate program" || return 1
    # The failed load's own output, the verbose rerun and its summary all arrive.
    assert_contains "$output" "BPF program load failed: Argument list too long" || return 1
    assert_contains "$output" "bpftool -d diagnostic load exited 1; its log follows." || return 1
    assert_contains "$output" "BPF program is too large. Processed 1000001 insn" || return 1
    assert_contains "$output" "processed 1000001 insns (limit 1000000)" || return 1
    assert_contains "$output" \
        "verifier summary: static_insns=11699 processed_insns=1000001 max_states_per_insn=9 total_states=8 peak_states=7 verification_time_usec=123 stack_depth=328" || return 1
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    _assert_no_transaction_residue
)

test_transactional_xdp_load_failure_survives_successful_diagnostic() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir output status
    _transactional_load_fixture
    bpftool_load() {
        if [[ "$1" != "-d" ]]; then
            printf 'Error: failed to pin program xdp\n' >&2
            return 255
        fi
        touch "${BPF_PIN_DIR}_verifier/prog" "${BPF_PIN_DIR}_verifier/tcp_whitelist"
        printf '%s\n' \
            'processed 456 insns (limit 1000000) max_states_per_insn 2 total_states 3 peak_states 4' \
            "libbpf: pinned map '${BPF_PIN_DIR}_verifier/tcp_whitelist'" >&2
    }

    output=$(transactional_reload_xdp 2>&1)
    status=$?
    # A diagnostic that loads is evidence, not a candidate.
    assert_eq "$status" "1" "$output" || return 1
    assert_eq "$(wc -l < "$tmpdir/bpftool.calls" | tr -d ' ')" "2" || return 1
    assert_contains "$output" "diagnostic load with bpftool -d succeeded: the failure may be transient" || return 1
    assert_contains "$output" "Error: failed to pin program xdp" || return 1
    assert_contains "$output" "verifier summary: static_insns=- processed_insns=456" || return 1
    [[ "$output" != *"BPF verifier rejected candidate program"* ]] || {
        printf 'a load the verifier accepts must not be reported as rejected\n'
        return 1
    }
    # The log of a load that succeeded explains nothing about the failure.
    [[ "$output" != *"libbpf: pinned map"* && "$output" != *"diagnostic load exited"* ]] || {
        printf 'the successful diagnostic log was reported: %s\n' "$output"
        return 1
    }
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    _assert_no_transaction_residue
)

test_transactional_xdp_load_failure_keeps_figures_the_diagnostic_lacks() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir output status
    _transactional_load_fixture
    # The diagnostic can fail earlier than the load it explains (here: before
    # verification); what the first load reported must still be summarised.
    bpftool_load() {
        if [[ "$1" != "-d" ]]; then
            printf '%s\n' \
                'R1 offset is outside of the packet' \
                'processed 77 insns (limit 1000000) max_states_per_insn 1 total_states 5 peak_states 5' >&2
            return 255
        fi
        printf 'Error: failed to create map: Cannot allocate memory\n' >&2
        return 255
    }

    output=$(transactional_reload_xdp 2>&1)
    status=$?
    assert_eq "$status" "1" "$output" || return 1
    assert_eq "$(wc -l < "$tmpdir/bpftool.calls" | tr -d ' ')" "2" || return 1
    assert_contains "$output" \
        "verifier summary: static_insns=- processed_insns=77 max_states_per_insn=1 total_states=5 peak_states=5" || return 1
    assert_contains "$output" "BPF verifier rejected candidate program" || return 1
    assert_contains "$output" "R1 offset is outside of the packet" || return 1
    assert_contains "$output" "bpftool -d diagnostic load exited 255; its log follows." || return 1
    assert_contains "$output" "Error: failed to create map: Cannot allocate memory" || return 1
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    _assert_no_transaction_residue
)

test_transactional_xdp_load_failure_without_verbose_log() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir output status case_name
    _transactional_load_fixture
    bpftool_load() {
        printf 'libbpf: failed to load object\nprocessed 77 insns (limit 1000000) max_states_per_insn 1 total_states 1 peak_states 1\n' >&2
        return 1
    }
    mkdir() {
        if [[ "$case_name" == mkdir && "$*" == *_verifier ]]; then
            return 1
        fi
        command mkdir "$@"
    }
    mktemp() {
        printf 'x\n' >> "$tmpdir/mktemp.calls"
        if [[ "$case_name" == mktemp* \
                && "$(wc -l < "$tmpdir/mktemp.calls" | tr -d ' ')" == "${case_name#mktemp}" ]]; then
            return 1
        fi
        command mktemp "$TMPDIR/tmp.XXXXXX"
    }

    for case_name in mkdir mktemp2; do
        : > "$tmpdir/bpftool.calls"
        : > "$tmpdir/mktemp.calls"
        output=$(transactional_reload_xdp 2>&1)
        status=$?
        assert_eq "$status" "1" "$case_name: $output" || return 1
        assert_eq "$(wc -l < "$tmpdir/bpftool.calls" | tr -d ' ')" "1" "$case_name" || return 1
        assert_contains "$output" "the verbose verifier log is unavailable" || return 1
        assert_contains "$output" "BPF verifier rejected candidate program" || return 1
        assert_contains "$output" "libbpf: failed to load object" || return 1
        assert_contains "$output" "verifier summary: static_insns=- processed_insns=77" || return 1
        assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
        _assert_no_transaction_residue || return 1
    done

    # Without a file for the load's own output nothing is loaded at all.
    case_name=mktemp1
    : > "$tmpdir/bpftool.calls"
    : > "$tmpdir/mktemp.calls"
    output=$(transactional_reload_xdp 2>&1)
    status=$?
    assert_eq "$status" "1" "$output" || return 1
    assert_eq "$(cat "$tmpdir/bpftool.calls")" "" || return 1
    assert_contains "$output" "Cannot create a temporary file for the bpftool log" || return 1
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    _assert_no_transaction_residue
)

test_transactional_xdp_load_failure_bounds_reported_log() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir status lines limit
    _transactional_load_fixture
    bpftool_load() {
        if [[ "$1" != "-d" ]]; then
            awk 'BEGIN { for (i = 1; i <= 3000; i++) print "plain line " i; print "plain failure" }' >&2
            return 1
        fi
        # A failed load is never stored in full, not even temporarily.
        cat "$TMPDIR"/* | wc -l | tr -d ' ' > "$tmpdir/stored-lines"
        awk 'BEGIN {
            print "libbpf: sec \047xdp\047: found program \047xdp_port_whitelist\047 at insn offset 0 (0 bytes), code size 11699 insns (93592 bytes)"
            for (i = 1; i <= 60000; i++) print i ": (bf) r1 = r10 ; R1_w=fp0 R10=fp0"
            long = "wide"
            while (length(long) < 9000) long = long long
            print long
            print "invalid access to packet"
            print "processed 1000001 insns (limit 1000000) max_states_per_insn 9 total_states 8 peak_states 7"
        }' >&2
        return 1
    }

    for limit in default 25 invalid; do
        unset AUTO_XDP_VERIFIER_LOG_LINES
        [[ "$limit" == default ]] || export AUTO_XDP_VERIFIER_LOG_LINES="$limit"
        transactional_reload_xdp > "$tmpdir/report" 2>&1
        status=$?
        assert_eq "$status" "1" "$limit" || return 1
        if [[ "$limit" == 25 ]]; then
            assert_eq "$(cat "$tmpdir/stored-lines")" "26" "stored lines" || return 1
        else
            assert_eq "$(cat "$tmpdir/stored-lines")" "201" "stored lines" || return 1
        fi
        lines=$(wc -l < "$tmpdir/report" | tr -d ' ')
        # Two bounded logs (200 lines each by default) plus the framing lines.
        if [[ "$limit" == 25 ]]; then
            [[ $lines -le 60 ]] || { printf 'limit 25 reported %s lines\n' "$lines"; return 1; }
            assert_file_contains "$tmpdir/report" "[... 2976 earlier lines omitted (AUTO_XDP_VERIFIER_LOG_LINES=25) ...]" || return 1
        else
            [[ $lines -le 410 ]] || { printf '%s limit reported %s lines\n' "$limit" "$lines"; return 1; }
            assert_file_contains "$tmpdir/report" "[... 2801 earlier lines omitted (AUTO_XDP_VERIFIER_LOG_LINES=200) ...]" || return 1
            assert_file_contains "$tmpdir/report" "[... 59803 earlier lines omitted (AUTO_XDP_VERIFIER_LOG_LINES=200) ...]" || return 1
        fi
        [[ $(wc -c < "$tmpdir/report") -le 100000 ]] || {
            printf 'report is not bounded: %s bytes\n' "$(wc -c < "$tmpdir/report")"
            return 1
        }
        # The 16384-byte line arrives cut at 4096 bytes and marked as cut.
        LC_ALL=C awk '
            length($0) > 4099 { long++ }
            /^wide/ { wide++; if (length($0) != 4099 || $0 !~ /wide\.\.\.$/) uncut++ }
            END { exit !(long == 0 && wide == 1 && uncut == 0) }
        ' "$tmpdir/report" || {
            printf '%s limit: a reported line was not cut at 4096 bytes\n' "$limit"
            return 1
        }
        assert_file_contains "$tmpdir/report" "plain failure" || return 1
        assert_file_contains "$tmpdir/report" "invalid access to packet" || return 1
        # Summary inputs outside the tail survive, and are counted once.
        assert_file_contains "$tmpdir/report" "code size 11699 insns" || return 1
        assert_file_contains "$tmpdir/report" \
            "verifier summary: static_insns=11699 processed_insns=1000001" || return 1
        grep -q '^60000: ' "$tmpdir/report" && grep -q '^plain line 3000$' "$tmpdir/report" || {
            printf 'the end of a log is missing from the report\n'
            return 1
        }
        if grep -q '^1: (bf)' "$tmpdir/report" || grep -q '^plain line 1$' "$tmpdir/report"; then
            printf 'the start of a long log reached the report\n'
            return 1
        fi
        _assert_no_transaction_residue || return 1
    done
)

test_verifier_log_condenser_keeps_summary_inputs_once() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e

    local tmpdir output summary size
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    for size in 3 5000; do
        awk -v size="$size" 'BEGIN {
            print "libbpf: sec \047.text\047: found program \047helper\047 at insn offset 0 (0 bytes), code size 141 insns (1128 bytes)"
            print "libbpf: sec \047xdp\047: found program \047main\047 at insn offset 0 (0 bytes), code size 11699 insns (93592 bytes)"
            for (i = 1; i <= size; i++) print "insn " i
            print "verification time 1934123 usec"
            print "stack depth 328+48"
            print "processed 151867 insns (limit 1000000) max_states_per_insn 26 total_states 7451 peak_states 2925 mark_read 61"
            for (i = 1; i <= size; i++) print "libbpf: pinned map " i
        }' | _auto_xdp_condense_verifier_log > "$tmpdir/condensed"
        output=$(cat "$tmpdir/condensed")
        assert_eq "$(grep -c 'found program' "$tmpdir/condensed")" "2" "size $size" || return 1
        assert_eq "$(grep -c '^processed ' "$tmpdir/condensed")" "1" "size $size" || return 1
        summary=$(_auto_xdp_print_verifier_summary "$tmpdir/condensed" 2>&1)
        assert_eq "$summary" \
            "[auto_xdp] verifier summary: static_insns=11840 processed_insns=151867 max_states_per_insn=26 total_states=7451 peak_states=2925 verification_time_usec=1934123 stack_depth=328" \
            "size $size" || return 1
        assert_contains "$output" "libbpf: pinned map $size" || return 1
        if [[ $size -eq 3 ]]; then
            [[ "$output" != *"lines omitted"* ]] || return 1
        else
            assert_contains "$output" "[... 9800 earlier lines omitted (AUTO_XDP_VERIFIER_LOG_LINES=200) ...]" || return 1
            assert_eq "$(wc -l < "$tmpdir/condensed" | tr -d ' ')" "206" || return 1
        fi
    done
)

test_verifier_log_lines_accepts_only_a_bounded_count() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e

    local value output
    unset AUTO_XDP_VERIFIER_LOG_LINES
    assert_eq "$(_auto_xdp_verifier_log_lines)" "200" "unset" || return 1
    for value in 1 25 99999; do
        assert_eq "$(AUTO_XDP_VERIFIER_LOG_LINES="$value" _auto_xdp_verifier_log_lines)" \
            "$value" "accepted value" || return 1
    done
    # Zero would be a modulus of zero in the condenser; six digits an
    # unbounded report again.
    for value in "" 0 00 007 100000 -5 " 5" 5x; do
        assert_eq "$(AUTO_XDP_VERIFIER_LOG_LINES="$value" _auto_xdp_verifier_log_lines)" \
            "200" "rejected value '$value'" || return 1
    done
    output=$(printf 'first\nlast\n' | AUTO_XDP_VERIFIER_LOG_LINES=0 _auto_xdp_condense_verifier_log 2>&1)
    assert_eq "$output" $'first\nlast' "condenser with a zero limit" || return 1
    output=$(printf 'first\nsecond\nlast\n' | AUTO_XDP_VERIFIER_LOG_LINES=1 _auto_xdp_condense_verifier_log 2>&1)
    assert_eq "$output" \
        $'[... 2 earlier lines omitted (AUTO_XDP_VERIFIER_LOG_LINES=1) ...]\nlast' \
        "condenser with the smallest limit"
)

# The diagnostic bpftool of a launcher that was killed can pin into the
# diagnostic directory after the reload's own cleanup of it has run.
test_xdp_load_failure_diagnostic_replaces_leftover_pins() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e

    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    unset AUTO_XDP_VERIFIER_SUMMARY AUTO_XDP_VERIFIER_LOG_LINES
    printf 'libbpf: failed to load object\n' > "$tmpdir/load.log"
    mkdir -p "$tmpdir/bpf_verifier"
    touch "$tmpdir/xdp.o" "$tmpdir/bpf_verifier/prog" "$tmpdir/bpf_verifier/tcp_whitelist"
    bpftool() {
        printf '%s\n' "$*" >> "$tmpdir/bpftool.calls"
        # bpftool refuses to pin over an existing path.
        if [[ -e "$5" ]]; then
            printf 'Error: leftover pin in the way\n' >&2
            return 255
        fi
        touch "$5"
        printf 'R1 invalid mem access\nprocessed 5 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0\n' >&2
        return 1
    }

    output=$(_auto_xdp_report_xdp_load_failure "$tmpdir/load.log" "$tmpdir/xdp.o" 0 \
        "$tmpdir/bpf_verifier" 2>&1)
    assert_eq "$(cat "$tmpdir/bpftool.calls")" \
        "-d prog load $tmpdir/xdp.o $tmpdir/bpf_verifier/prog type xdp pinmaps $tmpdir/bpf_verifier" || return 1
    assert_contains "$output" "bpftool -d diagnostic load exited 1; its log follows." || return 1
    assert_contains "$output" "R1 invalid mem access" || return 1
    if [[ "$output" == *"leftover pin in the way"* || "$output" == *"is unavailable"* ]]; then
        printf 'leftover diagnostic pins were not replaced: %s\n' "$output"
        return 1
    fi
    [[ ! -e "$tmpdir/bpf_verifier" ]] || {
        printf 'diagnostic pins left behind\n'
        return 1
    }
)

test_transactional_xdp_load_failure_reports_missing_bpftool() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir output status
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=("eth0")
    export test_kernel_release="$(uname -r)"
    mkdir -p "$BPF_PIN_DIR"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    touch "$XDP_OBJ_INSTALLED"

    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    uname() { printf '%s\n' "$test_kernel_release"; }
    bpftool() {
        printf '%s\n' "$*" >> "$tmpdir/bpftool.calls"
        printf 'WARNING: bpftool not found for kernel %s\n' "$test_kernel_release" >&2
        return 1
    }

    output=$(transactional_reload_xdp 2>&1)
    status=$?
    assert_eq "$status" "1" || return 1
    # A wrapper that cannot run bpftool is not asked again with -d.
    assert_eq "$(cat "$tmpdir/bpftool.calls")" \
        "prog load $XDP_OBJ_INSTALLED ${BPF_PIN_DIR}_next/prog type xdp pinmaps ${BPF_PIN_DIR}_next" || return 1
    assert_contains "$output" "WARNING: bpftool not found for kernel ${test_kernel_release}" || return 1
    assert_contains "$output" "Unable to invoke bpftool for running kernel ${test_kernel_release}" || return 1
    assert_contains "$output" "host tooling issue, not a BPF verifier rejection" || return 1
    assert_contains "$output" "linux-tools-${test_kernel_release}" || return 1
    [[ "$output" != *"BPF verifier rejected candidate program"* ]] || {
        printf 'missing bpftool must not be reported as a verifier rejection\n'
        return 1
    }
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" && ! -e "${BPF_PIN_DIR}_verifier" ]]
)

test_bpftool_resolver_prefers_exact_kernel_then_usable_fallback() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir kernel_release exact_path fallback_path
    tmpdir=$(mktemp -d)
    kernel_release=$(uname -r)
    exact_path="$tmpdir/linux-tools/$kernel_release/bpftool"
    fallback_path="$tmpdir/linux-tools/fallback/bpftool"
    mkdir -p "$(dirname "$exact_path")" "$(dirname "$fallback_path")" "$tmpdir/bin"
    printf '#!/bin/sh\nexit 1\n' >"$tmpdir/bin/bpftool"
    printf '#!/bin/sh\nexit 0\n' >"$exact_path"
    printf '#!/bin/sh\nexit 0\n' >"$fallback_path"
    chmod +x "$tmpdir/bin/bpftool" "$exact_path" "$fallback_path"

    PATH="$tmpdir/bin:$BASE_PATH"
    AUTO_XDP_LINUX_TOOLS_DIR="$tmpdir/linux-tools"
    unset BPFTOOL_BIN
    _auto_xdp_resolve_bpftool || return 1
    assert_eq "$BPFTOOL_BIN" "$exact_path" || return 1

    printf '#!/bin/sh\nexit 1\n' >"$exact_path"
    chmod +x "$exact_path"
    PATH="$tmpdir/bin:$BASE_PATH"
    unset BPFTOOL_BIN
    _auto_xdp_resolve_bpftool || return 1
    assert_eq "$BPFTOOL_BIN" "$fallback_path"
)

test_extract_verifier_metrics_normalizes_bpftool_summary() (
    local output expected stack_summary
    expected=$'integration_setup\t13481\t282798\t27\t11892\t4610\t1519394\t288'
    for stack_summary in '288' '288+48' '288+48 max 352' '288+48+0 max 352'; do
        output=$(
            bash "$REPO_ROOT/tests/bash/extract_verifier_metrics.sh" "integration setup" <<EOF_METRICS
libbpf: sec 'xdp': found program 'xdp_port_whitelist' at insn offset 0 (0 bytes), code size 13481 insns (107848 bytes)
verification time 1519394 usec
stack depth $stack_summary
processed 282798 insns (limit 1000000) max_states_per_insn 27 total_states 11892 peak_states 4610 mark_read 0
EOF_METRICS
        ) || return 1
        assert_eq "$output" "$expected" "$stack_summary" || return 1
    done
)

test_verifier_summary_prints_processed_and_stack() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e

    local tmpdir output
    tmpdir=$(mktemp -d)
    printf '%s\n' \
        'verification time 123 usec' \
        'stack depth 288+0' \
        'processed 456 insns (limit 1000000) max_states_per_insn 2 total_states 3 peak_states 4' \
        >"$tmpdir/verifier.log"

    output=$(_auto_xdp_print_verifier_summary "$tmpdir/verifier.log" 2>&1)
    assert_contains "$output" 'processed_insns=456' || return 1
    assert_contains "$output" 'stack_depth=288' || return 1

    # A later log overrides what it reports and keeps the rest of an earlier one.
    printf '%s\n' \
        "libbpf: sec 'xdp': found program 'old' at insn offset 0 (0 bytes), code size 7 insns (56 bytes)" \
        >>"$tmpdir/verifier.log"
    printf '%s\n' \
        "libbpf: sec '.text': found program 'helper' at insn offset 0 (0 bytes), code size 141 insns (1128 bytes)" \
        "libbpf: sec 'xdp': found program 'main' at insn offset 0 (0 bytes), code size 11699 insns (93592 bytes)" \
        'processed 789 insns (limit 1000000) max_states_per_insn 5 total_states 6 peak_states 7' \
        >"$tmpdir/later.log"
    output=$(_auto_xdp_print_verifier_summary "$tmpdir/verifier.log" "$tmpdir/later.log" 2>&1)
    assert_eq "$output" \
        "[auto_xdp] verifier summary: static_insns=11840 processed_insns=789 max_states_per_insn=5 total_states=6 peak_states=7 verification_time_usec=123 stack_depth=288"
)

test_transactional_handler_failure_keeps_current_generation() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=("eth0")
    mkdir -p "$BPF_PIN_DIR"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    touch "$XDP_OBJ_INSTALLED"

    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    bpftool() { printf 'new\n' > "${BPF_PIN_DIR}/prog"; return 0; }
    xdp_maps_ready() { return 0; }
    preseed_xdp_candidate_policy() { return 0; }
    preseed_xdp_candidate_handlers() { return 1; }
    _auto_xdp_attach_candidate() {
        printf 'unexpected XDP attach\n' >> "$tmpdir/ops.log"
        return 0
    }

    transactional_reload_xdp >/dev/null 2>&1
    local status=$?
    assert_eq "$status" "1" || return 1
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" ]] || return 1
    [[ ! -e "$tmpdir/ops.log" ]]
)

test_transactional_preseed_receives_syncookie_expectation() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir expectation
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=("eth0")
    mkdir -p "$BPF_PIN_DIR"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    touch "$XDP_OBJ_INSTALLED"

    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    bpftool() { printf 'new\n' > "${BPF_PIN_DIR}/prog"; return 0; }
    xdp_maps_ready() { return 0; }
    # Stop after the pre-seed so each round leaves the live generation intact.
    preseed_xdp_candidate_policy() { printf '%s\n' "${2:-unset}" > "$tmpdir/preseed.arg"; return 1; }
    for expectation in 0 1; do
        if [[ $expectation == 1 ]]; then
            syncookie_program_expected() { return 0; }
        else
            syncookie_program_expected() { return 1; }
        fi
        transactional_reload_xdp >/dev/null 2>&1
        assert_eq "$(cat "$tmpdir/preseed.arg")" "$expectation" || return 1
        assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    done
)

test_syncookie_program_expected_mirrors_load_gate() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir enabled=1 level=2 ready=1
    tmpdir=$(mktemp -d)
    SYNCOOKIE_OBJ_PATH="$tmpdir/xdp_syncookie.o"
    TC_SYNCOOKIE_OBJ_PATH="$tmpdir/tc_syncookie.o"
    _auto_xdp_syncookie_config_flags() { printf '%s\n0\n' "$enabled"; }
    _auto_xdp_syncookie_capability() { printf '%s\nprobe reason\n%s\n' "$level" "$ready"; }

    if syncookie_program_expected; then
        printf 'missing optional objects were accepted\n'
        return 1
    fi
    touch "$SYNCOOKIE_OBJ_PATH" "$TC_SYNCOOKIE_OBJ_PATH"
    syncookie_program_expected || { printf 'ready Level 2 handoff was rejected\n'; return 1; }
    enabled=0
    if syncookie_program_expected; then printf 'disabled config was accepted\n'; return 1; fi
    enabled=1 level=1
    if syncookie_program_expected; then printf 'Level 1 capability was accepted\n'; return 1; fi
    level=2 ready=0
    if syncookie_program_expected; then printf 'unready handoff environment was accepted\n'; return 1; fi
    return 0
)

test_candidate_preseed_passes_syncookie_expectation_to_backend() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir argument expected
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/python/auto_xdp/backends" "$tmpdir/candidate"
    touch "$tmpdir/config.toml" \
        "$tmpdir/python/auto_xdp/__init__.py" \
        "$tmpdir/python/auto_xdp/backends/__init__.py"
    cat > "$tmpdir/python/auto_xdp/config.py" <<'PY'
BPF_PIN_DIR = "/sys/fs/bpf/xdp_fw"
ABUSEIPDB_ENABLED = False

def apply_toml_config(_config):
    return None

def load_toml_config(_path):
    return {}

def _set_bpf_pin_dir(_path):
    return None
PY
    cat > "$tmpdir/python/auto_xdp/backends/xdp.py" <<'PY'
class XdpBackend:
    syncookie_program_expected = False
    last_apply_result = None

    def __init__(self):
        self.last_apply_failures = 0

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None
PY
    cat > "$tmpdir/python/auto_xdp/syncer.py" <<PY
def sync_once(backend, dry_run):
    assert backend.module_maintenance
    with open("$tmpdir/expected", "w") as handle:
        handle.write(repr(backend.syncookie_program_expected))
PY

    PYTHON_LIB_DIR="$tmpdir/python"
    PYTHON3_BIN="/usr/bin/python3"
    TOML_CONFIG="$tmpdir/config.toml"
    cd "$tmpdir" || return 1
    for argument in 1 0 omitted; do
        rm -f "$tmpdir/expected"
        if [[ $argument == omitted ]]; then
            preseed_xdp_candidate_policy "$tmpdir/candidate" || return 1
        else
            preseed_xdp_candidate_policy "$tmpdir/candidate" "$argument" || return 1
        fi
        expected=False
        [[ $argument == 1 ]] && expected=True
        assert_eq "$(cat "$tmpdir/expected")" "$expected" || return 1
    done
    cat >> "$tmpdir/python/auto_xdp/syncer.py" <<'PY'
    from types import SimpleNamespace
    backend.last_apply_result = SimpleNamespace(unconfirmed={"sync_run_cfg": "readback failed"})
PY
    local output
    if output=$(preseed_xdp_candidate_policy "$tmpdir/candidate" 1 2>&1); then
        printf 'accepted candidate with unconfirmed cookie runtime settings\n'
        return 1
    fi
    assert_contains "$output" "candidate SYN-cookie runtime configuration could not be confirmed"
)

test_syncookie_load_failure_closes_preseeded_endpoints() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    mkdir -p "$BPF_PIN_DIR"
    preseed_xdp_candidate_policy() { printf '%s %s\n' "$1" "${2:-unset}" >> "$tmpdir/preseed.log"; }

    _auto_xdp_syncookie_module() { [[ "$1" == verify && -e "$BPF_PIN_DIR/active-cookie" ]]; }

    # The reload admitted cookie endpoints, then the load fails (strict).
    _auto_xdp_load_syncookie_program() { return 1; }
    AUTO_XDP_SYNCOOKIE_PRESEEDED=1
    load_syncookie_program >/dev/null 2>&1
    assert_eq "$?" "1" || return 1
    assert_eq "$(cat "$tmpdir/preseed.log")" "$BPF_PIN_DIR 0" || return 1
    assert_eq "$AUTO_XDP_SYNCOOKIE_PRESEEDED" "0" || return 1

    # A non-strict fallback returns 0 without installing the program.
    : > "$tmpdir/preseed.log"
    _auto_xdp_load_syncookie_program() { return 0; }
    AUTO_XDP_SYNCOOKIE_PRESEEDED=1
    load_syncookie_program >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$tmpdir/preseed.log")" "$BPF_PIN_DIR 0" || return 1

    # Installed program, or no pre-seeded expectation: nothing to close.
    : > "$tmpdir/preseed.log"
    _auto_xdp_load_syncookie_program() { touch "$BPF_PIN_DIR/active-cookie"; return 0; }
    AUTO_XDP_SYNCOOKIE_PRESEEDED=1
    load_syncookie_program >/dev/null 2>&1 || return 1
    rm -f "$BPF_PIN_DIR/active-cookie"
    AUTO_XDP_SYNCOOKIE_PRESEEDED=0
    load_syncookie_program >/dev/null 2>&1 || return 1
    [[ ! -s "$tmpdir/preseed.log" ]]
)

test_syncookie_installer_helpers_use_the_release_without_exported_pythonpath() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    local tmpdir result
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    PYTHON_LIB_DIR="$tmpdir/test release/python"
    SYNCOOKIE_SYSCTL_STATE="$tmpdir/state"
    mkdir -p "$PYTHON_LIB_DIR/auto_xdp/bpf" "$tmpdir/work/auto_xdp"
    touch "$PYTHON_LIB_DIR/auto_xdp/__init__.py" "$PYTHON_LIB_DIR/auto_xdp/bpf/__init__.py"
    printf 'raise AssertionError("imported checkout")\n' > "$tmpdir/work/auto_xdp/__init__.py"
    cat > "$PYTHON_LIB_DIR/auto_xdp/bpf/syncookie.py" <<'PY'
from pathlib import Path
from types import SimpleNamespace

def probe_syncookie_capability():
    return SimpleNamespace(level=2, reason="from release", handoff_environment_ready=True)

def acquire_sysctl(path):
    Path(path).write_text("acquired")

def release_sysctl(path):
    Path(path).write_text("released")
    return True
PY
    cd "$tmpdir/work" || return 1
    unset PYTHONPATH
    result=$(_auto_xdp_syncookie_capability) || return 1
    assert_eq "$result" $'2\nfrom release\n1' || return 1
    syncookie_sysctl_acquire || return 1
    assert_eq "$(cat "$SYNCOOKIE_SYSCTL_STATE")" acquired || return 1
    syncookie_sysctl_release || return 1
    assert_eq "$(cat "$SYNCOOKIE_SYSCTL_STATE")" released || return 1
    [[ -z ${PYTHONPATH+x} ]]
)

test_syncookie_load_reuses_the_preseed_capability_probe() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    SYNCOOKIE_OBJ_PATH="$tmpdir/xdp_syncookie.o"
    TC_SYNCOOKIE_OBJ_PATH="$tmpdir/tc_syncookie.o"
    mkdir -p "$BPF_PIN_DIR"
    touch "$SYNCOOKIE_OBJ_PATH" "$TC_SYNCOOKIE_OBJ_PATH"
    _auto_xdp_syncookie_config_flags() { printf '1\n0\n'; }
    _auto_xdp_syncookie_capability() {
        printf 'probe\n' >> "$tmpdir/probes.log"
        printf '2\nready\n1\n'
    }
    _auto_xdp_syncookie_module() {
        printf '%s\n' "$@" > "$tmpdir/module-arguments"
        printf 'module\n' >> "$tmpdir/probes.log"
    }

    syncookie_program_expected || { printf 'ready Level 2 handoff was rejected\n'; return 1; }
    _auto_xdp_load_syncookie_program >/dev/null 2>&1
    # One probe for the expectation; the module receives the same decision.
    assert_contains "$(cat "$tmpdir/module-arguments")" "--capability" || return 1
    assert_contains "$(cat "$tmpdir/module-arguments")" "ready" || return 1
    assert_eq "$(tr '\n' ' ' < "$tmpdir/probes.log")" "probe module " || return 1
    assert_eq "${AUTO_XDP_SYNCOOKIE_CAPABILITY:-}" ""
)

test_candidate_preseed_rejects_map_update_failures() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/python/auto_xdp/backends" "$tmpdir/candidate"
    touch "$tmpdir/config.toml" \
        "$tmpdir/python/auto_xdp/__init__.py" \
        "$tmpdir/python/auto_xdp/backends/__init__.py"

    cat > "$tmpdir/python/auto_xdp/config.py" <<'PY'
BPF_PIN_DIR = "/sys/fs/bpf/xdp_fw"
ABUSEIPDB_ENABLED = False

def apply_toml_config(_config):
    return None

def load_toml_config(_path):
    return {}

def _set_bpf_pin_dir(_path):
    return None
PY
    cat > "$tmpdir/python/auto_xdp/backends/xdp.py" <<'PY'
class XdpBackend:
    def __init__(self):
        self.last_apply_failures = 0

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None
PY
    cat > "$tmpdir/python/auto_xdp/syncer.py" <<'PY'
def sync_once(backend, dry_run):
    assert dry_run is False
    backend.last_apply_failures = 1
PY

    PYTHON_LIB_DIR="$tmpdir/python"
    PYTHON3_BIN="/usr/bin/python3"
    TOML_CONFIG="$tmpdir/config.toml"
    cd "$tmpdir" || return 1
    local output
    output=$(preseed_xdp_candidate_policy "$tmpdir/candidate" 2>&1)
    local status=$?
    [[ $status -ne 0 ]] || {
        printf 'candidate pre-seed accepted a failed map update\n'
        return 1
    }
    assert_contains "$output" "candidate policy pre-seed had 1 BPF map update failure(s)"
)

test_transactional_xdp_attach_failure_restores_switched_interfaces() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=("eth0" "eth1")
    mkdir -p "$BPF_PIN_DIR"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    touch "$XDP_OBJ_INSTALLED"

    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    bpftool() { printf 'new\n' > "${BPF_PIN_DIR}/prog"; return 0; }
    xdp_maps_ready() { return 0; }
    preseed_xdp_candidate_policy() { return 0; }
    preseed_xdp_candidate_handlers() { return 0; }
    _auto_xdp_attach_candidate() {
        printf 'candidate %s %s\n' "$1" "$2" >> "$tmpdir/ops.log"
        [[ "$1" == "eth0" ]] || return 1
        AUTO_XDP_LAST_ATTACH_MODE="native"
        return 0
    }
    _auto_xdp_verify_iface_program() { return 0; }
    _auto_xdp_detach_mode() {
        printf 'detach %s %s\n' "$1" "$2" >> "$tmpdir/ops.log"
    }
    _auto_xdp_attach_mode() {
        printf 'restore %s %s %s\n' "$1" "$2" "$3" >> "$tmpdir/ops.log"
        return 0
    }

    transactional_reload_xdp >/dev/null 2>&1
    local status=$?
    assert_eq "$status" "1" || return 1
    assert_eq "$AUTO_XDP_SWITCH_ROLLED_BACK" "1" || return 1
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    assert_file_contains "$tmpdir/ops.log" \
        "restore eth0 ${BPF_PIN_DIR}/prog native" || return 1
    if grep -q "detach eth0 native" "$tmpdir/ops.log"; then
        printf 'same-mode rollback detached XDP before restoring the previous program\n'
        return 1
    fi
    if grep -q "unexpected tc switch" "$tmpdir/ops.log"; then
        printf 'tc switch ran after XDP attach failure\n'
        return 1
    fi
)

test_transactional_xdp_verification_failure_restores_current_interface() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=("eth0")
    mkdir -p "$BPF_PIN_DIR"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    touch "$XDP_OBJ_INSTALLED"

    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    bpftool() { printf 'new\n' > "${BPF_PIN_DIR}/prog"; return 0; }
    xdp_maps_ready() { return 0; }
    preseed_xdp_candidate_policy() { return 0; }
    preseed_xdp_candidate_handlers() { return 0; }
    _auto_xdp_attach_candidate() {
        printf 'candidate %s %s\n' "$1" "$2" >> "$tmpdir/ops.log"
        AUTO_XDP_LAST_ATTACH_MODE="native"
        return 0
    }
    _auto_xdp_verify_iface_program() {
        printf 'verify %s %s\n' "$1" "$2" >> "$tmpdir/ops.log"
        [[ "$2" == "$BPF_PIN_DIR/prog" ]]
    }
    _auto_xdp_attach_mode() {
        printf 'restore %s %s %s\n' "$1" "$2" "$3" >> "$tmpdir/ops.log"
        return 0
    }

    transactional_reload_xdp >/dev/null 2>&1
    local status=$?
    assert_eq "$status" "1" || return 1
    assert_eq "$AUTO_XDP_SWITCH_ROLLED_BACK" "1" || return 1
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    assert_file_contains "$tmpdir/ops.log" "verify eth0 ${BPF_PIN_DIR}_next/prog" || return 1
    assert_file_contains "$tmpdir/ops.log" "restore eth0 ${BPF_PIN_DIR}/prog native" || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" ]] || return 1
    if grep -q "unexpected tc switch" "$tmpdir/ops.log"; then
        printf 'tc switch ran after XDP verification failure\n'
        return 1
    fi
)

test_transactional_xdp_success_commits_candidate_generation() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=("eth0")
    mkdir -p "$BPF_PIN_DIR"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    touch "$XDP_OBJ_INSTALLED"

    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    bpftool() { printf 'new\n' > "${BPF_PIN_DIR}/prog"; return 0; }
    xdp_maps_ready() { return 0; }
    preseed_xdp_candidate_policy() { return 0; }
    preseed_xdp_candidate_handlers() { return 0; }
    _auto_xdp_attach_candidate() { AUTO_XDP_LAST_ATTACH_MODE="native"; return 0; }
    _auto_xdp_verify_iface_program() { return 0; }
    _auto_xdp_record_xdp_state() { return 0; }

    transactional_reload_xdp >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "new" || return 1
    assert_eq "$AUTO_XDP_SWITCH_MODE" "native" || return 1
    [[ ! -e "${BPF_PIN_DIR}_rollback" ]] || {
        printf 'rollback generation remained after successful commit\n'
        return 1
    }
)

test_interrupted_xdp_reload_resumes_candidate_generation() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    IFACES=("eth0" "eth1")
    mkdir -p "$BPF_PIN_DIR" "${BPF_PIN_DIR}_next"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    printf 'new\n' > "${BPF_PIN_DIR}_next/prog"

    preseed_xdp_candidate_handlers() { return 0; }
    _auto_xdp_attach_candidate() {
        printf 'candidate %s %s\n' "$1" "$2" >> "$tmpdir/ops.log"
        AUTO_XDP_LAST_ATTACH_MODE="native"
        return 0
    }
    _auto_xdp_verify_iface_program() { return 0; }
    _auto_xdp_record_xdp_state() { return 0; }

    _auto_xdp_finish_interrupted_reload >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "new" || return 1
    assert_eq "$AUTO_XDP_RECOVERY_HANDLED" "1" || return 1
    assert_file_contains "$tmpdir/ops.log" "candidate eth0 ${BPF_PIN_DIR}_next/prog" || return 1
    assert_file_contains "$tmpdir/ops.log" "candidate eth1 ${BPF_PIN_DIR}_next/prog" || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" && ! -e "${BPF_PIN_DIR}_rollback" ]]
)

test_failed_interrupted_reload_restores_stable_then_builds_fresh_candidate() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    TEST_ACTUAL_XDP_ID=202
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=("eth0")
    mkdir -p "$BPF_PIN_DIR" "${BPF_PIN_DIR}_next"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    printf 'stale\n' > "${BPF_PIN_DIR}_next/prog"
    touch "$XDP_OBJ_INSTALLED"

    _auto_xdp_finish_interrupted_reload() { return 1; }
    _auto_xdp_pinned_prog_id() {
        case "$1" in
            "$BPF_PIN_DIR/prog") printf '101\n' ;;
            "${BPF_PIN_DIR}_next/prog")
                if [[ "$(cat "$1")" == "stale" ]]; then
                    printf '202\n'
                else
                    printf '303\n'
                fi
                ;;
            *) return 1 ;;
        esac
    }
    _auto_xdp_iface_xdp_mode() { printf 'native\n'; }
    _auto_xdp_iface_prog_id() { printf '%s\n' "$TEST_ACTUAL_XDP_ID"; }
    _auto_xdp_attach_mode() {
        printf 'restore %s %s %s\n' "$1" "$2" "$3" >> "$tmpdir/ops.log"
        TEST_ACTUAL_XDP_ID=101
        return 0
    }
    _auto_xdp_verify_iface_program() {
        local expected
        expected=$(_auto_xdp_pinned_prog_id "$2") || return 1
        [[ "$TEST_ACTUAL_XDP_ID" == "$expected" ]]
    }
    bpftool() {
        printf 'fresh\n' > "$BPF_PIN_DIR/prog"
        return 0
    }
    xdp_maps_ready() { return 0; }
    preseed_xdp_candidate_policy() { return 0; }
    preseed_xdp_candidate_handlers() { return 0; }
    _auto_xdp_attach_candidate() {
        printf 'candidate %s %s\n' "$1" "$2" >> "$tmpdir/ops.log"
        TEST_ACTUAL_XDP_ID=303
        AUTO_XDP_LAST_ATTACH_MODE="native"
        return 0
    }
    _auto_xdp_record_xdp_state() { return 0; }

    if ! transactional_reload_xdp >"$tmpdir/transaction.log" 2>&1; then
        cat "$tmpdir/transaction.log"
        return 1
    fi
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "fresh" || return 1
    assert_file_contains "$tmpdir/ops.log" \
        "restore eth0 ${BPF_PIN_DIR}/prog native" || return 1
    assert_file_contains "$tmpdir/ops.log" \
        "candidate eth0 ${BPF_PIN_DIR}_next/prog" || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" && ! -e "${BPF_PIN_DIR}_rollback" ]]
)

test_orphan_candidate_without_committed_generation_is_discarded() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir output status
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=("eth0")
    touch "$XDP_OBJ_INSTALLED"
    # A start was killed during candidate pre-seed: only xdp_fw_next exists.
    mkdir -p "${BPF_PIN_DIR}_next/modules"
    printf 'stale\n' > "${BPF_PIN_DIR}_next/prog"

    _auto_xdp_pinned_prog_id() { [[ "$(cat "$1")" == stale ]] && printf '202\n' || printf '303\n'; }
    ip() { printf '%s\n' '[{"ifname":"lo"}]'; }
    _auto_xdp_iface_xdp_mode() { printf 'none'; }
    # The stale candidate cannot be resumed (its handler pre-seed fails).
    _auto_xdp_finish_interrupted_reload() { return 1; }

    output=$(_auto_xdp_restore_interrupted_reload 2>&1)
    status=$?
    assert_eq "$status" "0" || return 1
    assert_contains "$output" "Discarded an interrupted XDP candidate" || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" ]] || return 1

    # The whole start: recovery, then a fresh candidate becomes the generation.
    mkdir -p "${BPF_PIN_DIR}_next"
    printf 'stale\n' > "${BPF_PIN_DIR}_next/prog"
    bpftool() { printf 'fresh\n' > "$BPF_PIN_DIR/prog"; }
    xdp_maps_ready() { return 0; }
    preseed_xdp_candidate_policy() { return 0; }
    preseed_xdp_candidate_handlers() { return 0; }
    _auto_xdp_attach_candidate() { AUTO_XDP_LAST_ATTACH_MODE="native"; }
    _auto_xdp_verify_iface_program() { return 0; }
    _auto_xdp_record_xdp_state() { return 0; }
    if ! transactional_reload_xdp >"$tmpdir/transaction.log" 2>&1; then
        cat "$tmpdir/transaction.log"
        return 1
    fi
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "fresh" || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" && ! -e "${BPF_PIN_DIR}_rollback" ]]
)

test_orphan_candidate_is_retained_while_its_program_is_attached() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir output status attached_id
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BPF_PIN_DIR="$tmpdir/bpf"
    IFACES=("eth0" "eth1")
    mkdir -p "${BPF_PIN_DIR}_next"
    touch "${BPF_PIN_DIR}_next/prog"
    _auto_xdp_pinned_prog_id() { printf '202\n'; }
    _auto_xdp_iface_xdp_mode() { [[ "$1" == eth1 ]] && printf 'native' || printf 'none'; }
    _auto_xdp_iface_prog_id() { printf '%s\n' "$attached_id"; }

    # The first start attached the candidate to eth1 before it was killed.
    # Deleting its pins would leave that program unmanageable.
    attached_id=202
    output=$(_auto_xdp_restore_interrupted_reload 2>&1)
    status=$?
    assert_eq "$status" "1" || return 1
    assert_contains "$output" "is attached to eth1" || return 1
    [[ -e "${BPF_PIN_DIR}_next/prog" ]] || return 1

    # Another program on the interface does not keep the orphan alive; the
    # following reload applies its own rule to that program.
    attached_id=999
    ip() { printf '%s\n' '[{"ifname":"old0","xdp":{"prog":{"id":202}}}]'; }
    if _auto_xdp_restore_interrupted_reload >/dev/null 2>&1; then return 1; fi
    [[ -e "${BPF_PIN_DIR}_next/prog" ]] || return 1
    ip() { return 1; }
    if _auto_xdp_restore_interrupted_reload >/dev/null 2>&1; then return 1; fi
    ip() { printf '%s\n' '[{"ifname":"eth1","xdp":{"attached":"driver"}}]'; }
    if _auto_xdp_restore_interrupted_reload >/dev/null 2>&1; then return 1; fi
    ip() { printf '%s\n' '[{"ifname":"eth1","xdp":{"prog":{"id":999}}}]'; }
    _auto_xdp_restore_interrupted_reload >/dev/null 2>&1 || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" ]]
)

test_ambiguous_interrupted_reload_retains_all_generations() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir output status
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    mkdir -p "$BPF_PIN_DIR" "${BPF_PIN_DIR}_next" "${BPF_PIN_DIR}_rollback"
    touch "$BPF_PIN_DIR/prog" "${BPF_PIN_DIR}_next/prog" \
        "${BPF_PIN_DIR}_rollback/prog"

    output=$(_auto_xdp_restore_interrupted_reload 2>&1)
    status=$?
    assert_eq "$status" "1" || return 1
    assert_contains "$output" "refusing ambiguous recovery" || return 1
    [[ -e "$BPF_PIN_DIR/prog" && -e "${BPF_PIN_DIR}_next/prog" \
        && -e "${BPF_PIN_DIR}_rollback/prog" ]]
)

test_resolve_target_interfaces_uses_kernel_inventory() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    ALL_IFACES=0
    IFACE=""
    IFACES=()
    # Keep a real installed auto_xdp.env from feeding saved interfaces in.
    CONFIG_FILE="/nonexistent/auto_xdp.env"

    ip() {
        case "$*" in
            "-j -d link show")
                echo '[{"ifname":"eth9","link_type":"ether","flags":["UP"]}]'
                ;;
            "link show eth9")
                return 0
                ;;
            *)
                return 1
                ;;
        esac
    }

    resolve_target_interfaces >/dev/null || return 1
    assert_eq "$IFACE" "eth9" || return 1
    assert_eq "${IFACES[*]}" "eth9"
)

test_resolve_target_interfaces_reuses_installed_env_ifaces() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    CONFIG_FILE="$tmpdir/auto_xdp.env"
    printf 'IFACES="eth7 eth8"\nIFACE="eth7"\n' >"$CONFIG_FILE"

    ALL_IFACES=0
    IFACES=()
    IFACE=""

    ip() {
        case "$*" in
            "-j -d link show") echo '[{"ifname":"eth7","link_type":"ether","flags":["UP"]},{"ifname":"eth8","link_type":"ether","flags":["UP"]}]' ;;
            "link show eth7"|"link show eth8") return 0 ;;
            *) return 1 ;;
        esac
    }

    resolve_target_interfaces || return 1
    assert_eq "${IFACES[*]}" "eth7 eth8" || return 1
    assert_eq "$IFACE_SOURCE" "existing install"
)

test_resolve_target_interfaces_drops_missing_saved_ifaces() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    CONFIG_FILE="$tmpdir/auto_xdp.env"
    printf 'IFACES="eth7 gone0"\n' >"$CONFIG_FILE"

    ALL_IFACES=0
    IFACES=()
    IFACE=""

    ip() {
        case "$*" in
            "-j -d link show") echo '[{"ifname":"eth7","link_type":"ether","flags":["UP"]}]' ;;
            "link show eth7") return 0 ;;
            *) return 1 ;;
        esac
    }

    resolve_target_interfaces || return 1
    assert_eq "${IFACES[*]}" "eth7" || return 1
    assert_contains "$IFACE_SOURCE" "dropped missing: gone0"
)

test_resolve_target_interfaces_detects_when_saved_ifaces_all_gone() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    CONFIG_FILE="$tmpdir/auto_xdp.env"
    printf 'IFACES="gone0 gone1"\n' >"$CONFIG_FILE"

    ALL_IFACES=0
    IFACES=()
    IFACE=""

    ip() {
        case "$*" in
            "-j -d link show") echo '[{"ifname":"eth9","link_type":"ether","flags":["UP"]}]' ;;
            "link show eth9") return 0 ;;
            *) return 1 ;;
        esac
    }

    resolve_target_interfaces || return 1
    assert_eq "${IFACES[*]}" "eth9" || return 1
    assert_eq "$IFACE_SOURCE" "host auto-discovery"
)

test_interface_discovery_failure_cannot_fall_back_to_a_partial_route_list() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    ALL_IFACES=0
    IFACES=()
    CONFIG_FILE="/nonexistent/auto_xdp.env"
    ip() {
        case "$*" in
            "route show default") echo "default via 192.0.2.1 dev eth9" ;;
            *) return 1 ;;
        esac
    }
    local output status
    output=$(resolve_target_interfaces 2>&1)
    status=$?
    [[ $status -ne 0 ]] || return 1
    assert_contains "$output" "Interface discovery failed"
)

test_auto_selection_does_not_override_explicit_exclusions() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    ALL_IFACES=0
    IFACES=()
    CONFIG_FILE="/nonexistent/auto_xdp.env"
    INTERFACE_CONFIG_EXCLUDE=(eth9)
    ip() {
        case "$*" in
            "-j -d link show") echo '[{"ifname":"eth9","link_type":"ether","flags":["UP"]}]' ;;
            "route show default") echo "default via 192.0.2.1 dev eth9" ;;
            *) return 1 ;;
        esac
    }
    local output status
    output=$(resolve_target_interfaces 2>&1)
    status=$?
    [[ $status -ne 0 ]] || return 1
    assert_contains "$output" "No eligible active Ethernet interfaces"
)

# The [interfaces] table the installer writes (auto, nothing included or
# excluded) is no choice of the operator's: an upgrade keeps the interfaces the
# installation covers. Discovering again would add the host's Docker bridges,
# where the bogon filter drops the containers' own outgoing traffic. A table
# that excludes interfaces does choose, and discovery runs as before (which
# leaves container bridges out by itself).
test_installer_interfaces_table_keeps_the_installed_interfaces() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    CONFIG_DIR="$tmpdir"
    TOML_CONFIG="$tmpdir/config.toml"
    CONFIG_FILE="$tmpdir/auto_xdp.env"
    cp "$REPO_ROOT/config.toml" "$TOML_CONFIG"
    printf 'IFACES="eth0"\n' > "$CONFIG_FILE"
    ALL_IFACES=0
    _stage_machine_interface_state() { :; }
    ip() {
        case "$*" in
            "-j -d link show")
                printf '%s' '[{"ifname":"eth0","link_type":"ether","flags":["UP"]},' \
                    '{"ifname":"eth1","link_type":"ether","flags":["UP"]},' \
                    '{"ifname":"docker0","link_type":"ether","flags":["UP"],"linkinfo":{"info_kind":"bridge"}},' \
                    '{"ifname":"veth9a","link_type":"ether","flags":["UP"],"master":"docker0","linkinfo":{"info_kind":"veth"}},' \
                    '{"ifname":"br-5f1c","link_type":"ether","flags":["UP"],"linkinfo":{"info_kind":"bridge"}}]'
                ;;
            "link show eth0"|"link show eth1"|"link show docker0"|"link show br-5f1c") return 0 ;;
            *) return 1 ;;
        esac
    }

    IFACES=()
    load_effective_config || return 1
    assert_eq "$INTERFACE_POLICY_PRESENT" "1" "the installer's own table is read" || return 1
    resolve_target_interfaces || return 1
    assert_eq "${IFACES[*]}" "eth0" "an upgrade added the host's bridges" || return 1
    assert_eq "$IFACE_SOURCE" "existing install" || return 1
    # The plan shown before approval states the same interfaces.
    IFACES=()
    assert_eq "$(_preview_interfaces)" "eth0" || return 1

    sed 's/^exclude = \[\]/exclude = ["docker0"]/' "$REPO_ROOT/config.toml" > "$TOML_CONFIG"
    INTERFACE_POLICY_PRESENT=0 INTERFACE_CONFIG_INCLUDE=() INTERFACE_CONFIG_EXCLUDE=() IFACES=()
    load_effective_config || return 1
    assert_eq "${INTERFACE_CONFIG_EXCLUDE[*]}" "docker0" || return 1
    resolve_target_interfaces || return 1
    assert_eq "${IFACES[*]}" "eth0 eth1" "an exclusion discovers, without what it excludes" || return 1
    assert_eq "$IFACE_SOURCE" "host auto-discovery" || return 1
    IFACES=()
    assert_eq "$(_preview_interfaces)" "eth0 eth1"
)

# Discovery on a first installation leaves out bridges that nothing from
# outside the host can reach: Docker's docker0 and br-* hold only veth ports or
# none. What was left out, and why, is recorded in the machine state.
test_first_install_discovery_leaves_container_bridges_out() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    CONFIG_DIR="$tmpdir/etc"
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    MACHINE_STATE="$CONFIG_DIR/machine-state.json"
    ALL_IFACES=0
    trap 'rm -rf "$tmpdir" "${MACHINE_STATE_CANDIDATE:-}"' EXIT
    # Nothing of an installation exists, so nothing needs root to be read.
    as_root() { touch "$tmpdir/privilege-request"; return 1; }
    ip() {
        case "$*" in
            "-j -d link show")
                printf '%s' '[{"ifname":"eth0","link_type":"ether","flags":["UP"]},' \
                    '{"ifname":"docker0","link_type":"ether","flags":["UP"],"linkinfo":{"info_kind":"bridge"}},' \
                    '{"ifname":"veth9a","link_type":"ether","flags":["UP"],"master":"docker0","linkinfo":{"info_kind":"veth"}},' \
                    '{"ifname":"br-5f1c","link_type":"ether","flags":["UP"],"linkinfo":{"info_kind":"bridge"}}]'
                ;;
            "link show eth0") return 0 ;;
            *) return 1 ;;
        esac
    }

    IFACES=()
    load_effective_config || return 1
    resolve_target_interfaces || return 1
    assert_eq "${IFACES[*]}" "eth0" "container bridges were selected" || return 1
    assert_eq "$IFACE_SOURCE" "host auto-discovery" || return 1
    assert_eq "$("${PYTHON3_BIN:-python3}" -c 'import json, sys; print(" ".join(f"{k}={v}" for k, v in sorted(json.load(open(sys.argv[1]))["excluded"].items())))' "$MACHINE_STATE_CANDIDATE")" \
        "br-5f1c=bridge without an uplink port docker0=bridge without an uplink port veth9a=virtual veth"
)

test_install_toml_config_preserves_existing_local_config() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir ops_log
    tmpdir=$(mktemp -d)
    ops_log="$tmpdir/ops.log"
    CONFIG_DIR="$tmpdir/etc"
    mkdir -p "$CONFIG_DIR"
    printf 'user_setting = 1\n' >"$CONFIG_DIR/config.toml"

    as_root() {
        printf '%s\n' "$*" >>"$ops_log"
        if [[ "$1" != "chown" ]]; then
            "$@"
        fi
    }

    FORCE=1
    fetch_local_or_remote() { printf 'repo_default = 1\n' >"$3"; }

    install_toml_config >/dev/null || return 1
    assert_file_contains "$CONFIG_DIR/config.toml" "user_setting = 1" || return 1
    ! grep -q 'repo_default' "$CONFIG_DIR/config.toml" || return 1
    local backup
    backup=$(find "$CONFIG_DIR/backups" -type f -name 'config.toml.*' | head -n 1)
    [[ -n "$backup" ]] || return 1
    assert_file_contains "$backup" "user_setting = 1"
    assert_eq "$(stat -c '%a' "$CONFIG_DIR/config.toml" 2>/dev/null || stat -f '%Lp' "$CONFIG_DIR/config.toml")" "600" || return 1
    assert_eq "$(stat -c '%a' "$backup" 2>/dev/null || stat -f '%Lp' "$backup")" "600" || return 1
    assert_file_contains "$ops_log" "chown root:root $CONFIG_DIR/config.toml" || return 1
    assert_file_contains "$ops_log" "chmod 0600 $CONFIG_DIR/config.toml"
)

test_install_toml_config_secures_new_config() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir ops_log
    tmpdir=$(mktemp -d)
    ops_log="$tmpdir/ops.log"
    CONFIG_DIR="$tmpdir/etc"
    mkdir -p "$CONFIG_DIR"

    as_root() {
        printf '%s\n' "$*" >>"$ops_log"
        [[ "$1" == chown ]] || "$@"
    }

    fetch_local_or_remote() { printf 'repo_default = 1\n' >"$3"; }

    install_toml_config >/dev/null || return 1
    assert_file_contains "$CONFIG_DIR/config.toml" "repo_default = 1" || return 1
    assert_eq "$(stat -c '%a' "$CONFIG_DIR/config.toml" 2>/dev/null || stat -f '%Lp' "$CONFIG_DIR/config.toml")" "600" || return 1
    assert_file_contains "$ops_log" "chown root:root $CONFIG_DIR/config.toml" || return 1
    assert_file_contains "$ops_log" "chmod 0600 $CONFIG_DIR/config.toml"
)

test_check_required_tools_step_only_requires_runtime_commands() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/bin"

    local cmd
    for cmd in python3 curl ip nft; do
        cat >"$tmpdir/bin/$cmd" <<'EOF_CMD'
#!/bin/sh
exit 0
EOF_CMD
        chmod +x "$tmpdir/bin/$cmd"
    done

    PATH="$tmpdir/bin"
    PKG_MANAGER="apk"
    PYTHON3_BIN=""

    install_packages() { :; }
    ensure_psutil() { :; }

    check_required_tools_step >/dev/null || return 1
    assert_eq "$PYTHON3_BIN" "$tmpdir/bin/python3"
)

test_deploy_backend_step_falls_back_to_nftables() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    IFACES=("eth9")
    ACTIVE_BACKEND="xdp"
    ACTIVE_XDP_MODE="native"
    _auto_xdp_resolve_preferred_backend() { printf 'auto\n'; }

    deploy_xdp_backend() { return 1; }
    ensure_nftables_available() { return 0; }

    deploy_backend_step >/dev/null || return 1
    assert_eq "$ACTIVE_BACKEND" "nftables" || return 1
    assert_eq "$ACTIVE_XDP_MODE" "none"
)

test_deploy_backend_step_strict_xdp_disables_fallback() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    IFACES=(eth0)
    _auto_xdp_resolve_preferred_backend() { printf 'xdp\n'; }
    deploy_xdp_backend() { return 1; }
    ensure_nftables_available() { printf 'unexpected nft fallback\n'; return 0; }

    local output status
    output=$(deploy_backend_step 2>&1)
    status=$?
    [[ $status -ne 0 ]] || return 1
    assert_contains "$output" "fallback disabled" || return 1
    [[ "$output" != *"unexpected nft fallback"* ]]
)

test_deploy_backend_step_explicit_nft_defers_xdp_removal() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    IFACES=(eth0 eth1)
    _auto_xdp_resolve_preferred_backend() { printf 'nftables\n'; }
    ensure_nftables_available() { return 0; }
    deploy_xdp_backend() { printf 'unexpected xdp deploy\n'; return 1; }

    deploy_backend_step >/dev/null || return 1
    assert_eq "$ACTIVE_BACKEND" "nftables" || return 1
    assert_eq "$PENDING_NFT_CUTOVER" "1"
)

test_upgrade_checks_privileged_pin_before_stopping_service() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local attached_id=99 stopped=0
    EXISTING_INSTALL=1 ASSUME_YES=1 FORCE=0 PRIV_MODE=sudo
    IFACES=(eth0)
    mkdir -p "$BPF_PIN_DIR"
    touch "$BPF_PIN_DIR/prog"
    existing_install_detected() { return 0; }
    stop_existing_service() { stopped=1; }
    _auto_xdp_iface_xdp_mode() { printf 'generic\n'; }
    _auto_xdp_iface_prog_id() { printf '%s\n' "$attached_id"; }
    bpftool() { return 1; }
    sudo() {
        if [[ "$1" == test ]]; then shift; test "$@"; return; fi
        [[ "$*" == "bpftool -j prog show pinned $BPF_PIN_DIR/prog" ]] || return 1
        printf '[{"id":11}]\n'
    }
    if replace_existing_install_step > /dev/null 2>&1; then return 1; fi
    assert_eq "$stopped" 0 "must not trigger a stop and rollback on a foreign target" || return 1
    attached_id=11
    replace_existing_install_step >/dev/null 2>&1 || return 1
    assert_eq "$stopped" 1 "privileged lookup confirms the pinned generation"
)

test_upgrade_refuses_unapproved_target_before_backend_selection() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir preference status attached_id=99 generation
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    EXISTING_INSTALL=1 ASSUME_YES=1 FORCE=0
    IFACES=(eth0 eth1)
    mkdir -p "$BPF_PIN_DIR"
    printf '11\n' > "$BPF_PIN_DIR/prog"
    _auto_xdp_resolve_preferred_backend() { printf '%s\n' "$preference"; }
    _auto_xdp_iface_xdp_mode() {
        if [[ "$1" == eth0 ]]; then printf 'none\n'; else printf 'generic\n'; fi
    }
    _auto_xdp_iface_prog_id() { [[ -n "$attached_id" ]] && printf '%s\n' "$attached_id"; }
    _auto_xdp_pinned_prog_id() { cat "$1"; }
    deploy_xdp_backend() { printf 'xdp\n' >> "$tmpdir/actions"; }
    ensure_nftables_available() { printf 'nftables\n' >> "$tmpdir/actions"; }
    cleanup_existing_nftables() { :; }

    for preference in auto xdp nftables; do
        for attached_id in 99 ""; do
            deploy_backend_step > "$tmpdir/log" 2>&1
            status=$?
            assert_eq "$status" 1 "foreign or unreadable XDP on a target ($preference)" || return 1
            assert_eq "$XDP_FALLBACK_BLOCKED" 1 || return 1
            assert_file_contains "$tmpdir/log" "eth1" || return 1
            [[ ! -s "$tmpdir/actions" ]] || { cat "$tmpdir/actions"; return 1; }
        done
    done

    # A legitimate interrupted switch can leave different target interfaces
    # on the live, staged or rollback pins. Only their actual IDs qualify.
    preference=auto
    for generation in "$BPF_PIN_DIR" "${BPF_PIN_DIR}_next" "${BPF_PIN_DIR}_rollback"; do
        mkdir -p "$generation"
        attached_id=11
        if [[ "$generation" != "$BPF_PIN_DIR" ]]; then
            attached_id=12
            printf '%s\n' "$attached_id" > "$generation/prog"
        fi
        : > "$tmpdir/actions"
        deploy_backend_step >/dev/null 2>&1 || return 1
        assert_eq "$(cat "$tmpdir/actions")" xdp "$generation" || return 1
        if [[ "$generation" != "$BPF_PIN_DIR" ]]; then
            attached_id=99
            if deploy_backend_step >/dev/null 2>&1; then
                printf 'recovery pin authorized a foreign program\n'
                return 1
            fi
            rm -r "$generation"
        fi
    done

    attached_id=99 FORCE=1
    : > "$tmpdir/actions"
    deploy_backend_step >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$tmpdir/actions")" xdp "explicit --force" || return 1
    EXISTING_INSTALL=0 FORCE=0 XDP_UNLOAD_APPROVED=eth1
    : > "$tmpdir/actions"
    deploy_backend_step >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$tmpdir/actions")" xdp "first installation with approval"
)

test_nftables_cutover_restores_detached_interfaces_on_partial_failure() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="${tmpdir}/xdp_fw"
    IFACES=(eth0 eth1)
    declare -A current_modes=([eth0]=native [eth1]=generic)

    verify_nftables_policy() { return 0; }
    _auto_xdp_iface_xdp_mode() { printf '%s\n' "${current_modes[$1]}"; }
    _auto_xdp_iface_prog_id() {
        [[ "$1" == "eth0" ]] && printf '101\n' || printf '202\n'
    }
    bpftool() {
        [[ "$1 $2 $3 $4" == "prog pin id "* ]] || return 1
        : >"$5"
    }
    _auto_xdp_detach_mode() {
        [[ "$1" == "eth0" ]] && current_modes[$1]=none
    }
    _auto_xdp_attach_mode() {
        current_modes[$1]="$3"
        printf 'attach %s %s\n' "$1" "$3" >>"${tmpdir}/events"
    }
    _auto_xdp_verify_iface_program() { return 0; }

    local output status
    output=$(finalize_nftables_cutover 2>&1)
    status=$?
    assert_eq "$status" "1" || return 1
    assert_contains "$output" "restoring previous attachments" || return 1
    assert_contains "$(<"${tmpdir}/events")" "attach eth0 native" || return 1
    ! compgen -G "${BPF_PIN_DIR}_nft_cutover_*" >/dev/null
)

test_nftables_cutover_records_the_installers_choice() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BPF_PIN_DIR="$tmpdir/xdp_fw"
    MACHINE_STATE="$tmpdir/machine-state.json"
    RUNTIME_STATE="$tmpdir/runtime-state.json"
    PYTHON_LIB_DIR="$REPO_ROOT"
    PYTHON3_BIN=python3
    IFACES=(eth0)
    REQUESTED_BACKEND=auto
    verify_nftables_policy() { return 0; }
    _auto_xdp_iface_xdp_mode() { printf 'none\n'; }
    _auto_xdp_runtime_generation() { printf 'test-release\n'; }
    _commitment() {
        PYTHONPATH="$REPO_ROOT" python3 -m auto_xdp.install_state commitment \
            --runtime-state "$RUNTIME_STATE" --requested-backend auto
    }

    # The runtime launcher keeps this choice instead of attempting XDP, and
    # `axdp backend` shows the reason: both read these two fields.
    XDP_FALLBACK_REASON="XDP initial policy sync failed"
    finalize_nftables_cutover || return 1
    assert_file_contains "$RUNTIME_STATE" '"fallback_origin": "installer"' || return 1
    assert_file_contains "$RUNTIME_STATE" '"fallback_reason": "XDP initial policy sync failed"' || return 1
    assert_eq "$(_commitment)" nftables || return 1

    XDP_FALLBACK_REASON=""
    finalize_nftables_cutover || return 1
    assert_file_contains "$RUNTIME_STATE" '"fallback_reason": "XDP unavailable"' || return 1
    assert_eq "$(_commitment)" nftables
)

test_initial_sync_passes_managed_interfaces_to_controller() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    as_root() { "$@"; }
    info() { :; }
    ACTIVE_BACKEND=xdp
    IFACES=(eth0 eth1)
    PYTHON3_BIN=/bin/bash
    SYNC_SCRIPT="$tmpdir/sync.sh"
    printf '%s\n' 'printf "%s" "$IFACES"' > "$SYNC_SCRIPT"
    output=$(run_initial_sync) || return 1
    assert_eq "$output" "eth0 eth1"
)

test_initial_sync_failure_is_not_suppressed() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    ACTIVE_BACKEND="xdp"
    REQUESTED_BACKEND="xdp"
    run_initial_sync() { printf 'kernel policy error\n' >&2; return 1; }
    local output status
    output=$(run_initial_sync_step 2>&1)
    status=$?
    [[ $status -ne 0 ]] || return 1
    assert_contains "$output" "kernel policy error" || return 1
    assert_contains "$output" "refusing to report a healthy installation"
)

test_initial_xdp_sync_failure_falls_back_to_nftables_in_auto_mode() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    ACTIVE_BACKEND="xdp"
    ACTIVE_XDP_MODE="native"
    REQUESTED_BACKEND="auto"
    local attempts=0
    run_initial_sync() {
        attempts=$((attempts + 1))
        [[ "$ACTIVE_BACKEND" == "nftables" ]]
    }
    ensure_nftables_available() { return 0; }
    finalize_nftables_cutover() { PENDING_NFT_CUTOVER=0; return 0; }

    run_initial_sync_step >/dev/null || return 1
    assert_eq "$ACTIVE_BACKEND" "nftables" || return 1
    assert_eq "$XDP_FALLBACK_REASON" "XDP initial policy sync failed"
)

test_deploy_backend_step_refuses_fallback_with_active_xdp() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    XDP_FALLBACK_BLOCKED=0
    deploy_xdp_backend() {
        XDP_FALLBACK_BLOCKED=1
        return 1
    }
    ensure_nftables_available() {
        printf 'unexpected nftables fallback\n'
        return 0
    }

    deploy_backend_step >/dev/null 2>&1
    local status=$?
    assert_eq "$status" "1" || return 1
    assert_eq "$XDP_FALLBACK_BLOCKED" "1"
)

test_install_runtime_service_step_warns_without_init_system() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    INIT_SYSTEM="none"
    RUNNER_SCRIPT="/tmp/auto_xdp_start.sh"

    local output
    output=$(install_runtime_service_step)
    assert_contains "$output" "start manually: $RUNNER_SCRIPT"
)

test_existing_install_detected_finds_openrc_units() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    CONFIG_FILE="$tmpdir/missing.env"
    AXDP_CMD="$tmpdir/missing-axdp"
    CURRENT_LINK="$tmpdir/missing-current"
    CONFIG_DIR="$tmpdir/etc/auto_xdp"
    OPENRC_INIT_DIR="$tmpdir/etc/init.d"
    SYSTEMD_UNIT_DIR="$tmpdir/etc/systemd/system"
    SERVICE_NAME="xdp-port-sync"
    RELAY_SERVICE_NAME="auto-xdp-relay"
    mkdir -p "$OPENRC_INIT_DIR" "$SYSTEMD_UNIT_DIR"

    INIT_SYSTEM="openrc"
    existing_install_detected
    assert_eq "$?" "1" || return 1

    touch "$OPENRC_INIT_DIR/$SERVICE_NAME"
    existing_install_detected
    assert_eq "$?" "0"
)

test_stop_existing_service_uses_openrc_commands() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir ops_log
    tmpdir=$(mktemp -d)
    ops_log="$tmpdir/ops.log"
    INIT_SYSTEM="openrc"
    SERVICE_NAME="xdp-port-sync"
    RELAY_SERVICE_NAME="auto-xdp-relay"
    PRIV_MODE="root"
    as_root() { printf 'as_root %s\n' "$*" >>"$ops_log"; return 0; }

    stop_existing_service || return 1
    assert_file_contains "$ops_log" "as_root rc-service xdp-port-sync stop" || return 1
    assert_file_contains "$ops_log" "as_root rc-service auto-xdp-relay stop"
)

test_restart_previous_service_uses_openrc_commands() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir ops_log
    tmpdir=$(mktemp -d)
    ops_log="$tmpdir/ops.log"
    INIT_SYSTEM="openrc"
    SERVICE_NAME="xdp-port-sync"
    RELAY_SERVICE_NAME="auto-xdp-relay"
    PRIV_MODE="root"
    as_root() { printf 'as_root %s\n' "$*" >>"$ops_log"; return 0; }

    _restart_previous_service || return 1
    assert_file_contains "$ops_log" "as_root rc-service xdp-port-sync restart" || return 1
    assert_file_contains "$ops_log" "as_root rc-service auto-xdp-relay restart"
)

# The relay unit is PartOf the sync service, so restarting that one restarts a
# running relay too. Restarting the relay again started it twice, and systemd
# refuses a unit its sixth start in ten seconds. An install and a rollback
# restart the sync service and then only start the relay. Every systemctl call
# is compared, so another verb that restarts the relay would be noticed.
test_systemd_services_start_the_relay_once() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir ops_log
    tmpdir=$(mktemp -d)
    ops_log="$tmpdir/ops.log"
    INIT_SYSTEM="systemd"
    SYSTEMD_UNIT_DIR="$tmpdir/etc/systemd/system"
    CONFIG_DIR="$tmpdir/etc/auto_xdp"
    CURRENT_LINK="$tmpdir/usr/local/lib/auto_xdp/current"
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    BPF_PIN_DIR="$tmpdir/sys/fs/bpf/xdp_fw"
    RELAY_GROUP="auto-xdp"
    SERVICE_NAME="xdp-port-sync"
    RELAY_SERVICE_NAME="auto-xdp-relay"
    PRIV_MODE="root"
    mkdir -p "$SYSTEMD_UNIT_DIR" "$CONFIG_DIR" "$CURRENT_LINK"
    ensure_relay_group() { :; }
    as_root() { printf 'as_root %s\n' "$*" >>"$ops_log"; return 0; }

    install_systemd_service || return 1
    assert_eq "$(grep -o 'systemctl .*' "$ops_log")" \
        "systemctl daemon-reload"$'\n'"systemctl enable xdp-port-sync"$'\n'"systemctl enable auto-xdp-relay"$'\n'"systemctl restart xdp-port-sync"$'\n'"systemctl start auto-xdp-relay" \
        "install" || return 1

    : >"$ops_log"
    _restart_previous_service || return 1
    assert_eq "$(grep -o 'systemctl .*' "$ops_log")" \
        "systemctl daemon-reload"$'\n'"systemctl restart xdp-port-sync"$'\n'"systemctl start auto-xdp-relay" \
        "rollback"
)

test_install_systemd_service_starts_launcher_in_service_domain() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    SYSTEMD_UNIT_DIR="$tmpdir/etc/systemd/system"
    CONFIG_DIR="$tmpdir/etc/auto_xdp"
    CURRENT_LINK="$tmpdir/usr/local/lib/auto_xdp/current"
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    BPF_PIN_DIR="$tmpdir/sys/fs/bpf/xdp_fw"
    RELAY_GROUP="auto-xdp"
    SERVICE_NAME="xdp-port-sync"
    RELAY_SERVICE_NAME="auto-xdp-relay"
    PRIV_MODE="root"
    mkdir -p "$SYSTEMD_UNIT_DIR" "$CONFIG_DIR" "$CURRENT_LINK"
    ensure_relay_group() { :; }
    as_root() { return 0; }

    install_systemd_service || return 1

    # The first program systemd executes decides the SELinux domain of the
    # whole service. It must be an ordinary binary: executing a release file
    # directly leaves the service in systemd's own domain, and a shell started
    # by systemd lands in the init-script domain; from both, ip and tc move to
    # a domain that may not use the service's BPF programs. So each unit has
    # exactly this Exec line and no other.
    local exec_lines
    exec_lines=$(grep -E '^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=' "$SYSTEMD_UNIT_DIR/$SERVICE_NAME.service")
    assert_eq "$exec_lines" \
        "ExecStart=/usr/bin/env /bin/bash ${CURRENT_LINK}/auto_xdp_start.sh" \
        "loader unit Exec lines" || return 1
    exec_lines=$(grep -E '^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=' "$SYSTEMD_UNIT_DIR/$RELAY_SERVICE_NAME.service")
    assert_eq "$exec_lines" \
        "ExecStart=/usr/bin/env python3 ${CURRENT_LINK}/pkt_relay.py --config ${TOML_CONFIG} --pin-path ${BPF_PIN_DIR}/pkt_ringbuf --wait-for-ringbuf" \
        "relay unit Exec lines" || return 1
    # Without these every journal line of the firewall would be tagged "env".
    assert_file_contains "$SYSTEMD_UNIT_DIR/$SERVICE_NAME.service" 'SyslogIdentifier=auto_xdp_start.sh' || return 1
    assert_file_contains "$SYSTEMD_UNIT_DIR/$RELAY_SERVICE_NAME.service" 'SyslogIdentifier=pkt_relay.py' || return 1
)

test_install_openrc_service_writes_units_and_enables() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir ops_log
    tmpdir=$(mktemp -d)
    ops_log="$tmpdir/ops.log"
    OPENRC_INIT_DIR="$tmpdir/etc/init.d"
    CONFIG_DIR="$tmpdir/etc/auto_xdp"
    CURRENT_LINK="$tmpdir/usr/local/lib/auto_xdp/current"
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    BPF_PIN_DIR="$tmpdir/sys/fs/bpf/xdp_fw"
    RELAY_GROUP="auto-xdp"
    SERVICE_NAME="xdp-port-sync"
    RELAY_SERVICE_NAME="auto-xdp-relay"
    PRIV_MODE="root"
    mkdir -p "$OPENRC_INIT_DIR" "$CONFIG_DIR" "$CURRENT_LINK"
    ensure_relay_group() { :; }
    as_root() {
        printf 'as_root %s\n' "$*" >>"$ops_log"
        if [[ "$1" == chmod && "$2" == +x ]]; then
            chmod +x "$3"
        fi
        return 0
    }

    install_openrc_service || return 1

    [[ -x "$OPENRC_INIT_DIR/$SERVICE_NAME" ]] || {
        printf 'OpenRC loader unit was not written executable\n'
        return 1
    }
    [[ -x "$OPENRC_INIT_DIR/$RELAY_SERVICE_NAME" ]] || {
        printf 'OpenRC relay unit was not written executable\n'
        return 1
    }
    assert_file_contains "$OPENRC_INIT_DIR/$SERVICE_NAME" '#!/sbin/openrc-run' || return 1
    assert_file_contains "$OPENRC_INIT_DIR/$SERVICE_NAME" "command=\"${CURRENT_LINK}/auto_xdp_start.sh\"" || return 1
    assert_file_contains "$OPENRC_INIT_DIR/$SERVICE_NAME" 'command_user="root:auto-xdp"' || return 1
    assert_file_contains "$OPENRC_INIT_DIR/$RELAY_SERVICE_NAME" "command=\"${CURRENT_LINK}/pkt_relay.py\"" || return 1
    assert_file_contains "$OPENRC_INIT_DIR/$RELAY_SERVICE_NAME" "command_args=\"--config ${TOML_CONFIG} --pin-path ${BPF_PIN_DIR}/pkt_ringbuf --wait-for-ringbuf\"" || return 1
    assert_file_contains "$OPENRC_INIT_DIR/$RELAY_SERVICE_NAME" "after ${SERVICE_NAME}" || return 1
    assert_file_contains "$ops_log" "as_root rc-update add xdp-port-sync default" || return 1
    assert_file_contains "$ops_log" "as_root rc-update add auto-xdp-relay default" || return 1
    assert_file_contains "$ops_log" "as_root rc-service xdp-port-sync restart" || return 1
    assert_file_contains "$ops_log" "as_root rc-service auto-xdp-relay restart"
)

test_install_runtime_service_step_reports_openrc() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    INIT_SYSTEM="openrc"
    SERVICE_NAME="xdp-port-sync"
    install_openrc_service() { :; }
    as_root() {
        if [[ "$1" == rc-service && "$2" == "$SERVICE_NAME" && "$3" == status ]]; then
            return 0
        fi
        return 1
    }

    local output
    output=$(install_runtime_service_step) || return 1
    assert_contains "$output" "openrc: $SERVICE_NAME"
)

test_cleanup_existing_xdp_ignores_xdp_in_interface_name() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/bin"
    cat >"$tmpdir/bin/ls" <<'EOF_LS'
#!/bin/sh
printf 'axdp0\naxdp0p\n'
EOF_LS
    cat >"$tmpdir/bin/ip" <<'EOF_IP'
#!/bin/sh
printf '[{"ifname":"%s"}]\n' "$6"
EOF_IP
    chmod +x "$tmpdir/bin/ls" "$tmpdir/bin/ip"
    PATH="$tmpdir/bin:$PATH"

    cleanup_existing_xdp >/dev/null 2>&1 || return 1
    assert_eq "${#XDP_PREVIOUS_IFACES[@]}" "0"
)

# An interface a reinstall no longer covers loses everything Auto XDP attached
# to it, and only once the new targets have committed: the XDP program and the
# handler egress dispatcher next to it. Until then it keeps both.
test_deploy_xdp_backend_retires_dropped_interfaces_after_commit() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir status fail_at="" committed=0
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    XDP_OBJ_INSTALLED="$tmpdir/xdp_firewall.o"
    mkdir -p "$BPF_PIN_DIR"
    touch "$XDP_OBJ_INSTALLED" "$BPF_PIN_DIR/prog" "$BPF_PIN_DIR/tc_egress_dispatch_prog"
    EXISTING_INSTALL=1
    IFACES=(eth0)
    ensure_bpffs() { :; }
    _scan_attached_xdp() { XDP_PREVIOUS_IFACES=(br-5f1c docker0 eth0 other replaced multi unreadable); }
    bpftool() {
        [[ "$*" == "-j prog show pinned "* ]] || return 1
        local id=31
        [[ "$5" == "$BPF_PIN_DIR/prog" ]] || id=41
        printf '[{"id":%s}]\n' "$((id + committed))"
    }
    transactional_reload_xdp() {
        printf 'commit %s\n' "${IFACES[*]}" >> "$tmpdir/log"
        AUTO_XDP_SWITCH_MODE=native
        [[ "$fail_at" != commit ]] || return 1
        committed=1
    }
    load_syncookie_program() { :; }
    load_tc_egress_dispatch() {
        printf 'egress dispatcher %s\n' "${IFACES[*]}" >> "$tmpdir/log"
        [[ "$fail_at" != egress ]]
    }
    load_sock_state_tracker() { :; }
    auto_tune_interface_parallelism() { :; }
    _auto_xdp_any_target_has_xdp() { return 0; }
    warn() { :; }
    info() { :; }
    ip() {
        if [[ "$1" == -j ]]; then
            local id=31 mode=1
            case "$6" in
                docker0) mode=2 ;;
                other) id=71 ;;
                replaced) id=$((31 + committed)) ;;
                multi) mode=4 ;;
                unreadable) return 1 ;;
            esac
            printf '[{"xdp":{"mode":%s,"prog":{"id":%s}}}]\n' "$mode" "$id"
            return 0
        fi
        printf 'ip %s\n' "$*" >> "$tmpdir/log"
    }
    tc() {
        if [[ "$1" == -j ]]; then
            [[ "$*" == "-j filter show dev $5 egress pref 49153" ]] || return 1
            printf '[{"kind":"bpf","options":{"handle":"0x2","prog":{"id":41}}}]\n'
            return 0
        fi
        printf 'tc %s\n' "$*" >> "$tmpdir/log"
    }

    deploy_xdp_backend || return 1
    local expected=$'commit eth0\negress dispatcher eth0'
    expected+=$'\n''ip link set dev br-5f1c xdp off'
    expected+=$'\n''tc filter del dev br-5f1c egress protocol all pref 49153 handle 2 bpf'
    expected+=$'\n''ip link set dev docker0 xdpgeneric off'
    expected+=$'\n''tc filter del dev docker0 egress protocol all pref 49153 handle 2 bpf'
    assert_eq "$(cat "$tmpdir/log")" "$expected" || return 1

    for fail_at in commit egress; do
        committed=0
        : > "$tmpdir/log"
        deploy_xdp_backend
        status=$?
        assert_eq "$status" "1" "a failed $fail_at must fail the backend" || return 1
        if grep -q '^ip \|^tc ' "$tmpdir/log"; then
            printf 'a failed %s took Auto XDP off the old interfaces:\n' "$fail_at"
            cat "$tmpdir/log"
            return 1
        fi
    done
)

test_dropped_interface_requires_known_xdp_and_dispatcher_identities() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir filters expected
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    XDP_OBJ_INSTALLED="$tmpdir/xdp_firewall.o"
    mkdir -p "$BPF_PIN_DIR"
    touch "$XDP_OBJ_INSTALLED" "$BPF_PIN_DIR/minecraft_egress_prog"
    EXISTING_INSTALL=1 ASSUME_YES=1 FORCE=0
    IFACES=(eth0)
    ensure_bpffs() { :; }
    _scan_attached_xdp() { XDP_PREVIOUS_IFACES=(other); }
    _auto_xdp_pinned_prog_id() {
        [[ -e "$1" ]] || return 1
        if [[ "$1" == */prog ]]; then printf '11\n'; else printf '22\n'; fi
    }
    _auto_xdp_iface_prog_id() { printf '11\n'; }
    _auto_xdp_iface_xdp_mode() { printf 'native\n'; }
    transactional_reload_xdp() { AUTO_XDP_SWITCH_MODE=native; }
    load_syncookie_program() { :; }
    load_tc_egress_dispatch() { :; }
    load_sock_state_tracker() { :; }
    auto_tune_interface_parallelism() { :; }
    info() { :; }
    warn() { :; }
    ip() { printf 'ip %s\n' "$*" >> "$tmpdir/log"; }
    tc() {
        if [[ "$1" == -j ]]; then
            printf '%s\n' "$filters"
            return 0
        fi
        printf 'tc %s\n' "$*" >> "$tmpdir/log"
    }

    # A previous installation alone is no proof. A missing program pin is
    # also not authorization to delete a TC filter on an unrelated interface.
    filters='[{"kind":"bpf","options":{"handle":2,"id":22}}]'
    deploy_xdp_backend || return 1
    [[ ! -s "$tmpdir/log" ]] || { cat "$tmpdir/log"; return 1; }

    touch "$BPF_PIN_DIR/prog"
    expected='ip link set dev other xdp off'
    deploy_xdp_backend || return 1
    assert_eq "$(cat "$tmpdir/log")" "$expected"$'\n''tc filter del dev other egress protocol all pref 49153 handle 2 bpf' || return 1
    for filters in '[{"kind":"bpf","options":{"handle":2,"id":99}}]' \
                   '[{"kind":"bpf","options":{"handle":3,"id":22}}]' \
                   '[{"kind":"bpf","chain":1,"options":{"handle":2,"id":22}}]' \
                   'not JSON'; do
        : > "$tmpdir/log"
        deploy_xdp_backend || return 1
        assert_eq "$(cat "$tmpdir/log")" "$expected" "must preserve unrelated TC filter: $filters" || return 1
    done

    # An interrupted switch can leave a dropped interface on a staged
    # program, or leave the only surviving pins under the rollback name.
    local generation
    filters='[{"kind":"bpf","options":{"handle":2,"id":22}}]'
    for generation in "$BPF_PIN_DIR"_next "$BPF_PIN_DIR"_rollback; do
        mv "$BPF_PIN_DIR" "$generation"
        : > "$tmpdir/log"
        deploy_xdp_backend || return 1
        assert_eq "$(cat "$tmpdir/log")" "$expected"$'\n''tc filter del dev other egress protocol all pref 49153 handle 2 bpf' "$generation" || return 1
        mv "$generation" "$BPF_PIN_DIR"
    done

    # The first installation and --force can still unload an approved XDP
    # program. Neither authorizes deleting another tool's classifier.
    rm -f "$BPF_PIN_DIR/prog"
    filters='[{"kind":"bpf","options":{"handle":2,"id":99}}]'
    : > "$tmpdir/log"
    FORCE=1
    deploy_xdp_backend || return 1
    assert_eq "$(cat "$tmpdir/log")" "$expected" || return 1
    : > "$tmpdir/log"
    EXISTING_INSTALL=0 FORCE=0 XDP_UNLOAD_APPROVED=other
    deploy_xdp_backend || return 1
    assert_eq "$(cat "$tmpdir/log")" "$expected"
)

# A first installation that enforces replaces whatever XDP program is attached,
# and one that Auto XDP did not attach is somebody else's. --yes approves what
# the plan states: the plan lists the interfaces when it can find them, and
# then nobody is asked again. What it could not list is asked about on a
# terminal and stops a run approved with --yes; only --force replaces unseen.
test_foreign_xdp_program_is_unloaded_only_as_approved() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir output status attached="eth1 eth3" answer=0
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    CONFIG_DIR="$tmpdir/etc" TOML_CONFIG="$tmpdir/etc/config.toml" CONFIG_FILE="$tmpdir/etc/auto_xdp.env"
    INSTALL_ROOT="$tmpdir/runtime" CURRENT_LINK="$tmpdir/runtime/current" AXDP_CMD="$tmpdir/bin/axdp"
    SOURCE_ROOT="$tmpdir/source"
    mkdir "$SOURCE_ROOT"
    PKG_MANAGER=dnf INIT_SYSTEM=none DISTRO_NAME=TestOS DISTRO_FAMILY=rpm PRIV_MODE=root
    IFACES=(eth1)
    _scan_attached_xdp() {
        XDP_PREVIOUS_IFACES=()
        [[ "$attached" != unreadable ]] || { XDP_UNREADABLE_IFACE=eth1; return 1; }
        read -ra XDP_PREVIOUS_IFACES <<< "$attached"
    }
    _geoip_reader_available() { return 1; }
    _show_where_asked() { :; }
    confirm_yes_no() { printf '%s\n' "$1" >> "$tmpdir/questions"; return "$answer"; }
    _questions() { cat "$tmpdir/questions" 2>/dev/null; : > "$tmpdir/questions"; }
    local line="Unload the XDP program found on eth1 eth3 (not attached by an Auto XDP installation)"

    # The plan states it for a first installation that enforces, only.
    printf '[policy]\nmode = "enforce"\n' > "$SOURCE_ROOT/config.toml"
    resolve_install_plan || return 1
    assert_eq "$PLAN_XDP_UNLOAD" "eth1 eth3" || return 1
    assert_contains "$(print_install_plan)" "  Attached XDP       $line" || return 1
    mkdir "$CONFIG_DIR"
    : > "$CONFIG_FILE"
    resolve_install_plan || return 1
    assert_eq "$PLAN_XDP_UNLOAD" "" "an installed Auto XDP attached it" || return 1
    rm -r "$CONFIG_DIR"
    printf '[policy]\nmode = "audit"\n' > "$SOURCE_ROOT/config.toml"
    resolve_install_plan || return 1
    assert_eq "$PLAN_XDP_UNLOAD" "" "an audit-only installation loads no backend" || return 1
    [[ "$(print_install_plan)" != *'Attached XDP'* ]] || { printf 'the plan lists an unload that will not happen\n'; return 1; }
    printf '[policy]\nmode = "enforce"\n' > "$SOURCE_ROOT/config.toml"
    attached=unreadable
    resolve_install_plan || return 1
    assert_eq "$PLAN_XDP_UNLOAD" "" "nothing is stated that could not be read" || return 1
    attached="eth1 eth3"

    # Stated and approved: found again after the prerequisites, it needs no
    # second question, and the backend unloads without asking.
    resolve_install_plan || return 1
    CONFIG_POLICY_MODE=enforce EXISTING_INSTALL=0
    resolve_foreign_xdp
    assert_eq "$FOREIGN_XDP_IFACES" "eth1 eth3" || return 1
    for ASSUME_YES in 0 1; do
        XDP_UNLOAD_APPROVED=""
        output=$(confirm_resolved_settings 2>&1) || { printf '%s\n' "$output"; return 1; }
        assert_eq "$output" "" "a stated unload is not discussed again (yes=$ASSUME_YES)" || return 1
        confirm_resolved_settings >/dev/null 2>&1
        assert_eq "$XDP_UNLOAD_APPROVED" "eth1 eth3" || return 1
        cleanup_existing_xdp >/dev/null 2>&1 || return 1
        assert_eq "$(_questions)" "" "asked about what the plan stated (yes=$ASSUME_YES)" || return 1
    done

    # Not stated (the plan had no iproute2 to look with): a terminal is asked
    # once, with the interfaces in what it is shown.
    PLAN_XDP_UNLOAD="" XDP_UNLOAD_APPROVED="" ASSUME_YES=0
    assert_contains "$(print_basic_info)" "  attached XDP   : $line" || return 1
    confirm_resolved_settings > "$tmpdir/output" 2>&1 || return 1
    assert_file_contains "$tmpdir/output" 'differ from the approved plan' || return 1
    assert_eq "$(_questions)" 'Is this ok [y/N]: ' || return 1
    cleanup_existing_xdp >/dev/null 2>&1 || return 1
    assert_eq "$(_questions)" "" "asked twice about the same program" || return 1

    # --yes did not approve it. The run stops before the runtime is touched
    # and names what does approve it; --force is that.
    XDP_UNLOAD_APPROVED="" ASSUME_YES=1
    print_transaction_phase 1 'Checking prerequisites' >/dev/null
    output=$( (confirm_resolved_settings; printf 'continued\n') 2>&1 )
    assert_eq "$?" 1 "$output" || return 1
    assert_contains "$output" "[ERR ]  An XDP program that no Auto XDP installation attached was found on eth1 eth3." || return 1
    assert_contains "$output" "--yes approves only what the plan states." || return 1
    assert_contains "$output" "Run the installer again to have it listed in the plan, or approve replacing it with --force." || return 1
    assert_contains "$output" "the runtime, the firewall and the services were not changed." || return 1
    [[ "$output" != *continued* ]] || { printf '%s\n' '--yes approved an unload the plan did not state'; return 1; }
    assert_eq "$(_questions)" "" || return 1
    FORCE=1
    confirm_resolved_settings >/dev/null 2>&1 || return 1
    cleanup_existing_xdp >/dev/null 2>&1 || return 1
    assert_eq "$(_questions)" "" || return 1
    FORCE=0

    # A program that appears after the approval was approved by nobody.
    XDP_UNLOAD_APPROVED="eth1"
    output=$( (cleanup_existing_xdp; printf 'continued\n') 2>&1 )
    assert_eq "$?" 1 "$output" || return 1
    assert_contains "$output" "An XDP program is attached to eth3 that the approved plan did not list." || return 1
    assert_contains "$output" "use --force to replace it" || return 1
    assert_eq "$(_questions)" "" || return 1
    ASSUME_YES=0
    cleanup_existing_xdp >/dev/null 2>&1 || return 1
    assert_eq "$(_questions)" "Unload the existing XDP program from eth3 and continue? [y/N] " || return 1
    answer=1
    output=$( (cleanup_existing_xdp) 2>&1 )
    assert_eq "$?" 1 || return 1
    assert_contains "$output" "Aborted before unloading the existing XDP program." || return 1
    answer=2
    output=$( (cleanup_existing_xdp) 2>&1 )
    assert_contains "$output" "no interactive TTY is available. Re-run with --force." || return 1
    : > "$tmpdir/questions"

    # An upgrade replaces its own program, whoever asks.
    EXISTING_INSTALL=1 XDP_UNLOAD_APPROVED="" ASSUME_YES=1
    cleanup_existing_xdp >/dev/null 2>&1 || return 1
    resolve_foreign_xdp
    assert_eq "$FOREIGN_XDP_IFACES$(_questions)" "" || return 1
)

test_relay_service_security_directives() (
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'RELAY_GROUP="${RELAY_GROUP:-auto-xdp}"' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'RuntimeDirectoryMode=0750' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'RuntimeDirectoryPreserve=yes' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'UMask=0007' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'RuntimeDirectory=auto_xdp' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'PartOf=${SERVICE_NAME}.service' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'ExecStart=/usr/bin/env python3 ${CURRENT_LINK}/pkt_relay.py --config ${TOML_CONFIG} --pin-path ${BPF_PIN_DIR}/pkt_ringbuf --wait-for-ringbuf' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" '.relay-group-created' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'command_user="root:${RELAY_GROUP}"' || return 1
)

test_load_configured_slot_handlers_step_only_runs_for_xdp() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local called=0
    load_slot_handlers() { called=$((called + 1)); }

    ACTIVE_BACKEND="nftables"
    load_configured_slot_handlers_step >/dev/null || return 1
    assert_eq "$called" "0" || return 1

    ACTIVE_BACKEND="xdp"
    load_configured_slot_handlers_step >/dev/null || return 1
    assert_eq "$called" "1"
)

test_cleanup_build_artifacts_step_preserves_local_sources() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)

    XDP_OBJ="$tmpdir/xdp_firewall.o"
    XDP_SRC="$tmpdir/xdp_firewall.c"
    BPF_HELPER_SRC="$tmpdir/auto_xdp_bpf_helpers.py"
    BPF_HELPER_BOOTSTRAP="$tmpdir/bootstrap-helper.py"
    PREFER_REMOTE_SOURCES=0

    : >"$XDP_OBJ"
    : >"$XDP_SRC"
    : >"$BPF_HELPER_SRC"
    : >"$BPF_HELPER_BOOTSTRAP"

    cleanup_build_artifacts_step >/dev/null || return 1

    [[ ! -f "$XDP_OBJ" && ! -f "$BPF_HELPER_BOOTSTRAP" ]] || {
        printf 'expected objects and bootstrap helper to be removed\n'
        return 1
    }
    [[ -f "$XDP_SRC" && -f "$BPF_HELPER_SRC" ]] || {
        printf 'expected local source files to be preserved\n'
        return 1
    }
)

test_install_slot_handler_sdk_preserves_shared_include_layout() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir sdk_source mode header
    tmpdir=$(mktemp -d)
    sdk_source="$tmpdir/sdk source"
    mkdir -p "$sdk_source/handlers" "$sdk_source/bpf/include"
    cp "$REPO_ROOT"/handlers/*.h "$sdk_source/handlers/" || return 1
    cp "$REPO_ROOT/handlers/gre_handler.c" "$sdk_source/handlers/" || return 1
    cp "$REPO_ROOT"/bpf/include/*.h "$sdk_source/bpf/include/" || return 1
    PREFER_REMOTE_SOURCES=0

    for mode in staged source; do
        BUILD_STAGING_DIR="$tmpdir/missing-stage"
        SOURCE_ROOT="$tmpdir/missing-source"
        if [[ "$mode" == staged ]]; then
            BUILD_STAGING_DIR="$sdk_source"
        else
            SOURCE_ROOT="$sdk_source"
        fi
        INSTALL_DIR="$tmpdir/install-$mode"
        install_slot_handler_sdk || return 1
        cmp "$sdk_source/handlers/gre_handler.c" "$INSTALL_DIR/handlers/gre_handler.c" || return 1
        for header in common.h counters.h telemetry.h flow_keys.h; do
            cmp "$sdk_source/bpf/include/$header" "$INSTALL_DIR/bpf/include/$header" || return 1
        done
        [[ -f "$INSTALL_DIR/bpf/include/../../handlers/xdp_slot_ctx.h" ]] || return 1
    done
)

test_install_slot_handler_sdk_remote_includes_shared_headers() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BUILD_STAGING_DIR="$tmpdir/missing-stage"
    SOURCE_ROOT="$tmpdir/missing-source"
    INSTALL_DIR="$tmpdir/install"
    PREFER_REMOTE_SOURCES=1
    curl() {
        printf '%s\n' '{"tree":[{"path":"handlers/gre_handler.c"},{"path":"handlers/xdp_slot_ctx.h"},{"path":"bpf/include/common.h"},{"path":"bpf/include/telemetry.h"},{"path":"bpf/xdp_firewall.c"},{"path":"README.md"}]}'
    }
    fetch_local_or_remote() { place_file "$REPO_ROOT/$1" "$3"; }

    install_slot_handler_sdk || return 1
    cmp "$REPO_ROOT/bpf/include/telemetry.h" "$INSTALL_DIR/bpf/include/telemetry.h" || return 1
    [[ -f "$INSTALL_DIR/handlers/gre_handler.c" && -f "$INSTALL_DIR/bpf/include/common.h" ]] || return 1
    [[ ! -e "$INSTALL_DIR/bpf/xdp_firewall.c" && ! -e "$INSTALL_DIR/README.md" ]]
)

test_restore_compiled_slot_handlers_reinstalls_builtin_objects() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    BUILD_STAGING_DIR="$tmpdir/stage"
    INSTALL_DIR="$tmpdir/install"

    mkdir -p "$BUILD_STAGING_DIR/handlers" "$INSTALL_DIR/handlers"
    local src obj
    for src in "$REPO_ROOT"/handlers/*_handler.c; do
        obj="$(basename "${src%.c}").o"
        printf '%s' "$obj" >"$BUILD_STAGING_DIR/handlers/$obj"
    done

    restore_compiled_slot_handlers >/dev/null || return 1

    for src in "$REPO_ROOT"/handlers/*_handler.c; do
        obj="$(basename "${src%.c}").o"
        [[ -s "$INSTALL_DIR/handlers/$obj" ]] || {
            printf 'expected %s to be restored after SDK install\n' "$obj"
            return 1
        }
    done
)

test_install_python_support_package_includes_nested_modules() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir fetched
    tmpdir=$(mktemp -d)
    AUTO_XDP_PACKAGE_DIR="$tmpdir/auto_xdp"
    fetched="$tmpdir/fetched.log"

    fetch_local_or_remote() {
        printf '%s -> %s\n' "$1" "$3" >>"$fetched"
        mkdir -p "$(dirname "$3")"
        : >"$3"
    }

    install_python_support_package || return 1
    assert_file_contains "$fetched" "auto_xdp/state.py -> ${AUTO_XDP_PACKAGE_DIR}/state.py"
    local module
    for module in xdp_link.py admin/cli.py admin/approvals.py admin/approval_api.py admin/ssh_session.py \
                  tui/app.py tui/busy.py tui/traffic.py tui/widgets.py \
                  telemetry/events.py telemetry/relay_client.py telemetry/geoip.py \
                  discovery/listeners.py discovery/listener_check.py discovery/proc_events.py discovery/sock_state.py \
                  discovery/registry.py discovery/ownership.py discovery/publications.py \
                  bpf/gate.py bpf/listener.py bpf/ring.py; do
        assert_file_contains "$fetched" "auto_xdp/${module} -> ${AUTO_XDP_PACKAGE_DIR}/${module}" || return 1
    done
    assert_file_contains "$fetched" "auto_xdp/default_config.toml -> ${AUTO_XDP_PACKAGE_DIR}/default_config.toml"
    assert_file_contains "$fetched" "auto_xdp/xdp_required_maps.txt -> ${AUTO_XDP_PACKAGE_DIR}/xdp_required_maps.txt"
)

# A stand-in for the PyPI source archive with the layout of the real one, and
# an interpreter that sees no site packages: a maxminddb installed on the
# machine that runs the tests must not answer for the one under test.
_geoip_reader_fixture() {
    local root="$1/maxminddb-${GEOIP_READER_VERSION}"
    mkdir -p "$root/maxminddb" "$root/extension" "$root/tests" "$1/bin"
    printf 'Metadata-Version: 2.4\nName: maxminddb\nVersion: %s\n' "$GEOIP_READER_VERSION" > "$root/PKG-INFO"
    printf 'license text\n' > "$root/LICENSE"
    printf 'from importlib.metadata import version\n\n\ndef open_database(path):\n    pass\n\n\n__version__ = version("maxminddb")\n' \
        > "$root/maxminddb/__init__.py"
    printf 'READER = True\n' > "$root/maxminddb/reader.py"
    printf 'raise SystemExit("the archive must not be built or run")\n' > "$root/setup.py"
    printf '#error not compiled\n' > "$root/extension/maxminddb.c"
    printf 'raise SystemExit("not part of the package")\n' > "$root/tests/reader_test.py"
    ln -s /etc/passwd "$root/maxminddb/linked.py"
    COPYFILE_DISABLE=1 tar -czf "$1/archive.tar.gz" -C "$1" "maxminddb-${GEOIP_READER_VERSION}" || return 1
    printf '#!/bin/sh\nexec python3 -S "$@"\n' > "$1/bin/python3-without-site"
    chmod +x "$1/bin/python3-without-site"
    PYTHON3_BIN="$1/bin/python3-without-site"
    GEOIP_READER_SHA256=$(sha256_of_file "$1/archive.tar.gz")
    # The second pin: what that archive unpacks to.
    _unpack_geoip_reader "$1/archive.tar.gz" "$1/pinned-files" || return 1
    GEOIP_READER_FILES_SHA256=$("$PYTHON3_BIN" -I -B -c "$GEOIP_READER_FILES_PY" \
        digest "$GEOIP_READER_VERSION" "$1/pinned-files") || return 1
    # The machine that runs the tests may carry an installation of its own.
    CURRENT_LINK="$1/runtime/current"
}

test_geoip_reader_installs_the_pinned_archive_and_reuses_an_installed_reader() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir info
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    PYTHON_LIB_DIR="$tmpdir/staged release/python"
    BUILD_STAGING_DIR="$tmpdir/build"
    mkdir -p "$PYTHON_LIB_DIR" "$BUILD_STAGING_DIR"
    _geoip_reader_fixture "$tmpdir" || return 1
    _fetch_geoip_reader_archive() {
        echo fetch >> "$tmpdir/calls"
        cp "$tmpdir/archive.tar.gz" "$1"
    }
    as_root() { "$@"; }
    info="$PYTHON_LIB_DIR/maxminddb-${GEOIP_READER_VERSION}.dist-info"

    install_tui_geoip_reader || return 1
    assert_eq "$(cat "$tmpdir/calls")" fetch || return 1
    assert_contains "$GEOIP_READER_STATUS" "maxminddb ${GEOIP_READER_VERSION} (installed with this release)" || return 1
    # The dashboard's interpreter imports it, with the version the package
    # reads from its metadata while it is imported.
    assert_eq "$("$PYTHON3_BIN" -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import maxminddb; print(maxminddb.__version__)' "$PYTHON_LIB_DIR")" \
        "$GEOIP_READER_VERSION" || return 1
    assert_file_contains "$info/METADATA" "Version: ${GEOIP_READER_VERSION}" || return 1
    assert_file_contains "$info/licenses/LICENSE" 'license text' || return 1
    # Only the package's own modules are taken from the archive.
    assert_eq "$(cd "$PYTHON_LIB_DIR" && find . -type f -o -type l | LC_ALL=C sort | tr '\n' ' ')" \
        "./maxminddb-${GEOIP_READER_VERSION}.dist-info/INSTALLER ./maxminddb-${GEOIP_READER_VERSION}.dist-info/METADATA ./maxminddb-${GEOIP_READER_VERSION}.dist-info/licenses/LICENSE ./maxminddb/__init__.py ./maxminddb/reader.py " || return 1

    # A reader that is already there is used as it is.
    install_tui_geoip_reader || return 1
    assert_eq "$(cat "$tmpdir/calls")" fetch "second run must not download" || return 1
    assert_contains "$GEOIP_READER_STATUS" 'already available'
)

# The dashboard needs maxminddb 2.7; an older reader in the interpreter's own
# packages must not pass for one, and versions compare as numbers.
test_geoip_reader_older_than_the_dashboard_needs_is_not_reused() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir version expected reader
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    _geoip_reader_fixture "$tmpdir" || return 1
    as_root() { "$@"; }

    while read -r version expected; do
        reader="$tmpdir/reader-$version"
        mkdir -p "$reader/maxminddb-$version.dist-info"
        printf 'def open_database(path):\n    pass\n' > "$reader/maxminddb.py"
        printf 'Metadata-Version: 2.1\nName: maxminddb\nVersion: %s\n' "$version" \
            > "$reader/maxminddb-$version.dist-info/METADATA"
        _geoip_reader_available "$reader" 2>/dev/null
        assert_eq "$?" "$expected" "maxminddb $version" || return 1
    done <<'VERSIONS'
1.5.4 1
2.6.3 1
2.7.0 0
2.10.0 0
3.3.0 0
10.0.1 0
VERSIONS
    _geoip_reader_available "$tmpdir/no-reader-here" 2>/dev/null
    assert_eq "$?" 1 "an interpreter without a reader"
)

# The same boundary where it decides something: a reader in the system
# Python's own packages. One that is too old is not used, and the pinned one
# is downloaded into the release, where it comes first; one that is new
# enough means no download at all.
test_geoip_reader_of_the_system_python_decides_the_download() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir system site version expected
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BUILD_STAGING_DIR="$tmpdir/build"
    mkdir "$BUILD_STAGING_DIR"
    _geoip_reader_fixture "$tmpdir" || return 1
    # A Python with packages of its own and none of this machine's: for the
    # interpreter of a virtual environment, that environment's packages are
    # the system ones.
    system="$tmpdir/system"
    site="$system/lib/python$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')/site-packages"
    mkdir -p "$system/bin" "$site"
    ln -s "$(python3 -c 'import sys; print(sys._base_executable)')" "$system/bin/python3"
    printf 'home = %s\ninclude-system-site-packages = false\n' \
        "$(dirname "$(python3 -c 'import sys; print(sys._base_executable)')")" > "$system/pyvenv.cfg"
    PYTHON3_BIN="$system/bin/python3"
    assert_eq "$("$PYTHON3_BIN" -I -c 'import sys; print(sys.argv[1] in sys.path)' "$site")" True \
        "the test's own system packages are not on the interpreter's path" || return 1
    _fetch_geoip_reader_archive() {
        echo fetch >> "$tmpdir/calls"
        cp "$tmpdir/archive.tar.gz" "$1"
    }
    as_root() { "$@"; }
    PRIV_MODE=root
    CONFIG_GEOIP_ENABLED=1
    printf 'def open_database(path):\n    pass\n\n\n__version__ = "system"\n' > "$site/maxminddb.py"

    while read -r version expected; do
        rm -rf "$site"/maxminddb-*.dist-info "$tmpdir/release"
        mkdir -p "$site/maxminddb-$version.dist-info" "$tmpdir/release/python"
        printf 'Metadata-Version: 2.1\nName: maxminddb\nVersion: %s\n' "$version" \
            > "$site/maxminddb-$version.dist-info/METADATA"
        PYTHON_LIB_DIR="$tmpdir/release/python"
        : > "$tmpdir/calls"
        assert_eq "$(_geoip_reader_plan)" "$expected" "the plan with maxminddb $version on the system" || return 1
        install_tui_geoip_reader || { printf 'no reader with maxminddb %s on the system\n' "$version"; return 1; }
        if [[ "$expected" == download ]]; then
            assert_eq "$(cat "$tmpdir/calls")" fetch "maxminddb $version on the system is too old" || return 1
            assert_contains "$GEOIP_READER_STATUS" "(installed with this release)" || return 1
            # The dashboard puts the release first: it gets the pinned reader.
            assert_eq "$("$PYTHON3_BIN" -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import maxminddb; print(maxminddb.__version__)' "$PYTHON_LIB_DIR")" \
                "$GEOIP_READER_VERSION" || return 1
        else
            assert_eq "$(cat "$tmpdir/calls")" "" "maxminddb $version on the system is enough" || return 1
            assert_contains "$GEOIP_READER_STATUS" "already available" || return 1
            [[ ! -e "$PYTHON_LIB_DIR/maxminddb" ]] || { printf 'a second reader was installed next to a usable one\n'; return 1; }
        fi
    done <<'VERSIONS'
2.6.3 download
2.7.0 none
VERSIONS
)

# Each release starts without a reader. An upgrade takes it from the release
# it replaces, so that nothing is downloaded again and an upgrade without a
# route to PyPI keeps the dashboard's columns, but only a copy whose files are
# the pinned ones: the pin must mean the same for a reader that was carried
# over as for one that was downloaded.
test_geoip_reader_is_carried_over_only_when_it_is_the_pinned_one() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir old new files change output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BUILD_STAGING_DIR="$tmpdir/build"
    _geoip_reader_fixture "$tmpdir" || return 1
    old="$tmpdir/runtime/releases/old/python"
    new="$tmpdir/runtime/releases/new/python"
    mkdir -p "$old" "$BUILD_STAGING_DIR"
    ln -s releases/old "$CURRENT_LINK"
    _fetch_geoip_reader_archive() {
        echo fetch >> "$tmpdir/calls"
        cp "$tmpdir/archive.tar.gz" "$1"
    }
    as_root() { "$@"; }
    PRIV_MODE=root
    CONFIG_GEOIP_ENABLED=1
    files="./maxminddb-${GEOIP_READER_VERSION}.dist-info/INSTALLER ./maxminddb-${GEOIP_READER_VERSION}.dist-info/METADATA ./maxminddb-${GEOIP_READER_VERSION}.dist-info/licenses/LICENSE ./maxminddb/__init__.py ./maxminddb/reader.py "
    _stage_new() {
        rm -rf "$new"
        mkdir -p "$new"
        PYTHON_LIB_DIR="$new"
        GEOIP_READER_STATUS=""
    }

    # The first installation downloads; the plan says so.
    PYTHON_LIB_DIR="$old"
    assert_eq "$(_geoip_reader_plan)" download || return 1
    install_tui_geoip_reader || return 1
    assert_eq "$(cat "$tmpdir/calls")" fetch || return 1
    # Since then the dashboard has run, and somebody left files next to it.
    mkdir "$old/maxminddb/__pycache__"
    printf 'stale\n' > "$old/maxminddb/__pycache__/reader.cpython-312.pyc"
    printf 'not from the archive\n' > "$old/maxminddb/extension.cpython-312-x86_64-linux-gnu.so"

    # The upgrade: the plan names the other source, nothing is fetched (the
    # host may have no route to PyPI), and exactly the pinned files arrive.
    _stage_new
    _fetch_geoip_reader_archive() { echo fetch >> "$tmpdir/calls"; return 6; }
    assert_eq "$(_geoip_reader_plan)" reuse || return 1
    assert_eq "$(_geoip_reader_summary reuse)" \
        "Carry maxminddb ${GEOIP_READER_VERSION} over from the active release (files verified against the pinned ones; no download)" || return 1
    PLAN_GEOIP_READER=reuse PKG_MANAGER=dnf INIT_SYSTEM=none
    CONFIG_DIR="$tmpdir/etc" TOML_CONFIG="$tmpdir/etc/config.toml" CONFIG_FILE="$tmpdir/etc/auto_xdp.env"
    INSTALL_ROOT="$tmpdir/runtime" AXDP_CMD="$tmpdir/bin/axdp"
    assert_contains "$(print_install_plan)" "  GeoIP reader       Carry maxminddb ${GEOIP_READER_VERSION} over from the active release" || return 1
    install_tui_geoip_reader || { printf 'the pinned reader of the active release was not carried over\n'; return 1; }
    assert_eq "$(cat "$tmpdir/calls")" fetch "an upgrade downloaded a reader it already had" || return 1
    assert_eq "$GEOIP_READER_STATUS" "maxminddb ${GEOIP_READER_VERSION} (carried over from the previous release, files verified)" || return 1
    assert_eq "$(cd "$new" && find . -type f -o -type l | LC_ALL=C sort | tr '\n' ' ')" "$files" || return 1
    assert_eq "$("$PYTHON3_BIN" -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import maxminddb; print(maxminddb.__version__)' "$new")" \
        "$GEOIP_READER_VERSION" || return 1

    # Anything else in the old release is not the pinned reader, whatever its
    # metadata says: it is downloaded as if nothing were there.
    _fetch_geoip_reader_archive() {
        echo fetch >> "$tmpdir/calls"
        cp "$tmpdir/archive.tar.gz" "$1"
    }
    for change in 'printf "READER = False\n" > "$old/maxminddb/reader.py"' \
                  'printf "import os\n" > "$old/maxminddb/added.py"' \
                  'rm "$old/maxminddb/reader.py"' \
                  'rm "$old/maxminddb/reader.py"; ln -s "$tmpdir/pinned-files/maxminddb/reader.py" "$old/maxminddb/reader.py"' \
                  'printf "edited\n" >> "$old/maxminddb-${GEOIP_READER_VERSION}.dist-info/METADATA"' \
                  'mv "$old/maxminddb-${GEOIP_READER_VERSION}.dist-info" "$old/maxminddb-0.0.1.dist-info"' \
                  'GEOIP_READER_FILES_SHA256=$(printf "0%.0s" {1..64})'; do
        rm -rf "$old"
        cp -R "$new" "$old"
        _stage_new
        : > "$tmpdir/calls"
        (
            eval "$change"
            assert_eq "$(_geoip_reader_plan)" download "$change" || exit 1
            if [[ "$change" == GEOIP_READER_FILES_SHA256=* ]]; then
                # Not even the download is the reader this installer pins.
                output=$(install_tui_geoip_reader 2>&1) && { printf 'installed files that are not the pinned ones\n'; exit 1; }
                assert_contains "$output" "could not be installed into the release" || exit 1
                [[ ! -e "$new/maxminddb" ]] || { printf 'unpinned files were left in the release\n'; exit 1; }
            else
                install_tui_geoip_reader >/dev/null 2>&1 || { printf 'no reader after: %s\n' "$change"; exit 1; }
                assert_contains "$GEOIP_READER_STATUS" "(installed with this release)" "$change" || exit 1
                assert_eq "$(cd "$new" && find . -type f -o -type l | LC_ALL=C sort | tr '\n' ' ')" "$files" "$change" || exit 1
            fi
            assert_eq "$(cat "$tmpdir/calls")" fetch "$change"
        ) || return 1
    done

    # With GeoIP off, or a reader in the dashboard's own Python, nothing is
    # planned at all.
    assert_eq "$(CONFIG_GEOIP_ENABLED=0; _geoip_reader_plan)" none || return 1
    assert_eq "$(_geoip_reader_available() { return 0; }; _geoip_reader_plan)" none || return 1

    # A release only root can look into is not opened for the plan, which is
    # made before the operator approved the use of privileges.
    _skip_unless_modes_lock_out > /dev/null && return 0
    rm -rf "$old"
    mkdir "$old"
    PYTHON_LIB_DIR="$old"
    install_tui_geoip_reader >/dev/null 2>&1 || return 1
    as_root() { echo privileged >> "$tmpdir/privileged"; _as_root_over_locked "$@"; }
    _LOCKED_LOG="$tmpdir/as-root.log"
    _lock_root_only "$old"
    PRIV_MODE=sudo PRIV_PRIMED=0
    assert_eq "$(_geoip_reader_plan)" download || return 1
    [[ ! -e "$tmpdir/privileged" ]] || { printf 'the plan used privileges before they were approved\n'; return 1; }
    PRIV_PRIMED=1
    assert_eq "$(_geoip_reader_plan)" reuse "approved privileges" || return 1
    _unlock_root_only
)

# The reader tests above put a fixture in the place of the archive and of both
# of its pins. This one fetches the real archive from PyPI, so it runs only
# where it is asked to (AXDP_TEST_PYPI_DOWNLOAD=1: one CI job, or by hand):
# anywhere else PyPI being out of reach must not fail the suite, as it does
# not fail an installation.
test_pinned_geoip_reader_downloads_from_pypi_and_imports() (
    [[ ${AXDP_TEST_PYPI_DOWNLOAD:-0} == 1 ]] \
        || { printf 'SKIP: the real download runs only with AXDP_TEST_PYPI_DOWNLOAD=1\n'; return 0; }
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir old new
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BUILD_STAGING_DIR="$tmpdir/build"
    CURRENT_LINK="$tmpdir/runtime/current"
    old="$tmpdir/runtime/releases/old/python"
    new="$tmpdir/runtime/releases/new/python"
    mkdir -p "$old" "$new" "$BUILD_STAGING_DIR" "$tmpdir/bin"
    # Without site packages: a reader this machine has installed must not
    # stand in for the download.
    printf '#!/bin/sh\nexec python3 -S "$@"\n' > "$tmpdir/bin/python3-without-site"
    chmod +x "$tmpdir/bin/python3-without-site"
    PYTHON3_BIN="$tmpdir/bin/python3-without-site"
    as_root() { "$@"; }
    PRIV_MODE=root
    CONFIG_GEOIP_ENABLED=1

    PYTHON_LIB_DIR="$old"
    assert_eq "$(_geoip_reader_plan)" download || return 1
    install_tui_geoip_reader || { printf 'the pinned reader was not downloaded and installed\n'; return 1; }
    assert_eq "$GEOIP_READER_STATUS" "maxminddb ${GEOIP_READER_VERSION} (installed with this release)" || return 1
    assert_eq "$("$PYTHON3_BIN" -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import maxminddb; print(maxminddb.__version__, callable(maxminddb.open_database))' "$old")" \
        "${GEOIP_READER_VERSION} True" || return 1

    # The files pin describes that archive: the next release takes the reader
    # from this one, with no route to PyPI.
    ln -s releases/old "$CURRENT_LINK"
    PYTHON_LIB_DIR="$new"
    _fetch_geoip_reader_archive() { return 6; }
    assert_eq "$(_geoip_reader_plan)" reuse || return 1
    install_tui_geoip_reader || { printf 'the downloaded reader is not what the files pin describes\n'; return 1; }
    assert_contains "$GEOIP_READER_STATUS" "carried over from the previous release"
)

# The distro rows of the CI read the installer's log to tell a reader that was
# provided from PyPI being out of reach (a notice) and from anything else (a
# failed row). What they look for has to be what the installer prints.
test_ci_reader_checks_read_what_the_installer_prints() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir workflow="$REPO_ROOT/.github/workflows/distro-check.yml" provided unreachable output old new
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    provided=$(sed -n "s/^ *grep -Eq '\\(GeoIP reader   : .*\\)' reinstall.log\$/\\1/p" "$workflow")
    unreachable=$(sed -n "s/^ *if grep -q '\\(Could not download .*\\)' reinstall.log; then\$/\\1/p" "$workflow")
    [[ -n "$provided" && -n "$unreachable" ]] || { printf 'the reader checks of the workflow were not found\n'; return 1; }
    grep -Fq "grep -q 'GeoIP reader   : not installed' reinstall.log" "$workflow" || return 1
    grep -Fq "grep -q 'GeoIP reader unavailable' reinstall.log" "$workflow" || return 1
    grep -Fq '|| warn "GeoIP reader unavailable: ' "$REPO_ROOT/lib/setup/install.sh" \
        || { printf 'the installer no longer warns with the text the workflow reads\n'; return 1; }
    _matches() { grep -Eq "$provided" <<< "  GeoIP reader   : $GEOIP_READER_STATUS"; }

    BUILD_STAGING_DIR="$tmpdir/build"
    _geoip_reader_fixture "$tmpdir" || return 1
    old="$tmpdir/runtime/releases/old/python"
    new="$tmpdir/runtime/releases/new/python"
    mkdir -p "$old" "$new" "$BUILD_STAGING_DIR"
    ln -s releases/old "$CURRENT_LINK"
    as_root() { "$@"; }
    PRIV_MODE=root
    CONFIG_GEOIP_ENABLED=1

    # PyPI out of reach: the notice, and never taken for a provided reader.
    _fetch_geoip_reader_archive() { return 6; }
    PYTHON_LIB_DIR="$old"
    output=$(install_tui_geoip_reader 2>&1) && return 1
    assert_contains "$output" "$unreachable" || return 1
    install_tui_geoip_reader >/dev/null 2>&1
    assert_contains "  GeoIP reader   : $GEOIP_READER_STATUS" "GeoIP reader   : not installed" || return 1
    _matches && { printf 'a reader that was not installed passes for a provided one\n'; return 1; }
    # An archive that arrived and was refused is no network failure.
    _fetch_geoip_reader_archive() { printf 'changed\n' > "$1"; }
    output=$(install_tui_geoip_reader 2>&1) && return 1
    [[ "$output" != *"$unreachable"* ]] || { printf 'a refused archive reads as PyPI out of reach\n'; return 1; }

    # Downloaded, carried over, or already in the system Python.
    _fetch_geoip_reader_archive() { cp "$tmpdir/archive.tar.gz" "$1"; }
    install_tui_geoip_reader >/dev/null 2>&1 || return 1
    _matches || { printf 'not recognised: %s\n' "$GEOIP_READER_STATUS"; return 1; }
    PYTHON_LIB_DIR="$new"
    _fetch_geoip_reader_archive() { return 6; }
    install_tui_geoip_reader >/dev/null 2>&1 || return 1
    assert_contains "$GEOIP_READER_STATUS" "carried over" || return 1
    _matches || { printf 'not recognised: %s\n' "$GEOIP_READER_STATUS"; return 1; }
    install_tui_geoip_reader >/dev/null 2>&1 || return 1
    assert_contains "$GEOIP_READER_STATUS" "already available" || return 1
    _matches || { printf 'not recognised: %s\n' "$GEOIP_READER_STATUS"; return 1; }
)

test_geoip_reader_download_is_bounded_and_rejects_a_changed_archive() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT

    # One exact artifact, over HTTPS only, with a limit on the connection and
    # on the whole transfer.
    [[ "$GEOIP_READER_URL" == "https://files.pythonhosted.org/packages/"*"/maxminddb-${GEOIP_READER_VERSION}.tar.gz" ]] \
        || { printf 'reader URL does not name the pinned version: %s\n' "$GEOIP_READER_URL"; return 1; }
    [[ "$GEOIP_READER_SHA256" =~ ^[0-9a-f]{64}$ && "$GEOIP_READER_FILES_SHA256" =~ ^[0-9a-f]{64}$ ]] \
        || { printf 'a reader digest is not a SHA-256\n'; return 1; }
    curl() { printf '%s\n' "$@" > "$tmpdir/curl-arguments"; }
    _fetch_geoip_reader_archive "$tmpdir/out" || return 1
    assert_eq "$(grep -c -x -e '--connect-timeout' -e '--max-time' "$tmpdir/curl-arguments")" 2 "timeouts" || return 1
    assert_file_contains "$tmpdir/curl-arguments" '=https' || return 1
    assert_eq "$(tail -n 1 "$tmpdir/curl-arguments")" "$GEOIP_READER_URL" || return 1
    if grep -q -x -e '-L' -e '--location' -e '-k' -e '--insecure' "$tmpdir/curl-arguments"; then
        printf 'the download follows redirects or skips certificate checks\n'
        return 1
    fi

    PYTHON_LIB_DIR="$tmpdir/release/python"
    BUILD_STAGING_DIR="$tmpdir/build"
    mkdir -p "$PYTHON_LIB_DIR" "$BUILD_STAGING_DIR"
    _geoip_reader_fixture "$tmpdir" || return 1
    as_root() { "$@"; }
    _unpack_geoip_reader() { touch "$tmpdir/unpacked"; }

    # Anything but the pinned archive is left unopened.
    GEOIP_READER_SHA256=$(printf 'f%.0s' {1..64})
    _fetch_geoip_reader_archive() { cp "$tmpdir/archive.tar.gz" "$1"; }
    output=$(install_tui_geoip_reader 2>&1) && { printf 'a changed archive was installed\n'; return 1; }
    assert_contains "$output" 'does not match its pinned SHA-256' || return 1
    [[ ! -e "$tmpdir/unpacked" && ! -e "$PYTHON_LIB_DIR/maxminddb" ]] || { printf 'a changed archive was unpacked\n'; return 1; }

    # So is a download that did not complete (curl: 28 is a timeout).
    _fetch_geoip_reader_archive() { return 28; }
    output=$(install_tui_geoip_reader 2>&1) && { printf 'a failed download was reported as installed\n'; return 1; }
    assert_contains "$output" "Could not download ${GEOIP_READER_URL}" || return 1
    [[ ! -e "$tmpdir/unpacked" ]]
)

test_unavailable_geoip_reader_warns_and_still_stages_the_release() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    INSTALL_DIR="$tmpdir/release"
    install_tui_geoip_reader() { echo attempted >> "$tmpdir/attempts"; return 1; }
    _run_substep() {
        shift
        [[ "$1" != install_tui_geoip_reader ]] || "$@"
    }

    CONFIG_GEOIP_ENABLED=1
    output=$(build_release_payload) || { printf 'a missing optional reader failed the release\n'; return 1; }
    assert_contains "$output" "GeoIP reader unavailable" || return 1
    assert_eq "$(cat "$tmpdir/attempts")" attempted || return 1

    # [geoip] enabled = false, the default: nothing is fetched or mentioned.
    CONFIG_GEOIP_ENABLED=0
    output=$(build_release_payload) || return 1
    assert_eq "$(cat "$tmpdir/attempts")" attempted "GeoIP is off" || return 1
    [[ "$output" != *GeoIP* ]]
)

test_install_plan_lists_the_geoip_download_only_when_it_will_run() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    CONFIG_DIR="$tmpdir/etc"
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    # No release in service here: on a machine that runs Auto XDP, the real
    # one may hold the pinned reader, and the plan would carry that over.
    INSTALL_ROOT="$tmpdir/runtime"
    RELEASES_DIR="$INSTALL_ROOT/releases"
    CURRENT_LINK="$INSTALL_ROOT/current"
    INSTALL_TRANSACTION_FILE="$CONFIG_DIR/install-transaction.json"
    AXDP_CMD="$tmpdir/bin/axdp"
    PKG_MANAGER=dnf
    INIT_SYSTEM=none
    IFACES=(eth9)
    DISTRO_NAME=TestOS DISTRO_FAMILY=rpm PRIV_MODE=root
    mkdir "$CONFIG_DIR"

    # The shipped configuration leaves GeoIP off.
    cp "$REPO_ROOT/config.toml" "$TOML_CONFIG"
    _geoip_reader_available() { return 1; }
    resolve_install_plan || return 1
    output=$(print_install_plan; print_basic_info) || return 1
    assert_eq "$PLAN_GEOIP_READER" none || return 1
    [[ "$output" != *GeoIP* ]] || { printf 'a disabled feature is in the plan\n'; return 1; }

    awk '/^\[/ { geoip = ($0 == "[geoip]") } geoip && /^enabled = false/ { $0 = "enabled = true" } { print }' \
        "$REPO_ROOT/config.toml" > "$TOML_CONFIG"
    resolve_install_plan || return 1
    output=$(print_install_plan) || return 1
    assert_eq "$PLAN_GEOIP_READER" download || return 1
    assert_contains "$output" "GeoIP reader       Download maxminddb ${GEOIP_READER_VERSION} from PyPI (source archive, SHA-256 pinned)" || return 1
    assert_contains "$(print_basic_info)" "GeoIP reader   : Download maxminddb ${GEOIP_READER_VERSION} from PyPI" || return 1

    # Python already has a reader: nothing to download, nothing to approve.
    _geoip_reader_available() { return 0; }
    resolve_install_plan || return 1
    output=$(print_install_plan; print_basic_info) || return 1
    assert_eq "$PLAN_GEOIP_READER" none || return 1
    [[ "$output" != *GeoIP* ]]
)

# Every install adds a release directory; the ones nothing can return to are
# removed once the new release is committed, and both the plan and the result
# say which.
test_superseded_releases_are_pruned_after_commit_and_reported() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir name output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    INSTALL_ROOT="$tmpdir/runtime"
    RELEASES_DIR="$INSTALL_ROOT/releases"
    CURRENT_LINK="$INSTALL_ROOT/current"
    INSTALL_TRANSACTION_FILE="$tmpdir/etc/install-transaction.json"
    PYTHON3_BIN=$(command -v python3)
    PRIV_MODE=root
    mkdir -p "$RELEASES_DIR" "$tmpdir/etc"
    for name in old-20260101-000001-11 old-20260102-000001-12 older-20260103-000001-13 \
                previous-20260104-000001-14; do
        mkdir "$RELEASES_DIR/$name"
        printf '%s\n' "$name" > "$RELEASES_DIR/$name/release.json"
    done
    ln -s releases/previous-20260104-000001-14 "$CURRENT_LINK"

    # Before the install: the release in service becomes the rollback target.
    output=$(print_release_retention_plan "$(_preview_release_retention)") || return 1
    assert_contains "$output" 'Kept releases      this install, previous-20260104-000001-14 (rollback target), older-20260103-000001-13' || return 1
    assert_contains "$output" 'Removed releases   2 after activation:' || return 1
    assert_contains "$output" 'old-20260101-000001-11' || return 1
    assert_contains "$output" 'old-20260102-000001-12' || return 1
    assert_eq "$(ls "$RELEASES_DIR" | wc -l | tr -d ' ')" 4 "a plan removes nothing" || return 1
    assert_eq "${#RELEASES_KEPT[@]}${#RELEASES_REMOVED[@]}" 00 "a plan is not a result" || return 1

    # The install: a new release is activated and the transaction committed.
    mkdir "$RELEASES_DIR/new-20260105-000001-15"
    ln -sfn releases/new-20260105-000001-15 "$CURRENT_LINK"
    printf '{"status": "committed", "previous": "releases/previous-20260104-000001-14", "candidate": "releases/new-20260105-000001-15", "release": "new-20260105-000001-15"}\n' \
        > "$INSTALL_TRANSACTION_FILE"
    prune_old_releases_step > "$tmpdir/step" 2>&1 || { cat "$tmpdir/step"; return 1; }
    assert_file_contains "$tmpdir/step" 'kept 3, removed 2' || return 1
    assert_eq "$(ls "$RELEASES_DIR" | LC_ALL=C sort | tr '\n' ' ')" \
        'new-20260105-000001-15 older-20260103-000001-13 previous-20260104-000001-14 ' || return 1
    assert_eq "${RELEASES_KEPT[*]}" 'new-20260105-000001-15 previous-20260104-000001-14 older-20260103-000001-13' || return 1
    assert_eq "${RELEASES_REMOVED[*]}" 'old-20260102-000001-12 old-20260101-000001-11' || return 1

    IFACES=(eth9)
    ACTIVE_BACKEND=nftables
    INIT_SYSTEM=none
    sudo_axdp_command() { printf 'axdp\n'; }
    output=$(print_deployment_summary) || return 1
    assert_contains "$output" 'Kept releases  : new-20260105-000001-15 previous-20260104-000001-14 older-20260103-000001-13' || return 1
    assert_contains "$output" 'Pruned releases: old-20260102-000001-12 old-20260101-000001-11' || return 1

    # Nothing left to remove is a result too.
    prune_old_releases_step > "$tmpdir/step" 2>&1 || return 1
    assert_file_contains "$tmpdir/step" 'kept 3, removed 0' || return 1
    assert_contains "$(print_deployment_summary)" 'Pruned releases: none' || return 1

    # A release that cannot be judged safely is a warning. The install it
    # follows is committed and stays reported as complete.
    mkdir "$RELEASES_DIR/stale-20251231-000001-10"
    rm "$INSTALL_TRANSACTION_FILE"
    prune_old_releases_step > "$tmpdir/step" 2>&1 || { printf 'a pruning failure failed the install\n'; return 1; }
    assert_file_contains "$tmpdir/step" 'no release was removed' || return 1
    assert_file_contains "$tmpdir/step" 'could not be removed completely' || return 1
    [[ -d "$RELEASES_DIR/stale-20251231-000001-10" ]] || { printf 'pruned without a readable transaction\n'; return 1; }
    assert_contains "$(print_deployment_summary)" 'install_result=complete'
)

# An install root with four releases, the newest in service, for the tests of
# what a failed or interrupted installation leaves behind.
_release_history_fixture() {
    local name
    INSTALL_ROOT="$1/runtime"
    RELEASES_DIR="$INSTALL_ROOT/releases"
    CURRENT_LINK="$INSTALL_ROOT/current"
    CONFIG_DIR="$1/etc"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    INSTALL_TRANSACTION_FILE="$CONFIG_DIR/install-transaction.json"
    PYTHON3_BIN=$(command -v python3)
    PRIV_MODE=root
    INIT_SYSTEM=none
    mkdir -p "$RELEASES_DIR" "$CONFIG_DIR"
    for name in old-20260101-000001-11 old-20260102-000001-12 older-20260103-000001-13 \
                previous-20260104-000001-14; do
        mkdir "$RELEASES_DIR/$name"
        printf '%s\n' "$name" > "$RELEASES_DIR/$name/release.json"
    done
    ln -s releases/previous-20260104-000001-14 "$CURRENT_LINK"
    printf 'RUNTIME_GENERATION="previous"\n' > "$CONFIG_FILE"
}

_release_names() {
    ls "$RELEASES_DIR" | LC_ALL=C sort | tr '\n' ' '
}

# The release of an installation that failed never worked here. It is the
# newest directory, so left in place it would be kept as "the newest other"
# at the next pruning and push out a release that did work.
test_release_of_a_failed_installation_is_removed_and_never_kept() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    _release_history_fixture "$tmpdir"
    local keep_all='old-20260101-000001-11 old-20260102-000001-12 older-20260103-000001-13 previous-20260104-000001-14 '

    # The run fails after the switch: the previous release is back in
    # service, and the release that failed is gone.
    RELEASE_NAME=failed-20260105-000001-15
    RELEASE_CANDIDATE_DIR="$RELEASES_DIR/$RELEASE_NAME"
    mkdir "$RELEASE_CANDIDATE_DIR"
    begin_install_transaction || return 1
    _atomic_runtime_link "releases/$RELEASE_NAME" "$CURRENT_LINK" || return 1
    rollback_install_transaction > "$tmpdir/output" 2>&1 || return 1
    discard_uncommitted_release >> "$tmpdir/output" 2>&1 || return 1
    assert_eq "$(readlink "$CURRENT_LINK")" releases/previous-20260104-000001-14 || return 1
    assert_eq "$(_release_names)" "$keep_all" || return 1
    assert_file_contains "$tmpdir/output" "Removed failed-20260105-000001-15, the release this run had staged." || return 1
    assert_file_contains "$INSTALL_TRANSACTION_FILE" '"status": "rolled_back"' || return 1

    # So the next plan gives its place to a release that did work.
    output=$(print_release_retention_plan "$(_preview_release_retention)") || return 1
    assert_contains "$output" 'Kept releases      this install, previous-20260104-000001-14 (rollback target), older-20260103-000001-13' || return 1
    [[ "$output" != *failed-* ]] || { printf 'a failed release is in the plan:\n%s\n' "$output"; return 1; }

    # A run that ends before it opened its transaction staged a release too.
    RELEASE_NAME=staged-20260106-000001-16
    RELEASE_CANDIDATE_DIR="$RELEASES_DIR/$RELEASE_NAME"
    INSTALL_TRANSACTION_ACTIVE=0
    mkdir "$RELEASE_CANDIDATE_DIR"
    discard_uncommitted_release >/dev/null 2>&1 || return 1
    assert_eq "$(_release_names)" "$keep_all" || return 1

    # Never what is in service: a first installation that fails after its
    # activation keeps the only runtime it has, and a committed one stays.
    # A release that recovery removed earlier in the run is not mistaken for it.
    mkdir "$RELEASE_CANDIDATE_DIR"
    _atomic_runtime_link "releases/$RELEASE_NAME" "$CURRENT_LINK" || return 1
    RELEASE_DISCARDED=recovered-20260101-000000-1
    discard_uncommitted_release > "$tmpdir/output" 2>&1 || return 1
    [[ -d "$RELEASE_CANDIDATE_DIR" && ! -s "$tmpdir/output" ]] \
        || { printf 'the release in service was removed\n'; return 1; }
    _atomic_runtime_link releases/previous-20260104-000001-14 "$CURRENT_LINK" || return 1
    INSTALL_TRANSACTION_COMMITTED=1
    discard_uncommitted_release >/dev/null 2>&1 || return 1
    [[ -d "$RELEASE_CANDIDATE_DIR" ]] || { printf 'a committed release was removed\n'; return 1; }
    INSTALL_TRANSACTION_COMMITTED=0
    # A release still being staged is the exit handler's, not this function's.
    RELEASE_CANDIDATE_DIR="$RELEASES_DIR/.staging-$RELEASE_NAME"
    discard_uncommitted_release >/dev/null 2>&1 || return 1
    [[ -d "$RELEASES_DIR/$RELEASE_NAME" ]] || { printf 'removed a release this run did not finish staging\n'; return 1; }

    # A removal that fails is a warning that names what is left.
    RELEASE_CANDIDATE_DIR="$RELEASES_DIR/$RELEASE_NAME"
    _release_python() { return 1; }
    output=$(discard_uncommitted_release 2>&1) || return 1
    assert_contains "$output" "could not be removed; remove $RELEASES_DIR/$RELEASE_NAME when convenient."
)

# A first installation has no release to go back to. One that ends before its
# switch never had its release in service: the release is removed like any
# other that did not commit, so no message may say that it was retained or
# adopted. Only a release that current leads to is kept, and said to be.
test_first_installation_that_never_switched_is_not_called_retained() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir output
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    INSTALL_ROOT="$tmpdir/runtime" RELEASES_DIR="$tmpdir/runtime/releases" CURRENT_LINK="$tmpdir/runtime/current"
    CONFIG_DIR="$tmpdir/etc" CONFIG_FILE="$tmpdir/etc/auto_xdp.env"
    INSTALL_TRANSACTION_FILE="$CONFIG_DIR/install-transaction.json"
    PYTHON3_BIN=$(command -v python3) PRIV_MODE=root INIT_SYSTEM=none
    mkdir -p "$RELEASES_DIR" "$CONFIG_DIR"

    # The run fails between opening its transaction and the switch.
    RELEASE_NAME=first-20260105-000001-15
    RELEASE_CANDIDATE_DIR="$RELEASES_DIR/$RELEASE_NAME"
    mkdir "$RELEASE_CANDIDATE_DIR"
    begin_install_transaction || return 1
    output=$( { rollback_install_transaction; discard_uncommitted_release; } 2>&1 ) || return 1
    assert_contains "$output" "Fresh installation failed before release $RELEASE_NAME went into service." || return 1
    assert_contains "$output" "Removed $RELEASE_NAME, the release this run had staged." || return 1
    [[ "$output" != *retaining* ]] || { printf 'a removed release is said to be retained:\n%s\n' "$output"; return 1; }
    [[ ! -e "$RELEASE_CANDIDATE_DIR" ]] || { printf 'the release that never switched was kept\n'; return 1; }
    assert_file_contains "$INSTALL_TRANSACTION_FILE" '"status": "failed"' || return 1

    # After the switch it is the only runtime there is: kept, and said so.
    mkdir "$RELEASE_CANDIDATE_DIR"
    begin_install_transaction || return 1
    _atomic_runtime_link "releases/$RELEASE_NAME" "$CURRENT_LINK" || return 1
    output=$( { rollback_install_transaction; discard_uncommitted_release; } 2>&1 ) || return 1
    assert_contains "$output" "Fresh installation failed after activation; retaining coherent release $RELEASE_NAME" || return 1
    [[ -d "$RELEASE_CANDIDATE_DIR" && "$output" != *Removed* ]] || { printf 'the only runtime was removed\n'; return 1; }
    assert_file_contains "$INSTALL_TRANSACTION_FILE" '"phase": "retained_fresh"' || return 1

    # The same first installation, killed before its switch: the next run has
    # nothing to adopt and says what it removes.
    rm "$CURRENT_LINK"
    printf '{"status": "active", "phase": "switching", "previous": "", "candidate": "releases/%s", "release": "%s"}\n' \
        "$RELEASE_NAME" "$RELEASE_NAME" > "$INSTALL_TRANSACTION_FILE"
    output=$(recover_interrupted_install 2>&1) || return 1
    assert_contains "$output" "An installation was interrupted before its release went into service: $RELEASE_NAME." || return 1
    assert_contains "$output" "Removed $RELEASE_NAME, the release of an installation that did not complete." || return 1
    [[ "$output" != *Adopting* ]] || { printf 'a removed release is said to be adopted:\n%s\n' "$output"; return 1; }
    [[ ! -e "$RELEASE_CANDIDATE_DIR" ]] || { printf 'the interrupted release was kept\n'; return 1; }
    assert_file_contains "$INSTALL_TRANSACTION_FILE" '"status": "recovered"'
)

# An installer that was killed left its release behind and, at worst, current
# pointing at it. The next run recovers first. Its plan must name the rollback
# target and the removed releases the way the installation then finds them,
# and where the plan could not know, the operator is told before it goes on.
test_plan_and_result_agree_after_recovering_an_interrupted_install() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local tmpdir output plan
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    _release_history_fixture "$tmpdir"
    # Killed between pointing current at its release and saying so.
    _interrupt_switch() {
        local previous
        previous=$(readlink "$CURRENT_LINK")
        mkdir "$RELEASES_DIR/$1"
        ln -sfn "releases/$1" "$CURRENT_LINK"
        printf '{"status": "active", "phase": "switching", "previous": "%s", "candidate": "releases/%s", "release": "%s"}\n' \
            "$previous" "$1" "$1" > "$INSTALL_TRANSACTION_FILE"
    }
    local kept='this install, previous-20260104-000001-14 (rollback target), older-20260103-000001-13'

    # Root reads the transaction file, so its plan already describes the
    # recovery: the interrupted release goes first and is nobody's rollback
    # target.
    _interrupt_switch killed-20260105-000001-15
    PLAN_RELEASES=$(_preview_release_retention) || return 1
    plan=$(print_release_retention_plan "$PLAN_RELEASES") || return 1
    assert_contains "$plan" "Kept releases      $kept" || return 1
    assert_contains "$plan" 'Removed first      killed-20260105-000001-15 (left by an installation that did not complete)' || return 1
    assert_contains "$plan" 'Removed releases   2 after activation:' || return 1
    assert_eq "$(_release_names | wc -w | tr -d ' ')" 5 "a plan removes nothing" || return 1

    recover_interrupted_install > "$tmpdir/output" 2>&1 || { cat "$tmpdir/output"; return 1; }
    assert_file_contains "$tmpdir/output" "restoring releases/previous-20260104-000001-14" || return 1
    assert_file_contains "$tmpdir/output" "Removed killed-20260105-000001-15, the release of an installation that did not complete." || return 1
    assert_eq "$(readlink "$CURRENT_LINK")" releases/previous-20260104-000001-14 || return 1
    [[ ! -e "$RELEASES_DIR/killed-20260105-000001-15" ]] || { printf 'the interrupted release was kept\n'; return 1; }
    resolve_release_retention
    _release_retention_changed && { printf 'the recovery the plan described counts as a change\n'; return 1; }
    [[ "$(print_basic_info 2>/dev/null)" != *'kept releases'* ]] || { printf 'unchanged retention was repeated\n'; return 1; }

    # The installation itself, and what it reports.
    RELEASE_NAME=new-20260106-000001-16
    mkdir "$RELEASES_DIR/$RELEASE_NAME"
    begin_install_transaction || return 1
    assert_eq "$PREVIOUS_RELEASE" releases/previous-20260104-000001-14 || return 1
    _atomic_runtime_link "releases/$RELEASE_NAME" "$CURRENT_LINK" || return 1
    commit_install_transaction || return 1
    prune_old_releases_step >/dev/null 2>&1 || return 1
    assert_eq "${RELEASES_KEPT[*]}" 'new-20260106-000001-16 previous-20260104-000001-14 older-20260103-000001-13' || return 1
    IFACES=(eth9) ACTIVE_BACKEND=nftables
    sudo_axdp_command() { printf 'axdp\n'; }
    output=$(print_deployment_summary) || return 1
    assert_contains "$output" 'Previous       : releases/previous-20260104-000001-14' || return 1
    assert_contains "$output" 'Pruned releases: killed-20260105-000001-15 old-20260102-000001-12 old-20260101-000001-11' || return 1

    # The launcher recovers an interrupted switch as well and leaves the
    # release where it is; the next installation removes it.
    RELEASE_DISCARDED=""
    mkdir "$RELEASES_DIR/launcher-20260107-000001-17"
    printf '{"status": "recovered", "phase": "rolled_back", "previous": "releases/new-20260106-000001-16", "candidate": "releases/launcher-20260107-000001-17"}\n' \
        > "$INSTALL_TRANSACTION_FILE"
    recover_interrupted_install >/dev/null 2>&1 || return 1
    assert_eq "$RELEASE_DISCARDED" launcher-20260107-000001-17 || return 1
    assert_eq "$(_release_names)" 'new-20260106-000001-16 older-20260103-000001-13 previous-20260104-000001-14 ' || return 1
    # An interrupted installation whose release is in service is adopted.
    RELEASE_DISCARDED=""
    printf '{"status": "active", "phase": "backend", "previous": "releases/previous-20260104-000001-14", "candidate": "releases/new-20260106-000001-16"}\n' \
        > "$INSTALL_TRANSACTION_FILE"
    output=$(recover_interrupted_install 2>&1) || return 1
    assert_contains "$output" "Adopting coherent release after interrupted backend phase" || return 1
    [[ -d "$RELEASES_DIR/new-20260106-000001-16" ]] || { printf 'the adopted release was removed\n'; return 1; }

    # An ordinary user cannot read the transaction file. The plan is then
    # made from the directories, where the interrupted release looks like the
    # one in service; what recovery really leaves is shown, and asked about,
    # with the resolved settings.
    _skip_unless_modes_lock_out > /dev/null && return 0
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() { _as_root_over_locked "$@"; }
    _interrupt_switch killed-20260108-000001-18
    _lock_root_only "$INSTALL_TRANSACTION_FILE"
    PLAN_RELEASES=$(_preview_release_retention) || return 1
    plan=$(print_release_retention_plan "$PLAN_RELEASES") || return 1
    assert_contains "$plan" 'Kept releases      this install, killed-20260108-000001-18 (rollback target), new-20260106-000001-16' || return 1
    recover_interrupted_install >/dev/null 2>&1 || return 1
    resolve_release_retention
    _unlock_root_only
    _release_retention_changed || { printf 'a plan that recovery overtook was left standing\n'; return 1; }
    DISTRO_NAME=TestOS DISTRO_FAMILY=rpm PKG_MANAGER=dnf
    output=$(print_basic_info) || return 1
    assert_contains "$output" '  kept releases  : this install, new-20260106-000001-16 (rollback target), previous-20260104-000001-14' || return 1
    assert_contains "$output" '  pruned releases: 1 after activation:' || return 1
    assert_contains "$output" '                     older-20260103-000001-13' || return 1
    PLAN_IFACES=eth9 PLAN_POLICY=audit PLAN_GEOIP_READER=none CONFIG_POLICY_MODE=audit
    _show_where_asked() { :; }
    confirm_yes_no() { printf 'asked\n' >> "$tmpdir/questions"; return 0; }
    output=$(confirm_resolved_settings 2>&1) || return 1
    assert_contains "$output" 'differ from the approved plan' || return 1
    assert_eq "$(cat "$tmpdir/questions")" asked
)

test_installed_package_validation_rejects_missing_nested_module() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    PYTHON_LIB_DIR="$tmpdir/python"
    mkdir -p "$PYTHON_LIB_DIR"
    cp -R "$REPO_ROOT/auto_xdp" "$PYTHON_LIB_DIR/"
    cd "$REPO_ROOT" || return 1
    validate_installed_python_support_package || return 1
    mv "$PYTHON_LIB_DIR/auto_xdp/telemetry/relay_client.py" "$tmpdir/relay_client.py.saved"
    if validate_installed_python_support_package >"$tmpdir/validation.log" 2>&1; then
        printf 'installed package validation accepted a missing relay client\n'
        return 1
    fi
    assert_file_contains "$tmpdir/validation.log" "auto_xdp.telemetry.relay_client"
)

# Write a fake sudo onto PATH that logs its invocation and then runs the wrapped
# command, so escalation can be observed without real privileges.
_install_fake_sudo() {
    local bindir="$1" log="$2"
    mkdir -p "$bindir"
    cat >"$bindir/sudo" <<EOF_SUDO
#!/bin/sh
echo "sudo \$*" >> "$log"
case "\$1" in
    -v|-n) exit 0 ;;
esac
exec "\$@"
EOF_SUDO
    chmod +x "$bindir/sudo"
}

test_detect_privilege_mode_uses_sudo_when_not_root() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    # EUID is read-only in bash; sudo-mode selection is untestable as root.
    if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
        return 0
    fi

    local tmpdir
    tmpdir=$(mktemp -d)
    _install_fake_sudo "$tmpdir/bin" "$tmpdir/sudo.log"

    PRIV_MODE="unset"
    PATH="$tmpdir/bin:$BASE_PATH"
    detect_privilege_mode >/dev/null 2>&1 || return 1
    assert_eq "$PRIV_MODE" "sudo"
)

test_detect_privilege_mode_fails_without_root_or_sudo() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    # EUID is read-only in bash; the no-root-no-sudo case is untestable as root.
    if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
        return 0
    fi

    local tmpdir
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/bin"

    # die exits the shell, so isolate detect_privilege_mode in a nested subshell.
    ( PATH="$tmpdir/bin"; detect_privilege_mode ) >/dev/null 2>&1
    assert_eq "$?" "1"
)

test_as_root_runs_directly_when_root() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _install_fake_sudo "$tmpdir/bin" "$tmpdir/sudo.log"

    PRIV_MODE="root"
    PATH="$tmpdir/bin:$BASE_PATH"
    as_root touch "$tmpdir/marker" || return 1
    [[ -f "$tmpdir/marker" ]] || { printf 'command did not run\n'; return 1; }
    [[ ! -f "$tmpdir/sudo.log" ]] || { printf 'sudo was used in root mode\n'; return 1; }
)

test_as_root_escalates_in_sudo_mode() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _install_fake_sudo "$tmpdir/bin" "$tmpdir/sudo.log"

    PRIV_MODE="sudo"
    PATH="$tmpdir/bin:$BASE_PATH"
    as_root touch "$tmpdir/marker" || return 1
    [[ -f "$tmpdir/marker" ]] || { printf 'command did not run\n'; return 1; }
    assert_file_contains "$tmpdir/sudo.log" "sudo touch"
)

test_can_write_path_detects_unwritable_destinations() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    # Root writes through chmod 000; the unwritable case is untestable as root.
    if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
        return 0
    fi

    local tmpdir
    tmpdir=$(mktemp -d)

    # Writable directory -> new file is creatable without escalation.
    _can_write_path "$tmpdir/new" || { printf 'expected writable\n'; return 1; }

    # Unwritable parent -> escalation required.
    local locked="$tmpdir/locked"
    mkdir -p "$locked"
    chmod 000 "$locked"
    local rc=0
    _can_write_path "$locked/file" || rc=$?
    chmod 700 "$locked"
    assert_eq "$rc" "1" "unwritable parent"
)

test_write_file_writes_content_without_escalation() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _install_fake_sudo "$tmpdir/bin" "$tmpdir/sudo.log"

    PRIV_MODE="sudo"
    PATH="$tmpdir/bin:$BASE_PATH"
    printf 'hello\n' | write_file "$tmpdir/nested/out.txt" || return 1
    assert_file_contains "$tmpdir/nested/out.txt" "hello" || return 1
    [[ ! -f "$tmpdir/sudo.log" ]] || { printf 'unexpected escalation for writable dest\n'; return 1; }
)

test_priv_init_is_noop_when_root() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _install_fake_sudo "$tmpdir/bin" "$tmpdir/sudo.log"

    PRIV_MODE="root"
    PRIV_PRIMED=0
    PATH="$tmpdir/bin:$BASE_PATH"
    priv_init || return 1
    [[ ! -f "$tmpdir/sudo.log" ]] || { printf 'sudo invoked while root\n'; return 1; }
)

test_priv_init_primes_sudo_once() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _install_fake_sudo "$tmpdir/bin" "$tmpdir/sudo.log"

    PRIV_MODE="sudo"
    PRIV_PRIMED=0
    PATH="$tmpdir/bin:$BASE_PATH"
    priv_init || return 1
    _stop_priv_keepalive
    assert_eq "$PRIV_PRIMED" "1" || return 1
    assert_file_contains "$tmpdir/sudo.log" "sudo -v"
)

# --- Root-only paths seen from an ordinary user's installer run -------------
#
# The installed tree is modelled with paths this user owns but has locked with
# chmod 000; _as_root_over_locked lifts the lock for the duration of one
# command. Only code that goes through as_root can therefore see or read them,
# exactly like 0600 root:root files under sudo.
_LOCKED_PATHS=()
_LOCKED_LOG=""

# Lock children before their parents: a locked directory can no longer be
# descended into.
_lock_root_only() {
    local path
    # A test that returns early must not leave chmod-000 paths behind. The
    # installer's own exit handler still runs first, with the exit status.
    trap '_cleanup_on_exit; _unlock_root_only' EXIT
    for path in "$@"; do
        _LOCKED_PATHS+=("$path")
        chmod 000 "$path" || return 1
    done
}

_unlock_root_only() {
    local i
    for ((i = ${#_LOCKED_PATHS[@]} - 1; i >= 0; i--)); do
        chmod u+rwx "${_LOCKED_PATHS[$i]}"
    done
    return 0
}

_relock_root_only() {
    local path
    for path in ${_LOCKED_PATHS[@]+"${_LOCKED_PATHS[@]}"}; do
        chmod 000 "$path"
    done
}

_as_root_over_locked() {
    local rc=0
    printf '%s\n' "$*" >> "$_LOCKED_LOG"
    _unlock_root_only
    "$@" || rc=$?
    _relock_root_only
    return "$rc"
}

# Permission bits do not lock out root, nor an ordinary user that holds
# CAP_DAC_OVERRIDE, so a root-only path cannot be modelled there. Probed with
# a real open instead of read off EUID.
_skip_unless_modes_lock_out() {
    local probe
    probe=$(mktemp) || return 1
    chmod 000 "$probe"
    if ! { : < "$probe"; } 2>/dev/null; then
        rm -f "$probe"
        return 1
    fi
    rm -f "$probe"
    printf 'SKIP: permission bits do not lock this user out (root or CAP_DAC_OVERRIDE); a root-only path cannot be modelled\n'
}

_file_mode() {
    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}

test_priv_helpers_reach_root_only_paths_only_through_as_root() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir copy="" same=""
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() { _as_root_over_locked "$@"; }
    mkdir "$tmpdir/etc"
    printf 'secret\n' > "$tmpdir/etc/state"
    printf 'public\n' > "$tmpdir/public"
    _lock_root_only "$tmpdir/etc/state" "$tmpdir/etc"

    # What the caller can see or read costs no escalation.
    priv_test -f "$tmpdir/public" || return 1
    assert_eq "$(priv_cat "$tmpdir/public")" "public" || return 1
    priv_readable_path "$tmpdir/public" same || return 1
    assert_eq "$same" "$tmpdir/public" || return 1
    [[ ! -e "$_LOCKED_LOG" ]] || { printf 'escalated for a readable path\n'; return 1; }

    [[ ! -e "$tmpdir/etc/state" ]] || { printf 'fixture is not locked\n'; return 1; }
    priv_test -f "$tmpdir/etc/state" || { printf 'root-only file reported missing\n'; return 1; }
    if priv_test -e "$tmpdir/etc/absent"; then printf 'absent file reported present\n'; return 1; fi
    assert_eq "$(priv_cat "$tmpdir/etc/state")" "secret" || return 1
    priv_readable_path "$tmpdir/etc/state" copy || return 1
    [[ "$copy" != "$tmpdir/etc/state" ]] || return 1
    assert_eq "$(cat "$copy")" "secret" || return 1
    _unlock_root_only
)

# The candidate holds the content of a 0600 root:root config. It must be
# owner-only from the moment it exists, in a directory nobody else can enter.
test_prepare_candidate_config_copies_root_only_config_privately() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir private_dir
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    CONFIG_DIR="$tmpdir/etc"
    SOURCE_ROOT="$REPO_ROOT"
    mkdir "$CONFIG_DIR"
    printf '[policy]\nmode="audit"\n# operator secret\n' > "$CONFIG_DIR/config.toml"
    _lock_root_only "$CONFIG_DIR/config.toml" "$CONFIG_DIR"
    # Record what exists in the private directory while "root" is reading:
    # the destination is already there, and must already be owner-only.
    as_root() {
        if [[ -n "${SETUP_PRIVATE_DIR:-}" ]]; then
            local entry
            for entry in "$SETUP_PRIVATE_DIR" "$SETUP_PRIVATE_DIR"/*; do
                [[ -e "$entry" ]] && printf '%s %s\n' "$(_file_mode "$entry")" "$entry" >> "$tmpdir/modes-during-read.log"
            done
        fi
        _as_root_over_locked "$@"
    }

    # The permissions must not depend on a friendly umask.
    umask 000
    prepare_candidate_config || { printf 'candidate validation failed for a root-only config\n'; return 1; }
    umask 022

    assert_file_contains "$_LOCKED_LOG" "cat $CONFIG_DIR/config.toml" || return 1
    assert_file_contains "$CANDIDATE_TOML_CONFIG" "# operator secret" || return 1
    private_dir=$(dirname "$CANDIDATE_TOML_CONFIG")
    assert_eq "$private_dir" "$SETUP_PRIVATE_DIR" || return 1
    [[ -O "$private_dir" ]] || { printf 'private directory is not owned by the caller\n'; return 1; }
    assert_eq "$(_file_mode "$private_dir")" "700" "private directory" || return 1
    assert_eq "$(_file_mode "$CANDIDATE_TOML_CONFIG")" "600" "candidate" || return 1
    assert_file_contains "$tmpdir/modes-during-read.log" "700 $private_dir" || return 1
    assert_file_contains "$tmpdir/modes-during-read.log" "600 $CANDIDATE_TOML_CONFIG" || return 1
    if grep -v -e '^700 ' -e '^600 ' "$tmpdir/modes-during-read.log"; then
        printf 'a private path was group/world accessible while root-only content was copied\n'
        return 1
    fi
    _unlock_root_only

    # An invalid installed config is still rejected, not mistaken for absent.
    printf '[icmp]\nenabled = true\n' > "$CONFIG_DIR/config.toml"
    _relock_root_only
    if prepare_candidate_config >"$tmpdir/error" 2>&1; then
        printf 'invalid root-only config was accepted\n'
        return 1
    fi
    _unlock_root_only
    assert_file_contains "$tmpdir/error" 'Unsupported module configuration'
)

# A private directory that vanished during a long run (a temporary-files
# cleaner) is made again, as private as the first one.
test_priv_private_file_recreates_a_vanished_private_dir() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local first="" second="" first_dir
    priv_private_file first || return 1
    first_dir="$SETUP_PRIVATE_DIR"
    rm -rf "$first_dir"

    umask 000
    priv_private_file second || { printf 'no private file after the directory vanished\n'; return 1; }
    umask 022
    [[ -f "$second" ]] || return 1
    assert_eq "$(dirname "$second")" "$SETUP_PRIVATE_DIR" || return 1
    assert_eq "$(_file_mode "$SETUP_PRIVATE_DIR")" "700" "private directory" || return 1
    assert_eq "$(_file_mode "$second")" "600" "private file"
)

test_private_copies_are_removed_on_every_exit_path() (
    local tmpdir how status
    tmpdir=$(mktemp -d)
    mkdir "$tmpdir/etc"
    printf '[policy]\nmode="audit"\n' > "$tmpdir/etc/config.toml"

    for how in success die signal invalid; do
        : > "$tmpdir/paths"
        [[ "$how" != invalid ]] || printf '[icmp]\nenabled = true\n' > "$tmpdir/etc/config.toml"
        # The braces keep bash's "Terminated" notice out of the test output.
        { "$BASH" -c '
            source "$1/setup_xdp.sh"
            set +e
            CONFIG_DIR="$2/etc"
            SOURCE_ROOT="$1"
            prepare_candidate_config >/dev/null 2>&1
            status=$?
            priv_private_file other
            printf "%s\n%s\n" "$SETUP_PRIVATE_DIR" "$other" > "$2/paths"
            case "$3" in
                success) [[ $status -eq 0 && -s "$CANDIDATE_TOML_CONFIG" ]] || exit 9; exit 0 ;;
                die) die "simulated failure" ;;
                signal) kill -TERM $$; sleep 5 ;;
                invalid) [[ $status -ne 0 ]] || exit 9; exit 1 ;;
            esac
        ' bash "$REPO_ROOT" "$tmpdir" "$how" >/dev/null 2>&1; } 2>/dev/null
        status=$?
        [[ $status -ne 9 ]] || { printf '%s: unexpected candidate validation result\n' "$how"; return 1; }

        local private_dir other
        private_dir=$(sed -n '1p' "$tmpdir/paths")
        other=$(sed -n '2p' "$tmpdir/paths")
        [[ -n "$private_dir" && "$other" == "$private_dir"/* ]] \
            || { printf '%s: no private copy was made\n' "$how"; return 1; }
        [[ ! -e "$private_dir" ]] || { printf '%s: private directory left behind: %s\n' "$how" "$private_dir"; return 1; }
    done
)

# The exit handler removes SETUP_PRIVATE_DIR recursively. A value inherited
# from the environment is not the installer's to remove, including on an exit
# that happens before the setup libraries are loaded.
test_exit_never_removes_an_inherited_private_dir() (
    local tmpdir status
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/installer" "$tmpdir/bin" "$tmpdir/keep"
    : > "$tmpdir/keep/file"
    # Alone in its directory the installer has to download its libraries; the
    # failing download ends the run right after the exit handler is installed.
    cp "$REPO_ROOT/setup_xdp.sh" "$tmpdir/installer/setup_xdp.sh"
    printf '#!/bin/sh\nexit 22\n' > "$tmpdir/bin/curl"
    chmod +x "$tmpdir/bin/curl"

    ( cd "$tmpdir/installer" && env PATH="$tmpdir/bin:$BASE_PATH" SETUP_PRIVATE_DIR="$tmpdir/keep" \
        "$BASH" "$tmpdir/installer/setup_xdp.sh" --check-env ) > "$tmpdir/output" 2>&1
    status=$?
    assert_eq "$status" "1" "$(cat "$tmpdir/output")" || return 1
    assert_file_contains "$tmpdir/output" "Failed to load lib/setup/core.sh" || return 1
    [[ -f "$tmpdir/keep/file" ]] || { printf 'a directory named by the environment was removed\n'; return 1; }
)

# A run that dies while the release is being staged must not leave the staging
# directory behind, even when only root can see it (strict umask).
test_exit_removes_staging_release_only_root_can_see() (
    local tmpdir
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/releases/.staging-candidate"
    _skip_unless_modes_lock_out && return 0
    chmod 000 "$tmpdir/releases"

    "$BASH" -c '
        source "$1/setup_xdp.sh"
        set +e
        PRIV_MODE="sudo"
        releases="$2/releases"
        as_root() { chmod u+rwx "$releases"; "$@"; }
        RELEASE_CANDIDATE_DIR="$releases/.staging-candidate"
        exit 1
    ' bash "$REPO_ROOT" "$tmpdir" >/dev/null 2>&1
    chmod u+rwx "$tmpdir/releases"
    [[ ! -e "$tmpdir/releases/.staging-candidate" ]] \
        || { printf 'staging directory in a root-only tree was left behind\n'; return 1; }
)

test_load_effective_config_reads_root_only_config() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() { _as_root_over_locked "$@"; }
    TOML_CONFIG="$tmpdir/etc/config.toml"
    mkdir "$tmpdir/etc"
    printf '[interfaces]\nmode = "explicit"\ninclude = ["eth7"]\nexclude = ["eth9"]\nallow_container = true\nxdp_mode = "generic"\n' > "$TOML_CONFIG"
    _lock_root_only "$TOML_CONFIG" "$tmpdir/etc"

    load_effective_config || return 1
    _unlock_root_only
    assert_eq "$INTERFACE_POLICY_PRESENT" "1" "an unreadable config must not read as an empty policy" || return 1
    assert_eq "$INTERFACE_CONFIG_MODE" "explicit" || return 1
    assert_eq "${INTERFACE_CONFIG_INCLUDE[*]}" "eth7" || return 1
    assert_eq "${INTERFACE_CONFIG_EXCLUDE[*]}" "eth9" || return 1
    assert_eq "$INTERFACE_ALLOW_CONTAINER" "1" || return 1
    assert_eq "$INTERFACE_XDP_MODE" "generic"
)

test_reuse_installed_ifaces_reads_root_only_env() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() { _as_root_over_locked "$@"; }
    CONFIG_FILE="$tmpdir/etc/auto_xdp.env"
    mkdir "$tmpdir/etc"
    printf 'IFACES="eth7 eth8"\nSYNC_SCRIPT="/x"\nIFACES="stale"\n' > "$CONFIG_FILE"
    _lock_root_only "$CONFIG_FILE" "$tmpdir/etc"
    ip() { [[ "$*" == "link show eth7" || "$*" == "link show eth8" ]]; }
    IFACES=()

    _reuse_installed_ifaces || { printf 'saved interfaces of a root-only env file were ignored\n'; return 1; }
    _unlock_root_only
    assert_eq "${IFACES[*]}" "eth7 eth8" || return 1
    assert_eq "$IFACE_SOURCE" "existing install"
)

test_recover_interrupted_install_reads_root_only_transaction() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() { _as_root_over_locked "$@"; }
    INSTALL_ROOT="$tmpdir/runtime"
    CURRENT_LINK="$INSTALL_ROOT/current"
    INSTALL_TRANSACTION_FILE="$tmpdir/etc/install-transaction.json"
    mkdir -p "$INSTALL_ROOT/releases/previous" "$tmpdir/etc"
    printf '{"status":"active","phase":"switching","previous":"releases/previous","candidate":"releases/candidate"}\n' \
        > "$INSTALL_TRANSACTION_FILE"
    _lock_root_only "$INSTALL_TRANSACTION_FILE" "$tmpdir/etc" "$INSTALL_ROOT/releases"
    _atomic_runtime_link() { printf 'link %s %s\n' "$1" "$2" >> "$tmpdir/recovery.log"; }
    _transition_update() { printf 'transition %s\n' "$*" >> "$tmpdir/recovery.log"; }

    recover_interrupted_install >/dev/null 2>&1 || return 1
    _unlock_root_only
    assert_file_contains "$tmpdir/recovery.log" "link releases/previous $CURRENT_LINK" \
        "an unreadable transaction file must not read as no transaction" || return 1
    assert_file_contains "$tmpdir/recovery.log" "transition --status recovered --phase rolled_back"
)

# Recovery runs before the source tree is staged, so the Python helper has to
# come from the checkout the installer was started from, not from whatever
# directory the caller happens to be in. Nothing is stubbed below as_root.
test_recover_interrupted_install_runs_from_any_working_directory() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    as_root() { "$@"; }
    INSTALL_ROOT="$tmpdir/runtime"
    CURRENT_LINK="$INSTALL_ROOT/current"
    INSTALL_TRANSACTION_FILE="$tmpdir/etc/install-transaction.json"
    mkdir -p "$INSTALL_ROOT/releases/previous" "$INSTALL_ROOT/releases/candidate" \
        "$tmpdir/etc" "$tmpdir/elsewhere"
    ln -s releases/candidate "$CURRENT_LINK"
    printf '{"status":"active","phase":"switching","previous":"releases/previous","candidate":"releases/candidate"}\n' \
        > "$INSTALL_TRANSACTION_FILE"
    # A local run this early: no staged source yet.
    assert_eq "${SOURCE_ROOT:-}" "" "source tree is not staged yet" || return 1
    assert_eq "$BOOTSTRAP_LOCAL_ROOT" "$REPO_ROOT" || return 1
    # A copy of the package installed for this interpreter would hide a lookup
    # relative to the working directory, so the search path is recorded too.
    mkdir "$tmpdir/bin"
    printf '#!/bin/sh\nprintf "%%s\\n" "${PYTHONPATH:-}" >> "%s"\nexec "%s" "$@"\n' \
        "$tmpdir/pythonpath.log" "$(command -v python3)" > "$tmpdir/bin/python3"
    chmod +x "$tmpdir/bin/python3"
    PYTHON3_BIN="$tmpdir/bin/python3"
    unset PYTHONPATH
    cd "$tmpdir/elsewhere" || return 1

    recover_interrupted_install >"$tmpdir/output" 2>&1 \
        || { printf 'recovery failed outside the checkout:\n'; cat "$tmpdir/output"; return 1; }
    assert_eq "$(readlink "$CURRENT_LINK")" "releases/previous" || return 1
    assert_file_contains "$INSTALL_TRANSACTION_FILE" '"status": "recovered"' || return 1
    assert_file_contains "$INSTALL_TRANSACTION_FILE" '"phase": "rolled_back"' || return 1
    assert_file_contains "$tmpdir/pythonpath.log" "$REPO_ROOT" || return 1
    local searched
    while IFS= read -r searched; do
        case "$searched" in
            ""|"$REPO_ROOT") ;;
            *) printf 'the install-state helper was searched for in: %s\n' "$searched"; return 1 ;;
        esac
    done < "$tmpdir/pythonpath.log"
)

# Root sees the file but the read itself fails (sudo refuses the command, the
# temporary directory is full). That must stop the run: carrying on would treat
# the interface policy or an interrupted switch as absent.
test_failed_read_of_root_only_state_stops_the_run() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir output status
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() {
        [[ "$1" == test ]] || return 1
        _as_root_over_locked "$@"
    }
    TOML_CONFIG="$tmpdir/etc/config.toml"
    INSTALL_TRANSACTION_FILE="$tmpdir/etc/install-transaction.json"
    mkdir "$tmpdir/etc"
    printf '[interfaces]\nmode = "explicit"\ninclude = ["eth7"]\n' > "$TOML_CONFIG"
    printf '{"status":"active","phase":"backend"}\n' > "$INSTALL_TRANSACTION_FILE"
    _lock_root_only "$TOML_CONFIG" "$INSTALL_TRANSACTION_FILE"
    _transition_update() { printf 'transition %s\n' "$*" >> "$tmpdir/recovery.log"; }

    output=$( (load_effective_config; printf 'continued with policy_present=%s\n' "$INTERFACE_POLICY_PRESENT") 2>&1 )
    status=$?
    assert_eq "$status" "1" "$output" || return 1
    assert_contains "$output" "Could not read $TOML_CONFIG" || return 1

    output=$( (recover_interrupted_install; printf 'continued\n') 2>&1 )
    status=$?
    assert_eq "$status" "1" "$output" || return 1
    assert_contains "$output" "Could not read $INSTALL_TRANSACTION_FILE" || return 1
    [[ ! -e "$tmpdir/recovery.log" ]] || { printf 'recovery acted on a transaction it could not read\n'; return 1; }

    # The same holds where the function reports the failure to its caller: a
    # backend recorded as the default, per-interface state dropped, or a
    # transaction opened with nothing to restore the env file from.
    CONFIG_DIR="$tmpdir/etc"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    PYTHON_LIB_DIR="$REPO_ROOT"
    PYTHON3_BIN="$(command -v python3)"
    IFACES=(eth7)
    RELEASE_NAME="candidate"
    if write_config >/dev/null 2>&1; then
        printf 'write_config carried on without the config it could not read\n'
        return 1
    fi
    [[ ! -e "$CONFIG_FILE" ]] || { printf 'an env file was written from an unread config\n'; return 1; }

    SOURCE_ROOT="$REPO_ROOT"
    MACHINE_STATE="$tmpdir/etc/machine-state.json"
    MACHINE_STATE_CANDIDATE=""
    IFACE_SOURCE="arguments"
    printf '{"schema": 1, "interfaces": {"eth7": {"xdp_mode": "generic", "last_program_id": 41}}}\n' > "$MACHINE_STATE"
    _lock_root_only "$MACHINE_STATE"
    ip() { echo '[{"ifname":"eth7","link_type":"ether","flags":["UP"]}]'; }
    if _stage_machine_interface_state >/dev/null 2>&1; then
        printf 'machine state was staged without the previous state it could not read\n'
        return 1
    fi
    assert_eq "$MACHINE_STATE_CANDIDATE" "" || return 1

    INSTALL_ROOT="$tmpdir/runtime"
    RELEASES_DIR="$INSTALL_ROOT/releases"
    CURRENT_LINK="$INSTALL_ROOT/current"
    mkdir -p "$RELEASES_DIR/previous"
    ln -s releases/previous "$CURRENT_LINK"
    printf 'RUNTIME_GENERATION="previous"\n' > "$CONFIG_FILE"
    _lock_root_only "$CONFIG_FILE"
    if begin_install_transaction >/dev/null 2>&1; then
        printf 'a transaction was opened without a copy of the env file to roll back to\n'
        return 1
    fi
    _unlock_root_only
    assert_eq "$PREVIOUS_RELEASE" "releases/previous" || return 1
    [[ ! -e "$tmpdir/recovery.log" ]] || { printf 'a transaction was recorded after a failed read\n'; return 1; }
)

test_existing_install_detected_sees_root_only_tree() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() { _as_root_over_locked "$@"; }
    CONFIG_DIR="$tmpdir/etc"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    AXDP_CMD="$tmpdir/bin/axdp"
    CURRENT_LINK="$tmpdir/runtime/current"
    INIT_SYSTEM="none"
    mkdir "$CONFIG_DIR"

    if existing_install_detected; then printf 'empty tree reported as an install\n'; return 1; fi
    printf '[policy]\nmode="audit"\n' > "$CONFIG_DIR/config.toml"
    _lock_root_only "$CONFIG_DIR"
    existing_install_detected || { printf 'install hidden behind a root-only directory was missed\n'; return 1; }
    _unlock_root_only
)

test_write_config_resolves_backend_from_root_only_config() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() { _as_root_over_locked "$@"; }
    CONFIG_DIR="$tmpdir/etc"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
    TOML_CONFIG="$CONFIG_DIR/config.toml"
    PYTHON_LIB_DIR="$REPO_ROOT"
    PYTHON3_BIN="$(command -v python3)"
    IFACES=(eth0)
    RELEASE_NAME="test-release"
    mkdir "$CONFIG_DIR"
    printf '[daemon]\npreferred_backend = "nftables"\n' > "$TOML_CONFIG"
    _lock_root_only "$TOML_CONFIG"

    write_config || return 1
    assert_eq "$REQUESTED_BACKEND" "nftables" || return 1
    assert_file_contains "$CONFIG_FILE" 'PREFERRED_BACKEND="nftables"' \
        "an unreadable config must not record the default backend" || return 1

    # A strict umask hides the directory too: the config is then invisible to
    # the caller, and must still not be taken for absent.
    _lock_root_only "$CONFIG_DIR"
    REQUESTED_BACKEND=""
    write_config || return 1
    assert_eq "$REQUESTED_BACKEND" "nftables" "config behind a root-only directory" || return 1

    # A strict umask leaves the installed package to root as well. The parser
    # then has to come from the staged source: an import that fails makes the
    # resolver answer with the default.
    local seen="$tmpdir/python-root"
    _auto_xdp_resolve_preferred_backend() { printf '%s\n' "$PYTHON_LIB_DIR" > "$seen"; printf 'auto\n'; }
    PYTHON_LIB_DIR="$tmpdir/runtime/python"
    SOURCE_ROOT="$REPO_ROOT"
    mkdir -p "$PYTHON_LIB_DIR/auto_xdp"
    : > "$PYTHON_LIB_DIR/auto_xdp/config.py"
    write_config || return 1
    assert_eq "$(cat "$seen")" "$PYTHON_LIB_DIR" "a readable installed package is the one used" || return 1
    _lock_root_only "$tmpdir/runtime"
    write_config || return 1
    _unlock_root_only
    assert_eq "$(cat "$seen")" "$REPO_ROOT" "an installed package only root can read" || return 1
    assert_eq "$PYTHON_LIB_DIR" "$tmpdir/runtime/python" "the payload context must be left alone"
)

test_install_toml_config_preserves_config_behind_root_only_directory() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir backup
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() {
        [[ "$1" != chown ]] || { printf '%s\n' "$*" >> "$_LOCKED_LOG"; return 0; }
        _as_root_over_locked "$@"
    }
    CONFIG_DIR="$tmpdir/etc"
    mkdir "$CONFIG_DIR"
    printf 'user_setting = 1\n' > "$CONFIG_DIR/config.toml"
    _lock_root_only "$CONFIG_DIR"
    fetch_local_or_remote() { printf 'repo_default = 1\n' > "$3"; }

    install_toml_config >/dev/null || return 1
    _unlock_root_only
    assert_file_contains "$CONFIG_DIR/config.toml" "user_setting = 1" || return 1
    backup=$(find "$CONFIG_DIR/backups" -type f -name 'config.toml.*' | head -n 1)
    [[ -n "$backup" ]] || { printf 'hidden existing config was treated as a fresh install: no backup\n'; return 1; }
    assert_file_contains "$backup" "user_setting = 1"
)

test_install_transaction_reads_previous_release_and_env_as_root() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() { _as_root_over_locked "$@"; }
    INSTALL_ROOT="$tmpdir/runtime"
    RELEASES_DIR="$INSTALL_ROOT/releases"
    CURRENT_LINK="$INSTALL_ROOT/current"
    CONFIG_FILE="$tmpdir/etc/auto_xdp.env"
    RELEASE_NAME="candidate"
    mkdir -p "$RELEASES_DIR/previous" "$tmpdir/etc"
    ln -s releases/previous "$CURRENT_LINK"
    printf 'RUNTIME_GENERATION="previous"\n' > "$CONFIG_FILE"
    # The env file is always 0600; a strict umask hides whole directories.
    _lock_root_only "$CONFIG_FILE" "$tmpdir/etc" "$INSTALL_ROOT"
    _transition_update() { printf '%s\n' "$*" > "$tmpdir/transition.log"; }

    begin_install_transaction || return 1
    assert_eq "$PREVIOUS_RELEASE" "releases/previous" \
        "a hidden current link must not read as a fresh install" || return 1
    assert_file_contains "$tmpdir/transition.log" "--previous releases/previous" || return 1
    assert_file_contains "$PREVIOUS_ENV_CONFIG" 'RUNTIME_GENERATION="previous"' || return 1
    assert_eq "$(dirname "$PREVIOUS_ENV_CONFIG")" "$SETUP_PRIVATE_DIR" || return 1
    assert_eq "$(_file_mode "$SETUP_PRIVATE_DIR")" "700" || return 1
    assert_eq "$(_file_mode "$PREVIOUS_ENV_CONFIG")" "600" || return 1

    # Rollback finds the hidden previous release and restores its env file.
    _atomic_runtime_link() { printf 'link %s\n' "$1" >> "$tmpdir/rollback.log"; }
    _restart_previous_service() { :; }
    INIT_SYSTEM="none"
    rollback_install_transaction >/dev/null 2>&1 || return 1
    _unlock_root_only
    assert_file_contains "$tmpdir/rollback.log" "link releases/previous" || return 1
    assert_file_contains "$CONFIG_FILE" 'RUNTIME_GENERATION="previous"' || return 1

    # A link that names the release by its absolute path resolves the same way.
    rm "$CURRENT_LINK"
    ln -s "$RELEASES_DIR/previous" "$CURRENT_LINK"
    _relock_root_only
    _resolve_previous_release
    _unlock_root_only
    assert_eq "$PREVIOUS_RELEASE" "releases/previous" "absolute current link in a root-only tree"
)

# The copy of the previous env file lives in the private directory, and the
# exit handler removes that directory: the rollback has to come first.
test_exit_rollback_restores_env_before_private_copies_are_removed() (
    local tmpdir status private_dir previous_env
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/runtime/releases/previous" "$tmpdir/etc"
    ln -s releases/previous "$tmpdir/runtime/current"
    printf 'RUNTIME_GENERATION="previous"\n' > "$tmpdir/etc/auto_xdp.env"

    "$BASH" -c '
        source "$1/setup_xdp.sh"
        set +e
        work="$2"
        as_root() { "$@"; }
        INSTALL_ROOT="$work/runtime"
        RELEASES_DIR="$INSTALL_ROOT/releases"
        CURRENT_LINK="$INSTALL_ROOT/current"
        CONFIG_FILE="$work/etc/auto_xdp.env"
        RELEASE_NAME="candidate"
        INIT_SYSTEM="none"
        _atomic_runtime_link() { printf "link %s\n" "$1" >> "$work/rollback.log"; }
        _transition_update() { :; }
        _restart_previous_service() { :; }
        begin_install_transaction || exit 9
        printf "%s\n%s\n" "$SETUP_PRIVATE_DIR" "$PREVIOUS_ENV_CONFIG" > "$work/paths"
        printf "RUNTIME_GENERATION=\"candidate\"\n" > "$CONFIG_FILE"
        exit 1
    ' bash "$REPO_ROOT" "$tmpdir" >/dev/null 2>&1
    status=$?
    assert_eq "$status" "1" "installer exit status" || return 1

    private_dir=$(sed -n '1p' "$tmpdir/paths")
    previous_env=$(sed -n '2p' "$tmpdir/paths")
    [[ -n "$private_dir" && "$previous_env" == "$private_dir"/* ]] \
        || { printf 'the previous env file was not copied into the private directory\n'; return 1; }
    assert_file_contains "$tmpdir/rollback.log" "link releases/previous" || return 1
    assert_file_contains "$tmpdir/etc/auto_xdp.env" 'RUNTIME_GENERATION="previous"' \
        "the exit handler must roll back before it removes the private copies" || return 1
    [[ ! -e "$private_dir" ]] || { printf 'private directory left behind: %s\n' "$private_dir"; return 1; }
)

test_stage_machine_state_reads_root_only_previous_state() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    _skip_unless_modes_lock_out && return 0

    local tmpdir
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() { _as_root_over_locked "$@"; }
    SOURCE_ROOT="$REPO_ROOT"
    MACHINE_STATE="$tmpdir/etc/machine-state.json"
    mkdir "$tmpdir/etc"
    printf '{"schema": 1, "interfaces": {"eth7": {"xdp_mode": "generic", "last_program_id": 41}}}\n' > "$MACHINE_STATE"
    _lock_root_only "$tmpdir/etc"
    IFACES=(eth7)
    IFACE_SOURCE="arguments"
    ip() { echo '[{"ifname":"eth7","link_type":"ether","flags":["UP"]}]'; }

    _stage_machine_interface_state || return 1
    _unlock_root_only
    assert_file_contains "$MACHINE_STATE_CANDIDATE" '"last_program_id": 41' \
        "per-interface state behind a root-only directory must be carried over"
)

test_release_validation_follows_root_only_release() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir release required script
    tmpdir=$(mktemp -d)
    _LOCKED_LOG="$tmpdir/as-root.log"
    as_root() { _as_root_over_locked "$@"; }
    release="$tmpdir/release"
    for required in python/auto_xdp/__init__.py python/auto_xdp/install_state.py python/auto_xdp/xdp_link.py \
            python/auto_xdp/default_config.toml bpf/include/common.h bpf/include/counters.h \
            bpf/include/telemetry.h bpf/include/icmp_ct_tuple.h handlers/minecraft_handler.o \
            handlers/icmp_handler.o handlers/axdp_icmp.c handlers/Kbuild handlers/Makefile.kmod \
            tc_egress_dispatch.o xdp_required_maps.txt xdp_map_abi.txt auto_xdp_bpf_helpers.py \
            xdp_port_sync.py pkt_relay.py release.json; do
        mkdir -p "$release/$(dirname "$required")"
        : > "$release/$required"
    done
    printf 'true\n' > "$release/auto_xdp_start.sh"
    printf 'true\n' > "$release/auto_xdp_runtime_common.sh"
    printf 'true\n' > "$release/axdp"
    rm -rf "$release/python/auto_xdp"
    cp -R "$REPO_ROOT/auto_xdp" "$release/python/auto_xdp"
    # A release the caller can read is checked by the caller: no sudo, and the
    # same Python interpreter and environment as the rest of the run.
    validate_runtime_release "$release" || { printf 'a readable release failed validation\n'; return 1; }
    for script in auto_xdp_start.sh auto_xdp_runtime_common.sh axdp; do
        printf 'if then\n' > "$release/$script"
        if validate_runtime_release "$release" >/dev/null 2>&1; then
            printf 'a syntax error in %s was accepted\n' "$script"
            return 1
        fi
        printf 'true\n' > "$release/$script"
    done
    [[ ! -e "$_LOCKED_LOG" ]] \
        || { printf 'a readable release was validated through as_root:\n'; cat "$_LOCKED_LOG"; return 1; }

    _skip_unless_modes_lock_out && return 0
    # What "sudo mkdir" leaves behind for an invoking user with umask 077.
    _lock_root_only "$release"

    validate_runtime_release "$release" || { printf 'a release only root can read failed validation\n'; return 1; }
    for script in auto_xdp_start.sh auto_xdp_runtime_common.sh axdp; do
        assert_file_contains "$_LOCKED_LOG" "bash -n $release/$script" || return 1
    done
    assert_file_contains "$_LOCKED_LOG" "env PYTHONPATH=$release/python" || return 1

    # Still a real check: a broken launcher is rejected.
    _unlock_root_only
    printf 'if then\n' > "$release/auto_xdp_start.sh"
    _relock_root_only
    if validate_runtime_release "$release" >/dev/null 2>&1; then
        printf 'a syntax error in a root-only release was accepted\n'
        return 1
    fi
    _unlock_root_only
)

# Root writes the result file. In a shared sticky directory the kernel
# (fs.protected_regular) refuses root an O_CREAT open of a user's file.
test_backend_phase_result_file_is_private() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir result_file
    tmpdir=$(mktemp -d)
    SOURCE_ROOT="$tmpdir/source"
    RELEASE_NAME="test-release"
    PRIV_MODE="sudo"
    PREFER_REMOTE_SOURCES=0
    IFACES=(eth0)
    FORCE=0
    _resolve_self_path() { printf '%s' "$tmpdir/setup_xdp.sh"; }
    as_root() {
        local previous="" arg
        for arg in "$@"; do
            if [[ "$previous" == "--result-file" ]]; then
                printf '%s\n' "$arg" > "$tmpdir/result-file"
                printf '%s %s\n' "$(_file_mode "$(dirname "$arg")")" "$(_file_mode "$arg")" > "$tmpdir/result-modes"
                printf 'ACTIVE_BACKEND=%q\n' "xdp" > "$arg"
                break
            fi
            previous="$arg"
        done
    }

    umask 000
    ACTIVE_BACKEND="nftables"
    run_backend_phase_dispatch || return 1
    umask 022
    assert_eq "$ACTIVE_BACKEND" "xdp" || return 1
    result_file=$(cat "$tmpdir/result-file")
    assert_eq "$(dirname "$result_file")" "$SETUP_PRIVATE_DIR" || return 1
    [[ ! -k "$SETUP_PRIVATE_DIR" ]] || { printf 'result file sits in a sticky directory\n'; return 1; }
    assert_eq "$(cat "$tmpdir/result-modes")" "700 600" || return 1

    # Without a result file the privileged phase is not started at all.
    local output status
    rm -f "$tmpdir/result-file"
    output=$( (priv_private_file() { return 1; }; run_backend_phase_dispatch; printf 'continued\n') 2>&1 )
    status=$?
    assert_eq "$status" "1" "$output" || return 1
    assert_contains "$output" "Could not create a private result file" || return 1
    [[ ! -e "$tmpdir/result-file" ]] || { printf 'the backend phase ran without a result file\n'; return 1; }
)

# --- "sudo axdp" hints -----------------------------------------------------
#
# A fake sudo that resolves commands the way sudoers' secure_path does: the
# command runs with PATH replaced by FAKE_SECURE_PATH. FAKE_SUDO_DENY=1 models
# "sudo: a password is required". It also notes a caller that left it a stdin
# to wait on.
_install_secure_path_sudo() {
    local bindir="$1" log="$2"
    mkdir -p "$bindir"
    cat >"$bindir/sudo" <<EOF_SUDO
#!/bin/sh
echo "sudo \$*" >> "$log"
[ /dev/stdin -ef /dev/null ] || echo "stdin left open" >> "$log"
if [ "\${FAKE_SUDO_DENY:-0}" = 1 ]; then
    echo "sudo: a password is required" >&2
    exit 1
fi
[ "\$1" = "-n" ] && shift
PATH="\$FAKE_SECURE_PATH"
export PATH
exec "\$@"
EOF_SUDO
    chmod +x "$bindir/sudo"
}

test_sudo_axdp_command_asks_sudo_and_falls_back_to_full_path() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    _install_secure_path_sudo "$tmpdir/bin" "$tmpdir/sudo.log"
    mkdir -p "$tmpdir/local/bin" "$tmpdir/other/bin" "$tmpdir/linked/bin"
    printf '#!/bin/sh\n' > "$tmpdir/local/bin/axdp"
    printf '#!/bin/sh\n' > "$tmpdir/other/bin/axdp"
    chmod +x "$tmpdir/local/bin/axdp" "$tmpdir/other/bin/axdp"
    ln -s "$tmpdir/local/bin/axdp" "$tmpdir/linked/bin/axdp"
    AXDP_CMD="$tmpdir/local/bin/axdp"
    PATH="$tmpdir/bin:$BASE_PATH"
    export FAKE_SECURE_PATH FAKE_SUDO_DENY=0
    PRIV_PRIMED=1
    DISTRO_FAMILY="rpm"

    # Debian/Ubuntu/Arch/openSUSE-style secure_path: sudo finds the command.
    FAKE_SECURE_PATH="$tmpdir/local/bin:/usr/bin:/bin"
    assert_eq "$(sudo_axdp_command)" "axdp" "sudo resolves axdp" || return 1

    # RHEL-style secure_path: "sudo: axdp: command not found".
    DISTRO_FAMILY="debian"
    FAKE_SECURE_PATH="/usr/sbin:/usr/bin:/sbin:/bin"
    assert_eq "$(sudo_axdp_command)" "$AXDP_CMD" "sudo cannot resolve axdp" || return 1

    # sudo finds some other axdp first: the bare name would run the wrong one.
    FAKE_SECURE_PATH="$tmpdir/other/bin:$tmpdir/local/bin:/usr/bin:/bin"
    assert_eq "$(sudo_axdp_command)" "$AXDP_CMD" "sudo resolves a different axdp" || return 1

    # sudo finds the installed command under another name for the same file
    # (a symlinked bin directory): the bare name runs the right one.
    FAKE_SECURE_PATH="$tmpdir/linked/bin:/usr/bin:/bin"
    assert_eq "$(sudo_axdp_command)" "axdp" "sudo resolves a link to the installed axdp" || return 1

    # Every probe is non-interactive and has nothing to wait on.
    if grep -v '^sudo -n ' "$tmpdir/sudo.log"; then
        printf 'sudo was asked in a way that can prompt\n'
        return 1
    fi

    # sudo cannot answer without a password: only the stock-sudoers families
    # keep the bare name.
    FAKE_SUDO_DENY=1
    FAKE_SECURE_PATH="$tmpdir/local/bin:/usr/bin:/bin"
    local family
    # sudo's own complaint stays out of the installer's output.
    for family in debian suse arch alpine; do
        DISTRO_FAMILY="$family"
        assert_eq "$(sudo_axdp_command 2>&1)" "axdp" "$family without an answer from sudo" || return 1
    done
    for family in rpm unknown; do
        DISTRO_FAMILY="$family"
        assert_eq "$(sudo_axdp_command 2>&1)" "$AXDP_CMD" "$family without an answer from sudo" || return 1
    done

    # Without primed credentials sudo could log a failed authentication (or
    # prompt): it is not run at all. Root never needs a password, so the probe
    # stays on there.
    if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
        FAKE_SUDO_DENY=0
        PRIV_PRIMED=0
        : > "$tmpdir/sudo.log"
        DISTRO_FAMILY="debian"
        assert_eq "$(sudo_axdp_command)" "axdp" "unprimed debian" || return 1
        DISTRO_FAMILY="rpm"
        assert_eq "$(sudo_axdp_command)" "$AXDP_CMD" "unprimed rpm" || return 1
        [[ ! -s "$tmpdir/sudo.log" ]] || { printf 'sudo was run without primed credentials\n'; return 1; }
    else
        # Only sudo's answer can give the full path on a Debian-family host.
        FAKE_SUDO_DENY=0
        PRIV_PRIMED=0
        DISTRO_FAMILY="debian"
        FAKE_SECURE_PATH="/usr/sbin:/usr/bin:/sbin:/bin"
        assert_eq "$(sudo_axdp_command)" "$AXDP_CMD" "root asks sudo without priming" || return 1
    fi
)

test_print_deployment_summary_prints_commands_sudo_can_run() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir output
    tmpdir=$(mktemp -d)
    _install_secure_path_sudo "$tmpdir/bin" "$tmpdir/sudo.log"
    mkdir -p "$tmpdir/local/bin"
    printf '#!/bin/sh\n' > "$tmpdir/local/bin/axdp"
    chmod +x "$tmpdir/local/bin/axdp"
    AXDP_CMD="$tmpdir/local/bin/axdp"
    PATH="$tmpdir/bin:$BASE_PATH"
    export FAKE_SECURE_PATH FAKE_SUDO_DENY=0
    PRIV_PRIMED=1
    IFACES=(eth9)
    ACTIVE_BACKEND="xdp"
    ACTIVE_XDP_MODE="native"
    INIT_SYSTEM="systemd"
    POLICY_DEFERRED=1

    # Where sudo finds the command the output is what it always was.
    FAKE_SECURE_PATH="$tmpdir/local/bin:/usr/bin:/bin"
    output=$(print_deployment_summary)
    assert_contains "$output" "  Next step      : review with 'sudo axdp discover', then run 'sudo axdp enable'" || return 1
    assert_contains "$output" "
Next commands
  status         : sudo axdp status
  dashboard      : sudo axdp
  live stats     : sudo axdp stats --watch --rates --interval 2
  sync ports     : sudo axdp sync
  list ports     : sudo axdp ports
  service restart: sudo axdp restart" || return 1

    # Where it does not, every printed command carries the full path.
    FAKE_SECURE_PATH="/usr/sbin:/usr/bin:/sbin:/bin"
    output=$(print_deployment_summary)
    assert_contains "$output" "  Next step      : review with 'sudo $AXDP_CMD discover', then run 'sudo $AXDP_CMD enable'" || return 1
    assert_contains "$output" "
Next commands
  status         : sudo $AXDP_CMD status
  dashboard      : sudo $AXDP_CMD
  live stats     : sudo $AXDP_CMD stats --watch --rates --interval 2
  sync ports     : sudo $AXDP_CMD sync
  list ports     : sudo $AXDP_CMD ports
  service restart: sudo $AXDP_CMD restart" || return 1
    [[ "$output" != *"sudo axdp"* ]] || { printf 'a hint sudo cannot run was printed\n'; return 1; }
)

test_parse_args_accepts_internal_phase2_flags() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    INTERNAL_PHASE2=0
    RESULT_FILE=""
    IFACES=()
    parse_args --internal-phase2 --result-file /tmp/result.env eth0 || return 1
    assert_eq "$INTERNAL_PHASE2" "1" || return 1
    assert_eq "$RESULT_FILE" "/tmp/result.env" || return 1
    assert_eq "${IFACES[0]}" "eth0"
)

test_emit_backend_results_roundtrips_state() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)

    ACTIVE_BACKEND="nftables"
    ACTIVE_XDP_MODE="none"
    XDP_FALLBACK_REASON="XDP attach failed on all target interfaces"
    _emit_backend_results "$tmpdir/result.env" || return 1

    ACTIVE_BACKEND=""
    ACTIVE_XDP_MODE=""
    XDP_FALLBACK_REASON=""
    # shellcheck disable=SC1090
    source "$tmpdir/result.env"
    assert_eq "$ACTIVE_BACKEND" "nftables" || return 1
    assert_eq "$XDP_FALLBACK_REASON" "XDP attach failed on all target interfaces"
)

test_backend_phase_dispatch_runs_inline_when_root() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)

    PRIV_MODE="root"
    run_backend_phase() { touch "$tmpdir/backend_ran"; }
    run_backend_phase_dispatch || return 1
    [[ -f "$tmpdir/backend_ran" ]] || { printf 'backend phase did not run inline\n'; return 1; }
)

# An ordinary user's run hands the backend phase to a second installer process
# under sudo. That process asks questions of its own (the runtime library's
# irqbalance question among them), so it must know what the operator already
# said about being asked. The installer is started for real here, argument
# parsing included; only sudo and the backend work are replaced.
test_backend_phase_under_sudo_is_told_about_yes_and_force() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir flags
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    cat > "$tmpdir/installer.sh" <<EOF_INSTALLER
source "$REPO_ROOT/setup_xdp.sh"
run_backend_phase() {
    printf 'yes=%s force=%s existing=%s unload=%s interfaces=%s\n' "\$ASSUME_YES" "\$FORCE" \\
        "\$EXISTING_INSTALL" "\$XDP_UNLOAD_APPROVED" "\${IFACES[*]}" > "$tmpdir/phase2"
    ACTIVE_BACKEND=xdp
}
main "\$@"
EOF_INSTALLER
    _resolve_self_path() { printf '%s' "$tmpdir/installer.sh"; }
    sudo() { "$@"; }
    PRIV_MODE=sudo
    PREFER_REMOTE_SOURCES=0
    RELEASE_NAME=test-release
    IFACES=(eth0 eth1)

    for flags in "0 0" "1 0" "0 1" "1 1"; do
        read -r ASSUME_YES FORCE <<< "$flags"
        rm -f "$tmpdir/phase2"
        ACTIVE_BACKEND=nftables
        run_backend_phase_dispatch > "$tmpdir/output" 2>&1 || { cat "$tmpdir/output"; return 1; }
        assert_eq "$(cat "$tmpdir/phase2")" \
            "yes=$ASSUME_YES force=$FORCE existing=0 unload= interfaces=eth0 eth1" || return 1
        assert_eq "$ACTIVE_BACKEND" xdp "the result of the privileged phase" || return 1
    done

    # By then the new release is active, so that phase cannot see for itself
    # whether this is an upgrade (whose XDP program is its own to replace) or
    # which foreign program the operator agreed to have unloaded.
    ASSUME_YES=1 FORCE=0 EXISTING_INSTALL=1
    run_backend_phase_dispatch >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$tmpdir/phase2")" "yes=1 force=0 existing=1 unload= interfaces=eth0 eth1" || return 1
    EXISTING_INSTALL=0 XDP_UNLOAD_APPROVED="eth1 eth7"
    run_backend_phase_dispatch >/dev/null 2>&1 || return 1
    assert_eq "$(cat "$tmpdir/phase2")" "yes=1 force=0 existing=0 unload=eth1 eth7 interfaces=eth0 eth1"
)

test_release_transaction_rolls_current_back_atomically() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    PRIV_MODE="root"
    SOURCE_ROOT="$REPO_ROOT"
    PYTHON3_BIN="$(command -v python3)"
    INSTALL_ROOT="$tmpdir/runtime"
    RELEASES_DIR="$INSTALL_ROOT/releases"
    CURRENT_LINK="$INSTALL_ROOT/current"
    CONFIG_FILE="$tmpdir/auto_xdp.env"
    INSTALL_TRANSACTION_FILE="$tmpdir/install-transaction.json"
    mkdir -p "$RELEASES_DIR/previous" "$RELEASES_DIR/candidate"
    ln -s releases/previous "$CURRENT_LINK"
    printf 'RUNTIME_GENERATION="previous"\n' > "$CONFIG_FILE"

    RELEASE_NAME="candidate"
    RELEASE_CANDIDATE_DIR="$RELEASES_DIR/candidate"
    INIT_SYSTEM="none"
    _restart_previous_service() { :; }

    begin_install_transaction || return 1
    _atomic_runtime_link releases/candidate "$CURRENT_LINK" || return 1
    printf 'RUNTIME_GENERATION="candidate"\n' > "$CONFIG_FILE"
    rollback_install_transaction || return 1

    assert_eq "$(readlink "$CURRENT_LINK")" "releases/previous" || return 1
    assert_file_contains "$CONFIG_FILE" 'RUNTIME_GENERATION="previous"' || return 1
    assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["status"])' "$INSTALL_TRANSACTION_FILE")" "rolled_back"
)

test_release_cleanup_removes_only_obsolete_entrypoints() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir path
    tmpdir=$(mktemp -d)
    PRIV_MODE="root"
    INSTALL_ROOT="$tmpdir/runtime"
    RELEASES_DIR="$INSTALL_ROOT/releases"
    CURRENT_LINK="$INSTALL_ROOT/current"
    AXDP_CMD="$tmpdir/bin/axdp"
    mkdir -p "$RELEASES_DIR/active" "$INSTALL_ROOT/python" \
        "$INSTALL_ROOT/handlers" "$(dirname "$AXDP_CMD")"
    ln -s releases/active "$CURRENT_LINK"
    touch "$INSTALL_ROOT/xdp_port_sync.py" \
        "$tmpdir/bin/xdp_port_sync.py" "$tmpdir/bin/pkt_relay.py" \
        "$tmpdir/bin/auto_xdp_start.sh"

    _remove_obsolete_install_layout || return 1

    [[ -L "$CURRENT_LINK" && -d "$RELEASES_DIR/active" ]] || {
        printf 'versioned release layout was removed\n'
        return 1
    }
    for path in "$INSTALL_ROOT/python" "$INSTALL_ROOT/handlers" \
        "$INSTALL_ROOT/xdp_port_sync.py" "$tmpdir/bin/xdp_port_sync.py" \
        "$tmpdir/bin/pkt_relay.py" "$tmpdir/bin/auto_xdp_start.sh"; do
        [[ ! -e "$path" ]] || {
            printf 'obsolete install artifact remains: %s\n' "$path"
            return 1
        }
    done
)

test_runtime_launcher_recovers_interrupted_switch_before_config_load() (
    set +e
    local tmpdir candidate previous transaction
    tmpdir=$(mktemp -d)
    candidate="$tmpdir/releases/candidate"
    previous="$tmpdir/releases/previous"
    transaction="$tmpdir/transaction.json"
    mkdir -p "$candidate" "$previous"
    cp "$REPO_ROOT/runtime/auto_xdp_start.sh" "$candidate/auto_xdp_start.sh"
    ln -s "$REPO_ROOT" "$candidate/python"
    ln -s /usr/bin/true "$previous/auto_xdp_start.sh"
    ln -s releases/candidate "$tmpdir/current"
    PYTHONPATH="$REPO_ROOT" python3 -m auto_xdp.install_state transition \
        --path "$transaction" --transaction-id test --status active \
        --phase switching --previous releases/previous \
        --candidate releases/candidate --release candidate || return 1

    AUTO_XDP_INSTALL_ROOT="$tmpdir" \
    AUTO_XDP_CURRENT_LINK="$tmpdir/current" \
    INSTALL_TRANSACTION_FILE="$transaction" \
        bash "$candidate/auto_xdp_start.sh" --sync-once >/dev/null || return 1

    assert_eq "$(readlink "$tmpdir/current")" "releases/previous" || return 1
    assert_eq "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["status"])' "$transaction")" "recovered"
)

test_install_lock_rejects_live_owner_and_reclaims_stale_owner() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    PRIV_MODE="root"
    INSTALL_LOCK_DIR="$tmpdir/install.lock"
    mkdir "$INSTALL_LOCK_DIR"
    printf '%s\n' "$$" >"$INSTALL_LOCK_DIR/pid"
    acquire_install_lock >/dev/null 2>&1 && return 1

    printf '99999999\n' >"$INSTALL_LOCK_DIR/pid"
    acquire_install_lock || return 1
    assert_eq "$INSTALL_LOCK_HELD" "1" || return 1
    release_install_lock
    [[ ! -e "$INSTALL_LOCK_DIR" ]]
)

test_package_list_gates_gcc_multilib_by_arch() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    PKG_MANAGER="apt-get"

    uname() { echo "x86_64"; }
    local x86_list
    x86_list=$(package_list_for_manager)

    uname() { echo "aarch64"; }
    local arm_list
    arm_list=$(package_list_for_manager)

    assert_contains "$x86_list" "gcc-multilib" || return 1
    [[ "$arm_list" != *gcc-multilib* ]] || {
        printf 'gcc-multilib must not be requested on non-x86_64 (apt aborts the whole transaction)\n'
        return 1
    }
    assert_contains "$arm_list" "build-essential"
)

test_install_packages_propagates_required_install_failure() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    PKG_MANAGER="apt-get"
    package_list_for_manager() { echo "pkg-a pkg-b"; }
    optional_package_list_for_manager() { echo "pkg-opt"; }
    pkg_update() { :; }
    pkg_install() { return 100; }
    pkg_install_optional() { printf 'optional install must not run after required failure\n'; return 0; }

    install_packages >/dev/null 2>&1
    assert_eq "$?" "1"
)

test_install_packages_succeeds_on_non_apt_managers() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    package_list_for_manager() { echo "pkg-a"; }
    optional_package_list_for_manager() { echo "pkg-opt"; }
    pkg_update() { :; }
    pkg_install() { :; }
    pkg_install_optional() { :; }

    local mgr
    for mgr in dnf zypper pacman apk; do
        PKG_MANAGER="$mgr"
        install_packages >/dev/null 2>&1 || {
            printf 'install_packages must return 0 on %s when installs succeed\n' "$mgr"
            return 1
        }
    done
)

test_ensure_curses_installs_opensuse_capability() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local installed=0 output
    PKG_MANAGER="zypper"
    python3() {
        [[ $installed -eq 1 ]] && return 0
        if [[ "$*" == *"sys.version_info"* ]]; then
            printf 'python313-curses\n'
        fi
        return 1
    }
    as_root() {
        printf '%s\n' "$*"
        installed=1
    }

    output=$(ensure_curses) || return 1
    assert_contains "$output" "zypper --non-interactive install -y python313-curses"
)

test_check_required_tools_step_requires_tar_for_remote_sources() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir output status cmd
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/bin"
    for cmd in clang bpftool python3 curl ip nft; do
        printf '#!/bin/sh\nexit 0\n' >"$tmpdir/bin/$cmd"
        chmod +x "$tmpdir/bin/$cmd"
    done

    PKG_MANAGER="apk"
    PREFER_REMOTE_SOURCES=1
    install_packages() { :; }
    ensure_psutil() { :; }
    ensure_tomli_for_python310() { :; }

    output=$(PATH="$tmpdir/bin" check_required_tools_step 2>&1)
    status=$?
    [[ $status -ne 0 ]] || {
        printf 'remote source staging must fail when tar remains unavailable\n'
        return 1
    }
    assert_contains "$output" "tar not found after installation."
)

test_build_release_payload_propagates_substep_failure() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir status
    tmpdir=$(mktemp -d)
    BUILD_STAGING_DIR="$tmpdir/staging"
    INSTALL_DIR="$tmpdir/install"
    mkdir -p "$BUILD_STAGING_DIR"
    substep_run() { return 1; }

    build_release_payload >/dev/null 2>&1
    status=$?
    assert_eq "$status" "1"
)

test_check_required_tools_step_dies_when_install_fails() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir log status output cmd
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/bin"
    for cmd in clang python3 curl ip nft; do
        printf '#!/bin/sh\nexit 0\n' >"$tmpdir/bin/$cmd"
        chmod +x "$tmpdir/bin/$cmd"
    done

    PKG_MANAGER="apk"
    install_packages() { return 1; }

    log="$tmpdir/out.log"
    ( PATH="$tmpdir/bin"; check_required_tools_step ) >"$log" 2>&1
    status=$?
    output=$(<"$log")

    [[ $status -ne 0 ]] || {
        printf 'expected check_required_tools_step to die when package install fails\n'
        return 1
    }
    assert_contains "$output" "bpftool" || return 1
    assert_contains "$output" "Package installation failed." || return 1
    # The run to repeat is the one that shows its plan and asks; --force
    # would also approve everything the plan does not state.
    assert_contains "$output" "then rerun: bash setup_xdp.sh" || return 1
    [[ "$output" != *--force* ]] || { printf 'the hint recommends --force\n'; return 1; }
)

test_check_required_tools_step_installs_missing_kernel_btf_tools() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e
    local installed output missing_tool
    PKG_MANAGER=apt-get
    _tool_present() { [[ "$1" != "$missing_tool" || "$installed" == 1 ]]; }
    bpf_header_exists() { return 0; }
    install_packages() { installed=1; printf 'installed BTF tooling\n'; }
    ensure_python_runtime() { :; }
    ensure_psutil() { :; }
    ensure_curses() { :; }
    ensure_tomli_for_python310() { :; }

    for missing_tool in pahole llvm-objcopy; do
        installed=0
        output=$(check_required_tools_step 2>&1) || return 1
        assert_contains "$output" 'installed BTF tooling' || return 1
        assert_contains "$output" "$missing_tool (after install)" || return 1
        [[ "$output" != *"$missing_tool still missing"* ]] || return 1
    done
)

test_check_required_tools_step_installs_when_bpf_headers_missing() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    local missing_header output installed
    PKG_MANAGER=apk
    _tool_present() { return 0; }
    bpf_header_exists() { [[ "$1" != "$missing_header" || "$installed" == 1 ]]; }
    install_packages() { installed=1; printf 'installed BPF headers\n'; }
    ensure_python_runtime() { :; }
    ensure_psutil() { :; }
    ensure_curses() { :; }
    ensure_tomli_for_python310() { :; }

    for missing_header in linux/bpf.h bpf/bpf_helpers.h; do
        installed=0
        output=$(check_required_tools_step 2>&1) || return 1
        assert_contains "$output" 'installed BPF headers' || return 1
        assert_contains "$output" 'BPF development headers (after install)' || return 1
        [[ "$output" != *"headers still missing"* ]] || return 1
    done
    installed=1
    output=$(check_required_tools_step 2>&1) || return 1
    [[ "$output" != *"installed BPF headers"* ]]
)

test_check_required_tools_step_rechecks_missing_tools() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    local tmpdir output cmd
    tmpdir=$(mktemp -d)
    mkdir -p "$tmpdir/bin" "$tmpdir/extra"
    for cmd in clang bpftool python3 curl ip tc; do
        printf '#!/bin/sh\nexit 0\n' >"$tmpdir/bin/$cmd"
        chmod +x "$tmpdir/bin/$cmd"
    done
    printf '#!/bin/sh\nexit 0\n' >"$tmpdir/extra/nft"
    chmod +x "$tmpdir/extra/nft"

    PKG_MANAGER="apk"
    EXTRA_BIN="$tmpdir/extra"
    install_packages() { PATH="$PATH:$EXTRA_BIN"; }
    ensure_psutil() { :; }

    output=$( PATH="$tmpdir/bin"; check_required_tools_step 2>&1 ) || return 1
    assert_contains "$output" "nft (after install)"
)

test_replace_existing_install_step_reports_fresh_install() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    existing_install_detected() { return 1; }
    stop_existing_service() { :; }

    local output
    output=$(replace_existing_install_step 2>&1) || return 1
    assert_contains "$output" "Checking existing installation" || return 1
    assert_contains "$output" "none found"
)

test_print_basic_info_renders_required_fields() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    PRIV_MODE="root"
    DISTRO_NAME="TestOS"
    DISTRO_FAMILY="debian"
    PKG_MANAGER="apt-get"
    INIT_SYSTEM="systemd"
    IFACES=(eth9)

    local output
    EXISTING_INSTALL=1
    output=$(print_basic_info)
    assert_contains "$output" "TestOS" || return 1
    assert_contains "$output" "eth9" || return 1
    assert_contains "$output" "privilege      : root" || return 1
    assert_contains "$output" "runtime files will be replaced" || return 1

    EXISTING_INSTALL=0
    output=$(print_basic_info)
    assert_contains "$output" "none (fresh install)"
)

test_print_deployment_summary_emits_machine_records() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    IFACES=(eth9)
    ACTIVE_BACKEND="nftables"
    INIT_SYSTEM="none"
    TOML_CONFIG="/tmp/config.toml"
    MACHINE_STATE="/tmp/machine.json"
    RUNTIME_STATE="/tmp/runtime.json"
    RUNNER_SCRIPT="/tmp/start.sh"
    AXDP_CMD="/usr/local/bin/axdp"
    # The spelling of the hints has its own tests; run as root this one would
    # otherwise ask the host's real sudo.
    sudo_axdp_command() { printf 'axdp\n'; }

    local output
    EXISTING_INSTALL=0
    output=$(print_deployment_summary)
    assert_contains "$output" "install_status=fresh" || return 1
    assert_contains "$output" "install_result=complete" || return 1

    EXISTING_INSTALL=1
    output=$(print_deployment_summary)
    assert_contains "$output" "install_status=replace" || return 1
    assert_contains "$output" "install_result=complete"
)

# Anti-drift: --check-update must keep covering every installed source tree;
# a rename or new directory outside these globs would silently skip updates.
test_check_update_candidates_cover_installed_sources() (
    source "$REPO_ROOT/setup_xdp.sh"
    use_test_install_paths
    set +e

    cd "$REPO_ROOT" || return 1
    local list f
    list=$(_check_update_candidate_files)
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        [[ "$list" == *$'\n'"$f"$'\n'* || "$list" == "$f"$'\n'* || "$list" == *$'\n'"$f" || "$list" == "$f" ]] || {
            printf '%s missing from check-update candidate files\n' "$f"
            return 1
        }
    done < <(
        printf '%s\n' setup_xdp.sh axdp config.toml xdp_port_sync.py \
            pkt_relay.py auto_xdp_bpf_helpers.py
        find lib/setup runtime bpf/include handlers auto_xdp \
            \( -name '*.sh' -o -name '*.c' -o -name '*.h' -o -name '*.py' \
               -o -name 'Makefile' -o -name '*.toml' -o -name '*.txt' \) \
            -type f | sed 's|^\./||' | sort
    )
)

test_runtime_sync_uses_the_selected_toml_for_once_and_watch() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    local tmpdir output mode
    tmpdir=$(mktemp -d)
    unset RUN_STATE_DIR
    RUN_STATE_DIR="$tmpdir/run"
    mkdir -p "$RUN_STATE_DIR"
    printf 'xdp\n' > "$RUN_STATE_DIR/backend"
    TOML_CONFIG="$tmpdir/custom policy.toml"
    unset IFACES
    IFACES="eth0 eth1"
    PYTHON3_BIN="/bin/bash"
    SYNC_SCRIPT="$tmpdir/arguments.sh"
    cat > "$SYNC_SCRIPT" <<'SCRIPT'
printf 'interfaces=%s\n' "$IFACES"
printf 'run_dir=%s\n' "$RUN_STATE_DIR"
printf '<%s>\n' "$@"
SCRIPT
    for mode in once watch; do
        output=$(run_sync_script "$mode" --dry-run) || return 1
        assert_contains "$output" "interfaces=eth0 eth1" || return 1
        assert_contains "$output" "run_dir=$RUN_STATE_DIR" || return 1
        assert_contains "$output" "<--config>" || return 1
        assert_contains "$output" "<$TOML_CONFIG>" || return 1
        assert_contains "$output" "<--backend>" || return 1
        assert_contains "$output" "<xdp>" || return 1
        assert_contains "$output" "<--dry-run>" || return 1
        if [[ "$mode" == watch ]]; then
            assert_contains "$output" "<--watch>" || return 1
        else
            [[ "$output" != *"<--watch>"* ]] || return 1
        fi
    done
)

# Stubs stand in for tools that write where they are told. One that is called
# with arguments it was not written for writes into the directory the suite
# was started from, which is usually the checkout.
_SUITE_WORKDIR_ENTRIES=$(LC_ALL=C ls -A)
suite_left_its_working_directory_as_found() {
    local left
    left=$(LC_ALL=C comm -13 <(printf '%s\n' "$_SUITE_WORKDIR_ENTRIES") <(LC_ALL=C ls -A))
    [[ -z "$left" ]] || { printf 'left behind in %s:\n%s\n' "$PWD" "$left"; return 1; }
}

# With test function names as arguments only those run: the CI job that
# requires the real reader download runs that one test and nothing else.
if [[ $# -gt 0 ]]; then
    for _selected_test in "$@"; do
        _selected_label=${_selected_test#test_}
        run_test "setup_xdp: ${_selected_label//_/ }" "$_selected_test"
    done
else
    run_discovered_tests "${BASH_SOURCE[0]}" "setup_xdp"
fi
run_test "setup_xdp: the suite leaves its working directory as found" suite_left_its_working_directory_as_found
finish_tests
