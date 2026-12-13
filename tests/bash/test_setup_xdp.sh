#!/usr/bin/env bash
# auto-xdp-test-suite: component

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]:-}")/../.." && pwd)
BASE_PATH="${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"
# shellcheck source=tests/bash/testlib.sh
source "$REPO_ROOT/tests/bash/testlib.sh"

test_optional_syncookie_handoff_requires_complete_kernel_btf_type() (
    source "$REPO_ROOT/setup_xdp.sh"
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
                [[ "$4" != eth1 ]] || return 1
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

    bpftool() { touch "$4"; }
    load_tc_egress_dispatch >/dev/null 2>&1
    assert_eq "$?" 1 "second interface attach must fail" || return 1
    [[ ! -e "$tmpdir/tc-eth0-egress" ]] \
        || { printf 'Handler dispatcher rollback left the first interface attached\n'; return 1; }
)

test_detect_os_release_maps_supported_families() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    set +e

    detect_pkg_manager() { PKG_MANAGER="apk"; }
    detect_init_system() { INIT_SYSTEM="openrc"; }
    package_list_for_manager() { echo "pkg-a pkg-b"; }
    optional_package_list_for_manager() { echo "pkg-opt"; }
    ip() { echo "default via 192.0.2.1 dev eth9"; }

    DISTRO_ID="alpine"
    DISTRO_NAME="Alpine Linux"
    DISTRO_FAMILY="alpine"
    IFACE=""

    local output
    output=$(dry_run_report)

    assert_contains "$output" "mode=dry-run" || return 1
    assert_contains "$output" "package_manager=apk" || return 1
    assert_contains "$output" "init_system=openrc" || return 1
    assert_contains "$output" "interfaces=eth9" || return 1
    assert_contains "$output" "planned_packages=pkg-a pkg-b" || return 1
    assert_contains "$output" "planned_actions=check-dependencies,compile-xdp,deploy-backend,install-runtime,initial-sync,install-service"
)

test_confirm_yes_no_force_and_no_tty_abort_modes() (
    source "$REPO_ROOT/setup_xdp.sh"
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

test_replace_existing_install_step_replaces_without_prompt() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    set +e

    assert_eq "$AUTO_XDP_SOURCE_REF" "refs/heads/main" || return 1
    assert_eq "$RAW_URL" "https://raw.githubusercontent.com/Kookiejarz/Auto_XDP/refs/heads/main"
)

test_explicit_source_ref_selects_matching_remote_tree() (
    AUTO_XDP_SOURCE_REF="refs/tags/v26.7.7a"
    source "$REPO_ROOT/setup_xdp.sh"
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

test_backend_phase_defers_activation_for_audit_policy() (
    source "$REPO_ROOT/setup_xdp.sh"
    set +e

    local calls=""
    configured_policy_mode() { printf 'audit\n'; }
    _auto_xdp_resolve_preferred_backend() { printf 'auto\n'; }
    step_begin() { :; }
    step_ok() { :; }
    deactivate_installed_runtime() { calls+="deactivate|"; }
    run_initial_sync_step() { calls+="sync|"; }
    install_runtime_service_step() { calls+="service|"; }
    deploy_backend_step() { calls+="deploy|"; }

    run_backend_phase || return 1
    assert_eq "$RUN_STATE_DIR" "/run/auto_xdp" || return 1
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

test_check_github_updates_lists_and_confirms_once() (
    source "$REPO_ROOT/setup_xdp.sh"
    set +e

    local tmpdir remote_root output
    tmpdir=$(mktemp -d)
    remote_root="$tmpdir/remote"
    output=""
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

test_write_config_enables_queue_auto_tuning() (
    source "$REPO_ROOT/setup_xdp.sh"
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)
    CONFIG_DIR="$tmpdir/etc"
    CONFIG_FILE="$CONFIG_DIR/auto_xdp.env"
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
    tmpdir=$(mktemp -d)
    log="$tmpdir/ethtool.log"

    export AUTO_XDP_CPU_ONLINE_FILE="$tmpdir/cpu_online"
    printf '0-5\n' > "$AUTO_XDP_CPU_ONLINE_FILE"

    # shellcheck disable=SC1090
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"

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
    tmpdir=$(mktemp -d)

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

    IFACES=(eth0)
    AUTO_TUNE_QUEUES=1
    ethtool() { return 1; }

    auto_tune_interface_parallelism || return 1

    assert_file_contains "$AUTO_XDP_PROC_IRQ_DIR/32/smp_affinity_list" "0" || return 1
    assert_file_contains "$AUTO_XDP_PROC_IRQ_DIR/33/smp_affinity_list" "1" || return 1
    assert_file_contains "$AUTO_XDP_PROC_IRQ_DIR/34/smp_affinity_list" "2"
)

test_bpf_header_exists_checks_multiple_include_roots() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    set +e

    local tmpdir map_name candidate
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir"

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

test_xdp_maps_ready_rejects_endpoint_value_size_mismatch() (
    source "$REPO_ROOT/setup_xdp.sh"
    set +e

    local tmpdir map_name status
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir"
    while IFS= read -r map_name; do
        [[ -n "$map_name" ]] && touch "$tmpdir/$map_name"
    done < <(xdp_required_map_names)
    _map_value_size_ok() { [[ "$1" != "$BPF_PIN_DIR/tcp_whitelist" ]]; }
    _xdp_map_abi_ready() { return 0; }

    xdp_maps_ready >/dev/null 2>&1
    status=$?
    assert_eq "$status" "1"
)

test_xdp_maps_ready_rejects_legacy_totals_even_with_old_manifest() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    repo_root / "bpf/include/handler_routing.h",
    repo_root / "handlers/tc_handler_ctx.h",
    repo_root / "bpf/include/syncookie_maps.h",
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
    AUTO_XDP_PACKAGE_DIR="$tmpdir/missing-package"
    INSTALL_DIR="$tmpdir/missing-install"
    source "$tmpdir/runtime_common.sh"

    diff -u \
        <(sed 's/#.*//; /^[[:space:]]*$/d' "$REPO_ROOT/auto_xdp/xdp_required_maps.txt") \
        <(xdp_required_map_names)
)

test_xdp_attach_mode_uses_atomic_bpftool_overwrite() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    set +e

    ip() {
        printf '%s\n' '[{"ifname":"eth0","xdp":{"mode":2,"prog":{"id":303,"btf_id":432},"attached":[{"mode":2,"prog":{"id":303}}]}}]'
    }

    assert_eq "$(_auto_xdp_iface_prog_id eth0)" "303"
)

test_xdp_attach_candidate_prefers_saved_per_interface_mode() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    set +e

    AUTO_XDP_SWITCH_MODE=""
    _auto_xdp_record_switch_mode native
    _auto_xdp_record_switch_mode generic
    assert_eq "$AUTO_XDP_SWITCH_MODE" "mixed"
)

test_xdp_attach_candidate_honors_strict_saved_mode() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    NFT_FAMILY=inet
    NFT_TABLE=auto_xdp_conntrack
    if ensure_linux_conntrack >/dev/null 2>&1; then
        return 1
    fi
)

test_required_icmp_module_failure_preserves_attachment() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    bpftool() { touch "$4"; }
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

test_transactional_xdp_load_failure_reports_verifier_log() (
    source "$REPO_ROOT/setup_xdp.sh"
    ensure_linux_conntrack() { return 0; }
    set +e

    local tmpdir output status
    tmpdir=$(mktemp -d)
    BPF_PIN_DIR="$tmpdir/bpf"
    XDP_OBJ_INSTALLED="$tmpdir/xdp.o"
    IFACES=("eth0")
    mkdir -p "$BPF_PIN_DIR"
    printf 'old\n' > "$BPF_PIN_DIR/prog"
    touch "$XDP_OBJ_INSTALLED"

    _auto_xdp_iface_xdp_mode() { printf 'native'; }
    bpftool() {
        assert_eq "$1" "-d" || return 1
        printf 'processed 1000001 insns (limit 1000000)\n' >&2
        return 1
    }

    output=$(transactional_reload_xdp 2>&1)
    status=$?
    assert_eq "$status" "1" || return 1
    assert_contains "$output" "BPF verifier rejected candidate program" || return 1
    assert_contains "$output" "processed 1000001 insns (limit 1000000)" || return 1
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" ]]
)

test_transactional_xdp_load_failure_reports_missing_bpftool() (
    source "$REPO_ROOT/setup_xdp.sh"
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
        printf 'WARNING: bpftool not found for kernel %s\n' "$test_kernel_release" >&2
        return 1
    }

    output=$(transactional_reload_xdp 2>&1)
    status=$?
    assert_eq "$status" "1" || return 1
    assert_contains "$output" "Unable to invoke bpftool for running kernel ${test_kernel_release}" || return 1
    assert_contains "$output" "host tooling issue, not a BPF verifier rejection" || return 1
    assert_contains "$output" "linux-tools-${test_kernel_release}" || return 1
    [[ "$output" != *"BPF verifier rejected candidate program"* ]] || {
        printf 'missing bpftool must not be reported as a verifier rejection\n'
        return 1
    }
    assert_eq "$(cat "$BPF_PIN_DIR/prog")" "old" || return 1
    [[ ! -e "${BPF_PIN_DIR}_next" ]]
)

test_bpftool_resolver_prefers_exact_kernel_then_usable_fallback() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    assert_contains "$output" 'stack_depth=288'
)

test_transactional_handler_failure_keeps_current_generation() (
    source "$REPO_ROOT/setup_xdp.sh"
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
)

test_syncookie_load_failure_closes_preseeded_endpoints() (
    source "$REPO_ROOT/setup_xdp.sh"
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

test_syncookie_load_reuses_the_preseed_capability_probe() (
    source "$REPO_ROOT/setup_xdp.sh"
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

test_install_toml_config_preserves_existing_local_config() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    set +e

    IFACES=(eth0 eth1)
    _auto_xdp_resolve_preferred_backend() { printf 'nftables\n'; }
    ensure_nftables_available() { return 0; }
    deploy_xdp_backend() { printf 'unexpected xdp deploy\n'; return 1; }

    deploy_backend_step >/dev/null || return 1
    assert_eq "$ACTIVE_BACKEND" "nftables" || return 1
    assert_eq "$PENDING_NFT_CUTOVER" "1"
)

test_nftables_cutover_restores_detached_interfaces_on_partial_failure() (
    source "$REPO_ROOT/setup_xdp.sh"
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

test_initial_sync_failure_is_not_suppressed() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    set +e

    INIT_SYSTEM="none"
    RUNNER_SCRIPT="/tmp/auto_xdp_start.sh"

    local output
    output=$(install_runtime_service_step)
    assert_contains "$output" "start manually: $RUNNER_SCRIPT"
)

test_existing_install_detected_finds_openrc_units() (
    source "$REPO_ROOT/setup_xdp.sh"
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

test_install_openrc_service_writes_units_and_enables() (
    source "$REPO_ROOT/setup_xdp.sh"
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

test_relay_service_security_directives() (
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'RELAY_GROUP="${RELAY_GROUP:-auto-xdp}"' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'RuntimeDirectoryMode=0750' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'RuntimeDirectoryPreserve=yes' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'UMask=0007' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'RuntimeDirectory=auto_xdp' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'PartOf=${SERVICE_NAME}.service' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'ExecStart=${CURRENT_LINK}/pkt_relay.py --config ${TOML_CONFIG} --pin-path ${BPF_PIN_DIR}/pkt_ringbuf --wait-for-ringbuf' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" '.relay-group-created' || return 1
    assert_file_contains "$REPO_ROOT/lib/setup/install.sh" 'command_user="root:${RELAY_GROUP}"' || return 1
)

test_load_configured_slot_handlers_step_only_runs_for_xdp() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    for module in xdp_link.py admin/cli.py admin/approvals.py admin/approval_api.py \
                  tui/app.py tui/traffic.py tui/widgets.py \
                  telemetry/events.py telemetry/relay_client.py telemetry/geoip.py \
                  discovery/listeners.py discovery/proc_events.py discovery/sock_state.py; do
        assert_file_contains "$fetched" "auto_xdp/${module} -> ${AUTO_XDP_PACKAGE_DIR}/${module}" || return 1
    done
    assert_file_contains "$fetched" "auto_xdp/default_config.toml -> ${AUTO_XDP_PACKAGE_DIR}/default_config.toml"
    assert_file_contains "$fetched" "auto_xdp/xdp_required_maps.txt -> ${AUTO_XDP_PACKAGE_DIR}/xdp_required_maps.txt"
)

test_installed_package_validation_rejects_missing_nested_module() (
    source "$REPO_ROOT/setup_xdp.sh"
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

test_parse_args_accepts_internal_phase2_flags() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    set +e

    local tmpdir
    tmpdir=$(mktemp -d)

    PRIV_MODE="root"
    run_backend_phase() { touch "$tmpdir/backend_ran"; }
    run_backend_phase_dispatch || return 1
    [[ -f "$tmpdir/backend_ran" ]] || { printf 'backend phase did not run inline\n'; return 1; }
)

test_release_transaction_rolls_current_back_atomically() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    assert_contains "$output" "Package installation failed."
)

test_check_required_tools_step_installs_missing_kernel_btf_tools() (
    source "$REPO_ROOT/setup_xdp.sh"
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
    set +e

    IFACES=(eth9)
    ACTIVE_BACKEND="nftables"
    INIT_SYSTEM="none"
    TOML_CONFIG="/tmp/config.toml"
    MACHINE_STATE="/tmp/machine.json"
    RUNTIME_STATE="/tmp/runtime.json"
    RUNNER_SCRIPT="/tmp/start.sh"
    AXDP_CMD="/usr/local/bin/axdp"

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

# Anti-drift: installer output contract — basic info first, per-item checks and
# install steps in the middle, LOGO + deployment summary last.
test_main_orders_basic_info_checks_then_summary() (
    source "$REPO_ROOT/setup_xdp.sh"
    set +e

    local body prefix
    body=$(declare -f main)

    [[ "$body" != *print_installer_banner* ]] || {
        printf 'main must not print the old banner box\n'
        return 1
    }

    local -a ordered=(
        check_required_tools_step
        print_basic_info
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

test_runtime_sync_uses_the_selected_toml_for_once_and_watch() (
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    local tmpdir output mode
    tmpdir=$(mktemp -d)
    RUN_STATE_DIR="$tmpdir/run"
    mkdir -p "$RUN_STATE_DIR"
    printf 'xdp\n' > "$RUN_STATE_DIR/backend"
    TOML_CONFIG="$tmpdir/custom policy.toml"
    PYTHON3_BIN="/bin/bash"
    SYNC_SCRIPT="$tmpdir/arguments.sh"
    cat > "$SYNC_SCRIPT" <<'SCRIPT'
printf '<%s>\n' "$@"
SCRIPT
    for mode in once watch; do
        output=$(run_sync_script "$mode" --dry-run) || return 1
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

run_discovered_tests "${BASH_SOURCE[0]}" "setup_xdp"
finish_tests
