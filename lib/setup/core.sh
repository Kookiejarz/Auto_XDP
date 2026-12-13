_INSTALL_PHASE=""
_INSTALL_STEP=""
# The sub-step whose command is running, and the first sub-step of the current
# step whose failure was left to fail it.
_INSTALL_SUBSTEP=""
_INSTALL_FAILED_SUBSTEP=""

print_installer_logo() {
    echo ""
    cat <<'EOF'
      █████████   █████  █████ ███████████    ███████       █████ █████ ██████████   ███████████
     ███▒▒▒▒▒███ ▒▒███  ▒▒███ ▒█▒▒▒███▒▒▒█  ███▒▒▒▒▒███    ▒▒███ ▒▒███ ▒▒███▒▒▒▒███ ▒▒███▒▒▒▒▒███
    ▒███    ▒███  ▒███   ▒███ ▒   ▒███  ▒  ███     ▒▒███    ▒▒███ ███   ▒███   ▒▒███ ▒███    ▒███
    ▒███████████  ▒███   ▒███     ▒███    ▒███      ▒███     ▒▒█████    ▒███    ▒███ ▒██████████
    ▒███▒▒▒▒▒███  ▒███   ▒███     ▒███    ▒███      ▒███      ███▒███   ▒███    ▒███ ▒███▒▒▒▒▒▒
    ▒███    ▒███  ▒███   ▒███     ▒███    ▒▒███     ███      ███ ▒▒███  ▒███    ███  ▒███
    █████   █████ ▒▒████████      █████    ▒▒▒███████▒      █████ █████ ██████████   █████
    ▒▒▒▒▒   ▒▒▒▒▒   ▒▒▒▒▒▒▒▒      ▒▒▒▒▒       ▒▒▒▒▒▒▒       ▒▒▒▒▒ ▒▒▒▒▒ ▒▒▒▒▒▒▒▒▒▒   ▒▒▒▒▒
EOF
    printf '\n%s%sAuto XDP Installer%s\n' "$BOLD" "$CYAN" "$NC"
}

# Package managers write into the same log, and theirs has lines of the same
# shape (dnf 4: "Transaction Summary", dnf5: "[1/5] Verify package files").
# The product name tells the installer's own plan and phases apart.
print_transaction_phase() {
    _INSTALL_PHASE="[$1/5] $2"
    _INSTALL_STEP=""
    _INSTALL_SUBSTEP=""
    _INSTALL_FAILED_SUBSTEP=""
    printf '\n%sAuto XDP %s%s\n' "$BOLD" "$_INSTALL_PHASE" "$NC"
}

# Finish every line before running external commands so native package-manager
# output and redirected logs can share the same stream.
step_begin() {
    _INSTALL_STEP="$1"
    _INSTALL_SUBSTEP=""
    _INSTALL_FAILED_SUBSTEP=""
    IN_STEP=1
    printf '  %s\n' "$1"
}

_step_result() {
    printf '    %s  %s\n' "$1" "$2"
    IN_STEP=0
}

step_ok() {
    _step_result "$OK_MARK" "${1:-Done}"
    _INSTALL_STEP=""
    _INSTALL_SUBSTEP=""
    _INSTALL_FAILED_SUBSTEP=""
}

step_fail() {
    _step_result "$FAIL_MARK" "${1:-Failed}" >&2
}

step_error() {
    printf '    %s[ERROR]%s  %s\n' "$RED" "$NC" "${1:-Error}" >&2
}

step_warn() {
    _step_result "$WARN_MARK" "${1:-Warning}"
    _INSTALL_STEP=""
    _INSTALL_SUBSTEP=""
    _INSTALL_FAILED_SUBSTEP=""
}

_run_substep() {
    local label="$1" status=0
    shift
    _INSTALL_SUBSTEP="$label"
    "$@" || status=$?
    _INSTALL_SUBSTEP=""
    if [[ $status -ne 0 ]]; then
        printf '    %s  %s\n' "$FAIL_MARK" "$label"
        return "$status"
    fi
    printf '    %s  %s\n' "$OK_MARK" "$label"
}

# A sub-step the step depends on. Its failure stays what the failure line
# names until the step is over, also when the caller only aborts later.
substep_run() {
    local status=0
    _run_substep "$@" || status=$?
    [[ $status -eq 0 || -n "$_INSTALL_FAILED_SUBSTEP" ]] || _INSTALL_FAILED_SUBSTEP="$1"
    return "$status"
}

# A sub-step whose failure is an answer the caller acts on (a tool that still
# has to be installed, an optional part). It is never named as what failed
# the run, whatever goes wrong afterwards.
substep_try() {
    _run_substep "$@"
}

print_install_failure_summary() {
    local status="$1" substep="${_INSTALL_SUBSTEP:-$_INSTALL_FAILED_SUBSTEP}"
    if [[ ${INTERNAL_PHASE2:-0} -eq 1 ]]; then
        printf 'Backend phase failed' >&2
    elif [[ -n "$_INSTALL_PHASE" ]]; then
        printf '\nTransaction failed during %s' "$_INSTALL_PHASE" >&2
    else
        return 0
    fi
    [[ -z "$_INSTALL_STEP" ]] || printf ' / %s' "$_INSTALL_STEP" >&2
    [[ -z "$substep" ]] || printf ' / %s' "$substep" >&2
    printf ' (exit %s)\n' "$status" >&2
}

# ---------------------------------------------------------------------------
# Privilege handling
#
# The installer launches as an ordinary user and only escalates for the steps
# that genuinely need it: package installs, writes under /usr/local/lib & /etc,
# service management, and loading the BPF/XDP backend. PRIV_MODE is resolved
# once, without prompting, by detect_privilege_mode:
#   root  -> already EUID 0; the helpers run commands directly
#   sudo  -> sudo is on PATH; the helpers escalate per command
# The first password prompt is deferred to priv_init, called right before the
# first system-mutating step, so detection and the basic-info block run as the
# user.
# ---------------------------------------------------------------------------
PRIV_MODE="root"
PRIV_PRIMED=0
_PRIV_KEEPALIVE_PID=""

# Silent: resolves PRIV_MODE only; the result is reported in the basic-info
# block printed at the top of the run.
detect_privilege_mode() {
    if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
        PRIV_MODE="root"
        return 0
    fi
    if command -v sudo >/dev/null 2>&1; then
        PRIV_MODE="sudo"
        return 0
    fi
    die_with_next "Some steps need root, but neither root nor sudo is available." \
        "re-run as root (su -) or install sudo, then run: bash $0 ${IFACES[*]:-}"
}

# Run a command with root privileges (direct when already root).
as_root() {
    if [[ "$PRIV_MODE" == "root" ]]; then
        "$@"
    else
        sudo "$@"
    fi
}

# Prime the sudo timestamp once (single password prompt) and keep it warm for
# the rest of the run so long steps never re-prompt. No-op when already root.
priv_init() {
    [[ "$PRIV_MODE" == "sudo" ]] || return 0
    [[ $PRIV_PRIMED -eq 1 ]] && return 0
    info "Some steps need administrative privileges; requesting sudo access..."
    sudo -v || die "Could not obtain sudo privileges."
    PRIV_PRIMED=1
    ( while true; do sudo -n -v 2>/dev/null || exit 0; sleep 50; done ) &
    _PRIV_KEEPALIVE_PID=$!
}

_stop_priv_keepalive() {
    [[ -n "$_PRIV_KEEPALIVE_PID" ]] || return 0
    kill "$_PRIV_KEEPALIVE_PID" 2>/dev/null || true
    _PRIV_KEEPALIVE_PID=""
}

# True when the current user can write PATH (the nearest existing ancestor for
# a not-yet-created path), i.e. no escalation is needed to create/replace it.
_can_write_path() {
    local p="$1"
    if [[ -e "$p" ]]; then
        [[ -w "$p" ]]
        return
    fi
    local dir
    dir="$(dirname "$p")"
    while [[ -n "$dir" && "$dir" != "/" && ! -e "$dir" ]]; do
        dir="$(dirname "$dir")"
    done
    [[ -w "$dir" ]]
}

# mkdir -p that escalates only when the target tree is not user-writable.
priv_mkdir() {
    local dir="$1"
    if _can_write_path "$dir"; then
        mkdir -p "$dir"
    else
        as_root mkdir -p "$dir"
    fi
}

# Write stdin to DEST, escalating only when DEST is not user-writable.
write_file() {
    local dest="$1"
    local tmp
    tmp=$(mktemp)
    _SETUP_TMPFILES+=("$tmp")
    cat > "$tmp"
    place_file "$tmp" "$dest"
}

# Copy SRC to DEST through a same-directory temporary and atomically rename it.
place_file() {
    local src="$1" dest="$2"
    local tmp="${dest}.auto-xdp-tmp-${BASHPID:-$$}"
    priv_mkdir "$(dirname "$dest")"
    if _can_write_path "$dest"; then
        cp "$src" "$tmp" && mv -f "$tmp" "$dest"
    else
        as_root cp "$src" "$tmp" && as_root mv -f "$tmp" "$dest"
    fi
}

# ---------------------------------------------------------------------------
# Reading the installed tree
#
# Installed configuration and state are root-only: 0600 files, and whole
# directories when the install ran under a strict umask (sudo keeps the
# invoking user's). In sudo mode a plain test or read sees them as missing or
# unreadable, so an upgrade either dies half-way or quietly proceeds as if
# nothing was installed. These helpers look at such paths as root while
# parsing and validation stay unprivileged.
# ---------------------------------------------------------------------------

# test(1) that still answers when only root can see the path. Meant for the
# existence primaries (-e -f -d -L): what the caller can see is true for root
# as well, so only a negative answer is asked again.
priv_test() {
    test "$@" 2>/dev/null || as_root test "$@"
}

# Print FILE, through sudo only when the caller cannot read it.
priv_cat() {
    if [[ -r "$1" ]]; then
        cat "$1"
    else
        as_root cat "$1"
    fi
}

# Create an empty file for root-only content and store its path in the
# variable named by $1. It is never exposed: mktemp creates the directory 0700
# and the file 0600 whatever the umask, and the directory is not shared, so no
# other user can read, pre-create or replace the file. _cleanup_on_exit
# removes the whole directory.
priv_private_file() {
    local _file
    if [[ -z "${SETUP_PRIVATE_DIR:-}" || ! -d "$SETUP_PRIVATE_DIR" ]]; then
        SETUP_PRIVATE_DIR=$(mktemp -d) || return 1
    fi
    _file=$(mktemp "${SETUP_PRIVATE_DIR}/file.XXXXXX") || return 1
    printf -v "$1" '%s' "$_file"
}

# Copy FILE into a private file (see priv_private_file) and store the copy's
# path in the variable named by $2. Root only writes into a pipe; the copy is
# created and filled by the caller.
priv_private_copy() {
    local _copy=""
    priv_private_file _copy || return 1
    priv_cat "$1" > "$_copy" || return 1
    printf -v "$2" '%s' "$_copy"
}

# Store in the variable named by $2 a path through which the caller can read
# FILE: FILE itself when it is readable, a private copy otherwise.
priv_readable_path() {
    if [[ -r "$1" ]]; then
        printf -v "$2" '%s' "$1"
    else
        priv_private_copy "$1" "$2"
    fi
}

# The word to print after "sudo " in a hint. sudoers on RHEL-family hosts set
# a secure_path without /usr/local/bin, where "sudo axdp" answers "command
# not found" and only the full path works. sudo itself is asked when it cannot
# prompt (root, or the timestamp primed by priv_init); otherwise the bare name
# is kept only for the distro families whose stock sudoers resolve it. The
# full path is right everywhere, so every doubt falls back to it.
sudo_axdp_command() {
    local found=""
    if command -v sudo >/dev/null 2>&1 \
            && [[ ${EUID:-$(id -u)} -eq 0 || ${PRIV_PRIMED:-0} -eq 1 ]] \
            && found=$(sudo -n sh -c 'command -v axdp || echo -' 2>/dev/null </dev/null); then
        if [[ "$found" == "$AXDP_CMD" || ( "$found" == /* && "$found" -ef "$AXDP_CMD" ) ]]; then
            printf 'axdp\n'
        else
            printf '%s\n' "$AXDP_CMD"
        fi
        return 0
    fi
    case "${DISTRO_FAMILY:-unknown}" in
        debian|suse|arch|alpine) printf 'axdp\n' ;;
        *) printf '%s\n' "$AXDP_CMD" ;;
    esac
}

usage() {
    cat <<'EOF'
Usage: bash setup_xdp.sh [--yes] [--check-update] [--force] [--all-interfaces] [interface...]

Runs as an ordinary user and escalates with sudo only for the steps that need
it (package installs, writes under /usr/local/lib & /etc, service management,
and loading the XDP backend). Running the whole script with sudo still works.

Options:
  -y, --yes          Approve the transaction summary without being asked (for
                     unattended installs). It approves what the summary states,
                     which includes the settings it announces as resolved after
                     the prerequisite checks, and nothing else: local files that
                     differ from GitHub and a running irqbalance are left as
                     they are, and an XDP program of another origin that the
                     summary could not list stops the run
  --check-update     Compare local files with GitHub by SHA-256 and ask before pulling
  --force            Approve everything without being asked: the summary, and
                     also replacing local files with the GitHub versions,
                     unloading an XDP program of another origin and stopping
                     irqbalance
  --check-env        Print detected package manager and init system, then exit
  --dry-run          Report planned actions without changing the system
  --all-interfaces   Deploy to all active non-loopback interfaces automatically
  --allow-container-interfaces
                     Allow explicitly included veth/container interfaces
  -h, --help         Show this help

Environment (read by this installer run; not saved for the service, whose
launcher reads the same variables from its own environment):
  AUTO_XDP_VERIFIER_SUMMARY=1
                     Print the BPF verifier summary of the XDP program load
                     (loads with bpftool -d, which takes seconds longer)
  AUTO_XDP_VERIFIER_LOG_LINES=N
                     Trailing lines of the bpftool log reported when the XDP
                     program fails to load (default 200)

Exit status:
  0   installed (or the requested report was printed)
  1   the installation failed, or it was declined
  66  a question needs an answer and there is no terminal to ask on; the
      installation was not changed. Use --yes. No other outcome ends with 66.

Examples:
  bash setup_xdp.sh                    # preview the detected interfaces and confirm
  bash setup_xdp.sh --all-interfaces   # deploy to all active interfaces
  bash setup_xdp.sh eth0 eth1          # deploy to specific interfaces
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --check-update)
                CHECK_UPDATES=1
                shift
                ;;
            --yes|-y)
                ASSUME_YES=1
                shift
                ;;
            --force)
                FORCE=1
                shift
                ;;
            --check-env)
                CHECK_ENV=1
                shift
                ;;
            --dry-run)
                DRY_RUN=1
                shift
                ;;
            --internal-phase2)
                # Hidden: privileged backend continuation re-exec'd via sudo.
                INTERNAL_PHASE2=1
                shift
                ;;
            --result-file)
                RESULT_FILE="$2"
                shift 2
                ;;
            --internal-existing-install)
                # Hidden, like the next one: read by the backend continuation only.
                PHASE2_EXISTING_INSTALL=1
                shift
                ;;
            --internal-xdp-unload-approved)
                PHASE2_XDP_UNLOAD_APPROVED="$2"
                shift 2
                ;;
            --all-interfaces|-a)
                ALL_IFACES=1
                shift
                ;;
            --allow-container-interfaces)
                AUTO_XDP_ALLOW_CONTAINER=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            --)
                shift
                break
                ;;
            -*)
                die "Unknown option: $1"
                ;;
            *)
                IFACES+=("$1")
                shift
                ;;
        esac
    done

    if [[ $# -gt 0 ]]; then
        die "Unexpected argument: $1"
    fi
}

# The configuration that will be in effect: the installed one, or for a first
# install the template shipped with these sources.
load_effective_config() {
    local shown="${SOURCE_ROOT:-$BOOTSTRAP_LOCAL_ROOT}/config.toml" scope="" status=0
    local config_file="$shown"
    if priv_test -f "$TOML_CONFIG"; then
        shown="$TOML_CONFIG"
        scope=interfaces
        # Unreadable is not absent: a policy that could not be read must not
        # turn into "no policy" and a different set of protected interfaces.
        priv_readable_path "$TOML_CONFIG" config_file \
            || die "Could not read ${TOML_CONFIG}; no interfaces changed."
    elif [[ ! -f "$shown" ]]; then
        # Nothing the operator wrote is at fault, so nothing is theirs to
        # correct: this installer was started without the files next to it.
        die "The installer's sources are incomplete: ${shown} is missing. The current installation was not changed."
    fi
    _read_config_settings "$config_file" "$scope" || status=$?
    [[ $status -ne 3 ]] || _die_unusable_config "$shown"
    [[ $status -eq 0 ]] || die "Could not read ${shown}; no interfaces changed."
}

# Print as key=value lines what the plan states about FILE and what interface
# selection takes from it. A file that cannot be used is answered with one
# "error=" line and status 3, so that the caller names the file and the reason
# where Python would print a traceback.
_config_plan_fields() {
    "${PYTHON3_BIN:-python3}" - "$1" <<'PY'
import sys
sys.path[:] = [entry for entry in sys.path if entry]
try:
    import tomllib
except ImportError:
    import tomli as tomllib


def unusable(reason):
    print(f"error={reason}")
    raise SystemExit(3)


def one_line(value):
    return " ".join(str(value).split())


try:
    with open(sys.argv[1], "rb") as handle:
        config = tomllib.load(handle)
except (OSError, ValueError) as exc:
    unusable(one_line(exc))
tables = {}
for name in ("interfaces", "policy", "geoip"):
    tables[name] = config.get(name, {})
    if not isinstance(tables[name], dict):
        unusable(f"[{name}] must be a table")
interfaces = tables["interfaces"]
for key in ("include", "exclude"):
    names = interfaces.get(key, [])
    # Each name becomes one output line below.
    if not isinstance(names, list) or any(
        not isinstance(name, str) or not name or not name.isprintable() for name in names
    ):
        unusable(f"interfaces.{key} must be a list of interface names")
policy = str(tables["policy"].get("mode", "audit")).lower()
if policy not in {"observe", "audit", "enforce"}:
    unusable("policy.mode must be one of observe, audit, enforce")
print(f"present={1 if interfaces else 0}")
print(f"mode={one_line(interfaces.get('mode', 'auto'))}")
for name in interfaces.get("include", []):
    print(f"include={name}")
for name in interfaces.get("exclude", []):
    print(f"exclude={name}")
print(f"allow_container={1 if interfaces.get('allow_container', False) else 0}")
print(f"xdp_mode={one_line(interfaces.get('xdp_mode', 'auto'))}")
print(f"policy={policy}")
print(f"geoip={1 if tables['geoip'].get('enabled', False) is True else 0}")
PY
}

# Store the firewall policy mode and the GeoIP choice of FILE, and with
# "interfaces" as $2 its interface policy as well. Status 3 says FILE itself is
# unusable and CONFIG_ERROR why; any other failure is the reader's own.
_read_config_settings() {
    local fields line key value status=0
    CONFIG_ERROR=""
    fields=$(_config_plan_fields "$1") || status=$?
    if [[ $status -ne 0 ]]; then
        [[ $status -ne 3 ]] || CONFIG_ERROR="${fields#error=}"
        return "$status"
    fi
    while IFS= read -r line; do
        key=${line%%=*}
        value=${line#*=}
        case "$key" in
            policy) CONFIG_POLICY_MODE="$value" ;;
            geoip) CONFIG_GEOIP_ENABLED="$value" ;;
        esac
        [[ ${2:-} == interfaces ]] || continue
        case "$key" in
            present) INTERFACE_POLICY_PRESENT="$value" ;;
            mode) INTERFACE_CONFIG_MODE="$value" ;;
            include) INTERFACE_CONFIG_INCLUDE+=("$value") ;;
            exclude) INTERFACE_CONFIG_EXCLUDE+=("$value") ;;
            allow_container) INTERFACE_ALLOW_CONTAINER="$value" ;;
            xdp_mode) INTERFACE_XDP_MODE="$value" ;;
        esac
    done <<< "$fields"
}

_die_unusable_config() {
    die "${1} cannot be used: ${CONFIG_ERROR}. Correct the file and run the installer again; the current installation was not changed."
}

_policy_summary() {
    case "$1" in
        enforce) printf 'Enforce configured rules on the target interfaces\n' ;;
        observe) printf 'Observe (enforcement stays off)\n' ;;
        *) printf 'Audit only (enforcement stays off)\n' ;;
    esac
}

print_basic_info() {
    printf '\n%sResolved installation settings%s\n' "$BOLD" "$NC"
    echo "  distro         : ${DISTRO_NAME} (${DISTRO_FAMILY} family)"
    echo "  kernel         : $(uname -r) $(uname -m)"
    if [[ ${#IFACES[@]} -eq 1 ]]; then
        echo "  interface      : ${IFACES[0]}  [${IFACE_SOURCE:-arguments}]"
    else
        echo "  interfaces     : ${IFACES[*]}  [${IFACE_SOURCE:-arguments}]"
    fi
    echo "  firewall policy: $(_policy_summary "$CONFIG_POLICY_MODE")"
    if [[ -n "${FOREIGN_XDP_IFACES:-}" ]]; then
        echo "  attached XDP   : $(_foreign_xdp_summary "$FOREIGN_XDP_IFACES")"
    fi
    local reader
    reader=$(_geoip_reader_plan)
    [[ "$reader" == none ]] || echo "  GeoIP reader   : $(_geoip_reader_summary "$reader")"
    echo "  backend        : auto (XDP preferred, nftables fallback)"
    echo "  package manager: $PKG_MANAGER"
    echo "  service manager: $INIT_SYSTEM"
    if [[ "$PRIV_MODE" == "root" ]]; then
        echo "  privilege      : root"
    else
        echo "  privilege      : ${USER:-$(id -un)} (sudo escalation when needed)"
    fi
    echo "  install dir    : $INSTALL_DIR"
    echo "  config dir     : $CONFIG_DIR"
    if [[ ${EXISTING_INSTALL:-0} -eq 1 ]]; then
        log_printf '%b\n' "  existing       : ${YELLOW}detected${NC} — runtime files will be replaced"
    else
        echo "  existing       : none (fresh install)"
    fi
    if _release_retention_changed; then
        print_release_retention_plan "$RESOLVED_RELEASES" settings
    fi
    echo ""
}

get_active_interfaces() {
    local source_root="${SOURCE_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
    local state_json="" link_json=""
    local -a exclude_args=()
    local excluded_iface
    for excluded_iface in "${INTERFACE_CONFIG_EXCLUDE[@]:-}"; do
        [[ -n "$excluded_iface" ]] && exclude_args+=(--exclude "$excluded_iface")
    done
    link_json=$(ip -j -d link show) || {
        echo "Cannot discover interface types; iproute2 JSON support is required." >&2
        return 1
    }
    state_json=$(PYTHONPATH="$source_root" "${PYTHON3_BIN:-python3}" \
        -m auto_xdp.install_state select --input - "${exclude_args[@]}" <<< "$link_json") || return 1
    "${PYTHON3_BIN:-python3}" -c '
import json, sys
for name in json.load(sys.stdin).get("interfaces", {}):
    print(name)
' <<< "$state_json"
}

_stage_machine_interface_state() {
    local source_root="${SOURCE_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
    local link_json="" state_file=""
    link_json=$(ip -j -d link show) || {
        echo "Cannot verify interface types; interface selection was not saved." >&2
        return 1
    }
    state_file=$(mktemp)
    _SETUP_TMPFILES+=("$state_file")

    local -a explicit_args=()
    if [[ "$IFACE_SOURCE" != "host auto-discovery" && "$IFACE_SOURCE" != "all active interfaces" ]]; then
        local iface
        for iface in "${IFACES[@]}"; do
            explicit_args+=(--interface "$iface")
        done
    fi
    local -a previous_args=()
    local previous_state=""
    if priv_test -f "$MACHINE_STATE"; then
        priv_readable_path "$MACHINE_STATE" previous_state || return 1
        previous_args=(--machine-state "$previous_state")
    fi
    local -a container_args=()
    case "${AUTO_XDP_ALLOW_CONTAINER:-${INTERFACE_ALLOW_CONTAINER:-0}}" in
        1|true|TRUE|yes|YES) container_args=(--allow-container) ;;
    esac
    local -a exclude_args=()
    local excluded_iface
    for excluded_iface in "${INTERFACE_CONFIG_EXCLUDE[@]:-}"; do
        [[ -n "$excluded_iface" ]] && exclude_args+=(--exclude "$excluded_iface")
    done

    if printf '%s\n' "$link_json" \
        | PYTHONPATH="$source_root" "${PYTHON3_BIN:-python3}" \
            -m auto_xdp.install_state select --input - \
            "${explicit_args[@]}" "${previous_args[@]}" "${container_args[@]}" \
            "${exclude_args[@]}" --default-xdp-mode "${INTERFACE_XDP_MODE:-auto}" \
            --write "$state_file" >/dev/null; then
        MACHINE_STATE_CANDIDATE="$state_file"
    else
        return 1
    fi
}

# How the target interfaces were chosen; shown in the basic-info block and the
# deployment summary so a reinstall never silently changes coverage.
IFACE_SOURCE="arguments"

# Reuse the IFACES recorded by a previous install so a bare re-run keeps
# covering the same interfaces. Saved interfaces that no longer exist are
# dropped (with a note in IFACE_SOURCE); returns 1 when nothing usable remains.
_reuse_installed_ifaces() {
    local reader=priv_cat
    if [[ ${1:-} == preview ]]; then
        [[ -f "$CONFIG_FILE" && -r "$CONFIG_FILE" ]] || return 1
        reader=cat
    else
        priv_test -f "$CONFIG_FILE" || return 1
    fi
    local line="" saved=""
    # No early-exit filter: closing the pipe on a privileged cat would turn
    # into a pipefail error.
    line=$("$reader" "$CONFIG_FILE" 2>/dev/null | sed -n '/^IFACES=/p') || return 1
    line="${line%%$'\n'*}"
    [[ -n "$line" ]] || return 1
    saved="${line#IFACES=}"
    saved="${saved%\"}"
    saved="${saved#\"}"
    [[ -n "$saved" ]] || return 1

    local -a valid=() gone=()
    local _iface
    for _iface in $saved; do
        if ip link show "$_iface" &>/dev/null; then
            valid+=("$_iface")
        else
            gone+=("$_iface")
        fi
    done
    [[ ${#valid[@]} -gt 0 ]] || return 1

    IFACES=("${valid[@]}")
    if [[ ${#gone[@]} -gt 0 ]]; then
        IFACE_SOURCE="existing install; dropped missing: ${gone[*]}"
    else
        IFACE_SOURCE="existing install"
    fi
    return 0
}

# Succeeds when config.toml's [interfaces] table chooses the interfaces itself:
# it includes or excludes some, or leaves auto mode. The installer writes the
# table with nothing included or excluded, and that chooses nothing: an
# existing install then keeps the interfaces it covers instead of discovering
# again, which would add every bridge the host has gained since (Docker's).
_interface_policy_selects() {
    [[ ${INTERFACE_POLICY_PRESENT:-0} -eq 1 ]] || return 1
    [[ ${#INTERFACE_CONFIG_INCLUDE[@]} -gt 0 || ${#INTERFACE_CONFIG_EXCLUDE[@]} -gt 0 \
        || "${INTERFACE_CONFIG_MODE:-auto}" != auto ]]
}

# Silent: resolves IFACES/IFACE only; the result is reported in the basic-info
# block printed at the top of the run.
_select_target_interfaces() {
    local discovered=""
    if [[ ${#IFACES[@]} -eq 0 && ${#INTERFACE_CONFIG_INCLUDE[@]} -gt 0 ]]; then
        IFACES=("${INTERFACE_CONFIG_INCLUDE[@]}")
        IFACE_SOURCE="config.toml interfaces.include"
    fi
    if [[ $ALL_IFACES -eq 1 ]]; then
        discovered=$(get_active_interfaces) || { die "Interface discovery failed; no interfaces changed."; return 1; }
        IFACES=()
        [[ -z "$discovered" ]] || mapfile -t IFACES <<< "$discovered"
        [[ ${#IFACES[@]} -gt 0 ]] || die "No active non-loopback interfaces found."
        IFACE_SOURCE="all active interfaces"
    elif [[ ${#IFACES[@]} -eq 0 ]]; then
        if ! _interface_policy_selects && _reuse_installed_ifaces "${1:-}"; then
            :
        else
            discovered=$(get_active_interfaces) || { die "Interface discovery failed; no interfaces changed."; return 1; }
            IFACES=()
            [[ -z "$discovered" ]] || mapfile -t IFACES <<< "$discovered"
            if [[ ${#IFACES[@]} -gt 0 ]]; then
                IFACE_SOURCE="host auto-discovery"
            else
                die "No eligible active Ethernet interfaces found; check interfaces.exclude or specify an interface."
                return 1
            fi
        fi
    fi

    local _iface
    for _iface in "${IFACES[@]}"; do
        ip link show "$_iface" &>/dev/null || die "Interface '$_iface' does not exist."
    done

    IFACE="${IFACES[0]}"
}

resolve_target_interfaces() {
    _select_target_interfaces || return 1
    _stage_machine_interface_state
}

print_deployment_summary() {
    local axdp
    axdp=$(sudo_axdp_command)
    local action="Installed"
    [[ ${EXISTING_INSTALL:-0} -eq 0 ]] || action="Replaced"
    printf '\n%s%s:%s\n  Auto XDP\n' "$BOLD" "$action" "$NC"
    if [[ -n "${RELEASE_NAME:-}" ]]; then
        printf '  Release        : %s\n' "$RELEASE_NAME"
    fi
    if [[ -n "${PREVIOUS_RELEASE:-}" ]]; then
        printf '  Previous       : %s\n' "$PREVIOUS_RELEASE"
    fi
    if [[ ${#RELEASES_KEPT[@]} -gt 0 ]]; then
        # The plan's removed releases: what recovery discarded before this
        # installation started, and what was pruned after it was committed.
        local -a removed=(${RELEASE_DISCARDED:+"$RELEASE_DISCARDED"} ${RELEASES_REMOVED[@]+"${RELEASES_REMOVED[@]}"})
        printf '  Kept releases  : %s\n' "${RELEASES_KEPT[*]}"
        printf '  Pruned releases: %s\n' "${removed[*]:-none}"
    fi
    if [[ ${#RELEASES_NOT_REMOVED[@]} -gt 0 ]]; then
        printf '  Not removed    : %s (see the warning above)\n' "${RELEASES_NOT_REMOVED[*]}"
    fi
    echo "  Source         : ${SOURCE_REVISION:-local}${SOURCE_CHECKOUT_NOTE:+ (${SOURCE_CHECKOUT_NOTE})}"
    if [[ ${#IFACES[@]} -eq 1 ]]; then
        echo "  Interface      : ${IFACES[0]}  [${IFACE_SOURCE:-arguments}]"
    else
        echo "  Interfaces     : ${IFACES[*]}  [${IFACE_SOURCE:-arguments}]"
    fi
    if [[ ${POLICY_DEFERRED:-0} -eq 1 ]]; then
        echo "  Backend        : inactive (audit-only)"
        echo "  Next step      : review with 'sudo ${axdp} discover', then run 'sudo ${axdp} enable'"
    elif [[ "$ACTIVE_BACKEND" == "xdp" ]]; then
        echo "  Backend        : XDP ($ACTIVE_XDP_MODE mode)"
        echo "  Verification   : every interface program ID"
        echo "  BPF maps       : $BPF_PIN_DIR/"
    else
        if [[ "${REQUESTED_BACKEND:-auto}" == "nftables" ]]; then
            echo "  Backend        : nftables (configured)"
        else
            echo "  Backend        : nftables fallback"
            echo "  Fallback reason: ${XDP_FALLBACK_REASON:-XDP unavailable}"
        fi
        echo "  nftables table : ${NFT_FAMILY:-inet} ${NFT_TABLE:-auto_xdp}"
        echo "  Coverage       : ports, ACL, trust, malformed/bogon, rates and conn caps"
        echo "  XDP-only       : BPF handlers, ring-buffer telemetry, pre-stack throughput"
    fi
    echo "  Init system    : $INIT_SYSTEM"
    if [[ "$INIT_SYSTEM" == "systemd" ]]; then
        echo "  Sync service   : systemd $SERVICE_NAME"
        echo "  Relay service  : systemd ${RELAY_SERVICE_NAME:-auto-xdp-relay}"
    elif [[ "$INIT_SYSTEM" == "openrc" ]]; then
        echo "  Sync service   : openrc $SERVICE_NAME"
        echo "  Relay service  : openrc ${RELAY_SERVICE_NAME:-auto-xdp-relay}"
    else
        echo "  Sync service   : not installed"
        echo "  Relay service  : not installed"
    fi
    [[ -z "${GEOIP_READER_STATUS:-}" ]] || echo "  GeoIP reader   : $GEOIP_READER_STATUS"
    echo "  Config         : $TOML_CONFIG"
    echo "  Machine state  : $MACHINE_STATE"
    echo "  Runtime state  : $RUNTIME_STATE"
    echo "  Launcher       : $RUNNER_SCRIPT"
    echo "  Command        : $AXDP_CMD"
    if [[ ${EXISTING_INSTALL:-0} -eq 1 ]]; then
        echo "install_status=replace"
    else
        echo "install_status=fresh"
    fi
    echo "install_result=complete"
    echo ""
    echo "Next commands"
    echo "  status         : sudo ${axdp} status"
    echo "  dashboard      : sudo ${axdp}"
    echo "  live stats     : sudo ${axdp} stats --watch --rates --interval 2"
    echo "  sync ports     : sudo ${axdp} sync"
    echo "  list ports     : sudo ${axdp} ports"
    if [[ "$INIT_SYSTEM" == "systemd" || "$INIT_SYSTEM" == "openrc" ]]; then
        echo "  service restart: sudo ${axdp} restart"
    fi
    printf '\n%sComplete!%s\n' "$GREEN" "$NC"
}

# Run in a subshell because selection populates IFACES and the policy arrays.
# The preview never stages machine state or asks for privileged reads.
_preview_interfaces() (
    export PYTHONDONTWRITEBYTECODE=1
    if [[ $ALL_IFACES -eq 0 && ${#IFACES[@]} -gt 0 ]]; then
        printf '%s\n' "${IFACES[*]}"
        return 0
    fi
    CDPATH= cd -- "${SOURCE_ROOT:-$BOOTSTRAP_LOCAL_ROOT}" || return 1
    SOURCE_ROOT=$PWD
    [[ ! -d "$CONFIG_DIR" || -x "$CONFIG_DIR" ]] || return 1
    if [[ -e "$TOML_CONFIG" ]]; then
        [[ -r "$TOML_CONFIG" ]] && _read_config_settings "$TOML_CONFIG" interfaces || return 1
    fi
    if [[ $ALL_IFACES -eq 0 && -e "$CONFIG_FILE" && ! -r "$CONFIG_FILE" ]] && ! _interface_policy_selects; then
        return 1
    fi
    _select_target_interfaces preview || return 1
    printf '%s\n' "${IFACES[*]}"
)

# What the plan states about the three things an approval must cover: where
# the firewall runs, whether it enforces, and what is downloaded on top of the
# listed packages. An empty value could not be determined before privileges
# and tools are available; confirm_resolved_settings asks about it later.
PLAN_IFACES=""
PLAN_POLICY=""
PLAN_GEOIP_READER=""
# The interfaces whose XDP program the plan says will be unloaded, and after
# the prerequisites the ones it is really found on (see _foreign_xdp_to_unload).
PLAN_XDP_UNLOAD=""
FOREIGN_XDP_IFACES=""
# The retention report the plan printed (see print_release_retention_plan).
PLAN_RELEASES=""

# A fresh installation lists all attached XDP programs for approval. During
# an upgrade the privileged backend checks the retained pins before replacing
# a target or retiring a previous interface.
_foreign_xdp_to_unload() {
    [[ $1 -eq 0 && "$2" == enforce ]] || return 0
    foreign_xdp_interfaces || true
}

_foreign_xdp_summary() {
    printf 'Unload the XDP program found on %s (not attached by an Auto XDP installation)\n' "$1"
}

resolve_foreign_xdp() {
    FOREIGN_XDP_IFACES=$(_foreign_xdp_to_unload "${EXISTING_INSTALL:-0}" "$CONFIG_POLICY_MODE")
}

# 0 when what stays and goes among the releases is known, now that recovery
# has run and root can read the transaction file, and is not what the plan
# said (which may have been nothing).
_release_retention_changed() {
    [[ -n "$RESOLVED_RELEASES" && "$(_release_retention_decision "$RESOLVED_RELEASES")" \
        != "$(_release_retention_decision "$PLAN_RELEASES")" ]]
}

resolve_install_plan() {
    local config_file="" status=0 existing=0
    PLAN_IFACES=$(_preview_interfaces 2>/dev/null) || PLAN_IFACES=""
    PLAN_RELEASES=$(_preview_release_retention 2>/dev/null) || PLAN_RELEASES=""
    PLAN_POLICY=""
    PLAN_GEOIP_READER=""
    PLAN_XDP_UNLOAD=""
    if [[ -r "$TOML_CONFIG" ]]; then
        config_file="$TOML_CONFIG"
    elif [[ ! -e "$TOML_CONFIG" && ( ! -d "$CONFIG_DIR" || -x "$CONFIG_DIR" ) ]]; then
        config_file="${SOURCE_ROOT:-$BOOTSTRAP_LOCAL_ROOT}/config.toml"
    fi
    [[ -f "$config_file" ]] || return 0
    _read_config_settings "$config_file" 2>/dev/null || status=$?
    [[ $status -ne 3 ]] || _die_unusable_config "$config_file"
    # No Python that reads TOML yet: resolved after the prerequisites instead.
    [[ $status -eq 0 ]] || return 0
    PLAN_POLICY="$CONFIG_POLICY_MODE"
    PLAN_GEOIP_READER=$(_geoip_reader_plan)
    if existing_install_detected test || [[ -d "$CONFIG_DIR" && ! -x "$CONFIG_DIR" ]]; then
        existing=1
    fi
    PLAN_XDP_UNLOAD=$(_foreign_xdp_to_unload "$existing" "$PLAN_POLICY")
}

print_install_plan() {
    local action="Install (no existing runtime detected)" source="local source tree"
    local service_action="Install and start" existing=0
    if existing_install_detected test; then
        existing=1
        action="Replace existing runtime and preserve configuration"
        service_action="Stop, update and start"
    elif [[ -d "$CONFIG_DIR" && ! -x "$CONFIG_DIR" ]]; then
        existing=1
        action="Install or replace (administrative access needed to inspect configuration)"
    fi
    if [[ $PREFER_REMOTE_SOURCES -eq 1 ]]; then
        source="${AUTO_XDP_SOURCE_REF}${SOURCE_REVISION:+ (${SOURCE_REVISION:0:12})}"
    elif [[ -e "${BOOTSTRAP_LOCAL_ROOT:-}/.git" ]]; then
        local revision note
        if revision=$(git -C "$BOOTSTRAP_LOCAL_ROOT" rev-parse --short HEAD 2>/dev/null); then
            note=$(_local_checkout_note "$BOOTSTRAP_LOCAL_ROOT")
            source="local checkout (HEAD ${revision}${note:+, ${note}})"
        fi
    fi

    local services="no supported service manager detected"
    if [[ "$INIT_SYSTEM" != none ]]; then
        services="$service_action $SERVICE_NAME and $RELAY_SERVICE_NAME ($INIT_SYSTEM)"
    fi
    local cmd
    local -a missing=()
    for cmd in "${INSTALL_TOOL_COMMANDS[@]}"; do
        _tool_present "$cmd" || missing+=("$cmd")
    done
    _bpf_headers_present || missing+=("BPF development headers")

    local pending="confirmed separately once resolved (see the note below)" policy
    local -a unknown=()
    if [[ ${ASSUME_YES:-0} -eq 1 || $FORCE -eq 1 ]]; then
        pending="resolved after the prerequisite checks"
    fi
    [[ -n "$PLAN_IFACES" ]] || unknown+=("interfaces")
    if [[ -n "$PLAN_POLICY" ]]; then
        policy=$(_policy_summary "$PLAN_POLICY")
    else
        policy="$pending"
        unknown+=("firewall policy" "GeoIP reader download")
    fi

    printf '\n%s\n' "Auto XDP Transaction Summary"
    printf '  %-18s %s\n' "Auto XDP" "$action" "Source" "$source" \
        "Interfaces" "${PLAN_IFACES:-$pending}" "Package manager" "$PKG_MANAGER" \
        "Missing tools" "${missing[*]:-none}"
    if [[ $CHECK_UPDATES -eq 1 && $PREFER_REMOTE_SOURCES -eq 0 ]]; then
        printf '  %-18s %s\n' "Source updates" "$(_source_update_plan)"
    fi
    if [[ ${#missing[@]} -gt 0 ]]; then
        printf '  %-18s %s\n' "Package candidates" "$(package_list_for_manager)" \
            "Optional packages" "$(optional_package_list_for_manager)"
    fi
    printf '  %-18s %s\n' "Python runtime" "Check Python 3.10+, psutil, curses and TOML support" \
        "Runtime" "Build BPF objects and switch to the staged release"
    if [[ -n "$PLAN_GEOIP_READER" && "$PLAN_GEOIP_READER" != none ]]; then
        printf '  %-18s %s\n' "GeoIP reader" "$(_geoip_reader_summary "$PLAN_GEOIP_READER")"
    fi
    printf '  %-18s %s\n' "Firewall policy" "$policy"
    if [[ -n "$PLAN_XDP_UNLOAD" ]]; then
        printf '  %-18s %s\n' "Attached XDP" "$(_foreign_xdp_summary "$PLAN_XDP_UNLOAD")"
    fi
    printf '  %-18s %s\n' "Services" "$services"
    [[ $existing -eq 0 ]] || print_release_retention_plan "$PLAN_RELEASES"
    if [[ ${#unknown[@]} -gt 0 ]]; then
        local joined
        printf -v joined '%s, ' "${unknown[@]}"
        printf '\n  Not known yet: %s.\n' "${joined%, }"
        if [[ ${ASSUME_YES:-0} -eq 1 || $FORCE -eq 1 ]]; then
            printf '  %s\n' \
                'They are resolved after the prerequisite checks and listed under' \
                '"Resolved installation settings".'
        else
            printf '  %s\n' \
                'Approving now covers administrative access and the prerequisites listed' \
                'above. What will be enforced, and where, is then shown for a second' \
                'confirmation before the runtime, the firewall or a service is changed.'
        fi
    fi
    printf '\n'
}

# Repeat what is being approved on the terminal that asks. With standard
# output redirected (a log file, a pipe into tee) the operator would otherwise
# face a bare question; through tee the text simply appears twice.
_show_where_asked() {
    [[ ! -t 1 ]] || return 0
    if [[ -r /dev/tty ]] && { "$@" > /dev/tty; } 2>/dev/null; then
        return 0
    fi
    # confirm_yes_no falls back to a terminal on standard input and prompts on
    # standard error.
    [[ ! -t 0 ]] || "$@" >&2
}

# What became of an answer belongs on standard output like the rest of the
# run, and where the answer was typed: with output redirected the operator
# would otherwise be returned to the shell without a word.
_report_where_asked() {
    printf '%s\n' "$@"
    _show_where_asked printf '%s\n' "$@"
}

# Ask for approval of what the given command prints: 0 approved, 1 declined,
# EXIT_NOBODY_TO_ASK when there is no terminal to ask on.
_confirm_transaction() {
    [[ ${ASSUME_YES:-0} -eq 1 || $FORCE -eq 1 ]] && return 0
    local status=0
    _show_where_asked "$@"
    # Keep confirm_yes_no's terminal file descriptors local to the prompt.
    (confirm_yes_no 'Is this ok [y/N]: ' abort) || status=$?
    case "$status" in
        0) return 0 ;;
        2)
            printf '%s\n' "No terminal for confirmation. Use --yes for unattended installation." >&2
            NOBODY_TO_ASK=1
            return "$EXIT_NOBODY_TO_ASK"
            ;;
    esac
    _report_where_asked "Transaction cancelled."
    return 1
}

confirm_install_plan() {
    _confirm_transaction print_install_plan
}

_print_resolved_settings_for_approval() {
    print_basic_info
    printf '%s\n' "$1"
}

# The approval covered what the plan stated. Interfaces, policy mode or a
# download that were unknown then, or resolved differently since, are approved
# here: so far only prerequisites were installed.
confirm_resolved_settings() {
    local reader reason status=0 unstated_xdp
    local unchanged="Prerequisites installed so far stay; the runtime, the firewall and the services were not changed."
    reader=$(_geoip_reader_plan)
    unstated_xdp=$(_words_not_in "$FOREIGN_XDP_IFACES" "$PLAN_XDP_UNLOAD")
    # Whatever way this is passed, the backend may then unload what was shown.
    XDP_UNLOAD_APPROVED="$FOREIGN_XDP_IFACES"
    if [[ "${IFACES[*]}" == "$PLAN_IFACES" && "$CONFIG_POLICY_MODE" == "$PLAN_POLICY" \
            && "$reader" == "$PLAN_GEOIP_READER" && -z "$unstated_xdp" ]] \
            && ! _release_retention_changed; then
        return 0
    fi
    if [[ -n "$PLAN_IFACES" && -n "$PLAN_POLICY" ]]; then
        reason="These settings differ from the approved plan."
    else
        reason="These settings were not part of the approved plan."
    fi
    if [[ -n "$unstated_xdp" && ${ASSUME_YES:-0} -eq 1 && $FORCE -eq 0 ]]; then
        # The plan announced that interfaces and policy are resolved here.
        # Unloading somebody else's program it announced nowhere.
        _INSTALL_PHASE=""
        printf '%s\n' "$unchanged"
        die "An XDP program that no Auto XDP installation attached was found on ${unstated_xdp}. The approved plan did not state that it is unloaded, and --yes approves only what the plan states. Run the installer again to have it listed in the plan, or approve replacing it with --force."
    fi
    if [[ ${ASSUME_YES:-0} -eq 1 || $FORCE -eq 1 ]]; then
        # Nobody is asked; the log still says what the plan did not cover.
        printf '%s Continuing because --yes or --force was given.\n' "$reason"
        return 0
    fi
    printf '%s\n' "$reason"
    _confirm_transaction _print_resolved_settings_for_approval "$reason" || status=$?
    if [[ $status -ne 0 ]]; then
        # A cancelled run is not a failed transaction.
        _INSTALL_PHASE=""
        _report_where_asked "$unchanged"
    fi
    return "$status"
}

dry_run_report() {
    detect_pkg_manager || die "No supported package manager found."
    detect_init_system

    local detected_ifaces
    detected_ifaces=$(_preview_interfaces 2>/dev/null) || detected_ifaces="undetected"

    echo "mode=dry-run"
    echo "distro_id=$DISTRO_ID"
    echo "distro_name=$DISTRO_NAME"
    echo "distro_family=$DISTRO_FAMILY"
    echo "package_manager=$PKG_MANAGER"
    echo "init_system=$INIT_SYSTEM"
    echo "interfaces=${detected_ifaces:-undetected}"
    echo "missing_commands=$(for cmd in "${INSTALL_TOOL_COMMANDS[@]}"; do _tool_present "$cmd" || printf '%s ' "$cmd"; done | sed 's/[[:space:]]*$//')"
    echo "planned_packages=$(package_list_for_manager; optional_package_list_for_manager; printf ' python3-psutil python3-tomli-if-python310')"
    echo "optional_downloads=maxminddb==${GEOIP_READER_VERSION} (PyPI source archive, SHA-256 pinned; only with [geoip] enabled = true and no installed reader)"
    echo "planned_actions=check-dependencies,compile-xdp,deploy-backend,install-runtime,initial-sync,install-service"
    echo "note=dry-run performs no installs, no downloads, and no system changes"
}
