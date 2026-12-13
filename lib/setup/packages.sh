INSTALL_TOOL_COMMANDS=(clang bpftool pahole llvm-objcopy python3 curl tar find ip nft)

pkg_update() {
    case "$PKG_MANAGER" in
        apt-get)
            as_root apt-get update -qq
            ;;
        dnf|yum)
            as_root "$PKG_MANAGER" -y makecache
            ;;
        zypper)
            as_root zypper --non-interactive refresh
            ;;
        pacman)
            if [[ -w /etc/pacman.conf ]] && ! grep -qx 'DisableSandbox' /etc/pacman.conf; then
                printf '\nDisableSandbox\n' >> /etc/pacman.conf
            fi
            as_root pacman -Sy --noconfirm
            ;;
        apk)
            as_root apk update
            ;;
        *)
            return 1
            ;;
    esac
}

pkg_install() {
    case "$PKG_MANAGER" in
        apt-get)
            as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
            ;;
        dnf)
            as_root dnf install -y "$@"
            ;;
        yum)
            as_root yum install -y "$@"
            ;;
        zypper)
            as_root zypper --non-interactive install -y "$@"
            ;;
        pacman)
            as_root pacman -S --disable-sandbox --noconfirm --needed "$@"
            ;;
        apk)
            as_root apk add --no-cache "$@"
            ;;
        *)
            return 1
            ;;
    esac
}

pkg_install_optional() {
    if ! pkg_install "$@"; then
        warn "Optional packages could not be installed: $*"
    fi
}

package_list_for_manager() {
    case "$PKG_MANAGER" in
        apt-get)
            # gcc-multilib only exists on x86_64; requesting it elsewhere makes
            # apt abort the whole install transaction.
            local multilib=""
            if [[ "$(uname -m)" == "x86_64" ]]; then
                multilib=" gcc-multilib"
            fi
            echo "clang llvm libbpf-dev build-essential pahole iproute2 curl tar findutils python3 python3-pip nftables${multilib}"
            ;;
        dnf|yum)
            echo "clang llvm libbpf-devel bpftool dwarves iproute curl tar findutils python3 python3-pip gcc make nftables"
            ;;
        zypper)
            echo "clang llvm libbpf-devel bpftool dwarves iproute2 curl tar findutils python3 python3-pip gcc make nftables"
            ;;
        pacman)
            echo "clang llvm libbpf pahole iproute2 curl tar findutils python python-pip bpf base-devel nftables"
            ;;
        apk)
            echo "clang llvm libbpf-dev bpftool pahole iproute2 curl tar findutils python3 py3-pip build-base nftables"
            ;;
        *)
            return 1
            ;;
    esac
}

optional_package_list_for_manager() {
    case "$PKG_MANAGER" in
        apt-get)
            echo "linux-headers-$(uname -r)"
            ;;
        dnf|yum)
            echo "kernel-headers kernel-devel"
            ;;
        zypper)
            echo "kernel-devel"
            ;;
        pacman|apk)
            echo "linux-headers"
            ;;
        *)
            return 1
            ;;
    esac
}

install_bpftool_apt() {
    local kernel_tools_package="linux-tools-$(uname -r)"
    _tool_present bpftool && return 0
    pkg_install "$kernel_tools_package" || true
    _tool_present bpftool && return 0
    pkg_install bpftool || true
    _tool_present bpftool
}

enable_rpm_build_repos() {
    [[ "$PKG_MANAGER" == "dnf" || "$PKG_MANAGER" == "yum" ]] || return 0
    case " ${DISTRO_ID:-} ${DISTRO_LIKE:-} " in
        *" rocky "*|*" alma "*|*" almalinux "*|*" rhel "*|*" centos "*) ;;
        *) return 0 ;;
    esac
    command -v dnf >/dev/null 2>&1 || return 0

    local repo_list repo details state candidate build_repo=""
    local -A repo_states=()
    local -a enabled_baseos=() candidates=()
    if ! repo_list=$(as_root env LC_ALL=C dnf -q repolist --all); then
        warn "Could not list build repositories; libbpf-devel may require CodeReady Builder/CRB. Check: dnf repolist --all"
        return 0
    fi
    while read -r repo details; do
        [[ "$details" =~ [[:space:]](enabled|disabled)$ ]] || continue
        state="${BASH_REMATCH[1]}"
        repo_states["$repo"]="$state"
        if [[ "$state" == enabled && "$repo" == *-baseos-* ]]; then
            enabled_baseos+=("$repo")
        fi
    done <<<"$repo_list"

    for repo in crb powertools PowerTools; do
        [[ -n "${repo_states[$repo]:-}" ]] && candidates+=("$repo")
    done
    # Match the active RHEL BaseOS provider, architecture and update channel.
    # RHUI IDs differ between cloud images; never enable a wildcard that also
    # selects debug/source repositories or mixes RHUI and subscription content.
    for repo in "${enabled_baseos[@]}"; do
        [[ "$repo" != *-debug-* && "$repo" != *-source-* ]] || continue
        if [[ "$repo" =~ ^(rhui-)?rhel-([0-9]+)(-for-([[:alnum:]_]+))?-baseos(-[[:alnum:]-]+)?-rpms$ ]]; then
            candidate="${BASH_REMATCH[1]}codeready-builder-for-rhel-${BASH_REMATCH[2]}${BASH_REMATCH[4]:+-${BASH_REMATCH[4]}}${BASH_REMATCH[5]}-rpms"
            [[ -n "${repo_states[$candidate]:-}" ]] && candidates+=("$candidate")
        fi
    done
    for candidate in "${candidates[@]}"; do
        [[ "${repo_states[$candidate]}" != enabled ]] || return 0
    done
    for candidate in "${candidates[@]}"; do
        if [[ -n "$build_repo" && "$build_repo" != "$candidate" ]]; then
            warn "Multiple build repositories match; enable the one supplying libbpf-devel manually. Check: dnf repolist --all"
            return 0
        fi
        build_repo="$candidate"
    done
    if [[ -z "$build_repo" ]]; then
        warn "No matching CodeReady Builder/CRB repository found for libbpf-devel. Check: dnf repolist --all"
        return 0
    fi

    info "Enabling build repository: $build_repo"
    if [[ "$build_repo" == codeready-builder-for-rhel-* && "$build_repo" != *-rhui-* ]]; then
        if ! as_root subscription-manager repos --enable "$build_repo"; then
            warn "Could not enable $build_repo; check subscription/content access with: subscription-manager repos --list"
        fi
    else
        if ! as_root dnf -y install dnf-plugins-core; then
            warn "Could not install dnf-plugins-core; enable $build_repo manually to obtain libbpf-devel."
        elif ! as_root dnf config-manager --set-enabled "$build_repo"; then
            warn "Could not enable $build_repo. Retry: dnf config-manager --set-enabled $build_repo"
        fi
    fi
    return 0
}

install_packages() {
    local package_list=()
    local optional_list=()

    enable_rpm_build_repos
    mapfile -t package_list < <(package_list_for_manager | tr ' ' '\n')
    mapfile -t optional_list < <(optional_package_list_for_manager | tr ' ' '\n')

    pkg_update || warn "Package index refresh failed; trying install with cached index"
    pkg_install "${package_list[@]}" || return 1
    for optional_package in "${optional_list[@]}"; do
        [[ -n "$optional_package" ]] || continue
        pkg_install_optional "$optional_package"
    done

    if [[ "$PKG_MANAGER" == "apt-get" ]]; then
        install_bpftool_apt
    fi
    return 0
}

ensure_psutil() {
    if python3 -c "import psutil" 2>/dev/null; then
        return 0
    fi

    case "$PKG_MANAGER" in
        apt-get)
            as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-psutil 2>/dev/null || as_root python3 -m pip install --quiet --break-system-packages psutil
            ;;
        dnf|yum)
            as_root "$PKG_MANAGER" install -y python3-psutil 2>/dev/null || as_root python3 -m pip install --quiet --break-system-packages psutil
            ;;
        zypper)
            as_root zypper --non-interactive install -y python3-psutil 2>/dev/null || as_root python3 -m pip install --quiet --break-system-packages psutil
            ;;
        pacman)
            as_root pacman -S --noconfirm --needed python-psutil 2>/dev/null || as_root python3 -m pip install --quiet --break-system-packages psutil
            ;;
        apk)
            as_root apk add --no-cache py3-psutil 2>/dev/null || as_root python3 -m pip install --quiet --break-system-packages psutil
            ;;
        *)
            as_root python3 -m pip install --quiet --break-system-packages psutil
            ;;
    esac
}

ensure_curses() {
    python3 -c "import curses" 2>/dev/null && return 0
    [[ "$PKG_MANAGER" == "zypper" ]] || return 1
    local curses_package
    curses_package=$(python3 -c \
        'import sys; print(f"python{sys.version_info.major}{sys.version_info.minor}-curses")')
    as_root zypper --non-interactive install -y "$curses_package" 2>/dev/null \
        && python3 -c "import curses" 2>/dev/null
}

# The dashboard's optional country and ASN columns read local MaxMind
# databases through the maxminddb package. One exact release is installed: its
# source archive is downloaded from PyPI, checked against the digest below,
# and the pure-Python package inside is copied into the release. Nothing is
# resolved or built, so the one archive serves every architecture, C library
# and Python version, and no installer program is fetched to run it.
GEOIP_READER_VERSION="3.3.0"
GEOIP_READER_URL="https://files.pythonhosted.org/packages/9d/95/a9c0db6ee1622f438f4b7d4a27ef755a70fd50b85c0bb102cbc53c52c61f/maxminddb-3.3.0.tar.gz"
GEOIP_READER_SHA256="bf0d031ae8536c3f255db2677712f32802a3075e19c5638fb39868e439fd8dfd"
# What that archive unpacks to (GEOIP_READER_FILES_PY, "digest"). An upgrade
# carries the reader over from the release it replaces instead of downloading
# it again, and only a copy with exactly these files is the pinned reader:
# the check does not rest on anything the old release says about itself.
GEOIP_READER_FILES_SHA256="3be338deaae901287a32fac68f2b73343ef72e329ef5228cad89787857e37c1c"

# The reader's files as _unpack_geoip_reader writes them, read from the
# directory $3: "digest" prints one SHA-256 over their names and contents,
# "copy" also writes them below $4 and prints the digest of what it wrote.
# Bytecode that an import left next to them, and anything else found there, is
# neither counted nor carried along.
GEOIP_READER_FILES_PY='
import hashlib, sys
from pathlib import Path

mode, version, source = sys.argv[1], sys.argv[2], Path(sys.argv[3])
info = f"maxminddb-{version}.dist-info"
try:
    names = sorted(f"maxminddb/{entry.name}" for entry in (source / "maxminddb").iterdir() if entry.name.endswith(".py"))
except OSError:
    raise SystemExit(1)
names += [f"{info}/INSTALLER", f"{info}/METADATA", f"{info}/licenses/LICENSE"]
digest = hashlib.sha256()
for name in names:
    path = source / name
    if path.is_symlink() or not path.is_file():
        raise SystemExit(1)
    data = path.read_bytes()
    digest.update(f"{name}\0{len(data)}\0".encode())
    digest.update(data)
    if mode == "copy":
        target = Path(sys.argv[4]) / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
print(digest.hexdigest())
'

# 0 when the Python that runs the dashboard can import a usable reader from
# its shared packages or from DIR ($1, a release's python directory). The
# dashboard may run under another account, so neither the installing user's
# own site packages nor the working directory count.
_geoip_reader_available() {
    # sudo creates the release under the invoking user's umask; a strict one
    # leaves it readable by root only.
    local -a reader=()
    [[ -z "${1:-}" || ( -r "$1" && -x "$1" ) ]] || reader=(as_root)
    # -B: a probe must not leave bytecode behind in a release.
    ${reader[@]+"${reader[@]}"} "${PYTHON3_BIN:-python3}" -I -B - "${1:-}" <<'PY'
import sys
from importlib.metadata import version

if sys.argv[1]:
    sys.path.insert(0, sys.argv[1])
from maxminddb import open_database

major, minor, *_ = version("maxminddb").split(".")
raise SystemExit((int(major), int(minor)) < (2, 7))
PY
}

# 0 when the release in service holds exactly the pinned reader. A release
# that only root can look into is asked as root, but never before the
# operator approved the use of privileges: until then the answer is no.
_geoip_reader_reusable() {
    local source="${CURRENT_LINK}/python" digest
    local -a reader=()
    if [[ ! ( -r "$source" && -x "$source" ) ]]; then
        [[ "$PRIV_MODE" == root || ${PRIV_PRIMED:-0} -eq 1 ]] || return 1
        reader=(as_root)
    fi
    digest=$(${reader[@]+"${reader[@]}"} "${PYTHON3_BIN:-python3}" -I -B -c "$GEOIP_READER_FILES_PY" \
        digest "$GEOIP_READER_VERSION" "$source" 2>/dev/null) || return 1
    [[ "$digest" == "$GEOIP_READER_FILES_SHA256" ]]
}

# How this install provides the reader: "none" when GeoIP is off or the
# dashboard's Python already has one, "reuse" when the release in service
# holds the pinned one, otherwise "download".
_geoip_reader_plan() {
    if [[ ${CONFIG_GEOIP_ENABLED:-0} -ne 1 ]] || _geoip_reader_available 2>/dev/null; then
        printf 'none\n'
    elif _geoip_reader_reusable; then
        printf 'reuse\n'
    else
        printf 'download\n'
    fi
}

# The plan line for "reuse" or "download"; nothing for "none".
_geoip_reader_summary() {
    case "$1" in
        reuse)
            printf 'Carry maxminddb %s over from the active release (files verified against the pinned ones; no download)\n' \
                "$GEOIP_READER_VERSION"
            ;;
        download)
            printf 'Download maxminddb %s from PyPI (source archive, SHA-256 pinned) for the dashboard\n' \
                "$GEOIP_READER_VERSION"
            ;;
    esac
}

_fetch_geoip_reader_archive() {
    curl --proto '=https' --tlsv1.2 -fsS --connect-timeout 15 --max-time 120 \
        -o "$1" "$GEOIP_READER_URL"
}

# Copy the pure-Python package and its metadata from ARCHIVE into DEST. The
# package reads its own version from that metadata when it is imported.
_unpack_geoip_reader() {
    "${PYTHON3_BIN:-python3}" -I - "$1" "$2" "$GEOIP_READER_VERSION" <<'PY'
import sys
import tarfile
from pathlib import Path, PurePosixPath

archive, dest, version = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
root = PurePosixPath(f"maxminddb-{version}")
metadata = dest / f"maxminddb-{version}.dist-info"
targets = {
    root / "PKG-INFO": metadata / "METADATA",
    root / "LICENSE": metadata / "licenses" / "LICENSE",
}
with tarfile.open(archive, "r:gz") as source:
    for member in source:
        path = PurePosixPath(member.name)
        target = targets.get(path)
        if target is None and path.parent == root / "maxminddb" and path.suffix == ".py":
            target = dest / "maxminddb" / path.name
        if target is None or not member.isfile():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.extractfile(member).read())
(metadata / "INSTALLER").write_text("auto-xdp-setup\n")
PY
}

# Copy the reader's files from the directory $1 into the release being staged.
# Succeeds only when what was written is the pinned reader and imports there;
# otherwise the release is left without one.
_install_geoip_reader_from() {
    local digest
    if digest=$(as_root "${PYTHON3_BIN:-python3}" -I -B -c "$GEOIP_READER_FILES_PY" \
                copy "$GEOIP_READER_VERSION" "$1" "$PYTHON_LIB_DIR" 2>/dev/null) \
            && [[ "$digest" == "$GEOIP_READER_FILES_SHA256" ]] \
            && _geoip_reader_available "$PYTHON_LIB_DIR"; then
        return 0
    fi
    # A copy that is not the pinned one, or does not import, must not be
    # found there later, nor shadow a later system package.
    as_root rm -rf "${PYTHON_LIB_DIR}/maxminddb" \
        "${PYTHON_LIB_DIR}/maxminddb-${GEOIP_READER_VERSION}.dist-info"
    return 1
}

# Put the reader into the release being staged and say in GEOIP_READER_STATUS
# what happened. Failing costs the dashboard two columns and nothing else, so
# the caller warns and carries on.
install_tui_geoip_reader() {
    if _geoip_reader_available "$PYTHON_LIB_DIR" 2>/dev/null; then
        GEOIP_READER_STATUS="already available to ${PYTHON3_BIN:-python3}"
        return 0
    fi
    # The release in service holds the pinned reader: nothing is downloaded,
    # and an upgrade without a route to PyPI keeps the dashboard's columns.
    if _geoip_reader_reusable && _install_geoip_reader_from "${CURRENT_LINK}/python" 2>/dev/null; then
        GEOIP_READER_STATUS="maxminddb ${GEOIP_READER_VERSION} (carried over from the previous release, files verified)"
        return 0
    fi
    GEOIP_READER_STATUS="not installed (see the warning above)"

    ensure_build_staging_dir || return 1
    local scratch="${BUILD_STAGING_DIR}/geoip-reader"
    local archive="${scratch}/maxminddb.tar.gz"
    rm -rf "$scratch"
    mkdir -p "$scratch/reader" || return 1
    if ! _fetch_geoip_reader_archive "$archive"; then
        warn "Could not download ${GEOIP_READER_URL}"
        return 1
    fi
    if [[ "$(sha256_of_file "$archive")" != "$GEOIP_READER_SHA256" ]]; then
        warn "The downloaded maxminddb archive does not match its pinned SHA-256 and was not used."
        return 1
    fi
    if ! { _unpack_geoip_reader "$archive" "$scratch/reader" \
            && _geoip_reader_available "$scratch/reader" \
            && _install_geoip_reader_from "$scratch/reader"; }; then
        warn "maxminddb ${GEOIP_READER_VERSION} could not be installed into the release."
        return 1
    fi
    GEOIP_READER_STATUS="maxminddb ${GEOIP_READER_VERSION} (installed with this release)"
}

ensure_python_runtime() {
    python3 - <<'PY' || die "Auto XDP requires Python 3.10 or newer."
import sys
raise SystemExit(0 if sys.version_info >= (3, 10) else 1)
PY
}

ensure_tomli_for_python310() {
    if python3 - <<'PY'
import sys
raise SystemExit(0 if sys.version_info >= (3, 11) else 1)
PY
    then
        return 0
    fi

    if python3 -c "import tomli" 2>/dev/null; then
        return 0
    fi

    case "$PKG_MANAGER" in
        apt-get)
            as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-tomli 2>/dev/null || as_root python3 -m pip install --quiet --break-system-packages tomli
            ;;
        dnf|yum)
            as_root "$PKG_MANAGER" install -y python3-tomli 2>/dev/null || as_root python3 -m pip install --quiet --break-system-packages tomli
            ;;
        zypper)
            as_root zypper --non-interactive install -y python3-tomli 2>/dev/null || as_root python3 -m pip install --quiet --break-system-packages tomli
            ;;
        pacman)
            as_root pacman -S --noconfirm --needed python-tomli 2>/dev/null || as_root python3 -m pip install --quiet --break-system-packages tomli
            ;;
        apk)
            as_root apk add --no-cache py3-tomli 2>/dev/null || as_root python3 -m pip install --quiet --break-system-packages tomli
            ;;
        *)
            as_root python3 -m pip install --quiet --break-system-packages tomli
            ;;
    esac
}

_tool_present() {
    if [[ "$1" == "bpftool" ]] && declare -F _auto_xdp_resolve_bpftool >/dev/null 2>&1; then
        _auto_xdp_resolve_bpftool
    else
        command -v "$1" &>/dev/null || return 1
        [[ "$1" != "bpftool" ]] || bpftool version >/dev/null 2>&1
    fi
}

_bpf_headers_present() {
    bpf_header_exists "linux/bpf.h" /usr/include "${ASM_INC:-}" \
        && bpf_header_exists "bpf/bpf_helpers.h" /usr/include /usr/local/include
}

# One checklist line per tool: ✓ when present, ✗ when missing. Missing tools
# are installed via the package manager, then re-checked line by line.
check_required_tools_step() {
    local missing=()
    local cmd

    step_begin "Checking required tools"
    for cmd in "${INSTALL_TOOL_COMMANDS[@]}"; do
        substep_try "$cmd" _tool_present "$cmd" || missing+=("$cmd")
    done

    local missing_bpf_headers=0
    if ! substep_try "BPF development headers" _bpf_headers_present; then
        missing_bpf_headers=1
    fi

    if [[ ${#missing[@]} -gt 0 || $missing_bpf_headers -eq 1 ]]; then
        substep_run "Installing via $PKG_MANAGER: ${missing[*]}" install_packages \
            || die_with_next "Package installation failed." "install the missing packages manually, then rerun: bash setup_xdp.sh ${IFACES[*]}"
        for cmd in "${missing[@]}"; do
            if ! substep_try "$cmd (after install)" _tool_present "$cmd"; then
                case "$cmd" in
                    clang)
                        warn "$cmd still missing — XDP backend may be unavailable"
                        ;;
                    bpftool)
                        warn "bpftool still missing — XDP backend may be unavailable"
                        warn "Install linux-tools-$(uname -r) and rerun."
                        ;;
                    tar)
                        warn "$cmd still missing — remote source staging will be unavailable"
                        ;;
                    nft)
                        warn "nft still missing — XDP conntrack activation and nftables fallback will be unavailable"
                        ;;
                    pahole|llvm-objcopy)
                        warn "$cmd still missing — ICMP kernel dependency BTF generation will be unavailable"
                        ;;
                esac
            fi
        done
        if [[ $missing_bpf_headers -eq 1 ]] \
                && ! substep_try "BPF development headers (after install)" _bpf_headers_present; then
            warn "BPF development headers still missing — XDP backend may be unavailable"
        fi
    fi

    _tool_present python3 || die_with_next "python3 not found after installation." "install Python 3.10 or newer, then rerun: bash setup_xdp.sh ${IFACES[*]}"
    _tool_present curl || die_with_next "curl not found after installation." "install curl, then rerun: bash setup_xdp.sh ${IFACES[*]}"
    if [[ $PREFER_REMOTE_SOURCES -eq 1 ]] && ! _tool_present tar; then
        die_with_next "tar not found after installation." "install tar, then rerun: bash setup_xdp.sh ${IFACES[*]}"
    fi
    _tool_present ip || die_with_next "ip command not found after installation." "install iproute2/iproute, then rerun: bash setup_xdp.sh ${IFACES[*]}"
    substep_run "python3 >= 3.10" ensure_python_runtime
    substep_run "python3 psutil module" ensure_psutil \
        || die_with_next "Failed to install the psutil Python module." "install python3-psutil (or pip install psutil), then rerun: bash setup_xdp.sh ${IFACES[*]}"
    substep_run "python3 curses module" ensure_curses \
        || die_with_next "Failed to load the curses Python module." "install the matching Python curses package (for example python313-curses), then rerun: bash setup_xdp.sh ${IFACES[*]}"
    substep_run "python3 TOML support" ensure_tomli_for_python310 \
        || die_with_next "Failed to install the tomli Python module." "install python3-tomli (or pip install tomli), then rerun: bash setup_xdp.sh ${IFACES[*]}"
    PYTHON3_BIN=$(command -v python3)
    step_ok "dependency checks finished"
}
