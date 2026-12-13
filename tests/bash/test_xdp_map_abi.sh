#!/usr/bin/env bash
# auto-xdp-test-suite: component
#
# xdp_maps_ready decides whether the pinned maps of an earlier start can be
# kept. It asked bpftool about every map and attribute separately (about 55
# bpftool processes, 12 s on a 2-vCPU host) and now reads one listing of all
# maps. The earlier implementation is kept below as the oracle: in every
# world a test builds, both must return the same status and print the same
# warnings.
set -euo pipefail
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
# shellcheck source=tests/bash/testlib.sh
source "$REPO_ROOT/tests/bash/testlib.sh"

FIXTURES="$REPO_ROOT/tests/bash/fixtures/xdp_map_abi"

# The oracle uses the original per-pin queries.

oracle_map_value_size_ok() {
    local _path="$1" _want="$2" _got=""
    _got=$(bpftool map show pinned "$_path" 2>/dev/null \
               | sed -n 's/.*\bvalue \([0-9]*\)B.*/\1/p')
    [[ -z "$_got" || "$_got" == "$_want" ]]
}

oracle_map_max_entries_ok() {
    local _path="$1" _want="$2" _got=""
    _got=$(bpftool map show pinned "$_path" 2>/dev/null \
               | sed -n 's/.*max_entries \([0-9]*\).*/\1/p')
    [[ -z "$_got" || "$_got" == "$_want" ]]
}

oracle_map_abi_shape_ok() {
    local path="$1" type="$2" key="$3" value="$4" info=""
    info=$(bpftool map show pinned "$path" 2>/dev/null) || return 0
    [[ "$info" =~ (^|[[:space:]])$type[[:space:]]+name[[:space:]] ]] || return 1
    [[ "$info" =~ key[[:space:]]${key}B([[:space:]]|$) ]] || return 1
    [[ "$info" =~ value[[:space:]]${value}B([[:space:]]|$) ]]
}

oracle_xdp_map_abi_ready() {
    local abi_file="" map_name="" field2="" field3="" field4="" field5=""
    abi_file=$(_xdp_map_abi_file) || {
        _auto_xdp_warn "XDP map ABI manifest is missing; forcing runtime reload"
        return 1
    }
    while read -r map_name field2 field3 field4 field5; do
        [[ -z "$map_name" || "$map_name" == \#* ]] && continue
        if [[ -n "$field5" ]]; then
            [[ "$field3" =~ ^[0-9]+$ && "$field4" =~ ^[0-9]+$ && "$field5" =~ ^[0-9]+$ ]] || return 1
            oracle_map_abi_shape_ok "${BPF_PIN_DIR}/${map_name}" "$field2" "$field3" "$field4" || return 1
            oracle_map_max_entries_ok "${BPF_PIN_DIR}/${map_name}" "$field5" || return 1
            continue
        fi
        [[ "$field2" =~ ^[0-9]+$ ]] || return 1
        oracle_map_max_entries_ok "${BPF_PIN_DIR}/${map_name}" "$field2" || {
            _auto_xdp_warn "${map_name} max_entries mismatch; forcing XDP reload"
            return 1
        }
    done <"$abi_file"
}

oracle_xdp_maps_ready() {
    local map_name="" missing=0
    # Drain the name list even if a pin is missing. Returning mid-stream
    # can give the producer a broken pipe and pollute the warnings.
    while IFS= read -r map_name; do
        [[ -n "$map_name" ]] || continue
        [[ -e "${BPF_PIN_DIR}/${map_name}" ]] || missing=1
    done < <(xdp_required_map_names)
    (( missing == 0 )) || return 1

    for map_name in tcp_whitelist tcp_zone_whitelist profile_ctx_map; do
        oracle_map_value_size_ok "${BPF_PIN_DIR}/${map_name}" 24 || {
            _auto_xdp_warn "${map_name} value_size mismatch; forcing XDP reload"
            return 1
        }
    done
    oracle_map_value_size_ok "${BPF_PIN_DIR}/xdp_runtime_cfg" 72 || {
        _auto_xdp_warn "xdp_runtime_cfg value_size mismatch; forcing XDP reload"
        return 1
    }
    oracle_map_value_size_ok "${BPF_PIN_DIR}/udp_global_rl" 40 || {
        _auto_xdp_warn "udp_global_rl value_size mismatch; forcing XDP reload"
        return 1
    }
    if ! oracle_map_value_size_ok "${BPF_PIN_DIR}/byte_counters" 32 ||
       ! oracle_map_max_entries_ok "${BPF_PIN_DIR}/byte_counters" 1; then
        _auto_xdp_warn "byte_counters layout mismatch; forcing XDP reload"
        return 1
    fi
    oracle_xdp_map_abi_ready || return 1
}

# BSD sed has no \b, so on macOS the guard for the sizes xdp_maps_ready itself
# insists on never fires, before or after the change. The implementations
# still have to agree there; only the status both return is another.
VALUE_GUARD_STATUS=0
[[ "$(printf 'key 4B  value 8B\n' | sed -n 's/.*\bvalue \([0-9]*\)B.*/\1/p')" != 8 ]] || VALUE_GUARD_STATUS=1

# The world a fake bpftool reports. PINNED_TEXT[path] is what
# `bpftool map show pinned path` prints and PINNED_STATUS[path] its status
# (0 when unset); a path in neither is one bpftool cannot open.
declare -A PINNED_TEXT=() PINNED_STATUS=()
declare -a PINNED_ORDER=()
# all: ok | failing | garbage.  listing: generated | captured | fail | partial
# | empty | garbage | banner | truncated | respelled | unnamed
BPFTOOL_MODE=ok
LISTING_MODE=generated
CAPTURED_LISTING=""
BPFTOOL_CALLS=""

bpftool() {
    printf '%s\n' "$*" >> "$BPFTOOL_CALLS"
    case "$BPFTOOL_MODE" in
        failing)
            printf 'Error: can'\''t get next map: Operation not permitted\n' >&2
            return 255
            ;;
        garbage)
            printf 'value 9B  max_entries 7 key\001\002\n\tnot a map at all\n'
            return 0
            ;;
    esac
    if [[ "$*" == "-f map show" ]]; then
        _fake_listing
    elif [[ $# -eq 4 && "$1 $2 $3" == "map show pinned" ]]; then
        if [[ -z "${PINNED_TEXT[$4]+set}" && -z "${PINNED_STATUS[$4]+set}" ]]; then
            printf 'Error: bpf obj get (%s): No such file or directory\n' "$4" >&2
            return 255
        fi
        [[ -z "${PINNED_TEXT[$4]:-}" ]] || printf '%s\n' "${PINNED_TEXT[$4]}"
        return "${PINNED_STATUS[$4]:-0}"
    else
        printf 'Error: unexpected arguments: %s\n' "$*" >&2
        return 255
    fi
}

# The listing a real bpftool would print for the world: each map it can
# describe, with its pin path after the size line, among maps of other owners
# and of other generations that carry the same names with another layout.
_fake_generated_listing() {
    local path text name first rest id=5000 prefix="${1:-}"
    printf '22: hash_of_maps  name cgroup_hash  flags 0x0\n\tkey 8B  value 4B  max_entries 2048  memlock 164752B\n\tpids systemd(1)\n'
    printf '24: hash  flags 0x0\n\tkey 4B  value 1B  max_entries 8  memlock 1680B\n\tpids NetworkManager(894)\n'
    for path in "${PINNED_ORDER[@]}"; do
        name=${path##*/}
        id=$((id + 3))
        printf '%d: hash  name %s  flags 0x0\n\tkey 1B  value 1B  max_entries 1  memlock 8B\n\tpinned %s_rollback/%s\n' \
            "$id" "${name:0:15}" "$BPF_PIN_DIR" "$name"
        text=${PINNED_TEXT[$path]:-}
        if [[ "${PINNED_STATUS[$path]:-0}" -eq 0 && "$text" =~ ^[0-9]+:\  ]]; then
            first=${text%%$'\n'*}
            rest=${text#"$first"}
            rest=${rest#$'\n'}
            printf '%s\n' "$first"
            printf '%s\n' "${rest%%$'\n'*}"
            printf '\tpinned %s%s\n' "$prefix" "$path"
            printf '\tpinned %s%s/modules/icmp/prog_maps/%s\n' "$prefix" "$BPF_PIN_DIR" "$name"
            [[ "$rest" != *$'\n'* ]] || printf '%s\n' "${rest#*$'\n'}"
            # A kernel that leaves the caller's btf_id in place for a map
            # without BTF makes a listing repeat the previous map's.
            [[ "$text" == *$'\tbtf_id '* ]] || printf '\tbtf_id 99\n'
        fi
        printf '%d: array  name %s  flags 0x0\n\tkey 2B  value 2B  max_entries 2  memlock 8B\n' \
            "$((id + 1))" "${name:0:15}"
        printf '%d: lru_hash  name %s  flags 0x0\n\tkey 3B  value 3B  max_entries 3  memlock 8B\n\tpinned %s_next/%s\n' \
            "$((id + 2))" "${name:0:15}" "$BPF_PIN_DIR" "$name"
    done
}

_fake_listing() {
    local listing=""
    case "$LISTING_MODE" in
        generated) _fake_generated_listing ;;
        captured) printf '%s\n' "$CAPTURED_LISTING" ;;
        fail)
            printf 'Error: can'\''t get next map: Operation not permitted\n' >&2
            return 255
            ;;
        partial)
            listing=$(_fake_generated_listing)
            printf '%s\n' "${listing:0:$((${#listing} / 2))}"
            printf 'Error: can'\''t get map by id (77): Cannot allocate memory\n' >&2
            return 255
            ;;
        empty) ;;
        garbage) printf 'Usage: bpftool [OPTIONS] OBJECT { COMMAND | help }\n       bpftool batch file FILE\n' ;;
        banner)
            printf 'WARNING: bpftool not found for kernel 6.12.0-1\n'
            _fake_generated_listing
            ;;
        truncated)
            listing=$(_fake_generated_listing)
            printf '%s\n' "${listing:0:$((${#listing} * 2 / 3))}"
            ;;
        respelled) _fake_generated_listing /proc/self/root ;;
        unnamed)
            _fake_generated_listing
            printf '9001: hash  name orphan  flags 0x0\n\tkey 1B  value 1B  max_entries 1  memlock 8B\n\tpinned \n'
            ;;
    esac
}

_set_map() {
    local name="$1" type="$2" key="$3" value="$4" max="$5" path="${BPF_PIN_DIR}/$1"
    [[ -n "${PINNED_TEXT[$path]+set}" ]] || PINNED_ORDER+=("$path")
    PINNED_TEXT[$path]=$(printf '%d: %s  name %s  flags 0x0\n\tkey %sB  value %sB  max_entries %s  memlock 4096B\n\tbtf_id 7\n\tpids python3(1260)' \
        "$((100 + ${#PINNED_ORDER[@]}))" "$type" "${name:0:15}" "$key" "$value" "$max")
}

# A generation every check accepts: the pins of the required-map manifest
# with the layout the ABI manifest and xdp_maps_ready's own sizes ask for.
_build_ready_world() {
    local name f2 f3 f4 f5
    PINNED_TEXT=() PINNED_STATUS=() PINNED_ORDER=()
    mkdir -p "$BPF_PIN_DIR"
    while IFS= read -r name; do
        [[ -n "$name" ]] || continue
        touch "$BPF_PIN_DIR/$name"
        # prog is a program: `bpftool map show` cannot open it.
        [[ "$name" == prog ]] || _set_map "$name" hash 4 4 1024
    done < <(xdp_required_map_names)
    for name in tcp_whitelist tcp_zone_whitelist profile_ctx_map; do
        _set_map "$name" array 4 24 65536
    done
    _set_map xdp_runtime_cfg array 4 72 1
    _set_map udp_global_rl array 4 40 1
    _set_map byte_counters percpu_array 4 32 1
    while read -r name f2 f3 f4 f5; do
        [[ -z "$name" || "$name" == \#* ]] && continue
        if [[ -n "$f5" ]]; then
            _set_map "$name" "$f2" "$f3" "$f4" "$f5"
        else
            _set_map "$name" lru_hash 8 8 "$f2"
        fi
    done < "$(_xdp_map_abi_file)"
}

# Prints the status of "$@" and what it wrote to stderr.
_outcome() {
    local errors="" status=0
    errors=$("$@" 2>&1 >/dev/null) || status=$?
    printf '%s\n%s\n' "$status" "$errors"
}

# Both implementations in the current world: same status, same warnings and,
# when $2 is given, that status.
_assert_same_outcome() {
    local label="$1" expected="${2:-}" old="" new=""
    : > "$BPFTOOL_CALLS"
    old=$(_outcome oracle_xdp_maps_ready)
    : > "$BPFTOOL_CALLS"
    new=$(_outcome xdp_maps_ready)
    assert_eq "$new" "$old" "$label" || return 1
    [[ -z "$expected" ]] || assert_eq "${new%%$'\n'*}" "$expected" "$label: status"
}

_start_world() {
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BPF_PIN_DIR="$tmpdir/bpf/xdp_fw"
    BPFTOOL_CALLS="$tmpdir/bpftool.calls"
    XDP_MAP_ABI_FILE="$tmpdir/xdp_map_abi.txt"
    cp "$REPO_ROOT/auto_xdp/xdp_map_abi.txt" "$XDP_MAP_ABI_FILE"
    _build_ready_world
}

test_ready_generation_is_checked_with_one_bpftool_process() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e
    local tmpdir
    _start_world

    _assert_same_outcome "ready generation" 0 || return 1
    assert_eq "$(<"$BPFTOOL_CALLS")" "-f map show" "bpftool invocations of one check"
)

test_missing_pin_finishes_manifest_without_pipe_errors() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e
    local tmpdir check
    _start_world
    # Force a write larger than the pipe buffer after the first missing
    # pin. A runner that ignores SIGPIPE reports a diagnostic on stderr.
    xdp_required_map_names() {
        trap '' PIPE
        printf 'missing\n'
        printf '%131072s\n' x
    }
    : > "$BPFTOOL_CALLS"
    for check in oracle_xdp_maps_ready xdp_maps_ready; do
        assert_eq "$(_outcome "$check")" "1" "$check should reject a missing pin quietly" || return 1
    done
    xdp_required_map_names() { printf 'prog\n'; return 1; }
    assert_eq "$(_outcome xdp_maps_ready)" "1" "partial manifest" || return 1
    xdp_required_map_names() { return 0; }
    assert_eq "$(_outcome xdp_maps_ready)" "1" "empty manifest" || return 1
    assert_eq "$(<"$BPFTOOL_CALLS")" "" "no bpftool for a missing pin"
)

test_listing_decisions_match_the_per_map_oracle() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e
    local tmpdir name type key value max path line saved errors
    local -a manifest=() picked=()
    _start_world

    # The sizes xdp_maps_ready itself insists on.
    for name in tcp_whitelist tcp_zone_whitelist profile_ctx_map; do
        _set_map "$name" array 4 16 65536
        _assert_same_outcome "$name value 16" "$VALUE_GUARD_STATUS" || return 1
        errors=$(xdp_maps_ready 2>&1)
        [[ $VALUE_GUARD_STATUS -eq 0 ]] \
            || assert_contains "$errors" "$name value_size mismatch; forcing XDP reload" || return 1
        _set_map "$name" array 4 24 65536
    done
    _set_map xdp_runtime_cfg array 4 64 1
    _assert_same_outcome "xdp_runtime_cfg value 64" "$VALUE_GUARD_STATUS" || return 1
    _set_map xdp_runtime_cfg array 4 72 1
    _set_map udp_global_rl array 4 48 1
    _assert_same_outcome "udp_global_rl value 48" "$VALUE_GUARD_STATUS" || return 1
    _set_map udp_global_rl array 4 40 1
    _set_map byte_counters percpu_array 4 8 1
    _assert_same_outcome "byte_counters value 8" 1 || return 1
    _set_map byte_counters percpu_array 4 32 4
    _assert_same_outcome "byte_counters max_entries 4" 1 || return 1
    errors=$(xdp_maps_ready 2>&1)
    assert_contains "$errors" "byte_counters layout mismatch; forcing XDP reload" || return 1
    _set_map byte_counters percpu_array 4 32 1

    # The first, a middle and the last map of each manifest form, with each
    # attribute wrong in turn.
    mapfile -t manifest < <(grep -E '^[a-z0-9_]+ [a-z_]+ [0-9]+ [0-9]+ [0-9]+$' "$XDP_MAP_ABI_FILE")
    [[ ${#manifest[@]} -ge 3 ]] || { printf 'manifest has no full map descriptions\n'; return 1; }
    picked=("${manifest[0]}" "${manifest[$((${#manifest[@]} / 2))]}" "${manifest[$((${#manifest[@]} - 1))]}")
    for line in "${picked[@]}"; do
        read -r name type key value max <<< "$line"
        _set_map "$name" "not_$type" "$key" "$value" "$max"
        _assert_same_outcome "$name type" 1 || return 1
        _set_map "$name" "$type" "$((key + 4))" "$value" "$max"
        _assert_same_outcome "$name key size" 1 || return 1
        _set_map "$name" "$type" "$key" "$((value + 4))" "$max"
        _assert_same_outcome "$name value size" 1 || return 1
        _set_map "$name" "$type" "$key" "$value" "$((max + 1))"
        _assert_same_outcome "$name max_entries" 1 || return 1
        _set_map "$name" "$type" "$key" "$value" "$max"
    done
    mapfile -t manifest < <(grep -E '^[a-z0-9_]+ [0-9]+$' "$XDP_MAP_ABI_FILE")
    [[ ${#manifest[@]} -ge 1 ]] || { printf 'manifest has no capacity-only lines\n'; return 1; }
    for line in "${manifest[0]}" "${manifest[$((${#manifest[@]} - 1))]}"; do
        read -r name max <<< "$line"
        _set_map "$name" lru_hash 8 8 "$((max * 2))"
        _assert_same_outcome "$name capacity" 1 || return 1
        errors=$(xdp_maps_ready 2>&1)
        assert_contains "$errors" "$name max_entries mismatch; forcing XDP reload" || return 1
        _set_map "$name" lru_hash 8 8 "$max"
    done

    # A required pin that is gone, and one bpftool cannot open or describe.
    rm -f "$BPF_PIN_DIR/udp_whitelist"
    _assert_same_outcome "missing pin" 1 || return 1
    assert_eq "$(<"$BPFTOOL_CALLS")" "" "no bpftool for a missing pin" || return 1
    touch "$BPF_PIN_DIR/udp_whitelist"
    read -r name type key value max <<< "${picked[1]}"
    path="$BPF_PIN_DIR/$name"
    saved=${PINNED_TEXT[$path]}
    PINNED_STATUS[$path]=255
    PINNED_TEXT[$path]=""
    _assert_same_outcome "$name cannot be opened" 0 || return 1
    PINNED_STATUS[$path]=0
    PINNED_TEXT[$path]=$'bpftool: \001\002 internal error\n\tvalue  max_entries'
    _assert_same_outcome "$name described with garbage" 1 || return 1
    PINNED_TEXT[$path]=$saved
    path="$BPF_PIN_DIR/tcp_whitelist"
    saved=${PINNED_TEXT[$path]}
    PINNED_TEXT[$path]+=$'\n\tpids value 16B(1), value 24B(2)'
    _assert_same_outcome "tcp_whitelist with a second value line" "$VALUE_GUARD_STATUS" || return 1
    PINNED_TEXT[$path]=$saved

    # Maps the manifests do not know, on disk and in the manifest.
    touch "$BPF_PIN_DIR/someone_elses_map"
    _set_map someone_elses_map hash 1 1 1
    _assert_same_outcome "extra pinned map" 0 || return 1
    printf 'never_pinned hash 4 4 16\nnever_pinned_capacity 16\n' >> "$XDP_MAP_ABI_FILE"
    _assert_same_outcome "manifest names maps that are not pinned" 0 || return 1

    # The manifest itself.
    printf 'hblk4 many\n' >> "$XDP_MAP_ABI_FILE"
    _assert_same_outcome "capacity is not a number" 1 || return 1
    cp "$REPO_ROOT/auto_xdp/xdp_map_abi.txt" "$XDP_MAP_ABI_FILE"
    printf 'pkt_counters percpu_array 4 eight 69\n' >> "$XDP_MAP_ABI_FILE"
    _assert_same_outcome "value size is not a number" 1 || return 1
    printf '# only a comment\n\n' > "$XDP_MAP_ABI_FILE"
    _assert_same_outcome "manifest without maps" 0 || return 1
    XDP_REQUIRED_MAPS_FILE="$REPO_ROOT/auto_xdp/xdp_required_maps.txt"
    XDP_MAP_ABI_FILE="$tmpdir/absent" INSTALL_DIR="$tmpdir/nowhere" AUTO_XDP_RUNTIME_COMMON_DIR="$tmpdir/nowhere"
    _assert_same_outcome "manifest missing" 1 || return 1
    errors=$(xdp_maps_ready 2>&1)
    assert_contains "$errors" "XDP map ABI manifest is missing; forcing runtime reload"
)

test_bpftool_that_fails_or_prints_garbage_decides_as_before() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e
    local tmpdir
    _start_world

    BPFTOOL_MODE=failing
    _assert_same_outcome "bpftool fails every time" 0 || return 1
    BPFTOOL_MODE=garbage
    _assert_same_outcome "bpftool prints garbage" 1 || return 1
    printf '# no full descriptions\nhblk4 49152\n' > "$XDP_MAP_ABI_FILE"
    _assert_same_outcome "garbage against capacities only" 1 || return 1

    # Not installed at all: only sed is left to find.
    BPFTOOL_MODE=ok
    cp "$REPO_ROOT/auto_xdp/xdp_map_abi.txt" "$XDP_MAP_ABI_FILE"
    mkdir "$tmpdir/bin"
    ln -s "$(command -v sed)" "$tmpdir/bin/sed"
    unset -f bpftool
    local old new
    old=$(PATH="$tmpdir/bin" _outcome oracle_xdp_maps_ready)
    new=$(PATH="$tmpdir/bin" _outcome xdp_maps_ready)
    assert_eq "$new" "$old" "bpftool not installed" || return 1
    assert_eq "${new%%$'\n'*}" 0 "bpftool not installed: status"
)

test_unusable_listing_falls_back_to_asking_about_each_map() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e
    local tmpdir mode name type key value max calls
    _start_world
    read -r name type key value max < <(grep -E '^[a-z0-9_]+ [a-z_]+ [0-9]+ [0-9]+ [0-9]+$' "$XDP_MAP_ABI_FILE" | head -n 1)

    for mode in fail partial empty garbage banner truncated respelled unnamed; do
        LISTING_MODE=$mode
        _assert_same_outcome "ready generation, listing $mode" 0 || return 1
        calls=$(<"$BPFTOOL_CALLS")
        assert_contains "$calls" "map show pinned $BPF_PIN_DIR/" "listing $mode" || return 1
        _set_map "$name" "$type" "$key" "$((value + 4))" "$((max + 1))"
        _assert_same_outcome "$name layout, listing $mode" 1 || return 1
        _set_map "$name" "$type" "$key" "$value" "$max"
        _set_map tcp_whitelist array 4 16 65536
        _assert_same_outcome "tcp_whitelist value size, listing $mode" "$VALUE_GUARD_STATUS" || return 1
        _set_map tcp_whitelist array 4 24 65536
    done
)

test_descriptions_do_not_outlive_the_check() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e
    local tmpdir
    _start_world

    xdp_maps_ready 2>/dev/null || { printf 'ready generation was refused\n'; return 1; }
    assert_eq "${#_AUTO_XDP_MAP_DESCRIPTIONS[@]}" 0 "descriptions kept after the check" || return 1
    # The same pins, replaced by a generation with another layout.
    _set_map byte_counters percpu_array 4 32 4
    if xdp_maps_ready 2>/dev/null; then
        printf 'a replaced map was judged by its earlier description\n'
        return 1
    fi
    # Outside a check nothing is remembered: every question goes to bpftool.
    : > "$BPFTOOL_CALLS"
    _map_max_entries_ok "$BPF_PIN_DIR/byte_counters" 4 || return 1
    assert_eq "$(<"$BPFTOOL_CALLS")" "map show pinned $BPF_PIN_DIR/byte_counters"
)

# Fills the world from what bpftool 7.7 printed on a RHEL 10 host (kernel
# 6.12) for a live generation: the listing, then every pin asked on its own.
_load_capture() {
    local line path="" text="" section=""
    PINNED_TEXT=() PINNED_STATUS=() PINNED_ORDER=()
    CAPTURED_LISTING=""
    while IFS= read -r line; do
        line=${line//\/sys\/fs\/bpf\/xdp_fw/$BPF_PIN_DIR}
        case "$line" in
            "@@LISTING") section=listing ;;
            "@@LISTING-STATUS "*) section="" ;;
            "@@PIN "*)
                section=pin
                path=${line#@@PIN }
                text=""
                ;;
            "@@STATUS "*)
                PINNED_ORDER+=("$path")
                PINNED_TEXT[$path]=${text%$'\n'}
                PINNED_STATUS[$path]=${line#@@STATUS }
                section=""
                ;;
            *)
                if [[ "$section" == listing ]]; then
                    CAPTURED_LISTING+="${CAPTURED_LISTING:+$'\n'}$line"
                elif [[ "$section" == pin ]]; then
                    text+="$line"$'\n'
                fi
                ;;
        esac
    done < "$1"
    LISTING_MODE=captured
}

test_captured_host_listing_describes_each_pin_as_its_own_query_does() (
    source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"
    use_test_install_paths
    set +e
    local tmpdir path name attributed=0 listed single field
    tmpdir=$(mktemp -d)
    trap 'rm -rf "$tmpdir"' EXIT
    BPF_PIN_DIR="$tmpdir/bpf/xdp_fw"
    BPFTOOL_CALLS="$tmpdir/bpftool.calls"
    XDP_REQUIRED_MAPS_FILE="$FIXTURES/xdp_required_maps.txt"
    XDP_MAP_ABI_FILE="$tmpdir/xdp_map_abi.txt"
    cp "$FIXTURES/xdp_map_abi.txt" "$XDP_MAP_ABI_FILE"
    mkdir -p "$BPF_PIN_DIR"
    _load_capture "$FIXTURES/bpftool-7.7-rhel10.txt"
    for path in "${PINNED_ORDER[@]}"; do
        touch "$path"
    done

    _xdp_map_descriptions_load
    for path in "${PINNED_ORDER[@]}"; do
        if [[ "${PINNED_STATUS[$path]}" -ne 0 ]]; then
            # A program pin: not a map, so not in the listing either.
            [[ -z "${_AUTO_XDP_MAP_DESCRIPTIONS[$path]+set}" ]] \
                || { printf '%s is described although bpftool cannot open it as a map\n' "$path"; return 1; }
            continue
        fi
        [[ -n "${_AUTO_XDP_MAP_DESCRIPTIONS[$path]+set}" ]] \
            || { printf '%s is missing from the listing\n' "$path"; return 1; }
        attributed=$((attributed + 1))
        # This kernel leaves the caller's btf_id in place for a map without
        # BTF and bpftool reuses one buffer for a listing, so a listing can
        # show a btf_id that the map's own query does not. No check reads it.
        listed=$(_xdp_map_description "$path" | grep -v $'^\tbtf_id ')
        single=$(grep -v $'^\tbtf_id ' <<< "${PINNED_TEXT[$path]}")
        assert_eq "$listed" "$single" "$path" || return 1
    done
    assert_eq "$attributed" 60 "maps described by the captured listing" || return 1
    _AUTO_XDP_MAP_DESCRIPTIONS=()

    _assert_same_outcome "captured generation" 0 || return 1
    assert_eq "$(<"$BPFTOOL_CALLS")" "-f map show" "bpftool invocations for the captured generation" || return 1

    # The same generation against manifests that ask for another layout.
    for field in 2 3 4 5; do
        for name in pkt_counters handler_flows tc_udp_handlers sync_handoff6; do
            awk -v name="$name" -v field="$field" '
                $1 == name { $field = (field == 2) ? "hash_of_maps" : $field + 8 }
                { print }
            ' "$FIXTURES/xdp_map_abi.txt" > "$XDP_MAP_ABI_FILE"
            _assert_same_outcome "captured $name against manifest field $field" 1 || return 1
        done
    done
    awk '$1 == "udpag6" { $2 = $2 * 2 } { print }' "$FIXTURES/xdp_map_abi.txt" > "$XDP_MAP_ABI_FILE"
    _assert_same_outcome "captured udpag6 against another capacity" 1 || return 1

    # The capture predates the larger blocklist map. Its own size is accepted;
    # the manifest of this release asks for a reload, which is what replaces
    # the map on a host whose files were upgraded without one.
    { cat "$FIXTURES/xdp_map_abi.txt"; printf 'abuseipdb_v4 lpm_trie 8 4 262144\n'; } > "$XDP_MAP_ABI_FILE"
    _assert_same_outcome "captured abuseipdb_v4 against its own size" 0 || return 1
    grep -qx 'abuseipdb_v4 lpm_trie 8 4 1048576' "$REPO_ROOT/auto_xdp/xdp_map_abi.txt" \
        || { printf 'the manifest does not describe abuseipdb_v4\n'; return 1; }
    cp "$REPO_ROOT/auto_xdp/xdp_map_abi.txt" "$XDP_MAP_ABI_FILE"
    _assert_same_outcome "captured generation against the manifest of this release" 1
)

run_discovered_tests "${BASH_SOURCE[0]}" "xdp map abi"
finish_tests
