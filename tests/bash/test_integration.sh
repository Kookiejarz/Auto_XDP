#!/usr/bin/env bash
# auto-xdp-test-suite: kernel
# Real-environment XDP integration tests: kernel BPF, network namespaces, veth.
# Requires root, clang, bpftool, iproute2/tc (with netns support), python3.

set -uo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]:-}")/../.." && pwd)
# shellcheck source=tests/bash/testlib.sh
source "$REPO_ROOT/tests/bash/testlib.sh"

readonly _NS="axdp_t"
readonly _VETH="axdp_v0"
readonly _VETH_IN="axdp_v1"
readonly _HOST_IP="10.99.0.1"
readonly _NS_IP="10.99.0.2"
readonly _HOST_IP6="2001:db8:99::1"
readonly _NS_IP6="2001:db8:99::2"
readonly _PIN_DIR="/sys/fs/bpf/axdp_integ"
readonly _DEBUG_PIN_DIR="/sys/fs/bpf/axdp_integ_debug"
readonly _RUN_DIR="/run/axdp_integ"
readonly _XDP_OBJ="/tmp/axdp_integ_fw.o"
readonly _ICMP_OBJ="/tmp/axdp_integ_icmp.o"
readonly _SYNCOOKIE_OBJ="/tmp/axdp_integ_syncookie.o"
readonly _TC_SYNCOOKIE_OBJ="/tmp/axdp_integ_tc_syncookie.o"
readonly _VMLINUX_DIR="/tmp/axdp_integ_btf"
_SYNCOOKIE_LEVEL2=0

# ---------------------------------------------------------------------------
# Prerequisites
# ---------------------------------------------------------------------------
_kernel_unavailable() {
    if [[ "${REQUIRE_KERNEL_TESTS:-0}" == 1 ]]; then
        test_log_error "kernel tests required: $*"
        exit 1
    fi
    test_log_warning "SKIP $*"
    exit 0
}

if [[ $EUID -ne 0 ]]; then
    _kernel_unavailable "must run as root"
fi

for _cmd in clang bpftool ip python3 tc nft ethtool unshare mount nsenter conntrack; do
    command -v "$_cmd" &>/dev/null || _kernel_unavailable "$_cmd not found"
done

# Keep the server, XDP/TC hooks and listener in a fresh, NAT-free network
# namespace. The client gets its own namespace below. Private mounts keep
# sysfs, BPF pins and named client namespaces scoped to this test process.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    exec unshare --mount --net --propagation private bash -euc '
        mount -t sysfs sysfs /sys
        # The TCP join proof cross-checks /proc/PID/cgroup against cgroup v2.
        mount -t cgroup2 -o ro cgroup2 /sys/fs/cgroup 2>/dev/null || true
        mount -t bpf bpf /sys/fs/bpf
        mkdir -p /run/netns
        mount -t tmpfs tmpfs /run/netns
        set +e
        source "$1"
    ' bash "$REPO_ROOT/tests/bash/test_integration.sh"
fi

ip netns add "${_NS}_chk" 2>/dev/null || true
if ! ip netns exec "${_NS}_chk" true 2>/dev/null; then
    ip netns del "${_NS}_chk" 2>/dev/null || true
    _kernel_unavailable "network namespaces not supported"
fi
ip netns del "${_NS}_chk" 2>/dev/null || true

# A fresh audit-only host may not have loaded nf_conntrack yet. Use the
# production activation path in this isolated namespace to load its kfuncs,
# then release the hooks so individual tests can control conntrack themselves.
PYTHONPATH="$REPO_ROOT" python3 -m auto_xdp.bpf.conntrack \
    || _kernel_unavailable "Linux conntrack activation/ABI check failed"
PYTHONPATH="$REPO_ROOT" python3 -m auto_xdp.bpf.conntrack --remove \
    || _kernel_unavailable "cannot remove the conntrack prerequisite table"

# ---------------------------------------------------------------------------
# Compile XDP object from current sources. Never reuse a leftover /tmp object
# after the repository has changed.
# ---------------------------------------------------------------------------
# Match the installer's host macros when BPF sources include glibc headers.
# Without these, clang's BPF target can select 32-bit stubs on x86_64 RHEL.
# shellcheck source=lib/setup/build.sh
source "$REPO_ROOT/lib/setup/build.sh"
resolve_bpf_target_arch
_arch_args=("-D__TARGET_ARCH_${TARGET_ARCH}")
[[ -z "$HOST_ARCH_FLAG" ]] || _arch_args+=("$HOST_ARCH_FLAG")
[[ "${AUTO_XDP_MMAP_ARRAYS:-0}" != 1 ]] || _arch_args+=(-DAUTO_XDP_MMAP_ARRAYS=1)
_src="$REPO_ROOT/bpf/xdp_firewall.c"
[[ -f "$_src" ]] || _kernel_unavailable "$_src not found"
_asm_inc=$(clang -print-file-name=include 2>/dev/null) || {
    _kernel_unavailable "clang include path not found"
}
_include_args=("${_arch_args[@]}" -I "$REPO_ROOT/bpf/include" -I "$_asm_inc")
_multiarch_inc="/usr/include/$(uname -m)-linux-gnu"
[[ ! -d "$_multiarch_inc" ]] || _include_args+=(-I "$_multiarch_inc")
rm -f "$_XDP_OBJ"
if ! clang -O3 -g -target bpf -mcpu=v3 -fno-stack-protector \
    "${_include_args[@]}" \
    -c "$_src" -o "$_XDP_OBJ"; then
    test_log_error "XDP compile failed"
    exit 1
fi
clang -O3 -g -target bpf -mcpu=v3 -fno-stack-protector "${_include_args[@]}" \
    -c "$REPO_ROOT/handlers/icmp_handler.c" -o "$_ICMP_OBJ" || exit 1
if bpftool btf dump file /sys/kernel/btf/vmlinux format raw 2>/dev/null \
        | grep -F bpf_sk_assign_tcp_reqsk >/dev/null; then
    rm -rf "$_VMLINUX_DIR"
    mkdir -p "$_VMLINUX_DIR"
    bpftool btf dump file /sys/kernel/btf/vmlinux format c \
        >"$_VMLINUX_DIR/vmlinux.h" || _kernel_unavailable "cannot generate vmlinux.h"
    clang -O3 -g -target bpf -mcpu=v3 -fno-stack-protector \
        "${_include_args[@]}" -c "$REPO_ROOT/bpf/xdp_syncookie.c" \
        -o "$_SYNCOOKIE_OBJ" || _kernel_unavailable "SYN-cookie XDP compile failed"
    clang -O3 -g -target bpf -mcpu=v3 -fno-stack-protector \
        -DAUTO_XDP_VMLINUX_H -I "$_VMLINUX_DIR" \
        "${_include_args[@]}" -c "$REPO_ROOT/bpf/tc_syncookie_handoff.c" \
        -o "$_TC_SYNCOOKIE_OBJ" || _kernel_unavailable "SYN-cookie TC compile failed"
    _SYNCOOKIE_LEVEL2=1
fi
# ---------------------------------------------------------------------------
# Runtime common (xdp_required_map_names, xdp_maps_ready, etc.)
# ---------------------------------------------------------------------------
BPF_PIN_DIR="$_PIN_DIR"
export BPF_PIN_DIR
# shellcheck source=runtime/auto_xdp_runtime_common.sh
source "$REPO_ROOT/runtime/auto_xdp_runtime_common.sh"

# ---------------------------------------------------------------------------
# Setup / teardown
# ---------------------------------------------------------------------------
_load_xdp_program() {
    local phase="${1:-load}"
    local load_log status debug_status metrics_tmp metrics_status
    load_log=$(mktemp)

    if [[ -n "${VERIFIER_METRICS_FILE:-}" && ! -s "$VERIFIER_METRICS_FILE" ]]; then
        metrics_tmp=$(mktemp)
        bpftool -d prog load "$_XDP_OBJ" "$_PIN_DIR/prog" type xdp \
            pinmaps "$_PIN_DIR" >"$load_log" 2>&1
        status=$?
        bash "$REPO_ROOT/tests/bash/extract_verifier_metrics.sh" "$phase" \
            <"$load_log" >"$metrics_tmp"
        metrics_status=$?
        if [[ $status -eq 0 && $metrics_status -eq 0 ]]; then
            {
                printf '# kernel\t%s\n' "$(uname -r)"
                printf '# clang\t%s\n' "$(clang --version | head -n 1)"
                printf '# bpftool\t%s\n' "$(bpftool version | head -n 1)"
                printf 'phase\tstatic_insns\tprocessed_insns\tmax_states_per_insn\ttotal_states\tpeak_states\tverification_time_usec\tstack_depth\n'
                cat "$metrics_tmp"
            } >"$VERIFIER_METRICS_FILE"
        fi
        rm -f "$metrics_tmp"
        if [[ $status -eq 0 && $metrics_status -ne 0 ]]; then
            printf 'error: unable to parse bpftool verifier metrics during %s\n' "$phase" >&2
            printf '%s\n' '--- program sizes and verifier summary ---' >&2
            grep -E 'found program .*code size|verification time|stack depth|processed [0-9]+ insns' \
                "$load_log" >&2 || true
            tail -n 40 "$load_log" >&2
            rm -f "$load_log"
            return 1
        fi
    else
        bpftool prog load "$_XDP_OBJ" "$_PIN_DIR/prog" type xdp \
            pinmaps "$_PIN_DIR" >"$load_log" 2>&1
        status=$?
    fi
    if [[ $status -eq 0 ]]; then
        rm -f "$load_log"
        return 0
    fi

    printf 'error: XDP program load failed during %s (exit %d)\n' "$phase" "$status" >&2
    printf '%s\n' '--- bpftool load output ---' >&2
    cat "$load_log" >&2
    rm -f "$load_log"

    # Preserve full libbpf map-creation and verifier context in CI. A separate
    # pin directory avoids collisions with anything left by the first load.
    rm -rf "$_DEBUG_PIN_DIR"
    mkdir -p "$_DEBUG_PIN_DIR"
    printf '%s\n' '--- bpftool -d verifier output ---' >&2
    bpftool -d prog load "$_XDP_OBJ" "$_DEBUG_PIN_DIR/prog" type xdp \
        pinmaps "$_DEBUG_PIN_DIR" >&2
    debug_status=$?
    printf '%s\n' "--- bpftool -d exited $debug_status ---" >&2
    rm -rf "$_DEBUG_PIN_DIR"
    return "$status"
}

_setup() {
    rm -rf "$_PIN_DIR" "${_PIN_DIR}_next" "${_PIN_DIR}_rollback" \
        "${_PIN_DIR}_verifier" "$_DEBUG_PIN_DIR" "$_RUN_DIR"
    mkdir -p "$_PIN_DIR" "$_RUN_DIR"

    ip netns del "$_NS" 2>/dev/null || true
    ip link del "$_VETH" 2>/dev/null || true

    ip netns add "$_NS"
    ip link add "$_VETH" type veth peer name "$_VETH_IN"
    ip link set "$_VETH_IN" netns "$_NS"
    ip addr add "${_HOST_IP}/24" dev "$_VETH"
    ip -6 addr add "${_HOST_IP6}/64" dev "$_VETH" nodad
    ip link set "$_VETH" up
    ip netns exec "$_NS" ip addr add "${_NS_IP}/24" dev "$_VETH_IN"
    ip netns exec "$_NS" ip -6 addr add "${_NS_IP6}/64" dev "$_VETH_IN" nodad
    ip netns exec "$_NS" ip link set "$_VETH_IN" up
    ip netns exec "$_NS" ip link set lo up

    _load_xdp_program "integration setup" || return 1
    _configure_test_runtime || return 1
    ip link set dev "$_VETH" xdpgeneric pinned "$_PIN_DIR/prog" || return 1
    echo "generic" > "$_RUN_DIR/xdp_mode"
}

_teardown() {
    ip link set dev "$_VETH" xdpgeneric off 2>/dev/null || true
    nft delete table inet axdp_integ 2>/dev/null || true
    ip netns del "$_NS" 2>/dev/null || true
    ip link del "$_VETH" 2>/dev/null || true
    rm -rf "$_PIN_DIR" "${_PIN_DIR}_next" "${_PIN_DIR}_rollback" \
        "${_PIN_DIR}_verifier" "$_DEBUG_PIN_DIR" "$_RUN_DIR"
}
trap '_teardown' EXIT

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Encode integer as __u32 little-endian hex bytes for bpftool
_u32le() { python3 -c "import struct; print(' '.join(f'{b:02x}' for b in struct.pack('<I', $1)))"; }
# Encode integer as __u64 little-endian hex bytes
_u64le() { python3 -c "import struct; print(' '.join(f'{b:02x}' for b in struct.pack('<Q', $1)))"; }
# Encode dotted-decimal IPv4 as __be32 (network order) hex bytes
_ip4be() { python3 -c "import socket; print(' '.join(f'{b:02x}' for b in socket.inet_aton('$1')))"; }
_ip6be() { python3 -c "import socket; print(' '.join(f'{b:02x}' for b in socket.inet_pton(socket.AF_INET6, '$1')))"; }
# Encode port as __be16 (network order) hex bytes
_u16be() { python3 -c "import struct; print(' '.join(f'{b:02x}' for b in struct.pack('>H', $1)))"; }
# Current kernel monotonic time in ns (same epoch as bpf_ktime_get_ns)
_ktime_ns() { python3 -c "import time; print(time.clock_gettime_ns(time.CLOCK_MONOTONIC))"; }

_set_tcp_policy() {
    local port="$1" allow="$2" profile_id="${3:-0}"
    local policy_generation="${4:-0}" profile_generation="${5:-0}" value_hex
    value_hex=$(python3 -c "
import struct
print(' '.join(f'{b:02x}' for b in struct.pack('<IIQQ', $allow, $profile_id, $policy_generation, $profile_generation)))
") || return 1
    bpftool map update pinned "$_PIN_DIR/tcp_whitelist" \
        key hex $(_u32le "$port") value hex $value_hex >/dev/null 2>&1
}

_get_tcp_policy() {
    local port="$1"
    bpftool -j map lookup pinned "$_PIN_DIR/tcp_whitelist" \
        key hex $(_u32le "$port") | python3 -c '
import json, struct, sys
value = json.load(sys.stdin)["value"]
raw = bytes(int(byte, 0) if isinstance(byte, str) else byte for byte in value)
print(*struct.unpack("<IIQQ", raw))
'
}

_set_tcp_zone_policy() {
    local ifindex="$1" port="$2" allow="$3" profile_id="${4:-0}"
    local policy_generation="${5:-0}" profile_generation="${6:-0}" key_hex value_hex
    key_hex=$(python3 -c "
import struct
print(' '.join(f'{b:02x}' for b in struct.pack('<II', $ifindex, $port)))
") || return 1
    value_hex=$(python3 -c "
import struct
print(' '.join(f'{b:02x}' for b in struct.pack('<IIQQ', $allow, $profile_id, $policy_generation, $profile_generation)))
") || return 1
    bpftool map update pinned "$_PIN_DIR/tcp_zone_whitelist" \
        key hex $key_hex value hex $value_hex >/dev/null 2>&1
}

_pinned_prog_id() {
    bpftool -j prog show pinned "$1" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if isinstance(data, list):
    data = data[0]
print(data["id"])
'
}

# Read a little-endian __u32 from bpftool's JSON output. Depending on the
# bpftool version, raw values are emitted as an array of hex-byte strings
# rather than as a scalar.
_map_lookup_u32() {
    local map_path="$1" key_hex="$2"
    bpftool -j map lookup pinned "$map_path" key hex $key_hex \
        | python3 -c '
import json, struct, sys

value = json.load(sys.stdin)["value"]
if isinstance(value, list):
    raw = bytes(int(byte, 0) if isinstance(byte, str) else byte for byte in value)
    print(struct.unpack_from("<I", raw)[0])
elif isinstance(value, str):
    print(int(value, 0))
else:
    print(int(value))
'
}

# Assert the ABI exposed by the loaded kernel map, rather than duplicating C
# declarations in a Python model. bpftool has used both bytes_key/bytes_value
# and key_size/value_size field names across releases, so accept either JSON
# spelling while keeping the contract itself exact.
_assert_map_abi() {
    local map_name="$1" expected_type="$2" expected_key="$3"
    local expected_value="$4" expected_entries="$5"

    bpftool -j map show pinned "$_PIN_DIR/$map_name" \
        | python3 -c '
import json, sys

name, expected_type, expected_key, expected_value, expected_entries = sys.argv[1:]
data = json.load(sys.stdin)
if isinstance(data, list):
    data = data[0]

actual = (
    data.get("type"),
    data.get("bytes_key", data.get("key_size")),
    data.get("bytes_value", data.get("value_size")),
    data.get("max_entries"),
)
expected = (expected_type, int(expected_key), int(expected_value), int(expected_entries))
if actual != expected:
    raise SystemExit(f"{name} ABI {actual!r}, expected {expected!r}")
' "$map_name" "$expected_type" "$expected_key" "$expected_value" "$expected_entries"
}

# Integration traffic uses an RFC1918 veth subnet. Production defaults treat
# private source addresses as bogons, so disable that independent policy here;
# otherwise whitelist, ACL, and rate-limit assertions never reach
# the code paths they claim to exercise.
_configure_test_runtime() {
    local value_hex value_bytes=72
    value_bytes=$(bpftool -j map show pinned "$_PIN_DIR/xdp_runtime_cfg" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if isinstance(data, list):
    data = data[0]
print(int(data.get("bytes_value", data.get("value_size", 72))))
')
    value_hex=$(python3 -c '
import struct, sys
size = int(sys.argv[1])
# cfg_flags sits after eight u64 fields; set XDP_CFG_FLAG_BOGON_DISABLED.
payload = struct.pack("<QQQQQQQQI", *([0] * 8), 1)
payload = payload.ljust(size, b"\x00")
print(" ".join(f"{byte:02x}" for byte in payload[:size]))
' "$value_bytes")
    bpftool map update pinned "$_PIN_DIR/xdp_runtime_cfg" \
        key hex 00 00 00 00 value hex $value_hex >/dev/null
}

# Set or clear one XDP_CFG_FLAG_* bit, as the control plane would.
_set_runtime_cfg_flag() {
    local bit="$1" state="$2"
    PYTHONPATH="$REPO_ROOT" python3 - "$_PIN_DIR/xdp_runtime_cfg" "$bit" "$state" <<'PYEOF'
import sys
from auto_xdp.bpf.maps import BpfRuntimeConfigMap
path, bit, state = sys.argv[1], int(sys.argv[2]), sys.argv[3]
runtime = BpfRuntimeConfigMap(path)
try:
    flags = runtime.get_cfg_flags() or 0
    flags = flags | bit if state == "on" else flags & ~bit
    if not runtime.set(runtime.get(), flags):
        raise SystemExit(f"cannot update runtime flags: {runtime.last_error}")
finally:
    runtime.close()
PYEOF
}

# Send TCP SYN from inside the namespace to _HOST_IP:PORT.
# Returns 0 if XDP passes (kernel sends RST or accepts), 1 if XDP drops (timeout).
_tcp_probe() {
    local port="$1"
    local dest="${2:-$_HOST_IP}"
    local family="${3:-inet}"
    ip netns exec "$_NS" python3 - "$dest" "$port" "$family" <<'PYEOF' 2>/dev/null
import socket, sys
af = socket.AF_INET6 if sys.argv[3] == "inet6" else socket.AF_INET
s = socket.socket(af, socket.SOCK_STREAM)
s.settimeout(0.8)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    s.close()
    sys.exit(0)
except ConnectionRefusedError:
    sys.exit(0)   # RST received → XDP passed
except OSError:
    sys.exit(1)   # timeout → XDP dropped
PYEOF
}

# Listen for one UDP datagram on PORT and write it to stdout.
_udp_listen_py() {
    local port="$1"
    local family="${2:-inet}"
    python3 - "$port" "$family" <<'PYEOF'
import socket, sys
af = socket.AF_INET6 if sys.argv[2] == "inet6" else socket.AF_INET
s = socket.socket(af, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('::' if af == socket.AF_INET6 else '', int(sys.argv[1])))
s.settimeout(2)
try:
    data, _ = s.recvfrom(1024)
    sys.stdout.buffer.write(data)
    sys.stdout.flush()
except socket.timeout:
    pass
PYEOF
}

_udp_send() {
    local family="$1" src="$2" sport="$3" dest="$4" dport="$5"
    local packets="$6" payload_bytes="$7"
    ip netns exec "$_NS" python3 - "$family" "$src" "$sport" "$dest" "$dport" "$packets" "$payload_bytes" <<'PYEOF'
import socket, sys

family, source, sport, dest, dport, packets, payload_bytes = sys.argv[1:]
af = socket.AF_INET6 if family == "inet6" else socket.AF_INET
s = socket.socket(af, socket.SOCK_DGRAM)
s.bind((source, int(sport)))
payload = b"x" * int(payload_bytes)
for _ in range(int(packets)):
    s.sendto(payload, (dest, int(dport)))
s.close()
PYEOF
}

_map_lookup_u64_offset() {
    local map_path="$1" key_hex="$2" offset="$3"
    bpftool -j map lookup pinned "$map_path" key hex $key_hex \
        | python3 -c '
import json, struct, sys

value = json.load(sys.stdin)["value"]
raw = bytes(int(byte, 0) if isinstance(byte, str) else byte for byte in value)
print(struct.unpack_from("<Q", raw, int(sys.argv[1]))[0])
' "$offset"
}

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

test_listener_lifecycle() {
    clang -O2 -g -target bpf -mcpu=v3 -fno-stack-protector "${_include_args[@]}" \
        -c "$REPO_ROOT/bpf/listener_watch.c" -o "$_RUN_DIR/listener.o" || return 1
    PYTHONPATH="$REPO_ROOT" RUN_STATE_DIR="$_RUN_DIR" PYTHON_LIB_DIR="$REPO_ROOT" \
        XDP_OBJ_PATH="$_XDP_OBJ" IFACES="$_VETH" \
        python3 "$REPO_ROOT/tests/python/kernel_listener_lifecycle.py" \
        "$_PIN_DIR" "$_RUN_DIR" "$_NS" "$_HOST_IP" "$_HOST_IP6"
}

test_attach() {
    [[ -f "$_PIN_DIR/prog" ]] || { echo "prog pin missing after load"; return 1; }

    local map_name
    while IFS= read -r map_name; do
        [[ -n "$map_name" ]] || continue
        [[ -e "$_PIN_DIR/$map_name" ]] || {
            echo "missing required map pin: $map_name"
            return 1
        }
    done < <(xdp_required_map_names)

    ip -d link show "$_VETH" | grep -q "prog/xdp" || {
        echo "XDP not shown in ip link output for $_VETH"
        return 1
    }
}

test_linux_conntrack_replies() {
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_conntrack.py" \
        "$_PIN_DIR" "$_NS"
}

test_tcp_fast_policy() {
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_tcp_fast.py" \
        "$_PIN_DIR" "$_NS" "$_VETH" "$_HOST_IP" "$_NS_IP" "$_HOST_IP6" "$_NS_IP6"
}

test_linux_conntrack_native_replies() {
    ip link set dev "$_VETH" xdpgeneric off || return 1
    ip link set dev "$_VETH" xdpdrv pinned "$_PIN_DIR/prog" || return 1
    test_linux_conntrack_replies
}

test_icmp_dispatch_gate() {
    PYTHONPATH="$REPO_ROOT" python3 - "$_PIN_DIR" "$REPO_ROOT/tests/python" <<'PY'
from pathlib import Path
import socket, sys
sys.path.insert(0, sys.argv[2])
from kernel_icmp_conntrack import frame
from kernel_packet_telemetry import run_packet
from auto_xdp.admin.module_runtime import remove_icmp, verify_icmp
from auto_xdp.bpf.maps import BpfRuntimeConfigMap, XDP_CFG_FLAG_ICMP_REPLY
root = Path(sys.argv[1])
index = socket.if_nametoindex('axdp_v0')
packets = [frame(socket.AF_INET, '10.99.0.2', '10.99.0.1', 59999),
           frame(socket.AF_INET6, '2001:db8:99::2', '2001:db8:99::1', 59999)]
controls = [frame(socket.AF_INET, '10.99.0.2', '10.99.0.1', 0, kind=3),
            frame(socket.AF_INET6, '2001:db8:99::2', '2001:db8:99::1', 0, kind=2)]
runtime = BpfRuntimeConfigMap(str(root / 'xdp_runtime_cfg'))
try:
    flags = (runtime.get_cfg_flags() or 0) & ~XDP_CFG_FLAG_ICMP_REPLY
    assert runtime.set(runtime.get(), flags)
    assert all(run_packet(root, index, packet)[0] == 2 for packet in packets)
    assert runtime.set(runtime.get(), flags | XDP_CFG_FLAG_ICMP_REPLY)
    assert all(run_packet(root, index, packet)[0] == 1 for packet in packets)
    assert all(run_packet(root, index, packet)[0] == 2 for packet in controls)
finally:
    runtime.close()
remove_icmp(root)
verify_icmp(root, enabled=False)
assert all(run_packet(root, index, packet)[0] == 2 for packet in packets)
print('IPv4/IPv6 missing handler drops only enabled Echo Replies; Disable clears the gate')
PY
}

test_icmp_native_dispatch_gate() {
    ip link set dev "$_VETH" xdpgeneric off || return 1
    ip link set dev "$_VETH" xdpdrv pinned "$_PIN_DIR/prog" || return 1
    test_icmp_dispatch_gate
}

test_icmp_conntrack_replies() {
    if [[ "${KERNEL_TEST_ICMP:-0}" != 1 ]]; then
        test_log_warning "SKIP optional ICMP kernel dependency: set KERNEL_TEST_ICMP=1 to test automatic loading"
        return 0
    fi
    PYTHONPATH="$REPO_ROOT" python3 - "$_PIN_DIR" "$_ICMP_OBJ" <<'PY' || return 1
from pathlib import Path
import sys
from auto_xdp.admin.module_runtime import load_icmp, verify_icmp
from auto_xdp.bpf.maps import BpfRuntimeConfigMap, XDP_CFG_FLAG_ICMP_REPLY
root = Path(sys.argv[1])
load_icmp(root, Path(sys.argv[2]))
runtime = BpfRuntimeConfigMap(str(root / 'xdp_runtime_cfg'))
try:
    assert runtime.set(runtime.get(), (runtime.get_cfg_flags() or 0) | XDP_CFG_FLAG_ICMP_REPLY)
finally:
    runtime.close()
verify_icmp(root)
PY
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_icmp_conntrack.py" \
        "$_PIN_DIR" "$_NS" || return 1
    # The extension must not disturb existing TCP/UDP reply admission.
    test_linux_conntrack_replies || return 1
    PYTHONPATH="$REPO_ROOT" python3 - "$_PIN_DIR" "$REPO_ROOT/tests/python" <<'PY'
from pathlib import Path
import socket, sys
sys.path.insert(0, sys.argv[2])
from kernel_icmp_conntrack import frame, expect
from auto_xdp.admin.module_runtime import remove_icmp, verify_icmp
from auto_xdp.admin.handlers import prog_array_delete
root = Path(sys.argv[1])
index = socket.if_nametoindex('axdp_v0')
packet = frame(socket.AF_INET6, '2001:db8:99::2', '2001:db8:99::1', 59999)
# An enabled module whose dispatch entry disappears must fail closed.
prog_array_delete(root / 'proto_handlers', 58)
from kernel_packet_telemetry import run_packet
assert run_packet(root, index, packet)[0] == 1
remove_icmp(root)
verify_icmp(root, enabled=False)
expect(root, index, packet, 2)
print('Missing handler fails closed; Disable removes both bindings and restores normal Echo Reply handling')
PY
}

test_icmp_conntrack_native_replies() {
    ip link set dev "$_VETH" xdpgeneric off || return 1
    ip link set dev "$_VETH" xdpdrv pinned "$_PIN_DIR/prog" || return 1
    test_icmp_conntrack_replies
}

test_named_interfaces_use_json_and_real_unsupported_mode_fallback() (
    local name
    trap 'ip link del xdpgeneric0 2>/dev/null || true; ip link del xdp0 2>/dev/null || true' EXIT
    for name in xdpgeneric0 xdp0; do
        ip link add "$name" type dummy || return 1
        ip link set "$name" up || return 1
        assert_eq "$(_auto_xdp_iface_xdp_mode "$name")" none || return 1
        _auto_xdp_attach_candidate "$name" "$_PIN_DIR/prog" || return 1
        assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" generic || return 1
        assert_eq "$AUTO_XDP_LAST_ATTACH_ERROR_CLASS" unsupported || return 1
        assert_eq "$AUTO_XDP_ATTACH_FATAL" 0 || return 1
        assert_eq "$(_auto_xdp_iface_xdp_mode "$name")" generic || return 1
        _auto_xdp_verify_iface_program "$name" "$_PIN_DIR/prog" || return 1
        ip link del "$name" || return 1
    done
)

test_veth_auto_mode_preserves_peer_offloads() (
    local MACHINE_STATE="$_RUN_DIR/machine-state.json"
    local mode tso_before tso_after
    # Simulate reboot/link recovery with a previously verified native mode.
    # This also covers arbitrary link names: _VETH does not start with veth.
    printf '{"interfaces":{"%s":{"requested_mode":"auto","xdp_mode":"native"}}}\n' \
        "$_VETH" > "$MACHINE_STATE"
    ip link set dev "$_VETH" xdpgeneric off || return 1
    tso_before=$(ip netns exec "$_NS" ethtool -k "$_VETH_IN" \
        | awk '$1 == "tcp-segmentation-offload:" { print $2 }') || return 1
    [[ -n "$tso_before" ]] || return 1

    _auto_xdp_attach_candidate "$_VETH" "$_PIN_DIR/prog" || return 1
    assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" "generic" || return 1
    mode=$(_auto_xdp_iface_xdp_mode "$_VETH")
    assert_eq "$mode" "generic" || return 1
    _auto_xdp_verify_iface_program "$_VETH" "$_PIN_DIR/prog" || return 1
    tso_after=$(ip netns exec "$_NS" ethtool -k "$_VETH_IN" \
        | awk '$1 == "tcp-segmentation-offload:" { print $2 }') || return 1
    assert_eq "$tso_after" "$tso_before" "auto mode preserves peer TSO" || return 1

    # Verify packet policy and outbound reply admission on the selected hook.
    test_linux_conntrack_replies
)

test_veth_auto_reload_preserves_active_native_protection() (
    local MACHINE_STATE="$_RUN_DIR/machine-state.json"
    printf '{"interfaces":{"%s":{"requested_mode":"auto","xdp_mode":"native"}}}\n' \
        "$_VETH" > "$MACHINE_STATE"
    ip link set dev "$_VETH" xdpgeneric off || return 1
    ip link set dev "$_VETH" xdpdrv pinned "$_PIN_DIR/prog" || return 1

    # The kernel cannot atomically change native <-> generic. A live reload
    # must keep filtering rather than detach it to obtain the preferred mode.
    _auto_xdp_attach_candidate "$_VETH" "$_PIN_DIR/prog" || return 1
    assert_eq "$AUTO_XDP_LAST_ATTACH_MODE" "native" || return 1
    assert_eq "$(_auto_xdp_iface_xdp_mode "$_VETH")" "native" || return 1
    _auto_xdp_verify_iface_program "$_VETH" "$_PIN_DIR/prog" || return 1
    test_linux_conntrack_replies
)

_header_define() {
    awk -v name="$2" '$1 == "#define" && $2 == name { print $3; exit }' "$1"
}

test_loaded_map_abi() {
    PYTHONPATH="$REPO_ROOT" python3 - "$_PIN_DIR" "${AUTO_XDP_MMAP_ARRAYS:-0}" <<'PY' || return 1
import os
import sys
from auto_xdp.bpf.syscall import map_is_mmapable_array, obj_get

for name in ("tcp_whitelist", "udp_whitelist", "sctp_whitelist"):
    fd = obj_get(os.path.join(sys.argv[1], name))
    try:
        assert map_is_mmapable_array(fd) == (sys.argv[2] == "1"), name
    finally:
        os.close(fd)
PY
    local rate4 rate6
    rate4=$(_header_define "$REPO_ROOT/bpf/include/map_sizes.h" RATE_MAP_MAX_ENTRIES_V4)
    rate6=$(_header_define "$REPO_ROOT/bpf/include/map_sizes.h" RATE_MAP_MAX_ENTRIES_V6)

    _assert_map_abi syn4 array_of_maps 4 4 65536 || return 1
    _assert_map_abi syn6 array_of_maps 4 4 65536 || return 1

    _assert_map_abi tcp_port_cfg hash 4 32 65536 || return 1
    _assert_map_abi udp_port_policies hash 4 24 1024 || return 1
    _assert_map_abi tcp_whitelist array 4 24 65536 || return 1
    _assert_map_abi tcp_zone_whitelist hash 8 24 4096 || return 1
    _assert_map_abi tcp_profile_handlers prog_array 4 4 256 || return 1
    _assert_map_abi profile_ctx_map percpu_array 4 24 1 || return 1
    _assert_map_abi handler_flows lru_hash 48 32 65536 || return 1
    _assert_map_abi tc_handler_ctx percpu_array 4 96 1 || return 1
    _assert_map_abi udp_global_rl array 4 40 1 || return 1
    _assert_map_abi udp_percpu_acc percpu_array 4 16 1 || return 1
    _assert_map_abi byte_counters percpu_array 4 32 1 || return 1
    _assert_map_abi evt_budget percpu_array 4 24 1 || return 1
    _assert_map_abi frag_cache lru_hash 60 24 16384 || return 1
    _assert_map_abi tcp_scope_epoch array 4 8 1 || return 1
    _assert_map_abi tcp_fast array_of_maps 4 4 16 || return 1
    _assert_map_abi tcp_fast_ports array 4 65536 1 || return 1
    _assert_map_abi frag_handlers hash 8 4 131072 || return 1
    _assert_map_abi sync_feedback array 4 48 65536 || return 1
    _assert_map_abi icmp_tb array 4 24 1 || return 1
    _assert_map_abi icmp_deny percpu_array 4 16 1 || return 1
    # Sized for the largest AbuseIPDB list twice over; the launcher reloads a
    # generation whose blocklist map has another size (xdp_map_abi.txt).
    _assert_map_abi abuseipdb_v4 lpm_trie 8 4 1048576 || return 1
}

test_packet_event_v2_kernel() {
    # Exercise the actual loaded program with controlled kernel test-run input;
    # detach only this fixture's veth to make byte/counter deltas exact.
    ip link set dev "$_VETH" xdpgeneric off || return 1
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_packet_telemetry.py" \
        events "$_PIN_DIR" "$_VETH"
}

# The event budget and the ICMP shortcut keep per-CPU state. Detach the veth so
# only the controlled test-run packets reach it; the script pins its own CPU.
test_packet_event_budget() {
    ip link set dev "$_VETH" xdpgeneric off || return 1
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_flood_paths.py" \
        events "$_PIN_DIR" "$_VETH"
}

test_icmp_rate_limit_contract() {
    ip link set dev "$_VETH" xdpgeneric off || return 1
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_flood_paths.py" \
        icmp "$_PIN_DIR" "$_VETH"
}

test_fragment_sockets() {
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_fragment_sockets.py" \
        "$_PIN_DIR" "$_NS" "$_VETH"
}

test_fragment_native_sockets() {
    ip link set dev "$_VETH" xdpgeneric off || return 1
    ip link set dev "$_VETH" xdpdrv pinned "$_PIN_DIR/prog" || return 1
    test_fragment_sockets
}

test_ip_fragments() {
    ip link set dev "$_VETH" xdpgeneric off || return 1
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_ip_fragments.py" \
        "$_PIN_DIR" "$_VETH"
}

test_ip_packet_lengths() {
    ip link set dev "$_VETH" xdpgeneric off || return 1
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_packet_lengths.py" \
        "$_PIN_DIR" "$_VETH"
}

test_interrupted_candidate_restore() {
    local candidate_dir="${_PIN_DIR}_next"
    local stable_id candidate_id attached_id
    local -a IFACES=("$_VETH")

    mkdir -p "$candidate_dir" || return 1
    bpftool prog load "$_XDP_OBJ" "$candidate_dir/prog" type xdp \
        pinmaps "$candidate_dir" >/dev/null 2>&1 || {
        echo "failed to load interrupted candidate generation"
        return 1
    }
    stable_id=$(_pinned_prog_id "$_PIN_DIR/prog") || return 1
    candidate_id=$(_pinned_prog_id "$candidate_dir/prog") || return 1
    [[ "$candidate_id" != "$stable_id" ]] || {
        echo "candidate generation reused the stable program id"
        return 1
    }

    _auto_xdp_attach_mode "$_VETH" "$candidate_dir/prog" generic || return 1
    attached_id=$(_auto_xdp_iface_prog_id "$_VETH") || {
        echo "could not read candidate program id from the interface"
        return 1
    }
    assert_eq "$attached_id" "$candidate_id" "candidate attached before recovery" || return 1

    _auto_xdp_restore_interrupted_reload || return 1
    attached_id=$(_auto_xdp_iface_prog_id "$_VETH") || return 1
    assert_eq "$attached_id" "$stable_id" "stable program restored" || return 1
    [[ -e "$_PIN_DIR/prog" && ! -e "$candidate_dir" ]] || {
        echo "recovery did not retain stable pins and remove the failed candidate"
        return 1
    }
}

# The runtime's reload with the real bpftool on bpffs. A candidate that cannot
# be loaded is diagnosed by a second `bpftool -d` load into its own pin
# directory; neither a rejected object nor a diagnostic that loads and pins a
# whole generation may change what is attached or leave anything pinned.
test_transactional_reload_failed_candidate() (
    local reject_obj="/tmp/axdp_integ_reject.o"
    local stable_id output status case_name leftover
    local -a IFACES=("$_VETH")
    local XDP_OBJ_PATH
    unset AUTO_XDP_VERIFIER_SUMMARY AUTO_XDP_VERIFIER_LOG_LINES
    # Conntrack activation is not under test and would outlive this fixture.
    ensure_linux_conntrack() { return 0; }

    # Reads past the end of struct xdp_md: rejected within a few instructions.
    clang -O2 -target bpf -mcpu=v3 -x c -c - -o "$reject_obj" <<'SRC' || return 1
__attribute__((section("xdp"), used))
int reject_me(void *ctx)
{
    return *(volatile int *)((char *)ctx + 4096);
}
char _license[] __attribute__((section("license"), used)) = "GPL";
SRC
    stable_id=$(_pinned_prog_id "$_PIN_DIR/prog") || return 1

    for case_name in rejected transient; do
        if [[ $case_name == rejected ]]; then
            XDP_OBJ_PATH="$reject_obj"
        else
            # The plain load fails for a reason the verifier has no part in.
            XDP_OBJ_PATH="$_XDP_OBJ"
            bpftool() {
                if [[ "$1" != "-d" && " $* " == *" prog load "* ]]; then
                    printf 'Error: simulated transient failure\n' >&2
                    return 255
                fi
                command bpftool "$@"
            }
        fi
        output=$(transactional_reload_xdp 2>&1)
        status=$?
        assert_eq "$status" "1" "$case_name: $output" || return 1
        if [[ $case_name == rejected ]]; then
            assert_contains "$output" "BPF verifier rejected candidate program" || return 1
            assert_contains "$output" "bpftool -d diagnostic load exited" || return 1
            assert_contains "$output" "invalid bpf_context access" || return 1
            # The level-2 verifier log only the -d load produces.
            assert_contains "$output" "verifier summary: static_insns=" || return 1
            [[ "$output" != *"processed_insns=- "* ]] || {
                echo "verifier summary lacks the processed instruction count: $output"
                return 1
            }
        else
            assert_contains "$output" "Error: simulated transient failure" || return 1
            assert_contains "$output" "diagnostic load with bpftool -d succeeded" || return 1
            [[ "$output" != *"BPF verifier rejected candidate program"* ]] || {
                echo "an object the verifier accepts was reported as rejected"
                return 1
            }
        fi
        for leftover in "${_PIN_DIR}_next" "${_PIN_DIR}_rollback" "${_PIN_DIR}_verifier"; do
            [[ ! -e "$leftover" ]] || {
                echo "$case_name: left behind $leftover"
                return 1
            }
        done
        assert_eq "$(_pinned_prog_id "$_PIN_DIR/prog")" "$stable_id" \
            "$case_name: committed program" || return 1
        assert_eq "$(_auto_xdp_iface_prog_id "$_VETH")" "$stable_id" \
            "$case_name: attached program" || return 1
    done
    rm -f "$reject_obj"
)

# The launcher's own backend selection on a real kernel. Stubs cannot show
# that a generation detached by the fallback is replaced, not attached again,
# or that one backend is filtering at every step.
test_launcher_revises_automatic_fallback() (
    local work=/tmp/axdp_integ_fallback egress_obj=/tmp/axdp_integ_tc_egress_dispatch.o
    local stale_id fresh_id table_handle asm_inc multiarch_inc port=7790
    trap 'rm -rf "$work"' EXIT
    rm -rf "$work"
    mkdir -p "$work"
    asm_inc=$(clang -print-file-name=include) || return 1
    multiarch_inc="/usr/include/$(uname -m)-linux-gnu"
    local -a include_args=(
        "${_arch_args[@]}" -I "$REPO_ROOT/handlers" -I "$REPO_ROOT/bpf/include"
        -I /usr/include -I /usr/include/bpf -I "$asm_inc" -I "$REPO_ROOT"
    )
    [[ ! -d "$multiarch_inc" ]] || include_args+=(-I "$multiarch_inc")
    clang -O3 -g -target bpf -mcpu=v3 -fno-stack-protector "${include_args[@]}" \
        -c "$REPO_ROOT/bpf/tc_egress_dispatch.c" -o "$egress_obj" || return 1

    # shellcheck source=runtime/auto_xdp_start.sh
    source "$REPO_ROOT/runtime/auto_xdp_start.sh"
    set +e
    local -a _IFACES=("$_VETH")
    local RUNTIME_STATE="$work/runtime-state.json" MACHINE_STATE="$work/machine-state.json"
    local TOML_CONFIG="$work/config.toml" SYNC_SCRIPT="$REPO_ROOT/xdp_port_sync.py"
    local PYTHON3_BIN=python3 NFT_FAMILY=inet NFT_TABLE=axdp_integ
    local XDP_OBJ_PATH="$work/missing.o" TC_EGRESS_OBJ_PATH="$egress_obj"
    # Nothing here may read an installed release or tune the host.
    local INSTALL_DIR="$work" CURRENT_LINK="$work" AUTO_TUNE_QUEUES=0
    # Python helpers default to the installed locations; keep them in the fixture.
    export RUN_STATE_DIR="$_RUN_DIR" PYTHON_LIB_DIR="$REPO_ROOT"
    export PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"
    {
        printf '[firewall]\nbogon_filter = false\n'
        printf '[policy]\nmode = "enforce"\n'
        printf '[daemon]\npreferred_backend = "auto"\n'
        printf '[xdp]\nbpf_pin_dir = "%s"\n' "$_PIN_DIR"
        printf '[nftables]\nfamily = "inet"\ntable = "axdp_integ"\n'
    } >"$TOML_CONFIG"
    # Conntrack activation is not under test and would outlive this fixture.
    ensure_linux_conntrack() { return 0; }
    _state() {
        python3 -c 'import json, sys
print(json.load(open(sys.argv[1])).get(sys.argv[2]))' "$RUNTIME_STATE" "$1"
    }
    _filtered() {
        _tcp_probe "$port" && { echo "$1: a SYN to closed port $port was not dropped"; return 1; }
        return 0
    }

    stale_id=$(_pinned_prog_id "$_PIN_DIR/prog") || return 1
    _filtered "fixture XDP" || return 1

    # XDP cannot be activated (no object): cut over to nftables and say why.
    select_backend >"$work/log" 2>&1 || { cat "$work/log"; return 1; }
    assert_eq "$(cat "$_RUN_DIR/backend")" nftables || return 1
    assert_eq "$(_auto_xdp_iface_xdp_mode "$_VETH")" none || return 1
    nft list table inet axdp_integ >/dev/null || { echo "nftables table missing after fallback"; return 1; }
    assert_eq "$(_state active_backend)/$(_state fallback_origin)" nftables/runtime || return 1
    assert_eq "$(_state fallback_reason)" \
        "XDP activation failed: compiled XDP object not found at $work/missing.o" || return 1
    assert_eq "$(cat "$_RUN_DIR/xdp_fallback")" "$(_state fallback_reason)" || return 1
    _filtered "nftables fallback" || return 1

    # XDP would work now, but a restart by the service manager keeps nftables.
    XDP_OBJ_PATH="$_XDP_OBJ"
    select_backend >"$work/log" 2>&1 || { cat "$work/log"; return 1; }
    assert_eq "$(cat "$_RUN_DIR/backend")" nftables || return 1
    assert_eq "$(_auto_xdp_iface_xdp_mode "$_VETH")" none || return 1
    assert_eq "$(_pinned_prog_id "$_PIN_DIR/prog")" "$stale_id" || return 1

    # Released, but XDP still fails: the loaded table is kept as it is and
    # the next automatic restart does not try again.
    table_handle=$(nft -a list table inet axdp_integ | head -n 1)
    XDP_OBJ_PATH="$work/missing.o"
    rm -f "$_RUN_DIR/xdp_fallback"
    select_backend >"$work/log" 2>&1 || { cat "$work/log"; return 1; }
    assert_eq "$(cat "$_RUN_DIR/backend")" nftables || return 1
    assert_eq "$(nft -a list table inet axdp_integ | head -n 1)" "$table_handle" \
        "nftables table replaced by a failed XDP attempt" || return 1
    assert_file_contains "$_RUN_DIR/xdp_fallback" "compiled XDP object not found" || return 1
    _filtered "failed XDP re-attempt" || return 1
    XDP_OBJ_PATH="$_XDP_OBJ"

    # Released, XDP loads, and the program is gone again before the launcher
    # deletes the table (another writer on the interface): the table stays.
    rm -f "$_RUN_DIR/xdp_fallback"
    eval "real_$(declare -f auto_tune_interface_parallelism)"
    auto_tune_interface_parallelism() {
        ip link set dev "$_VETH" xdpgeneric off 2>/dev/null
        ip link set dev "$_VETH" xdp off 2>/dev/null
    }
    select_backend >"$work/log" 2>&1 || { cat "$work/log"; return 1; }
    eval "$(declare -f real_auto_tune_interface_parallelism | sed '1s/^real_//')"
    assert_eq "$(cat "$_RUN_DIR/backend")" nftables "$(cat "$work/log")" || return 1
    assert_eq "$(nft -a list table inet axdp_integ | head -n 1)" "$table_handle" \
        "nftables table replaced or deleted after XDP was detached" || return 1
    assert_eq "$(_state fallback_reason)" \
        "XDP activation failed: XDP was detached from an interface while it was being activated" || return 1
    _filtered "XDP detached during the re-attempt" || return 1
    # That attempt pinned a generation of its own, detached like the first.
    stale_id=$(_pinned_prog_id "$_PIN_DIR/prog") || return 1

    # Released with nothing loaded, as after a boot or `axdp disable`:
    # nftables is loaded before XDP, a new generation replaces the detached
    # one, and the table goes only after XDP is attached.
    nft delete table inet axdp_integ || return 1
    rm -f "$_RUN_DIR/xdp_fallback" "$_RUN_DIR/backend"
    eval "real_$(declare -f transactional_reload_xdp)"
    transactional_reload_xdp() {
        ! nft list table inet axdp_integ >/dev/null 2>&1 || touch "$work/table-under-reload"
        real_transactional_reload_xdp "$@"
    }
    # `axdp sync` arrives when XDP is attached and nftables is still the
    # recorded backend. Completing "the fallback" would detach the program
    # this launcher relies on when it deletes the table.
    eval "real_$(declare -f _auto_xdp_record_xdp_state)"
    _auto_xdp_record_xdp_state() {
        [[ -e "$work/sync.log" ]] \
            || ( select_backend --keep-fallback >"$work/sync.log" 2>&1 ) || touch "$work/sync-failed"
        real__auto_xdp_record_xdp_state "$@"
    }
    select_backend >"$work/log" 2>&1 || { cat "$work/log"; return 1; }
    [[ ! -e "$work/sync-failed" ]] || { echo "one-shot sync failed"; cat "$work/sync.log"; return 1; }
    assert_file_contains "$work/sync.log" "a one-shot sync leaves both to the service" || return 1
    assert_eq "$(cat "$_RUN_DIR/backend")" xdp "$(cat "$work/log")" || return 1
    fresh_id=$(_pinned_prog_id "$_PIN_DIR/prog") || return 1
    [[ "$fresh_id" != "$stale_id" ]] || { echo "the detached generation was attached again"; return 1; }
    [[ -e "$work/table-under-reload" ]] || { echo "XDP was loaded with no nftables table in place"; return 1; }
    assert_eq "$(_auto_xdp_iface_prog_id "$_VETH")" "$fresh_id" || return 1
    if nft list table inet axdp_integ >/dev/null 2>&1; then
        echo "nftables table left behind after XDP took over"
        return 1
    fi
    assert_eq "$(_state active_backend)/$(_state fallback_origin)/$(_state fallback_reason)" \
        xdp/None/None || return 1
    [[ ! -e "$_RUN_DIR/xdp_fallback" && ! -e "${_PIN_DIR}_next" && ! -e "${_PIN_DIR}_rollback" ]] || return 1
    _filtered "revised XDP" || return 1

    # The probe does tell a filter from none.
    cleanup_tc_egress_dispatch
    ip link set dev "$_VETH" xdpgeneric off 2>/dev/null
    ip link set dev "$_VETH" xdp off 2>/dev/null
    _tcp_probe "$port" || { echo "probe still dropped with no backend attached"; return 1; }
)

test_handler_catalog() {
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_handler_catalog.py" \
        "$_PIN_DIR" "$_VETH" "$REPO_ROOT"
}

test_handler_transactional_hot_swap() {
    local handler_obj="/tmp/axdp_integ_gre_handler.o"
    local config_path="/tmp/axdp_integ_handler.toml"
    local asm_inc multiarch_inc old_id new_id map_id
    asm_inc=$(clang -print-file-name=include) || return 1
    multiarch_inc="/usr/include/$(uname -m)-linux-gnu"
    local -a include_args=(
        "${_arch_args[@]}"
        -I "$REPO_ROOT/handlers" -I "$REPO_ROOT/bpf/include"
        -I /usr/include -I /usr/include/bpf -I "$asm_inc"
    )
    [[ ! -d "$multiarch_inc" ]] || include_args+=(-I "$multiarch_inc")

    clang -O2 -g -target bpf -mcpu=v3 \
        "${include_args[@]}" \
        -c "$REPO_ROOT/handlers/gre_handler.c" -o "$handler_obj" || return 1
    printf '[slots]\nenabled = []\n' > "$config_path"

    PYTHONPATH="$REPO_ROOT" python3 -m auto_xdp.admin.cli \
        --config "$config_path" \
        --bpf-pin-dir "$_PIN_DIR" \
        --handlers-dir /tmp \
        slot load 47 "$handler_obj" >/dev/null || return 1
    old_id=$(_pinned_prog_id "$_PIN_DIR/protocol_handlers/47/prog") || return 1

    PYTHONPATH="$REPO_ROOT" python3 -m auto_xdp.admin.cli \
        --config "$config_path" \
        --bpf-pin-dir "$_PIN_DIR" \
        --handlers-dir /tmp \
        slot load 47 "$handler_obj" >/dev/null || return 1
    new_id=$(_pinned_prog_id "$_PIN_DIR/protocol_handlers/47/prog") || return 1
    map_id=$(_map_lookup_u32 "$_PIN_DIR/proto_handlers" "$(_u32le 47)") || return 1

    [[ "$new_id" != "$old_id" ]] || {
        echo "handler hot swap did not load a new program generation"
        return 1
    }
    [[ "$map_id" == "$new_id" ]] || {
        echo "proto_handlers entry points to $map_id, expected candidate $new_id"
        return 1
    }
    if find "$_PIN_DIR/protocol_handlers" -maxdepth 1 \
            \( -name '47_next_*' -o -name '47_rollback_*' \) | grep -q .; then
        echo "handler transaction left candidate or rollback pins after success"
        return 1
    fi
    rm -f "$handler_obj" "$config_path"
}

test_dual_handler_dispatch() {
    local fixture=/tmp/axdp_dual_handler.o
    local replacement=/tmp/axdp_dual_handler_next.o
    local dispatcher=/tmp/axdp_handler_dispatcher.o
    local chain=/tmp/axdp_handler_chain.o
    local -a args=("${_arch_args[@]}" -O2 -g -target bpf -mcpu=v3 -I "$REPO_ROOT/handlers" -I "$REPO_ROOT/bpf/include")
    [[ ! -d "/usr/include/$(uname -m)-linux-gnu" ]] || args+=(-I "/usr/include/$(uname -m)-linux-gnu")
    clang "${args[@]}" -c "$REPO_ROOT/tests/c/dual_handler_fixture.c" -o "$fixture" || return 1
    clang "${args[@]}" -DMETRIC_STEP=2 -c "$REPO_ROOT/tests/c/dual_handler_fixture.c" -o "$replacement" || return 1
    clang "${args[@]}" -DCHAIN_ONLY -c "$REPO_ROOT/tests/c/dual_handler_fixture.c" -o "$chain" || return 1
    clang "${args[@]}" -c "$REPO_ROOT/bpf/tc_egress_dispatch.c" -o "$dispatcher" || return 1
    PYTHONPATH="$REPO_ROOT:$REPO_ROOT/tests/python" python3 \
        "$REPO_ROOT/tests/python/kernel_handler_dispatch.py" "$_PIN_DIR" "$_NS" "$_VETH" \
        "$_HOST_IP" "$_NS_IP" "$_HOST_IP6" "$_NS_IP6" "$fixture" "$replacement" "$dispatcher" "$chain"
}

test_protocol_handler_migration() {
    local objects=/tmp/axdp_protocol_objects name
    mkdir -p "$objects"
    local -a args=("${_arch_args[@]}" -O2 -g -target bpf -mcpu=v3 -I "$REPO_ROOT/handlers" -I "$REPO_ROOT/bpf/include")
    [[ ! -d "/usr/include/$(uname -m)-linux-gnu" ]] || args+=(-I "/usr/include/$(uname -m)-linux-gnu")
    for name in gre esp sctp; do
        clang "${args[@]}" -c "$REPO_ROOT/handlers/${name}_handler.c" -o "$objects/$name.o" || return 1
    done
    clang "${args[@]}" -c "$REPO_ROOT/tests/c/protocol_handler_fixture.c" -o "$objects/fixture.o" || return 1
    clang "${args[@]}" -DCHAIN_ONLY -c "$REPO_ROOT/tests/c/dual_handler_fixture.c" -o "$objects/chain.o" || return 1
    clang "${args[@]}" -c "$REPO_ROOT/bpf/tc_egress_dispatch.c" -o "$objects/dispatcher.o" || return 1
    PYTHONPATH="$REPO_ROOT:$REPO_ROOT/tests/python" python3 \
        "$REPO_ROOT/tests/python/kernel_protocol_handlers.py" "$_PIN_DIR" "$_VETH" "$objects"
}

test_minecraft_session_migration() {
    local obj=/tmp/axdp_mc_reload.o dispatcher=/tmp/axdp_mc_reload_dispatcher.o
    local -a args=("${_arch_args[@]}" -O3 -g -target bpf -mcpu=v3 -I "$REPO_ROOT/handlers" -I "$REPO_ROOT/bpf/include")
    [[ ! -d "/usr/include/$(uname -m)-linux-gnu" ]] || args+=(-I "/usr/include/$(uname -m)-linux-gnu")
    clang "${args[@]}" -c "$REPO_ROOT/handlers/minecraft_handler.c" -o "$obj" || return 1
    clang "${args[@]}" -c "$REPO_ROOT/bpf/tc_egress_dispatch.c" -o "$dispatcher" || return 1
    PYTHONPATH="$REPO_ROOT:$REPO_ROOT/tests/python" python3 \
        "$REPO_ROOT/tests/python/kernel_minecraft_reload.py" "$_PIN_DIR" "$_NS" "$_VETH" \
        "$_HOST_IP" "$_HOST_IP6" "$obj" "$dispatcher"
}

test_minecraft_profile_dataplane() {
    local port=25565
    local handler_obj="/tmp/axdp_integ_minecraft_handler.o"
    local egress_obj="/tmp/axdp_integ_tc_egress_dispatch.o"
    local result_file="/tmp/axdp_integ_minecraft_result"
    local ready_file="/tmp/axdp_integ_minecraft_ready"
    local continue_file="/tmp/axdp_integ_minecraft_continue"
    local ready_file2="/tmp/axdp_integ_minecraft_ready2"
    local continue_file2="/tmp/axdp_integ_minecraft_continue2"
    local ready_file3="/tmp/axdp_integ_minecraft_ready3"
    local continue_file3="/tmp/axdp_integ_minecraft_continue3"
    local asm_inc multiarch_inc server_pid
    asm_inc=$(clang -print-file-name=include) || return 1
    multiarch_inc="/usr/include/$(uname -m)-linux-gnu"
    local -a include_args=(
        "${_arch_args[@]}"
        -I "$REPO_ROOT/handlers"
        -I "$REPO_ROOT/bpf/include"
        -I /usr/include
        -I /usr/include/bpf
        -I "$asm_inc"
    )
    [[ ! -d "$multiarch_inc" ]] || include_args+=(-I "$multiarch_inc")

    clang -O3 -g -target bpf -mcpu=v3 -fno-stack-protector \
        "${include_args[@]}" \
        -c "$REPO_ROOT/handlers/minecraft_handler.c" -o "$handler_obj" || return 1
    clang -O3 -g -target bpf -mcpu=v3 -fno-stack-protector \
        "${include_args[@]}" -I "$REPO_ROOT" \
        -c "$REPO_ROOT/bpf/tc_egress_dispatch.c" -o "$egress_obj" || return 1
    PYTHONPATH="$REPO_ROOT" python3 -m auto_xdp.admin.cli \
        --config /tmp/axdp_integ_missing.toml \
        --bpf-pin-dir "$_PIN_DIR" \
        --install-dir "$REPO_ROOT" \
        profile-handler load 1 "$handler_obj" \
        >/dev/null || return 1
    local name
    local -a dispatcher_load=(bpftool prog load "$egress_obj" "$_PIN_DIR/tc_egress_dispatch_test" type classifier)
    for name in slot_ctx_map profile_ctx_map xdp_runtime_cfg pkt_counters byte_counters pkt_ringbuf evt_budget \
                endpoint_scopes listen_gate tcp_whitelist udp_whitelist tcp_zone_whitelist udp_zone_whitelist \
                tc_handler_ctx handler_egress handler_flows tc_profile_handlers tc_tcp_handlers \
                tc_udp_handlers tc_proto_handlers handler_eg_stats; do
        dispatcher_load+=(map name "$name" pinned "$_PIN_DIR/$name")
    done
    "${dispatcher_load[@]}" >/dev/null || return 1
    tc qdisc add dev "$_VETH" clsact 2>/dev/null || true
    tc filter replace dev "$_VETH" egress pref 49153 handle 2 \
        bpf direct-action object-pinned "$_PIN_DIR/tc_egress_dispatch_test" \
        >/dev/null || return 1
    _set_tcp_policy "$port" 1 1 11 22 || return 1

    # Raw replay cannot manufacture Linux conntrack state: only a SYN passes.
    python3 - "$port" <<'PYEOF' || return 1
import ipaddress, struct, sys

port = int(sys.argv[1])
payload = b"\x0f\x00\x2f\x09localhost\x63\xdd\x02"

def tcp(sport, seq, flags, body=b""):
    return struct.pack("!HHIIHHHH", sport, port, seq, 0, (5 << 12) | flags,
                       65535, 0, 0) + body

def ipv4(name, seq, flags, body=b""):
    segment = tcp(40100, seq, flags, body)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 0, 0,
                     64, 6, 0, ipaddress.ip_address("10.99.0.3").packed,
                     ipaddress.ip_address("10.99.0.1").packed)
    open(f"/tmp/axdp_mc4_{name}", "wb").write(b"\0" * 12 + b"\x08\x00" + ip + segment)

def ipv6(name, seq, flags, body=b""):
    segment = tcp(40101, seq, flags, body)
    ip = struct.pack("!IHBB16s16s", 6 << 28, len(segment), 6, 64,
                     ipaddress.ip_address("2001:db8:99::3").packed,
                     ipaddress.ip_address("2001:db8:99::1").packed)
    open(f"/tmp/axdp_mc6_{name}", "wb").write(b"\0" * 12 + b"\x86\xdd" + ip + segment)

for writer in (ipv4, ipv6):
    writer("syn", 100, 0x02)
    writer("syn_payload", 100, 0x02, payload)
    writer("ack", 101, 0x10)
    writer("handshake", 101, 0x18, payload)
PYEOF
    local family packet retval expected
    for family in 4 6; do
        for packet in syn syn_payload ack handshake; do
            expected=1
            [[ "$packet" == syn ]] && expected=2
            retval=$(bpftool -j prog run pinned "$_PIN_DIR/prog" \
                data_in "/tmp/axdp_mc${family}_${packet}" \
                | python3 -c 'import json,sys; print(json.load(sys.stdin)["retval"])') || return 1
            [[ "$retval" == "$expected" ]] || {
                echo "Minecraft IPv${family} ${packet} returned XDP action ${retval}, expected ${expected}"
                return 1
            }
        done
    done
    rm -f /tmp/axdp_mc4_{syn,syn_payload,ack,handshake} /tmp/axdp_mc6_{syn,syn_payload,ack,handshake}

    # Register conntrack hooks in this fixture's host network namespace. The
    # optional /proc/net/nf_conntrack interface is not a capability test: many
    # kernels support the kfuncs without enabling that procfs listing. This
    # accept-only table is fixture-owned and removed by _teardown.
    nft add table inet axdp_integ || return 1
    nft add chain inet axdp_integ mc_conntrack \
        '{ type filter hook input priority filter; policy accept; }' || return 1
    nft add rule inet axdp_integ mc_conntrack \
        ct state established,related counter || return 1

    rm -f "$result_file" "$ready_file" "$continue_file" "$ready_file2" \
        "$continue_file2" "$ready_file3" "$continue_file3"
    python3 - "$port" "$result_file" "$ready_file" "$ready_file2" "$ready_file3" <<'PYEOF' &
import socket, sys

port, result_path = int(sys.argv[1]), sys.argv[2]
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", port))
server.listen(5)
server.settimeout(3)

def receive_verified(ready_path):
    valid = b""
    old_payload = b""
    conn, _ = server.accept()
    conn.settimeout(2)
    while b"Test" not in valid:
        chunk = conn.recv(4096)
        if not chunk:
            break
        valid += chunk
    conn.sendall(b"\x01\x02")
    while b"PLAY" not in valid:
        chunk = conn.recv(4096)
        if not chunk:
            break
        valid += chunk
    open(ready_path, "w", encoding="ascii").close()
    try:
        old_payload = conn.recv(4096)
    except OSError:
        pass
    conn.close()
    return valid, old_payload

try:
    expired_valid, expired_payload = receive_verified(sys.argv[3])
    generation_valid, old_generation_payload = receive_verified(sys.argv[4])
    profile_valid, old_profile_payload = receive_verified(sys.argv[5])
except OSError:
    expired_valid = expired_payload = generation_valid = old_generation_payload = b""
    profile_valid = old_profile_payload = b""

server.settimeout(2)
status_payload = b""
try:
    conn, _ = server.accept()
    conn.settimeout(1)
    while len(status_payload) < 18:
        chunk = conn.recv(4096)
        if not chunk:
            break
        status_payload += chunk
    conn.sendall(b"\x01\x00")
    while len(status_payload) < 28:
        chunk = conn.recv(4096)
        if not chunk:
            break
        status_payload += chunk
    conn.close()
except OSError:
    pass

invalid_payload = b""
try:
    conn, _ = server.accept()
    conn.settimeout(1)
    try:
        invalid_payload = conn.recv(4096)
    except OSError:
        pass
    conn.close()
except OSError:
    pass
server.close()
with open(result_path, "w", encoding="ascii") as handle:
    handle.write(
        f"{expired_valid.hex()}\n{expired_payload.hex()}\n"
        f"{generation_valid.hex()}\n{old_generation_payload.hex()}\n"
        f"{profile_valid.hex()}\n{old_profile_payload.hex()}\n"
        f"{status_payload.hex()}\n{invalid_payload.hex()}\n"
    )
PYEOF
    server_pid=$!
    sleep 0.15

    if ! ip netns exec "$_NS" python3 - "$_HOST_IP" "$port" "$continue_file" <<'PYEOF'
import os, socket, sys, time

s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
time.sleep(0.1)
s.sendall(b"\x0f\x00\x2f\x09localhost\x63\xdd\x02")
time.sleep(0.1)
s.sendall(b"\x06\x00\x04Test")
s.recv(2)
s.sendall(b"PLAY")
deadline = time.monotonic() + 3
while not os.path.exists(sys.argv[3]) and time.monotonic() < deadline:
    time.sleep(0.02)
s.sendall(b"OLD")
time.sleep(0.2)
s.close()
PYEOF
    then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
        return 1
    fi &
    local client_pid=$!

    local waited=0
    while [[ ! -f "$ready_file" && $waited -lt 60 ]]; do
        sleep 0.05
        waited=$((waited + 1))
    done
    [[ -f "$ready_file" ]] || {
        kill "$client_pid" "$server_pid" 2>/dev/null || true
        wait "$client_pid" "$server_pid" 2>/dev/null || true
        echo "Minecraft flow did not reach verified state"
        return 1
    }
    [[ "$(bpftool -j map dump pinned "$_PIN_DIR/profile_handlers/tcp/1/maps/mc_l7_pending" \
        | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" == 0 ]] || {
        echo "wire verification did not clear the bounded parser state"
        bpftool -j map dump pinned "$_PIN_DIR/profile_handlers/tcp/1/maps/mc_l7_pending" || true
        grep 'dport=25565' /proc/net/nf_conntrack || true
        tc -s filter show dev "$_VETH" egress || true
        kill "$client_pid" "$server_pid" 2>/dev/null || true
        wait "$client_pid" "$server_pid" 2>/dev/null || true
        return 1
    }
    # +256 collides in the old compact CT epoch, but not in the full proof.
    _set_tcp_policy "$port" 1 1 11 278 || return 1
    : > "$continue_file"
    wait "$client_pid" || return 1

    if ! ip netns exec "$_NS" python3 - "$_HOST_IP" "$port" "$continue_file2" <<'PYEOF'
import os, socket, sys, time

s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
time.sleep(0.1)
s.sendall(b"\x10\x00\xfe\x05\x09localhost\x63\xdd\x02")
time.sleep(0.1)
s.sendall(b"\x16\x00\x04Test" + b"\x00" * 16)
s.recv(2)
s.sendall(b"PLAY")
deadline = time.monotonic() + 3
while not os.path.exists(sys.argv[3]) and time.monotonic() < deadline:
    time.sleep(0.02)
s.sendall(b"OLD")
time.sleep(0.2)
s.close()
PYEOF
    then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
        return 1
    fi &
    client_pid=$!

    waited=0
    while [[ ! -f "$ready_file2" && $waited -lt 60 ]]; do
        sleep 0.05
        waited=$((waited + 1))
    done
    [[ -f "$ready_file2" ]] || {
        kill "$client_pid" "$server_pid" 2>/dev/null || true
        wait "$client_pid" "$server_pid" 2>/dev/null || true
        echo "second Minecraft flow did not reach verified state"
        return 1
    }
    _set_tcp_policy "$port" 1 1 12 278 || return 1
    : > "$continue_file2"
    wait "$client_pid" || return 1

    if ! ip netns exec "$_NS" python3 - "$_HOST_IP" "$port" "$continue_file3" <<'PYEOF'
import os, socket, sys, time

s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
time.sleep(0.1)
s.sendall(b"\x0f\x00\x2f\x09localhost\x63\xdd\x02")
time.sleep(0.1)
s.sendall(b"\x06\x00\x04Test")
s.recv(2)
s.sendall(b"PLAY")
deadline = time.monotonic() + 3
while not os.path.exists(sys.argv[3]) and time.monotonic() < deadline:
    time.sleep(0.02)
s.sendall(b"OLD")
time.sleep(0.2)
s.close()
PYEOF
    then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
        return 1
    fi &
    client_pid=$!

    waited=0
    while [[ ! -f "$ready_file3" && $waited -lt 60 ]]; do
        sleep 0.05
        waited=$((waited + 1))
    done
    [[ -f "$ready_file3" ]] || {
        kill "$client_pid" "$server_pid" 2>/dev/null || true
        wait "$client_pid" "$server_pid" 2>/dev/null || true
        echo "third Minecraft flow did not reach verified state"
        return 1
    }
    # Losing the bounded cache must revoke a still-marked live connection.
    python3 - "$_PIN_DIR/profile_handlers/tcp/1/maps/mc_verified" <<'PYEOF' || return 1
import json, subprocess, sys

path = sys.argv[1]
rows = json.loads(subprocess.check_output(
    ["bpftool", "-j", "map", "dump", "pinned", path], text=True))
assert rows, "wire verification did not publish full session proof"
for row in rows:
    key = [f"{int(byte, 0) if isinstance(byte, str) else byte:02x}" for byte in row["key"]]
    subprocess.run(["bpftool", "map", "delete", "pinned", path, "key", "hex", *key], check=True)
PYEOF
    : > "$continue_file3"
    wait "$client_pid" || return 1

    if ! ip netns exec "$_NS" python3 - "$_HOST_IP" "$port" <<'PYEOF'
import socket, sys, time

s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
time.sleep(0.1)
s.sendall(b"\x0f\x00\x2f\x09localhost\x63\xdd\x01")
time.sleep(0.05)
s.sendall(b"\x01\x00")
s.recv(2)
s.sendall(b"\x09\x01" + b"\x00" * 8)
time.sleep(0.1)
s.close()
PYEOF
    then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
        return 1
    fi

    if ! ip netns exec "$_NS" python3 - "$_HOST_IP" "$port" <<'PYEOF'
import socket, sys, time

s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
time.sleep(0.1)
s.sendall(b"\x00BAD")
time.sleep(0.1)
s.close()
PYEOF
    then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
        return 1
    fi

    wait "$server_pid" || return 1
    python3 - "$result_file" <<'PYEOF' || return 1
import sys

lines = open(sys.argv[1], encoding="ascii").read().splitlines()
legacy = b"\x0f\x00\x2f\x09localhost\x63\xdd\x02\x06\x00\x04TestPLAY"
modern = (b"\x10\x00\xfe\x05\x09localhost\x63\xdd\x02" +
          b"\x16\x00\x04Test" + b"\x00" * 16 + b"PLAY")
status = (b"\x0f\x00\x2f\x09localhost\x63\xdd\x01" +
          b"\x01\x00\x09\x01" + b"\x00" * 8)
if bytes.fromhex(lines[0]) != legacy or bytes.fromhex(lines[4]) != legacy:
    raise SystemExit("valid Minecraft flow mismatch")
if bytes.fromhex(lines[2]) != modern:
    raise SystemExit("modern Minecraft flow mismatch")
if lines[1]:
    raise SystemExit("old connmark survived profile generation change")
if lines[3]:
    raise SystemExit("old connmark survived policy generation change")
if lines[5]:
    raise SystemExit("old connmark survived loss of the full session proof")
if bytes.fromhex(lines[6]) != status:
    raise SystemExit("Minecraft status/ping flow mismatch")
if lines[7]:
    raise SystemExit("non-Minecraft payload reached the protected listener")
PYEOF

    PYTHONPATH="$REPO_ROOT" python3 - "$_PIN_DIR" <<'PYEOF' || return 1
import json, subprocess, sys
from auto_xdp.admin.stats import _read_byte_counters

def scalar(value):
    if isinstance(value, list):
        raw = bytes(int(byte, 0) if isinstance(byte, str) else byte for byte in value)
        return int.from_bytes(raw, "little")
    return int(value, 0) if isinstance(value, str) else int(value)

def counter(path, key):
    rows = json.loads(subprocess.check_output(
        ["bpftool", "-j", "map", "lookup", "pinned", path,
         "key", "hex", *key.to_bytes(4, "little").hex(" ").split()], text=True
    ))
    values = rows.get("values", rows.get("value", []))
    if values and isinstance(values[0], dict):
        return sum(scalar(item["value"]) for item in values)
    return scalar(values) if values else 0

root = sys.argv[1]
if counter(f"{root}/pkt_counters", 36) == 0:
    raise SystemExit("profile allow counter stayed zero")
if counter(f"{root}/pkt_counters", 37) == 0:
    raise SystemExit("profile drop counter stayed zero")
totals = _read_byte_counters(root)
if totals[2] <= 0:
    raise SystemExit("profile traffic missing from total packet counter")
if totals[3] <= 0:
    raise SystemExit("profile drops missing from total drop counter")
PYEOF

    bpftool map delete pinned "$_PIN_DIR/tcp_profile_handlers" \
        key hex $(_u32le 1) >/dev/null || return 1
    _tcp_probe "$port" && {
        echo "required profile tail-call miss did not fail closed"
        return 1
    }
    tc filter del dev "$_VETH" egress protocol all pref 49153 handle 2 bpf || return 1
    rm -f "$handler_obj" "$egress_obj" "$result_file" "$ready_file" "$continue_file" \
        "$ready_file2" "$continue_file2" "$ready_file3" "$continue_file3"
}

test_minecraft_profile_syncer_lifecycle() (
    local port=25567 config_path=/tmp/axdp_lifecycle.toml
    local install_dir=/tmp/axdp_lifecycle_install run_dir=/tmp/axdp_lifecycle_run
    local ready_file=/tmp/axdp_lifecycle_ready listener_pid="" first_generation=""

    cleanup() {
        [[ -z "$listener_pid" ]] || kill "$listener_pid" 2>/dev/null || true
        [[ -z "$listener_pid" ]] || wait "$listener_pid" 2>/dev/null || true
        rm -rf "$install_dir" "$run_dir"
        rm -f "$config_path" "$config_path.ip2asn.tsv.gz" "$ready_file"
    }
    trap cleanup EXIT

    mkdir -p "$install_dir/handlers" "$install_dir/python" "$run_dir"
    local asm_inc multiarch_inc
    asm_inc=$(clang -print-file-name=include) || return 1
    multiarch_inc="/usr/include/$(uname -m)-linux-gnu"
    local -a include_args=(
        "${_arch_args[@]}"
        -I "$REPO_ROOT/handlers" -I "$REPO_ROOT/bpf/include"
        -I /usr/include -I /usr/include/bpf -I "$asm_inc"
    )
    [[ ! -d "$multiarch_inc" ]] || include_args+=(-I "$multiarch_inc")
    clang -O3 -g -target bpf -mcpu=v3 -fno-stack-protector \
        "${include_args[@]}" -c "$REPO_ROOT/handlers/minecraft_handler.c" \
        -o "$install_dir/handlers/minecraft_handler.o" || return 1

    local subject_resolve
    subject_resolve=$(PYTHONPATH="$REPO_ROOT" python3 - <<'PYEOF'
import json, os
from auto_xdp.discovery.listeners import _pid_comm, _pid_systemd_unit

# A systemd-run test and its listener share the real cgroup service identity;
# outside a service, use the actual Python executable's comm, not a guess.
unit = _pid_systemd_unit(os.getpid())
kind, value = ("systemd_unit", unit) if unit else ("process_name", _pid_comm(os.getpid()))
if not value:
    raise SystemExit("cannot determine lifecycle listener ownership")
print(f"{kind} = {json.dumps(value)}")
PYEOF
    ) || return 1

    {
        printf '[firewall]\nbogon_filter = false\n'
        printf '[policy]\nmode = "enforce"\n'
        printf '[zones.public]\ninterfaces = []\n'
        printf '[unknown_subjects]\npublic = "deny"\n'
        printf '[subjects.minecraft.resolve]\n%s\n' "$subject_resolve"
        printf '[subjects.minecraft.exposure.public.tcp]\nports = [%d]\n' "$port"
        printf '[subjects.minecraft.protection]\nprofile = "minecraft"\n'
        printf '[xdp]\nbpf_pin_dir = "%s"\n' "$_PIN_DIR"
    } >"$config_path"

    sync_policy() {
        env PYTHONPATH="$REPO_ROOT" PYTHON_LIB_DIR="$install_dir/python" \
            RUN_STATE_DIR="$run_dir" XDP_OBJ_PATH="$_XDP_OBJ" \
            python3 "$REPO_ROOT/xdp_port_sync.py" --config "$config_path" \
            --backend xdp --mode enforce
    }
    start_listener() {
        rm -f "$ready_file"
        python3 - "$port" "$ready_file" <<'PYEOF' &
import socket, sys, time
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("::", int(sys.argv[1])))
s.listen()
open(sys.argv[2], "w", encoding="ascii").close()
try:
    time.sleep(90)
finally:
    s.close()
PYEOF
        listener_pid=$!
        local waited=0
        while [[ ! -f "$ready_file" && $waited -lt 50 ]]; do
            sleep 0.05
            waited=$((waited + 1))
        done
        [[ -f "$ready_file" ]]
    }

    start_listener || return 1
    sync_policy || return 1
    read -r allow profile_id first_generation profile_generation \
        <<<"$(_get_tcp_policy "$port")"
    [[ "$allow" == 1 && "$profile_id" == 1 && "$first_generation" != 0 \
        && "$profile_generation" != 0 ]] || return 1
    local first_program
    first_program=$(_map_lookup_u32 "$_PIN_DIR/tcp_profile_handlers" "$(_u32le 1)") || return 1
    [[ -f "$run_dir/profile-handlers/tcp/minecraft" ]] || return 1

    # A controller restart with an unchanged listener and policy preserves both
    # generations and the live handler rather than churning protected traffic.
    sync_policy || return 1
    local second_generation second_program
    read -r _ _ second_generation _ <<<"$(_get_tcp_policy "$port")"
    second_program=$(_map_lookup_u32 "$_PIN_DIR/tcp_profile_handlers" "$(_u32le 1)") || return 1
    [[ "$second_generation" == "$first_generation" ]] || return 1
    [[ "$second_program" == "$first_program" ]] || return 1

    # No public lookups. Give the private veth endpoints different synthetic
    # ASNs, then change only this subject's filter on a live listener.
    python3 - "$config_path.ip2asn.tsv.gz" "$_NS_IP" "$_NS_IP6" <<'PYEOF' || return 1
import gzip, os, sys
with gzip.open(sys.argv[1], "wt") as db:
    for number, address in enumerate(sys.argv[2:], 64496):
        db.write(f"{address}\t{address}\t{number}\tZZ\tfixture\n")
os.chmod(sys.argv[1], 0o600)
PYEOF
    printf '\n[modules.minecraft]\nenabled=true\nsubject="minecraft"\nasn_mode="blacklist"\nasns="64496"\n' >> "$config_path"
    sync_policy || return 1
    _tcp_probe "$port" && { echo "Minecraft ASN blacklist allowed the listed IPv4"; return 1; }
    _tcp_probe "$port" "$_HOST_IP6" inet6 || { echo "Minecraft ASN blacklist denied unlisted IPv6"; return 1; }
    sed -i 's/^asn_mode="blacklist"/asn_mode="whitelist"/' "$config_path"
    sync_policy || return 1
    _tcp_probe "$port" || { echo "Minecraft ASN whitelist denied the listed IPv4"; return 1; }
    _tcp_probe "$port" "$_HOST_IP6" inet6 && { echo "Minecraft ASN whitelist allowed unlisted IPv6"; return 1; }
    read -r _ _ second_generation _ <<<"$(_get_tcp_policy "$port")"
    [[ "$second_generation" == "$first_generation" ]] || return 1
    echo "Minecraft ASN blacklist and whitelist enforced on both families, listener generation preserved"

    env PYTHONPATH="$REPO_ROOT" PYTHON_LIB_DIR="$install_dir/python" \
        RUN_STATE_DIR="$run_dir" XDP_OBJ_PATH="$_XDP_OBJ" \
        python3 "$REPO_ROOT/tests/python/kernel_minecraft_asn.py" \
        "$config_path" "$install_dir" "$run_dir" "$_PIN_DIR" "$_VETH" || return 1
    _tcp_probe "$port" || return 1
    _tcp_probe "$port" "$_HOST_IP6" inet6 && { echo "Rollback lost the Minecraft ASN whitelist"; return 1; }

    kill "$listener_pid"
    wait "$listener_pid" 2>/dev/null || true
    listener_pid=""
    sync_policy || return 1
    read -r allow _ _ _ <<<"$(_get_tcp_policy "$port")"
    [[ "$allow" == 0 ]] || return 1
    if bpftool map lookup pinned "$_PIN_DIR/tcp_profile_handlers" \
        key hex $(_u32le 1) >/dev/null 2>&1; then
        echo "profile handler remained loaded after workload stopped"
        return 1
    fi
    [[ ! -e "$run_dir/profile-handlers/tcp/minecraft" ]] || return 1

    start_listener || return 1
    sync_policy || return 1
    local restarted_generation
    read -r allow profile_id restarted_generation _ <<<"$(_get_tcp_policy "$port")"
    [[ "$allow" == 1 && "$profile_id" == 1 ]] || return 1
    [[ "$restarted_generation" != 0 && "$restarted_generation" != "$first_generation" ]] \
        || return 1
    _tcp_probe "$port" "$_HOST_IP6" inet6 && { echo "Restart lost the Minecraft ASN whitelist"; return 1; }
    sed -i 's/^asn_mode="whitelist"/asn_mode="off"/' "$config_path"
    rm -f "$config_path.ip2asn.tsv.gz"
    sync_policy || return 1
    _tcp_probe "$port" || return 1
    _tcp_probe "$port" "$_HOST_IP6" inet6 || return 1
    echo "Minecraft ASN filter followed the new endpoint generation and disabled without a database"

    kill "$listener_pid"
    wait "$listener_pid" 2>/dev/null || true
    listener_pid=""
    sync_policy || return 1
)

test_reload() {
    local map_id

    xdp_maps_ready || { echo "xdp_maps_ready failed with full map set"; return 1; }

    map_id=$(bpftool -j map show pinned "$_PIN_DIR/tcp_whitelist" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])') || {
        echo "failed to resolve tcp_whitelist map id"; return 1;
    }

    rm "$_PIN_DIR/tcp_whitelist"
    xdp_maps_ready && { echo "xdp_maps_ready should detect missing tcp_whitelist"; return 1; }

    # Removing a pin does not destroy a map still referenced by the attached
    # program. Re-pin that exact map; loading a second program with pinmaps
    # would collide with every map name that remains in this directory.
    bpftool map pin id "$map_id" "$_PIN_DIR/tcp_whitelist" >/dev/null || {
        echo "failed to re-pin tcp_whitelist map id $map_id"; return 1;
    }

    xdp_maps_ready || { echo "xdp_maps_ready failed after re-pinning"; return 1; }
}

test_fallback() {
    ip -d link show "$_VETH" | grep -q "xdpgeneric" || {
        echo "expected xdpgeneric on veth; only generic mode is supported"
        return 1
    }
    assert_eq "$(cat "$_RUN_DIR/xdp_mode")" "generic" "xdp_mode file"
}

test_port_sync() {
    local port=7701
    local key_hex lookup_val
    key_hex=$(_u32le "$port")

    # Enable port; SYN should pass and receive RST (no listener on host).
    _set_tcp_policy "$port" 1 || return 1
    lookup_val=$(_map_lookup_u32 "$_PIN_DIR/tcp_whitelist" "$key_hex")
    assert_eq "$lookup_val" "1" "whitelist enabled" || return 1
    PYTHONPATH="$REPO_ROOT" python3 - "$_PIN_DIR" "$port" <<'PYEOF' || return 1
import sys
from auto_xdp.admin.ports import read_xdp_ports

tcp_ports, _ = read_xdp_ports(sys.argv[1])
if int(sys.argv[2]) not in tcp_ports:
    raise SystemExit("admin reader missed enabled TCP endpoint policy")
PYEOF
    _tcp_probe "$port" || { echo "SYN to whitelisted port was dropped"; return 1; }

    # Disable port; SYN should be dropped (timeout).
    _set_tcp_policy "$port" 0 || return 1
    lookup_val=$(_map_lookup_u32 "$_PIN_DIR/tcp_whitelist" "$key_hex")
    assert_eq "$lookup_val" "0" "whitelist disabled" || return 1
    _tcp_probe "$port" && { echo "SYN to non-whitelisted port was not dropped"; return 1; }

    return 0
}

test_zone_policy_overrides_global_profile() {
    local port=7704 ifindex
    ifindex=$(cat "/sys/class/net/$_VETH/ifindex") || return 1

    # The global endpoint requires an unavailable profile.  The ingress-zone
    # endpoint for the same port is generic and therefore wins on this NIC.
    _set_tcp_policy "$port" 1 99 1 1 || return 1
    _set_tcp_zone_policy "$ifindex" "$port" 1 0 2 0 || return 1
    _tcp_probe "$port" || {
        echo "zone endpoint policy did not override global profile identity"
        return 1
    }

    bpftool map delete pinned "$_PIN_DIR/tcp_zone_whitelist" \
        key hex $(_u32le "$ifindex") $(_u32le "$port") >/dev/null || return 1
    _tcp_probe "$port" && {
        echo "missing global profile did not fail closed after zone policy removal"
        return 1
    }
    return 0
}

test_known_zone_deny_blocks_global_admission() {
    local port=7705 ifindex
    ifindex=$(cat "/sys/class/net/$_VETH/ifindex") || return 1

    _set_tcp_policy "$port" 1 || return 1
    _set_tcp_zone_policy "$ifindex" "$port" 0 || return 1
    _tcp_probe "$port" && {
        echo "known-zone deny tombstone fell through to global admission"
        return 1
    }

    bpftool map delete pinned "$_PIN_DIR/tcp_zone_whitelist" \
        key hex $(_u32le "$ifindex") $(_u32le "$port") >/dev/null || return 1
    _tcp_probe "$port" || {
        echo "global admission did not recover after zone tombstone removal"
        return 1
    }
}

_map_has_key() {
    local map_path="$1"
    shift
    bpftool map lookup pinned "$map_path" key hex "$@" >/dev/null 2>&1
}

_configure_exhausted_tcp_rate() {
    local port="$1" rate_max="$2"
    local policy_hex now_ns rate_val_hex outer_error
    local inner_pin="$_PIN_DIR/it_syn4_$port"

    policy_hex=$(python3 -c "
import struct
print(' '.join(f'{b:02x}' for b in struct.pack('<IIIIIIII', $rate_max, 0, 0, 32, 128, 0, 0, 0)))
")
    bpftool map update pinned "$_PIN_DIR/tcp_port_cfg" \
        key hex $(_u32le "$port") value hex $policy_hex >/dev/null 2>&1 || {
        echo "tcp policy update failed"; return 1;
    }

    now_ns=$(_ktime_ns)
    rate_val_hex=$(python3 -c "
import struct
tick = ($now_ns // 1_000_000) & 0xffffffff
state = (tick << 32) | $rate_max
print(' '.join(f'{b:02x}' for b in struct.pack('<Q', state)))
")
    bpftool map create "$inner_pin" type lru_hash key 4 value 8 \
        entries 16384 name "s4_$port" flags 0 >/dev/null 2>&1 || {
        echo "inner map create failed"; return 1;
    }
    outer_error=$(bpftool map update pinned "$_PIN_DIR/syn4" \
        key hex $(_u32le "$port") value pinned "$inner_pin" 2>&1) || {
        echo "rate outer map update failed: $outer_error"; return 1;
    }
    bpftool map update pinned "$inner_pin" \
        key hex $(_ip4be "$_NS_IP") value hex $rate_val_hex >/dev/null 2>&1 || {
        echo "rate inner map update failed"; return 1;
    }
}

test_acl() {
    local port=7702

    # trusted_v4_key for LPM trie: prefixlen(__u32 LE) + addr(__be32) = 8 bytes
    local key_hex
    key_hex="$(_u32le 32) $(_ip4be "$_NS_IP")"

    # acl_val: count(__u32 LE) + ports[64](__u16 LE each) = 4 + 128 = 132 bytes
    local port_le zeros val_hex
    port_le=$(python3 -c "import struct; print(' '.join(f'{b:02x}' for b in struct.pack('<H', $port)))")
    zeros=$(python3 -c "print(' '.join(['00']*126))")
    val_hex="01 00 00 00 $port_le $zeros"

    bpftool map update pinned "$_PIN_DIR/tcp_acl_v4" \
        key hex $key_hex value hex $val_hex >/dev/null 2>&1

    # Source ACLs constrain/bypass mitigation but never create exposure.
    _set_tcp_policy "$port" 0 || return 1
    _tcp_probe "$port" && { echo "ACL widened a closed port"; return 1; }

    _set_tcp_policy "$port" 1 || return 1
    _configure_exhausted_tcp_rate "$port" 1 || return 1
    _tcp_probe "$port" || { echo "ACL did not bypass mitigation on an exposed port"; return 1; }
}

_trusted_bogon_checks() {
    local port="$1" key_hex="$2"
    _tcp_probe "$port" && { echo "bogon source reached an authorized port"; return 1; }

    # Trusting the source exempts it from the bogon policy...
    bpftool map update pinned "$_PIN_DIR/trusted_ipv4" \
        key hex $key_hex value hex 01 00 00 00 >/dev/null || return 1
    _tcp_probe "$port" || { echo "trusted private source was dropped as a bogon"; return 1; }

    # ...but trust still never opens a port that is not authorized.
    _set_tcp_policy "$port" 0 || return 1
    _tcp_probe "$port" && { echo "trusted source reached a closed port"; return 1; }
    return 0
}

test_trusted_source_is_exempt_from_bogon_filter() {
    local port=7711 key_hex status=0
    key_hex="$(_u32le 32) $(_ip4be "$_NS_IP")"
    _set_tcp_policy "$port" 1 || return 1
    # Clear XDP_CFG_FLAG_BOGON_DISABLED: the RFC1918 veth source is a bogon again.
    _set_runtime_cfg_flag 1 off || return 1
    _trusted_bogon_checks "$port" "$key_hex" || status=1
    bpftool map delete pinned "$_PIN_DIR/trusted_ipv4" key hex $key_hex >/dev/null 2>&1 || true
    _set_runtime_cfg_flag 1 on || status=1
    _set_tcp_policy "$port" 0 || status=1
    return "$status"
}

test_bogon_filter_admits_replies_to_local_connections() {
    local status=0
    # Clear XDP_CFG_FLAG_BOGON_DISABLED: the RFC1918 veth peer is a bogon again.
    _set_runtime_cfg_flag 1 off || return 1
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_bogon_replies.py" \
        xdp "$_PIN_DIR" "$_NS" "$_VETH" "$_VETH_IN" || status=1
    _set_runtime_cfg_flag 1 on || status=1
    return "$status"
}

test_rate_limit() {
    local port=7703 rate_max=2

    # Enable port in whitelist so the packet reaches the rate-limit check.
    _set_tcp_policy "$port" 1 || return 1

    _configure_exhausted_tcp_rate "$port" "$rate_max" || return 1

    local probe_rc=0
    _tcp_probe "$port" && probe_rc=1
    [ "$probe_rc" -eq 1 ] && { echo "rate-limited SYN was not dropped"; return 1; }
    return 0
}

test_service_restart() {
    # Simulate service restart: detach, wipe pins, reload, re-attach.
    ip link set dev "$_VETH" xdpgeneric off 2>/dev/null || true
    rm -rf "$_PIN_DIR"
    mkdir -p "$_PIN_DIR"
    _load_xdp_program "service restart" || return 1
    _configure_test_runtime || return 1
    ip link set dev "$_VETH" xdpgeneric pinned "$_PIN_DIR/prog" || return 1

    [[ -f "$_PIN_DIR/prog" ]] || { echo "prog pin missing after reload"; return 1; }
    xdp_maps_ready || { echo "maps not ready after reload"; return 1; }

    # Verify the newly loaded program passes traffic on a whitelisted port.
    _set_tcp_policy 7705 1 || return 1
    _tcp_probe 7705 || { echo "traffic not passing after service restart"; return 1; }
}

test_ipv6_whitelist() {
    local port=7706
    ip -6 neigh replace "$_NS_IP6" lladdr "$(ip netns exec "$_NS" cat /sys/class/net/$_VETH_IN/address)" \
        dev "$_VETH" nud permanent 2>/dev/null || true
    ip netns exec "$_NS" ip -6 neigh replace "$_HOST_IP6" \
        lladdr "$(cat /sys/class/net/$_VETH/address)" dev "$_VETH_IN" nud permanent 2>/dev/null || true
    _set_tcp_policy "$port" 1 || return 1
    _tcp_probe "$port" "$_HOST_IP6" inet6 || {
        echo "IPv6 SYN to whitelisted port was dropped"
        return 1
    }
    _set_tcp_policy "$port" 0 || return 1
    _tcp_probe "$port" "$_HOST_IP6" inet6 && {
        echo "IPv6 SYN to non-whitelisted port was not dropped"
        return 1
    }
    return 0
}

test_ipv6_udp_whitelist() {
    local sport=5300 dport=7708 recv_file listen_pid got
    ip -6 neigh replace "$_NS_IP6" lladdr "$(ip netns exec "$_NS" cat /sys/class/net/$_VETH_IN/address)" \
        dev "$_VETH" nud permanent 2>/dev/null || true
    ip netns exec "$_NS" ip -6 neigh replace "$_HOST_IP6" \
        lladdr "$(cat /sys/class/net/$_VETH/address)" dev "$_VETH_IN" nud permanent 2>/dev/null || true

    bpftool map update pinned "$_PIN_DIR/udp_whitelist" \
        key hex $(_u32le "$dport") value hex 01 00 00 00 >/dev/null 2>&1
    recv_file=$(mktemp)
    _udp_listen_py "$dport" inet6 >"$recv_file" 2>/dev/null &
    listen_pid=$!
    sleep 0.15
    _udp_send inet6 "$_NS_IP6" "$sport" "$_HOST_IP6" "$dport" 1 32 || return 1
    sleep 0.2
    kill "$listen_pid" 2>/dev/null || true
    wait "$listen_pid" 2>/dev/null || true
    got=$(<"$recv_file")
    rm -f "$recv_file"
    [[ "$got" == *"xxx"* ]] || {
        echo "IPv6 UDP packet to whitelisted port was dropped"
        return 1
    }

    bpftool map update pinned "$_PIN_DIR/udp_whitelist" \
        key hex $(_u32le "$dport") value hex 00 00 00 00 >/dev/null 2>&1
    recv_file=$(mktemp)
    _udp_listen_py "$dport" inet6 >"$recv_file" 2>/dev/null &
    listen_pid=$!
    sleep 0.15
    _udp_send inet6 "$_NS_IP6" "$sport" "$_HOST_IP6" "$dport" 1 32 || return 1
    sleep 0.2
    kill "$listen_pid" 2>/dev/null || true
    wait "$listen_pid" 2>/dev/null || true
    got=$(<"$recv_file")
    rm -f "$recv_file"
    [[ -z "$got" ]] || {
        echo "IPv6 UDP packet to non-whitelisted port was not dropped"
        return 1
    }
}

test_udp_global_rate_limit() {
    local sport=5400 dport=7709 packets=140 payload_bytes=1200
    local recv_file listen_pid received global_hex blocked_until now_ns

    bpftool map update pinned "$_PIN_DIR/udp_whitelist" \
        key hex $(_u32le "$dport") value hex 01 00 00 00 >/dev/null 2>&1
    global_hex=$(python3 -c '
import struct
print(" ".join(f"{byte:02x}" for byte in struct.pack("<IIQQQQ", 0, 1, 0, 0, 0, 0)))
')
    bpftool map update pinned "$_PIN_DIR/udp_global_rl" \
        key hex 00 00 00 00 value hex $global_hex >/dev/null 2>&1

    recv_file=$(mktemp)
    python3 - "$dport" "$recv_file" <<'PYEOF' &
import socket, sys

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", int(sys.argv[1])))
s.settimeout(2)
count = 0
try:
    while True:
        s.recvfrom(2048)
        count += 1
except socket.timeout:
    pass
with open(sys.argv[2], "w", encoding="ascii") as handle:
    handle.write(str(count))
PYEOF
    listen_pid=$!
    sleep 0.15
    _udp_send inet "$_NS_IP" "$sport" "$_HOST_IP" "$dport" "$packets" "$payload_bytes" || return 1

    now_ns=$(_ktime_ns)
    blocked_until=$(_map_lookup_u64_offset "$_PIN_DIR/udp_global_rl" "00 00 00 00" 32)
    [[ "$blocked_until" -gt "$now_ns" ]] || {
        echo "UDP global limiter did not enter a blocked window"
        kill "$listen_pid" 2>/dev/null || true
        wait "$listen_pid" 2>/dev/null || true
        rm -f "$recv_file"
        return 1
    }

    wait "$listen_pid" 2>/dev/null || true
    received=$(<"$recv_file")
    rm -f "$recv_file"
    [[ "$received" -gt 0 && "$received" -lt "$packets" ]] || {
        echo "UDP global limiter received=$received packets=$packets"
        return 1
    }
}

test_nftables_packet_path() {
    command -v nft >/dev/null 2>&1 || { echo "nft not found"; return 1; }
    ip link set dev "$_VETH" xdpgeneric off 2>/dev/null || true

    PYTHONPATH="$REPO_ROOT" python3 - <<'PYEOF' || return 1
from auto_xdp import config as cfg
from auto_xdp.backends.nftables import NftablesBackend
from auto_xdp.state import DesiredState, EndpointPolicy

cfg.NFT_FAMILY = "inet"
cfg.NFT_TABLE = "axdp_integ"
cfg.BOGON_FILTER_ENABLED = False
cfg.SLOT_DEFAULT_ACTION = "drop"
endpoint = ("tcp", "*", 7707, "public")
backend = NftablesBackend()
try:
    result = backend.reconcile(
        DesiredState(
            endpoint_policies={endpoint: EndpointPolicy(allow=True, reason="test grant")},
            bogon_filter_enabled=False,
        ),
        dry_run=False,
    )
    assert result.successful, result
    assert result.applied.endpoint_admission[endpoint] == "admitted", result
finally:
    backend.close()
PYEOF

    _tcp_probe 7707 || { echo "nftables did not accept SYN to allowed TCP port"; return 1; }
    _tcp_probe 7708 && { echo "nftables did not drop SYN to closed TCP port"; return 1; }
    _tcp_probe 7707 "$_HOST_IP6" inet6 || { echo "nftables did not accept IPv6 SYN to allowed TCP port"; return 1; }
    _tcp_probe 7708 "$_HOST_IP6" inet6 && { echo "nftables did not drop IPv6 SYN to closed TCP port"; return 1; }
    return 0
}

test_nftables_bogon_policy() {
    command -v nft >/dev/null 2>&1 || { echo "nft not found"; return 1; }
    ip link set dev "$_VETH" xdpgeneric off 2>/dev/null || true
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_bogon_replies.py" \
        nftables "$_NS" "$_VETH" "$_VETH_IN" "$_HOST_IP" "$_NS_IP" "$_HOST_IP6"
}

test_nftables_single_family_tables() {
    command -v nft >/dev/null 2>&1 || { echo "nft not found"; return 1; }
    ip link set dev "$_VETH" xdpgeneric off 2>/dev/null || true
    nft delete table inet axdp_integ 2>/dev/null || true
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_nftables_families.py" \
        "$_NS" "$_HOST_IP" "$_HOST_IP6"
}

test_syncookie_guard() (
    [[ $_SYNCOOKIE_LEVEL2 -eq 1 ]] || {
        echo "SKIP: kernel lacks bpf_sk_assign_tcp_reqsk"
        return 0
    }
    local TOML_CONFIG="$_RUN_DIR/syncookie.toml"
    local SYNCOOKIE_OBJ_PATH="$_SYNCOOKIE_OBJ" TC_SYNCOOKIE_OBJ_PATH="$_TC_SYNCOOKIE_OBJ"
    local SYNCOOKIE_SYSCTL_STATE="$_RUN_DIR/syncookie-sysctl.json"
    local -a AUTO_XDP_IFACES=("$_VETH")
    export PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"
    trap 'cleanup_syncookie_handoff 1' EXIT
    printf '[modules.syncookie]\nenabled = true\ndefault_mode = "auto"\n' >"$TOML_CONFIG" || return 1
    load_syncookie_program || return 1
    # Keep the cookie tail call installed, but exclude any live veth traffic
    # from the exact guard transition and counter checks.
    ip link set dev "$_VETH" xdpgeneric off || return 1
    ip link set lo up || return 1
    python3 "$REPO_ROOT/tests/python/kernel_syncookie_guard.py" "$_PIN_DIR" "$_VETH" || return 1
    ip link set dev "$_VETH" xdpgeneric pinned "$_PIN_DIR/prog" || return 1
    ip netns exec "$_NS" sysctl -q -w net.ipv4.tcp_timestamps=1 || return 1
    python3 "$REPO_ROOT/tests/python/kernel_syncookie_guard.py" "$_PIN_DIR" "$_VETH" "$_NS" "$_HOST_IP"
)

test_syncookie_listener_handoff() (
    [[ $_SYNCOOKIE_LEVEL2 -eq 1 ]] || {
        echo "SKIP: kernel lacks bpf_sk_assign_tcp_reqsk"
        return 0
    }
    local port=7710 value_hex ready_file recv_file listener_pid="" sniff_pid="" live_counters gate_output mode
    local attach_mode="${1:-generic}" detach_mode=xdpgeneric
    local TOML_CONFIG="$_RUN_DIR/syncookie.toml"
    local SYNCOOKIE_OBJ_PATH="$_SYNCOOKIE_OBJ" TC_SYNCOOKIE_OBJ_PATH="$_TC_SYNCOOKIE_OBJ"
    local SYNCOOKIE_SYSCTL_STATE="$_RUN_DIR/syncookie-sysctl.json"
    local -a AUTO_XDP_IFACES=("$_VETH")
    export PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"
    ready_file=$(mktemp)
    recv_file=$(mktemp)
    cleanup_cookie() {
        [[ -z "$listener_pid" ]] || kill "$listener_pid" 2>/dev/null || true
        [[ -z "$listener_pid" ]] || wait "$listener_pid" 2>/dev/null || true
        [[ -z "$sniff_pid" ]] || kill "$sniff_pid" 2>/dev/null || true
        [[ -z "$sniff_pid" ]] || wait "$sniff_pid" 2>/dev/null || true
        nft delete table ip axdp_cookie_nat 2>/dev/null || true
        nft delete table inet axdp_cookie_ct 2>/dev/null || true
        bpftool map delete pinned "$_PIN_DIR/syncookie_prog_array" \
            key hex 00 00 00 00 >/dev/null 2>&1 || true
        cleanup_syncookie_handoff 1
        rm -f "$ready_file" "$recv_file" "$TOML_CONFIG"
    }
    trap cleanup_cookie EXIT
    # Prove the real runtime refuses NAT before allowing a cookie challenge.
    # Only this fixture-owned table in the isolated server namespace is changed.
    nft add table ip axdp_cookie_nat || return 1
    nft add chain ip axdp_cookie_nat output \
        '{ type nat hook output priority dstnat; policy accept; }' || return 1
    for mode in auto always; do
        printf '[modules.syncookie]\nenabled = true\ndefault_mode = "%s"\n' "$mode" >"$TOML_CONFIG"
        if gate_output=$(load_syncookie_program 2>&1); then
            echo "SYN-cookie runtime bypassed the NAT compatibility check in mode=$mode"
            return 1
        fi
        [[ "$gate_output" == *'error: refusing SYN-cookie enablement:'*NAT* \
            && ! -d "$_PIN_DIR/modules/syncookie" ]] || {
            printf 'SYN-cookie NAT rejection failed in mode=%s: %s\n' "$mode" "$gate_output"
            return 1
        }
        printf 'SYN-cookie runtime rejected NAT in mode=%s: %s\n' "$mode" "$gate_output"
    done
    nft delete table ip axdp_cookie_nat || return 1
    load_syncookie_program || return 1
    python3 "$REPO_ROOT/tests/python/kernel_syncookie_module.py" \
        "$_PIN_DIR" "$_SYNCOOKIE_OBJ" "$_TC_SYNCOOKIE_OBJ" "$TOML_CONFIG" "$_VETH" || return 1

    if [[ "$attach_mode" == native ]]; then
        # Native veth XDP_TX needs the peer's XDP/NAPI receive path as well.
        clang -O2 -g -target bpf "${_include_args[@]}" -x c - \
            -c -o "$_RUN_DIR/peer-pass.o" <<'CEOF' || return 1
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
SEC("xdp") int peer_pass(struct xdp_md *ctx) { return XDP_PASS; }
char LICENSE[] SEC("license") = "GPL";
CEOF
        bpftool prog load "$_RUN_DIR/peer-pass.o" "$_PIN_DIR/peer_pass" \
            type xdp || return 1
        # ip netns exec remounts sysfs and hides this fixture's private pins.
        nsenter --net="/run/netns/$_NS" ip link set dev "$_VETH_IN" \
            xdpdrv pinned "$_PIN_DIR/peer_pass" || return 1
        ip link set dev "$_VETH" xdpgeneric off || return 1
        ip link set dev "$_VETH" xdpdrv pinned "$_PIN_DIR/prog" || return 1
        detach_mode=xdpdrv
    fi

    ip netns exec "$_NS" sysctl -q -w net.ipv4.tcp_timestamps=1
    ip netns exec "$_NS" sysctl -q -w net.ipv4.tcp_window_scaling=1
    ip netns exec "$_NS" sysctl -q -w net.ipv4.tcp_sack=1
    ip netns exec "$_NS" sysctl -q -w net.ipv4.tcp_ecn=1

    _set_tcp_policy "$port" 1 || return 1
    bpftool map update pinned "$_PIN_DIR/tcp_port_cfg" \
        key hex $(_u32le "$port") value hex \
        $(_u32le 0) $(_u32le 0) $(_u32le 2) $(_u32le 32) \
        $(_u32le 128) $(_u32le 0) $(_u32le 1000) $(_u32le 0) || return 1
    value_hex=$(python3 -c '
import struct
print(" ".join(f"{b:02x}" for b in struct.pack("<IIIIQ", 1, 90, 200, 1000, 5_000_000_000)))
') || return 1
    bpftool map update pinned "$_PIN_DIR/sync_run_cfg" \
        key hex 00 00 00 00 value hex $value_hex || return 1

    live_counters=$(PYTHONPATH="$REPO_ROOT:$REPO_ROOT/tests/python" python3 - "$_PIN_DIR" <<'PYEOF'
import json, sys
from pathlib import Path
from kernel_packet_telemetry import counter
print(json.dumps({key: counter(Path(sys.argv[1]) / "pkt_counters", key)
                  for key in (39, 40, 59, 60, 61, 62)}))
PYEOF
    ) || return 1

    python3 - "$port" "$ready_file" "$recv_file" <<'PYEOF' &
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.99.0.1", int(sys.argv[1])))
s.listen()
open(sys.argv[2], "w").write("ready")
s.settimeout(3)
c, _ = s.accept()
payload = c.recv(32)
open(sys.argv[3], "wb").write(payload)
c.sendall(b"ok")
PYEOF
    listener_pid=$!
    for _ in {1..50}; do
        [[ -s "$ready_file" ]] && break
        sleep 0.02
    done
    ip netns exec "$_NS" python3 - "$_HOST_IP" "$port" <<'PYEOF' || {
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
s.sendall(b"cookie")
raise SystemExit(0 if s.recv(2) == b"ok" else 1)
PYEOF
        python3 - "$_PIN_DIR" <<'PYEOF' || true
import json, subprocess, sys
for key in (*range(38, 46), 59, 60, 61, 62):
    row = json.loads(subprocess.check_output([
        "bpftool", "-j", "map", "lookup", "pinned", sys.argv[1] + "/pkt_counters",
        "key", "hex", *key.to_bytes(4, "little").hex(" ").split()], text=True))
    values = row.get("values", [])
    total = sum(int.from_bytes(bytes(int(x, 0) if isinstance(x, str) else x
                                     for x in item["value"]), "little")
                for item in values)
    print(f"cookie_counter[{key}]={total}")
PYEOF
        bpftool map dump pinned "$_PIN_DIR/sync_handoff4" || true
        kill "$listener_pid" 2>/dev/null || true
        wait "$listener_pid" 2>/dev/null || true
        return 1
    }
    wait "$listener_pid" || return 1
    listener_pid=""
    [[ $(<"$recv_file") == cookie ]] || return 1

    # A successful handoff must also permit prompt client-first payloads.
    # Exercise both families and a transfer larger than the bootstrap window.
    rm -f "$ready_file" "$recv_file"
    python3 "$REPO_ROOT/tests/python/kernel_syncookie_latency.py" server "$port" \
        --ready "$ready_file" --output "$recv_file" --stale-conntrack \
        --pin-dir "$_PIN_DIR" --interface "$_VETH" &
    listener_pid=$!
    for _ in {1..50}; do
        [[ -s "$ready_file" ]] && break
        sleep 0.02
    done
    if ! ip netns exec "$_NS" python3 \
        "$REPO_ROOT/tests/python/kernel_syncookie_latency.py" client "$port"; then
        test_log_error "SYN-cookie $attach_mode payload probe failed; server result and counters follow"
        wait "$listener_pid" || true
        listener_pid=""
        [[ ! -s "$recv_file" ]] || cat "$recv_file"
        PYTHONPATH="$REPO_ROOT:$REPO_ROOT/tests/python" python3 - "$_PIN_DIR" <<'PYEOF' || true
import json, sys
from pathlib import Path
from kernel_packet_telemetry import counter
print(json.dumps({key: counter(Path(sys.argv[1]) / "pkt_counters", key)
                  for key in (*range(38, 46), 59, 60, 61, 62)}))
PYEOF
        ss -tin || true
        return 1
    fi
    wait "$listener_pid" || return 1
    listener_pid=""

    # Known flows must not reach the cookie validator. After the client
    # half-closes, the server socket is CLOSE_WAIT and conntrack has left
    # ESTABLISHED; every client pure ACK of the server's bulk reply must pass.
    # Round "socket": no ct reference in this netns, so conntrack misses and the
    # validator must recognise the CLOSE_WAIT/LAST_ACK socket. Round
    # "conntrack": a fixture table registers the hooks, so the main program
    # skips the validator for the ORIGINAL-direction entry.
    local round invalid_before invalid_after
    for round in socket conntrack; do
        if [[ $round == conntrack ]]; then
            nft add table inet axdp_cookie_ct || return 1
            nft add chain inet axdp_cookie_ct track \
                '{ type filter hook input priority filter; policy accept; }' || return 1
            nft add rule inet axdp_cookie_ct track ct state established counter || return 1
        fi
        invalid_before=$(PYTHONPATH="$REPO_ROOT:$REPO_ROOT/tests/python" python3 -c \
            'import sys; from pathlib import Path; from kernel_packet_telemetry import counter; print(counter(Path(sys.argv[1]) / "pkt_counters", 41))' \
            "$_PIN_DIR") || return 1
        rm -f "$ready_file"
        python3 - "$port" "$ready_file" <<'PYEOF' &
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.99.0.1", int(sys.argv[1])))
s.listen()
open(sys.argv[2], "w").write("ready")
s.settimeout(5)
c, _ = s.accept()
c.settimeout(5)
data = b""
while chunk := c.recv(65536):
    data += chunk
if data != b"half-close":
    raise SystemExit(f"unexpected request {data!r}")
c.sendall(b"x" * (2 << 20))
c.close()
PYEOF
        listener_pid=$!
        for _ in {1..50}; do
            [[ -s "$ready_file" ]] && break
            sleep 0.02
        done
        ip netns exec "$_NS" python3 - "$_HOST_IP" "$port" "$round" <<'PYEOF' || return 1
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5)
s.sendall(b"half-close")
s.shutdown(socket.SHUT_WR)
total = 0
try:
    while chunk := s.recv(1 << 16):
        total += len(chunk)
except socket.timeout:
    pass
if total != 2 << 20:
    raise SystemExit(f"{sys.argv[3]} round: half-closed transfer stalled at {total} bytes: "
                     "client ACKs were dropped")
print(f"{sys.argv[3]} round: half-closed bulk reply delivered with cookie validation active")
PYEOF
        wait "$listener_pid" || return 1
        listener_pid=""
        invalid_after=$(PYTHONPATH="$REPO_ROOT:$REPO_ROOT/tests/python" python3 -c \
            'import sys; from pathlib import Path; from kernel_packet_telemetry import counter; print(counter(Path(sys.argv[1]) / "pkt_counters", 41))' \
            "$_PIN_DIR") || return 1
        [[ $round == conntrack ]] && { nft delete table inet axdp_cookie_ct || return 1; }
        [[ "$invalid_after" == "$invalid_before" ]] || {
            printf '%s round: SYN_COOKIE_INVALID advanced %s -> %s\n' \
                "$round" "$invalid_before" "$invalid_after"
            return 1
        }
    done

    # Cookie handshakes negotiate ECN like a classic-ECN Linux listener: ECE
    # alone in the SYN-ACK for classic and AccECN requests, plain ACKs
    # afterwards, ECT data only when ECN was negotiated, and no ECN at all when
    # the host refuses it (net.ipv4.tcp_ecn=0, mirrored into the runtime
    # flags by the control plane). Echoing the SYN's CWR/AE used to pull
    # classic clients into AccECN and make AccECN clients disable ECN while
    # the handed-off socket kept sending ECT. Kernels before 7.0 have no
    # AccECN (tcp_ecn=3); those rounds are skipped there.
    local client_ecn host_ecn ecn_round ecn_mode host_refuses
    local -a ecn_rounds=(0 1 1:host-refuses)
    client_ecn=$(ip netns exec "$_NS" sysctl -n net.ipv4.tcp_ecn) || return 1
    host_ecn=$(sysctl -n net.ipv4.tcp_ecn) || return 1
    if ip netns exec "$_NS" sysctl -q -w net.ipv4.tcp_ecn=3 2>/dev/null; then
        ecn_rounds+=(3)
    else
        printf 'SKIP: kernel lacks AccECN (tcp_ecn=3); AccECN round not run\n'
    fi
    for ecn_round in "${ecn_rounds[@]}"; do
        ecn_mode=${ecn_round%%:*}
        host_refuses=""
        [[ $ecn_round == *:host-refuses ]] && host_refuses=host-refuses
        ip netns exec "$_NS" sysctl -q -w "net.ipv4.tcp_ecn=$ecn_mode" || return 1
        if [[ -n $host_refuses ]]; then
            sysctl -q -w net.ipv4.tcp_ecn=0 || return 1
            _set_runtime_cfg_flag 32 on || return 1
        fi
        rm -f "$ready_file" "$_RUN_DIR/cookie-ecn.json" "$_RUN_DIR/cookie-ecn.ready"
        ip netns exec "$_NS" python3 "$REPO_ROOT/tests/python/kernel_syncookie_ecn.py" \
            sniff "$_VETH_IN" "$port" "$_RUN_DIR/cookie-ecn.json" "$_RUN_DIR/cookie-ecn.ready" &
        sniff_pid=$!
        for _ in {1..100}; do
            [[ -s "$_RUN_DIR/cookie-ecn.ready" ]] && break
            sleep 0.02
        done
        python3 "$REPO_ROOT/tests/python/kernel_syncookie_ecn.py" \
            server "$port" "$ready_file" $((4 << 20)) &
        listener_pid=$!
        for _ in {1..50}; do
            [[ -s "$ready_file" ]] && break
            sleep 0.02
        done
        ip netns exec "$_NS" python3 "$REPO_ROOT/tests/python/kernel_syncookie_ecn.py" \
            client "$_HOST_IP" "$port" $((4 << 20)) || return 1
        wait "$listener_pid" || return 1
        listener_pid=""
        wait "$sniff_pid" || return 1
        sniff_pid=""
        if [[ -n $host_refuses ]]; then
            sysctl -q -w "net.ipv4.tcp_ecn=$host_ecn" || return 1
            _set_runtime_cfg_flag 32 off || return 1
        fi
        python3 "$REPO_ROOT/tests/python/kernel_syncookie_ecn.py" \
            check "$_RUN_DIR/cookie-ecn.json" "$ecn_mode" $host_refuses || return 1
    done
    ip netns exec "$_NS" sysctl -q -w "net.ipv4.tcp_ecn=$client_ecn" || return 1
    PYTHONPATH="$REPO_ROOT:$REPO_ROOT/tests/python" python3 - \
        "$_PIN_DIR" "$live_counters" "$port" <<'PYEOF' || return 1
import json, subprocess, sys
from pathlib import Path
from kernel_syncookie_guard import check_listener_feedback
def counter(key):
    raw = json.loads(subprocess.check_output([
        "bpftool", "-j", "map", "lookup", "pinned", sys.argv[1] + "/pkt_counters",
        "key", "hex", *key.to_bytes(4, "little").hex(" ").split()], text=True))
    def scalar(value):
        if isinstance(value, list):
            data = bytes(int(x, 0) if isinstance(x, str) else x for x in value)
            return int.from_bytes(data, "little")
        return int(value, 0) if isinstance(value, str) else int(value)
    values = raw.get("values", raw.get("value", []))
    if values and isinstance(values[0], dict):
        return sum(scalar(item["value"]) for item in values)
    return scalar(values) if values else 0
before = json.loads(sys.argv[2])
counts = {key: counter(key) - before[str(key)] for key in (39, 40, 59, 60, 61, 62)}
# Live handshake ACKs (plain after classic negotiation) reach the XDP
# validator (VALID) and TC hands every one of them to the listener. Routing of
# ECN/PSH-flagged ACKs is covered by the kernel_packet_telemetry cookie cases.
for key in (39, 40, 59, 60):
    if counts[key] <= 0:
        raise SystemExit(f"SYN-cookie stage counter {key} did not advance: {counts}")
if counts[61] or counts[62] or counts[59] != counts[60]:
    raise SystemExit(f"SYN-cookie TC handoff was not entirely successful: {counts}")
check_listener_feedback(Path(sys.argv[1]), int(sys.argv[3]), counts[39], counts[60])
print(f"SYN-cookie accepted and echoed; shared stage counters={counts}")
PYEOF
    if [[ "$attach_mode" == native ]]; then
        live_counters=$(PYTHONPATH="$REPO_ROOT:$REPO_ROOT/tests/python" python3 - "$_PIN_DIR" <<'PYEOF'
import json, sys
from pathlib import Path
from kernel_packet_telemetry import counter
print(json.dumps({key: counter(Path(sys.argv[1]) / "pkt_counters", key)
                  for key in (38, 39, 53)}))
PYEOF
        ) || return 1
        ip netns exec "$_NS" python3 "$REPO_ROOT/tests/python/kernel_syncookie_native.py" \
            "$_VETH_IN" "$(cat "/sys/class/net/$_VETH/address")" "$port" || return 1
        PYTHONPATH="$REPO_ROOT:$REPO_ROOT/tests/python" python3 - \
            "$_PIN_DIR" "$live_counters" <<'PYEOF' || return 1
import json, sys
from pathlib import Path
from kernel_packet_telemetry import counter
before = json.loads(sys.argv[2])
counts = {key: counter(Path(sys.argv[1]) / "pkt_counters", key) - before[str(key)]
          for key in (38, 39, 53)}
assert counts == {38: 200, 39: 200, 53: 0}, counts
print(f"Native short-SYN counters: {counts}")
PYEOF
    fi
    # Do not mix synthetic tuple state with the live listener proof above.
    # Detach only this fixture before checking exact synthetic packet deltas.
    ip link set dev "$_VETH" "$detach_mode" off || return 1
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_packet_telemetry.py" \
        cookie "$_PIN_DIR" "$_VETH" --port "$port" || return 1
    PYTHONPATH="$REPO_ROOT" python3 "$REPO_ROOT/tests/python/kernel_packet_lengths.py" \
        "$_PIN_DIR" "$_VETH" --port "$port" --cookie
)

test_syncookie_native_tailroom() {
    test_syncookie_listener_handoff native
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
_run_kernel_test() {
    local name="$1"
    shift
    if ! _setup; then
        printf 'fatal: integration setup failed before %s\n' "$name" >&2
        exit 1
    fi
    run_test "$name" "$@"
    _teardown
}

trap - EXIT
if [[ "${ONLY_SYNCOOKIE:-0}" == 1 ]]; then
    _run_kernel_test syncookie_guard test_syncookie_guard
    _run_kernel_test syncookie_listener_handoff test_syncookie_listener_handoff
    _run_kernel_test syncookie_native_tailroom test_syncookie_native_tailroom
    _teardown
    finish_tests
    exit
fi
selected_tests=0
while IFS= read -r function_name; do
    [[ -n "$function_name" ]] || continue
    if [[ -n "${KERNEL_TEST_FILTER:-}" && \
        "$function_name" != "test_${KERNEL_TEST_FILTER}" ]]; then
        continue
    fi
    selected_tests=$((selected_tests + 1))
    _run_kernel_test "${function_name#test_}" "$function_name"
done < <(
    discover_test_functions "${BASH_SOURCE[0]}"
)
if [[ "$selected_tests" -eq 0 ]]; then
    test_log_error "no kernel test matched KERNEL_TEST_FILTER=${KERNEL_TEST_FILTER:-}"
    exit 1
fi
_teardown

finish_tests
