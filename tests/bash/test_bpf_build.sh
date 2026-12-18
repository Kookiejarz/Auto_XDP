#!/usr/bin/env bash
# auto-xdp-test-suite: build

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]:-}")/../.." && pwd)
cd "$REPO_ROOT"
# shellcheck source=tests/bash/diagnostics.sh
source "$REPO_ROOT/tests/bash/diagnostics.sh"
enable_test_error_diagnostics

if ! command -v clang >/dev/null 2>&1 || ! command -v bpftool >/dev/null 2>&1; then
    echo "[WARNING] SKIP clang or bpftool missing"
    exit 0
fi

source "$REPO_ROOT/setup_xdp.sh"

PREFER_REMOTE_SOURCES=0
CHECK_UPDATES=0

fetch_local_or_remote() {
    local local_path="$1"
    local target_path="$3"
    if [[ -f "$local_path" ]]; then
        mkdir -p "$(dirname "$target_path")"
        [[ "$local_path" == "$target_path" ]] || cp "$local_path" "$target_path"
    fi
    return 0
}

set +e
compile_xdp_program
status=$?
compile_sock_state_program
sock_status=$?
compile_listener_program
listener_status=$?
set -e
if [[ $status -ne 0 ]]; then
    echo "[ERROR] compile_xdp_program failed" >&2
    exit 1
fi
if [[ $listener_status -ne 0 || ! -s "$BUILD_STAGING_DIR/$LISTENER_OBJ" ]]; then
    echo "[ERROR] listener lifecycle build failed" >&2
    exit 1
fi
if [[ $sock_status -ne 0 ]]; then
    echo "[ERROR] compile_sock_state_program failed" >&2
    exit 1
fi

XDP_OBJ_INSTALLED="$BUILD_STAGING_DIR/$XDP_OBJ"
[[ -s "$XDP_OBJ_INSTALLED" ]] || {
    echo "[ERROR] missing staged XDP object: $XDP_OBJ_INSTALLED" >&2
    exit 1
}

[[ -s "$BUILD_STAGING_DIR/xdp_map_abi.txt" ]] || {
    echo "[ERROR] missing staged XDP map ABI manifest" >&2
    exit 1
}

[[ -s "$BUILD_STAGING_DIR/$SOCK_STATE_OBJ" ]] || {
    echo "[ERROR] missing staged sock_state object: $BUILD_STAGING_DIR/$SOCK_STATE_OBJ" >&2
    exit 1
}

[[ -s "$BUILD_STAGING_DIR/$TC_EGRESS_OBJ" ]] || {
    echo "[ERROR] missing staged handler egress dispatcher object: $BUILD_STAGING_DIR/$TC_EGRESS_OBJ" >&2
    exit 1
}

if [[ -s "$BUILD_STAGING_DIR/btf/vmlinux.h" ]] && \
        grep -Eq '^[[:space:]]*struct[[:space:]]+bpf_tcp_req_attrs[[:space:]]*\{' \
            "$BUILD_STAGING_DIR/btf/vmlinux.h"; then
    [[ -s "$BUILD_STAGING_DIR/$TC_SYNCOOKIE_OBJ" ]] || {
        echo "[ERROR] supported SYN-cookie listener handoff failed to build" >&2
        exit 1
    }
else
    [[ ! -e "$BUILD_STAGING_DIR/$TC_SYNCOOKIE_OBJ" ]] || {
        echo "[ERROR] unsupported SYN-cookie listener handoff retained an object" >&2
        exit 1
    }
fi

resolve_bpf_build_env || {
    echo "[ERROR] failed to resolve native BPF build environment" >&2
    exit 1
}

shopt -s nullglob
handler_objs=("$BUILD_STAGING_DIR"/handlers/*_handler.o)
[[ ${#handler_objs[@]} -gt 0 ]] || {
    echo "[ERROR] no staged handler objects under $BUILD_STAGING_DIR/handlers" >&2
    exit 1
}
for src in "$REPO_ROOT"/handlers/*_handler.c; do
    handler_obj="$BUILD_STAGING_DIR/handlers/$(basename "${src%.c}").o"
    [[ -s "$handler_obj" ]] || {
        echo "[ERROR] missing compiled handler object: $handler_obj" >&2
        exit 1
    }
done

PYTHONPATH="$REPO_ROOT" python3 - "$BUILD_STAGING_DIR" <<'PY'
import os
from pathlib import Path
import sys
from auto_xdp.admin.kernel_modules import dependencies
root = Path(sys.argv[1])
assert dependencies(root / 'handlers/icmp_handler.o') == ('axdp_icmp',)
assert dependencies(root / 'xdp_firewall.o') == ()
for name in ('axdp_icmp.c', 'Kbuild', 'Makefile.kmod'):
    assert (root / 'handlers' / name).is_file(), f'missing kernel dependency source: {name}'
assert (root / 'bpf/include/icmp_ct_tuple.h').is_file()
if os.environ.get("AUTO_XDP_MMAP_ARRAYS") == "1":
    from auto_xdp.admin.handlers import handler_object_maps
    from auto_xdp.bpf.syscall import BPF_F_MMAPABLE
    main = handler_object_maps(root / "xdp_firewall.o")
    arrays = {"tcp_whitelist", "udp_whitelist", "sctp_whitelist", "listen_gate"}
    assert {name for name, spec in main.items() if spec.map_flags & BPF_F_MMAPABLE} == arrays
    for obj in (root / "tc_egress_dispatch.o", root / "xdp_syncookie.o",
                root / "listener_watch.o", root / "handlers/sctp_handler.o"):
        if obj.exists():
            shared = handler_object_maps(obj)
            for name in arrays & shared.keys():
                assert shared[name] == main[name], (obj, name)
PY

echo "[INFO] native distro build succeeded"
