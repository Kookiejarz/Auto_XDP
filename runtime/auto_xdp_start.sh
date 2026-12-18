#!/bin/bash
set -euo pipefail
# Python puts the working directory ahead of PYTHONPATH for -m, -c and scripts
# read from standard input. This code runs wherever the operator happens to be:
# the installer from its checkout, `axdp sync` from any directory. An auto_xdp/
# directory found there must never stand in for the installed package, so
# modules are started through this and every inline script drops that entry.
AUTO_XDP_PY_MODULE='import sys, runpy; sys.path[:] = [p for p in sys.path if p]; runpy.run_module(sys.argv.pop(1), run_name="__main__", alter_sys=True)'


CONFIG_FILE="${CONFIG_FILE:-/etc/auto_xdp/auto_xdp.env}"
RUN_STATE_DIR="${RUN_STATE_DIR:-/run/auto_xdp}"
AUTO_XDP_LAUNCHER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
RUNTIME_COMMON_SCRIPT="${RUNTIME_COMMON_SCRIPT:-${AUTO_XDP_LAUNCHER_DIR}/auto_xdp_runtime_common.sh}"

recover_interrupted_release_switch() {
    local install_root="${AUTO_XDP_INSTALL_ROOT:-/usr/local/lib/auto_xdp}"
    local current_link="${AUTO_XDP_CURRENT_LINK:-${install_root}/current}"
    local transaction_file="${INSTALL_TRANSACTION_FILE:-/etc/auto_xdp/install-transaction.json}"
    [[ -f "$transaction_file" ]] || return 0
    local phase previous fields script_dir
    local -a _recovery_fields=()
    fields=$(python3 - "$transaction_file" <<'PY'
import sys; sys.path[:] = [p for p in sys.path if p]
import json, sys
try:
    with open(sys.argv[1]) as handle:
        value = json.load(handle)
except Exception:
    raise SystemExit(0)
if value.get("status") != "active":
    raise SystemExit(0)
print(value.get("phase", ""))
print(value.get("previous", ""))
PY
) || return 0
    mapfile -t _recovery_fields <<<"$fields"
    phase="${_recovery_fields[0]:-}"
    previous="${_recovery_fields[1]:-}"
    [[ "$phase" == "switching" && -n "$previous" \
        && -d "${install_root}/${previous}" ]] || return 0

    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
    echo "[auto_xdp] interrupted install switch detected; restoring ${previous}" >&2
    PYTHONPATH="${script_dir}/python" python3 -c "$AUTO_XDP_PY_MODULE" auto_xdp.install_state link \
        --target "$previous" --link "$current_link" || return 1
    PYTHONPATH="${script_dir}/python" python3 -c "$AUTO_XDP_PY_MODULE" auto_xdp.install_state transition \
        --path "$transaction_file" --status recovered --phase rolled_back || return 1
    exec "${current_link}/auto_xdp_start.sh" "$@"
}

append_pythonpath_once() {
    local path="$1"

    [[ -n "$path" ]] || return 0
    case ":${PYTHONPATH:-}:" in
        *":${path}:"*)
            return 0
            ;;
    esac
    PYTHONPATH="${path}${PYTHONPATH:+:${PYTHONPATH}}"
}

discover_python_lib_dir() {
    local candidate
    local -a candidates=()

    if [[ -n "${PYTHON_LIB_DIR:-}" ]]; then
        candidates+=("${PYTHON_LIB_DIR}")
    fi
    candidates+=(
        "${AUTO_XDP_LAUNCHER_DIR}/python"
        "$(cd "${AUTO_XDP_LAUNCHER_DIR}/.." && pwd)"
    )

    for candidate in "${candidates[@]}"; do
        [[ -f "${candidate}/auto_xdp/__init__.py" ]] || continue
        printf '%s\n' "$candidate"
        return 0
    done

    if [[ -n "${PYTHON_LIB_DIR:-}" ]]; then
        printf '%s\n' "${PYTHON_LIB_DIR}"
    else
        printf '%s\n' "${AUTO_XDP_LAUNCHER_DIR}/python"
    fi
}

auto_xdp_shared_info() {
    echo "[auto_xdp] $*" >&2
}

auto_xdp_shared_warn() {
    echo "[auto_xdp] warning: $*" >&2
    # select_backend records what was reported while XDP failed to activate as
    # the reason for the fallback.
    [[ -z "${AUTO_XDP_ACTIVATION_NOTES+set}" ]] \
        || AUTO_XDP_ACTIVATION_NOTES+="${AUTO_XDP_ACTIVATION_NOTES:+; }$*"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    recover_interrupted_release_switch "$@"
    [[ -f "$CONFIG_FILE" ]] || {
        echo "[auto_xdp] missing config: $CONFIG_FILE" >&2
        exit 1
    }
    # shellcheck disable=SC1091
    source "$CONFIG_FILE"

    PYTHON_LIB_DIR="$(discover_python_lib_dir)"
    export PYTHON_LIB_DIR
    append_pythonpath_once "${PYTHON_LIB_DIR}"
    export PYTHONPATH="${PYTHONPATH:-}"

    [[ -f "$RUNTIME_COMMON_SCRIPT" ]] || {
        echo "[auto_xdp] missing runtime library: $RUNTIME_COMMON_SCRIPT" >&2
        exit 1
    }
    # shellcheck disable=SC1091
    source "$RUNTIME_COMMON_SCRIPT"

    IFS=' ' read -ra _IFACES <<< "${IFACES:-}"
    [[ ${#_IFACES[@]} -gt 0 ]] || {
        echo "[auto_xdp] no interfaces configured (IFACES missing from config)" >&2
        exit 1
    }
fi

resolve_preferred_backend() {
    _auto_xdp_resolve_preferred_backend "${TOML_CONFIG:-}" "${PREFERRED_BACKEND:-auto}"
}

resolve_policy_mode() {
    "$PYTHON3_BIN" -c '
import sys; sys.path[:] = [p for p in sys.path if p]
from auto_xdp.config import load_toml_config
import sys
print(str(load_toml_config(sys.argv[1]).get("policy", {}).get("mode", "audit")).lower())
' "${TOML_CONFIG:-/etc/auto_xdp/config.toml}"
}

# The installed auto_xdp.install_state. `axdp sync` runs the launcher in the
# operator's working directory, which -m and -c put ahead of PYTHONPATH: an
# auto_xdp/ found there (a source checkout of another version) must neither
# say which backend is committed nor be handed the record to write.
_auto_xdp_install_state() {
    local python_root="${PYTHON_LIB_DIR:-$(discover_python_lib_dir)}"
    PYTHONPATH="$python_root${PYTHONPATH:+:$PYTHONPATH}" \
        "${PYTHON3_BIN:-python3}" -c 'import sys
sys.path[:] = [p for p in sys.path if p]
from auto_xdp.install_state import main
raise SystemExit(main(sys.argv[1:]))' "$@"
}

# Prints xdp, nftables (the installer's choice: kept until it runs again) or
# nftables-revisable (anything else that left nftables active). Status 1:
# nothing is committed. Status 2: there is a record and it could not be
# evaluated, which is not the same as nothing being committed.
resolve_committed_backend() {
    local state_path="${RUNTIME_STATE:-/etc/auto_xdp/runtime-state.json}" value
    [[ -f "$state_path" ]] || return 1
    value=$(_auto_xdp_install_state commitment \
        --runtime-state "$state_path" --requested-backend auto) || return 2
    case "$value" in
        xdp|nftables|nftables-revisable) printf '%s\n' "$value" ;;
        none) return 1 ;;
        *) return 2 ;;
    esac
}

# `axdp sync` selects a backend beside the service's own launcher. Each acting
# on what the other has half done can leave the host on neither backend (one
# detaches the XDP program the other is activating, which then deletes the
# nftables table), so one launcher selects at a time. The lock belongs to the
# descriptor: run_sync_script closes it for the daemon, and a one-shot sync
# keeps it until that sync has ended.
_auto_xdp_lock_selection() {
    [[ -z "${AUTO_XDP_SELECTION_LOCKED:-}" ]] || return 0
    # Python is the one dependency every supported host has; flock(1) is not.
    # Bounded: a child that outlived a killed launcher can still hold the
    # descriptor, and a start must not wait for it without end.
    if exec 9>"${RUN_STATE_DIR}/select.lock" \
            && "${PYTHON3_BIN:-python3}" -c 'import sys
sys.path[:] = [p for p in sys.path if p]
import fcntl, time
deadline = time.monotonic() + float(sys.argv[2])
while True:
    try:
        fcntl.flock(int(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except OSError:
        if time.monotonic() >= deadline:
            raise SystemExit(1)
        time.sleep(0.1)' 9 "${AUTO_XDP_SELECTION_LOCK_WAIT:-60}" >/dev/null; then
        AUTO_XDP_SELECTION_LOCKED=1
    else
        exec 9>&-
        echo "[auto_xdp] warning: no lock on ${RUN_STATE_DIR}/select.lock; selecting the backend without it" >&2
    fi
}

# True while every interface runs the pinned program.
_auto_xdp_targets_run_pinned_xdp() {
    local iface
    for iface in "${_IFACES[@]}"; do
        _auto_xdp_verify_iface_program "$iface" "$BPF_PIN_DIR/prog" || return 1
    done
}

# One bounded line for `axdp backend`; the full diagnostics stay in the log.
_auto_xdp_activation_failure() {
    # Some steps (the ICMP module) fail without a warning of their own.
    local notes="${AUTO_XDP_ACTIVATION_NOTES:-${AUTO_XDP_LAST_ATTACH_ERRORS:-}}"
    # The text comes from ip, tc and bpftool and is printed to a terminal.
    # Byte-wise, and before the cut: a multi-byte character cut in half is
    # stored as bytes that `axdp backend` cannot print.
    local LC_ALL=C
    notes=${notes//[[:cntrl:]]/ }
    notes=${notes//[^[:print:]]/?}
    [[ -n "$notes" ]] || notes="no cause was reported; see the service log"
    (( ${#notes} <= 300 )) || notes="${notes:0:297}..."
    printf 'XDP activation failed: %s\n' "$notes"
}

# Runs a step that cannot fail the activation: what it warns about is not a
# reason for a fallback (the declaration hides the notes from the step).
_auto_xdp_optional_step() {
    local AUTO_XDP_ACTIVATION_NOTES
    "$@"
}

run_sync_script() {
    local mode="$1"
    shift || true
    # Verify TC on every managed link and serve module updates in this run directory.
    export IFACES RUN_STATE_DIR
    local backend
    backend=$(cat "${RUN_STATE_DIR}/backend" 2>/dev/null || resolve_preferred_backend)

    if [[ "$mode" == "watch" ]]; then
        # The daemon would hold the selection lock for as long as it runs.
        [[ -z "${AUTO_XDP_SELECTION_LOCKED:-}" ]] || exec 9>&-
        exec "$PYTHON3_BIN" "$SYNC_SCRIPT" --config "${TOML_CONFIG:-/etc/auto_xdp/config.toml}" --watch --backend "$backend" "$@"
    fi
    exec "$PYTHON3_BIN" "$SYNC_SCRIPT" --config "${TOML_CONFIG:-/etc/auto_xdp/config.toml}" --backend "$backend" "$@"
}

ensure_xdp_loaded() {
    AUTO_XDP_ATTACH_FATAL=0
    if declare -F _auto_xdp_resolve_bpftool >/dev/null 2>&1; then
        _auto_xdp_resolve_bpftool || {
            auto_xdp_shared_warn "no usable bpftool was found for the running kernel"
            return 1
        }
    else
        # Keep this helper usable when runtime_common is intentionally mocked
        # out by component tests.
        command -v bpftool &>/dev/null || return 1
    fi
    [[ -f "$XDP_OBJ_PATH" ]] || {
        auto_xdp_shared_warn "compiled XDP object not found at $XDP_OBJ_PATH"
        return 1
    }

    ensure_bpffs

    # A failed load is diagnosed by a second `bpftool -d` load, and that
    # bpftool is not killed with a launcher that dies meanwhile: it can still
    # pin a complete generation nothing uses. The healthy path below never
    # reaches the reload that would discard it.
    if [[ -e "${BPF_PIN_DIR}_verifier" ]]; then
        rm -rf "${BPF_PIN_DIR}_verifier" 2>/dev/null \
            || echo "[auto_xdp] warning: could not remove stale diagnostic BPF pins at ${BPF_PIN_DIR}_verifier" >&2
    fi

    ensure_linux_conntrack || {
        [[ ${AUTO_XDP_ATTACH_FATAL:-0} -eq 0 ]] || return 2
        _auto_xdp_any_target_has_xdp && return 2
        return 1
    }

    # A killed loader can leave a staged or rollback generation behind. Resume
    # it when possible. If the staged generation is no longer usable, verify
    # and restore the last committed generation before accepting the healthy
    # fast path below.
    if [[ -e "${BPF_PIN_DIR}_next" || -e "${BPF_PIN_DIR}_rollback" ]]; then
        if ! _auto_xdp_finish_interrupted_reload; then
            _auto_xdp_warn "Interrupted candidate could not be committed; restoring the last committed generation."
            _auto_xdp_restore_interrupted_reload || return 1
        fi
    fi

    # If the prog is already pinned and maps are intact, just re-attach any
    # interface that has lost its XDP program (e.g. after a link bounce).
    # Not when leaving an nftables fallback: those maps stopped following the
    # policy when XDP was detached, so that start loads a generation that is
    # pre-seeded with the current policy before it is attached.
    if [[ ${AUTO_XDP_STALE_GENERATION:-0} -eq 0 && -f "$BPF_PIN_DIR/prog" ]] && xdp_maps_ready; then
        local _iface _current_mode _any_missing=0 _xdp_mode="native"
        for _iface in "${_IFACES[@]}"; do
            _current_mode=$(_auto_xdp_iface_xdp_mode "$_iface")
            case "$_current_mode" in
                none|native|generic) ;;
                *)
                    echo "[auto_xdp] cannot confirm a single XDP mode on $_iface ($_current_mode); current protection retained" >&2
                    return 2
                    ;;
            esac
            if ! _auto_xdp_verify_iface_program "$_iface" "$BPF_PIN_DIR/prog"; then
                _any_missing=1
                if _auto_xdp_attach_candidate "$_iface" "$BPF_PIN_DIR/prog" \
                        && _auto_xdp_verify_iface_program "$_iface" "$BPF_PIN_DIR/prog"; then
                    echo "[auto_xdp] re-attached XDP (${AUTO_XDP_LAST_ATTACH_MODE}) on $_iface" >&2
                    [[ "$AUTO_XDP_LAST_ATTACH_MODE" == "generic" ]] && _xdp_mode="generic"
                else
                    auto_xdp_shared_warn "could not re-attach XDP to $_iface"
                    [[ ${AUTO_XDP_ATTACH_FATAL:-0} -eq 0 ]] || return 2
                    return 1
                fi
            elif [[ "$_current_mode" == "generic" ]]; then
                _xdp_mode="generic"
            fi
        done
        if [[ ! -f "$BPF_PIN_DIR/lifecycle/links/ls_tcp_state" ]]; then
            _auto_xdp_optional_step load_listener_observer || \
                _auto_xdp_optional_step load_sock_state_tracker || true
        fi
        # A SYN-cookie module that cannot be activated (strict requirement,
        # incompatible NAT) leaves its endpoints closed and is reported as
        # degraded. XDP stays attached; nftables is never substituted for it.
        AUTO_XDP_SYNCOOKIE_DEGRADE_OK=1 load_syncookie_program || return 2
        # Nothing is replaced here: a handler that cannot load leaves this
        # generation attached with Echo Replies dropped, reported as degraded.
        AUTO_XDP_ICMP_DEGRADE_OK=1 load_icmp_module || return 2
        load_tc_egress_dispatch || return 1
        _auto_xdp_optional_step load_port_handlers || true
        _auto_xdp_optional_step auto_tune_interface_parallelism || true
        [[ $_any_missing -eq 1 ]] && echo "[auto_xdp] re-attached XDP to missing interfaces" >&2
        echo "$_xdp_mode" > "${RUN_STATE_DIR}/xdp_mode"
        _auto_xdp_record_xdp_state "$BPF_PIN_DIR/prog" || {
            auto_xdp_shared_warn "could not persist verified per-interface XDP state"
            return 1
        }
        return 0
    fi

    if [[ ${AUTO_XDP_STALE_GENERATION:-0} -ne 0 && -f "$BPF_PIN_DIR/prog" ]]; then
        echo "[auto_xdp] replacing the XDP generation that the nftables fallback detached" >&2
    elif [[ -f "$BPF_PIN_DIR/prog" ]]; then
        echo "[auto_xdp] existing XDP maps incomplete; reloading runtime objects" >&2
    fi

    # Build a candidate map generation while the current XDP program remains
    # attached. The shared switch helper restores every interface if any
    # replace operation fails.
    if ! transactional_reload_xdp; then
        echo "[auto_xdp] transactional XDP reload failed; previous protection preserved or restored" >&2
        if [[ ${AUTO_XDP_ATTACH_FATAL:-0} -eq 1 ]]; then
            echo "[auto_xdp] fatal XDP attachment error; automatic backend fallback disabled" >&2
            return 2
        fi
        if _auto_xdp_any_target_has_xdp; then
            echo "[auto_xdp] refusing nftables fallback while XDP remains attached" >&2
            return 2
        fi
        return 1
    fi

    _auto_xdp_optional_step load_sock_state_tracker || true
    AUTO_XDP_SYNCOOKIE_DEGRADE_OK=1 load_syncookie_program || return 2
    load_tc_egress_dispatch || return 1
    _auto_xdp_optional_step auto_tune_interface_parallelism || true
    echo "$AUTO_XDP_SWITCH_MODE" > "${RUN_STATE_DIR}/xdp_mode"
    return 0
}

activate_nftables_backend() {
    command -v nft &>/dev/null || {
        echo "[auto_xdp] nft not found and nftables backend was selected" >&2
        return 1
    }

    local needs_cutover=0 iface mode index detached=0 rollback_ok=1 table_dump=""
    local nft_family="${NFT_FAMILY:-inet}" nft_table="${NFT_TABLE:-auto_xdp}"
    local -a old_modes=()
    _auto_xdp_any_target_has_xdp && needs_cutover=1
    # XDP attached while nftables is on record is the service's launcher
    # switching to XDP, or what a killed one left for the next start. Detached
    # by a one-shot sync, the host is bare once that launcher deletes the table.
    if [[ $needs_cutover -eq 1 && ${nft_keep_xdp:-0} -eq 1 ]]; then
        echo "[auto_xdp] XDP is attached while nftables is the recorded backend; a one-shot sync leaves both to the service" >&2
        return 0
    fi
    table_dump=$(nft list table "$nft_family" "$nft_table" 2>/dev/null || true)
    if [[ $needs_cutover -eq 0 && "$table_dump" == *"set tcp_ports"* \
            && "$table_dump" == *"chain input"* ]]; then
        echo "nftables" > "${RUN_STATE_DIR}/backend"
        _auto_xdp_record_nft_state
        return
    fi

    # Build and validate the full nftables policy while XDP still protects the
    # interfaces. nft commits the generated table atomically.
    if ! PYTHONPATH="${PYTHON_LIB_DIR}${PYTHONPATH:+:$PYTHONPATH}" \
            "$PYTHON3_BIN" "$SYNC_SCRIPT" \
            --config "$TOML_CONFIG" --backend nftables; then
        echo "[auto_xdp] nftables candidate sync failed; retaining current XDP backend" >&2
        return 1
    fi
    table_dump=$(nft list table "$nft_family" "$nft_table" 2>/dev/null || true)
    if [[ "$table_dump" != *"set tcp_ports"* \
            || "$table_dump" != *"chain input"* ]]; then
        echo "[auto_xdp] nftables candidate schema verification failed; retaining current XDP backend" >&2
        return 1
    fi

    if [[ $needs_cutover -eq 1 ]]; then
        for iface in "${_IFACES[@]}"; do
            old_modes+=("$(_auto_xdp_iface_xdp_mode "$iface")")
        done
        for iface in "${_IFACES[@]}"; do
            _auto_xdp_detach_mode "$iface" native
            _auto_xdp_detach_mode "$iface" generic
            if [[ "$(_auto_xdp_iface_xdp_mode "$iface")" != "none" ]]; then
                echo "[auto_xdp] failed to remove XDP from $iface after nftables verification" >&2
                for ((index = 0; index < detached; index++)); do
                    _auto_xdp_attach_mode "${_IFACES[$index]}" "$BPF_PIN_DIR/prog" \
                        "${old_modes[$index]}" >/dev/null 2>&1 \
                        && _auto_xdp_verify_iface_program "${_IFACES[$index]}" "$BPF_PIN_DIR/prog" \
                        || rollback_ok=0
                done
                [[ $rollback_ok -eq 1 ]] \
                    || echo "[auto_xdp] warning: XDP rollback was incomplete; retaining all pin generations" >&2
                return 1
            fi
            detached=$((detached + 1))
        done
    fi

    cleanup_tc_egress_dispatch

    echo "nftables" > "${RUN_STATE_DIR}/backend"
    _auto_xdp_record_nft_state
}

_auto_xdp_record_nft_state() {
    local generation
    generation=$(_auto_xdp_runtime_generation)
    _auto_xdp_install_state record \
        --machine-state "${MACHINE_STATE:-/etc/auto_xdp/machine-state.json}" \
        --runtime-state "${RUNTIME_STATE:-/etc/auto_xdp/runtime-state.json}" \
        --requested-backend "${preferred_backend:-nftables}" \
        --active-backend nftables \
        --generation "$generation" \
        ${nft_fallback_args[@]+"${nft_fallback_args[@]}"} >/dev/null
}

select_backend() {
    mkdir -p "$RUN_STATE_DIR"
    _auto_xdp_lock_selection
    local preferred_backend committed_backend="" xdp_status=1 nft_keep_xdp=0
    # While this file exists an automatic nftables fallback is kept. It is
    # written when XDP fails to activate and is gone after a boot (/run is a
    # tmpfs), after `axdp disable`, and when axdp itself starts or restarts
    # the service. A restart by the service manager finds it, so a crashing
    # service does not load XDP again every few seconds. It holds the reason.
    local fallback_hold="${RUN_STATE_DIR}/xdp_fallback" revising=0 reason=""
    local unfinished="XDP activation is in progress or was interrupted"
    local AUTO_XDP_ACTIVATION_NOTES="" AUTO_XDP_STALE_GENERATION=0
    local -a nft_fallback_args=()
    preferred_backend=$(resolve_preferred_backend)
    if [[ "$preferred_backend" == "auto" ]]; then
        committed_backend=$(resolve_committed_backend) || {
            # Read as "nothing committed", a record that cannot be evaluated
            # would turn a kept nftables choice into an XDP attempt.
            [[ $? -eq 1 ]] || {
                echo "[auto_xdp] the recorded backend in ${RUNTIME_STATE:-/etc/auto_xdp/runtime-state.json} could not be evaluated; no backend is selected without it" >&2
                return 1
            }
        }
        if [[ "$committed_backend" == "nftables" ]]; then
            nft_fallback_args=(--keep-fallback)
            rm -f "$fallback_hold" || true
            echo "[auto_xdp] nftables was selected by the installer; XDP is not attempted until the installer runs again" >&2
        elif [[ "$committed_backend" == "nftables-revisable" ]]; then
            if [[ -e "$fallback_hold" ]]; then
                committed_backend="nftables"
                reason=$(cat "$fallback_hold" 2>/dev/null || true)
                echo "[auto_xdp] keeping the nftables fallback${reason:+ ($reason)}; 'axdp restart' or a reboot tries XDP again" >&2
            elif [[ "${1:-}" == "--keep-fallback" ]]; then
                # A one-shot sync must not switch the backend under a running daemon.
                committed_backend="nftables"
                nft_fallback_args=(--keep-fallback)
            # Claimed before loading: a launcher killed during the attempt
            # must not make the next automatic restart repeat it.
            elif ! printf '%s\n' "$unfinished" > "$fallback_hold"; then
                # Unclaimed, the attempt would be repeated by every automatic
                # restart, so it is not made. nftables is loaded as before.
                committed_backend="nftables"
                reason="XDP was not attempted: ${fallback_hold} could not be written"
                echo "[auto_xdp] ${reason}; keeping nftables" >&2
            else
                revising=1
                AUTO_XDP_STALE_GENERATION=1
                # nftables first, as on every earlier start of this host: after
                # a boot or `axdp disable` no table is loaded, and the attempt
                # must not add its own duration to the time without a filter.
                nft_fallback_args=("--fallback-reason=$unfinished" --fallback-origin runtime)
                activate_nftables_backend \
                    || echo "[auto_xdp] nftables could not be loaded before the XDP attempt" >&2
                nft_fallback_args=()
            fi
        fi
        [[ "$committed_backend" != "nftables" || "${1:-}" != "--keep-fallback" ]] || nft_keep_xdp=1
    else
        # Only an automatic choice is held; an explicit one starts afresh.
        rm -f "$fallback_hold" || true
    fi

    if [[ "$preferred_backend" != "nftables" && "$committed_backend" != "nftables" ]]; then
        AUTO_XDP_ACTIVATION_NOTES=""
        if ensure_xdp_loaded; then
            xdp_status=0
        else
            xdp_status=$?
        fi
        # The table that covered this attempt is deleted below. If something
        # has detached XDP since it was verified, that table is all there is.
        if [[ $xdp_status -eq 0 && $revising -eq 1 ]] && ! _auto_xdp_targets_run_pinned_xdp; then
            auto_xdp_shared_warn "XDP was detached from an interface while it was being activated"
            # As after a cutover: no part of the attempt stays beside nftables.
            _auto_xdp_optional_step cleanup_tc_egress_dispatch || true
            xdp_status=1
        fi
        if [[ $xdp_status -eq 0 ]]; then
            rm -f "$fallback_hold"
            echo "xdp" > "${RUN_STATE_DIR}/backend"
            if command -v nft &>/dev/null \
                    && nft list table "${NFT_FAMILY:-inet}" "${NFT_TABLE:-auto_xdp}" \
                        &>/dev/null 2>&1; then
                if nft delete table "${NFT_FAMILY:-inet}" "${NFT_TABLE:-auto_xdp}" \
                        2>/dev/null; then
                    echo "[auto_xdp] nftables ${NFT_FAMILY:-inet} ${NFT_TABLE:-auto_xdp} table removed (replaced by XDP)"
                fi
            fi
            return 0
        fi
        # A host already on the nftables fallback returns to it whatever
        # stopped XDP: that is the protection it had before this attempt, and
        # activate_nftables_backend removes a partial attachment.
        if [[ ( $xdp_status -eq 2 && $revising -eq 0 ) || "$preferred_backend" == "xdp" ]]; then
            echo "[auto_xdp] XDP activation blocked; automatic backend fallback disabled" >&2
            return 1
        fi
        reason=$(_auto_xdp_activation_failure)
        # nftables is loaded whether or not the fallback can be held.
        printf '%s\n' "$reason" > "$fallback_hold" \
            || echo "[auto_xdp] warning: ${fallback_hold} could not be written; the next start attempts XDP again" >&2
        echo "[auto_xdp] ${reason}; using nftables. 'axdp restart' or a reboot tries XDP again" >&2
    fi

    if [[ "$preferred_backend" == "auto" && ${#nft_fallback_args[@]} -eq 0 ]]; then
        if [[ -n "$reason" ]]; then
            nft_fallback_args=("--fallback-reason=$reason" --fallback-origin runtime)
        else
            # A marker without text (an interrupted write, a full tmpfs) still
            # holds the fallback; the cause is the one already on record.
            nft_fallback_args=(--keep-fallback)
        fi
    fi
    activate_nftables_backend
}

# `axdp enable` reports a backend only after this marker appears: the service
# manager returns long before select_backend has finished. The PID names this
# launch and stays valid because the daemon is exec'd in place.
start_enforcing() {
    rm -f "${RUN_STATE_DIR}/backend_settled"
    select_backend
    if [[ "$(cat "${RUN_STATE_DIR}/backend" 2>/dev/null)" == nftables ]]; then
        load_listener_observer nftables || auto_xdp_shared_warn "Using socket diagnostics for nftables"
    fi
    echo "$$" > "${RUN_STATE_DIR}/backend_settled"
    run_sync_script watch
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    if [[ "${1:-}" == "--sync-once" ]]; then
        shift
        if [[ "$(resolve_policy_mode)" != "enforce" ]]; then
            run_sync_script once "$@"
        fi
        select_backend --keep-fallback
        run_sync_script once "$@"
    fi

    if [[ "$(resolve_policy_mode)" != "enforce" ]]; then
        rm -f "${RUN_STATE_DIR}/backend" "${RUN_STATE_DIR}/xdp_mode" \
            "${RUN_STATE_DIR}/backend_settled"
        run_sync_script watch
    fi

    start_enforcing
fi
