#!/bin/bash

# Versioned runtime releases and installer transaction management.
# The active runtime is selected only by INSTALL_ROOT/current. The sole public
# facade is /usr/local/bin/axdp; daemons execute directly from current.

_release_python() {
    # Recovery of an interrupted install runs before the source tree is
    # staged; the checkout the installer was started from serves until then,
    # wherever the caller's working directory is.
    local python_root="${SOURCE_ROOT:-${BOOTSTRAP_LOCAL_ROOT:-.}}"
    as_root env "PYTHONPATH=${python_root}${PYTHONPATH:+:$PYTHONPATH}" \
        "${PYTHON3_BIN:-python3}" -m auto_xdp.install_state "$@"
}

_set_payload_context() {
    INSTALL_DIR="$1"
    PYTHON_LIB_DIR="${INSTALL_DIR}/python"
    AUTO_XDP_PACKAGE_DIR="${PYTHON_LIB_DIR}/auto_xdp"
}

_restore_stable_payload_context() {
    INSTALL_DIR="$CURRENT_LINK"
    PYTHON_LIB_DIR="${INSTALL_DIR}/python"
    AUTO_XDP_PACKAGE_DIR="${PYTHON_LIB_DIR}/auto_xdp"
}

_transition_update() {
    local -a args=(transition --path "$INSTALL_TRANSACTION_FILE")
    [[ -z "${INSTALL_TRANSACTION_ID:-}" ]] || args+=(--transaction-id "$INSTALL_TRANSACTION_ID")
    while [[ $# -gt 0 ]]; do
        args+=("$1" "$2")
        shift 2
    done
    _release_python "${args[@]}" >/dev/null
}

_atomic_runtime_link() {
    _release_python link --target "$1" --link "$2"
}

acquire_install_lock() {
    local lock_parent owner_pid=""
    lock_parent=$(dirname "$INSTALL_LOCK_DIR")
    as_root mkdir -p "$lock_parent"
    if ! as_root mkdir "$INSTALL_LOCK_DIR" 2>/dev/null; then
        owner_pid=$(as_root sed -n '1p' "${INSTALL_LOCK_DIR}/pid" 2>/dev/null || true)
        if [[ "$owner_pid" =~ ^[0-9]+$ ]] && as_root kill -0 "$owner_pid" 2>/dev/null; then
            return 1
        fi
        as_root rm -rf "$INSTALL_LOCK_DIR"
        as_root mkdir "$INSTALL_LOCK_DIR" || return 1
    fi
    printf '%s\n' "$$" | as_root tee "${INSTALL_LOCK_DIR}/pid" >/dev/null
    INSTALL_LOCK_HELD=1
}

acquire_install_lock_step() {
    step_begin "Acquiring installer transaction lock"
    if acquire_install_lock; then
        step_ok
    else
        die "Another Auto XDP installation is active (${INSTALL_LOCK_DIR})."
    fi
}

release_install_lock() {
    [[ ${INSTALL_LOCK_HELD:-0} -eq 1 ]] || return 0
    as_root rm -f "${INSTALL_LOCK_DIR}/pid" 2>/dev/null || true
    as_root rmdir "$INSTALL_LOCK_DIR" 2>/dev/null || true
    INSTALL_LOCK_HELD=0
}

# Remove a release that never went into service or was rolled back from; 0
# when it is gone. auto_xdp.install_state refuses a release that a link still
# leads to, so the rollback target is never at risk here.
_discard_abandoned_release() {
    local report
    if ! report=$(_release_python discard --install-root "$INSTALL_ROOT" --release "$1"); then
        warn "The release of the unfinished installation could not be removed; remove ${RELEASES_DIR}/${1} when convenient."
        return 1
    fi
    [[ "$report" == "discarded=$1" ]]
}

# The release that recovery removed before this installation started, for the
# result summary: the plan listed it among the releases that go.
RELEASE_DISCARDED=""

recover_interrupted_install() {
    priv_test -f "$INSTALL_TRANSACTION_FILE" || return 0
    local report line status="" phase="" candidate="" restore="" discard=""
    # Asked as root: the transaction file is 0600 root:root, and read as the
    # invoking user it would look empty and an interrupted switch would never
    # be recovered. What to do about it is decided where the plan was made
    # from (pending_recovery), so that both say the same.
    report=$(_release_python recovery --install-root "$INSTALL_ROOT" \
            --transaction "$INSTALL_TRANSACTION_FILE") \
        || die "Could not read ${INSTALL_TRANSACTION_FILE}; the installation was not changed."
    while IFS= read -r line; do
        case "$line" in
            status=*) status=${line#status=} ;;
            phase=*) phase=${line#phase=} ;;
            candidate=*) candidate=${line#candidate=} ;;
            restore=*) restore=${line#restore=} ;;
            discard=*) discard=${line#discard=} ;;
        esac
    done <<< "$report"

    if [[ "$status" == "active" ]]; then
        if [[ -n "$restore" ]]; then
            warn "Recovering an interrupted release switch; restoring ${restore}."
            _atomic_runtime_link "$restore" "$CURRENT_LINK"
            _transition_update --status recovered --phase rolled_back
        elif [[ -n "$discard" ]]; then
            # Nothing leads to the candidate (a first installation that was
            # killed before its switch): there is nothing to adopt, and the
            # release is removed below.
            warn "An installation was interrupted before its release went into service: ${discard}."
            _transition_update --status recovered --phase rolled_back
        else
            # Once config preparation finished, current is a coherent
            # complete release. Runtime startup can safely repair backend state.
            warn "Adopting coherent release after interrupted ${phase:-unknown} phase: ${candidate:-current}."
            _transition_update --status recovered --phase adopted
        fi
    fi
    # The candidate of an installation that did not commit, when nothing runs
    # from it: it never worked here and must not be kept as if it had.
    if [[ -n "$discard" ]] && _discard_abandoned_release "$discard"; then
        RELEASE_DISCARDED="$discard"
        info "Removed ${discard}, the release of an installation that did not complete."
    fi
}

recover_interrupted_install_step() {
    step_begin "Recovering interrupted installation state"
    recover_interrupted_install
    step_ok
}

_write_release_metadata() {
    local release_dir="$1" release_name="$2"
    local metadata
    metadata=$(mktemp)
    _SETUP_TMPFILES+=("$metadata")
    "${PYTHON3_BIN:-python3}" - "$metadata" "$release_name" \
        "${SOURCE_REVISION:-local}" "${AUTO_XDP_SOURCE_REF:-local}" \
        "${SOURCE_CHECKOUT_NOTE:-}" <<'PY'
import json, sys
from datetime import datetime, timezone
path, name, revision, source_ref, revision_note = sys.argv[1:]
metadata = {
    "schema": 1,
    "release": name,
    "revision": revision,
    "source_ref": source_ref,
    "created_at": datetime.now(timezone.utc).isoformat(),
}
if revision_note:
    # The revision alone would claim files that are not the ones installed.
    metadata["revision_note"] = revision_note
with open(path, "w") as handle:
    json.dump(metadata, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
    place_file "$metadata" "${release_dir}/release.json"
}

validate_runtime_release() {
    local release_dir="$1" required
    local shell_scripts=(auto_xdp_start.sh auto_xdp_runtime_common.sh axdp)
    local required_paths=(
        python/auto_xdp/__init__.py python/auto_xdp/install_state.py python/auto_xdp/xdp_link.py
        python/auto_xdp/default_config.toml
        bpf/include/common.h bpf/include/counters.h bpf/include/telemetry.h bpf/include/icmp_ct_tuple.h
        handlers/minecraft_handler.o handlers/icmp_handler.o handlers/axdp_icmp.c handlers/Kbuild handlers/Makefile.kmod
        tc_egress_dispatch.o xdp_required_maps.txt xdp_map_abi.txt
        auto_xdp_bpf_helpers.py xdp_port_sync.py pkt_relay.py release.json
        "${shell_scripts[@]}"
    )
    for required in "${required_paths[@]}"; do
        priv_test -e "${release_dir}/${required}" || {
            warn "Release validation failed: ${required} missing."
            return 1
        }
    done
    # Bash parses one script per invocation. A strict umask can leave
    # some or all staged files readable only by root.
    local script
    for script in "${shell_scripts[@]}"; do
        if [[ -r "${release_dir}/$script" ]]; then
            bash -n "${release_dir}/$script" || return 1
        else
            as_root bash -n "${release_dir}/$script" || return 1
        fi
    done
    PYTHON_LIB_DIR="${release_dir}/python" validate_installed_python_support_package
}

stage_runtime_release() {
    local stamp revision_tag final_dir rc=0
    stamp=$(date -u +%Y%m%d-%H%M%S)
    revision_tag="${SOURCE_VERSION:-${SOURCE_REVISION:-local}}"
    revision_tag=$(printf '%s' "$revision_tag" | tr -c 'A-Za-z0-9._-' '-')
    RELEASE_NAME="${revision_tag:-local}-${stamp}-${BASHPID:-$$}"
    RELEASE_CANDIDATE_DIR="${RELEASES_DIR}/.staging-${RELEASE_NAME}"
    final_dir="${RELEASES_DIR}/${RELEASE_NAME}"
    priv_mkdir "$RELEASES_DIR"
    as_root mkdir "$RELEASE_CANDIDATE_DIR" || return 1

    _set_payload_context "$RELEASE_CANDIDATE_DIR"
    build_release_payload || rc=1
    [[ $rc -ne 0 ]] || restore_compiled_slot_handlers || rc=1
    [[ $rc -ne 0 ]] || _write_release_metadata "$RELEASE_CANDIDATE_DIR" "$RELEASE_NAME" || rc=1
    [[ $rc -ne 0 ]] || validate_runtime_release "$RELEASE_CANDIDATE_DIR" || rc=1
    _restore_stable_payload_context
    if [[ $rc -ne 0 ]]; then
        as_root rm -rf "$RELEASE_CANDIDATE_DIR"
        RELEASE_CANDIDATE_DIR=""
        return 1
    fi
    as_root chmod -R go-w "$RELEASE_CANDIDATE_DIR"
    as_root mv "$RELEASE_CANDIDATE_DIR" "$final_dir" || return 1
    RELEASE_CANDIDATE_DIR="$final_dir"
}

stage_runtime_release_step() {
    step_begin "Building and validating immutable runtime release"
    if stage_runtime_release; then
        step_ok "$RELEASE_NAME"
    else
        die "Runtime release validation failed. The active installation was not changed."
    fi
}

_resolve_previous_release() {
    local current_target
    PREVIOUS_RELEASE=""
    # Missing the previous release here would turn a later rollback into
    # "nothing to restore", so look with root's eyes when the tree is hidden.
    if priv_test -L "$CURRENT_LINK"; then
        current_target=$(readlink "$CURRENT_LINK" 2>/dev/null \
            || as_root readlink "$CURRENT_LINK") || return 0
        case "$current_target" in
            releases/*)
                priv_test -d "${INSTALL_ROOT}/${current_target}" && {
                    PREVIOUS_RELEASE="$current_target"
                    return
                }
                ;;
            "${RELEASES_DIR}"/*)
                priv_test -d "$current_target" && {
                    PREVIOUS_RELEASE="releases/${current_target##*/}"
                    return
                }
                ;;
        esac
    fi
}

begin_install_transaction() {
    _resolve_previous_release
    PREVIOUS_ENV_CONFIG=""
    if [[ -n "$PREVIOUS_RELEASE" ]] && priv_test -f "$CONFIG_FILE"; then
        priv_private_copy "$CONFIG_FILE" PREVIOUS_ENV_CONFIG || return 1
    fi
    INSTALL_TRANSACTION_ID="${RELEASE_NAME}"
    INSTALL_TRANSACTION_ACTIVE=1
    INSTALL_TRANSACTION_COMMITTED=0
    _transition_update \
        --status active --phase switching \
        --previous "$PREVIOUS_RELEASE" \
        --candidate "releases/${RELEASE_NAME}" \
        --release "$RELEASE_NAME"
}

begin_install_transaction_step() {
    step_begin "Opening reversible install transaction"
    begin_install_transaction
    step_ok "previous=${PREVIOUS_RELEASE:-none}"
}

_remove_obsolete_install_layout() {
    local path bin_dir
    # Retired Minecraft-specific artifacts appear only in this removal list.
    local -a obsolete_root=(
        python handlers xdp_required_maps.txt xdp_map_abi.txt xdp_firewall.o xdp_syncookie.o
        tc_syncookie_handoff.o minecraft_egress.o tc_egress_dispatch.o
        listener_watch.o sock_state_track.o auto_xdp_runtime_common.sh auto_xdp_bpf_helpers.py
        xdp_port_sync.py pkt_relay.py axdp auto_xdp_start.sh release.json
    )
    for path in "${obsolete_root[@]}"; do
        as_root rm -rf "${INSTALL_ROOT}/${path}"
    done
    bin_dir=$(dirname "$AXDP_CMD")
    as_root rm -f \
        "${bin_dir}/xdp_port_sync.py" \
        "${bin_dir}/pkt_relay.py" \
        "${bin_dir}/auto_xdp_start.sh"
}

_install_axdp_entrypoint() {
    _atomic_runtime_link "${CURRENT_LINK}/axdp" "$AXDP_CMD"
}

activate_candidate_release() {
    _atomic_runtime_link "releases/${RELEASE_NAME}" "$CURRENT_LINK" || return 1
    _remove_obsolete_install_layout || return 1
    _install_axdp_entrypoint || return 1
    install_toml_config || return 1
    install_machine_state || return 1
    write_config || return 1
    _transition_update --phase backend
}

activate_candidate_release_step() {
    step_begin "Atomically activating runtime release"
    if activate_candidate_release; then
        step_ok "$RELEASE_NAME"
    else
        die "Could not activate release ${RELEASE_NAME}; rollback will restore the previous generation."
    fi
}

_restart_previous_service() {
    case "$INIT_SYSTEM" in
        systemd)
            as_root systemctl daemon-reload 2>/dev/null || true
            as_root systemctl restart "$SERVICE_NAME" 2>/dev/null || true
            as_root systemctl start "$RELAY_SERVICE_NAME" 2>/dev/null || true
            ;;
        openrc)
            as_root rc-service "$SERVICE_NAME" restart 2>/dev/null || true
            as_root rc-service "$RELAY_SERVICE_NAME" restart 2>/dev/null || true
            ;;
    esac
}

rollback_install_transaction() {
    [[ ${INSTALL_TRANSACTION_ACTIVE:-0} -eq 1 ]] || return 0
    if [[ -n "${PREVIOUS_RELEASE:-}" ]] && priv_test -d "${INSTALL_ROOT}/${PREVIOUS_RELEASE}"; then
        warn "Installation failed; atomically restoring ${PREVIOUS_RELEASE}."
        _atomic_runtime_link "$PREVIOUS_RELEASE" "$CURRENT_LINK" || return 1
        if [[ -n "${PREVIOUS_ENV_CONFIG:-}" && -f "$PREVIOUS_ENV_CONFIG" ]]; then
            place_file "$PREVIOUS_ENV_CONFIG" "$CONFIG_FILE" || return 1
        fi
        _transition_update --status rolled_back --phase rolled_back || true
        _restart_previous_service
    elif [[ "$(readlink "$CURRENT_LINK" 2>/dev/null || as_root readlink "$CURRENT_LINK" 2>/dev/null)" \
            != "releases/${RELEASE_NAME}" ]]; then
        # The run ended between opening its transaction and the switch:
        # nothing was in service before, and the candidate never was. It is
        # removed with every other release that did not commit.
        warn "Fresh installation failed before release ${RELEASE_NAME} went into service."
        _transition_update --status failed --phase not_activated || true
    else
        # A fresh candidate is the only coherent runtime. Retain it for
        # diagnostics/protection instead of detaching a successfully loaded
        # firewall and leaving broken entry points behind.
        warn "Fresh installation failed after activation; retaining coherent release ${RELEASE_NAME} for recovery."
        _transition_update --status failed --phase retained_fresh || true
    fi
    INSTALL_TRANSACTION_ACTIVE=0
}

# For a run that ends without committing: the release it staged goes, unless
# it is in service (a first installation that failed after activation keeps
# its only coherent runtime). Left in place it would be the newest release at
# the next pruning and push out one that did work. A run killed before it
# gets here leaves this to the next run's recovery, which reads the outcome
# from the transaction file.
discard_uncommitted_release() {
    [[ ${INSTALL_TRANSACTION_COMMITTED:-0} -eq 0 && -n "${RELEASE_NAME:-}" \
        && "${RELEASE_CANDIDATE_DIR:-}" == "${RELEASES_DIR}/${RELEASE_NAME}" ]] || return 0
    if _discard_abandoned_release "$RELEASE_NAME"; then
        info "Removed ${RELEASE_NAME}, the release this run had staged."
    fi
}

commit_install_transaction() {
    _transition_update --status committed --phase committed
    INSTALL_TRANSACTION_COMMITTED=1
    INSTALL_TRANSACTION_ACTIVE=0
}

commit_install_transaction_step() {
    step_begin "Committing install transaction"
    commit_install_transaction
    step_ok "$RELEASE_NAME"
}

# Every install adds a release directory. Three stay: the active one, the one
# it replaced (the rollback target recorded in the transaction file) and the
# newest other. auto_xdp.install_state decides which, and never removes what
# current, a pending link or the transaction file refers to. The release of
# an installation that did not commit is not one of the three: it is removed
# when that installation rolls back, or before the next one starts.
RELEASE_KEEP=3

_read_release_report() {
    local line
    RELEASES_KEPT=()
    RELEASES_REMOVED=()
    RELEASES_NOT_REMOVED=()
    RELEASES_TO_DISCARD=()
    while IFS= read -r line; do
        case "$line" in
            kept=*) RELEASES_KEPT+=("${line#kept=}") ;;
            removed=*) RELEASES_REMOVED+=("${line#removed=}") ;;
            failed=*) RELEASES_NOT_REMOVED+=("${line#failed=}") ;;
            discarded=*) RELEASES_TO_DISCARD+=("${line#discarded=}") ;;
        esac
    done <<< "$1"
}

prune_old_releases() {
    local report status=0
    report=$(_release_python prune --install-root "$INSTALL_ROOT" \
        --transaction "$INSTALL_TRANSACTION_FILE" --keep "$RELEASE_KEEP") || status=$?
    _read_release_report "$report"
    return "$status"
}

# Runs after the commit: the new release is in service whatever happens here.
prune_old_releases_step() {
    step_begin "Removing superseded releases"
    if prune_old_releases; then
        step_ok "kept ${#RELEASES_KEPT[@]}, removed ${#RELEASES_REMOVED[@]}"
    else
        step_warn "superseded releases could not be removed completely; the installation is complete, remove them from ${RELEASES_DIR} when convenient"
    fi
}

# The same decision for an install that is about to start: the new release
# takes one of the places and the active one becomes the rollback target.
# Made as the invoking user for the plan. The transaction file says whether a
# recovery comes first and moves the rollback target; an ordinary user cannot
# read it as a rule, and then the plan is made from the directories alone.
_preview_release_retention() (
    export PYTHONDONTWRITEBYTECODE=1
    CDPATH= cd -- "${SOURCE_ROOT:-$BOOTSTRAP_LOCAL_ROOT}" || return 1
    transaction=()
    [[ ! -r "$INSTALL_TRANSACTION_FILE" ]] || transaction=(--transaction "$INSTALL_TRANSACTION_FILE")
    "${PYTHON3_BIN:-python3}" -m auto_xdp.install_state prune \
        --install-root "$INSTALL_ROOT" --keep "$RELEASE_KEEP" --plan \
        ${transaction[@]+"${transaction[@]}"}
)

# And once more with privileges, after the recovery has run: what the plan
# could not read is known now. Empty where there are no releases to speak of.
RESOLVED_RELEASES=""
resolve_release_retention() {
    local -a transaction=()
    RESOLVED_RELEASES=""
    priv_test -L "$CURRENT_LINK" || return 0
    ! priv_test -f "$INSTALL_TRANSACTION_FILE" || transaction=(--transaction "$INSTALL_TRANSACTION_FILE")
    RESOLVED_RELEASES=$(_release_python prune --install-root "$INSTALL_ROOT" --keep "$RELEASE_KEEP" \
        --plan ${transaction[@]+"${transaction[@]}"} 2>/dev/null) || RESOLVED_RELEASES=""
}

# What a retention report says stays and goes. A release that recovery
# discards is in the plan and gone by the time the settings are resolved.
_release_retention_decision() {
    sed -n -e '/^kept=/p' -e '/^removed=/p' <<< "$1"
}

# Print the retention report $1 as plan lines, or with "settings" as $2 as
# lines of the resolved settings.
print_release_retention_plan() {
    local report="$1" style="${2:-}" name kept
    # The report describes a plan; the result summary must not show it.
    local -a RELEASES_KEPT=() RELEASES_REMOVED=() RELEASES_NOT_REMOVED=() RELEASES_TO_DISCARD=()
    local -a lines=()
    if [[ -z "$report" ]]; then
        lines=("Old releases" "Keep the rollback target and the newest other; remove the rest after activation")
    else
        _read_release_report "$report"
        [[ ${#RELEASES_KEPT[@]} -gt 0 ]] || return 0
        kept="this install, ${RELEASES_KEPT[0]} (rollback target)"
        for name in "${RELEASES_KEPT[@]:1}"; do
            kept+=", ${name}"
        done
        lines=("Kept releases" "$kept")
        if [[ $(( ${#RELEASES_REMOVED[@]} + ${#RELEASES_TO_DISCARD[@]} )) -eq 0 ]]; then
            lines+=("Removed releases" "none")
        fi
        # The release of an installation that did not complete goes before
        # this one starts, the superseded ones once the new release is active.
        for name in ${RELEASES_TO_DISCARD[@]+"${RELEASES_TO_DISCARD[@]}"}; do
            lines+=("Removed first" "${name} (left by an installation that did not complete)")
        done
        if [[ ${#RELEASES_REMOVED[@]} -gt 0 ]]; then
            lines+=("Removed releases" "${#RELEASES_REMOVED[@]} after activation:")
            for name in "${RELEASES_REMOVED[@]}"; do
                lines+=("" "  $name")
            done
        fi
    fi
    set -- "${lines[@]}"
    while [[ $# -gt 0 ]]; do
        if [[ "$style" != settings ]]; then
            printf '  %-18s %s\n' "$1" "$2"
        elif [[ -n "$1" ]]; then
            # The settings block has room for 15 characters.
            name=${1,,}
            printf '  %-15s: %s\n' "${name/removed releases/pruned releases}" "$2"
        else
            printf '  %-15s  %s\n' "" "$2"
        fi
        shift 2
    done
}
