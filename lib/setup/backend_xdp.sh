# lib/setup/backend_xdp.sh — XDP attach/detach backend helpers
# Sourced by setup_xdp.sh after build.sh and runtime_common.

# Fill XDP_PREVIOUS_IFACES with every interface that carries an XDP program.
# ALL system interfaces are scanned, not just IFACES: a previous install may
# have attached XDP to different ones. Status 1 leaves in XDP_UNREADABLE_IFACE
# the interface whose state could not be read.
_scan_attached_xdp() {
    local iface mode
    XDP_PREVIOUS_IFACES=()
    XDP_UNREADABLE_IFACE=""
    for iface in $(ls /sys/class/net/ 2>/dev/null); do
        mode=$(_auto_xdp_iface_xdp_mode "$iface")
        if [[ "$mode" == "unknown" ]]; then
            XDP_UNREADABLE_IFACE="$iface"
            return 1
        fi
        [[ "$mode" == "none" ]] || XDP_PREVIOUS_IFACES+=("$iface")
    done
}

# The interfaces whose XDP program this run would unload although no Auto XDP
# installation put it there, on one line. Nothing when there are none, and
# status 1 when the host cannot be asked (no iproute2 yet).
foreign_xdp_interfaces() (
    _scan_attached_xdp 2>/dev/null || exit 1
    printf '%s\n' "${XDP_PREVIOUS_IFACES[*]:-}"
)

# The words of $1 that are not among the words of $2.
_words_not_in() {
    local word
    local -a missing=()
    for word in $1; do
        [[ " $2 " == *" $word "* ]] || missing+=("$word")
    done
    printf '%s\n' "${missing[*]:-}"
}

cleanup_existing_xdp() {
    # Discovery and confirmation happen before staging, but the programs
    # remain attached until the candidate XDP program has committed
    # successfully.
    if ! _scan_attached_xdp; then
        warn "Could not determine XDP attachment state on ${XDP_UNREADABLE_IFACE}; refusing replacement."
        XDP_FALLBACK_BLOCKED=1
        return 1
    fi
    [[ ${#XDP_PREVIOUS_IFACES[@]} -gt 0 ]] || return 0

    local iface_list="${XDP_PREVIOUS_IFACES[*]}" unapproved confirm_rc=0
    info "Existing XDP program detected on: $iface_list"
    # A reinstall replaces the requested targets. Other attachments must
    # match the previous generation before they can be retired below.
    [[ ${EXISTING_INSTALL:-0} -eq 0 ]] || return 0
    # Somebody else's program on a fresh install. The plan or the resolved
    # settings named the interfaces it was found on, and those were approved.
    unapproved=$(_words_not_in "$iface_list" "${XDP_UNLOAD_APPROVED:-}")
    [[ -n "$unapproved" ]] || return 0
    if [[ ${ASSUME_YES:-0} -eq 1 && $FORCE -eq 0 ]]; then
        die "An XDP program is attached to ${unapproved} that the approved plan did not list. --yes approves only what the plan states; run the installer again to have it listed, or use --force to replace it."
    fi
    confirm_yes_no "Unload the existing XDP program from ${unapproved} and continue? [y/N] " "abort" \
        || confirm_rc=$?
    case "$confirm_rc" in
        0) ;;
        2) die "Cannot confirm unloading because no interactive TTY is available. Re-run with --force." ;;
        *) die "Aborted before unloading the existing XDP program." ;;
    esac
}

# Both targets and retired interfaces can still be running any of the
# retained generations after an interrupted switch.
_installed_program_ids() {
    local dir name id
    local -a ids=()
    for dir in "$BPF_PIN_DIR" "${BPF_PIN_DIR}_next" "${BPF_PIN_DIR}_rollback"; do
        for name in "$@"; do
            priv_test -e "$dir/$name" || continue
            if id=$(_auto_xdp_pinned_prog_id "$dir/$name" as_root) && [[ "$id" =~ ^[1-9][0-9]*$ ]]; then
                ids+=("$id")
            fi
        done
    done
    printf '%s\n' "${ids[*]:-}"
}

# Match the classifier installed by load_tc_egress_dispatch. The preference
# and handle alone are not unique to Auto XDP. iproute2 reports the BPF ID
# either directly under options or under options.prog.
_retire_owned_egress() {
    local iface="$1" inventory
    shift
    [[ $# -gt 0 ]] || return 0
    inventory=$(tc -j filter show dev "$iface" egress pref 49153 2>/dev/null) || return 0
    "${PYTHON3_BIN:-python3}" -c '
import sys; sys.path[:] = [p for p in sys.path if p]
import json
try:
    owned = set(map(int, sys.argv[1:]))
    matches = []
    for row in json.load(sys.stdin):
        if (row.get("kind") != "bpf" or row.get("protocol", "all") != "all"
                or row.get("pref", 49153) != 49153 or row.get("chain", 0) != 0):
            continue
        options = row.get("options", {})
        if int(str(options.get("handle", "0")), 0) == 2:
            matches.append(options.get("id", options.get("prog", {}).get("id")))
    if len(matches) != 1 or type(matches[0]) is not int or matches[0] not in owned:
        raise SystemExit(1)
except (AttributeError, TypeError, ValueError):
    raise SystemExit(1)
' "$@" <<< "$inventory" || return 0
    tc filter del dev "$iface" egress protocol all pref 49153 handle 2 bpf 2>/dev/null \
        || warn "Could not remove the previous Auto XDP egress dispatcher on $iface."
}

deploy_xdp_backend() {
    XDP_FALLBACK_BLOCKED=0
    if [[ ! -f "$XDP_OBJ_INSTALLED" ]]; then
        XDP_FALLBACK_REASON="compiled XDP object not found"
        warn "XDP unavailable: compiled object not found; continuing with nftables backend."
        return 1
    fi

    ensure_bpffs
    cleanup_existing_xdp || return 1

    # Reload replaces the pins, so remember the identities before staging.
    # Fresh installs have already confirmed every interface above. On an
    # upgrade, --force also approves foreign XDP, never a foreign TC filter.
    local old_iface target previous_ids="" id mode index
    local -a retire_ifaces=() retire_ids=() egress_ids=()
    if [[ ${#XDP_PREVIOUS_IFACES[@]} -gt 0 ]]; then
        previous_ids=$(_installed_program_ids prog)
    fi
    for old_iface in "${XDP_PREVIOUS_IFACES[@]}"; do
        for target in "${IFACES[@]}"; do
            [[ "$old_iface" != "$target" ]] || continue 2
        done
        if ! id=$(_auto_xdp_iface_prog_id "$old_iface") || [[ ! "$id" =~ ^[1-9][0-9]*$ ]]; then
            warn "Leaving unidentified XDP on $old_iface in place."
            continue
        fi
        if [[ ${EXISTING_INSTALL:-0} -eq 1 && ${FORCE:-0} -eq 0 && " $previous_ids " != *" $id "* ]]; then
            warn "Leaving XDP program $id on $old_iface in place: it does not match the previous Auto XDP pin."
            continue
        fi
        retire_ifaces+=("$old_iface")
        retire_ids+=("$id")
    done
    if [[ ${#retire_ifaces[@]} -gt 0 ]]; then
        read -r -a egress_ids <<< "$(_installed_program_ids tc_egress_dispatch_prog minecraft_egress_prog)"
    fi

    # Installation is an explicit operation: on a host without an attached
    # firewall, an enabled ICMP module that cannot be loaded fails it instead
    # of installing a degraded firewall. Replacing a generation that already
    # runs without an ICMP handler (an upgrade of a degraded host) is allowed.
    if ! AUTO_XDP_ICMP_STRICT_START=1 transactional_reload_xdp; then
        XDP_FALLBACK_REASON="transactional XDP switch failed; previous attachment was preserved or restored"
        warn "XDP upgrade failed transactionally; previous protection was preserved or restored."
        if [[ ${AUTO_XDP_ATTACH_FATAL:-0} -eq 1 ]]; then
            XDP_FALLBACK_REASON="${AUTO_XDP_LAST_ATTACH_ERRORS:-fatal XDP attachment error}"
            XDP_FALLBACK_BLOCKED=1
            warn "Fatal XDP attachment error; automatic nftables fallback disabled."
        fi
        if _auto_xdp_any_target_has_xdp; then
            XDP_FALLBACK_BLOCKED=1
            warn "Refusing nftables fallback while XDP remains attached."
        fi
        return 1
    fi

    ACTIVE_XDP_MODE="$AUTO_XDP_SWITCH_MODE"
    if ! load_syncookie_program; then
        XDP_FALLBACK_REASON="required SYN-cookie handoff unavailable"
        XDP_FALLBACK_BLOCKED=1
        return 1
    fi
    if ! load_tc_egress_dispatch; then
        XDP_FALLBACK_REASON="Handler Linux conntrack/TC capability unavailable"
        XDP_FALLBACK_BLOCKED=1
        return 1
    fi
    load_sock_state_tracker || true

    # Another tool can replace a program while the candidate loads. Recheck
    # after commit and detach only the single mode we can identify.
    for index in "${!retire_ifaces[@]}"; do
        old_iface="${retire_ifaces[$index]}"
        mode=$(_auto_xdp_iface_xdp_mode "$old_iface")
        if [[ "$mode" != native && "$mode" != generic && "$mode" != offload ]] \
                || ! id=$(_auto_xdp_iface_prog_id "$old_iface") || [[ "$id" != "${retire_ids[$index]}" ]]; then
            warn "Leaving changed or ambiguous XDP attachment on $old_iface in place."
            continue
        fi
        _auto_xdp_detach_mode "$old_iface" "$mode"
        _retire_owned_egress "$old_iface" ${egress_ids[@]+"${egress_ids[@]}"}
    done

    auto_tune_interface_parallelism || true
    ACTIVE_BACKEND="xdp"
    return 0
}

# A reinstall can find a different program on a target even with the old
# Auto XDP pin still present. Check before choosing either backend: an
# nftables cutover would detach the same program. Interrupted switches may
# have left individual interfaces on either retained generation.
_verify_upgrade_xdp_targets() {
    [[ ${EXISTING_INSTALL:-0} -eq 1 && ${FORCE:-0} -eq 0 ]] || return 0
    local iface mode id known
    known=$(_installed_program_ids prog)
    for iface in "${IFACES[@]}"; do
        [[ " ${XDP_UNLOAD_APPROVED:-} " != *" $iface "* ]] || continue
        mode=$(_auto_xdp_iface_xdp_mode "$iface")
        [[ "$mode" != none ]] || continue
        if [[ "$mode" == native || "$mode" == generic || "$mode" == offload ]] \
                && id=$(_auto_xdp_iface_prog_id "$iface") && [[ "$id" =~ ^[1-9][0-9]*$ && " $known " == *" $id "* ]]; then
            continue
        fi
        warn "Cannot verify that XDP on $iface belongs to Auto XDP. Refusing replacement without --force."
        return 1
    done
}

deploy_backend_step() {
    REQUESTED_BACKEND=$(_auto_xdp_resolve_preferred_backend "$TOML_CONFIG" "auto")
    step_begin "Loading backend on ${IFACES[*]}"
    if ! _verify_upgrade_xdp_targets; then
        XDP_FALLBACK_BLOCKED=1
        XDP_FALLBACK_REASON="target XDP ownership could not be verified"
        step_fail "$XDP_FALLBACK_REASON"
        return 1
    fi
    if [[ "$REQUESTED_BACKEND" == "nftables" ]]; then
        ACTIVE_BACKEND="nftables"
        ACTIVE_XDP_MODE="none"
        XDP_FALLBACK_REASON="explicitly selected by daemon.preferred_backend"
        if ensure_nftables_available; then
            PENDING_NFT_CUTOVER=1
            step_ok "nftables candidate; XDP removal follows policy verification"
            return 0
        fi
        step_fail "nftables was explicitly requested but is unavailable"
        return 1
    fi

    if deploy_xdp_backend; then
        cleanup_existing_nftables
        XDP_FALLBACK_REASON=""
        step_ok "XDP $ACTIVE_XDP_MODE mode"
    else
        if [[ "$REQUESTED_BACKEND" == "xdp" ]]; then
            step_fail "XDP was explicitly requested and transactional loading failed; fallback disabled"
            return 1
        fi
        if [[ ${XDP_FALLBACK_BLOCKED:-0} -eq 1 ]]; then
            step_fail "XDP activation failed; nftables fallback was blocked (see the attachment error above)."
            return 1
        fi
        ACTIVE_BACKEND="nftables"
        ACTIVE_XDP_MODE="none"
        if ensure_nftables_available; then
            PENDING_NFT_CUTOVER=1
            step_ok "nftables fallback"
        else
            die "Neither XDP nor nftables backend is available."
        fi
    fi
}
