from __future__ import annotations

import curses
import datetime as _dt
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from auto_xdp.admin.detect import autodetect_iface, detect_backend, iface_xdp_state
from auto_xdp.admin.formatting import format_rate, human_bytes
from auto_xdp.admin.ports import PortLists, collect_ports, lookup_port_procs, read_xdp_ports, xdp_ports_for_interfaces
from auto_xdp.admin.stats import collect_stats_rows
from auto_xdp.admin import approvals
from auto_xdp.bpf.maps import (
    BpfGlobalRlMap, BpfPortPolicyMap, BpfSyncookieRuntimeMap, BpfRuntimeConfigMap, BpfUdpPortPolicyMap,
    XDP_CFG_FLAG_DROP_EVENTS_DISABLED, XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE,
)
from auto_xdp.config import ConfigSnapshot, parse_toml_config, load_toml_config, module_configs
from auto_xdp.bpf.listener import ListenerStatus, listener_status
from auto_xdp.discovery.listeners import get_listening_ports
from auto_xdp.policy import resolve_desired_state
from auto_xdp.telemetry.geoip import GeoIPResolver
from auto_xdp.telemetry.relay_client import RelayClient
from auto_xdp.tui.traffic import (
    _clamp_event_top, _cookie_capacity, _draw_cookie, _draw_drop_reasons,
    _draw_events, _draw_top_traffic, _event_bottom_top, _event_page_size,
    _resize_event_top, _events_suppressed,
)
from auto_xdp.tui.widgets import (
    _add, _add_whole, _box, _clip, _color, _init_colors, _panel_footer, _CP_GREEN, _CP_RED, _CP_YELLOW,
    _CP_BLACK_ON_GREEN, _CP_BLACK_ON_YELLOW, _CP_WHITE_ON_RED,
    _CP_CYAN, _CP_BLACK_ON_CYAN, _CP_MUTED, _CP_TEXT, POLL_DELAY_MS,
    ascii_glyphs_wanted, selected_attr, set_cursor, use_ascii_glyphs,
)
from auto_xdp.tui.metrics import NetworkMetrics, NetworkMonitor, graph_interval_seconds
from auto_xdp.tui.maps import _draw_maps, _cells
from auto_xdp.tui.layout import Column, header_rows, table_columns, table_line
from auto_xdp.tui.health import cookie_scroll_limit
from auto_xdp.tui.handlers import (
    HANDLER_REFRESH_INTERVAL, HandlerCache, HandlerInventory, HandlerRow, collect_catalog, collect_handlers,
    draw_handlers, handler_capacity,
)
from auto_xdp.admin import handler_catalog
from auto_xdp.tui.busy import Interrupted
from auto_xdp.tui.handler_editor import edit_handler, install_handler
from auto_xdp.tui.finder import choose
from auto_xdp.tui.selection import reselect
from auto_xdp.tui.dashboard import (
    SCROLL_FRAME_MS, SCROLL_STEPS, TrafficScroll, _draw_network, _draw_header, _draw_copy_bar, _number, health_issues,
    system_label,
)
from auto_xdp.tui.mouse import MouseAction, _enable_mouse, _disable_mouse, _mouse_action, _port_window_start


_SYSTEM_LABEL = system_label()
DEFAULT_SOCKET = "/var/run/auto_xdp/pkt_events.sock"
DEFAULT_TUI_MAX_EVENTS = 500
MAP_INFO_INTERVAL = 10.0
MAP_COUNT_INTERVAL = 10.0
HIGH_CHURN_MAP_COUNT_INTERVAL = 30.0
TUI_IDLE_REDRAW_INTERVAL = 1.0

_HIGH_CHURN_MAPS = {
    "hblk4",
    "hblk6",
    "udp_hv4",
    "udp_hv6",
    "syn4",
    "syn6",
    "synag4",
    "synag6",
    "udprt4",
    "udprt6",
    "udpag4",
    "udpag6",
    "sync_handoff4",
    "sync_handoff6",
    "sync_invalid4",
    "sync_invalid6",
}

try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None


@dataclass
class MapUsage:
    name: str
    kind: str
    current: int | None
    maximum: int | None
    pct: float | None
    note: str = ""
    map_id: int | None = None
    memlock: int | None = None


@dataclass
class TuiSnapshot:
    backend: str = "-"
    policy_mode: str = "unknown"
    protection_error: str = ""
    iface: str = "-"
    map_id: str = "-"
    attach_mode: str = "-"
    attach_target: str = "-"
    attach_targets: list[tuple[str, str]] = field(default_factory=list)
    collected_at: float = 0.0
    rates: dict[str, tuple[float | None, float | None]] = field(default_factory=dict)
    hostname: str = field(default_factory=socket.gethostname)
    system: str = _SYSTEM_LABEL
    preview: bool = False
    network: NetworkMetrics = field(default_factory=NetworkMetrics)
    stats: list[tuple[str, int, int, str]] = field(default_factory=list)
    maps: list[MapUsage] = field(default_factory=list)
    handlers: HandlerInventory = field(default_factory=lambda: HandlerInventory(pending=True))
    ports: list[tuple[str, int, str, str, str]] = field(default_factory=list)
    excluded: tuple[int, int] = (0, 0)
    under_attack: bool = False
    packet_events_enabled: bool | None = None
    cookie_configured: bool | None = None
    cookie_runtime: tuple[int, int, int, int, int] | None = None
    cookie_adaptive: bool | None = None
    listeners: ListenerStatus | None = None
    audit_rows: list[dict[str, Any]] = field(default_factory=list)
    audit_fingerprint: str = ""
    approval_rows: list[dict[str, Any]] = field(default_factory=list)
    audit_status: str = ""
    status: str = ""


@dataclass
class MapUsageCache:
    counts: dict[str, int] = field(default_factory=dict)
    refreshed_at: dict[str, float] = field(default_factory=dict)
    map_info: dict[str, dict[str, Any]] = field(default_factory=dict)
    map_info_refreshed_at: float = 0.0


def _load_toml(path: str) -> dict[str, Any]:
    if tomllib is None:
        return {}
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except (FileNotFoundError, OSError):
        return {}


def _ringbuf_cfg(path: str) -> dict[str, Any]:
    cfg = _load_toml(path).get("ringbuf", {})
    return cfg if isinstance(cfg, dict) else {}


def _under_attack_enabled(settings: dict[str, Any]) -> bool:
    cfg = settings.get("under_attack", {})
    return bool(cfg.get("enabled", False)) if isinstance(cfg, dict) else False


def _excluded_counts(settings: dict[str, Any]) -> tuple[int, int]:
    """Return (excluded_ports, excluded_cidrs) from discovery config."""
    discovery = settings.get("discovery", {})
    if not isinstance(discovery, dict):
        return 0, 0
    ports = len(discovery.get("exclude_ports", []) or [])
    cidrs = len(discovery.get("exclude_bind_cidrs", []) or [])
    return ports, cidrs


def _positive_int(value: Any, default: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


def _run_json(cmd: list[str]) -> Any:
    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL)
    return json.loads(out)


def _all_map_info() -> dict[str, dict[str, Any]]:
    """One batch, indexed by full pin path and unambiguous kernel name."""
    if not shutil.which("bpftool"):
        return {}
    try:
        data = _run_json(["bpftool", "-j", "-f", "map"])
    except (subprocess.CalledProcessError, OSError, json.JSONDecodeError):
        return {}
    result: dict[str, dict[str, Any]] = {}
    ambiguous: set[str] = set()
    if isinstance(data, list):
        for entry in data:
            if isinstance(entry, dict) and "name" in entry:
                name = str(entry["name"])
                if name in result:
                    result.pop(name)
                    ambiguous.add(name)
                elif name not in ambiguous:
                    result[name] = entry
                pins = entry.get("pinned", [])
                if isinstance(pins, list):
                    for pin in pins:
                        if isinstance(pin, str):
                            result[str(Path(pin).resolve())] = entry
    return result


def _dump_count(path: Path) -> int | None:
    try:
        out = subprocess.check_output(
            ["bpftool", "-j", "map", "dump", "pinned", str(path)],
            stderr=subprocess.DEVNULL,
        )
    except (subprocess.CalledProcessError, OSError):
        return None
    # Decode one entry at a time: BTF dumps can include a second "key" in
    # "formatted", and values can themselves contain fields named "key".
    # Avoid both double counting and materializing a whole large LRU dump.
    try:
        text = out.decode().strip()
        if not text.startswith("[") or not text.endswith("]"):
            return None
        decoder = json.JSONDecoder()
        index, count = 1, 0
        while True:
            while index < len(text) and text[index].isspace():
                index += 1
            if index == len(text) - 1:
                return count
            entry, index = decoder.raw_decode(text, index)
            if not isinstance(entry, dict) or "key" not in entry:
                return None
            count += 1
            while index < len(text) and text[index].isspace():
                index += 1
            if index == len(text) - 1:
                return count
            if text[index] != ",":
                return None
            index += 1
            while index < len(text) and text[index].isspace():
                index += 1
            if index >= len(text) - 1:
                return None
    except (ValueError, UnicodeDecodeError, IndexError):
        return None


def _collect_map_usage(
    bpf_pin_dir: str,
    *,
    under_attack: bool = False,
    cache: MapUsageCache | None = None,
    now: float | None = None,
    count_interval: float = MAP_COUNT_INTERVAL,
    high_churn_interval: float = HIGH_CHURN_MAP_COUNT_INTERVAL,
    map_info_interval: float = MAP_INFO_INTERVAL,
    sample_counts: bool = True,
    global_ports: PortLists | None = None,
) -> list[MapUsage]:
    pin_dir = Path(bpf_pin_dir)
    if not pin_dir.exists():
        return []
    now = time.monotonic() if now is None else now
    cache = cache or MapUsageCache()

    try:
        tcp_ports, udp_ports = global_ports if global_ports is not None else read_xdp_ports(bpf_pin_dir)
    except Exception:
        tcp_ports, udp_ports = [], []

    if cache.map_info and now - cache.map_info_refreshed_at < map_info_interval:
        all_info = cache.map_info
    else:
        all_info = _all_map_info()
        if all_info:
            cache.map_info = all_info
            cache.map_info_refreshed_at = now
    bpftool_ok = bool(shutil.which("bpftool")) or bool(all_info)
    pin_aware = any(name.startswith("/") for name in all_info)
    rows: list[MapUsage] = []

    def _sample_count(path: Path, interval: float, name: str) -> tuple[int | None, str]:
        last = cache.refreshed_at.get(name, 0.0)
        if name in cache.counts and now - last < interval:
            return cache.counts[name], "cached"
        count = _dump_count(path)
        if count is None:
            cached = cache.counts.get(name)
            return cached, "cached" if cached is not None else "live"
        cache.counts[name] = count
        cache.refreshed_at[name] = now
        return count, "sampled"

    seen_ids: set[int] = set()
    paths = sorted((p for p in pin_dir.rglob("*") if p.is_file()),
                   key=lambda p: (len(p.relative_to(pin_dir).parts), str(p)))
    for path in paths:
        info = all_info.get(str(path.resolve()))
        if info is None:
            if pin_aware:
                # Program pins share this directory but are not BPF maps.
                continue
            info = all_info.get(path.name, {})
        if not bpftool_ok and not info:
            continue
        map_id_val = info.get("id")
        map_id = map_id_val if type(map_id_val) is int else None
        if map_id is not None:
            if map_id in seen_ids:
                continue
            seen_ids.add(map_id)
        name = str(path.relative_to(pin_dir))
        kind = str(info.get("type") or "-")
        maximum = info.get("max_entries")
        maximum = int(maximum) if isinstance(maximum, int) else None
        current: int | None
        note = ""
        if name == "tcp_whitelist":
            current = len(tcp_ports)
            note = "open tcp"
        elif name == "udp_whitelist":
            current = len(udp_ports)
            note = "open udp"
        elif not sample_counts:
            current = cache.counts.get(name)
            note = "cached" if current is not None else "deferred"
        elif path.name in _HIGH_CHURN_MAPS:
            last = cache.refreshed_at.get(name, 0.0)
            if under_attack:
                current = cache.counts.get(name)
                note = "attack cached" if current is not None else "attack skip"
            elif name in cache.counts and now - last < high_churn_interval:
                current = cache.counts[name]
                note = "cached"
            else:
                current, note = _sample_count(path, high_churn_interval, name)
        elif kind in {"array", "percpu_array"} and maximum is not None:
            # Array maps are dense — every index always exists, so the live
            # entry count is exactly max_entries. Use the metadata instead of
            # dumping every array map on every cycle.
            current = maximum
            note = "array"
        elif kind in {"ringbuf", "prog_array"}:
            current = None
        else:
            current, note = _sample_count(path, count_interval, name)
        pct = (current / maximum * 100.0) if current is not None and maximum else None
        memlock_val = info.get("bytes_memlock")
        memlock = memlock_val if type(memlock_val) is int and memlock_val >= 0 else None
        rows.append(MapUsage(name, kind, current, maximum, pct, note, map_id=map_id, memlock=memlock))

    def sort_key(row: MapUsage) -> tuple[bool, float, str]:
        # Dense arrays have every slot allocated; that is not capacity pressure.
        fixed = row.kind in {"array", "percpu_array", "prog_array", "ringbuf"}
        return (fixed, -(row.pct if row.pct is not None else -1.0), row.name)

    return sorted(rows, key=sort_key)


_service_cache: dict[tuple[int, str], str] = {}


def _safe_service(port: int, proto: str) -> str:
    key = (port, proto)
    cached = _service_cache.get(key)
    if cached is not None:
        return cached
    try:
        name = socket.getservbyport(port, proto.lower())
    except OSError:
        name = "-"
    _service_cache[key] = name
    return name


def _read_policy(
    path: str, map_cls: type[BpfPortPolicyMap] = BpfPortPolicyMap,
) -> dict[int, tuple[int, ...]]:
    if not Path(path).exists():
        return {}
    try:
        m = map_cls(path)
    except OSError:
        return {}
    try:
        return m.active_structs()
    finally:
        m.close()


def _read_global_udp_rate(path: str) -> int:
    if not Path(path).exists():
        return 0
    try:
        m = BpfGlobalRlMap(path)
    except OSError:
        return 0
    try:
        return m.get() or 0
    finally:
        m.close()


def _read_cookie_runtime(path: str) -> tuple[int, int, int, int, int] | None:
    if not Path(path).exists():
        return None
    try:
        runtime = BpfSyncookieRuntimeMap(path)
    except OSError:
        return None
    try:
        return runtime.get()
    finally:
        runtime.close()


def _read_runtime_flags(path: str) -> int | None:
    if not Path(path).exists():
        return None
    try:
        runtime = BpfRuntimeConfigMap(path)
    except OSError:
        return None
    try:
        return runtime.get_cfg_flags()
    finally:
        runtime.close()


def _xdp_attach_mode(iface: str) -> str:
    mode = iface_xdp_state(iface)
    return mode if mode in {"missing", "unknown"} else f"xdp {mode}"


def _display_mode(mode: str) -> str:
    labels = {
        "auto": "AUTO",
        "xdp native": "XDP Native",
        "xdp generic": "XDP Generic",
        "xdp offload": "XDP Offload",
        "xdp multi": "XDP Multiple",
        "xdp off": "XDP Off",
        "missing": "Missing",
        "unknown": "Unknown",
    }
    if mode.startswith("nftables fallback"):
        return "nftables Fallback"
    return labels.get(mode, mode or "-")


def _mode_attr(mode: str) -> int:
    if mode in {"xdp native", "xdp offload"}:
        return _color(_CP_GREEN)
    if mode == "xdp generic":
        return _color(_CP_YELLOW)
    if mode.startswith("nftables fallback"):
        return _color(_CP_RED)
    if mode == "auto":
        return _color(_CP_CYAN)
    if mode in {"xdp off", "missing"}:
        return _color(_CP_RED)
    return curses.A_NORMAL


def _mode_badge_attr(mode: str) -> int:
    if mode in {"xdp native", "xdp offload"}:
        return _color(_CP_BLACK_ON_GREEN) | curses.A_BOLD
    if mode == "xdp generic":
        return _color(_CP_BLACK_ON_YELLOW) | curses.A_BOLD
    if mode.startswith("nftables fallback"):
        return _color(_CP_WHITE_ON_RED) | curses.A_BOLD
    if mode == "auto":
        return _color(_CP_BLACK_ON_CYAN) | curses.A_BOLD
    if mode in {"xdp off", "missing"}:
        return _color(_CP_WHITE_ON_RED) | curses.A_BOLD
    return curses.A_BOLD


def _limit_text(proto: str, port: int, tcp_policy: dict[int, tuple[int, ...]], udp_policy: dict[int, tuple[int, ...]], global_udp: int) -> str:
    if proto == "TCP":
        fields = tcp_policy.get(port)
        if not fields:
            return "-"
        parts = []
        if fields[0]:
            parts.append(f"syn {fields[0]}/s")
        if fields[1]:
            parts.append(f"agg {fields[1]}/s")
        return ", ".join(parts) or "-"
    fields = udp_policy.get(port)
    parts = []
    if fields:
        if fields[0]:
            parts.append(f"src {fields[0]}/s")
        if fields[1]:
            parts.append(f"agg {human_bytes(fields[1])}/s")
    if global_udp:
        parts.append(f"global {human_bytes(global_udp)}/s")
    return ", ".join(parts) or "-"


def _collect_port_rows(
    backend: str,
    bpf_pin_dir: str,
    nft_family: str,
    nft_table: str,
    *,
    include_processes: bool = True,
    interfaces: list[str] | None = None,
    global_ports: PortLists | None = None,
) -> list[tuple[str, int, str, str, str]]:
    if backend == "xdp" and global_ports is not None:
        tcp_ports, udp_ports = xdp_ports_for_interfaces(bpf_pin_dir, global_ports, interfaces)
    else:
        tcp_ports, udp_ports = collect_ports(backend, bpf_pin_dir, nft_family, nft_table, interfaces=interfaces)
    tcp_procs = lookup_port_procs("tcp", tcp_ports) if include_processes else {}
    udp_procs = lookup_port_procs("udp", udp_ports) if include_processes else {}
    tcp_policy = _read_policy(str(Path(bpf_pin_dir) / "tcp_port_cfg"))
    udp_policy = _read_policy(str(Path(bpf_pin_dir) / "udp_port_policies"), BpfUdpPortPolicyMap)
    global_udp = _read_global_udp_rate(str(Path(bpf_pin_dir) / "udp_global_rl"))

    rows: list[tuple[str, int, str, str, str]] = []
    for proto, ports, procs in (("TCP", tcp_ports, tcp_procs), ("UDP", udp_ports, udp_procs)):
        for port in sorted(ports):
            proc_text = ",".join(sorted(procs.get(port, set()))) or "-"
            rows.append((proto, port, _safe_service(port, proto), proc_text, _limit_text(proto, port, tcp_policy, udp_policy, global_udp)))
    return rows


def _collect_audit_rows(config: str | Path | ConfigSnapshot) -> list[dict[str, Any]]:
    # Explicit approval actions pass the path to recheck the latest file.
    if not isinstance(config, ConfigSnapshot):
        config = parse_toml_config(load_toml_config(str(config), strict=True))
    desired = resolve_desired_state(get_listening_ports(config=config), config=config)
    rows = []
    for decision in desired.exposure_decisions:
        endpoint = decision.endpoint
        approval: dict[str, Any] = {}
        if endpoint.attribution_state in {"exact", "delegated"}:
            if decision.subject:
                approval = {"subject": decision.subject}
            elif endpoint.container_id and endpoint.container_runtime in {"docker", "podman"}:
                approval = {"subject": f"{endpoint.container_runtime}-{endpoint.container_id[:12]}",
                            "resolve": {"container_runtime": endpoint.container_runtime, "container_id": endpoint.container_id}}
            elif endpoint.attribution_source.startswith("systemd") and endpoint.subject.endswith(".service"):
                approval = {"subject": endpoint.subject.removesuffix(".service").replace("@", "-"),
                            "resolve": {"systemd_unit": endpoint.subject}}
            elif endpoint.attribution_source == "process-name" and endpoint.subject:
                approval = {"subject": endpoint.subject, "resolve": {"process_name": endpoint.subject}}
        rows.append({
            "action": decision.action,
            "address": endpoint.host_address,
            "port": endpoint.host_port,
            "protocol": endpoint.protocol,
            "bind_scope": endpoint.bind_scope,
            "zone": endpoint.ingress_zone,
            "subject": decision.subject or endpoint.subject or "unknown",
            "attribution": endpoint.attribution_state,
            "source": endpoint.attribution_source,
            "profile": decision.protection_profile or "-",
            "reason": decision.reason,
            "approval": approval,
        })
    return sorted(
        rows,
        key=lambda row: (row["action"], row["protocol"], row["port"], row["address"], row["subject"]),
    )


def _observed_port_rows(audit_rows: list[dict[str, Any]]) -> list[tuple[str, int, str, str, str]]:
    """Reuse discovered endpoints, merging address families and ingress zones."""
    owners: dict[tuple[str, int], set[str]] = {}
    for row in audit_rows:
        protocol = str(row["protocol"]).upper()
        if protocol not in {"TCP", "UDP"}:
            continue
        owners.setdefault((protocol, row["port"]), set()).add(str(row.get("subject") or "unknown"))
    return [(protocol, port, _safe_service(port, protocol), ",".join(sorted(names)), "not active")
            for (protocol, port), names in sorted(owners.items())]


def _actionable_approval_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the workflow focused on requests that still have a TUI action."""
    actionable = (row for row in rows if row.get("status") in {"pending", "approved"})
    return sorted(
        actionable,
        key=lambda row: (row.get("status") != "pending", int(row["id"])),
    )


def _approve_tui_request(args: Any, request: dict[str, Any]) -> str:
    request_id = int(request["id"])
    if request.get("status") != "pending":
        return f"request #{request_id} is {request.get('status')}; Enter only approves pending requests"
    approvals.approve_request(
        approvals.store_path(args.run_state_dir), args.config, request_id, actor="tui"
    )
    approvals.reload_daemon()
    return f"approved request #{request_id}"


def _audit_request(row: dict[str, Any]) -> dict[str, Any]:
    if row.get("action") == "allow":
        raise ValueError("This endpoint is already allowed")
    if row.get("attribution") not in {"exact", "delegated"} or not row.get("approval"):
        raise ValueError("Workload identity is unknown or ambiguous; select an explicit identity in Requests")
    if row.get("reason") not in {
        "unknown or unapproved workload ownership", "no exposure grant for ingress zone",
        "no exposure grant for protocol", "port is not listed in the exposure grant",
    }:
        raise ValueError(f"Review the policy conflict before approval: {row.get('reason', 'unknown')}")
    return {**row["approval"], "zone": row["zone"], "protocol": row["protocol"].lower(), "ports": [int(row["port"])]}


def _approve_audit_row(args: Any, row: dict[str, Any]) -> str:
    if os.geteuid() != 0:
        raise PermissionError("approval changes require root")
    # Re-read live ownership after the confirmation prompt. A stale row must
    # not authorize a different listener that has since taken over the port.
    if row not in _collect_audit_rows(args.config):
        raise ValueError("Endpoint or policy changed; refresh Audit and review the selection again")
    request = _audit_request(row)
    config = load_toml_config(args.config, strict=True)
    request.setdefault("resolve", config.get("subjects", {}).get(request["subject"], {}).get("resolve", {}))
    store = approvals.store_path(args.run_state_dir)
    pending = next((item for item in approvals.list_requests(store, "pending")
                    if all(item.get(key) == value for key, value in request.items())), None)
    if pending is None:
        pending = approvals.create_request(store, args.config, **request,
            reason=f"Audit approval for {row['subject']} {row['protocol']}/{row['port']} in {row['zone']}", actor="tui")
    approvals.approve_request(store, args.config, int(pending["id"]), actor="tui")
    approvals.reload_daemon()
    mode = config.get("policy", {}).get("mode", "audit")
    suffix = f"; {mode} mode remains non-filtering" if mode in {"audit", "observe"} else ""
    return f"approved {row['subject']} {row['protocol']}/{row['port']} zone={row['zone']}{suffix}"


def _audit_fingerprint(rows: list[dict[str, Any]]) -> str:
    payload = json.dumps(rows, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _audit_marker_path(args: Any) -> Path:
    return Path(args.run_state_dir) / "axdp_audit_tui.json"


def _audit_needs_review(path: Path, fingerprint: str) -> bool:
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, ValueError):
        return True
    return saved.get("fingerprint") != fingerprint


def _mark_audit_reviewed(path: Path, fingerprint: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"schema": 1, "fingerprint": fingerprint, "reviewed_at": time.time()}
    tmp = Path(f"{path}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, sort_keys=True) + "\n", encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)


def _initial_tui_page(args: Any) -> str:
    # Opening the monitor should show live traffic immediately. Audit markers
    # are updated only when the operator actually visits the audit view.
    return "overview"


def _rows_to_prev(rows: list[tuple[str, int, int]]) -> dict[str, tuple[int, int]]:
    return {name: (packets, bytes_) for name, packets, bytes_ in rows}


def _handler_inventory(
    args: Any, backend: str, map_id: str, cache: HandlerCache, settings: dict[str, Any] | None = None,
) -> HandlerInventory:
    if settings is None:
        settings = _load_toml(args.config)
    inventory = collect_handlers(args.bpf_pin_dir, settings, cache, generation=map_id,
                                 context=handler_catalog.Context.from_args(args))
    if backend not in {"xdp", "-"}:
        return replace(inventory, status="XDP backend inactive · " + inventory.status)
    return inventory


def _collect_snapshot(
    args: Any,
    prev_stats: dict[str, tuple[int, int]],
    prev_ts: float,
    map_cache: MapUsageCache | None = None,
    *,
    fast: bool = False,
    include_approvals: bool = False,
    include_handlers: bool = False,
    handler_cache: HandlerCache | None = None,
    network_monitor: NetworkMonitor | None = None,
) -> tuple[TuiSnapshot, dict[str, tuple[int, int]], float]:
    ifaces = (args.iface or "").split() or []
    if not ifaces:
        ifaces = [autodetect_iface()]
    iface = ifaces[0]
    if network_monitor is not None:
        network_monitor.configure(iface=iface)
    settings = load_toml_config(args.config, strict=True)
    config = parse_toml_config(settings)
    under_attack = _under_attack_enabled(settings)
    inactive_mode = ""
    protection_error = ""
    try:
        backend = detect_backend(Path(args.bpf_pin_dir), Path(args.run_state_dir), ifaces, args.nft_family, args.nft_table)
    except RuntimeError as exc:
        # Audit and observe intentionally have no data plane. Keep interface metrics
        # and policy review available. An enforce-mode failure remains explicit
        # in the mode badge and footer; never infer audit from a missing backend.
        if config.POLICY_MODE not in {"audit", "observe"}:
            protection_error = f"Protection inactive: {exc}"
        backend = "inactive"
        inactive_mode = config.POLICY_MODE
    map_id = "-"
    state_file = Path(args.run_state_dir) / "axdp_stats_tui.json"
    rows: list[tuple[str, int, int]] = []
    if backend != "inactive":
        rows, map_id = collect_stats_rows(backend, args.bpf_pin_dir, iface, args.nft_family, args.nft_table, state_file)
    now = time.monotonic()
    elapsed = max(now - prev_ts, 0.001)
    stats_rows = []
    rates: dict[str, tuple[float | None, float | None]] = {}
    for name, packets, bytes_ in rows:
        old_packets, old_bytes = prev_stats.get(name, (-1, -1))
        if old_packets >= 0:
            packet_delta = packets - old_packets
            byte_delta = -1 if bytes_ == -1 or old_bytes == -1 else bytes_ - old_bytes
            if packet_delta < 0:
                packet_delta = -1
            if byte_delta < 0:
                byte_delta = -1
            rate = format_rate(packet_delta, byte_delta, elapsed)
            rates[name] = (
                packet_delta / elapsed if packet_delta >= 0 else None,
                byte_delta / elapsed if byte_delta >= 0 else None,
            )
        else:
            rate = "-"
            rates[name] = (None, None)
        stats_rows.append((name, packets, bytes_, rate))
    if backend == "xdp":
        attach_targets = [(name, _xdp_attach_mode(name)) for name in ifaces]
        modes = {mode for _, mode in attach_targets}
        attach_mode = attach_targets[0][1] if len(modes) == 1 else "auto"
        attach_target = " ".join(name for name, _ in attach_targets)
    elif backend == "nftables":
        attach_mode = f"nftables fallback ({args.nft_family} {args.nft_table})"
        attach_targets = [(name, attach_mode) for name in ifaces]
        attach_target = " ".join(ifaces)
    else:
        attach_mode = f"inactive ({inactive_mode})"
        attach_targets = [(name, attach_mode) for name in ifaces]
        attach_target = " ".join(ifaces)

    audit_rows: list[dict[str, Any]] = []
    audit_error = ""
    try:
        audit_rows = _collect_audit_rows(config)
    except Exception as exc:
        audit_error = f"audit: {exc}"
    approval_rows: list[dict[str, Any]] = []
    if include_approvals:
        try:
            approval_rows = _actionable_approval_rows(
                approvals.list_requests(approvals.store_path(args.run_state_dir))
            )
        except Exception as exc:
            audit_error = audit_error or f"approvals: {exc}"

    cookie_cfg = module_configs(settings).get("syncookie", {})
    cookie_enabled = cookie_cfg.get("enabled") if isinstance(cookie_cfg, dict) else None
    handler_inventory = handler_cache.inventory if handler_cache is not None else HandlerInventory()
    if include_handlers:
        handler_inventory = _handler_inventory(args, backend, map_id, handler_cache or HandlerCache(), settings)
    # Maps shows global occupancy. Ports applies per-interface allows and
    # denies to those same arrays, with no cache carried to the next refresh.
    global_ports = None
    map_ports = None
    runtime_flags = None
    if backend == "xdp":
        runtime_flags = _read_runtime_flags(str(Path(args.bpf_pin_dir) / "xdp_runtime_cfg"))
        try:
            global_ports = read_xdp_ports(args.bpf_pin_dir)
            map_ports = global_ports
        except (OSError, RuntimeError):
            # Maps is best effort. Ports must still retry and report errors.
            map_ports = ([], [])
    snap = TuiSnapshot(
        backend=backend,
        listeners=listener_status(Path(args.bpf_pin_dir), backend),
        policy_mode=config.POLICY_MODE,
        preview=getattr(args, "preview", False),
        protection_error=protection_error,
        iface=iface,
        map_id=map_id,
        attach_mode=attach_mode,
        attach_target=attach_target,
        attach_targets=attach_targets,
        collected_at=now,
        rates=rates,
        network=network_monitor.latest() if network_monitor is not None else NetworkMetrics(iface=iface),
        stats=stats_rows,
        maps=_collect_map_usage(
            args.bpf_pin_dir,
            under_attack=under_attack,
            cache=map_cache,
            sample_counts=not fast,
            global_ports=map_ports,
        ),
        handlers=handler_inventory,
        ports=_collect_port_rows(
            backend,
            args.bpf_pin_dir,
            args.nft_family,
            args.nft_table,
            include_processes=not fast,
            interfaces=ifaces,
            global_ports=global_ports,
        ) if backend != "inactive" else _observed_port_rows(audit_rows),
        excluded=_excluded_counts(settings),
        under_attack=under_attack,
        packet_events_enabled=None if runtime_flags is None else not bool(runtime_flags & XDP_CFG_FLAG_DROP_EVENTS_DISABLED),
        cookie_adaptive=None if runtime_flags is None else bool(runtime_flags & XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE),
        cookie_configured=cookie_enabled if isinstance(cookie_enabled, bool) else None,
        cookie_runtime=_read_cookie_runtime(str(Path(args.bpf_pin_dir) / "sync_run_cfg")) if backend == "xdp" else None,
        audit_rows=audit_rows,
        audit_fingerprint=_audit_fingerprint(audit_rows),
        approval_rows=approval_rows,
        audit_status=audit_error,
    )
    return snap, _rows_to_prev(rows), now


class SnapshotWorker:
    def __init__(self, args: Any) -> None:
        self._args = args
        self._interval = max(float(args.interval), 0.5)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._wakeup = threading.Event()
        self._thread = threading.Thread(target=self._run, name="auto-xdp-tui-collector", daemon=True)
        self._snapshot = TuiSnapshot(status="collecting", preview=getattr(args, "preview", False))
        self._error = ""
        self._prev_stats: dict[str, tuple[int, int]] = {}
        self._prev_ts = time.monotonic()
        self._map_cache = MapUsageCache()
        self._first_collect = True
        self._include_approvals = False
        self._include_handlers = False
        self._handler_wakeup = threading.Event()
        self._handler_thread = threading.Thread(target=self._run_handlers, name="auto-xdp-tui-handlers", daemon=True)
        self._handler_due: float | None = 0.0
        # An observation started before a refresh or an Apply must not replace its result.
        self._handler_epoch = 0
        graph_interval = getattr(args, "graph_interval", None)
        self.network = NetworkMonitor(self._interval if graph_interval is None else graph_interval)

    def start(self) -> None:
        self.network.start()
        self._handler_thread.start()
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wakeup.set()
        self._handler_wakeup.set()
        self.network.stop()
        self._thread.join(timeout=1.0)
        self._handler_thread.join(timeout=1.0)

    def wakeup(self) -> None:
        self._wakeup.set()

    def show_approvals(self, enabled: bool) -> None:
        with self._lock:
            if self._include_approvals == enabled:
                return
            self._include_approvals = enabled
        self.wakeup()

    def show_handlers(self, enabled: bool) -> None:
        with self._lock:
            self._include_handlers = enabled
        self._handler_wakeup.set()

    def _invalidate_handlers(self) -> None:
        # Caller holds _lock. Leave the last usable list on screen.
        self._handler_epoch += 1
        self._handler_due = 0.0
        self._handler_wakeup.set()

    def refresh_handlers(self) -> None:
        with self._lock:
            self._invalidate_handlers()

    def _publish_handlers(self, inventory: HandlerInventory, epoch: int) -> None:
        with self._lock:
            if epoch != self._handler_epoch:
                return
            self._snapshot = replace(self._snapshot, handlers=inventory)
            self._handler_due = time.monotonic() + HANDLER_REFRESH_INTERVAL

    def observe_handlers(self) -> HandlerInventory:
        """Read back an Apply immediately, superseding any background check."""
        with self._lock:
            backend, map_id = self._snapshot.backend, self._snapshot.map_id
            self._handler_epoch += 1
            epoch = self._handler_epoch
            self._handler_due = None  # The Apply worker owns the readback.
        try:
            inventory = _handler_inventory(self._args, backend, map_id, HandlerCache())
        except Exception:
            self.refresh_handlers()
            raise
        self._publish_handlers(inventory, epoch)
        self._handler_wakeup.set()
        return inventory

    def _run_handlers(self) -> None:
        # Discovery can complete before the first network/map snapshot. Neither
        # the UI thread nor the stats collector waits for any bpftool calls.
        try:
            catalog = collect_catalog(handler_catalog.Context.from_args(self._args), _load_toml(self._args.config))
        except Exception as exc:
            catalog = HandlerInventory(status=f"Catalog unavailable · {exc}", pending=True)
        with self._lock:
            if self._snapshot.handlers.pending and not self._snapshot.handlers.rows:
                self._snapshot = replace(self._snapshot, handlers=catalog)

        while not self._stop.is_set():
            with self._lock:
                if self._stop.is_set():
                    return
                self._handler_wakeup.clear()
                epoch, due = self._handler_epoch, self._handler_due
                backend, map_id = self._snapshot.backend, self._snapshot.map_id
                # Warm once per backend generation. Hidden views do no periodic polling.
                check = self._include_handlers or due == 0
                previous = self._snapshot.handlers
            if not check or due is None:
                self._handler_wakeup.wait()
                continue
            delay = due - time.monotonic()
            if delay > 0:
                self._handler_wakeup.wait(delay)
                continue
            try:
                inventory = _handler_inventory(self._args, backend, map_id, HandlerCache())
            except Exception as exc:
                inventory = replace(previous, status=f"Refresh failed · {exc}")
            self._publish_handlers(inventory, epoch)

    def get(self) -> tuple[TuiSnapshot, str]:
        with self._lock:
            network = self.network.latest()
            if network is not self._snapshot.network:
                self._snapshot = replace(self._snapshot, network=network)
            return self._snapshot, self._error

    def handlers(self) -> HandlerInventory:
        """The handler list now shown; the same object until a newer one is published."""
        with self._lock:
            return self._snapshot.handlers

    def _set_result(self, snapshot: TuiSnapshot, error: str) -> None:
        with self._lock:
            old = self._snapshot
            # The startup probe already reads the live pinned tables without
            # a cache. Learning their first generation is not a replacement.
            initial_xdp = old.backend == "-" and snapshot.backend == "xdp"
            if not initial_xdp and (snapshot.backend, snapshot.map_id) != (old.backend, old.map_id):
                self._invalidate_handlers()
            # The independently published list can be newer than this collection.
            snapshot.handlers = old.handlers
            self._snapshot = snapshot
            self._error = error

    def _run(self) -> None:
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                with self._lock:
                    include_approvals = self._include_approvals
                snap, self._prev_stats, self._prev_ts = _collect_snapshot(
                    self._args,
                    self._prev_stats,
                    self._prev_ts,
                    self._map_cache,
                    fast=self._first_collect,
                    include_approvals=include_approvals,
                    network_monitor=self.network,
                )
                self._first_collect = False
                snap.status = f"updated {_dt.datetime.now().strftime('%H:%M:%S')}"
                self._set_result(snap, snap.protection_error)
            except Exception as exc:
                with self._lock:
                    self._error = str(exc)
            
            elapsed = time.monotonic() - started
            min_interval = 0.5
            if elapsed < min_interval:
                time.sleep(min_interval - elapsed)
                elapsed = time.monotonic() - started
            
            remaining = self._interval - elapsed
            if remaining > 0:
                self._wakeup.wait(remaining)
            self._wakeup.clear()


@dataclass
class _WinSet:
    h: int
    w: int
    maps: Any
    events: Any
    summary: Any
    ports: Any
    network: Any


def _make_win_set(stdscr: Any) -> _WinSet | None:
    h, w = stdscr.getmaxyx()
    if h < 20 or w < 80:
        return None
    top = header_rows(w)
    content_h = h - top
    right_w = max(30, w * 34 // 100)
    left_w = w - right_w - 1
    top_h = max(7, content_h // 3)
    middle_h = max(4, (content_h - top_h - 1) // 2)
    bottom_h = content_h - top_h - middle_h
    middle_y = top + top_h
    return _WinSet(
        h=h, w=w,
        network=stdscr.derwin(top_h, left_w, top, 0),
        summary=stdscr.derwin(top_h, right_w, top, left_w + 1),
        ports=stdscr.derwin(middle_h, left_w, middle_y, 0),
        maps=stdscr.derwin(middle_h, right_w, middle_y, left_w + 1),
        events=stdscr.derwin(bottom_h, w, middle_y + middle_h, 0),
    )


def _make_full_win(stdscr: Any) -> Any | None:
    h, w = stdscr.getmaxyx()
    if h < 20 or w < 80:
        return None
    top = header_rows(w)
    return stdscr.derwin(h - top, w, top, 0)


def _draw_summary(win: Any, snap: TuiSnapshot) -> None:
    h, w = win.getmaxyx()
    _box(win, "Protection", accent=_CP_GREEN)
    _add(win, 1, 2, _display_mode(snap.attach_mode), _mode_attr(snap.attach_mode) | curses.A_BOLD)
    if h >= 6:
        x = 2
        targets = snap.attach_targets or [(snap.attach_target, snap.attach_mode)]
        for target, mode in targets:
            _add(win, 2, x, target, _mode_badge_attr(mode))
            x += len(target) + 1
    total = snap.rates.get("XDP_TOTAL", (None, None))[0]
    drop = snap.rates.get("XDP_DROP_TOTAL", (None, None))[0]
    columns = table_columns(w - 4, (Column("label", 10, 1), Column("value", 13, 1, True)))
    rate_y = 3 if h >= 6 else 2
    _add(win, rate_y, 2, table_line(columns, dict(label="Seen", value=f"{_number(total)} pps")), _color(_CP_CYAN))
    _add(win, rate_y + 1, 2, table_line(columns, dict(label="Drop", value=f"{_number(drop)} pps")), _color(_CP_RED) if drop else _color(_CP_MUTED))
    if h >= 8:
        ratio = drop / total * 100 if drop is not None and total and 0 <= drop <= total else None
        text = "--" if ratio is None else f"{ratio:.1f}%"
        _add(win, 5, 2, table_line(columns, dict(label="Drop ratio", value=text)), _color(_CP_RED) if ratio else _color(_CP_MUTED))
        tcp = sum(row[0] == "TCP" for row in snap.ports)
        udp = sum(row[0] == "UDP" for row in snap.ports)
        _add(win, 6, 2, table_line(columns, dict(label="Discovered" if snap.backend == "inactive" else "Ports",
                                              value=f"{tcp} TCP / {udp} UDP")), _color(_CP_MUTED))
    if h >= 10:
        cookie = "UNKNOWN" if snap.cookie_runtime is None else "ON" if snap.cookie_runtime[0] else "OFF"
        cookie_color = _CP_GREEN if cookie == "ON" else _CP_MUTED if cookie == "OFF" else _CP_YELLOW
        _add(win, 7, 2, table_line(columns, dict(label="SYN Cookie", value=cookie)), _color(cookie_color) | curses.A_BOLD)
    suppressed = _events_suppressed(snap)
    note = "packet records OFF" if suppressed else f"backend: {snap.backend}"
    _panel_footer(win, note, attr=_color(_CP_YELLOW if suppressed else _CP_MUTED))


def _draw_audit_page(stdscr: Any, snap: TuiSnapshot, cursor: int, last_error: str) -> None:
    win = _make_full_win(stdscr)
    if win is None:
        _add(stdscr, 0, 0, "terminal too small; need at least 80x20")
        stdscr.refresh()
        return
    label = "would allow / deny" if snap.policy_mode in {"audit", "observe"} else "allow / deny policy"
    _box(win, f"authorization audit  {sum(row['action'] == 'allow' for row in snap.audit_rows)} / {sum(row['action'] == 'drop' for row in snap.audit_rows)} {label}")
    columns = table_columns(win.getmaxyx()[1] - 4, (
        Column("action", 5, 0), Column("protocol", 5, 0), Column("endpoint", 18, 4),
        Column("zone", 8), Column("subject", 10, 3), Column("attribution", 8), Column("reason", 14, 4)))
    _add(win, 1, 2, table_line(columns, dict(action="act", protocol="proto", endpoint="bind/address:port",
                                          zone="zone", subject="subject", attribution="source", reason="reason")), _color(_CP_MUTED))
    visible = max(0, win.getmaxyx()[0] - 3)
    cursor = max(0, min(cursor, len(snap.audit_rows) - 1)) if snap.audit_rows else -1
    scroll = _port_window_start(cursor, len(snap.audit_rows), visible)
    for idx, row in enumerate(snap.audit_rows[scroll:scroll + visible], start=2):
        action = str(row["action"]).upper()
        attr = _color(_CP_GREEN) if action == "ALLOW" else _color(_CP_RED) | curses.A_BOLD
        if scroll + idx - 2 == cursor:
            attr = selected_attr() | curses.A_BOLD
        endpoint = f"{row['bind_scope']}/{row['address']}:{row['port']}"
        line = table_line(columns, dict(action=action, protocol=str(row["protocol"]).upper(), endpoint=endpoint,
                                        zone=str(row["zone"]), subject=str(row["subject"]),
                                        attribution=str(row["attribution"]), reason=str(row["reason"])))
        _add(win, idx, 2, line, attr)
    if len(snap.audit_rows) > visible:
        _add(win, win.getmaxyx()[0] - 1, 2,
             f" {scroll + 1}-{min(scroll + visible, len(snap.audit_rows))}/{len(snap.audit_rows)} ", _color(_CP_MUTED))
    stdscr.refresh()


def _draw_approvals_page(stdscr: Any, snap: TuiSnapshot, cursor: int, scroll: int, last_error: str) -> None:
    win = _make_full_win(stdscr)
    if win is None:
        _add(stdscr, 0, 0, "terminal too small; need at least 80x20")
        stdscr.refresh()
        return
    privileged = not snap.preview and os.geteuid() == 0
    _box(win, f"approval workflow  {'root actions enabled' if privileged else 'read-only'}")
    columns = table_columns(win.getmaxyx()[1] - 4, (
        Column("id", 4, 0, True), Column("status", 8), Column("protocol", 5, 0),
        Column("subject", 12, 3), Column("zone", 8), Column("ports", 12, 2), Column("reason", 16, 4)))
    _add(win, 1, 2, table_line(columns, dict(id="id", status="status", protocol="proto", subject="subject",
                                          zone="zone", ports="ports", reason="reason")), _color(_CP_MUTED))
    visible = max(0, win.getmaxyx()[0] - 3)
    rows = snap.approval_rows
    cursor = max(0, min(cursor, len(rows) - 1)) if rows else -1
    scroll = max(0, min(scroll, max(0, len(rows) - visible)))
    if cursor >= 0:
        if cursor < scroll:
            scroll = cursor
        elif cursor >= scroll + visible:
            scroll = cursor - visible + 1
    for idx, row in enumerate(rows[scroll:scroll + visible], start=2):
        status = str(row.get("status", "-"))
        attr = _color(_CP_YELLOW) if status == "pending" else curses.A_NORMAL
        if status in {"rejected", "revoked"}:
            attr = _color(_CP_RED)
        row_idx = scroll + idx - 2
        if row_idx == cursor:
            attr = (attr & ~curses.A_COLOR) | selected_attr() | curses.A_BOLD
        ports = ",".join(str(port) for port in row.get("ports", []))
        line = table_line(columns, dict(id=str(row["id"]), status=status, protocol=str(row["protocol"]).upper(),
                                        subject=str(row["subject"]), zone=str(row["zone"]), ports=ports, reason=str(row.get("reason", "-"))))
        _add(win, idx, 2, line, attr)
    if len(rows) > visible:
        _add(win, win.getmaxyx()[0] - 1, 2,
             f" {scroll + 1}-{min(scroll + visible, len(rows))}/{len(rows)} ", _color(_CP_MUTED))
    stdscr.refresh()


def _tui_prompt(stdscr: Any, label: str) -> str:
    stdscr.nodelay(False)
    curses.noecho()
    set_cursor(1)
    old_mouse_mask = 0
    try:
        _, old_mouse_mask = curses.mousemask(0)
    except curses.error:
        pass
    value = ""
    cursor = start = 0
    try:
        while True:
            h, w = stdscr.getmaxyx()
            stdscr.erase()
            if h < 7 or w < 20:
                _add(stdscr, 0, 0, "Resize to enter text · Esc cancels")
            else:
                _box(stdscr, "Input", focused=True)
                _add(stdscr, 1, 2, label, _color(_CP_MUTED))
                available = max(1, w - 5)
                start, occupied = cursor, 0
                while start > 0:
                    cells = _cells(value[start - 1])
                    if occupied + cells >= available:
                        break
                    occupied += cells
                    start -= 1
                _add(stdscr, 3, 2, _clip(value[start:], available + 1), selected_attr())
                _add(stdscr, 2, 2, "Enter confirm · Esc cancel · ←→ move · Ctrl-U clear", _color(_CP_MUTED))
                stdscr.move(3, min(w - 2, 2 + _cells(value[start:cursor])))
            stdscr.refresh()
            try:
                key = stdscr.get_wch()
            except curses.error:
                continue
            if key == curses.KEY_RESIZE:
                stdscr.clearok(True)
                continue
            if key == "\x1b":
                return ""
            if h < 7 or w < 20:
                continue
            if key in ("\n", "\r", curses.KEY_ENTER):
                return value.strip()
            if key in ("\b", "\x7f", curses.KEY_BACKSPACE) and cursor:
                value = value[:cursor - 1] + value[cursor:]
                cursor -= 1
            elif key == curses.KEY_DC:
                value = value[:cursor] + value[cursor + 1:]
            elif key == curses.KEY_LEFT:
                cursor = max(0, cursor - 1)
            elif key == curses.KEY_RIGHT:
                cursor = min(len(value), cursor + 1)
            elif key in (curses.KEY_HOME, "\x01"):
                cursor = 0
            elif key in (curses.KEY_END, "\x05"):
                cursor = len(value)
            elif key == "\x15":
                value = ""
                cursor = start = 0
            elif isinstance(key, str) and key.isprintable() and len(value) < 65536:
                value = value[:cursor] + key + value[cursor:]
                cursor += len(key)
    finally:
        curses.noecho()
        set_cursor(0)
        stdscr.timeout(POLL_DELAY_MS)
        if old_mouse_mask:
            curses.mousemask(old_mouse_mask)


def _port_key(row: tuple[str, int, str, str, str]) -> tuple[str, int]:
    return row[0], row[1]


def _filter_port_rows(
    rows: list[tuple[str, int, str, str, str]],
    proto_filter: str,
) -> list[tuple[str, int, str, str, str]]:
    if proto_filter not in {"TCP", "UDP"}:
        return rows
    return [row for row in rows if row[0] == proto_filter]


def _port_filter_title(proto_filter: str, observed: bool = False) -> str:
    label = proto_filter if proto_filter in ("TCP", "UDP") else "all"
    return f"discovered ports [{label}]" if observed else f"ports / services / limits [{label}]"


def _draw_ports(
    win: Any,
    rows: list[tuple[str, int, str, str, str]],
    port_marks: dict[tuple[str, int], tuple[str, float, tuple[str, int, str, str, str]]],
    proto_filter: str = "all",
    cursor: int = -1,
    event_dport_filter: int | None = None,
    focused: bool = False,
    excluded: tuple[int, int] = (0, 0),
    observed: bool = False,
    discovery_error: str = "",
) -> None:
    h, w = win.getmaxyx()
    title = _port_filter_title(proto_filter, observed)
    _box(win, title, focused=focused)
    interior = max(0, w - 4)
    with_limit = interior >= 44
    gap = 1 if interior < 64 else 2
    specs = [Column("proto", 3, 0), Column("port", 5, 0, True), Column("service", 8, 2), Column("process", 10, 3)]
    if with_limit:
        specs.append(Column("limit", 14, 2))
    columns = table_columns(interior, specs, gap=gap)
    header = table_line(columns, dict(proto="P", port="PORT", service="SERVICE",
                                     process="OWNER" if observed else "PROCESS", limit="LIMIT"), gap=gap)
    _add(win, 1, 2, header, _color(_CP_MUTED))
    now = time.monotonic()
    display_rows = list(rows)
    current_keys = {_port_key(row) for row in rows}
    removed_rows = [
        marked_row
        for key, (kind, expires_at, marked_row) in port_marks.items()
        if kind == "removed" and expires_at > now and key not in current_keys
    ]
    display_rows.extend(sorted(removed_rows, key=lambda row: (row[0], row[1])))
    display_rows = _filter_port_rows(display_rows, proto_filter)

    visible = max(0, h - 3)
    start = _port_window_start(cursor, len(display_rows), visible)
    if not display_rows and visible:
        message = "Discovery unavailable; see Audit." if observed and discovery_error else "No matching ports."
        _add(win, 2, 2, message, _color(_CP_MUTED))
    for idx, (proto, port, svc, proc, limit) in enumerate(display_rows[start:start + visible], start=2):
        mark = port_marks.get((proto, port))
        attr = curses.A_NORMAL
        if mark and mark[1] > now:
            if mark[0] == "added":
                attr = _color(_CP_YELLOW) | curses.A_BOLD
            elif mark[0] == "removed":
                attr = _color(_CP_RED) | curses.A_BOLD
        if focused and start + idx - 2 == cursor:
            attr = (attr & ~curses.A_COLOR) | selected_attr() | curses.A_BOLD
        if port == event_dport_filter:
            attr |= curses.A_BOLD
        line = table_line(columns, dict(proto=proto, port=str(port), service=svc, process=proc, limit=limit), gap=gap)
        _add(win, idx, 2, line, attr)
    excl_ports, excl_cidrs = excluded
    excl_parts = []
    if excl_ports:
        excl_parts.append(f"{excl_ports} port{'s' if excl_ports != 1 else ''}")
    if excl_cidrs:
        excl_parts.append(f"{excl_cidrs} src CIDR{'s' if excl_cidrs != 1 else ''}")
    footer = [f" {start + bool(display_rows)}-{min(start + visible, len(display_rows))}/{len(display_rows)} "]
    if observed:
        footer.append("· not filtering ")
    if w >= 100 and excl_parts:
        footer += [f"  excluded: {', '.join(excl_parts)}", "  (axdp exclude list)"]
    _add_whole(win, h - 1, 2, footer, _color(_CP_MUTED))


def _draw(
    stdscr: Any,
    snap: TuiSnapshot,
    relay: RelayClient,
    last_error: str,
    map_scroll: int,
    event_top: int,
    focus: str,
    port_marks: dict[tuple[str, int], tuple[str, float, tuple[str, int, str, str, str]]],
    wins: _WinSet | None,
    port_filter: str,
    page: str = "overview",
    reasons_scroll: int = 0,
    port_cursor: int = -1,
    event_dport_filter: int | None = None,
    event_filter_scroll: int = 0,
    audit_cursor: int = 0,
    approval_cursor: int = -1,
    geoip: GeoIPResolver | None = None,
    mouse_enabled: bool = False,
    handler_scroll: int = 0,
    map_bytes: bool = False,
    handler_cursor: int = -1,
    event_detail: bool = False,
    previous_network: NetworkMetrics | None = None,
    chart_frame: int = SCROLL_STEPS,
    map_highlight: str = "",
    all_handlers: bool = True,
) -> None:
    stdscr.erase()
    h, w = stdscr.getmaxyx()
    if h < 20 or w < 80:
        _add(stdscr, 0, 0, "Auto XDP · resize to at least 80x20")
        stdscr.refresh()
        return
    message = last_error if last_error != snap.protection_error else ""
    if not message and page == "audit":
        message = snap.audit_status
    timestamp = snap.status.removeprefix("updated ") if snap.status.startswith("updated ") else ""
    _draw_header(stdscr, snap, page, timestamp if len(timestamp) == 8 else _dt.datetime.now().strftime("%H:%M:%S"),
                 health_issues(snap, relay), focus=focus, filtered=event_dport_filter is not None,
                 detail=event_detail, map_bytes=map_bytes, all_handlers=all_handlers, message=message)
    maps_empty_reason = (f"{snap.policy_mode.upper()} mode: XDP inactive."
                         if snap.backend == "inactive" and snap.policy_mode in {"audit", "observe"} else "")
    if page == "audit":
        _draw_audit_page(stdscr, snap, audit_cursor, last_error)
        return
    if page == "approvals":
        _draw_approvals_page(stdscr, snap, approval_cursor, 0, last_error)
        return
    if page == "cookie":
        full_win = _make_full_win(stdscr)
        if full_win is None:
            _add(stdscr, 0, 0, "terminal too small; need at least 80x20")
        else:
            _draw_cookie(full_win, snap, relay, reasons_scroll, geoip)
        stdscr.refresh()
        return
    if page == "events":
        full_win = _make_full_win(stdscr)
        if full_win is None:
            _add(stdscr, 0, 0, "terminal too small; need at least 80x20")
        else:
            _draw_events(full_win, relay, snap, event_top, True,
                         dport_filter=event_dport_filter, filter_scroll=event_filter_scroll,
                         detail=event_detail, geoip=geoip)
        stdscr.refresh()
        return
    if page == "traffic":
        full_win = _make_full_win(stdscr)
        if full_win is None:
            _add(stdscr, 0, 0, "terminal too small; need at least 80x20")
            stdscr.refresh()
            return
        fh, fw = full_win.getmaxyx()
        top_h = max(8, int(fh * 0.60))
        bot_h = fh - top_h
        top_win = full_win.derwin(top_h, fw, 0, 0)
        _draw_top_traffic(top_win, relay, geoip)
        if bot_h >= 4:
            bot_win = full_win.derwin(bot_h, fw, top_h, 0)
            _draw_drop_reasons(bot_win, relay, reasons_scroll)
            if _events_suppressed(snap):
                note = " packet events suppressed (under-attack config) "
                bh, bw = bot_win.getmaxyx()
                _add(bot_win, bh - 1, max(0, bw - len(note) - 2), note,
                     _color(_CP_WHITE_ON_RED) | curses.A_BOLD)
        stdscr.refresh()
        return
    if page == "maps":
        full_win = _make_full_win(stdscr)
        if full_win is not None:
            _draw_maps(full_win, snap.maps, map_scroll, True, expanded=True, exact_bytes=map_bytes,
                       empty_reason=maps_empty_reason, highlight=map_highlight)
        stdscr.refresh()
        return
    if page == "handlers":
        full_win = _make_full_win(stdscr)
        if full_win is not None:
            draw_handlers(full_win, snap.handlers, handler_scroll, handler_cursor, show_all=all_handlers)
        stdscr.refresh()
        return
    if wins is None:
        _add(stdscr, 0, 0, "terminal too small; need at least 80x20")
        stdscr.refresh()
        return
    _draw_network(wins.network, snap.network, snap, previous=previous_network, step=chart_frame)
    _draw_summary(wins.summary, snap)
    _draw_maps(wins.maps, snap.maps, map_scroll, focus == "maps", empty_reason=maps_empty_reason)
    _draw_ports(wins.ports, snap.ports, port_marks, port_filter, cursor=port_cursor,
                event_dport_filter=event_dport_filter, focused=focus == "ports", excluded=snap.excluded,
                observed=snap.backend == "inactive", discovery_error=snap.audit_status)
    _draw_events(wins.events, relay, snap, event_top, focus == "events",
                 dport_filter=event_dport_filter, filter_scroll=event_filter_scroll, compact=True, geoip=geoip)
    stdscr.refresh()


def _curses_main(stdscr: Any, args: Any) -> int:
    set_cursor(0)
    _init_colors()
    stdscr.bkgd(" ", _color(_CP_TEXT))
    stdscr.nodelay(True)
    stdscr.timeout(POLL_DELAY_MS)
    mouse_enabled = _enable_mouse()
    copy_mode = False
    restore_mouse = False
    copy_follow_events = False
    resume_follow_events = False

    relay = RelayClient(args.socket, max_events=int(args.tui_max_events))
    geoip_error = ""
    try:
        geoip = GeoIPResolver.from_config(_load_toml(args.config))
    except ValueError as exc:
        geoip = GeoIPResolver.from_config({})
        geoip_error = f"GeoIP config: {exc}"
    page = _initial_tui_page(args)
    worker = SnapshotWorker(args)
    worker.start()
    map_scroll = 0
    map_bytes = False
    map_highlight = ""
    event_detail = False
    handler_scroll = 0
    handler_cursor = 0
    handler_page_active = False
    all_handlers = True
    event_top = 0
    previous_event_visible = 1
    focus = "ports"
    last_ports_snapshot_at = 0.0
    previous_port_rows: dict[tuple[str, int], tuple[str, int, str, str, str]] | None = None
    port_marks: dict[tuple[str, int], tuple[str, float, tuple[str, int, str, str, str]]] = {}
    port_filter = "all"
    reasons_scroll = 0
    port_cursor = 0
    event_dport_filter: int | None = None
    event_filter_scroll = 0
    audit_cursor = 0
    approval_cursor = 0
    ui_error = geoip_error
    # The complaint about a refused graph interval, and the message it replaced.
    graph_error: tuple[str, str] | None = None
    wins: _WinSet | None = None
    traffic_scroll = TrafficScroll()
    last_chart_frame = SCROLL_STEPS
    last_draw_at = 0.0
    last_draw_state: tuple[Any, ...] | None = None
    last_reviewed_fingerprint = ""
    displayed: TuiSnapshot | None = None
    displayed_page = ""
    displayed_filter = ""
    selection_notice = ""

    def _refresh_wins() -> bool:
        nonlocal wins, traffic_scroll
        h, w = stdscr.getmaxyx()
        if wins is not None and wins.h == h and wins.w == w:
            return False
        stdscr.clear()
        wins = _make_win_set(stdscr)
        traffic_scroll = TrafficScroll()
        return True

    _refresh_wins()

    try:
        while True:
            ui_dirty = False
            scroll_step = 1
            mouse: MouseAction | None = None
            ch = stdscr.getch()
            if ch != -1:
                selection_notice = ""
                if ch == 27 and not copy_mode:
                    ui_error, graph_error = "", None
                    ui_dirty = True
            if ch == curses.KEY_MOUSE and mouse_enabled:
                ui_dirty = _refresh_wins() or ui_dirty
                try:
                    _, mouse_x, mouse_y, _, mouse_state = curses.getmouse()
                    mouse = _mouse_action(stdscr, wins, page, mouse_x, mouse_y, mouse_state)
                except curses.error:
                    pass
                if mouse is not None and mouse.kind == "shortcut":
                    ch = mouse.key
            if ch in (ord("q"), ord("Q")):
                return 0
            if ch == curses.KEY_F2:
                if copy_mode:
                    copy_mode = False
                    mouse_enabled = _enable_mouse() if restore_mouse else False
                    resume_follow_events = copy_follow_events
                    last_draw_state = None
                elif mouse_enabled and not _disable_mouse():
                    ui_error = "Cannot release mouse; hold Shift and drag to select terminal text"
                else:
                    restore_mouse = mouse_enabled
                    mouse_enabled = False
                    copy_mode = True
                    copy_follow_events = (event_dport_filter is None and
                                          event_top >= _event_bottom_top(relay, previous_event_visible))
                ui_dirty = True
            if copy_mode and not ui_dirty and ch != curses.KEY_RESIZE:
                # Keep draining the bounded relay while leaving terminal selection
                # undisturbed. Only F2, quit and resize affect the frozen display.
                relay.poll()
                if relay.ports_dirty:
                    relay.ports_dirty = False
                    worker.wakeup()
                continue
            choice = None
            if ch in (ord("/"), ord("!")) and not copy_mode:
                if not handler_page_active:
                    worker.show_handlers(True)
                    handler_page_active = True
                choice = choose(stdscr, worker, relay, issues_only=ch == ord("!"))
                # Enter accepts a destination only. Never forward it to a form or approval.
                ch = -1
                ui_dirty = True
                _refresh_wins()
            if ch == curses.KEY_MOUSE and mouse_enabled:
                ch = -1
                if mouse is not None:
                    ui_dirty = True
                    if mouse.kind == "page":
                        page = mouse.target
                        if page in {"maps", "events"}:
                            focus = page
                        if page == "audit":
                            audit_cursor = 0
                        worker.show_approvals(page == "approvals")
                    elif mouse.kind == "focus":
                        focus = mouse.target
                    elif mouse.kind == "clear_filter":
                        event_dport_filter = None
                        event_filter_scroll = 0
                    elif mouse.kind == "handler":
                        handler_cursor = handler_scroll + mouse.index
                        ch = curses.KEY_ENTER if mouse.key == curses.KEY_ENTER else -1
                    elif mouse.kind == "scroll":
                        if page == "overview" or mouse.target in {"maps", "events"}:
                            focus = mouse.target
                        ch, scroll_step = mouse.key, 3
            if ch == curses.KEY_RESIZE:
                ui_dirty = _refresh_wins() or ui_dirty
            elif ch in (ord("t"), ord("T")):
                port_filter = "all" if port_filter == "TCP" else "TCP"
                ui_dirty = True
            elif ch in (ord("u"), ord("U")):
                port_filter = "all" if port_filter == "UDP" else "UDP"
                ui_dirty = True
            elif ch in (ord("a"), ord("A")):
                page = "audit"
                audit_cursor = 0
                worker.show_approvals(False)
                ui_dirty = True
            elif ch in (ord("p"), ord("P")):
                page = "approvals"
                approval_cursor = 0
                worker.show_approvals(True)
                ui_dirty = True
            elif ch in (ord("o"), ord("O")):
                page = "overview"
                worker.show_approvals(False)
                ui_dirty = True
            elif ch in (ord("c"), ord("C")):
                page = "cookie" if page != "cookie" else "overview"
                reasons_scroll = 0
                worker.show_approvals(False)
                ui_dirty = True
            elif ch in (ord("e"), ord("E")):
                page = "events" if page != "events" else "overview"
                focus = "events"
                worker.show_approvals(False)
                ui_dirty = True
            elif ch in (ord("m"), ord("M")):
                page = "maps" if page != "maps" else "overview"
                focus = "maps"
                worker.show_approvals(False)
                ui_dirty = True
            elif ch in (ord("h"), ord("H")):
                page = "handlers" if page != "handlers" else "overview"
                worker.show_approvals(False)
                ui_dirty = True
            elif ch in (ord("b"), ord("B")) and page == "maps":
                map_bytes = not map_bytes
                ui_dirty = True
            elif ch in (ord("d"), ord("D")) and page == "events":
                event_detail = not event_detail
                ui_dirty = True
            elif ch in (ord("v"), ord("V")):
                page = "traffic" if page != "traffic" else "overview"
                worker.show_approvals(False)
                ui_dirty = True
            if page == "handlers" and ch in (ord("f"), ord("F")):
                all_handlers = not all_handlers
                handler_scroll = handler_cursor = 0
                displayed = None
                ui_dirty = True
            snap, worker_error = worker.get()
            if choice is not None:
                target, shown = choice
                index = target.locate(shown, snap)
                if index < 0:
                    selection_notice = "Result changed during refresh. Search again."
                else:
                    page = target.page
                    worker.show_approvals(page == "approvals")
                    if page == "handlers":
                        all_handlers = True
                        handler_cursor, handler_scroll = index, 0
                    elif page == "audit":
                        audit_cursor = index
                    elif page == "approvals":
                        approval_cursor = index
                    elif page == "maps":
                        focus, map_scroll = "maps", index
                        map_highlight = target.title if target.index >= 0 else ""
                    elif page == "overview":
                        focus = "ports"
                        if target.index >= 0:
                            port_filter, port_cursor = "all", index
                            event_dport_filter, event_filter_scroll = snap.ports[index][1], 0
                    elif page == "events":
                        focus = "events"
                    elif page in {"traffic", "cookie"}:
                        reasons_scroll = 0
            if (page in {"handlers", "cookie"}) != handler_page_active:
                handler_page_active = page in {"handlers", "cookie"}
                worker.show_handlers(handler_page_active)
            if page == "overview" and ch in (ord("g"), ord("G")):
                answer = _tui_prompt(stdscr, f"Graph sample interval in seconds (currently {snap.network.interval:g}s)")
                if answer:
                    try:
                        worker.network.configure(interval=graph_interval_seconds(answer))
                    except ValueError as exc:
                        covered = graph_error[1] if graph_error and ui_error == graph_error[0] else ui_error
                        ui_error = str(exc)
                        graph_error = (ui_error, covered)
                    else:
                        snap, worker_error = worker.get()
                        # A valid interval withdraws that complaint only; any other message stays.
                        if graph_error and ui_error == graph_error[0]:
                            ui_error = graph_error[1]
                        graph_error = None
                ui_dirty = True
            if page == "audit" and snap.audit_fingerprint and not snap.audit_status \
                    and snap.audit_fingerprint != last_reviewed_fingerprint:
                try:
                    _mark_audit_reviewed(_audit_marker_path(args), snap.audit_fingerprint)
                    last_reviewed_fingerprint = snap.audit_fingerprint
                except OSError:
                    pass
            last_error = ui_error or worker_error
            now = time.monotonic()
            before_marks = set(port_marks)
            port_marks = {
                key: mark
                for key, mark in port_marks.items()
                if mark[1] > now
            }
            if set(port_marks) != before_marks:
                ui_dirty = True
            if snap.collected_at > last_ports_snapshot_at:
                current_port_rows = {_port_key(row): row for row in snap.ports}
                if previous_port_rows is not None:
                    expires_at = now + 2.0
                    previous_keys = set(previous_port_rows)
                    current_keys = set(current_port_rows)
                    for key in current_keys - previous_keys:
                        port_marks[key] = ("added", expires_at, current_port_rows[key])
                    for key in previous_keys - current_keys:
                        port_marks[key] = ("removed", expires_at, previous_port_rows[key])
                previous_port_rows = current_port_rows
                last_ports_snapshot_at = snap.collected_at
                ui_dirty = True
            content_height = wins.h - header_rows(wins.w) if wins is not None else 0
            table_visible = max(1, content_height - 3)
            if wins is not None:
                map_visible = table_visible if page == "maps" else max(1, wins.maps.getmaxyx()[0] - 3)
                event_height = content_height if page == "events" else wins.events.getmaxyx()[0]
                event_visible = max(1, _event_page_size(event_height, relay, compact=page != "events",
                    suppressed=_events_suppressed(snap), detail=event_detail, dport_filter=event_dport_filter,
                    geoip=geoip))
                if page in {"audit", "approvals"}:
                    event_visible = table_visible
            else:
                map_visible = 1
                event_visible = 1
            map_scroll_max = max(0, len(snap.maps) - map_visible)
            event_top = _resize_event_top(relay, previous_event_visible, event_visible, event_top)
            if resume_follow_events:
                event_top = _event_bottom_top(relay, event_visible)
                resume_follow_events = False
            previous_event_visible = event_visible
            if ch == 9 and page == "overview":
                if focus == "maps":
                    focus = "events"
                elif focus == "events":
                    focus = "ports"
                else:
                    focus = "maps"
                ui_dirty = True
            display_port_rows = _filter_port_rows(snap.ports, port_filter)
            # Reconcile with the last rendered frame, not an intermediate
            # collector sample. A keystroke belongs to what the operator saw.
            if displayed is not None and page == displayed_page and choice is None:
                changed = False
                if page == "handlers" and displayed.handlers is not snap.handlers:
                    idx = reselect("handlers", displayed.handlers.visible_rows(all_handlers),
                                   snap.handlers.visible_rows(all_handlers), handler_cursor)
                    changed = idx < 0
                    if not changed:
                        handler_cursor = idx
                elif page == "approvals" and displayed.approval_rows is not snap.approval_rows:
                    idx = reselect("approvals", displayed.approval_rows, snap.approval_rows, approval_cursor)
                    changed = idx < 0
                    if not changed:
                        approval_cursor = idx
                elif page == "audit" and displayed.audit_rows is not snap.audit_rows:
                    idx = reselect("audit", displayed.audit_rows, snap.audit_rows, audit_cursor)
                    changed = idx < 0
                    if not changed:
                        audit_cursor = idx
                elif page == "overview" and port_filter == displayed_filter and displayed.ports is not snap.ports:
                    idx = reselect("ports", _filter_port_rows(displayed.ports, port_filter), display_port_rows, port_cursor)
                    changed = idx < 0 and focus == "ports"
                    if idx >= 0:
                        port_cursor = idx
                if changed and (ch in (10, 13, curses.KEY_ENTER) or
                                page == "approvals" and ch in (ord("d"), ord("D"), ord("x"), ord("X"))):
                    selection_notice = "Selection changed during refresh. Review the new row and try again."
                    ch = -1
                    ui_dirty = True
            port_cursor = max(0, min(port_cursor, len(display_port_rows) - 1))
            approval_cursor = max(0, min(approval_cursor, len(snap.approval_rows) - 1)) if snap.approval_rows else -1
            audit_cursor = max(0, min(audit_cursor, len(snap.audit_rows) - 1)) if snap.audit_rows else -1
            if mouse is not None and mouse.kind in {"port", "port_events"} and wins is not None:
                visible = max(1, wins.ports.getmaxyx()[0] - 3)
                clicked = _port_window_start(port_cursor, len(display_port_rows), visible) + mouse.index
                focus = "ports"
                if 0 <= clicked < len(display_port_rows):
                    port_cursor = clicked
                    if mouse.kind == "port_events":
                        event_dport_filter = display_port_rows[clicked][1]
                        event_filter_scroll = 0
                        page, focus = "events", "events"
                        worker.show_approvals(False)
            elif mouse is not None and mouse.kind == "audit":
                clicked = _port_window_start(audit_cursor, len(snap.audit_rows), table_visible) + mouse.index
                if 0 <= clicked < len(snap.audit_rows):
                    audit_cursor = clicked
            elif mouse is not None and mouse.kind == "approval":
                clicked = _port_window_start(approval_cursor, len(snap.approval_rows), table_visible) + mouse.index
                if 0 <= clicked < len(snap.approval_rows):
                    approval_cursor = clicked
            if page == "audit" and ch in (10, 13, curses.KEY_ENTER):
                try:
                    if os.geteuid() != 0:
                        raise PermissionError("approval changes require root")
                    if audit_cursor < 0:
                        raise ValueError("no audit endpoint selected")
                    selected = snap.audit_rows[audit_cursor]
                    request = _audit_request(selected)
                    answer = _tui_prompt(stdscr, f"Approve {selected['subject']} {request['protocol']}/{selected['port']} zone={selected['zone']} (all addresses)? [y/N] ")
                    ui_error = _approve_audit_row(args, selected) if answer.lower() in {"y", "yes"} else "approval cancelled"
                except (ValueError, RuntimeError, OSError) as exc:
                    ui_error = str(exc)
                worker.wakeup()
                ui_dirty = True
            if page == "approvals" and ch in (10, 13, curses.KEY_ENTER, ord("d"), ord("D"), ord("x"), ord("X"), ord("n"), ord("N")):
                if os.geteuid() != 0:
                    ui_error = "approval changes require root"
                elif ch in (ord("n"), ord("N")):
                    try:
                        request_text = _tui_prompt(stdscr, "new request (subject zone proto port): ")
                        subject, zone, protocol, raw_port = request_text.split()
                        reason = _tui_prompt(stdscr, "request reason: ")
                        approvals.create_request(
                            approvals.store_path(args.run_state_dir), args.config,
                            subject=subject, zone=zone, protocol=protocol, ports=[int(raw_port)], reason=reason, actor="tui",
                        )
                        ui_error = "created approval request"
                    except (ValueError, RuntimeError, OSError) as exc:
                        ui_error = str(exc)
                    worker.wakeup()
                    ui_dirty = True
                elif approval_cursor < 0:
                    ui_error = "no approval request selected"
                else:
                    selected = snap.approval_rows[approval_cursor]
                    request_id = int(selected["id"])
                    try:
                        if ch in (10, 13, curses.KEY_ENTER):
                            ui_error = _approve_tui_request(args, selected)
                        elif ch in (ord("d"), ord("D")) and selected.get("status") == "pending":
                            reason = _tui_prompt(stdscr, "reject reason: ")
                            approvals.reject_request(approvals.store_path(args.run_state_dir), request_id, reason=reason, actor="tui")
                            ui_error = f"rejected request #{request_id}"
                        elif ch in (ord("x"), ord("X")) and selected.get("status") == "approved":
                            approvals.revoke_request(approvals.store_path(args.run_state_dir), args.config, request_id, actor="tui")
                            approvals.reload_daemon()
                            ui_error = f"revoked request #{request_id}"
                    except (ValueError, RuntimeError, OSError) as exc:
                        ui_error = str(exc)
                    worker.wakeup()
                    ui_dirty = True
            if ch in (10, 13, curses.KEY_ENTER):
                if page == "approvals":
                    pass
                elif page == "overview" and focus == "ports" and display_port_rows:
                    selected_port = display_port_rows[port_cursor][1]
                    if event_dport_filter == selected_port:
                        event_dport_filter = None
                    else:
                        event_dport_filter = selected_port
                        event_filter_scroll = 0
                    ui_dirty = True
                elif page in {"overview", "events"} and focus == "events" and event_dport_filter is not None:
                    event_dport_filter = None
                    ui_dirty = True
            if page == "handlers":
                handler_rows = snap.handlers.visible_rows(all_handlers)
                visible = max(1, handler_capacity(content_height))
                limit = max(0, len(handler_rows) - visible)
                if ch in (curses.KEY_UP, curses.KEY_DOWN, curses.KEY_PPAGE, curses.KEY_NPAGE):
                    step = visible if ch in (curses.KEY_PPAGE, curses.KEY_NPAGE) else scroll_step
                    handler_cursor += -step if ch in (curses.KEY_UP, curses.KEY_PPAGE) else step
                    ui_dirty = True
                handler_cursor = max(0, min(max(0, len(handler_rows) - 1), handler_cursor))
                handler_scroll = max(0, min(limit, max(handler_cursor - visible + 1, min(handler_scroll, handler_cursor))))
                if ch in (10, 13, curses.KEY_ENTER) and handler_rows:
                    try:
                        ui_error = edit_handler(stdscr, handler_rows[handler_cursor], handler_catalog.Context.from_args(args),
                                                _tui_prompt, observe=worker.observe_handlers, shown=worker.handlers)
                    except (OSError, RuntimeError, ValueError) as exc:
                        ui_error = str(exc)
                    if ui_error:
                        worker.refresh_handlers()
                    # An Apply in the form has already published the list it read back.
                    snap, worker_error = worker.get()
                    last_error = ui_error or worker_error
                    ui_dirty = True
                elif ch in (ord("i"), ord("I")):
                    try:
                        path = _tui_prompt(stdscr, "Install local .c/.o or package directory: ")
                        if path:
                            all_handlers = True
                            name = _tui_prompt(stdscr, "Module name (blank uses package/file name): ")
                            context = handler_catalog.Context.from_args(args)
                            module = install_handler(stdscr, context, Path(path), name, worker.observe_handlers)
                            row = HandlerRow("AVAILABLE", module.target, None, module.name, "available", source=module.path, module=module)
                            ui_error = edit_handler(stdscr, row, context, _tui_prompt, observe=worker.observe_handlers,
                                                    shown=worker.handlers,
                                                    message=f"Installed {module.id}; it is not loaded until you choose Apply.",
                                                    ) or f"Installed {module.id}."
                    except (OSError, RuntimeError, ValueError) as exc:
                        ui_error = str(exc)
                    stdscr.clearok(True)
                    worker.refresh_handlers()
                    snap, worker_error = worker.get()
                    last_error = ui_error or worker_error
                    ui_dirty = True
                elif ch in (ord("r"), ord("R")):
                    worker.refresh_handlers()
                    ui_dirty = True
            elif page == "audit":
                if ch == curses.KEY_UP:
                    audit_cursor = max(0, audit_cursor - scroll_step)
                    ui_dirty = True
                elif ch == curses.KEY_DOWN:
                    audit_cursor = min(len(snap.audit_rows) - 1, audit_cursor + scroll_step)
                    ui_dirty = True
                elif ch == curses.KEY_PPAGE:
                    audit_cursor = max(0, audit_cursor - max(1, event_visible))
                    ui_dirty = True
                elif ch == curses.KEY_NPAGE:
                    audit_cursor = min(len(snap.audit_rows) - 1, audit_cursor + max(1, event_visible))
                    ui_dirty = True
            elif page == "approvals":
                if ch == curses.KEY_UP:
                    approval_cursor = max(0, approval_cursor - scroll_step)
                    ui_dirty = True
                elif ch == curses.KEY_DOWN:
                    approval_cursor = min(len(snap.approval_rows) - 1, approval_cursor + scroll_step)
                    ui_dirty = True
                elif ch == curses.KEY_PPAGE:
                    approval_cursor = max(0, approval_cursor - max(1, event_visible))
                    ui_dirty = True
                elif ch == curses.KEY_NPAGE:
                    approval_cursor = min(len(snap.approval_rows) - 1, approval_cursor + max(1, event_visible))
                    ui_dirty = True
            elif page in {"traffic", "cookie"}:
                reasons_visible = (max(1, _cookie_capacity(content_height, snap)) if page == "cookie" else
                                   max(1, (content_height - max(8, int(content_height * 0.60)) - 3) // 2))
                if ch == curses.KEY_UP:
                    reasons_scroll = max(0, reasons_scroll - scroll_step)
                    ui_dirty = True
                elif ch == curses.KEY_DOWN:
                    reasons_scroll += scroll_step
                    ui_dirty = True
                elif ch == curses.KEY_PPAGE:
                    reasons_scroll = max(0, reasons_scroll - reasons_visible)
                    ui_dirty = True
                elif ch == curses.KEY_NPAGE:
                    reasons_scroll += reasons_visible
                    ui_dirty = True
                if page == "cookie":
                    reasons_scroll = min(reasons_scroll, cookie_scroll_limit(snap, content_height))
            elif focus == "ports":
                if ch == curses.KEY_UP:
                    port_cursor = max(0, port_cursor - scroll_step)
                    ui_dirty = True
                elif ch == curses.KEY_DOWN:
                    port_cursor = min(len(display_port_rows) - 1, port_cursor + scroll_step)
                    ui_dirty = True
            else:
                event_step = event_visible
                if (page == "events" and event_detail and event_dport_filter is None and wins is not None
                        and ch in (curses.KEY_PPAGE, curses.KEY_NPAGE)):
                    event_step = max(1, _event_page_size(content_height, relay, suppressed=_events_suppressed(snap),
                        detail=True, edge=event_top - relay.events_offset, backward=ch == curses.KEY_PPAGE,
                        geoip=geoip))
                if ch == curses.KEY_UP:
                    if focus == "events":
                        if event_dport_filter is not None:
                            event_filter_scroll = max(0, event_filter_scroll - scroll_step)
                        else:
                            event_top = max(relay.events_offset, event_top - scroll_step)
                    else:
                        map_scroll = max(0, map_scroll - scroll_step)
                    ui_dirty = True
                elif ch == curses.KEY_DOWN:
                    if focus == "events":
                        if event_dport_filter is not None:
                            event_filter_scroll += scroll_step
                        else:
                            event_top = min(_event_bottom_top(relay, event_visible), event_top + scroll_step)
                    else:
                        map_scroll = min(map_scroll_max, map_scroll + scroll_step)
                    ui_dirty = True
                elif ch == curses.KEY_PPAGE:
                    if focus == "events":
                        if event_dport_filter is not None:
                            event_filter_scroll = max(0, event_filter_scroll - event_visible)
                        else:
                            event_top = max(relay.events_offset, event_top - event_step)
                    else:
                        map_scroll = max(0, map_scroll - map_visible)
                    ui_dirty = True
                elif ch == curses.KEY_NPAGE:
                    if focus == "events":
                        if event_dport_filter is not None:
                            event_filter_scroll += event_visible
                        else:
                            event_top = min(_event_bottom_top(relay, event_visible), event_top + event_step)
                    else:
                        map_scroll = min(map_scroll_max, map_scroll + map_visible)
                    ui_dirty = True
            follow_events = event_top >= _event_bottom_top(relay, event_visible)
            relay_state_before = (relay.events_offset, relay.events_end, relay.status)
            relay.poll()
            if (relay.events_offset, relay.events_end, relay.status) != relay_state_before:
                ui_dirty = True
                if page == "events" and event_detail and event_dport_filter is None and wins is not None:
                    event_visible = max(1, _event_page_size(content_height, relay, detail=True,
                                                           suppressed=_events_suppressed(snap), geoip=geoip))
                    previous_event_visible = event_visible
            if relay.ports_dirty:
                relay.ports_dirty = False
                worker.wakeup()
                ui_dirty = True
            ui_dirty = _refresh_wins() or ui_dirty
            map_scroll = min(map_scroll, max(0, len(snap.maps) - map_visible))
            if follow_events:
                event_top = _event_bottom_top(relay, event_visible)
            else:
                event_top = _clamp_event_top(relay, event_visible, event_top)
            last_error = selection_notice or last_error
            draw_state = (
                snap.collected_at,
                id(snap.handlers),
                last_error,
                relay.events_offset,
                relay.events_end,
                relay.status,
                map_scroll,
                map_bytes,
                event_detail,
                handler_scroll,
                handler_cursor,
                event_top,
                focus,
                port_filter,
                page,
                reasons_scroll,
                port_cursor,
                event_dport_filter,
                event_filter_scroll,
                audit_cursor,
                approval_cursor,
                snap.audit_fingerprint,
                len(snap.approval_rows),
                wins.h if wins is not None else 0,
                wins.w if wins is not None else 0,
            )
            now = time.monotonic()
            live_chart = page == "overview" and wins is not None and not copy_mode
            new_reading = live_chart and snap.network is not traffic_scroll.current
            chart_frame = traffic_scroll.frame(snap.network if live_chart else None, now)
            poll_ms = POLL_DELAY_MS
            if live_chart:
                poll_ms = round(1000 * min(poll_ms / 1000, snap.network.interval))
                if chart_frame < SCROLL_STEPS:
                    poll_ms = min(poll_ms, SCROLL_FRAME_MS)
            stdscr.timeout(poll_ms)
            if ui_dirty or draw_state != last_draw_state or now - last_draw_at >= TUI_IDLE_REDRAW_INTERVAL:
                _draw(stdscr, snap, relay, last_error, map_scroll, event_top, focus, port_marks, wins, port_filter, page, reasons_scroll, port_cursor, event_dport_filter, event_filter_scroll, audit_cursor, approval_cursor, geoip, mouse_enabled,
                      handler_scroll=handler_scroll, map_bytes=map_bytes, handler_cursor=handler_cursor,
                      event_detail=event_detail, previous_network=traffic_scroll.previous, chart_frame=chart_frame,
                      map_highlight=map_highlight, all_handlers=all_handlers)
                displayed, displayed_page, displayed_filter = snap, page, port_filter
                if copy_mode:
                    _draw_copy_bar(stdscr)
                    stdscr.refresh()
                last_draw_at = now
                last_draw_state = draw_state
            elif live_chart and wins is not None and (new_reading or chart_frame != last_chart_frame):
                _draw_network(wins.network, snap.network, snap, previous=traffic_scroll.previous, step=chart_frame)
                wins.network.refresh()
            last_chart_frame = chart_frame
    finally:
        _disable_mouse()
        worker.stop()
        relay.close()
        geoip.close()


def _check_terminal() -> None:
    """Refuse a terminal curses cannot drive, saying what to change.

    Left to curses these end as a bare error, or as an unreadable stream on a
    terminal that cannot move its cursor.
    """
    # Only the output: curses takes keys from a pipe as well as from a terminal.
    if not os.isatty(1):
        raise RuntimeError("TUI requires an interactive terminal: stdout is not a terminal")
    term = os.environ.get("TERM", "")
    hint = "set TERM to your terminal's type (TERM=vt100 suits most serial consoles)"
    try:
        curses.setupterm(term=term or "unknown", fd=1)
    except curses.error as exc:
        raise RuntimeError(f"TUI cannot start: curses has no usable description of TERM={term or '(unset)'}; {hint}") from exc
    if curses.tigetstr("cup") is None:
        raise RuntimeError(f"TUI cannot start: TERM={term} cannot position the cursor; {hint}")


def run_tui(args: Any) -> int:
    if getattr(args, "graph_interval", None) is not None:
        args.graph_interval = graph_interval_seconds(args.graph_interval)
    if os.name != "posix":
        raise RuntimeError("TUI requires a POSIX terminal")
    _check_terminal()
    use_ascii_glyphs(ascii_glyphs_wanted())
    rb_cfg = _ringbuf_cfg(args.config)
    if not args.socket:
        args.socket = str(rb_cfg.get("socket_path", DEFAULT_SOCKET))
    args.tui_max_events = _positive_int(
        getattr(args, "tui_max_events", None) or rb_cfg.get("tui_max_events", DEFAULT_TUI_MAX_EVENTS),
        DEFAULT_TUI_MAX_EVENTS,
    )
    try:
        return curses.wrapper(_curses_main, args)
    except Interrupted as exc:
        # Ctrl-C came while a handler change ran and the screen that showed it
        # is gone: say how the change ended. The caller then ends the session
        # as it does for Ctrl-C at any other moment (`axdp tui` exits 130).
        if exc.ending:
            print(f"Interrupted. {exc.ending}", file=sys.stderr)
        raise
    except curses.error as exc:
        raise RuntimeError(f"TUI stopped on a terminal error: {exc}") from exc
