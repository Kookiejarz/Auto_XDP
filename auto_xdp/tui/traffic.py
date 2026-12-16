"""Traffic, event and cookie views; rendering never reads kernel maps."""
from __future__ import annotations

import datetime as _dt
import re
from collections.abc import Collection, Iterable
from typing import Any

from auto_xdp.admin.formatting import human_bytes
from auto_xdp.telemetry.geoip import GeoIPResolver
from auto_xdp.telemetry.relay_client import RelayClient
from auto_xdp.telemetry.events import describe_reason
from auto_xdp.telemetry.traffic import _collect_top_traffic, _event_bytes, cookie_counters, counter_value, event_time
from auto_xdp.tui.services import EventServices
from auto_xdp.tui.layout import Column, table_columns, table_line
from auto_xdp.tui.widgets import _add, _add_whole, _box, _color, _CP_MUTED, _CP_GREEN, _CP_RED

# A database build time as GeoIPResolver reports it, an ISO 8601 timestamp.
_BUILD_TIME = re.compile(r"(\d{4}-\d{2}-\d{2})T[0-9:.+-]+")


def _event_bottom_top(relay: RelayClient, visible: int) -> int:
    return max(relay.events_offset, relay.events_end - visible)


def _clamp_event_top(relay: RelayClient, visible: int, top: int) -> int:
    return max(relay.events_offset, min(top, _event_bottom_top(relay, visible)))


def _resize_event_top(relay: RelayClient, old_visible: int, visible: int, top: int) -> int:
    if top >= _event_bottom_top(relay, old_visible):
        return _event_bottom_top(relay, visible)
    return _clamp_event_top(relay, visible, top)


def _event_window(relay: RelayClient, visible: int, top: int) -> tuple[int, int, list[dict[str, Any]]]:
    top = _clamp_event_top(relay, visible, top)
    start = max(0, top - relay.events_offset)
    return top, start, relay.events[start:start + visible] if visible else []


def _events_suppressed(snap: Any) -> bool:
    enabled = getattr(snap, "packet_events_enabled", None)
    return enabled is False or (enabled is None and snap.under_attack)


def _only_socket_events(relay: RelayClient) -> bool:
    return all(event.get("type") == "port_change" for event in relay.events)


def _located(geoip: GeoIPResolver | None) -> tuple[str, ...]:
    """The GeoIP databases there are to ask. With none, as shipped, nothing about location is drawn."""
    return geoip.databases if geoip is not None else ()


def _text(event: dict[str, Any], key: str, default: str = "-") -> str:
    """A field as text; a relay that sends null says no more than one that leaves the field out."""
    value = event.get(key)
    return default if value is None else str(value)


def _detail_height(event: dict[str, Any], located: bool = False) -> int:
    if event.get("type") == "port_change":
        return 1
    # The record, its two endpoints and the reason; the source network where a database can name it.
    return 5 if located else 4


def _event_capacity(height: int, compact: bool = False, *, suppressed: bool = False,
                    port_only: bool = False, detail: bool = False,
                    records: Iterable[dict[str, Any]] | None = None, located: bool = False) -> int:
    notice = (1 if compact else 2) if suppressed else 0
    lines = max(0, height - 3 - notice)
    if not detail or compact or port_only:
        return lines
    if records is None:
        return lines // _detail_height({}, located)
    count = 0
    for event in records:
        lines -= _detail_height(event, located)
        if lines < 0:
            break
        count += 1
    return count


def _event_page_size(height: int, relay: RelayClient, *, compact: bool = False, suppressed: bool = False,
                     detail: bool = False, dport_filter: int | None = None, edge: int | None = None,
                     backward: bool = True, geoip: GeoIPResolver | None = None) -> int:
    """Count complete records from an edge of the page. Filters include only packets."""
    records: Iterable[dict[str, Any]] | None = None
    if detail and not compact and dport_filter is None:
        if backward:
            end = len(relay.events) if edge is None else edge
            indices = range(end - 1, -1, -1)
        else:
            indices = range(edge or 0, len(relay.events))
        records = (relay.events[i] for i in indices)
    return _event_capacity(height, compact, suppressed=suppressed, detail=detail, records=records,
                           located=bool(_located(geoip)))


def _event_columns(width: int, located: Collection[str] = ()) -> list[tuple[Column, int]]:
    # Keep the IPv4 source/port and the policy reason readable as extra fields appear.
    country = width >= 80 and "country" in located
    # At the narrowest width the country code is paid for by the verdict and the service.
    tight = width < 80 or country and width < 84
    specs = [Column("time", 8, 0), Column("verdict", 4 if tight else 5, 0), Column("proto", 6 if width >= 100 else 5, 0),
             Column("source", 21 if width >= 80 else 16, 4)]
    if country:
        specs.append(Column("country", 2, 0))
    if width >= 136 and "asn" in located:
        specs.append(Column("asn", 12, 0))
    if width >= 112:
        specs.append(Column("destination", 15, 4))
    specs.extend((Column("port", 5, 0, True), Column("service", 5 if country and width < 84 else 7, 2, True)))
    if width >= 96:
        specs.append(Column("bytes", 10, 0, True))  # Packet length is a u32.
    if width >= 80:
        specs.append(Column("reason", 19, 3, True))
    return table_columns(width - 4, specs, gap=1)


def _socket_columns(width: int, compact: bool) -> list[tuple[Column, int]]:
    specs = [Column("time", 8, 0), Column("event", 14, 0), Column("proto", 6, 0),
             Column("port", 11, right=True), Column("service", 18, 3, True)]
    if width >= 110:
        specs.append(Column("identity", 16, 2))
    return table_columns(width - 4, specs, gap=1 if compact else 2)


def _endpoint(address: Any, port: Any, proto: str) -> str:
    host = str(address or "?")
    if proto.upper() not in {"TCP", "UDP", "SCTP"}:
        return host
    host = f"[{host}]" if ":" in host else host
    return f"{host}:{port if port is not None else '?'}"


def _draw_packet_details(win: Any, y: int, ev: dict[str, Any], service: str,
                         length: int | None, location: dict[str, Any] | None) -> None:
    muted = _color(_CP_MUTED)
    proto = _text(ev, "proto", "")
    src = _endpoint(ev.get("src"), ev.get("sport"), proto)
    dst = _endpoint(ev.get("dst"), ev.get("dport"), proto)
    size = f"{length} B" if length is not None else "?"
    _add(win, y, 2, f"src={src}  if={_text(ev, 'ifindex', '?')} len={size}", muted)
    _add(win, y + 1, 2, f"dst={dst}  service(current)={service}", muted)
    y += 2
    if location is not None:
        network = (location.get("country_name") or location.get("country_code"),
                   f"AS{location['asn']}" if location.get("asn") is not None else None,
                   location.get("network"), location.get("as_org"))
        origin = " · ".join(str(value) for value in network if value) or location.get("status") or "unavailable"
        _add(win, y, 2, f"Source network  {origin}", muted)
        y += 1
    description = ev.get("reason_detail") or describe_reason(_text(ev, "reason", "unknown"))
    _add(win, y, 2, f"Reason  {description}", muted)


def _draw_event_row(win: Any, i: int, ev: dict[str, Any], compact: bool = False,
                    service: str = "unknown", detail: bool = False, *, columns: list[tuple[Column, int]] | None = None,
                    geoip: GeoIPResolver | None = None) -> None:
    ts = event_time(ev)
    tstr = _dt.datetime.fromtimestamp(ts).strftime("%H:%M:%S") if ts else "--:--:--"
    if ev.get("type") == "port_change":
        family = ev.get("family")
        protocol = _text(ev, "proto").upper() + (str(family) if family in (4, 6) else "?")
        action = _text(ev, "action", "change")
        known = ev.get("seq") is not None and ev.get("session_id") is not None
        identity = f"id={str(ev['session_id'])[:6]}:{ev['seq']}" if known else ""
        if columns is not None and any(col.key == "verdict" for col, _ in columns):
            values = dict(time=tstr, verdict="SOCK", proto=protocol, port=_text(ev, "port"),
                          service=service, reason=f"{action} {identity}" if not compact and identity else f"SOCKET {action}")
            _add(win, i, 2, table_line(columns, values, gap=1))
            return
        if columns is None:
            columns = _socket_columns(win.getmaxyx()[1], compact)
        _add(win, i, 2, table_line(columns, dict(time=tstr, event=f"SOCKET {action}", proto=protocol,
                                                port=f"local:{_text(ev, 'port')}", service=f"svc(current)={service}",
                                                identity=identity or "id=unknown"),
                                   gap=1 if compact else 2))
        return
    verdict = _text(ev, "verdict")
    attr = _color(_CP_GREEN) if verdict == "ALLOW" else _color(_CP_RED)
    source = f"{ev.get('src') or '-'}/{_text(ev, 'sport')}"
    located = _located(geoip)
    if columns is None:
        columns = _event_columns(win.getmaxyx()[1], located)
    sizes = {column.key: size for column, size in columns}
    length = _event_bytes(ev)
    expanded = detail and not compact
    # Only an address whose location has somewhere to be shown is looked up.
    wanted = expanded or any(kind in sizes for kind in located)
    location = geoip.lookup(ev["src"]) if geoip is not None and located and wanted and ev.get("src") else {}
    values = dict(time=tstr, verdict="PASS" if verdict == "ALLOW" and (compact or sizes["verdict"] < len(verdict)) else verdict,
                  proto=_text(ev, "proto"), source=source, destination=str(ev.get("dst") or "-"),
                  country=location.get("country_code") or "-", asn=f"AS{location['asn']}" if location.get("asn") is not None else "-",
                  port=_text(ev, "dport"), service="?" if service == "unknown" and sizes["service"] < len(service) else service,
                  bytes=str(length) if length is not None else "-", reason=_text(ev, "reason", "unknown"))
    _add(win, i, 2, table_line(columns, values, gap=1), attr)
    if expanded:
        _draw_packet_details(win, i + 1, ev, service, length, location if located else None)


def _draw_events(win: Any, relay: RelayClient, snap: Any, top: int, focused: bool,
                 dport_filter: int | None = None, filter_scroll: int = 0,
                 compact: bool = False, detail: bool = False, *, geoip: GeoIPResolver | None = None) -> None:
    height, width = win.getmaxyx()
    services = EventServices(snap)
    suppressed = _events_suppressed(snap)
    port_only = _only_socket_events(relay)
    expanded = detail and not compact and not port_only
    located = _located(geoip)
    visible = _event_page_size(height, relay, compact=compact, suppressed=suppressed,
                               detail=expanded, dport_filter=dport_filter, geoip=geoip)
    notice = (1 if compact else 2) if suppressed else 0
    title = "Recent events" if compact else "Packet events"
    if port_only:
        title += " / SOCKET EVENTS · global trace"
    if dport_filter is not None:
        title += f" / port {dport_filter}"
        if not compact:
            title += " (click to clear)"
    _box(win, title, focused=focused)
    if port_only:
        columns = _socket_columns(width, compact)
        header = table_line(columns,
                            dict(time="TIME", event="SOCKET EVENT", proto="PROTO", port="LOCAL PORT",
                                 service="SERVICE (CURRENT)", identity="HISTORY ID"), gap=1 if compact else 2)
    else:
        columns = _event_columns(width, located)
        service_width = next(size for column, size in columns if column.key == "service")
        header = table_line(columns, dict(time="TIME", verdict="ACT", proto="PROTO", source="SOURCE",
                                          country="CC", asn="ASN", destination="DESTINATION", port="PORT",
                                          service="SERVICE" if service_width >= len("SERVICE") else "SVC", bytes="BYTES",
                                          reason="REASON"), gap=1)
    if suppressed:
        reason = "under_attack=true" if snap.under_attack else "runtime flag"
        notice_text = (f"Packet records OFF ({reason})" if getattr(snap, "packet_events_enabled", None) is False
                       else "Config: records OFF; runtime unknown")
        _add(win, 1, 2, notice_text, _color(_CP_MUTED))
        if not compact:
            hint = ("Counters remain live. Enable records: axdp under-attack off" if snap.under_attack
                    else "Counters remain live; packet recording is disabled by the runtime flag.")
            _add(win, 2, 2, hint, _color(_CP_MUTED))
    _add(win, 1 + notice, 2, header, _color(_CP_MUTED))
    if dport_filter is not None:
        tag = "FILTER"
        filtered = [ev for ev in relay.events if ev.get("type") != "port_change"
                    and str(ev.get("dport")) == str(dport_filter)]
        start = max(0, min(filter_scroll, max(0, len(filtered) - visible)))
        events = filtered[start:start + visible]
        footer = f"{len(filtered)} retained matches  enter:clear filter  {relay.status}"
    else:
        _, start, events = _event_window(relay, visible, top)
        follow = top >= _event_bottom_top(relay, visible)
        if expanded and not follow:
            count = _event_page_size(height, relay, suppressed=suppressed, detail=True, edge=start, backward=False,
                                     geoip=geoip)
            events = relay.events[start:start + count]
        tag = "LIVE" if follow else "PAUSED"
        footer = f"{start + bool(events)}-{start + len(events)}/{len(relay.events)} [{tag}] {relay.status}"
    y = 2 + notice
    for ev in events:
        _draw_event_row(win, y, ev, compact, services.label(ev), expanded, columns=columns, geoip=geoip)
        y += _detail_height(ev, bool(located)) if expanded else 1
    if not events and y < height - 1:
        message = ("No retained packet records match this port." if dport_filter is not None
                   else "No records retained; packet recording is OFF." if suppressed
                   else "No records retained; waiting for relay samples.")
        _add(win, 2 + notice, 2, message, _color(_CP_MUTED))
    if suppressed:
        footer = f"{tag} · packet records OFF · counters live"
    else:
        footer += " · service=current inventory"
    if not compact and not port_only:
        footer = ("d one line · " if expanded else "d details · ") + footer
    _add(win, height - 1, 2, footer, _color(_CP_MUTED))


def _draw_drop_reasons(win: Any, relay: RelayClient, scroll: int = 0) -> None:
    rows = sorted(relay.reason_totals.items(), key=lambda item: (-item[1], item[0]))
    total = sum(count for _, count in rows)
    _box(win, f"DROP reasons: {total} retained events")
    columns = table_columns(win.getmaxyx()[1] - 4, (Column("reason", 28, 4), Column("count", 7, 1, True), Column("percent", 6, 1, True)))
    _add(win, 1, 2, table_line(columns, dict(reason="REASON / description below", count="EVENTS", percent="SHARE")), _color(_CP_MUTED))
    visible = max(0, (win.getmaxyx()[0] - 3) // 2)
    scroll = max(0, min(scroll, max(0, len(rows) - visible)))
    for idx, (reason, count) in enumerate(rows[scroll:scroll + visible]):
        _add(win, 2 + idx * 2, 2, table_line(columns, dict(reason=reason, count=str(count), percent=f"{count / total * 100:.1f}")),
             _color(_CP_RED))
        _add(win, 3 + idx * 2, 3, describe_reason(reason), _color(_CP_MUTED))
    if not rows:
        _add(win, 2, 1, "No DROP samples retained; this does not establish absence of drops.")
    _add(win, win.getmaxyx()[0] - 1, 2,
         f"{scroll + bool(rows)}-{min(scroll + visible, len(rows))}/{len(rows)} reasons  arrows:scroll  c:cookie / health",
         _color(_CP_MUTED))


def _draw_top_traffic(win: Any, relay: RelayClient, geoip: Any = None) -> None:
    _box(win, "retained event samples by source ip / protocol / port")
    h, w = win.getmaxyx()
    digits = len(str(relay.max_events))
    # The address takes the spare width so the five metrics stay together as the terminal grows.
    columns = table_columns(w - 4, (
        Column("ip", 20), Column("proto", 6, 0), Column("port", 5, 0, True),
        Column("count", max(6, digits), 0, True), Column("verdicts", max(7, 2 * digits + 1), 0, True),
        Column("bytes", 11, 0, True),
    ), gap=1)
    labels = dict(ip="SOURCE IP", proto="PROTO", port="PORT", count="EVENTS", verdicts="A/D", bytes="BYTES*")
    _add(win, 1, 2, table_line(columns, labels, gap=1), _color(_CP_MUTED))
    rows = _collect_top_traffic(relay.events, limit=max(0, (h - 4) // 2))
    located = _located(geoip)
    db_updated = "unknown"
    for idx, row in enumerate(rows):
        tstr = _dt.datetime.fromtimestamp(row.last_seen).strftime("%H:%M:%S") if row.last_seen else "-"
        bytes_text = "unknown" if row.bytes_ is None else human_bytes(row.bytes_)
        attr = _color(_CP_RED) if row.drops else _color(_CP_GREEN)
        values = dict(ip=row.ip, proto=row.proto, port=str(row.port), count=str(row.packets),
                      verdicts=f"{row.allows}/{row.drops}", bytes=bytes_text)
        _add(win, 2 + idx * 2, 2, table_line(columns, values, gap=1), attr)
        evidence = "cookie verified" if row.cookie_verified else "unverified source"
        detail = f"{tstr} | len {row.bytes_events}/{row.packets} | {evidence}"
        if located:
            loc = geoip.lookup(row.ip)
            db_updated = str(loc.get("db_updated_at") or db_updated)
            country = str(loc.get("country_code") or "unknown")
            asn = f"AS{loc['asn']}" if loc.get("asn") is not None else "ASN unknown"
            org = str(loc.get("as_org") or loc.get("status") or "GeoIP unavailable")
            detail = f"{country} {asn} | {detail} | {org}"
        _add(win, 3 + idx * 2, 2, detail, _color(_CP_MUTED))
    _add(win, h - 2, 2, f"{len(relay.events)} retained; A/D=ALLOW/DROP; bytes* recorded only; len=coverage", _color(_CP_MUTED))
    footer = [f"GeoIP: {getattr(geoip, 'status', 'unavailable')}"]
    if located:
        # The day a database was built tells whether it is stale, and two of them fit 80 columns.
        footer.append("; DB updated: " + _BUILD_TIME.sub(r"\1", db_updated))
    _add_whole(win, h - 1, 2, footer, _color(_CP_MUTED))


def _draw_cookie(win: Any, snap: Any, relay: RelayClient, scroll: int = 0,
                 geoip: Any = None) -> None:
    """Counters are cumulative diagnostics, not packet totals or accept counts."""
    _box(win, "SYN cookie / observation health")
    h, w = win.getmaxyx()
    configured = getattr(snap, "cookie_configured", None)
    configured_text = "unknown" if configured is None else "enabled" if configured else "disabled"
    runtime = getattr(snap, "cookie_runtime", None)
    actual = "unknown" if runtime is None else "enabled" if runtime[0] else "disabled"
    _add(win, 1, 1, f"Cookie: runtime={actual}; configured={configured_text}; backend={snap.backend}")
    if runtime is None:
        runtime_text = "Runtime map unavailable; configuration does not prove active protection."
    else:
        adaptive = getattr(snap, "cookie_adaptive", None)
        mode = "nominal" if adaptive is None else "adaptive" if adaptive else "static"
        runtime_text = (f"Auto {mode}  challenge {'<=' if adaptive else ''}{runtime[1]}%  "
                        f"shed {runtime[2]}%  ACK {runtime[3]}/s  cooldown {runtime[4] / 1e9:g}s")
    _add(win, 2, 1, runtime_text)
    _add(win, 3, 1, "VALID != application accept; handoff success = request assigned, not accepted.", _color(_CP_MUTED))
    columns = table_columns(w - 4, (Column("name", 42, 4), Column("count", 10, 1, True), Column("rate", 12, 1, True)))
    _add(win, 4, 2, table_line(columns, dict(name="COUNTER (overlapping; do not sum)", count="COUNT", rate="RATE")), _color(_CP_MUTED))
    rows = cookie_counters(snap.stats)
    visible = max(0, h - 11)
    scroll = max(0, min(scroll, max(0, len(rows) - visible)))
    for idx, (name, count, rate) in enumerate(rows[scroll:scroll + visible], start=5):
        _add(win, idx, 2, table_line(columns, dict(name=name, count=str(count) if count is not None else "unknown", rate=rate)))
    def metrics(y: int, prefix: str, items: list[str]) -> None:
        _add(win, y, 1, prefix, _color(_CP_MUTED))
        fields = table_columns(w - len(prefix) - 4, [Column(str(index), len(item)) for index, item in enumerate(items)])
        _add(win, y, len(prefix) + 2, table_line(fields, {str(index): item for index, item in enumerate(items)}))
    # Drop and allow events have separate per-CPU budgets; this line accounts for both.
    limited = [counter_value(snap.stats, name) for name in ("EVENT_RATE_LIMITED", "EVENT_ALLOW_RATE_LIMITED")]
    metrics(h - 6, "BPF events:", [
        f"{label}={counter_value(snap.stats, name)}" for label, name in (
            ("emitted", "EVENT_EMITTED"), ("lost", "EVENT_LOST"), ("suppressed", "EVENT_SUPPRESSED"))
    ] + ["rate-limited=" + ("unknown" if "unknown" in limited else str(sum(map(int, limited))))])
    health = relay.telemetry_status
    metrics(h - 5, "Relay:", [
        f"{label}={health.get(name, 'unknown')}" for label, name in (
            ("decoded", "decoded_events"), ("queue loss", "queue_dropped"), ("invalid", "invalid_records"))])
    metrics(h - 4, "Relay:", [
        f"{label}={health.get(name, 'unknown')}" for label, name in (
            ("depth", "queue_depth"), ("retained", "retained_events"), ("port loss", "port_events_dropped"),
            ("disconnects", "client_disconnects"))])
    note = "packet records OFF; counters remain live" if _events_suppressed(snap) else relay.status
    history = str(relay.history_available) if relay.history_available is not None else "unknown"
    replay = "replay truncated" if relay.history_truncated else "bounded sample"
    _add(win, h - 3, 1, f"{note}; history available={history}; {replay}", _color(_CP_MUTED))
    _add(win, h - 2, 1, f"GeoIP: {getattr(geoip, 'status', 'unavailable')}; location estimates do not identify attackers.", _color(_CP_MUTED))
    _add(win, h - 1, 2,
         f"{scroll + bool(rows)}-{min(scroll + visible, len(rows))}/{len(rows)}  arrows:scroll  v:samples o:overview q:quit",
         _color(_CP_MUTED))
