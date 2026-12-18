"""nftables fallback backend.

The fallback shares Auto XDP's desired policy model, but applies it as one
versioned nftables transaction.  A complete replacement avoids transient
half-applied policy when ports, ACLs, and rate limits change together.
"""
from __future__ import annotations

from dataclasses import replace
import ipaddress
import json
import logging
import math
import re
import shutil
import subprocess
from typing import cast

from auto_xdp import config as cfg
from auto_xdp.backends.base import BackendStatus, PortBackend
from auto_xdp.bpf.maps import NFT_SUSPENSION_COMMENT, render_nft_ports, run_nft as _run_nft
from auto_xdp.state import (AppliedState, BackendProjection, DesiredState, ObservedState, ReconcilePlan,
                            ApplyResult, ApplyOperation, ApplyFailure, endpoint_scope,
                            project_endpoint_policies)

log = logging.getLogger(__name__)

_NFT_SCHEMA_MARKER = "policy_schema_v2"
# The bogon filter treats two kinds of source differently (bpf/include/trust_acl.h
# holds the XDP copy). Martian sources can never be a legitimate peer on the
# wire and are always dropped. Private and otherwise reserved sources are
# dropped only when they start a conversation, unless the operator trusts them.
_MARTIAN_V4 = (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
)
_BOGON_V4 = (
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
)
_MARTIAN_V6 = (
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "ff00::/8",
)
_BOGON_V6 = (
    "fc00::/7",
    "fe80::/10",
)


def has_policy_schema(body: str, *required_sets: str) -> bool:
    declarations = set(re.findall(r"^[ \t]*(set|chain)[ \t]+(\w+)[ \t]*\{", body, re.MULTILINE))
    return ("chain", "input") in declarations and all(
        ("set", name) in declarations for name in (_NFT_SCHEMA_MARKER, *required_sets)
    )


def _set_block(name: str, value_type: str, elements: list[str], *, interval: bool = False) -> str:
    lines = [f"    set {name} {{", f"        type {value_type}"]
    if interval:
        lines.append("        flags interval")
    if elements:
        lines.append(f"        elements = {{ {', '.join(elements)} }}")
    lines.append("    }")
    return "\n".join(lines)


def _rate(value: int | float) -> int:
    return max(1, int(math.ceil(value)))


def _prefix_mask(family: int, prefix: int) -> str:
    bits = 32 if family == 4 else 128
    prefix = max(0, min(bits, prefix))
    network = ipaddress.ip_network(f"0.0.0.0/{prefix}" if family == 4 else f"::/{prefix}")
    return str(network.netmask)


def _collapse_cidrs(cidrs: list[str]) -> list[str]:
    networks = [ipaddress.ip_network(cidr) for cidr in cidrs]
    v4 = [network for network in networks if isinstance(network, ipaddress.IPv4Network)]
    v6 = [network for network in networks if isinstance(network, ipaddress.IPv6Network)]
    collapsed = list(ipaddress.collapse_addresses(v4))
    # Typeshed exposes only the IPv4 overload here; both families are valid at
    # runtime, and the v4/v6 split above keeps them from being mixed.
    collapsed.extend(
        ipaddress.collapse_addresses(cast(list[ipaddress.IPv4Network], v6))
    )
    return [str(network) for network in collapsed]


def _policy_signature(desired: BackendProjection) -> tuple[object, ...]:
    return (
        desired.endpoint_policy_enabled,
        tuple(sorted(desired.endpoint_policies.items())),
        tuple(sorted((zone, tuple(spec.get("interfaces", ()))) for zone, spec in desired.config.ZONES.items())),
        frozenset(desired.tcp_ports),
        frozenset(desired.udp_ports),
        frozenset(desired.sctp_ports),
        frozenset(desired.trusted_cidrs),
        tuple(sorted((zone, tuple(sorted(ports))) for zone, ports in desired.zone_tcp_ports.items())),
        tuple(sorted((zone, tuple(sorted(ports))) for zone, ports in desired.zone_udp_ports.items())),
        tuple(sorted(desired.tcp_syn_rate_limits.items())),
        tuple(sorted(desired.tcp_syn_agg_rate_limits.items())),
        tuple(sorted(desired.udp_rate_limits.items())),
        tuple(sorted(desired.udp_agg_rate_limits.items())),
        tuple(sorted((proto, cidr, tuple(sorted(ports))) for (proto, cidr), ports in desired.acl_rules.items())),
        desired.bogon_filter_enabled,
        desired.drop_events_enabled,
        desired.rate_limit_source_prefix_v4,
        desired.rate_limit_source_prefix_v6,
        desired.udp_global_byte_rate,
        tuple(desired.config.SIT4_ENDPOINTS),
        desired.config.SLOT_DEFAULT_ACTION,
        desired.config.NFT_FAMILY,
        desired.config.NFT_TABLE,
    )


class NftablesBackend(PortBackend):
    name = cfg.BACKEND_NFTABLES

    @classmethod
    def probe(cls, config: cfg.ConfigSnapshot | None = None) -> BackendStatus:
        config = cfg.snapshot_config() if config is None else config
        nft_path = shutil.which("nft")
        checks = {"nft": nft_path is not None}
        if nft_path is None:
            return BackendStatus(
                name=cls.name,
                available=False,
                reason="nft command not found",
                details={"nft": "not found"},
                checks=checks,
            )
        return BackendStatus(name=cls.name, available=True, checks=checks)

    def __init__(self, config: cfg.ConfigSnapshot | None = None) -> None:
        self._config = cfg.snapshot_config() if config is None else config
        if shutil.which("nft") is None:
            raise RuntimeError("nft command not found")
        self._tcp_cache: set[int] = set()
        self._udp_cache: set[int] = set()
        self._sctp_cache: set[int] = set()
        self._zone_tcp_cache: dict[str, set[int]] = {}
        self._zone_udp_cache: dict[str, set[int]] = {}
        self._trusted_cache: set[str] = set()
        self._reset_policy_cache()
        self._ensure_ruleset()
        self._refresh_caches()

    def _reset_policy_cache(self) -> None:
        self._tcp_syn_rate_cache: dict[int, int] = {}
        self._tcp_syn_agg_rate_cache: dict[int, int] = {}
        self._udp_rate_cache: dict[int, int] = {}
        self._udp_agg_rate_cache: dict[int, int] = {}
        self._acl_cache: dict[tuple[str, str], frozenset[int]] = {}
        self._bogon_cache: bool | None = None
        self._drop_events_cache: bool | None = None
        self._udp_global_byte_rate_cache: int | None = None
        self._policy_signature: tuple[object, ...] | None = None

    def _parse_set_elements(self, body: str) -> list[str]:
        match = re.search(r"elements\s*=\s*\{(.*?)\}", body, re.DOTALL)
        if not match:
            return []
        raw = match.group(1).replace("\n", " ").strip()
        if not raw:
            return []
        return [item.strip() for item in raw.split(",") if item.strip()]

    def _parse_named_set_elements(self, table_body: str, set_name: str) -> list[str]:
        match = re.search(
            rf"\bset\s+{re.escape(set_name)}\s*\{{(.*?)(?=\n\s*\}})",
            table_body,
            re.DOTALL,
        )
        return self._parse_set_elements(match.group(1)) if match else []

    def _list_set_elements(self, set_name: str) -> list[str]:
        result = _run_nft(
            ["list", "set", self.config.NFT_FAMILY, self.config.NFT_TABLE, set_name],
            check=False,
        )
        if result.returncode != 0:
            return []
        return self._parse_set_elements(result.stdout)

    def _refresh_caches(self) -> None:
        self._tcp_cache = {int(item) for item in self._list_set_elements(self.config.NFT_TCP_SET)}
        self._udp_cache = {int(item) for item in self._list_set_elements(self.config.NFT_UDP_SET)}
        self._sctp_cache = {int(item) for item in self._list_set_elements(self.config.NFT_SCTP_SET)}
        self._trusted_cache = set(self._list_set_elements(self.config.NFT_TRUSTED_SET4))
        self._trusted_cache.update(self._list_set_elements(self.config.NFT_TRUSTED_SET6))

    def get_applied_state(self) -> AppliedState:
        return AppliedState(
            endpoint_policies=dict(getattr(self, "_endpoint_cache", {})),
            evidence={"policy": "cached"},
            tcp_ports=set(self._tcp_cache),
            udp_ports=set(self._udp_cache),
            sctp_ports=set(self._sctp_cache),
            zone_tcp_ports={zone: set(ports) for zone, ports in self._zone_tcp_cache.items()},
            zone_udp_ports={zone: set(ports) for zone, ports in self._zone_udp_cache.items()},
            trusted_cidrs=set(self._trusted_cache),
            tcp_syn_rate_limits=dict(self._tcp_syn_rate_cache),
            tcp_syn_agg_rate_limits=dict(self._tcp_syn_agg_rate_cache),
            udp_rate_limits=dict(self._udp_rate_cache),
            udp_agg_rate_limits=dict(self._udp_agg_rate_cache),
            acl_rules=dict(self._acl_cache),
            bogon_filter_enabled=self._bogon_cache,
            drop_events_enabled=self._drop_events_cache,
            udp_global_byte_rate=self._udp_global_byte_rate_cache,
        )

    def _family_flags(self) -> tuple[bool, bool]:
        return self.config.NFT_FAMILY in {"inet", "ip"}, self.config.NFT_FAMILY in {"inet", "ip6"}

    @staticmethod
    def _zone_ports(desired: BackendProjection, proto: str) -> set[int]:
        by_zone = desired.zone_tcp_ports if proto == "tcp" else desired.zone_udp_ports
        return set().union(*(ports for ports in by_zone.values())) if by_zone else set()

    def _zone_rules(self, desired: BackendProjection, proto: str) -> list[str]:
        by_zone = desired.zone_tcp_ports if proto == "tcp" else desired.zone_udp_ports
        rules: list[str] = []
        for zone, ports in sorted(by_zone.items()):
            interfaces = [name for name in desired.config.ZONES.get(zone, {}).get("interfaces", []) if name != "*"]
            if not interfaces or not ports:
                continue
            names = ", ".join(f'"{name}"' for name in sorted(set(interfaces)))
            rendered_ports = ", ".join(str(port) for port in sorted(ports))
            match = f'iifname {{ {names} }} {proto} dport {{ {rendered_ports} }}'
            if proto == "tcp":
                match += " tcp flags & (syn | ack) == syn"
            rules.append(f"        {match} counter accept")
        return rules

    def _acl_rules(self, desired: BackendProjection, proto: str, family: int) -> list[str]:
        result: list[str] = []
        addr_expr = "ip saddr" if family == 4 else "ip6 saddr"
        port_set = desired.config.NFT_TCP_SET if proto == "tcp" else desired.config.NFT_UDP_SET
        for (rule_proto, cidr), ports in sorted(desired.acl_rules.items()):
            if rule_proto != proto or (":" in cidr) != (family == 6) or not ports:
                continue
            rendered_ports = ", ".join(str(port) for port in sorted(ports))
            if proto == "tcp":
                result.append(
                    f"        {addr_expr} {cidr} tcp flags & (syn | ack) == syn "
                    f"tcp dport @{port_set} tcp dport {{ {rendered_ports} }} counter accept"
                )
            else:
                result.append(
                    f"        {addr_expr} {cidr} udp dport @{port_set} "
                    f"udp dport {{ {rendered_ports} }} counter accept"
                )
        return result

    def _tcp_policy_rules(self, desired: BackendProjection, family: int) -> list[str]:
        addr_expr = "ip saddr" if family == 4 else "ip6 saddr"
        prefix = (
            desired.rate_limit_source_prefix_v4
            if family == 4
            else desired.rate_limit_source_prefix_v6
        )
        mask = _prefix_mask(family, prefix)
        rules: list[str] = []
        for port in sorted(set(desired.tcp_ports) | self._zone_ports(desired, "tcp")):
            per_src = desired.tcp_syn_rate_limits.get(port, 0)
            if per_src > 0:
                rate = _rate(per_src)
                rules.append(
                    f"        tcp dport {port} tcp flags & (syn | ack) == syn "
                    f"meter ts{family}_{port} {{ {addr_expr} limit rate over {rate}/second "
                    f"burst {rate} packets }} counter drop"
                )
            per_prefix = desired.tcp_syn_agg_rate_limits.get(port, 0)
            if per_prefix > 0:
                rate = _rate(per_prefix)
                rules.append(
                    f"        tcp dport {port} tcp flags & (syn | ack) == syn "
                    f"meter tp{family}_{port} {{ {addr_expr} & {mask} limit rate over {rate}/second "
                    f"burst {rate} packets }} counter drop"
                )
        return rules

    def _udp_policy_rules(self, desired: BackendProjection, family: int) -> list[str]:
        addr_expr = "ip saddr" if family == 4 else "ip6 saddr"
        prefix = (
            desired.rate_limit_source_prefix_v4
            if family == 4
            else desired.rate_limit_source_prefix_v6
        )
        mask = _prefix_mask(family, prefix)
        rules: list[str] = []
        for port in sorted(set(desired.udp_ports) | self._zone_ports(desired, "udp")):
            per_src = desired.udp_rate_limits.get(port, 0)
            if per_src > 0:
                rate = _rate(per_src)
                rules.append(
                    f"        udp dport {port} meter us{family}_{port} "
                    f"{{ {addr_expr} limit rate over {rate}/second burst {rate} packets }} counter drop"
                )
            per_prefix = desired.udp_agg_rate_limits.get(port, 0)
            if per_prefix > 0:
                rate = _rate(per_prefix)
                rules.append(
                    f"        udp dport {port} meter up{family}_{port} "
                    f"{{ {addr_expr} & {mask} limit rate over {rate} bytes/second "
                    f"burst {rate} bytes }} counter drop"
                )
        return rules

    def _endpoint_rules(self, desired: BackendProjection) -> list[str]:
        rules: list[str] = []
        reserved = sorted({name for zone, spec in desired.config.ZONES.items() if zone != "public"
                           for name in spec.get("interfaces", ()) if name != "*"})
        for key, policy in sorted(desired.endpoint_policies.items(), key=lambda item: item[1].allow):
            try:
                interfaces, families, address = endpoint_scope(key, desired.config)
            except ValueError:
                continue
            matches = []
            if interfaces:
                matches.append("iifname { " + ", ".join(json.dumps(name) for name in interfaces) + " }")
            elif reserved:
                matches.append("iifname != { " + ", ".join(json.dumps(name) for name in reserved) + " }")
            for family in families:
                if family == 4 and desired.config.NFT_FAMILY == "ip6" or family == 6 and desired.config.NFT_FAMILY == "ip":
                    continue
                # An inet table carries both families and must name the one a
                # rule is for. A single-family table already is that family,
                # and nft rejects `meta nfproto` there.
                selector = [f"meta nfproto ipv{family}"] if desired.config.NFT_FAMILY == "inet" else []
                match = " ".join(matches + selector)
                if address:
                    match += f" {'ip' if family == 4 else 'ip6'} daddr {address}"
                match += f" {key[0]} dport {key[2]}"
                rules.append(f"        {match} counter {'return' if policy.allow else 'drop'}")
        rules.append("        meta l4proto { tcp, udp, sctp } counter drop")
        return rules

    def _render_ruleset(self, desired: BackendProjection, *, replace: bool) -> str:
        has_v4, has_v6 = self._family_flags()
        trusted_v4 = _collapse_cidrs(sorted(cidr for cidr in desired.trusted_cidrs if ":" not in cidr))
        trusted_v6 = _collapse_cidrs(sorted(cidr for cidr in desired.trusted_cidrs if ":" in cidr))
        blocks = [
            _set_block(_NFT_SCHEMA_MARKER, "mark", []),
            _set_block(desired.config.NFT_TCP_SET, "inet_service", [str(port) for port in sorted(desired.tcp_ports)]),
            _set_block(desired.config.NFT_UDP_SET, "inet_service", [str(port) for port in sorted(desired.udp_ports)]),
            _set_block(desired.config.NFT_SCTP_SET, "inet_service", [str(port) for port in sorted(desired.sctp_ports)]),
            _set_block(desired.config.NFT_TRUSTED_SET4, "ipv4_addr", trusted_v4, interval=True),
            _set_block(desired.config.NFT_TRUSTED_SET6, "ipv6_addr", trusted_v6, interval=True),
        ]
        if has_v4 and desired.bogon_filter_enabled:
            blocks.append(_set_block("martian_v4", "ipv4_addr", list(_MARTIAN_V4), interval=True))
            blocks.append(_set_block("bogon_v4", "ipv4_addr", list(_BOGON_V4), interval=True))
        if has_v6 and desired.bogon_filter_enabled:
            blocks.append(_set_block("martian_v6", "ipv6_addr", list(_MARTIAN_V6), interval=True))
            blocks.append(_set_block("bogon_v6", "ipv6_addr", list(_BOGON_V6), interval=True))
        rules = [
            "        iifname \"lo\" counter accept",
        ]
        if has_v4:
            rules.append("        ip frag-off & 0x3fff != 0 counter drop")
        if has_v6:
            rules.append("        exthdr frag exists counter drop")
        # Sources that are never valid on the wire drop first: neither trust
        # nor a conntrack entry can vouch for them. IPv6 neighbour discovery
        # uses the unspecified and link-local sources by design, so it is
        # admitted ahead of the whole bogon policy, as the XDP path does.
        # (Redirects stay with the conntrack rules below, which refuse them.)
        if has_v6 and desired.bogon_filter_enabled:
            rules.append("        meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, "
                         "nd-neighbor-solicit, nd-neighbor-advert } counter accept")
            rules.append("        ip6 saddr @martian_v6 counter drop")
        if has_v4 and desired.bogon_filter_enabled:
            rules.append("        ip saddr @martian_v4 counter drop")
        rules.extend(
            [
                "        tcp sport 0 counter drop",
                "        tcp dport 0 counter drop",
                "        tcp flags == 0 counter drop",
                "        tcp flags & (syn | fin) == (syn | fin) counter drop",
                "        tcp flags & (syn | rst) == (syn | rst) counter drop",
                "        tcp flags & (rst | fin) == (rst | fin) counter drop",
                "        tcp flags & (fin | psh | urg) == (fin | psh | urg) counter drop",
                "        udp sport 0 counter drop",
                "        udp dport 0 counter drop",
                "        udp length < 8 counter drop",
                "        ct state invalid counter drop",
                # Replies to connections this host opened itself.
                "        ct state established,related ct direction reply counter accept",
            ]
        )

        # Private and reserved sources are refused when they start a
        # conversation. The rule follows the reply rule above, so answers
        # from a private resolver, metadata service or NTP server still
        # arrive, and trusted sources are exempt. conntrack recognises ICMP
        # replies and related errors too; the XDP path admits only TCP and
        # UDP replies from such sources.
        if has_v4 and desired.bogon_filter_enabled:
            rules.append(f"        ip saddr @bogon_v4 ip saddr != @{desired.config.NFT_TRUSTED_SET4} counter drop")
        if has_v6 and desired.bogon_filter_enabled:
            rules.append(f"        ip6 saddr @bogon_v6 ip6 saddr != @{desired.config.NFT_TRUSTED_SET6} counter drop")
        if not desired.endpoint_policy_enabled:
            # Without endpoint admission, established inbound flows continue here.
            rules.append("        ct state established,related counter accept")

        if desired.endpoint_policy_enabled:
            rules.append("        jump endpoint_admission")
            rules.append("        ct state established,related meta l4proto { tcp, sctp } counter accept")

        if has_v4:
            rules.append(
                f"        ip saddr @{desired.config.NFT_TRUSTED_SET4} tcp dport @{desired.config.NFT_TCP_SET} "
                "tcp flags & (syn | ack) == syn counter accept"
            )
            rules.extend(self._acl_rules(desired, "tcp", 4))
        if has_v6:
            rules.append(
                f"        ip6 saddr @{desired.config.NFT_TRUSTED_SET6} tcp dport @{desired.config.NFT_TCP_SET} "
                "tcp flags & (syn | ack) == syn counter accept"
            )
            rules.extend(self._acl_rules(desired, "tcp", 6))
        if has_v4:
            rules.extend(self._tcp_policy_rules(desired, 4))
        if has_v6:
            rules.extend(self._tcp_policy_rules(desired, 6))
        rules.extend(self._zone_rules(desired, "tcp"))
        rules.extend(
            [
                f"        tcp flags & (syn | ack) == syn tcp dport @{desired.config.NFT_TCP_SET} counter accept",
                "        meta l4proto tcp counter drop",
            ]
        )

        if has_v4:
            rules.append(f"        ip saddr @{desired.config.NFT_TRUSTED_SET4} udp dport @{desired.config.NFT_UDP_SET} counter accept")
            rules.extend(self._acl_rules(desired, "udp", 4))
        if has_v6:
            rules.append(f"        ip6 saddr @{desired.config.NFT_TRUSTED_SET6} udp dport @{desired.config.NFT_UDP_SET} counter accept")
            rules.extend(self._acl_rules(desired, "udp", 6))
        if desired.udp_global_byte_rate > 0:
            rate = _rate(desired.udp_global_byte_rate)
            rules.append(
                f"        udp dport @{desired.config.NFT_UDP_SET} limit rate over {rate} bytes/second "
                f"burst {rate} bytes counter drop"
            )
        if has_v4:
            rules.extend(self._udp_policy_rules(desired, 4))
        if has_v6:
            rules.extend(self._udp_policy_rules(desired, 6))
        rules.extend(self._zone_rules(desired, "udp"))
        rules.extend(
            [
                f"        udp dport @{desired.config.NFT_UDP_SET} counter accept",
                "        meta l4proto udp counter drop",
                f"        sctp dport @{desired.config.NFT_SCTP_SET} counter accept",
                "        meta l4proto sctp counter drop",
            ]
        )

        icmp_rate = _rate(desired.config.XDP_ICMP_RATE_PPS) if desired.config.XDP_ICMP_RATE_PPS > 0 else 0
        icmp_burst = max(1, desired.config.XDP_ICMP_BURST_PACKETS)
        if has_v4:
            rules.append(
                "        ip protocol icmp icmp type { destination-unreachable, "
                "time-exceeded, parameter-problem } counter accept"
            )
            rules.append(f"        ip saddr @{desired.config.NFT_TRUSTED_SET4} ip protocol icmp counter accept")
            if icmp_rate:
                rules.append(
                    f"        ip protocol icmp icmp type echo-request limit rate over {icmp_rate}/second "
                    f"burst {icmp_burst} packets counter drop"
                )
            rules.append("        ip protocol icmp counter accept")
        if has_v6:
            rules.append(f"        ip6 saddr @{desired.config.NFT_TRUSTED_SET6} meta l4proto ipv6-icmp counter accept")
            if icmp_rate:
                rules.append(
                    f"        meta l4proto ipv6-icmp icmpv6 type echo-request limit rate over {icmp_rate}/second "
                    f"burst {icmp_burst} packets counter drop"
                )
            rules.append("        meta l4proto ipv6-icmp counter accept")

        if has_v4 and desired.config.SIT4_ENDPOINTS:
            endpoints = ", ".join(sorted(desired.config.SIT4_ENDPOINTS))
            rules.append(f"        ip protocol ipv6 ip saddr {{ {endpoints} }} counter accept")
            rules.append("        ip protocol ipv6 counter drop")

        if desired.config.SLOT_DEFAULT_ACTION == "drop":
            rules.append("        counter drop")
        else:
            rules.append("        counter accept")

        table = f"table {desired.config.NFT_FAMILY} {desired.config.NFT_TABLE}"
        # In the same batch, add is a no-op for an existing table and gives
        # delete a valid target if the system firewall removed it since startup.
        prefix = f"add {table}\ndelete {table}\n" if replace else ""
        body = "\n\n".join(blocks)
        chain = "\n".join(rules)
        scope_chain = ""
        if desired.endpoint_policy_enabled:
            scope_chain = "    chain endpoint_admission {\n" + "\n".join(self._endpoint_rules(desired)) + "\n    }\n\n"
        return (
            f"{prefix}{table} {{\n"
            f"{body}\n\n"
            f"{scope_chain}"
            "    chain input {\n"
            "        type filter hook input priority filter; policy accept;\n"
            f"{chain}\n"
            "    }\n"
            "}\n"
        )

    def suspend_admission(self, groups: set[tuple[str, int]]) -> None:
        """Prepend temporary denies to the managed endpoint chain in one batch."""
        if not groups:
            return
        self._validate_admission_groups(groups)
        config = self.config
        table = _run_nft(["list", "table", config.NFT_FAMILY, config.NFT_TABLE], check=False)
        if (table.returncode or not has_policy_schema(
                table.stdout, config.NFT_TCP_SET, config.NFT_UDP_SET, config.NFT_SCTP_SET, config.NFT_TRUSTED_SET4)
                or not re.search(r"^[ \t]*chain endpoint_admission\s*\{", table.stdout, re.MULTILINE)
                or not re.search(r"^[ \t]*jump endpoint_admission[ \t]*$", table.stdout, re.MULTILINE)):
            raise RuntimeError("Cannot verify the managed nftables endpoint admission chain")
        rules = []
        for proto in ("tcp", "udp", "sctp"):
            ports = {port for protocol, port in groups if protocol == proto}
            if ports:
                rules.append(f"insert rule {config.NFT_FAMILY} {config.NFT_TABLE} endpoint_admission "
                             f'{proto} dport {render_nft_ports(ports)} counter drop comment "{NFT_SUSPENSION_COMMENT}"\n')
        try:
            _run_nft(["-f", "-"], input_text="".join(rules), check=True)
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(f"nftables admission suspension failed: {exc.stderr or exc}") from exc
        # Reinstall even an unchanged policy to remove the temporary denies.
        self._policy_signature = None

    def _install_ruleset(self, desired: BackendProjection, *, replace: bool, dry_run: bool = False) -> None:
        script = self._render_ruleset(desired, replace=replace)
        if dry_run:
            for line in script.splitlines():
                log.info("[DRY] nft %s", line)
            return
        try:
            _run_nft(["-f", "-"], input_text=script, check=True)
        except subprocess.CalledProcessError as exc:
            stderr = exc.stderr.strip() if exc.stderr else str(exc)
            raise RuntimeError(f"nftables policy transaction failed: {stderr}") from exc

    def _ensure_ruleset(self) -> None:
        result = _run_nft(["list", "table", self.config.NFT_FAMILY, self.config.NFT_TABLE], check=False)
        exists = result.returncode == 0
        if exists and has_policy_schema(
            result.stdout, self.config.NFT_TCP_SET, self.config.NFT_UDP_SET,
            self.config.NFT_SCTP_SET, self.config.NFT_TRUSTED_SET4,
        ):
            return
        bootstrap = BackendProjection(config=self.config, bogon_filter_enabled=self.config.BOGON_FILTER_ENABLED)
        if exists:
            # Preserve the old admission sets during the v1 -> v2 migration.
            # The next normal reconcile fills in rate limits and ACL policy,
            # but active listener/trust state never passes through an empty
            # generation.
            bootstrap.tcp_ports = {
                int(item)
                for item in self._parse_named_set_elements(result.stdout, self.config.NFT_TCP_SET)
            }
            bootstrap.udp_ports = {
                int(item)
                for item in self._parse_named_set_elements(result.stdout, self.config.NFT_UDP_SET)
            }
            bootstrap.sctp_ports = {
                int(item)
                for item in self._parse_named_set_elements(result.stdout, self.config.NFT_SCTP_SET)
            }
            bootstrap.trusted_cidrs = set(
                self._parse_named_set_elements(result.stdout, self.config.NFT_TRUSTED_SET4)
            )
            bootstrap.trusted_cidrs.update(
                self._parse_named_set_elements(result.stdout, self.config.NFT_TRUSTED_SET6)
            )
        self._install_ruleset(bootstrap, replace=exists)

    def _remember_desired(self, desired: BackendProjection) -> None:
        self._endpoint_cache = dict(desired.endpoint_policies)
        self._tcp_cache = set(desired.tcp_ports)
        self._udp_cache = set(desired.udp_ports)
        self._sctp_cache = set(desired.sctp_ports)
        self._zone_tcp_cache = {zone: set(ports) for zone, ports in desired.zone_tcp_ports.items()}
        self._zone_udp_cache = {zone: set(ports) for zone, ports in desired.zone_udp_ports.items()}
        self._trusted_cache = set(desired.trusted_cidrs)
        self._tcp_syn_rate_cache = dict(desired.tcp_syn_rate_limits)
        self._tcp_syn_agg_rate_cache = dict(desired.tcp_syn_agg_rate_limits)
        self._udp_rate_cache = dict(desired.udp_rate_limits)
        self._udp_agg_rate_cache = dict(desired.udp_agg_rate_limits)
        self._acl_cache = dict(desired.acl_rules)
        self._bogon_cache = desired.bogon_filter_enabled
        self._drop_events_cache = desired.drop_events_enabled
        self._udp_global_byte_rate_cache = desired.udp_global_byte_rate
        self._policy_signature = _policy_signature(desired)

    def apply_reconcile_plan(
        self,
        plan: ReconcilePlan,
        dry_run: bool,
        desired_state: DesiredState,
        observed_state: ObservedState | None = None,
    ) -> ApplyResult:
        result = ApplyResult(dry_run=dry_run, plan=plan)
        if (self.config.NFT_FAMILY, self.config.NFT_TABLE) != (desired_state.config.NFT_FAMILY, desired_state.config.NFT_TABLE):
            raise RuntimeError("nftables table changed; reopen the backend")
        self._config = desired_state.config
        blocked: dict[tuple[str, str, int, str], str] = {}
        if not isinstance(desired_state, BackendProjection):
            desired_state, blocked = project_endpoint_policies(desired_state)
        for key, policy in desired_state.endpoint_policies.items():
            try:
                endpoint_scope(key, desired_state.config)
            except ValueError as exc:
                if policy.allow:
                    blocked[key] = str(exc)
                continue
            if policy.allow and (policy.profile or policy.syncookie_mode != "off"):
                blocked[key] = "endpoint protection requires XDP"
            if policy.allow and key[1] == "*" and desired_state.config.NFT_FAMILY != "inet":
                blocked[key] = "wildcard endpoint requires both nftables address families"
            if policy.allow and key[1] != "*":
                family = ipaddress.ip_address(key[1].split("%", 1)[0]).version
                if desired_state.config.NFT_FAMILY in {"ip", "ip6"} and family != (4 if desired_state.config.NFT_FAMILY == "ip" else 6):
                    blocked[key] = "endpoint address family is outside the nftables table"
        if blocked:
            desired_state = replace(desired_state, endpoint_policies={
                key: replace(policy, allow=False, reason=blocked[key]) if key in blocked else policy
                for key, policy in desired_state.endpoint_policies.items()})
            desired_state, _ = project_endpoint_policies(desired_state)
        result.blocked_endpoints.update(blocked)
        # Legacy callers still supply zone/port profiles; preserve their fail-closed contract.
        protected = set(desired_state.tcp_protection_profiles)
        if protected:
            desired_state = replace(desired_state,
                tcp_ports={port for port in desired_state.tcp_ports if ("public", port) not in protected},
                zone_tcp_ports={zone: ports - {port for z, port in protected if z == zone}
                                for zone, ports in desired_state.zone_tcp_ports.items()})
        signature = _policy_signature(desired_state)
        operation = ApplyOperation("admit", "nftables", "atomic policy replacement")
        try:
            if signature == self._policy_signature and not desired_state.endpoint_policy_enabled:
                # A cached legacy projection may be reused while its table exists.
                if dry_run or _run_nft(
                    ["list", "set", self.config.NFT_FAMILY, self.config.NFT_TABLE, _NFT_SCHEMA_MARKER],
                    check=False,
                ).returncode == 0:
                    result.applied = self.get_applied_state()
                    return result
            self._install_ruleset(desired_state, replace=True, dry_run=dry_run)
        except (RuntimeError, OSError) as exc:
            result.failures.append(ApplyFailure(operation, str(exc)))
            result.unconfirmed["target"] = "could not confirm the active nftables policy"
        else:
            if not dry_run:
                self._remember_desired(desired_state)
                result.succeeded.append(operation)
            else:
                result.unconfirmed["policy"] = "dry run did not commit rules"
        result.applied = self.get_applied_state()
        if not dry_run and not result.failures:
            result.applied.evidence["policy"] = "confirmed"
            for key, policy in desired_state.endpoint_policies.items():
                try:
                    _, families, _ = endpoint_scope(key, desired_state.config)
                    covered = all(desired_state.config.NFT_FAMILY == "inet" or
                                  family == (4 if desired_state.config.NFT_FAMILY == "ip" else 6)
                                  for family in families)
                except ValueError:
                    covered = False
                if not covered:
                    result.applied.endpoint_admission[key] = "unknown"
                    result.unconfirmed[str(key)] = "endpoint scope is outside the managed nftables table"
                    continue
                result.applied.endpoint_admission[key] = "admitted" if policy.allow else "closed"
                if not policy.allow:
                    result.closed_endpoints.add(key)
        self.last_apply_result = result
        return result
