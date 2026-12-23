"""XDP/BPF backend — syncs port whitelist and rate-limit maps directly."""
from __future__ import annotations

from collections import defaultdict
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import errno
import hashlib
import struct
import ipaddress
import json
import logging
import os
from pathlib import Path
import socket
import secrets
import shutil
import subprocess
import sys
import threading
import time
from typing import Collection, Iterator, Mapping

from auto_xdp import config as cfg
from auto_xdp.admin import handlers as handler_admin
from auto_xdp.admin import kernel_modules, minecraft_prefixes, module_runtime
from auto_xdp.install_state import atomic_write_json
from auto_xdp.backends.base import BackendStatus, PortBackend
from auto_xdp.backends.tcp_cache import TcpCacheSizer
from auto_xdp.abuseipdb import AbuseIPDBSyncer, BpfRiskMaps
from auto_xdp.bpf import conntrack as linux_conntrack
from auto_xdp.bpf.gate import ListenerGate
from auto_xdp.bpf.syscall import map_id, obj_get, probe_inner_map_support
from auto_xdp.bpf.maps import (
    BpfAclMaps,
    BpfEndpointScopeMap,
    XDP_CFG_FLAG_ENDPOINT_POLICY,
    BpfArrayMap,
    BpfGlobalRlMap,
    BpfPortPolicyMap,
    BpfPortPolicyViewMap,
    BpfUdpPortPolicyMap,
    BpfRateOuterMap,
    BpfRuntimeConfigMap,
    BpfSyncookieRuntimeMap,
    BpfTcpCacheMap,
    BpfSit4EndpointsMap,
    BpfSynRatePortsMap,
    BpfTrustedMaps,
    BpfZonePortMap,
    XDP_CFG_FLAG_ABUSEIPDB_ENABLED,
    XDP_CFG_FLAG_BOGON_DISABLED,
    XDP_CFG_FLAG_DROP_EVENTS_DISABLED,
    XDP_CFG_FLAG_SLOT_DROP,
    XDP_CFG_FLAG_ECN_REFUSED,
    XDP_CFG_FLAG_ICMP_REPLY,
    XDP_CFG_FLAG_MC_ASN,
    XDP_CFG_FLAG_TRACKED_FRAGMENTS,
    XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE,
    XDP_CFG_FLAG_TCP_CACHE_AUTO,
    XDP_CFG_FLAG_TCP_CACHE_DISABLED,
    XDP_CFG_FLAG_TCP_CACHE_NO_HINTS,
    XDP_CFG_TCP_CACHE_ORDER_SHIFT,
)
from auto_xdp.policy import derived_syncookie_port_rate, rate_map_entries_v6
from auto_xdp.discovery import links
from auto_xdp.discovery.services import service_name
from auto_xdp.state import (AppliedState, BackendProjection, DesiredState, ObservedState, ReconcilePlan,
                            ApplyResult, ApplyFailure, ApplyOperation, EndpointKey,
                            project_endpoint_policies, endpoint_scope, EndpointPolicy, ExposureDecision)

log = logging.getLogger(__name__)

_COOKIE_MODE_IDS = {"off": 0, "auto": 1, "always": 2}
_COOKIE_MODE_NAMES = {value: name for name, value in _COOKIE_MODE_IDS.items()}

# A rate-limit map slot holds either the standalone SYN-rate map or a per-field
# view over the shared port-policy map; both expose active()/set()/delete().
RateLimitMap = BpfSynRatePortsMap | BpfPortPolicyViewMap

_MINECRAFT_PROFILE = "minecraft"
_PROFILE_IDS = {_MINECRAFT_PROFILE: 1}
_PROFILE_STATE_DIR = "profile-handlers"
_POLICY_GENERATION_STATE = "policy-generations.json"
_TCP_ENDPOINT_VALUE_FORMAT = "=IIQQ"
# struct endpoint_scope_key: ifindex, port, protocol, family, destination address.
_SCOPE_KEY = struct.Struct("=IHBB16s")
_SCOPE_PROTOCOLS = {"tcp": 6, "udp": 17, "sctp": 132}
_TCP_ALLOW = 1


# Throttle degraded retries; background attempts never compile or wait for loaders.
_ICMP_RETRY_SECONDS = 300.0


def _map_open_log_level(exc: OSError) -> int:
    # A missing optional map is expected; any other failure (for example a
    # value_size mismatch) silently disables a protection, so surface it.
    return logging.DEBUG if exc.errno == errno.ENOENT else logging.WARNING


def _tcp_cache_slots(desired: BackendProjection, sizer: TcpCacheSizer | None) -> int:
    value = desired.config.XDP_TCP_CACHE_SLOTS_PER_CPU
    if value == "auto":
        return sizer.slots if sizer is not None else cfg.TCP_CACHE_SIZES[0]
    return int(value)


def _compute_cfg_flags(desired: BackendProjection, sizer: TcpCacheSizer | None = None) -> int:
    flags = XDP_CFG_FLAG_ENDPOINT_POLICY if desired.endpoint_policy_enabled else 0
    if not desired.bogon_filter_enabled:
        flags |= XDP_CFG_FLAG_BOGON_DISABLED
    if not desired.drop_events_enabled:
        flags |= XDP_CFG_FLAG_DROP_EVENTS_DISABLED
    if desired.config.ABUSEIPDB_ENABLED:
        flags |= XDP_CFG_FLAG_ABUSEIPDB_ENABLED
    if desired.config.SLOT_DEFAULT_ACTION == "drop":
        flags |= XDP_CFG_FLAG_SLOT_DROP
    if desired.config.ICMP_REPLY_ENABLED:
        flags |= XDP_CFG_FLAG_ICMP_REPLY
    if desired.config.MINECRAFT_ASN:
        flags |= XDP_CFG_FLAG_MC_ASN
    if desired.config.IP_FRAGMENTS == "tracked":
        flags |= XDP_CFG_FLAG_TRACKED_FRAGMENTS
    if desired.config.SYNCOOKIE_ENABLED and desired.config.SYNCOOKIE_ADAPTIVE:
        flags |= XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE
    if not desired.config.XDP_TCP_CACHE_ENABLED:
        flags |= XDP_CFG_FLAG_TCP_CACHE_DISABLED
    else:
        if not desired.config.XDP_TCP_CACHE_REPLY_HINTS:
            flags |= XDP_CFG_FLAG_TCP_CACHE_NO_HINTS
        # TOML validation permits only 256 << order, where order is 0..4.
        if desired.config.XDP_TCP_CACHE_SLOTS_PER_CPU == "auto":
            flags |= XDP_CFG_FLAG_TCP_CACHE_AUTO
        order = cfg.TCP_CACHE_SIZES.index(_tcp_cache_slots(desired, sizer))
        flags |= order << XDP_CFG_TCP_CACHE_ORDER_SHIFT
    return flags


def _cfg_flag_bogon(m: BpfRuntimeConfigMap | None) -> bool | None:
    if m is None:
        return None
    flags = m.get_cfg_flags()
    return None if flags is None else not bool(flags & XDP_CFG_FLAG_BOGON_DISABLED)


def _cfg_flag_drop_events(m: BpfRuntimeConfigMap | None) -> bool | None:
    if m is None:
        return None
    flags = m.get_cfg_flags()
    return None if flags is None else not bool(flags & XDP_CFG_FLAG_DROP_EVENTS_DISABLED)


def _legacy_syncookie_policy(policy: EndpointPolicy) -> EndpointPolicy:
    """The endpoint policy as earlier releases derived its default cookie base."""
    if policy.syncookie_rate == derived_syncookie_port_rate(policy.syn_rate):
        return replace(policy, syncookie_rate=policy.syn_rate)
    return policy


class _FingerprintIndex:
    """Inputs for protected TCP endpoints in one projection, never shared across rounds."""

    def __init__(self, desired: BackendProjection, endpoints: set[tuple[str, int]]) -> None:
        self.decisions: dict[tuple[str, int], list[ExposureDecision]] = defaultdict(list)
        self.policies: dict[tuple[str, int], dict[EndpointKey, EndpointPolicy]] = defaultdict(dict)
        self.acls: dict[int, list[tuple[str, str, tuple[int, ...]]]] = defaultdict(list)
        for item in desired.exposure_decisions:
            ep = item.endpoint
            endpoint = ep.ingress_zone, ep.host_port
            if endpoint in endpoints:
                self.decisions[endpoint].append(item)
        for key, policy in desired.endpoint_policies.items():
            endpoint = key[3], key[2]
            if endpoint in endpoints:
                self.policies[endpoint][key] = policy
        protected_ports = {port for _, port in endpoints}
        for (protocol, cidr), ports in desired.acl_rules.items():
            if protocol == "tcp" and (matching := ports & protected_ports):
                # The persisted fingerprint includes the rule's entire port set.
                rule = protocol, cidr, tuple(sorted(ports))
                for port in matching:
                    self.acls[port].append(rule)


class _InterfaceLookups:
    """Interface lookups, each made at most once while this object is in use.

    The backend asks for the same few zone interfaces once per port and per
    endpoint. Names are resolved one by one rather than from one
    if_nameindex() listing because only a lookup by name accepts alternative
    interface names. A failed lookup is kept as a failure, never as absence:
    only the listing confirms that an interface is really gone. The listing
    is taken with the first lookup that fails, so both describe one instant.
    """

    def __init__(self) -> None:
        self._indexes: dict[str, int | None] = {}
        self._errors: dict[str, OSError] = {}
        self._listing: list[tuple[int, str]] | OSError | None = None
        self._names: frozenset[str] = frozenset()
        self._warned: set[str] = set()

    def index(self, name: str) -> int | None:
        """The interface index, or None when the lookup failed for any reason."""
        try:
            return self._indexes[name]
        except KeyError:
            pass
        index: int | None = None
        try:
            index = links.link_index(name)
        except OSError as exc:
            self._errors[name] = exc
            # Listed any later, an interface that came up in between would
            # pass for a present one whose lookup fails, and block its grants.
            try:
                self.listing()
            except OSError:
                pass  # present() raises it for whoever needs the answer
        self._indexes[name] = index
        return index

    def error(self, name: str) -> OSError:
        """Why index(name) returned None."""
        return self._errors[name].with_traceback(None)

    def listing(self) -> list[tuple[int, str]]:
        """Index and primary name of every present interface; OSError if unknown."""
        if self._listing is None:
            try:
                self._listing = socket.if_nameindex()
            except OSError as exc:
                self._listing = exc
            else:
                self._names = frozenset(name for _, name in self._listing)
        if isinstance(self._listing, OSError):
            raise self._listing.with_traceback(None)
        return self._listing

    def present(self, name: str) -> bool:
        """Whether the listing has this name; OSError if that cannot be told."""
        self.listing()
        return name in self._names

    def warn_missing(self, name: str) -> None:
        if name not in self._warned:
            self._warned.add(name)
            log.warning("Configured zone interface does not exist: %s", name)


# Per thread, so concurrent backend calls can never see each other's lookups.
_INTERFACE_ROUNDS = threading.local()


@contextmanager
def _interface_round(*, fresh: bool = False) -> Iterator[_InterfaceLookups]:
    """Share interface lookups among the backend calls made inside this block.

    Interfaces come and go and their indexes are reused, so the lookups are
    dropped when the block that created them exits and never reach a later
    round. A nested block joins the open one unless it asks for a fresh view.
    """
    stack: list[_InterfaceLookups] = _INTERFACE_ROUNDS.__dict__.setdefault("stack", [])
    if stack and not fresh:
        yield stack[-1]
        return
    stack.append(_InterfaceLookups())
    try:
        yield stack[-1]
    finally:
        stack.pop()


def _interfaces() -> _InterfaceLookups:
    """The open round's lookups; outside a round they last only for the caller."""
    stack = getattr(_INTERFACE_ROUNDS, "stack", None)
    return stack[-1] if stack else _InterfaceLookups()


class XdpBackend(PortBackend):
    name = cfg.BACKEND_XDP
    _tcp_cache_sizer: TcpCacheSizer | None = None
    # Runtime startup can build dependencies while staging an unattached candidate.
    module_maintenance = False
    # Set by the transactional reload pre-seed when the runtime has verified
    # that it will load the optional SYN-cookie program into this generation.
    syncookie_program_expected = False
    # Last conntrack activation check error, to log each distinct failure once.
    _conntrack_check_error: str | None = None
    # Why a config reload could not activate ICMP; while set, the reply gate
    # is left out of the runtime flags this backend writes and confirms.
    _icmp_gate_held: str | None = None
    # Opened by start_background_refresh() or carry_over_blocklist(), never
    # by a reconcile: the data path alone reads the blocklist.
    _risk_maps: BpfRiskMaps | None = None
    _abuseipdb_syncer: AbuseIPDBSyncer | None = None
    # SYN-cookie SYN-ACKs must decline ECN where the listener would.
    _TCP_ECN_SYSCTL = Path("/proc/sys/net/ipv4/tcp_ecn")

    @classmethod
    def probe(cls, config: cfg.ConfigSnapshot | None = None) -> BackendStatus:
        config = cfg.snapshot_config() if config is None else config
        checks: dict[str, bool] = {}
        details: dict[str, str] = {}

        bpftool_path = shutil.which("bpftool")
        checks["bpftool"] = bpftool_path is not None
        if bpftool_path is None:
            details["bpftool"] = "not found"
            return BackendStatus(
                name=cls.name,
                available=False,
                reason="bpftool not found",
                details=details,
                checks=checks,
            )

        missing_maps = [path for path in config.REQUIRED_XDP_MAP_PATHS if not os.path.exists(path)]
        checks["required_maps"] = not missing_maps
        if missing_maps:
            details["missing_maps"] = ", ".join(missing_maps)
            return BackendStatus(
                name=cls.name,
                available=False,
                reason="required XDP maps missing",
                details=details,
                checks=checks,
            )

        if config.XDP_OBJ_PATH:
            checks["xdp_obj"] = os.path.exists(config.XDP_OBJ_PATH)
            if not checks["xdp_obj"]:
                details["xdp_obj_path"] = config.XDP_OBJ_PATH
                return BackendStatus(
                    name=cls.name,
                    available=False,
                    reason="configured XDP object file missing",
                    details=details,
                    checks=checks,
                )

        try:
            checks["inner_map_support"] = probe_inner_map_support()
        except PermissionError:
            checks["inner_map_support"] = False
            details["inner_map_support"] = "BPF map creation denied (EPERM)"
            return BackendStatus(
                name=cls.name,
                available=False,
                reason="insufficient privileges to create BPF maps (run as root)",
                details=details,
                checks=checks,
            )
        if not checks["inner_map_support"]:
            details["inner_map_support"] = "map-in-map probe failed"
            return BackendStatus(
                name=cls.name,
                available=False,
                reason="kernel lacks ARRAY_OF_MAPS map-in-map support (need 5.10+)",
                details=details,
                checks=checks,
            )

        return BackendStatus(name=cls.name, available=True, checks=checks)

    def __init__(self, config: cfg.ConfigSnapshot | None = None) -> None:
        self._config = cfg.snapshot_config() if config is None else config
        self.endpoint_map = BpfEndpointScopeMap(
            self.config.ENDPOINT_SCOPE_MAP_PATH,
            epoch_path=str(Path(self.config.BPF_PIN_DIR) / "tcp_scope_epoch"),
            port_hints_path=str(Path(self.config.BPF_PIN_DIR) / "tcp_fast_ports"),
        )
        self.tcp_cache_map = BpfTcpCacheMap(str(Path(self.config.BPF_PIN_DIR) / "tcp_fast"))
        root = Path(self.config.BPF_PIN_DIR)
        self.listener_gate = ListenerGate(root, writable=True) if (root / "lifecycle").exists() else None
        self._endpoint_cache: dict[EndpointKey, EndpointPolicy] = {}
        self._apply_result: ApplyResult | None = None
        self.tcp_map = BpfArrayMap(self.config.TCP_MAP_PATH, _TCP_ENDPOINT_VALUE_FORMAT)
        self.udp_map = BpfArrayMap(self.config.UDP_MAP_PATH)
        self.tcp_zone_map = BpfZonePortMap(self.config.TCP_ZONE_MAP_PATH, _TCP_ENDPOINT_VALUE_FORMAT)
        self.udp_zone_map = BpfZonePortMap(self.config.UDP_ZONE_MAP_PATH)
        self.tcp_profile_map = BpfArrayMap(self.config.TCP_PROFILE_HANDLER_MAP_PATH)
        self._policy_generations = self._load_policy_generations()
        self._persisted_policy_generations = dict(self._policy_generations)
        self.trusted_map = BpfTrustedMaps(self.config.TRUSTED_IPS_MAP_PATH4, self.config.TRUSTED_IPS_MAP_PATH6)
        self._tcp_policy_map: BpfPortPolicyMap | None = None
        self._udp_policy_map: BpfUdpPortPolicyMap | None = None
        self.syn_rate_map: RateLimitMap | None = None
        self.syn_agg_rate_map: RateLimitMap | None = None
        self.udp_rate_map: RateLimitMap | None = None
        self.udp_agg_rate_map: RateLimitMap | None = None
        self.acl_maps: BpfAclMaps | None = None
        self.runtime_config_map: BpfRuntimeConfigMap | None = None
        self.syncookie_runtime_map: BpfSyncookieRuntimeMap | None = None
        self.global_rl_map: BpfGlobalRlMap | None = None
        self.sctp_map: BpfArrayMap | None = None
        try:
            self._tcp_policy_map = BpfPortPolicyMap(self.config.TCP_PORT_POLICY_MAP_PATH)
            self.syn_rate_map = BpfPortPolicyViewMap(self._tcp_policy_map, 0, self.config.TCP_PORT_POLICY_MAP_PATH)
            self.syn_agg_rate_map = BpfPortPolicyViewMap(self._tcp_policy_map, 1, self.config.TCP_PORT_POLICY_MAP_PATH)
            log.debug("tcp_port_cfg map opened; TCP per-port policy active.")
        except OSError as exc:
            log.log(_map_open_log_level(exc),
                    "tcp_port_cfg map unavailable (%s); TCP per-port policy inactive.", exc)
        try:
            self._udp_policy_map = BpfUdpPortPolicyMap(self.config.UDP_PORT_POLICY_MAP_PATH)
            self.udp_rate_map = BpfPortPolicyViewMap(self._udp_policy_map, 0, self.config.UDP_PORT_POLICY_MAP_PATH)
            self.udp_agg_rate_map = BpfPortPolicyViewMap(self._udp_policy_map, 1, self.config.UDP_PORT_POLICY_MAP_PATH)
            log.debug("udp_port_policies map opened; UDP per-port policy active.")
        except OSError as exc:
            log.log(_map_open_log_level(exc),
                    "udp_port_policies map unavailable (%s); UDP per-port policy inactive.", exc)
        try:
            self.acl_maps = BpfAclMaps(
                self.config.TCP_ACL_MAP_PATH4, self.config.TCP_ACL_MAP_PATH6,
                self.config.UDP_ACL_MAP_PATH4, self.config.UDP_ACL_MAP_PATH6,
            )
            log.debug("ACL maps opened; per-CIDR port ACL active.")
        except OSError as exc:
            log.debug("ACL maps unavailable (%s); per-CIDR ACL inactive.", exc)
        try:
            self.runtime_config_map = BpfRuntimeConfigMap(self.config.XDP_RUNTIME_CFG_MAP_PATH)
            log.debug("xdp_runtime_cfg map opened; runtime tuning active.")
        except OSError as exc:
            log.debug("xdp_runtime_cfg map unavailable (%s); runtime tuning inactive.", exc)
        try:
            self.syncookie_runtime_map = BpfSyncookieRuntimeMap(
                self.config.SYNCOOKIE_RUNTIME_CFG_MAP_PATH
            )
            log.debug("SYN-cookie runtime map opened.")
        except OSError as exc:
            log.debug("SYN-cookie runtime map unavailable (%s).", exc)
        try:
            self.global_rl_map = BpfGlobalRlMap(self.config.UDP_GLOBAL_RL_MAP_PATH)
            log.debug("udp_global_rl map opened; global UDP rate limit control active.")
        except OSError as exc:
            log.debug("udp_global_rl map unavailable (%s); global UDP rate limit inactive.", exc)
        try:
            self.sctp_map = BpfArrayMap(self.config.SCTP_MAP_PATH)
            log.debug("sctp_whitelist map opened; SCTP whitelist sync active.")
        except OSError as exc:
            log.debug("sctp_whitelist map unavailable (%s); SCTP whitelist sync inactive.", exc)
        self.sit4_map: BpfSit4EndpointsMap | None = None
        try:
            self.sit4_map = BpfSit4EndpointsMap(self.config.SIT4_ENDPOINTS_MAP_PATH)
            log.debug("sit4_endpoints map opened; 6in4 tunnel endpoint control active.")
        except OSError as exc:
            log.debug("sit4_endpoints map unavailable (%s); 6in4 tunnel endpoint sync inactive.", exc)
        self.syn4_outer: BpfRateOuterMap | None = None
        self.syn6_outer: BpfRateOuterMap | None = None
        self.udprt4_outer: BpfRateOuterMap | None = None
        self.udprt6_outer: BpfRateOuterMap | None = None
        try:
            self.syn4_outer = BpfRateOuterMap(
                self.config.SYN4_MAP_PATH, 4, 8, self.config.RATE_MAP_ENTRIES_V4, "s4_"
            )
            self.syn6_outer = BpfRateOuterMap(
                self.config.SYN6_MAP_PATH, 16, 8, self.config.RATE_MAP_ENTRIES_V6, "s6_"
            )
            self.udprt4_outer = BpfRateOuterMap(
                self.config.UDPRT4_MAP_PATH, 4, 8, self.config.RATE_MAP_ENTRIES_V4, "u4_"
            )
            self.udprt6_outer = BpfRateOuterMap(
                self.config.UDPRT6_MAP_PATH, 16, 8, self.config.RATE_MAP_ENTRIES_V6, "u6_"
            )
            log.debug("rate outer maps opened; per-port rate-limit isolation active.")
        except OSError as exc:
            log.debug("rate outer maps unavailable (%s); per-port rate-limit isolation inactive.", exc)

    def _open_risk_maps(self) -> BpfRiskMaps | None:
        if self._risk_maps is None:
            try:
                self._risk_maps = BpfRiskMaps(self.config.ABUSEIPDB_RISK_MAP_PATH4)
            except OSError as exc:
                log.warning("AbuseIPDB map unavailable (%s); the blocklist cannot be loaded.", exc)
        return self._risk_maps

    def start_background_refresh(self) -> None:
        """Start the work that only a long-running owner of this backend wants.

        Downloading and loading the AbuseIPDB blocklist takes seconds on a
        thread of its own. A caller that reconciles once and leaves would be
        closing the map under that thread, and whatever part of the list had
        been written by then is what its generation would enforce.
        """
        if not self.config.ABUSEIPDB_ENABLED or self._abuseipdb_syncer is not None:
            return
        risk_maps = self._open_risk_maps()
        if risk_maps is None:
            return
        self._abuseipdb_syncer = AbuseIPDBSyncer(
            risk_maps,
            base_url=self.config.ABUSEIPDB_BASE_URL,
            sources=self.config.ABUSEIPDB_SOURCES,
            refresh_seconds=self.config.ABUSEIPDB_REFRESH_SECONDS,
        )
        self._abuseipdb_syncer.start()

    def carry_over_blocklist(self, live_pin_dir: str) -> int | None:
        """Give this candidate generation the blocklist the running one enforces.

        A candidate's maps are created empty. Attached like that it would
        block no listed address until the daemon's first refresh had loaded
        the list again. Returns the number of entries carried over, or None
        when there is no running blocklist to copy: on a cold start that
        first refresh is what fills the map.
        """
        own_path = self.config.ABUSEIPDB_RISK_MAP_PATH4
        live_path = os.path.join(live_pin_dir, os.path.basename(own_path))
        if (not self.config.ABUSEIPDB_ENABLED or os.path.abspath(live_path) == os.path.abspath(own_path)
                or not os.path.exists(live_path)):
            return None
        risk_maps = self._open_risk_maps()
        if risk_maps is None:
            return None
        try:
            return risk_maps.carry_over(live_path)
        except OSError as exc:
            log.warning("AbuseIPDB blocklist could not be carried over from %s (%s); "
                        "the daemon's first refresh loads it.", live_pin_dir, exc)
            return None

    def _desired_udp_zone_values(self, desired: BackendProjection) -> dict[tuple[int, int], int]:
        values: dict[tuple[int, int], int] = {}
        ifaces = _interfaces()
        for zone, ports in desired.zone_udp_ports.items():
            for interface in desired.config.ZONES.get(zone, {}).get("interfaces", []):
                if interface == "*":
                    continue
                ifindex = ifaces.index(interface)
                if ifindex is None:
                    ifaces.warn_missing(interface)
                    continue
                values.update(((ifindex, port), 1) for port in ports)
        for zone, spec in desired.config.ZONES.items():
            for interface in spec.get("interfaces", []):
                if interface == "*":
                    continue
                ifindex = ifaces.index(interface)
                if ifindex is None:
                    continue
                for port in desired.udp_ports:
                    values.setdefault((ifindex, port), 0)
        return values

    def _policy_fingerprint(
        self, desired: BackendProjection, endpoint: tuple[str, int], profile: str,
        *, legacy_syncookie_base: bool = False, index: _FingerprintIndex | None = None,
    ) -> str:
        zone, port = endpoint
        # Keep the single protected endpoint case on the direct scan.
        if index is None:
            decisions = desired.exposure_decisions
            endpoint_policies = desired.endpoint_policies
            endpoint_acl = [
                (protocol, cidr, tuple(sorted(ports)))
                for (protocol, cidr), ports in desired.acl_rules.items()
                if protocol == "tcp" and port in ports
            ]
        else:
            decisions = index.decisions[endpoint]
            endpoint_policies = index.policies[endpoint]
            endpoint_acl = index.acls[port]
        material = [
            (
                item.endpoint.host_address,
                item.endpoint.bind_scope,
                item.endpoint.attribution_state,
                item.endpoint.attribution_source,
                item.endpoint.container_runtime,
                item.endpoint.container_id,
                item.endpoint.instance_id,
                item.subject,
                item.protection_profile,
            )
            for item in decisions
            if item.action == "allow"
            and item.endpoint.protocol == "tcp"
            and item.endpoint.ingress_zone == zone
            and item.endpoint.host_port == port
        ]
        policies = [(key, value) for key, value in endpoint_policies.items()
                    if key[0] == "tcp" and key[2] == port and key[3] == zone]
        cookie_rate = desired.tcp_syncookie_rate_limits.get(port)
        if legacy_syncookie_base and not desired.config.SYNCOOKIE_PORT_RATE_DEFAULT:
            # Earlier releases derived the default cookie base from the
            # per-source SYN limit. Recreate that value so an upgrade can keep
            # the generation of an otherwise unchanged endpoint.
            policies = [(key, _legacy_syncookie_policy(value)) for key, value in policies]
            syn_rate = desired.tcp_syn_rate_limits.get(port)
            if (cookie_rate is not None and syn_rate is not None
                    and cookie_rate == derived_syncookie_port_rate(syn_rate)):
                cookie_rate = syn_rate
        payload = (
            zone,
            port,
            profile,
            tuple(desired.config.ZONES.get(zone, {}).get("interfaces", [])),
            desired.tcp_syn_rate_limits.get(port),
            desired.tcp_syn_agg_rate_limits.get(port),
            desired.tcp_syncookie_modes.get(port),
            cookie_rate,
            sorted(endpoint_acl),
            desired.bogon_filter_enabled,
            sorted(material),
            tuple(sorted(policies)),
        )
        return hashlib.sha256(repr(payload).encode()).hexdigest()

    def _surviving_member(
        self, key: EndpointKey, prior: EndpointPolicy | None, current: EndpointPolicy | None,
    ) -> bool:
        """Retain an identical policy only across a gate-certified roster change."""
        gate = getattr(self, "listener_gate", None)
        if (gate is None or prior is None or current is None or not current.allow
                or key[0] not in {"tcp", "udp"} or not current.instance_id.startswith("net:")
                or replace(current, instance_id=prior.instance_id) != prior):
            return False
        old = set(prior.instance_id.split(","))
        new = set(current.instance_id.split(","))
        if new < old:
            return gate.current((key[0], key[2]))
        if key[0] != "tcp" or current.profile or current.syncookie_mode != "off":
            return False
        if old < new:
            if gate.certified_join(key[2], old):
                return True
            # The dump can still show both sockets after the kernel has
            # verified a departure. Only the exact recorded pair qualifies.
            return (len(old) == 1 and len(new) == 2 and
                    gate.certified_handoff(key[2], prior.instance_id, next(iter(new - old))))
        return gate.certified_handoff(key[2], prior.instance_id, current.instance_id)

    def _endpoint_generation(
        self, desired: BackendProjection, endpoint: tuple[str, int], profile: str,
        *, index: _FingerprintIndex | None = None,
    ) -> int:
        fingerprint = self._policy_fingerprint(desired, endpoint, profile, index=index)
        current = self._policy_generations.get(endpoint)
        if current is not None and current[0] == fingerprint:
            return current[1]
        if current is not None and current[0] == self._policy_fingerprint(
                desired, endpoint, profile, legacy_syncookie_base=True, index=index):
            # Only the derivation of the default cookie base changed; the
            # authorization is identical, so verified sessions stay valid.
            self._policy_generations[endpoint] = (fingerprint, current[1])
            return current[1]
        if current is not None and getattr(self, "listener_gate", None) is not None:
            # Reconstruct the prior roster only for a proven membership change.
            # Comparing its full fingerprint also covers ACLs and profile changes.
            cached = self._endpoint_cache
            zone, port = endpoint
            keys = [key for key in desired.endpoint_policies if key[0] == "tcp" and key[2:] == (port, zone)]
            if keys and all(self._surviving_member(k, cached.get(k), desired.endpoint_policies[k]) for k in keys):
                prior = replace(desired, endpoint_policies={k: cached[k] for k in keys}, exposure_decisions=[])
                templates = {d.endpoint.key: d for d in desired.exposure_decisions if d.endpoint.key in prior.endpoint_policies}
                for key, decision in templates.items():
                    for instance in cached[key].instance_id.split(","):
                        prior.exposure_decisions.append(replace(
                            decision, endpoint=replace(decision.endpoint, instance_id=instance)))
                if current[0] == self._policy_fingerprint(prior, endpoint, profile):
                    self._policy_generations[endpoint] = (fingerprint, current[1])
                    return current[1]
        generation = secrets.randbits(64) or 1
        self._policy_generations[endpoint] = (fingerprint, generation)
        return generation

    @staticmethod
    def _profile_generation(object_path: Path) -> int:
        return handler_admin.profile_state_generation(object_path)

    def _desired_tcp_values(
        self, desired: BackendProjection, profile_generation: int
    ) -> tuple[dict[int, tuple[int, int, int, int]], dict[tuple[int, int], tuple[int, int, int, int]]]:
        active_endpoints = set(desired.tcp_protection_profiles)
        for endpoint in set(self._policy_generations) - active_endpoints:
            self._policy_generations.pop(endpoint, None)

        # Only allocate generations for reachable endpoints. Multiple interfaces
        # of a zone share a single policy and profile generation in this call.
        index: _FingerprintIndex | None = None
        protected: dict[tuple[str, int], tuple[int, int, int, int]] = {}

        def endpoint_value(zone: str, port: int) -> tuple[int, int, int, int]:
            nonlocal index
            if not active_endpoints:
                return (_TCP_ALLOW, 0, 0, 0)
            endpoint = zone, port
            profile = desired.tcp_protection_profiles.get(endpoint)
            if not profile:
                return (_TCP_ALLOW, 0, 0, 0)
            if endpoint not in protected:
                if index is None and len(active_endpoints) > 1:
                    index = _FingerprintIndex(desired, active_endpoints)
                protected[endpoint] = (
                    _TCP_ALLOW,
                    _PROFILE_IDS[profile],
                    self._endpoint_generation(desired, endpoint, profile, index=index),
                    profile_generation,
                )
            return protected[endpoint]

        global_values = {port: endpoint_value("public", port) for port in desired.tcp_ports}
        zone_values: dict[tuple[int, int], tuple[int, int, int, int]] = {}
        ifaces = _interfaces()
        for zone, ports in desired.zone_tcp_ports.items():
            for interface in desired.config.ZONES.get(zone, {}).get("interfaces", []):
                if interface == "*":
                    continue
                ifindex = ifaces.index(interface)
                if ifindex is None:
                    ifaces.warn_missing(interface)
                    continue
                for port in ports:
                    zone_values[(ifindex, port)] = endpoint_value(zone, port)
        for zone, spec in desired.config.ZONES.items():
            for interface in spec.get("interfaces", []):
                if interface == "*":
                    continue
                ifindex = ifaces.index(interface)
                if ifindex is None:
                    continue
                for port in desired.tcp_ports:
                    zone_values.setdefault((ifindex, port), (0, 0, 0, 0))
        return global_values, zone_values

    def _zone_state(self, zone_map: BpfZonePortMap) -> dict[str, set[int]]:
        active = zone_map.active_entries()
        ifaces = _interfaces()
        result: dict[str, set[int]] = {}
        for zone, spec in self.config.ZONES.items():
            indices = set()
            for interface in spec.get("interfaces", []):
                if interface == "*":
                    continue
                ifindex = ifaces.index(interface)
                if ifindex is not None:
                    indices.add(ifindex)
            ports = {port for ifindex, port in active if ifindex in indices}
            if ports:
                result[zone] = ports
        return result

    def _apply_zone_delta(
        self,
        zone_map: BpfZonePortMap,
        desired_values: Mapping[tuple[int, int], int | tuple[int, ...]],
        dry_run: bool,
        additions: bool,
    ) -> None:
        current = zone_map.entries()
        desired_entries = set(desired_values)
        changed = {
            key for key in current & desired_entries
            if hasattr(zone_map, "value")
            and zone_map.value(*key)
            != (
                (desired_values[key],)
                if isinstance(desired_values[key], int)
                else desired_values[key]
            )
        }
        entries = ((desired_entries - current) | changed) if additions else (current - desired_entries)
        for ifindex, port in sorted(entries):
            ok = (
                self._map_operation(zone_map, "set", ifindex, port, desired_values[(ifindex, port)], dry_run)
                if additions
                else self._map_operation(zone_map, "delete", ifindex, port, dry_run)
            )
            if ok and not dry_run:
                log.debug("%s zone port %s %d", "+" if additions else "-", ifindex, port)

    @staticmethod
    def _profile_install_dir() -> Path:
        python_root = os.environ.get("PYTHON_LIB_DIR")
        if python_root:
            return Path(python_root).resolve().parent
        return Path(__file__).resolve().parents[2]

    @staticmethod
    def _profile_marker() -> Path:
        run_dir = Path(os.environ.get("RUN_STATE_DIR", "/run/auto_xdp"))
        return run_dir / _PROFILE_STATE_DIR / "tcp" / _MINECRAFT_PROFILE

    @staticmethod
    def _policy_generation_state_path() -> Path:
        return Path(os.environ.get("RUN_STATE_DIR", "/run/auto_xdp")) / _POLICY_GENERATION_STATE

    def _load_policy_generations(self) -> dict[tuple[str, int], tuple[str, int]]:
        try:
            data = json.loads(self._policy_generation_state_path().read_text(encoding="utf-8"))
            if data.get("schema") != 1 or not isinstance(data.get("entries"), list):
                return {}
            result: dict[tuple[str, int], tuple[str, int]] = {}
            for item in data["entries"]:
                zone = str(item["zone"])
                port = int(item["port"])
                fingerprint = str(item["fingerprint"])
                generation = int(item["generation"])
                if zone and 1 <= port <= 65535 and fingerprint and generation > 0:
                    result[(zone, port)] = (fingerprint, generation)
            return result
        except (AttributeError, KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
            return {}

    def _save_policy_generations(self) -> None:
        if self._policy_generations == getattr(
            self, "_persisted_policy_generations", self._policy_generations
        ):
            return
        try:
            atomic_write_json(
                self._policy_generation_state_path(),
                {
                    "schema": 1,
                    "entries": [
                        {
                            "zone": zone,
                            "port": port,
                            "fingerprint": fingerprint,
                            "generation": generation,
                        }
                        for (zone, port), (fingerprint, generation)
                        in sorted(self._policy_generations.items())
                    ],
                },
                mode=0o600,
            )
            self._persisted_policy_generations = dict(self._policy_generations)
        except OSError as exc:
            log.warning("Cannot persist policy generations: %s", exc)

    @staticmethod
    def _pinned_program_id(pin: Path) -> int | None:
        if not pin.exists():
            return None
        try:
            result = subprocess.run(
                ["bpftool", "-j", "prog", "show", "pinned", str(pin)],
                capture_output=True,
                text=True,
            )
        except OSError:
            return None
        if result.returncode != 0:
            return None
        try:
            value = json.loads(result.stdout)
            if isinstance(value, list):
                value = value[0]
            return int(value["id"])
        except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError):
            return None

    def _profile_command(self, action: str, profile_id: int, object_path: Path | None = None) -> bool:
        install_dir = self._profile_install_dir()
        command = [
            sys.executable,
            "-m",
            "auto_xdp.admin.cli",
            *([] if self.module_maintenance else ["--no-wait"]),
            "--config",
            self.config.TOML_CONFIG_PATH,
            "--bpf-pin-dir",
            self.config.BPF_PIN_DIR,
            "--install-dir",
            str(install_dir),
            "profile-handler",
            action,
            str(profile_id),
        ]
        if object_path is not None:
            command.append(str(object_path))
        try:
            result = subprocess.run(command, capture_output=True, text=True)
        except OSError as exc:
            self._profile_error = str(exc)
            log.error("Cannot run Minecraft profile handler command: %s", exc)
            return False
        if result.returncode == 0:
            return True
        detail = result.stderr.strip() or result.stdout.strip() or "unknown error"
        self._profile_error = detail
        log.error("Minecraft profile handler %s failed for profile %d: %s", action, profile_id, detail)
        return False

    def _managed_profile_handler(self) -> tuple[int, int] | None:
        try:
            value = json.loads(self._profile_marker().read_text(encoding="utf-8"))
            if (
                value["profile"] != _MINECRAFT_PROFILE
                or int(value["profile_id"]) != _PROFILE_IDS[_MINECRAFT_PROFILE]
            ):
                return None
            program_id = int(value["program_id"])
            profile_generation = int(value["profile_generation"])
            if program_id <= 0 or profile_generation <= 0:
                return None
            return program_id, profile_generation
        except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
            return None

    def _retained_profile_generation(
        self, profile_id: int, live_id: int | None, array_id: int | None,
        managed: tuple[int, int] | None,
    ) -> int | None:
        if live_id is None or array_id != live_id or not self._profile_egress_ready(profile_id):
            return None
        marker = Path(self.config.BPF_PIN_DIR) / "profile_handlers" / "tcp" / str(profile_id) / "state_contract"
        if marker.exists():
            # The metadata pin commits with the programs. It remains authoritative
            # if saving the daemon's separate object-hash record failed.
            return int.from_bytes(handler_admin._state_marker(marker)[:8], "little") or 1
        return managed[1] if managed is not None and managed[0] == live_id else None

    def _minecraft_scope(self, projection: BackendProjection) -> tuple[int, ...]:
        selected = projection.config.MINECRAFT_ASN
        if not selected:
            return ()
        endpoints = {(zone, port) for (protocol, _, port, zone), policy in projection.endpoint_policies.items()
                     if protocol == "tcp" and policy.allow and policy.profile == _MINECRAFT_PROFILE
                     and policy.subject == selected.subject}
        # Only reachable endpoints received a generation in _desired_tcp_values.
        return tuple(sorted(self._policy_generations[key][1] for key in endpoints if key in self._policy_generations))

    def _load_minecraft_filter(
        self, profile_id: int, obj: Path, generations: tuple[int, ...], expected: str,
    ) -> bool:
        # Rollback also comes here. Its live snapshot can intentionally differ
        # from the TOML that a second editor just saved. Never reopen that file.
        root = Path(self.config.BPF_PIN_DIR)
        config = Path(self.config.TOML_CONFIG_PATH)
        selected = self.config.MINECRAFT_ASN

        def prepare(maps: Path) -> None:
            if selected:
                minecraft_prefixes.stage(maps, config, selected, generations, expected)

        try:
            with ExitStack() as locks:
                if not self.module_maintenance:
                    locks.enter_context(handler_admin.nonblocking_locks())
                handler_admin.load_handler_object(
                    root / "tcp_profile_handlers", profile_id, obj,
                    root / "profile_handlers/tcp" / str(profile_id),
                    handler_admin.handler_shared_maps(obj, root), prepare_maps=prepare,
                )
        except (OSError, RuntimeError, ValueError) as exc:
            self._profile_error = str(exc)
            log.error("Cannot load Minecraft ASN filter: %s", exc)
            return False
        return True

    def _ensure_profile_handlers(
        self,
        desired: dict[tuple[str, int], str],
        profile_generation: int,
        dry_run: bool,
        generations: tuple[int, ...] = (),
    ) -> tuple[set[tuple[str, int]], int]:
        failures: set[tuple[str, int]] = set()
        install_dir = self._profile_install_dir()
        object_path = install_dir / "handlers" / f"{_MINECRAFT_PROFILE}_handler.o"
        for endpoint, profile in desired.items():
            if profile != _MINECRAFT_PROFILE:
                log.error("Unsupported TCP protection profile %r on %s/%d", profile, *endpoint)
                failures.add(endpoint)
        if failures:
            return set(desired), 0
        if not desired:
            return set(), 0
        if not object_path.is_file():
            self._profile_error = f"Minecraft profile object is missing: {object_path}"
            log.error("Minecraft profile object is missing: %s", object_path)
            return set(desired), 0

        profile_generation = self._profile_generation(object_path)

        profile_id = _PROFILE_IDS[_MINECRAFT_PROFILE]
        live_pin = Path(self.config.BPF_PIN_DIR) / "profile_handlers" / "tcp" / str(profile_id) / "prog"
        live_id = self._pinned_program_id(live_pin)
        managed = self._managed_profile_handler()
        object_digest = hashlib.sha256(object_path.read_bytes()).hexdigest()
        asn_identity = ""
        selected = getattr(self.config, "MINECRAFT_ASN", None)
        if selected and not dry_run:
            try:
                asn_identity = minecraft_prefixes.identity(
                    Path(self.config.TOML_CONFIG_PATH), selected, generations,
                )
            except (OSError, RuntimeError) as exc:
                self._profile_error = str(exc)
                log.error("Cannot prepare Minecraft ASN filter: %s", exc)
                return set(desired), 0
        try:
            record = json.loads(self._profile_marker().read_text(encoding="utf-8"))
            recorded_digest = record.get("object_digest")
            recorded_asn = record.get("asn_identity", "")
        except (OSError, ValueError, AttributeError):
            recorded_digest = None
            recorded_asn = ""
        self.tcp_profile_map.verify()
        array_value = self.tcp_profile_map.value(profile_id)
        array_id = array_value[0] if array_value else None
        if (managed == (live_id, profile_generation) and recorded_digest == object_digest and array_id == live_id
                and recorded_asn == asn_identity
                and self._profile_egress_ready(profile_id)):
            return failures, profile_generation
        if dry_run:
            log.info("Would load Minecraft profile handler ID %d", profile_id)
            return failures, profile_generation
        if asn_identity or recorded_asn:
            loaded = self._load_minecraft_filter(profile_id, object_path, generations, asn_identity)
        else:
            loaded = self._profile_command("load", profile_id, object_path)
        if not loaded:
            self.tcp_profile_map.refresh()
            # Retaining the old object cannot certify a different source filter
            # or grant admission to a newly assigned endpoint generation.
            if recorded_asn != asn_identity or (asn_identity and managed != (live_id, profile_generation)):
                return set(desired), 0
            restored = self.tcp_profile_map.value(profile_id)
            retained = self._retained_profile_generation(
                profile_id, self._pinned_program_id(live_pin), restored[0] if restored else None, managed,
            )
            if retained is not None:
                log.warning("Profile update rejected; retaining previous handler and session state")
                return failures, retained
            return set(desired), 0
        live_id = self._pinned_program_id(live_pin)
        self.tcp_profile_map.refresh()
        array_value = self.tcp_profile_map.value(profile_id)
        if (live_id is None or array_value is None or array_value[0] != live_id
                or not self._profile_egress_ready(profile_id)):
            self._profile_command("unload", profile_id)
            return set(desired), 0
        marker = self._profile_marker()
        try:
            atomic_write_json(
                marker,
                {
                    "profile": _MINECRAFT_PROFILE,
                    "profile_id": profile_id,
                    "program_id": live_id,
                    "profile_generation": profile_generation,
                    "object_digest": object_digest,
                    "asn_identity": asn_identity,
                    "asn_generations": generations,
                },
                mode=0o600,
            )
        except OSError as exc:
            log.error("Cannot record Minecraft profile ownership: %s", exc)
            # The verified replacement is already serving traffic. A bookkeeping
            # failure must not discard its shared live session state.
        log.info("Minecraft protection profile %d enabled", profile_id)
        return failures, profile_generation

    def _profile_egress_ready(self, profile_id: int) -> bool:
        root = Path(self.config.BPF_PIN_DIR)
        pin = root / "profile_handlers" / "tcp" / str(profile_id) / "egress"
        try:
            egress_id = handler_admin.pinned_program_id(pin) if pin.exists() else None
            return bool(
                egress_id is not None
                and handler_admin.prog_array_entry_id(root / "tc_profile_handlers", profile_id) == egress_id
                and handler_admin.handler_egress_id(root, 1, profile_id) == egress_id
            )
        except (OSError, RuntimeError):
            return False

    def _remove_stale_profile_handlers(
        self, desired: dict[tuple[str, int], str], dry_run: bool
    ) -> None:
        result = self._execution_result(dry_run)
        if desired:
            return
        profile_map = getattr(self, "tcp_profile_map", None)
        if profile_map is None:
            return
        profile_id = _PROFILE_IDS[_MINECRAFT_PROFILE]
        live_pin = Path(self.config.BPF_PIN_DIR) / "profile_handlers" / "tcp" / str(profile_id) / "prog"
        live_id = self._pinned_program_id(live_pin)
        profile_map.verify()
        array_value = profile_map.value(profile_id)
        array_id = array_value[0] if array_value else None
        if live_id is None and array_id is None:
            try:
                self._profile_marker().unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                log.warning("Cannot remove stale profile marker: %s", exc)
                result.failures.append(ApplyFailure(ApplyOperation("cleanup", "profiles", "remove marker"), str(exc)))
                return
            return
        if live_id is None or array_id != live_id:
            log.error("Cannot safely remove inconsistent Minecraft profile handler state")
            result.failures.append(ApplyFailure(ApplyOperation("cleanup", "profiles", "unload"), "inconsistent pinned profile handler state"))
            return
        if dry_run:
            log.info("Would unload stale Minecraft profile handler ID %d", profile_id)
            return
        if not self._profile_command("unload", profile_id):
            result.failures.append(ApplyFailure(ApplyOperation("cleanup", "profiles", "unload"), getattr(self, "_profile_error", "profile unload failed")))
            return
        profile_map.refresh()
        try:
            self._profile_marker().unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            log.warning("Cannot remove stale profile marker: %s", exc)
            result.failures.append(ApplyFailure(ApplyOperation("cleanup", "profiles", "remove marker"), str(exc)))
            return
        log.info("Minecraft protection profile %d disabled", profile_id)
        return

    def _cfg_flags(self, desired: BackendProjection) -> int:
        """Runtime gate flags plus host facts the data path must mirror.

        With net.ipv4.tcp_ecn=0 the listener refuses ECN, and Linux clears
        ecn_ok on handed-off cookie sockets too; the XDP SYN-ACK must then not
        offer ECN either, or only the client would use it.
        """
        flags = _compute_cfg_flags(desired, self._tcp_cache_sizer)
        if self._icmp_gate_held:
            flags &= ~XDP_CFG_FLAG_ICMP_REPLY
        try:
            if self._TCP_ECN_SYSCTL.read_text(encoding="ascii").strip() == "0":
                flags |= XDP_CFG_FLAG_ECN_REFUSED
        except OSError:
            pass
        return flags

    def ensure_conntrack_activation(self) -> bool | None:
        """Repair the conntrack activation table that the XDP data path needs.

        Without it, conntrack hooks may be inactive and XDP drops replies to
        connections this host initiated. Returns True after a repair, False
        when the table was intact, and None when the check itself failed.
        Errors are logged once per distinct message and never interrupt
        policy reconciliation.
        """
        try:
            repaired = linux_conntrack.ensure_active()
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
            detail = getattr(exc, "stderr", "") or str(exc)
            if detail != self._conntrack_check_error:
                log.error("Cannot verify Linux conntrack activation table inet %s: %s",
                          linux_conntrack.TABLE, detail)
            else:
                log.debug("Linux conntrack activation check still failing: %s", detail)
            self._conntrack_check_error = detail
            return None
        if self._conntrack_check_error is not None:
            log.info("Linux conntrack activation check recovered.")
            self._conntrack_check_error = None
        if repaired:
            log.warning("Linux conntrack activation table inet %s was missing or incomplete; "
                        "re-created it so XDP keeps admitting outbound replies.",
                        linux_conntrack.TABLE)
        return repaired

    def _syncookie_binding(self, config: cfg.ConfigSnapshot) -> tuple[int, int] | None:
        """Snapshot the XDP/TC identities once for all cookie endpoints.

        A transactional reload pre-seeds the candidate generation before the
        runtime loads the optional cookie program into it. Checking only the
        pin would close every cookie endpoint across the switch, including its
        established connections, until a later daemon sync. The runtime passes
        its capability decision instead; the daemon re-checks the real pin.
        """
        if not config.SYNCOOKIE_ENABLED or getattr(self, "syncookie_runtime_map", None) is None:
            return None
        if self.syncookie_program_expected:
            return (0, 0)  # Pre-seed only. Live program IDs are nonzero.
        return module_runtime.syncookie_binding(Path(config.BPF_PIN_DIR))

    @staticmethod
    def _pinned_map_id(path: str) -> int:
        fd = obj_get(path)
        try:
            return map_id(fd)
        finally:
            os.close(fd)

    def is_stale(self) -> bool:
        """Reopen if the active generation no longer matches or cannot be verified."""
        try:
            scopes = self.endpoint_map
            epoch = scopes._epoch
            gate = getattr(self, "listener_gate", None)
            return ((gate is not None and self._pinned_map_id(str(gate.root / "listen_gate")) != gate.ident)
                    or self._pinned_map_id(self.config.TCP_MAP_PATH) != self.tcp_map.map_id()
                    or self._pinned_map_id(scopes.path) != map_id(scopes.fd)
                    or epoch is None or self._pinned_map_id(epoch.path) != epoch.map_id())
        except OSError:
            return True

    def close(self) -> None:
        # The refresh thread writes its map until stop() returns.
        if self._abuseipdb_syncer is not None:
            self._abuseipdb_syncer.stop()
            self._abuseipdb_syncer = None
        if self._risk_maps is not None:
            self._risk_maps.close()
            self._risk_maps = None
        gate = getattr(self, "listener_gate", None)
        if gate is not None:
            gate.close()
            self.listener_gate = None
        if hasattr(self, "endpoint_map"):
            self.endpoint_map.close()
        if hasattr(self, "tcp_cache_map"):
            self.tcp_cache_map.close()
        self.tcp_map.close()
        self.udp_map.close()
        if hasattr(self, "tcp_profile_map"):
            self.tcp_profile_map.close()
        for zone_map in (getattr(self, "tcp_zone_map", None), getattr(self, "udp_zone_map", None)):
            if zone_map is not None:
                zone_map.close()
        self.trusted_map.close()
        if self._tcp_policy_map is not None:
            self._tcp_policy_map.close()
        if self._udp_policy_map is not None:
            self._udp_policy_map.close()
        if self.acl_maps is not None:
            self.acl_maps.close()
        if self.runtime_config_map is not None:
            self.runtime_config_map.close()
        cookie_runtime = getattr(self, "syncookie_runtime_map", None)
        if cookie_runtime is not None:
            cookie_runtime.close()
        if self.global_rl_map is not None:
            self.global_rl_map.close()
        if self.sctp_map is not None:
            self.sctp_map.close()
        if self.sit4_map is not None:
            self.sit4_map.close()
        for outer in (self.syn4_outer, self.syn6_outer, self.udprt4_outer, self.udprt6_outer):
            if outer is not None:
                outer.close()

    def get_applied_state(self) -> AppliedState:
        with _interface_round():
            zone_tcp_ports = self._zone_state(self.tcp_zone_map) if hasattr(self, "tcp_zone_map") else {}
            zone_udp_ports = self._zone_state(self.udp_zone_map) if hasattr(self, "udp_zone_map") else {}
        tcp_records = self._tcp_policy_map.active_structs() if self._tcp_policy_map is not None else {}
        return AppliedState(
            endpoint_policies=dict(getattr(self, "_endpoint_cache", {})),
            evidence={"endpoint_policies": "cached", "maps": "cached"},
            tcp_ports=self.tcp_map.active_ports(),
            udp_ports=self.udp_map.active_ports(),
            zone_tcp_ports=zone_tcp_ports,
            zone_udp_ports=zone_udp_ports,
            sctp_ports=self.sctp_map.active_ports() if self.sctp_map is not None else set(),
            trusted_cidrs=self.trusted_map.active_keys(),
            tcp_syn_rate_limits=self.syn_rate_map.active() if self.syn_rate_map is not None else {},
            tcp_syn_agg_rate_limits=self.syn_agg_rate_map.active() if self.syn_agg_rate_map is not None else {},
            tcp_syncookie_modes={
                port: _COOKIE_MODE_NAMES.get(fields[2], "off")
                for port, fields in tcp_records.items() if fields[2]
            },
            # A zero limit is meaningful for both auto and always modes.
            tcp_syncookie_rate_limits={port: fields[6] for port, fields in tcp_records.items() if fields[2]},
            udp_rate_limits=self.udp_rate_map.active() if self.udp_rate_map is not None else {},
            udp_agg_rate_limits=self.udp_agg_rate_map.active() if self.udp_agg_rate_map is not None else {},
            acl_rules=self.acl_maps.active_entries() if self.acl_maps is not None else {},
            bogon_filter_enabled=_cfg_flag_bogon(self.runtime_config_map),
            drop_events_enabled=_cfg_flag_drop_events(self.runtime_config_map),
            udp_global_byte_rate=self.global_rl_map.get() if self.global_rl_map is not None else None,
            xdp_runtime_config=self.runtime_config_map.get() if self.runtime_config_map is not None else None,
        )

    @property
    def last_apply_failures(self) -> int:
        """Compatibility count derived from the structured execution result."""
        result = getattr(self, "_apply_result", None) or self.last_apply_result
        return len(result.failures) if result is not None else 0

    def _execution_result(self, dry_run: bool = False) -> ApplyResult:
        result = getattr(self, "_apply_result", None)
        if result is None:
            result = self._apply_result = ApplyResult(dry_run=dry_run)
        return result

    def _map_operation(self, resource, method: str, *args, isolated: str | None = None, **kwargs) -> bool:
        operation = ApplyOperation(getattr(self, "_apply_stage", "prepare"),
                                   getattr(resource, "path", type(resource).__name__),
                                   f"{method} {args!r}")
        try:
            ok = getattr(resource, method)(*args, **kwargs)
            reason = getattr(resource, "last_error", "map operation returned failure")
        except (OSError, ValueError, OverflowError, struct.error) as exc:
            ok, reason = False, str(exc)
        result = self._execution_result()
        if not ok and isolated:
            # A protection with its own admission barrier can close just its
            # dependent ports and request a retry without stopping the others.
            result.unconfirmed[isolated] = reason or "map operation returned failure"
        elif not ok:
            result.failures.append(ApplyFailure(operation, reason))
        elif not result.dry_run:
            result.succeeded.append(operation)
        return ok

    @staticmethod
    def _scope_group(raw: bytes) -> tuple[int, int] | None:
        """The native (protocol, port) a scope key belongs to.

        Scope keys of one port shadow each other (address, then interface
        fallback), so a port is closed and reopened as one unit.
        """
        if len(raw) != _SCOPE_KEY.size:
            return None
        _, port, proto, _, _ = _SCOPE_KEY.unpack(raw)
        return proto, port

    def suspend_admission(self, groups: set[tuple[str, int]]) -> None:
        """Close all address and interface scopes for each affected port."""
        if not groups:
            return
        self._validate_admission_groups(groups)
        native = {(_SCOPE_PROTOCOLS[proto], port) for proto, port in groups}
        if self.is_stale():
            raise RuntimeError("Cannot suspend admission on stale XDP maps")
        gate = getattr(self, "listener_gate", None)
        if gate is not None:
            gate.suspend(groups)
        scopes = self.endpoint_map
        scopes.verify()
        before = {key: value for key, value in scopes.active().items() if self._scope_group(key) in native}
        failure = None
        for key, value in before.items():
            # Keep zero shadows over wildcard grants. set() invalidates the
            # TCP epoch before writing; only full admission republishes it.
            try:
                if value and not scopes.set(key, 0):
                    failure = getattr(scopes, "last_error", "") or "write failed"
            except OSError as exc:
                failure = str(exc)
        scopes.verify()
        after = scopes.active()
        if self.is_stale():
            raise RuntimeError("XDP maps changed during admission suspension")
        if failure or not before.keys() <= after.keys() or any(
                value and self._scope_group(key) in native for key, value in after.items()):
            raise RuntimeError(f"Cannot confirm XDP admission suspension: {failure or 'scope readback mismatch'}")

    def _syncookie_runtime(
        self, config: cfg.ConfigSnapshot, binding: tuple[int, int] | None, result: ApplyResult, *, prepare: bool,
    ) -> None:
        """Write only changes during prepare. Admission always reads the effective value."""
        runtime = getattr(self, "syncookie_runtime_map", None)
        if runtime is None:
            return
        target = (binding is not None, config.SYNCOOKIE_ACTIVATION_PERCENT, config.SYNCOOKIE_AUTO_MAX_PERCENT,
                  config.SYNCOOKIE_INVALID_ACK_RATE_PPS,
                  int(config.SYNCOOKIE_CHALLENGE_COOLDOWN_SECONDS * 1_000_000_000))
        try:
            if runtime.get() == target:
                return
            if prepare:
                self._map_operation(runtime, "set", *target, result.dry_run, isolated="sync_run_cfg")
            else:
                result.unconfirmed.setdefault("sync_run_cfg", "SYN-cookie runtime configuration could not be confirmed")
        except (OSError, RuntimeError) as exc:
            result.unconfirmed["sync_run_cfg"] = str(exc) or "SYN-cookie runtime configuration is unreadable"

    def _check_syncookie(
        self, desired: BackendProjection, binding: tuple[int, int] | None, result: ApplyResult,
    ) -> set[int]:
        """Close only dependent grants if the hook pair or runtime cannot be confirmed."""
        if result.dry_run:
            return set()
        if desired.tcp_syncookie_modes and (binding is None or self._syncookie_binding(desired.config) != binding):
            result.unconfirmed["syncookie"] = "SYN-cookie program binding changed during reconciliation"
        self._syncookie_runtime(desired.config, binding, result, prepare=False)
        problem = result.unconfirmed.get("syncookie") or result.unconfirmed.get("sync_run_cfg")
        if not problem or not desired.tcp_syncookie_modes:
            return set()

        # All grants on the same TCP port share one policy. Revoke even the
        # unchanged scopes that the initial revocation left serving.
        ports = set(desired.tcp_syncookie_modes)
        result.blocked_endpoints.update({
            key: problem for key, policy in desired.endpoint_policies.items()
            if policy.allow and key[0] == "tcp" and key[2] in ports
        })
        scopes = getattr(self, "endpoint_map", None)
        if scopes is not None:
            for raw, value in scopes.active().items():
                group = self._scope_group(raw)
                if value and group and group[0] == 6 and group[1] in ports:
                    self._map_operation(scopes, "set", raw, 0, result.dry_run)
        for port in self.tcp_map.active_ports() & ports:
            self._map_operation(self.tcp_map, "set", port, 0, result.dry_run)
        zones = getattr(self, "tcp_zone_map", None)
        if zones is not None:
            for key in zones.entries():
                if key[1] in ports:
                    self._map_operation(zones, "delete", *key, result.dry_run)
        return ports

    def _port_policy_targets(self, desired: BackendProjection) -> Iterator[
        tuple[int, BpfPortPolicyMap, dict[int, tuple[int, ...]]]
    ]:
        """One native record per port carries rates, prefixes and TCP cookie policy."""
        for proto, table, rates, aggregates in (
            (6, self._tcp_policy_map, desired.tcp_syn_rate_limits, desired.tcp_syn_agg_rate_limits),
            (17, self._udp_policy_map, desired.udp_rate_limits, desired.udp_agg_rate_limits),
        ):
            if table is not None:
                ports = {port for port in rates.keys() | aggregates.keys()
                         if rates.get(port) or aggregates.get(port)}
                modes = desired.tcp_syncookie_modes if proto == 6 else {}
                ports.update(port for port, mode in modes.items() if mode != "off")
                records = {}
                for port in ports:
                    mode = modes.get(port, "off")
                    limit = desired.tcp_syncookie_rate_limits.get(port, 0) if mode != "off" else 0
                    pressure = (desired.tcp_accept_pressure_until.get(port, 0)
                                if mode == "auto" and limit else 0)
                    records[port] = table.policy_fields(
                        rates.get(port, 0), aggregates.get(port, 0),
                        desired.rate_limit_source_prefix_v4, desired.rate_limit_source_prefix_v6,
                        pressure, _COOKIE_MODE_IDS[mode], limit)
                yield proto, table, records

    def _rate_outer_targets(self, desired: BackendProjection):
        """(protocol, outer map, wanted capacities) for each per-source rate table."""
        for proto, entries, v4, v6 in (
            (6, desired.tcp_rate_map_entries, "syn4_outer", "syn6_outer"),
            (17, desired.udp_rate_map_entries, "udprt4_outer", "udprt6_outer"),
        ):
            if getattr(self, v4, None) is not None:
                yield proto, getattr(self, v4), entries
            if getattr(self, v6, None) is not None:
                yield proto, getattr(self, v6), {
                    port: rate_map_entries_v6(capacity, config=desired.config)
                    for port, capacity in entries.items()}

    def _unsettled_groups(self, desired: BackendProjection) -> set[tuple[int, int]]:
        """Native ports whose admission or protection maps still differ from the target."""
        applied = self.get_applied_state()
        groups = ({(6, port) for port in desired.tcp_ports ^ applied.tcp_ports}
                  | {(17, port) for port in desired.udp_ports ^ applied.udp_ports})
        if self.sctp_map is not None:
            groups |= {(132, port) for port in desired.sctp_ports ^ applied.sctp_ports}
        tables: list[tuple[int, Mapping[int, object], Mapping[int, object]]] = [
            (proto, wanted, current) for proto, name, wanted, current in (
                (6, "syn_rate_map", desired.tcp_syn_rate_limits, applied.tcp_syn_rate_limits),
                (6, "syn_agg_rate_map", desired.tcp_syn_agg_rate_limits, applied.tcp_syn_agg_rate_limits),
                (6, "_tcp_policy_map", desired.tcp_syncookie_modes, applied.tcp_syncookie_modes),
                (6, "_tcp_policy_map", desired.tcp_syncookie_rate_limits, applied.tcp_syncookie_rate_limits),
                (17, "udp_rate_map", desired.udp_rate_limits, applied.udp_rate_limits),
                (17, "udp_agg_rate_map", desired.udp_agg_rate_limits, applied.udp_agg_rate_limits),
            ) if getattr(self, name, None) is not None
        ]
        tables += [(proto, wanted, outer.active()) for proto, outer, wanted in self._rate_outer_targets(desired)]
        for proto, wanted, current in tables:
            # An absent entry and a zero/"off" one protect identically.
            groups |= {(proto, port) for port in wanted.keys() | current.keys()
                       if (wanted.get(port) or "off") != (current.get(port) or "off")}
        # A port granted on named zone interfaces is admitted by its zone entries.
        ifaces = _interfaces()
        for proto, zone_ports, name in ((6, desired.zone_tcp_ports, "tcp_zone_map"),
                                        (17, desired.zone_udp_ports, "udp_zone_map")):
            zone_map = getattr(self, name, None)
            if zone_map is None:
                continue
            for zone, ports in zone_ports.items():
                for interface in desired.config.ZONES.get(zone, {}).get("interfaces", ()):
                    if interface == "*":
                        continue
                    ifindex = ifaces.index(interface)
                    if ifindex is None:
                        continue  # absent interface: the grant is deferred, not admitted
                    for port in ports:
                        value = zone_map.value(ifindex, port)
                        if not (value and value[0]):
                            groups.add((proto, port))
        # Protection shared by every port of a protocol.
        if self.global_rl_map is not None and self.global_rl_map.get() != desired.udp_global_byte_rate:
            groups |= {(17, port) for port in desired.udp_ports | applied.udp_ports
                       | {port for ports in desired.zone_udp_ports.values() for port in ports}}
        return groups

    def _retained_groups(
        self, desired: BackendProjection, scope_map: BpfEndpointScopeMap,
        scope_values: Mapping[bytes, int], changed: set[tuple[int, int]],
        blocked: Collection[EndpointKey],
    ) -> set[tuple[int, int]]:
        """Ports a failed round did not touch: their confirmed admission is kept.

        A port qualifies only if no endpoint on it changed since the last fully
        confirmed round or was blocked by this one (a protection profile that
        failed to install, for example), its protection maps already equal the
        target, and its scope keys (allows and deny shadows alike) are exactly
        the wanted ones. Everything else stays closed until a round completes.
        """
        try:
            # Runtime timing and gate flags (bogon filter, endpoint gate, ...)
            # protect every port; a round that could not write them keeps none.
            runtime = self.runtime_config_map
            if runtime is None or runtime.get() != desired.xdp_runtime_config \
                    or runtime.get_cfg_flags() != self._cfg_flags(desired):
                return set()
            unsettled = self._unsettled_groups(desired)
        except (OSError, RuntimeError):
            return set()
        active = scope_map.active()
        rejected: set[tuple[int, int] | None] = {
            *changed, *unsettled, *((_SCOPE_PROTOCOLS[key[0]], key[2]) for key in blocked)}
        for raw in active.keys() | scope_values.keys():
            wanted, current = scope_values.get(raw), active.get(raw)
            if (wanted is not None and current != wanted) or (wanted is None and current):
                rejected.add(self._scope_group(raw))
        return {group for group in map(self._scope_group, active) if group is not None} - rejected

    @staticmethod
    def _scope_indexes(interfaces: tuple[str, ...]) -> list[int]:
        if not interfaces:
            return [0]
        ifaces = _interfaces()
        indexes = []
        for name in interfaces:
            index = ifaces.index(name)
            if index is not None:
                indexes.append(index)
            # Only a confirmed absence is deferred. Lookup/enumeration
            # failures on a present interface must still fail closed.
            elif ifaces.present(name):
                raise ifaces.error(name)
        return indexes

    def _scope_values(
        self, desired: DesiredState, *,
        dependencies: dict[EndpointKey, dict[bytes, int]] | None = None,
    ) -> tuple[
        dict[bytes, int], dict[EndpointKey, str], dict[EndpointKey, str],
    ]:
        values: dict[bytes, int] = {}
        blocked: dict[EndpointKey, str] = {}
        deferred: dict[EndpointKey, str] = {}
        ifaces = _interfaces()
        public: dict[bytes, list[EndpointKey]] = {}
        for key, policy in desired.endpoint_policies.items():
            try:
                interfaces, families, address = endpoint_scope(key, desired.config)
                indexes = self._scope_indexes(interfaces)
            except (OSError, ValueError) as exc:
                if policy.allow:
                    blocked[key] = str(exc)
                continue
            if not indexes and policy.allow:
                deferred[key] = "waiting for zone interfaces: " + ", ".join(interfaces)
            for family in families:
                packed = ipaddress.ip_address(address).packed.ljust(16, b"\0") if address else bytes(16)
                for index in indexes:
                    raw = _SCOPE_KEY.pack(index, key[2], _SCOPE_PROTOCOLS[key[0]],
                                          2 if family == 4 else 10, packed)
                    # A deny on the same native key always wins.
                    values[raw] = min(values.get(raw, 1), int(policy.allow))
                    if dependencies is not None:
                        # A conflicting deny must not confirm the losing grant.
                        dependencies.setdefault(key, {})[raw] = int(policy.allow)
                    if index == 0:
                        public.setdefault(raw, []).append(key)
        # Public fallback must never grant admission on a named private NIC.
        for raw, owners in public.items():
            _, port, proto, family, _ = _SCOPE_KEY.unpack(raw)
            for zone, spec in desired.config.ZONES.items():
                if zone == "public":
                    continue
                for interface in spec.get("interfaces", ()):
                    if interface == "*":
                        continue
                    ifindex = ifaces.index(interface)
                    if ifindex is None:
                        continue
                    shadow = _SCOPE_KEY.pack(ifindex, port, proto, family, bytes(16))
                    # An explicit zone entry takes precedence over this default.
                    expected = values.setdefault(shadow, 0)
                    if dependencies is not None:
                        for owner in owners:
                            dependencies[owner][shadow] = expected
        return values, blocked, deferred

    @staticmethod
    def _unresolved_scope_closed(
        key: EndpointKey, config: cfg.ConfigSnapshot, active: Mapping[bytes, int],
    ) -> bool:
        """Prove default-deny closure when no native scope key can be emitted.

        The caller must first confirm the scope map and enabled endpoint gate.
        Any potentially matching allow keeps an unresolved scope unconfirmed.
        """
        protocol, address, port, zone = key
        interfaces = tuple(name for name in config.ZONES.get(zone, {}).get("interfaces", ()) if name != "*")
        indexes = None
        if interfaces:
            try:
                indexes = {index for index, name in _interfaces().listing() if name in interfaces}
            except OSError:
                return False
            if not indexes:
                return True  # This named zone currently has no ingress interface.
        ip = None if address == "*" else ipaddress.ip_address(address.split("%", 1)[0])
        families = (2, 10) if ip is None else (2 if ip.version == 4 else 10,)
        packed = None if ip is None or ip.is_unspecified else ip.packed.ljust(16, b"\0")
        proto = {"tcp": 6, "udp": 17, "sctp": 132}[protocol]
        for raw, allow in active.items():
            if not allow:
                continue
            raw_index, raw_port, raw_proto, raw_family, raw_address = struct.unpack("=IHBB16s", raw)
            if raw_port != port or raw_proto != proto or raw_family not in families:
                continue
            if indexes is not None and raw_index != 0 and raw_index not in indexes:
                continue
            if packed is None or raw_address in (bytes(16), packed):
                return False
        return True

    def verify_kernel_state(self) -> int:
        """Re-read userspace-owned config maps from the kernel and repair caches.

        Returns the total number of discrepancies found (0 = kernel matches cache).
        """
        total = 0
        total += self.tcp_map.verify()
        total += self.udp_map.verify()
        if hasattr(self, "tcp_profile_map"):
            total += self.tcp_profile_map.verify()
        for zone_map in (getattr(self, "tcp_zone_map", None), getattr(self, "udp_zone_map", None)):
            if zone_map is not None:
                total += zone_map.verify()
        if self.sctp_map is not None:
            total += self.sctp_map.verify()
        total += self.trusted_map.verify()
        if self._tcp_policy_map is not None:
            total += self._tcp_policy_map.verify()
        if self._udp_policy_map is not None:
            total += self._udp_policy_map.verify()
        if self.acl_maps is not None:
            total += self.acl_maps.verify()
        if self.sit4_map is not None:
            total += self.sit4_map.verify()
        for outer in (self.syn4_outer, self.syn6_outer, self.udprt4_outer, self.udprt6_outer):
            if outer is not None:
                total += outer.verify()
        if total:
            log.warning(
                "Kernel state verification found %d drifted map entr%s; caches repaired, corrective sync recommended.",
                total, "y" if total == 1 else "ies",
            )
        return total

    def _prepare_icmp(self, root: Path, enabled: bool, gate_published: bool) -> None:
        """Load the ICMP handler without letting its failure stop policy sync.

        Enabling it on a running generation stays all-or-nothing for ICMP: the
        gate is not published. Manual apply/start raises the error to its
        operator; the daemon, which never builds the kernel dependency, holds
        the gate back, reports the cause and keeps applying every other policy.
        Once Echo Replies are already closed by the gate, or the runtime start
        says no XDP is attached that a rejected candidate would protect, a
        failed load is reported once and retried later in the same way.
        """
        tolerated = enabled and (gate_published or getattr(self, "icmp_degrade_ok", False))
        held = enabled and not tolerated and not self.module_maintenance
        now = time.monotonic()
        if (not self.module_maintenance and now < getattr(self, "_icmp_retry_at", 0.0)
                and (tolerated or (held and self._icmp_gate_held))):
            return
        try:
            # Policy sync never waits for module maintenance or starts a build.
            # Manual apply/start owns that work; background retries are best effort.
            with ExitStack() as limits:
                if not self.module_maintenance:
                    limits.enter_context(handler_admin.nonblocking_locks())
                    limits.enter_context(kernel_modules.builds_disabled())
                module_runtime.prepare_icmp(root, enabled=enabled)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            if held:
                # A config reload cannot build or wait: leave Echo Replies as
                # they were instead of failing the whole policy round.
                cause = module_runtime._failure_cause(exc)
                if cause != self._icmp_gate_held:
                    log.error(
                        "ICMP reply validation stays off: its handler could not be loaded (%s). "
                        "Echo Replies are not validated until 'axdp handler apply icmp "
                        "--set enabled=true' succeeds; all other policy is still applied.", cause)
                self._icmp_gate_held = cause
                # Another loader holding the lock is over in moments; a missing
                # build or a rejected object needs an operator.
                busy = isinstance(exc, handler_admin.HandlerBusy)
                self._icmp_retry_at = now if busy else now + _ICMP_RETRY_SECONDS
                return
            if not tolerated or not self._icmp_slots_free(root):
                raise
            self._icmp_retry_at = now + _ICMP_RETRY_SECONDS
            if isinstance(exc, (kernel_modules.BuildRequired, handler_admin.HandlerBusy)):
                # The runtime start (or `axdp handler apply`) builds it and
                # reports the outcome; the gate already holds replies closed.
                log.info("ICMP handler not retried: %s", exc)
                return
            message = module_runtime.note_icmp_degraded(exc)
            # Candidate pre-seed (gate not yet published): the runtime start
            # reports once, from its handler step; only the daemon reports here.
            if message and gate_published:
                log.error("%s", message)
            elif message:
                log.info("ICMP handler not loaded yet: %s", exc)
        else:
            self._icmp_retry_at = 0.0
            self._icmp_gate_held = None

    def config_reloaded(self) -> None:
        """An operator reload retries a held or degraded module at once."""
        self._icmp_retry_at = 0.0

    @staticmethod
    def _icmp_slots_free(root: Path) -> bool:
        # Echo Replies only drop while both protocol slots are empty.
        try:
            return module_runtime.icmp_slots_free(root)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            return False

    @staticmethod
    def _effective_acl_ports(rules: dict[tuple[str, str], frozenset[int]],
                             proto: str, cidr: str) -> frozenset[int]:
        network = ipaddress.ip_network(cidr)
        while True:
            ports = rules.get((proto, str(network)))
            if ports is not None:
                return ports
            if network.prefixlen == 0:
                return frozenset()
            network = network.supernet()

    def _revoke_admission(self, plan: ReconcilePlan,
                          desired_acl: dict[tuple[str, str], frozenset[int]], dry_run: bool) -> bool:
        """Close removed grants before any module preparation can fail or defer."""
        changed = False
        for proto in ("tcp", "udp", "sctp"):
            table = getattr(self, f"{proto}_map", None)
            if table is None:
                continue
            for port in sorted(getattr(plan, f"{proto}_ports_to_remove")):
                if self._map_operation(table, 'set', port, 0, dry_run):
                    log.debug("%s -%d (stopped)", proto.upper(), port)
                    changed = True
        # Trust and ACL entries can also admit traffic independently of a grant.
        for cidr in sorted(plan.trusted_cidrs_to_remove):
            if self._map_operation(self.trusted_map, 'delete', cidr, dry_run):
                log.info("TRUST -%s (removed)", cidr)
                changed = True
        if (plan.acl_rules_to_remove or plan.acl_rules_to_upsert) and self.acl_maps is not None:
            current_acl = self.acl_maps.active_entries()
            for proto, cidr in plan.acl_rules_to_remove | plan.acl_rules_to_upsert.keys():
                old_ports = self._effective_acl_ports(current_acl, proto, cidr)
                desired_ports = self._effective_acl_ports(desired_acl, proto, cidr)
                if old_ports - desired_ports:
                    # Retain a shadow over any broader LPM rule until admission.
                    if self._map_operation(self.acl_maps, 'set', proto, cidr,
                                           sorted(old_ports & desired_ports), dry_run):
                        changed = True
        return changed

    def apply_reconcile_plan(
        self,
        plan: ReconcilePlan,
        dry_run: bool,
        desired_state: DesiredState,
        observed_state: ObservedState | None = None,
    ) -> None:
        if not isinstance(desired_state, BackendProjection):
            desired_state, _ = project_endpoint_policies(desired_state)
        if not getattr(self, "_defer_global_admission", False):
            self._apply_result = ApplyResult(dry_run=dry_run, plan=plan)
        changed = self._revoke_admission(plan, desired_state.acl_rules, dry_run)
        if desired_state.endpoint_policy_enabled and self.last_apply_failures:
            log.warning("Revocation failed; preserving protection state and skipping admission")
            return
        if not dry_run and self.runtime_config_map is not None:
            root = Path(desired_state.config.BPF_PIN_DIR)
            enabled = desired_state.config.ICMP_REPLY_ENABLED
            gate = bool((self.runtime_config_map.get_cfg_flags() or 0) & XDP_CFG_FLAG_ICMP_REPLY)
            if not enabled or gate:
                # A later enable starts from a fresh attempt, and a gate that
                # an operator's apply/start published is never withdrawn here.
                self._icmp_gate_held = None
            if enabled or gate or (root / "modules/icmp").exists():
                self._prepare_icmp(root, enabled, gate)
        if self.sctp_map is not None:
            for port in sorted(plan.sctp_ports_to_add if not desired_state.endpoint_policy_enabled else set()):
                if self._map_operation(self.sctp_map, 'set', port, 1, dry_run):
                    log.info("SCTP +%d", port)
                    changed = True

        # HASH maps need delete, not write-zero, when trust entries disappear.
        for ip_str in sorted(plan.trusted_cidrs_to_add):
            tag = f" [{desired_state.config.TRUSTED_SRC_IPS[ip_str]}]" if ip_str in desired_state.config.TRUSTED_SRC_IPS else ""
            if self._map_operation(self.trusted_map, 'set', ip_str, 1, dry_run):
                log.info("TRUST +%s%s", ip_str, tag)
                changed = True

        if not changed:
            log.debug("Whitelist up-to-date.")

        # Delete obsolete entries before inserts so a full hash can turn over.
        # One journalled update changes rates, prefixes and cookie settings together.
        for proto, table, wanted in self._port_policy_targets(desired_state):
            protocol = "tcp" if proto == 6 else "udp"
            current_records = table.active_structs()
            for port in sorted(current_records.keys() - wanted.keys()):
                if self._map_operation(table, "delete", port, dry_run):
                    log.info("%s port %d rate policy removed", protocol, port)
            for port, fields in sorted(wanted.items()):
                if current_records.get(port) == fields:
                    continue
                if self._map_operation(table, "set_fields", port, fields, dry_run):
                    log.info("%s port %d rate=%d aggregate=%d source prefixes=/%d,/%d",
                             protocol, port, fields[0], fields[1], desired_state.rate_limit_source_prefix_v4,
                             desired_state.rate_limit_source_prefix_v6)

        # Legacy adapters can supply independent rate maps without a backing struct.
        if self._tcp_policy_map is None and self.syn_rate_map is not None:
            self._apply_rate_map_delta(
                self.syn_rate_map,
                plan.tcp_syn_rate_limits_to_upsert,
                plan.tcp_syn_rate_limits_to_remove,
                dry_run,
                "tcp",
                {} if observed_state is None else observed_state.tcp_processes,
            )

        if self._tcp_policy_map is None and self.syn_agg_rate_map is not None:
            self._apply_rate_map_delta(
                self.syn_agg_rate_map,
                plan.tcp_syn_agg_rate_limits_to_upsert,
                plan.tcp_syn_agg_rate_limits_to_remove,
                dry_run,
                "tcp_syn_agg",
            )

        if self._udp_policy_map is None and self.udp_rate_map is not None:
            self._apply_rate_map_delta(
                self.udp_rate_map,
                plan.udp_rate_limits_to_upsert,
                plan.udp_rate_limits_to_remove,
                dry_run,
                "udp",
                {} if observed_state is None else observed_state.udp_processes,
            )

        if self._udp_policy_map is None and self.udp_agg_rate_map is not None:
            self._apply_rate_map_delta(
                self.udp_agg_rate_map,
                plan.udp_agg_rate_limits_to_upsert,
                plan.udp_agg_rate_limits_to_remove,
                dry_run,
                "udp_agg",
            )

        for _, outer, wanted in self._rate_outer_targets(desired_state):
            self._apply_rate_outer_delta(outer, wanted, dry_run)

        if self.acl_maps is not None:
            self._apply_acl_delta(plan, dry_run)

        if self.runtime_config_map is not None:
            cfg_flags = self._cfg_flags(desired_state)
            current = self.runtime_config_map.get()
            current_flags = self.runtime_config_map.get_cfg_flags() or 0
            if desired_state.xdp_runtime_config != current or cfg_flags != current_flags:
                self._map_operation(self.runtime_config_map, 'set', desired_state.xdp_runtime_config, cfg_flags, dry_run)

        if self.global_rl_map is not None and plan.udp_global_byte_rate_update is not None:
            rate = plan.udp_global_byte_rate_update
            if self._map_operation(self.global_rl_map, 'set', rate, dry_run):
                if rate:
                    log.info("UDP global rate limit set to %d bytes/s", rate)
                else:
                    log.info("UDP global rate limit disabled")

        if self.sit4_map is not None:
            desired_sit4 = set(desired_state.config.SIT4_ENDPOINTS)
            current_sit4 = self.sit4_map.active_keys()
            for ip_str in sorted(desired_sit4 - current_sit4):
                if self._map_operation(self.sit4_map, 'set', ip_str, dry_run):
                    log.info("SIT4 +%s (6in4 tunnel endpoint added)", ip_str)
            for ip_str in sorted(current_sit4 - desired_sit4):
                if self._map_operation(self.sit4_map, 'delete', ip_str, dry_run):
                    log.info("SIT4 -%s (6in4 tunnel endpoint removed)", ip_str)

        if not getattr(self, "_defer_global_admission", False):
            # Standalone calls have no outer reconcile admission barrier.
            result = self._execution_result()
            binding = self._syncookie_binding(desired_state.config)
            self._syncookie_runtime(desired_state.config, binding, result, prepare=True)
            blocked = self._check_syncookie(desired_state, binding, result)
            if blocked:
                plan = replace(plan, tcp_ports_to_add=plan.tcp_ports_to_add - blocked)

        # BPF maps do not provide a transaction.  Prepare all protection state
        # first, then expose new TCP/UDP ports only if that preparation passed.
        # A failed map update leaves the port closed and is retried next round.
        if self.last_apply_failures:
            if plan.tcp_ports_to_add or plan.udp_ports_to_add:
                log.warning(
                    "Keeping new TCP/UDP ports closed because protection setup "
                    "failed (%d map update failure(s)).",
                    self.last_apply_failures,
                )
        elif not getattr(self, "_defer_global_admission", False):
            self._apply_global_admission(plan, dry_run)

        if self.last_apply_failures and not dry_run and not getattr(self, "_defer_global_admission", False):
            log.warning(
                "%d BPF map update%s failed this reconcile; kernel state may lag desired state.",
                self.last_apply_failures,
                "" if self.last_apply_failures == 1 else "s",
            )

    def _apply_global_admission(self, plan: ReconcilePlan, dry_run: bool) -> None:
        tcp_values = getattr(self, "_desired_tcp_global_values", {})
        for port in sorted(plan.tcp_ports_to_add):
            value = tcp_values.get(port, (_TCP_ALLOW, 0, 0, 0))
            if self._map_operation(self.tcp_map, 'set', port, value, dry_run):
                log.debug("TCP +%d", port)
        for port in sorted(plan.udp_ports_to_add):
            if self._map_operation(self.udp_map, 'set', port, 1, dry_run):
                log.debug("UDP +%d", port)

    def reconcile(
        self,
        desired_state: DesiredState,
        dry_run: bool,
        observed_state: ObservedState | None = None,
    ) -> ApplyResult:
        # Every stage plans from one set of interface lookups. Whatever keeps
        # or confirms an admission afterwards resolves the interfaces again.
        with _interface_round():
            return self._reconcile(desired_state, dry_run, observed_state)

    def _reconcile(
        self,
        desired_state: DesiredState,
        dry_run: bool,
        observed_state: ObservedState | None,
    ) -> ApplyResult:
        original = desired_state
        result = ApplyResult(dry_run=dry_run)
        self._apply_result = result
        if hasattr(self, "_config") and self.config.BPF_PIN_DIR != desired_state.config.BPF_PIN_DIR:
            raise RuntimeError("BPF pin directory changed; reopen the backend")
        self._config = desired_state.config
        projection, blocked = project_endpoint_policies(desired_state)
        if not dry_run:
            self._prepare_tcp_cache(projection)
        result.plan = self.build_reconcile_plan(projection, self.get_applied_state())
        result.plan.target = original
        result.blocked_endpoints.update(blocked)
        scope_values, scope_blocked, deferred = self._scope_values(projection) if projection.endpoint_policy_enabled else ({}, {}, {})
        result.blocked_endpoints.update(scope_blocked)
        result.deferred_endpoints.update(deferred)
        cookie_binding = self._syncookie_binding(projection.config)
        if (projection.tcp_syncookie_modes and projection.config.SYNCOOKIE_ENABLED
                and cookie_binding is None and not dry_run and not self.module_maintenance
                and not module_runtime.degraded_reason("syncookie")):
            # A transient inspection failure must schedule a retry even when
            # the projection below removes all affected ports. Known startup
            # degradation already has a diagnostic and waits for activation.
            result.unconfirmed["syncookie"] = "SYN-cookie XDP/TC binding could not be verified"
        for endpoint_key, policy in projection.endpoint_policies.items():
            if not policy.allow or endpoint_key in deferred:
                continue
            required = []
            if endpoint_key[0] == "sctp":
                required.append("sctp_map")
            if policy.syn_rate:
                required.extend(("syn_rate_map", "syn4_outer", "syn6_outer"))
            if policy.syn_aggregate_rate:
                required.append("syn_agg_rate_map")
            if policy.udp_rate:
                required.extend(("udp_rate_map", "udprt4_outer", "udprt6_outer"))
            if policy.udp_byte_rate:
                required.append("udp_agg_rate_map")
            if endpoint_key[0] == "udp" and projection.udp_global_byte_rate:
                required.append("global_rl_map")
            if policy.syncookie_mode != "off":
                required.extend(("_tcp_policy_map", "syncookie_runtime_map"))
                if cookie_binding is None:
                    scope_blocked[endpoint_key] = "SYN-cookie XDP/TC binding is unavailable"
            missing = [name for name in required if getattr(self, name, None) is None]
            if missing:
                scope_blocked[endpoint_key] = "required protection unavailable: " + ", ".join(missing)
        result.blocked_endpoints.update(scope_blocked)
        closed_scopes = {**deferred, **scope_blocked}
        if closed_scopes:
            projection = replace(projection, endpoint_policies={
                key: replace(policy, allow=False, reason=closed_scopes[key]) if key in closed_scopes else policy
                for key, policy in projection.endpoint_policies.items()})
            projection, _ = project_endpoint_policies(projection)
            scope_values, _, _ = self._scope_values(projection)
        if not hasattr(self, "_policy_generations"):
            self._policy_generations = {}
        if not hasattr(self, "_persisted_policy_generations"):
            self._persisted_policy_generations = dict(self._policy_generations)

        scope_map = getattr(self, "endpoint_map", None)
        # Native ports on which an endpoint was added, removed or modified
        # since the last fully confirmed round. Only these are closed and
        # reopened; every other port keeps serving through this round.
        changed_groups: set[tuple[int, int]] = set()
        tentative_profile_generation = 0
        tcp_zone_values: dict[tuple[int, int], tuple[int, int, int, int]] = {}
        udp_zone_values: dict[tuple[int, int], int] = {}
        tcp_zone_map = getattr(self, "tcp_zone_map", None)
        udp_zone_map = getattr(self, "udp_zone_map", None)

        def revoke() -> None:
            nonlocal projection, tentative_profile_generation
            physical_plan = self.build_reconcile_plan(projection, self.get_applied_state())
            self._revoke_admission(physical_plan, projection.acl_rules, dry_run)
            if projection.endpoint_policy_enabled:
                if scope_map is None or self.runtime_config_map is None:
                    result.failures.append(ApplyFailure(ApplyOperation("prepare", "endpoint_scopes", "open"),
                                                       "canonical endpoint admission maps are unavailable"))
                    projection = replace(projection, tcp_ports=set(), udp_ports=set(), sctp_ports=set(),
                                            zone_tcp_ports={}, zone_udp_ports={})
                if scope_map is not None:
                    try:
                        if not dry_run:
                            scope_map.verify()
                    except (OSError, RuntimeError) as exc:
                        result.failures.append(ApplyFailure(ApplyOperation("revoke", "endpoint_scopes", "read"), str(exc)))
                    confirmed = getattr(self, "_endpoint_cache", {})
                    changed_groups.update(
                        (_SCOPE_PROTOCOLS[key[0]], key[2])
                        for key in confirmed.keys() | projection.endpoint_policies.keys()
                        if confirmed.get(key) != projection.endpoint_policies.get(key)
                        and not self._surviving_member(key, confirmed.get(key), projection.endpoint_policies.get(key)))
                    # Prefix changes live on the projection, not EndpointPolicy.
                    # Close these groups before replacing their protection and
                    # never retain a stale prefix on a failed prepare.
                    for proto, table, wanted in self._port_policy_targets(projection):
                        current_records = table.active_structs()
                        changed_groups.update(
                            (proto, port) for port in current_records.keys() | wanted.keys()
                            if table.admission_fields(current_records.get(port)) != table.admission_fields(wanted.get(port))
                        )
                    for raw, value in scope_map.active().items():
                        group = self._scope_group(raw)
                        if value and (group is None or group in changed_groups
                                      or scope_values.get(raw) != value):
                            self._map_operation(scope_map, "set", raw, 0, dry_run)
                    after_revoke = scope_map.active()
                    for raw, value in scope_values.items():
                        if not value and after_revoke.get(raw) != 0:
                            self._map_operation(scope_map, "set", raw, 0, dry_run)

            install_dir = self._profile_install_dir()
            profile_object = install_dir / "handlers" / f"{_MINECRAFT_PROFILE}_handler.o"
            tentative_profile_generation = (
                self._profile_generation(profile_object) if profile_object.is_file() else 0
            )
            managed = self._managed_profile_handler()
            if (profile_object.is_file()
                    and handler_admin.handler_state.object_contract(profile_object) is not None):
                live_pin = Path(self.config.BPF_PIN_DIR) / "profile_handlers" / "tcp" / "1" / "prog"
                array_value = self.tcp_profile_map.value(1)
                retained = self._retained_profile_generation(
                    1, self._pinned_program_id(live_pin), array_value[0] if array_value else None, managed,
                )
                if retained is not None:
                    # Revoke policy changes, but keep the live state epoch until
                    # the candidate has passed compatibility and publication.
                    tentative_profile_generation = retained
            desired_global, desired_zone = self._desired_tcp_values(
                projection, tentative_profile_generation
            )
            desired_udp_zone = self._desired_udp_zone_values(projection)
            if tcp_zone_map is not None:
                self._apply_zone_delta(tcp_zone_map, desired_zone, dry_run, additions=False)
            if udp_zone_map is not None:
                self._apply_zone_delta(udp_zone_map, desired_udp_zone, dry_run, additions=False)

            # Policy/profile replacement is close-before-open.  Removing the old
            # admission also guarantees the base reconcile sees the endpoint as an
            # addition and writes the complete new generation atomically.
            for port in self.tcp_map.active_ports() & set(desired_global):
                current = self.tcp_map.value(port) if hasattr(self.tcp_map, "value") else None
                if current is not None and current != desired_global[port]:
                    self._map_operation(self.tcp_map, 'set', port, (0, 0, 0, 0), dry_run)
            if tcp_zone_map is not None:
                for key in tcp_zone_map.entries() & set(desired_zone):
                    current = tcp_zone_map.value(*key) if hasattr(tcp_zone_map, "value") else None
                    if current is not None and current != desired_zone[key]:
                        self._map_operation(tcp_zone_map, 'set', *key, (0, 0, 0, 0), dry_run=dry_run)
                for key, tcp_value in desired_zone.items():
                    if tcp_zone_map.value(*key) != tcp_value and key[1] in desired_global:
                        self._map_operation(self.tcp_map, 'set', key[1], (0, 0, 0, 0), dry_run)
            if udp_zone_map is not None:
                for key in udp_zone_map.entries() & set(desired_udp_zone):
                    current = udp_zone_map.value(*key) if hasattr(udp_zone_map, "value") else None
                    if current is not None and current != (desired_udp_zone[key],):
                        self._map_operation(udp_zone_map, 'set', *key, 0, dry_run=dry_run)
                for key, udp_value in desired_udp_zone.items():
                    if udp_zone_map.value(*key) != (udp_value,) and key[1] in projection.udp_ports:
                        self._map_operation(self.udp_map, 'set', key[1], 0, dry_run)

        def prepare() -> None:
            nonlocal tcp_zone_values, udp_zone_values
            failed_profile_endpoints, profile_generation = self._ensure_profile_handlers(
                projection.tcp_protection_profiles,
                tentative_profile_generation,
                dry_run,
                self._minecraft_scope(projection),
            )
            if failed_profile_endpoints:
                result.blocked_endpoints.update({key: "protection profile installation failed"
                    for key, policy in projection.endpoint_policies.items()
                    if policy.allow and (key[3], key[2]) in failed_profile_endpoints})
                result.failures.append(ApplyFailure(ApplyOperation("prepare", "profiles", "install"),
                                                   getattr(self, "_profile_error", "protection profile installation failed")))
                return

            self._desired_tcp_global_values, tcp_zone_values = self._desired_tcp_values(
                projection, profile_generation
            )
            udp_zone_values = self._desired_udp_zone_values(projection)

            if projection.endpoint_policy_enabled and result.failures:
                return
            self._defer_global_admission = True
            try:
                physical_plan = self.build_reconcile_plan(projection, self.get_applied_state())
                self.apply_reconcile_plan(physical_plan, dry_run, projection, observed_state)
                self._syncookie_runtime(projection.config, cookie_binding, result, prepare=True)
            finally:
                self._defer_global_admission = False

        cookie_checked = False

        def admit() -> None:
            nonlocal cookie_checked, tcp_zone_values
            blocked_tcp_ports = self._check_syncookie(projection, cookie_binding, result)
            cookie_checked = True
            if blocked_tcp_ports:
                tcp_zone_values = {key: value for key, value in tcp_zone_values.items()
                                   if key[1] not in blocked_tcp_ports}
                for raw in scope_values:
                    group = self._scope_group(raw)
                    if group and group[0] == 6 and group[1] in blocked_tcp_ports:
                        scope_values[raw] = 0
            if not self.last_apply_failures:
                if tcp_zone_map is not None:
                    self._apply_zone_delta(
                        tcp_zone_map, tcp_zone_values, dry_run, additions=True
                    )
                if udp_zone_map is not None:
                    self._apply_zone_delta(
                        udp_zone_map, udp_zone_values, dry_run, additions=True
                    )
            if not self.last_apply_failures and projection.endpoint_policy_enabled and self.sctp_map is not None:
                for port in projection.sctp_ports - self.sctp_map.active_ports():
                    self._map_operation(self.sctp_map, "set", port, 1, dry_run)
            if not self.last_apply_failures:
                admission_plan = ReconcilePlan(
                    tcp_ports_to_add=projection.tcp_ports - blocked_tcp_ports - self.tcp_map.active_ports(),
                    udp_ports_to_add=projection.udp_ports - self.udp_map.active_ports(),
                )
                self._apply_global_admission(admission_plan, dry_run)
            if projection.endpoint_policy_enabled and scope_map is not None and not self.last_apply_failures:
                before_admit = scope_map.active()
                for raw, value in scope_values.items():
                    if value and before_admit.get(raw) != value:
                        self._map_operation(scope_map, "set", raw, value, dry_run)

        def cleanup() -> None:
            if scope_map is not None and not self.last_apply_failures:
                for raw in set(scope_map.active()) - set(scope_values):
                    self._map_operation(scope_map, "delete", raw, dry_run)
            if not self.last_apply_failures:
                self._remove_stale_profile_handlers(
                    projection.tcp_protection_profiles,
                    dry_run,
                )

        stages = {"revoke": revoke, "prepare": prepare, "admit": admit, "cleanup": cleanup}
        completed: set[str] = set()
        for step in result.plan.steps:
            if not set(step.depends_on).issubset(completed):
                result.unconfirmed[step.operation] = "required reconciliation stage failed"
                continue
            self._apply_stage = step.operation
            try:
                stages[step.operation]()
            except (OSError, RuntimeError) as exc:
                result.failures.append(ApplyFailure(ApplyOperation(step.operation, "xdp", "execute stage"), str(exc)))
            if not result.failures:
                completed.add(step.operation)

        if not dry_run:
            self._save_policy_generations()

        # A failed revocation leaves an admission that cannot be confirmed
        # closed, so nothing is retained. Any later failure only concerns the
        # ports this round touched.
        retained: set[tuple[int, int]] = set()
        if result.failures and "revoke" in completed and scope_map is not None:
            if not cookie_checked:
                # Retaining an existing grant requires the same proof as a new one.
                self._check_syncookie(projection, cookie_binding, result)
                cookie_checked = True
            # Keeping an admission is a confirmation too: an interface that
            # appeared during the round must unsettle its zone ports.
            with _interface_round(fresh=True):
                retained = self._retained_groups(
                    projection, scope_map, scope_values, changed_groups, result.blocked_endpoints)
        result = self._finish_apply(original, projection, result, dry_run, scope_map, retained)
        if cookie_checked and not dry_run and getattr(self, "syncookie_runtime_map", None) is not None:
            assert result.applied is not None
            result.applied.evidence["sync_run_cfg"] = "unknown" if "sync_run_cfg" in result.unconfirmed else "confirmed"
        return result

    def _finish_apply(
        self, original: DesiredState, desired_state: BackendProjection,
        result: ApplyResult, dry_run: bool, scope_map: BpfEndpointScopeMap | None,
        retained: Collection[tuple[int, int]] = (),
    ) -> ApplyResult:
        if self.last_apply_failures:
            if scope_map is not None:
                for raw, value in scope_map.active().items():
                    if value and self._scope_group(raw) not in retained:
                        self._map_operation(scope_map, "set", raw, 0, dry_run)
            for key, policy in original.endpoint_policies.items():
                if policy.allow and (_SCOPE_PROTOCOLS[key[0]], key[2]) not in retained:
                    result.blocked_endpoints.setdefault(key, "target admission blocked after apply failure; existing state requires confirmation")
            result.unconfirmed["maps"] = "one or more backend operations failed; retained admissions require readback"
        result.applied = self.get_applied_state()
        if dry_run:
            result.unconfirmed["maps"] = "dry run did not write or confirm kernel state"
        else:
            for name in ("endpoint_map", "tcp_map", "udp_map", "tcp_zone_map", "udp_zone_map",
                         "tcp_profile_map", "_tcp_policy_map", "_udp_policy_map", "sctp_map",
                         "trusted_map", "acl_maps", "sit4_map", "syn4_outer",
                         "syn6_outer", "udprt4_outer", "udprt6_outer"):
                resource = getattr(self, name, None)
                if resource is None:
                    continue
                if not hasattr(resource, "verify"):
                    result.applied.evidence[name] = "cached"
                    result.unconfirmed[name] = "resource does not support kernel readback"
                    continue
                try:
                    drift = resource.verify()
                    result.applied.evidence[name] = "confirmed"
                    if drift:
                        result.unconfirmed[name] = f"kernel readback differs in {drift} entries"
                except (OSError, RuntimeError) as exc:
                    result.applied.evidence[name] = "unknown"
                    result.unconfirmed[name] = str(exc)
        # An interface that appeared while this round was applied has no deny
        # shadow or zone entry yet. Confirmation therefore never reuses the
        # lookups the apply was planned with: it resolves the interfaces once
        # more, after the readback. One that comes up later still is seen by
        # the next round.
        with _interface_round(fresh=True):
            self._confirm_applied(desired_state, result, dry_run, scope_map)
        if not dry_run and not result.failures and not result.unconfirmed:
            if desired_state.endpoint_policy_enabled and isinstance(scope_map, BpfEndpointScopeMap):
                scope_map.publish_tcp_epoch()
            self._endpoint_cache = dict(desired_state.endpoint_policies)
            result.applied.endpoint_policies = dict(self._endpoint_cache)
            self._sync_tcp_cache(desired_state, result)
        if result.failures and not dry_run:
            log.warning("%d XDP operation(s) failed this reconcile; kernel state may lag desired state.",
                        len(result.failures))
        self.last_apply_result = result
        self._apply_result = None
        return result

    def _prepare_tcp_cache(self, desired: BackendProjection) -> None:
        if not (desired.endpoint_policy_enabled and desired.config.XDP_TCP_CACHE_ENABLED
                and desired.config.XDP_TCP_CACHE_SLOTS_PER_CPU == "auto"):
            self._tcp_cache_sizer = None
        elif self._tcp_cache_sizer is None:
            # Preserve a valid allocation on restart or manual -> auto.
            try:
                current = self.tcp_cache_map.capacity()
            except OSError:
                current = 0  # Normal map readback below still checks for errors.
            self._tcp_cache_sizer = TcpCacheSizer(
                current if current in cfg.TCP_CACHE_SIZES else cfg.TCP_CACHE_SIZES[0])

    def poll_tcp_cache(self, now: float) -> bool:
        return (self._tcp_cache_sizer is not None and
                self._tcp_cache_sizer.poll(self.tcp_cache_map, now))

    def _sync_tcp_cache(self, desired: BackendProjection, result: ApplyResult) -> None:
        """Resize only after admission is confirmed. Allocation failures must
        not revoke a service or be mistaken for a successful configuration."""
        cache = getattr(self, "tcp_cache_map", None)
        if cache is None:
            return
        assert result.applied is not None
        slots = (_tcp_cache_slots(desired, self._tcp_cache_sizer)
                 if desired.endpoint_policy_enabled and desired.config.XDP_TCP_CACHE_ENABLED else 0)
        try:
            current = cache.capacity()
            if current != slots:
                if not cache.resize(slots):
                    result.unconfirmed["tcp_fast"] = cache.last_error
                    return
                current = cache.capacity()
            if current != slots:
                result.unconfirmed["tcp_fast"] = f"TCP cache has {current} slots per CPU, expected {slots}"
                return
        except OSError as exc:
            result.unconfirmed["tcp_fast"] = str(exc)
            return
        result.applied.evidence["tcp_fast"] = "confirmed"
        if self._tcp_cache_sizer is not None:
            self._tcp_cache_sizer.confirmed(cache, time.monotonic())

    def _confirm_applied(
        self, desired_state: BackendProjection, result: ApplyResult, dry_run: bool,
        scope_map: BpfEndpointScopeMap | None,
    ) -> None:
        """Record what the kernel readback proves about each endpoint's admission."""
        assert result.applied is not None
        evidence = dict(result.applied.evidence)
        result.applied = self.get_applied_state()
        result.applied.evidence.update(evidence)
        if not dry_run and self.runtime_config_map is not None:
            timing = self.runtime_config_map.get()
            flags = self.runtime_config_map.get_cfg_flags()
            if timing == desired_state.xdp_runtime_config and flags == self._cfg_flags(desired_state):
                result.applied.evidence["runtime_config"] = "confirmed"
            else:
                result.applied.evidence["runtime_config"] = "unknown"
                result.unconfirmed["runtime_config"] = "runtime config/gate flags could not be confirmed"
        if not dry_run and self.global_rl_map is not None:
            rate = self.global_rl_map.get()
            if rate == desired_state.udp_global_byte_rate:
                result.applied.evidence["udp_global_rate"] = "confirmed"
            else:
                result.applied.evidence["udp_global_rate"] = "unknown"
                result.unconfirmed["udp_global_rate"] = "global UDP rate could not be confirmed"
        unverified_rates: set[tuple[int, int]] = set()
        if not dry_run:
            for protocol, table, wanted in self._port_policy_targets(desired_state):
                name = "_tcp_policy_map" if protocol == 6 else "_udp_policy_map"
                if result.applied.evidence.get(name) != "confirmed":
                    unverified_rates.update((protocol, port) for port in wanted)
                    continue
                actual = table.active_structs()
                if actual != wanted:
                    result.unconfirmed.setdefault(name, "kernel port policy differs from target")
                    unverified_rates.update((protocol, port) for port in actual.keys() | wanted.keys()
                                            if actual.get(port) != wanted.get(port))
        if (not dry_run and scope_map is not None
                and result.applied.evidence.get("endpoint_map") == "confirmed"
                and result.applied.evidence.get("runtime_config") == "confirmed"):
            checked_policies = {
                key: replace(policy, allow=False) if key in result.blocked_endpoints else policy
                for key, policy in desired_state.endpoint_policies.items()
            }
            # Recompile the full target once against fresh interface indexes.
            # Public shadows depend on the other zones' explicit entries.
            dependencies: dict[EndpointKey, dict[bytes, int]] = {}
            _, errors, _ = self._scope_values(replace(desired_state, endpoint_policies=checked_policies),
                                              dependencies=dependencies)
            active = scope_map.active()
            open_groups = {self._scope_group(raw) for raw, value in active.items() if value}
            for key, policy in checked_policies.items():
                blocked = key in result.blocked_endpoints
                values = dependencies.get(key, {})
                # A key that was never written is closed when nothing broader can
                # admit it. For an endpoint this round blocked, that is any open
                # key of its own port (the only keys the lookup falls back to);
                # other ports may keep serving. Otherwise no key may be open.
                known = bool(values) and key not in errors and all(active.get(raw) == value or
                    (not value and raw not in active
                     and (self._scope_group(raw) not in open_groups if blocked else not open_groups))
                    for raw, value in values.items())
                if not values and not policy.allow and desired_state.endpoint_policy_enabled:
                    known = self._unresolved_scope_closed(key, desired_state.config, active)
                admitted = known and policy.allow and (_SCOPE_PROTOCOLS[key[0]], key[2]) not in unverified_rates
                if admitted:
                    proto, _, port, zone = key
                    map_name = {"tcp": "tcp_map", "udp": "udp_map", "sctp": "sctp_map"}[proto]
                    admitted = result.applied.evidence.get(map_name) == "confirmed"
                    interfaces = desired_state.config.ZONES.get(zone, {}).get("interfaces", ())
                    if proto in {"tcp", "udp"} and interfaces:
                        zone_map = getattr(self, f"{proto}_zone_map", None)
                        admitted = admitted and result.applied.evidence.get(f"{proto}_zone_map") == "confirmed"
                        try:
                            indexes = self._scope_indexes(tuple(interfaces))
                        except OSError:
                            indexes = []
                        admitted = admitted and bool(indexes)
                        for ifindex in indexes:
                            zone_value = zone_map.value(ifindex, port) if zone_map is not None else None
                            admitted = admitted and bool(zone_value and zone_value[0])
                    else:
                        admitted = admitted and port in getattr(result.applied, f"{proto}_ports")
                result.applied.endpoint_admission[key] = "admitted" if admitted else "closed" if known and not policy.allow else "unknown"
                if known and not policy.allow:
                    result.closed_endpoints.add(key)
                if result.applied.endpoint_admission[key] == "unknown":
                    result.unconfirmed[str(key)] = "endpoint admission could not be confirmed"

    def _apply_acl_delta(self, plan: ReconcilePlan, dry_run: bool) -> None:
        if self.acl_maps is None:
            return
        # Install exceptions before widening their parent. Remove obsolete
        # parents before their children so a child only falls back to a final rule.
        def prefixlen(key: tuple[str, str]) -> int:
            return ipaddress.ip_network(key[1]).prefixlen

        for proto, cidr in sorted(plan.acl_rules_to_upsert, key=prefixlen, reverse=True):
            ports = plan.acl_rules_to_upsert[(proto, cidr)]
            if not self._map_operation(self.acl_maps, 'set', proto, cidr, sorted(ports), dry_run):
                return
            log.info("ACL %s %s ports %s", proto.upper(), cidr, sorted(ports))
        for proto, cidr in sorted(plan.acl_rules_to_remove, key=prefixlen):
            if not self._map_operation(self.acl_maps, 'delete', proto, cidr, dry_run):
                return
            log.info("ACL %s %s removed", proto.upper(), cidr)

    def _apply_rate_outer_delta(
        self,
        outer: BpfRateOuterMap,
        desired: dict[int, int],
        dry_run: bool,
    ) -> None:
        current = outer.active()
        for port, capacity in desired.items():
            if current.get(port) != capacity:
                self._map_operation(outer, 'set', port, capacity, dry_run)
        for port in set(current) - set(desired):
            self._map_operation(outer, 'delete', port, dry_run)

    def _apply_rate_map_delta(
        self,
        rate_map: RateLimitMap,
        upserts: dict[int, int],
        removals: set[int],
        dry_run: bool,
        kind: str,
        port_procs: dict[int, str] | None = None,
    ) -> None:
        port_procs = {} if port_procs is None else port_procs
        for port, rate_max in upserts.items():
            if self._map_operation(rate_map, 'set', port, rate_max, dry_run):
                if kind == "tcp":
                    svc = port_procs.get(port) or service_name(port, "tcp") or "unknown"
                    log.info("SYN rate port %d (%s) rate_max=%d/s", port, svc, rate_max)
                elif kind == "tcp_syn_agg":
                    log.info("SYN aggregate port %d rate_max=%d/s", port, rate_max)
                elif kind == "udp":
                    svc = port_procs.get(port) or service_name(port, "udp") or "unknown"
                    log.info("UDP rate port %d (%s) rate_max=%d/s", port, svc, rate_max)
                elif kind == "udp_agg":
                    log.info("UDP aggregate port %d byte_rate_max=%d/s", port, rate_max)

        for port in removals:
            if self._map_operation(rate_map, 'delete', port, dry_run):
                if kind == "tcp":
                    log.info("SYN rate port %d removed (port no longer whitelisted)", port)
                elif kind == "tcp_syn_agg":
                    log.info("SYN aggregate port %d removed", port)
                elif kind == "udp":
                    log.info("UDP rate port %d removed (port no longer whitelisted)", port)
                elif kind == "udp_agg":
                    log.info("UDP aggregate port %d removed", port)
