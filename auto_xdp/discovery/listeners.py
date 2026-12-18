"""Port discovery: SOCK_DIAG netlink on Linux, psutil fallback elsewhere."""
from __future__ import annotations

import errno
import importlib
import ipaddress
import json
import logging
import os
import re
import socket
import shutil
import struct
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from types import ModuleType

from auto_xdp import config as cfg
from auto_xdp.state import ListenerGroup, ObservedState, RuntimeEndpoint, SocketHolder, SocketIdentity

log = logging.getLogger(__name__)

_IS_LINUX = sys.platform == "linux"

# psutil (non-Linux fallback)

psutil: ModuleType | None
try:
    psutil = importlib.import_module("psutil")
except ImportError:
    psutil = None

# Kept for backward-compat import by external callers.
_net_connections = None
if psutil is not None:
    _net_connections = getattr(psutil, "connections", psutil.net_connections)

# SOCK_DIAG constants & structs

_NETLINK_INET_DIAG = 4
_SOCK_DIAG_BY_FAMILY = 20
_INET_DIAG_SKV6ONLY = 11
_NLMSG_DONE = 3
_NLMSG_ERROR = 2
_NLM_F_REQUEST = 0x01
_NLM_F_DUMP_INTR = 0x10
_NLM_F_DUMP = 0x300  # NLM_F_ROOT | NLM_F_MATCH

_SS_LISTEN = 1 << 10
_SS_ALL = 0xFFFFFFFF

_IPPROTO_SCTP = 132

# struct nlmsghdr (16 bytes)
_NLMSGHDR = struct.Struct("=IHHII")
# struct inet_diag_req_v2 (56 bytes)
_DIAG_REQ = struct.Struct("=BBBBIHH16s16sIII")
# struct inet_diag_msg (72 bytes)
_DIAG_MSG = struct.Struct("=BBBBHH16s16sIIIIIIII")
_NLA_HDR = struct.Struct("=HH")

_NLMSGHDR_SZ = _NLMSGHDR.size   # 16
_DIAG_REQ_SZ = _DIAG_REQ.size   # 56
_DIAG_MSG_SZ = _DIAG_MSG.size   # 72
_ZERO16 = bytes(16)
_RECV_BUFSZ = 1 << 16  # 64 KB
_LOCAL_ADDRESS_ZONES: dict[str, str] | None = None


class DiscoveryError(RuntimeError):
    """The socket dump did not produce a complete, trustworthy snapshot."""


@dataclass(frozen=True)
class ContainerIdentity:
    runtime: str
    container_id: str
    name: str
    labels: dict[str, str]
    host_ip: str = ""
    instance_id: str = ""
    monitor_pid: int = 0
    target_port: int = 0
    target_ips: tuple[str, ...] = ()

    @property
    def subject(self) -> str:
        return f"{self.runtime}:{self.container_id[:12] or self.name}"


_CONTAINER_RUNTIMES = ("docker", "podman")
_CONTAINER_METADATA_TTL = 5.0
# Publications can disappear without a socket event. Bound their lifetime
# even if the control process dies between successive runtime listings.
_PUBLICATION_LEASE = 3 * _CONTAINER_METADATA_TTL
_CONTAINER_METADATA_UNTIL = 0.0
# Whether the latest discovery reused a listing instead of taking its own.
_CONTAINER_LISTING_REUSED = False
_CONTAINER_PORTS: dict[tuple[str, int], list[ContainerIdentity]] = {}
_CONTAINER_BY_ID: dict[str, ContainerIdentity] = {}
_CONTAINER_CGROUP_RE = re.compile(
    r"(?:^|/)(?:docker|libpod)[-/]([0-9a-f]{12,64})(?:\.scope)?(?:/|$)",
    re.IGNORECASE,
)


# low-level netlink helpers

@dataclass(frozen=True)
class _DiagSocket:
    port: int
    peer_port: int
    bind_addresses: tuple[str, ...]
    inode: int
    rqueue: int
    wqueue: int = 0
    cookie: int = 0

    @property
    def accept_queue_busy(self) -> bool:
        """For TCP LISTEN, SOCK_DIAG reports pending accepts and the backlog limit."""
        return self.wqueue > 0 and self.rqueue * 4 >= self.wqueue * 3


def _diag_allows_ipv4(buf: bytearray, offset: int, end: int) -> bool:
    """Require an explicit, well-formed SKV6ONLY=0 on this socket."""
    found = False
    while offset < end:
        if offset + _NLA_HDR.size > end:
            return False
        size, kind = _NLA_HDR.unpack_from(buf, offset)
        if size < _NLA_HDR.size or offset + size > end:
            return False
        if kind == _INET_DIAG_SKV6ONLY:
            if found or size != _NLA_HDR.size + 1 or buf[offset + _NLA_HDR.size] != 0:
                return False
            found = True
        offset += (size + 3) & ~3
    return found


def _nldiag_dump(family: int, proto: int, states: int, *, port: int = 0) -> Iterator[_DiagSocket]:
    """Yield one record per kernel socket, including the bind addresses it covers."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_INET_DIAG) as nl:
        nl.bind((0, 0))
        req = (
            _NLMSGHDR.pack(
                _NLMSGHDR_SZ + _DIAG_REQ_SZ,
                _SOCK_DIAG_BY_FAMILY,
                _NLM_F_REQUEST | _NLM_F_DUMP,
                1, 0,
            )
            + _DIAG_REQ.pack(
                family, proto, 0, 0, states,
                socket.htons(port), 0, _ZERO16, _ZERO16, 0, 0xFFFFFFFF, 0xFFFFFFFF,
            )
        )
        nl.sendall(req)
        buf = bytearray(_RECV_BUFSZ)
        while True:
            n = nl.recv_into(buf)
            if n == 0:
                raise DiscoveryError("SOCK_DIAG closed before NLMSG_DONE")
            offset = 0
            done = False
            while offset + _NLMSGHDR_SZ <= n:
                msg_len, msg_type, flags, _seq, _pid = _NLMSGHDR.unpack_from(buf, offset)
                if msg_len < _NLMSGHDR_SZ:
                    raise DiscoveryError("SOCK_DIAG returned an invalid netlink message")
                if offset + msg_len > n:
                    raise DiscoveryError("SOCK_DIAG returned a truncated netlink message")
                if flags & _NLM_F_DUMP_INTR:
                    raise DiscoveryError("SOCK_DIAG dump interrupted")
                if msg_type == _NLMSG_DONE:
                    if msg_len > _NLMSGHDR_SZ:
                        if msg_len < _NLMSGHDR_SZ + 4:
                            raise DiscoveryError("SOCK_DIAG returned a truncated NLMSG_DONE")
                        error, = struct.unpack_from("=i", buf, offset + _NLMSGHDR_SZ)
                        # RHEL reports the absence of the optional SCTP diag
                        # handler in NLMSG_DONE, even with TCP/UDP available.
                        if error == -errno.ENOENT and proto == _IPPROTO_SCTP:
                            raise OSError(errno.ENOENT, "SCTP diagnostics unavailable")
                        if error:
                            raise DiscoveryError(f"SOCK_DIAG dump failed with errno {-error}")
                    done = True
                    break
                if msg_type == _NLMSG_ERROR:
                    if msg_len < _NLMSGHDR_SZ + 4:
                        raise DiscoveryError("SOCK_DIAG returned a truncated NLMSG_ERROR")
                    (error,) = struct.unpack_from("=i", buf, offset + _NLMSGHDR_SZ)
                    if error:
                        raise DiscoveryError(f"SOCK_DIAG dump failed with errno {-error}")
                if msg_type == _SOCK_DIAG_BY_FAMILY:
                    if msg_len < _NLMSGHDR_SZ + _DIAG_MSG_SZ:
                        raise DiscoveryError("SOCK_DIAG returned a truncated socket record")
                    (
                        diag_family, _st, _ti, _re,
                        sport_raw, dport_raw, src, _dst,
                        bound_if, cookie_lo, cookie_hi,
                        _exp, rqueue, wqueue, _uid, inode,
                    ) = _DIAG_MSG.unpack_from(buf, offset + _NLMSGHDR_SZ)
                    addresses: tuple[str, ...] = (_addr_str(family, src),)
                    # A device-bound socket cannot establish a host-wide IPv4 bind.
                    if (
                        family == diag_family == socket.AF_INET6
                        and src == _ZERO16
                        and not bound_if
                        and _diag_allows_ipv4(buf, offset + _NLMSGHDR_SZ + _DIAG_MSG_SZ, offset + msg_len)
                    ):
                        addresses = ("::", "0.0.0.0")
                    sport = socket.ntohs(sport_raw)
                    # A broad reply is legal on kernels ignoring the sport filter.
                    if not port or port == sport:
                        cookie = cookie_lo | (cookie_hi << 32)
                        yield _DiagSocket(
                            sport, socket.ntohs(dport_raw), addresses, inode, rqueue, wqueue,
                            cookie if cookie != 0xFFFFFFFFFFFFFFFF else 0,
                        )
                offset += (msg_len + 3) & ~3
            if offset != n and not done:
                raise DiscoveryError("SOCK_DIAG returned trailing incomplete data")
            if done:
                break


def _build_inode_pid() -> dict[int, dict[int, int]]:
    """Retain every FD holder. Directory traversal order must not decide ownership."""
    result: dict[int, dict[int, int]] = {}
    try:
        with os.scandir("/proc") as proc_it:
            for proc_entry in proc_it:
                if not proc_entry.name.isdigit():
                    continue
                pid = int(proc_entry.name)
                try:
                    with os.scandir(f"/proc/{pid}/fd") as fd_it:
                        for fd_entry in fd_it:
                            try:
                                link = os.readlink(fd_entry.path)
                                if link.startswith("socket:["):
                                    result.setdefault(int(link[8:-1]), {}).setdefault(pid, int(fd_entry.name))
                            except OSError:
                                pass
                except OSError:
                    pass
    except OSError:
        pass
    return result


def _pid_comm(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        return ""


def _container_inspect(runtime: str) -> list[dict]:
    """Read running container metadata without trusting process names."""
    if shutil.which(runtime) is None:
        return []
    try:
        listed = subprocess.run(
            [runtime, "ps", "-q"], capture_output=True, text=True, timeout=5, check=False
        )
        if listed.returncode != 0:
            return []
        ids = [item for item in listed.stdout.split() if re.fullmatch(r"[0-9a-fA-F]{12,64}", item)]
        if not ids:
            return []
        records: list[dict] = []
        for offset in range(0, len(ids), 64):
            inspected = subprocess.run(
                [runtime, "inspect", *ids[offset:offset + 64]],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if inspected.returncode != 0:
                continue
            try:
                payload = json.loads(inspected.stdout)
            except ValueError:
                continue
            if isinstance(payload, list):
                records.extend(item for item in payload if isinstance(item, dict))
        return records
    except (FileNotFoundError, OSError, subprocess.SubprocessError):
        return []


def _container_port_bindings(record: dict) -> list[tuple[str, int, str, int]]:
    host_config = record.get("HostConfig")
    if isinstance(host_config, dict) and host_config.get("NetworkMode") == "host":
        return []
    network = record.get("NetworkSettings", {})
    ports = network.get("Ports", {}) if isinstance(network, dict) else {}
    if not isinstance(ports, dict):
        ports = {}
    # An explicitly empty live Ports map must override stale requested bindings.
    if isinstance(network, dict) and "Ports" not in network and isinstance(host_config, dict):
        ports = host_config.get("PortBindings") or {}
    if not isinstance(ports, dict):
        return []
    bindings: list[tuple[str, int, str, int]] = []
    for container_port, host_bindings in ports.items():
        if not isinstance(container_port, str) or "/" not in container_port:
            continue
        raw_port, protocol = container_port.rsplit("/", 1)
        protocol = protocol.lower()
        if protocol not in {"tcp", "udp", "sctp"}:
            continue
        try:
            target_port = int(raw_port)
            if not 1 <= target_port <= 65535:
                continue
        except ValueError:
            continue
        if not isinstance(host_bindings, list):
            continue
        for binding in host_bindings:
            if not isinstance(binding, dict):
                continue
            try:
                host_port = int(str(binding.get("HostPort", "")))
            except ValueError:
                continue
            if not 1 <= host_port <= 65535:
                continue
            host_ip = str(binding.get("HostIp") or "0.0.0.0")
            try:
                host_ip = str(ipaddress.ip_address(host_ip))
            except ValueError:
                continue
            bindings.append((protocol, host_port, host_ip, target_port))
    return bindings


def _container_metadata() -> tuple[dict[tuple[str, int], list[ContainerIdentity]], dict[str, ContainerIdentity]]:
    global _CONTAINER_METADATA_UNTIL, _CONTAINER_PORTS, _CONTAINER_BY_ID, _CONTAINER_LISTING_REUSED
    now = time.monotonic()
    _CONTAINER_LISTING_REUSED = now < _CONTAINER_METADATA_UNTIL
    if _CONTAINER_LISTING_REUSED:
        return _CONTAINER_PORTS, _CONTAINER_BY_ID
    by_port: dict[tuple[str, int], list[ContainerIdentity]] = {}
    by_id: dict[str, ContainerIdentity] = {}
    for runtime in _CONTAINER_RUNTIMES:
        for record in _container_inspect(runtime):
            container_id = str(record.get("Id", "")).lower()
            if not re.fullmatch(r"[0-9a-f]{12,64}", container_id):
                continue
            raw_name = str(record.get("Name", "")).lstrip("/")
            config = record.get("Config", {})
            raw_labels = config.get("Labels", {}) if isinstance(config, dict) else {}
            labels = {
                str(key): str(value)
                for key, value in raw_labels.items()
            } if isinstance(raw_labels, dict) else {}
            state = record.get("State", {})
            started_at = str(state.get("StartedAt", "")) if isinstance(state, dict) else ""
            instance_id = f"{container_id}:{started_at}" if started_at else container_id
            if isinstance(state, dict) and state.get("Running") is False:
                continue
            monitor = state.get("ConmonPid") if isinstance(state, dict) else None
            network = record.get("NetworkSettings")
            networks = network.get("Networks") if isinstance(network, dict) else None
            addresses = tuple(str(info[k]) for info in networks.values() if isinstance(info, dict)
                              for k in ("IPAddress", "GlobalIPv6Address") if info.get(k)) if isinstance(networks, dict) else ()
            identity = ContainerIdentity(
                runtime, container_id, raw_name, labels, instance_id=instance_id,
                monitor_pid=monitor if isinstance(monitor, int) else 0, target_ips=addresses,
            )
            by_id[f"{runtime}:{container_id}"] = identity
            by_id.setdefault(container_id, identity)
            for protocol, host_port, host_ip, target_port in _container_port_bindings(record):
                bound = replace(identity, host_ip=host_ip, target_port=target_port)
                by_port.setdefault((protocol, host_port), []).append(bound)
    _CONTAINER_PORTS = by_port
    _CONTAINER_BY_ID = by_id
    _CONTAINER_METADATA_UNTIL = now + _CONTAINER_METADATA_TTL
    return by_port, by_id


def container_listing_refresh_in() -> float | None:
    """Seconds until a discovery lists the containers again, if the latest one did not.

    The runtimes are asked at most once per _CONTAINER_METADATA_TTL. A
    discovery inside that time reuses the listing it finds, so it cannot see
    a container started since, nor the ports published for one where they
    are NAT rules and no socket. No later event reports them either: the
    caller has to discover once more when the listing has aged out. None
    when the latest discovery took its own listing, or when no runtime is
    installed and there is nothing to list.
    """
    if not _CONTAINER_LISTING_REUSED or not any(shutil.which(runtime) for runtime in _CONTAINER_RUNTIMES):
        return None
    return max(0.0, _CONTAINER_METADATA_UNTIL - time.monotonic())


def invalidate_publications() -> None:
    global _CONTAINER_METADATA_UNTIL
    _CONTAINER_METADATA_UNTIL = 0.0


def publication_refresh_in() -> float | None:
    """A NAT-only publication may change with no socket or local process event."""
    if not _IS_LINUX or not _CONTAINER_METADATA_UNTIL:
        return None
    if _CONTAINER_PORTS or _CONTAINER_BY_ID or any(shutil.which(name) for name in _CONTAINER_RUNTIMES):
        # Even a slow/unavailable runtime must not cause a zero-timeout loop.
        return max(0.2, _CONTAINER_METADATA_UNTIL - time.monotonic())
    return None


def _container_from_pid(pid: int) -> ContainerIdentity | None:
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8") as fh:
            cgroup = fh.read()
    except OSError:
        return None
    match = _CONTAINER_CGROUP_RE.search(cgroup)
    if not match:
        return None
    container_id = match.group(1).lower()
    identity = _CONTAINER_BY_ID.get(container_id)
    if identity is not None:
        return identity
    runtime = "podman" if "libpod" in match.group(0).lower() else "docker"
    return ContainerIdentity(runtime, container_id, "", {})


def _runtime_executable(pid: int) -> str:
    # A comm string is writable by the application. Only accept an actual
    # root-owned local runtime binary running as root, outside the container.
    proc = Path(f"/proc/{pid}")
    exe = proc / "exe"
    info = exe.stat()
    if proc.stat().st_uid != 0 or info.st_uid != 0 or info.st_mode & 0o022:
        return ""
    return os.path.basename(os.readlink(exe))


def _reserved_by_runtime(pid: int, group: ListenerGroup, addresses: tuple[str, ...]) -> bool:
    """Ignore only a verified runtime reservation. Its published scope comes from inspect."""
    bindings = _CONTAINER_PORTS.get(group)
    if not pid or not bindings:
        return False
    try:
        executable = _runtime_executable(pid)
        if executable not in {"conmon", "dockerd", "docker-proxy"}:
            return False
        proc = Path(f"/proc/{pid}")
        argv = (proc / "cmdline").read_bytes().decode(errors="replace").split("\0")

        def option(flag: str) -> str:
            return argv[argv.index(flag) + 1]

        if executable == "conmon":
            return any(b.runtime == "podman" and b.monitor_pid == pid and option("-c") == b.container_id
                       for b in bindings)
        candidates = [b for b in bindings if b.runtime == "docker" and b.host_ip in addresses]
        if executable == "dockerd":
            # With userland-proxy=false the daemon itself can reserve the port.
            return bool(candidates)
        parent = next(line for line in (proc / "status").read_text().splitlines() if line.startswith("PPid:"))
        return (_runtime_executable(int(parent.split()[1])) == "dockerd"
                and option("-proto") == group[0] and option("-host-port") == str(group[1])
                and any(option("-host-ip") == b.host_ip and option("-container-ip") in b.target_ips
                        and option("-container-port") == str(b.target_port) for b in candidates))
    except (OSError, ValueError, IndexError, StopIteration):
        return False


def _addr_str(family: int, raw: bytes) -> str:
    return socket.inet_ntop(family, raw[:4] if family == socket.AF_INET else raw)


# shared helpers (used by both paths)

def _resolve_pid_name(pid: int, cache: dict[int, str]) -> str:
    if psutil is None:
        return ""
    if pid not in cache:
        try:
            cache[pid] = psutil.Process(pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as exc:
            log.debug("Failed to resolve process name for pid=%s: %s", pid, exc)
            cache[pid] = ""
    return cache[pid]


def _discovery_exclude_networks(*, config: cfg.ConfigSnapshot | None = None) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    config = cfg.snapshot_config() if config is None else config
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for cidr in config.DISCOVERY_EXCLUDE_BIND_CIDRS:
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            log.warning("Ignoring invalid discovery exclude_bind_cidrs entry: %s", cidr)
    return tuple(nets)


def _bind_ip_is_exposed(
    ip_str: str,
    exclude_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
    *, config: cfg.ConfigSnapshot | None = None,
) -> bool:
    config = cfg.snapshot_config() if config is None else config
    if ip_str in ("0.0.0.0", "::", "*"):
        return True
    try:
        addr = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return True
    if config.DISCOVERY_EXCLUDE_LOOPBACK and addr.is_loopback:
        return False
    if addr.is_multicast:
        return False
    if addr.is_link_local:
        return False
    for net in exclude_nets:
        if addr.version == net.version and addr in net:
            return False
    return True


def _bind_scope(ip_str: str) -> str:
    """Describe the bind address without treating it as authorization."""
    if ip_str in ("0.0.0.0", "::", "*"):
        return "wildcard"
    try:
        address = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return "unknown"
    return "loopback" if address.is_loopback else "specific"


def _pid_systemd_unit(pid: int) -> str:
    """Return the systemd service unit owning pid, if cgroup evidence exists."""
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8") as fh:
            for line in fh:
                path = line.rstrip().rsplit(":", 1)[-1]
                for component in reversed(path.split("/")):
                    if component.endswith(".service"):
                        return component
    except OSError:
        pass
    return ""


def _endpoint_zone(host_address: str, *, config: cfg.ConfigSnapshot | None = None) -> str:
    """Classify the local bind into a configured ingress zone.

    Exact address-to-interface resolution is intentionally conservative. A
    wildcard bind is reported as public because it is the only zone that can
    safely represent the global port maps used by the current backends.
    """
    config = cfg.snapshot_config() if config is None else config
    global _LOCAL_ADDRESS_ZONES
    try:
        address = ipaddress.ip_address(host_address.split("%", 1)[0])
    except ValueError:
        return "unknown"
    if address.is_loopback:
        return "local"
    if host_address in {"0.0.0.0", "::", "*"}:
        return "public"
    if _LOCAL_ADDRESS_ZONES is None:
        _LOCAL_ADDRESS_ZONES = {}
        try:
            raw = subprocess.check_output(
                ["ip", "-j", "address", "show"],
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
            links = json.loads(raw)
            for link in links if isinstance(links, list) else []:
                ifname = link.get("ifname")
                if not isinstance(ifname, str):
                    continue
                for zone, spec in config.ZONES.items():
                    if ifname not in spec.get("interfaces", []) and "*" not in spec.get("interfaces", []):
                        continue
                    for info in link.get("addr_info", []):
                        local = info.get("local") if isinstance(info, dict) else None
                        if isinstance(local, str):
                            _LOCAL_ADDRESS_ZONES[local.split("%", 1)[0]] = zone
        except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError, TypeError):
            pass
    mapped_zone = _LOCAL_ADDRESS_ZONES.get(host_address.split("%", 1)[0])
    if mapped_zone:
        return mapped_zone
    for zone, spec in config.ZONES.items():
        for cidr in spec.get("cidrs", []):
            try:
                if address in ipaddress.ip_network(cidr, strict=False):
                    return zone
            except ValueError:
                continue
    return "unknown"


def _endpoint(
    protocol: str,
    host_address: str,
    port: int,
    subject: str,
    attribution_state: str,
    attribution_source: str,
    container: ContainerIdentity | None = None,
    instance_id: str = "",
    *, config: cfg.ConfigSnapshot | None = None, process_name: str = "",
) -> RuntimeEndpoint:
    config = cfg.snapshot_config() if config is None else config
    endpoint = RuntimeEndpoint(
        protocol=protocol,
        host_address=host_address,
        host_port=port,
        bind_scope=_bind_scope(host_address),
        ingress_zone=_endpoint_zone(host_address, config=config),
        subject=subject,
        attribution_state=attribution_state,
        attribution_source=attribution_source,
        instance_id=instance_id,
        process_name=process_name,
    )
    if container is None:
        return endpoint
    identity = container
    endpoint.subject = identity.subject
    endpoint.attribution_state = "exact"
    endpoint.attribution_source = (
        f"{identity.runtime}-inspect"
        if identity.name or identity.labels
        else f"{identity.runtime}-cgroup"
    )
    endpoint.container_runtime = identity.runtime
    endpoint.container_id = identity.container_id
    endpoint.container_name = identity.name
    endpoint.container_labels = dict(identity.labels)
    return endpoint


def _mark_shared_endpoints(state: ObservedState) -> ObservedState:
    """Mark reuse/listener collisions so policy cannot silently privilege one owner."""
    groups: dict[tuple[str, int], list[RuntimeEndpoint]] = {}
    for endpoint in state.endpoints:
        groups.setdefault((endpoint.protocol, endpoint.host_port), []).append(endpoint)
    for endpoints in groups.values():
        subjects = {endpoint.subject for endpoint in endpoints}
        if len(endpoints) > 1 and len(subjects) > 1:
            for endpoint in endpoints:
                if not endpoint.subject or endpoint.attribution_state in {"ambiguous", "unknown"}:
                    endpoint.attribution_state = "ambiguous"
                else:
                    endpoint.attribution_state = "shared"
                endpoint.attribution_source = "shared-port-inventory"
    return state


def _parse_proc_udp(path: str) -> dict[int, dict]:
    """Parse /proc/net/udp[6], return local_port → {rx_queue, drops}."""
    result: dict[int, dict] = {}
    try:
        with open(path) as f:
            for line in f:
                parts = line.split()
                if len(parts) < 10 or parts[0] == "sl":
                    continue
                try:
                    local_port = int(parts[1].split(":")[1], 16)
                    tx_rx = parts[4].split(":")
                    rx_queue = int(tx_rx[1], 16) if len(tx_rx) > 1 else 0
                    drops = int(parts[-1]) if len(parts) > 12 else 0
                except (ValueError, IndexError):
                    continue
                if local_port in result:
                    result[local_port]["rx_queue"] += rx_queue
                    result[local_port]["drops"] += drops
                else:
                    result[local_port] = {"rx_queue": rx_queue, "drops": drops}
    except OSError:
        pass
    return result


_SocketUnits = dict[tuple[str, str, int], str]


def _socket_units() -> _SocketUnits:
    """Only active Internet stream/datagram units, keyed by transport and bind."""
    try:
        output = subprocess.check_output(
            ["systemctl", "list-sockets", "--show-types", "--no-pager", "--no-legend"],
            stderr=subprocess.DEVNULL, timeout=5,
        ).decode(errors="replace")
    except (OSError, subprocess.SubprocessError):
        return {}
    result: _SocketUnits = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4 or not parts[2].endswith(".socket") or not parts[3].endswith(".service"):
            continue
        proto = {"Stream": "tcp", "Datagram": "udp"}.get(parts[1])
        if not proto:
            continue
        host, _, raw_port = parts[0].rpartition(":")
        try:
            port = int(raw_port)
            if host != "*":
                host = str(ipaddress.ip_address(host.strip("[]")))
        except ValueError:
            continue
        # Multiple target units for the same address cannot prove a single owner.
        key = (proto, host, port)
        name = parts[3].removesuffix(".service")
        if result.setdefault(key, name) != name:
            result[key] = ""
    return result


def _socket_unit(units: _SocketUnits, protocol: str, port: int, address: str) -> str:
    exact = (protocol, address, port)
    if exact in units:
        return units[exact]
    return units.get((protocol, "*", port), "") if address in {"::", "0.0.0.0"} else ""


def _build_systemd_socket_map(protocol: str = "") -> dict[int, str]:
    """Port-only display can represent just one unambiguous activation target."""
    targets: dict[int, set[str]] = {}
    for (proto, _, port), name in _socket_units().items():
        if not protocol or proto == protocol:
            targets.setdefault(port, set()).add(name)
    return {port: next(iter(names)) for port, names in targets.items() if len(names) == 1 and "" not in names}


# Linux netlink implementation

def _get_listening_ports_netlink(
    *, config: cfg.ConfigSnapshot | None = None, groups: set[ListenerGroup] | None = None,
) -> ObservedState:
    """Query sockets via SOCK_DIAG — no subprocess, no psutil."""
    config = cfg.snapshot_config() if config is None else config
    global _LOCAL_ADDRESS_ZONES
    _LOCAL_ADDRESS_ZONES = None
    state = ObservedState()
    exclude_nets = _discovery_exclude_networks(config=config)

    inode_pid: dict[int, dict[int, int]] | None = None
    pid_metadata: dict[int, tuple[str, str, ContainerIdentity | None]] = {}
    systemd_socket_map: _SocketUnits | None = None
    netns = os.stat("/proc/self/ns/net").st_ino if sys.platform == "linux" else 0

    def _dump(family: int, proto: str, number: int, states: int) -> Iterator[_DiagSocket]:
        if groups is None:
            yield from _nldiag_dump(family, number, states)
            return
        ports = {port for name, port in groups if name == proto}
        if not ports:
            return
        if len(ports) == 1:
            yield from _nldiag_dump(family, number, states, port=next(iter(ports)))
            return
        for item in _nldiag_dump(family, number, states):
            if item.port in ports:
                yield item

    def _record(protocol: str, listener: _DiagSocket, addresses: tuple[str, ...]) -> None:
        nonlocal inode_pid, systemd_socket_map
        port, inode = listener.port, listener.inode
        if inode and inode_pid is None:
            inode_pid = _build_inode_pid()
        fds = (inode_pid or {}).get(inode, {})
        holders = []
        for pid, fd in sorted(fds.items()):
            if pid not in pid_metadata:
                pid_metadata[pid] = (_pid_comm(pid), _pid_systemd_unit(pid), _container_from_pid(pid))
            name, unit, container = pid_metadata[pid]
            holders.append(SocketHolder(pid, fd, name, unit, container.container_id if container else ""))
        identity = SocketIdentity(netns, listener.cookie, inode, addresses, tuple(holders), bool(listener.peer_port))
        state.sockets.setdefault((protocol, port), []).append(identity)
        if not listener.peer_port:
            state.listener_sockets.add((protocol, port, addresses, listener.cookie or inode))

        # A fork, dup or SCM_RIGHTS handoff is one member of the group.
        # Keep conflicting holders as separate policy evidence for that member.
        seen: set[tuple[str, str]] = set()
        for pid in identity.owners or (0,):
            name, unit, container = pid_metadata.get(pid, ("", "", None))
            if container is None and _reserved_by_runtime(pid, (protocol, port), addresses):
                continue
            if container is not None:
                subject, attribution, source = container.subject, "exact", f"{container.runtime}-cgroup"
            elif pid == 1 and name == "systemd":
                if systemd_socket_map is None:
                    systemd_socket_map = _socket_units()
                name = _socket_unit(systemd_socket_map, protocol, port, listener.bind_addresses[0])
                subject, attribution, source = name, "exact" if name else "unknown", "systemd-socket"
            elif unit:
                subject, attribution, source = unit, "exact", "systemd-cgroup"
            elif name:
                subject, attribution, source = name, "delegated", "process-name"
            else:
                subject, attribution, source = "", "unknown", ""
            key = (subject.removesuffix(".service") if source.startswith("systemd-") else subject, attribution)
            if key in seen:
                continue
            seen.add(key)
            if name and protocol in {"tcp", "udp"}:
                processes = state.tcp_processes if protocol == "tcp" else state.udp_processes
                processes.setdefault(port, name)
            state.endpoints.extend(
                _endpoint(protocol, address, port, subject, attribution, source, container,
                          identity.instance_id, config=config, process_name=name)
                for address in addresses
            )

    def _exposed_addresses(listener: _DiagSocket) -> tuple[str, ...]:
        if listener.port in config.DISCOVERY_EXCLUDE_PORTS:
            return ()
        return tuple(
            address for address in listener.bind_addresses
            if _bind_ip_is_exposed(address, exclude_nets, config=config)
        )

    # TCP LISTEN
    for family in (socket.AF_INET, socket.AF_INET6):
        for listener in _dump(family, "tcp", socket.IPPROTO_TCP, _SS_LISTEN):
            addresses = _exposed_addresses(listener)
            if not addresses:
                continue
            port = listener.port
            state.tcp.add(port)
            _record("tcp", listener, addresses)
            if config.SYNCOOKIE_ENABLED and config.SYNCOOKIE_ADAPTIVE and listener.accept_queue_busy:
                # The SYN guard is port-wide. One saturated reuseport listener
                # counts even if its peers still have room.
                state.tcp_accept_pressure.add(port)

    # UDP — collect drops from /proc, rqueue from SOCK_DIAG
    proc_udp: dict[int, dict] = {}
    read_udp = groups is None or any(name == "udp" for name, _ in groups)
    for _path in ("/proc/net/udp", "/proc/net/udp6") if read_udp else ():
        for _port, _data in _parse_proc_udp(_path).items():
            if _port in proc_udp:
                proc_udp[_port]["drops"] += _data["drops"]
            else:
                proc_udp[_port] = {"drops": _data["drops"]}

    udp_sockets: list[_DiagSocket] = []
    udp_agg: dict[int, dict] = {}
    for family in (socket.AF_INET, socket.AF_INET6):
        for listener in _dump(family, "udp", socket.IPPROTO_UDP, _SS_ALL):
            port = listener.port
            if port == 0:
                continue
            udp_sockets.append(listener)
            aggregate = udp_agg.setdefault(port, {"rqueue": 0, "count": 0})
            aggregate["rqueue"] += listener.rqueue
            aggregate["count"] += 1

    for listener in udp_sockets:
        addresses = _exposed_addresses(listener)
        if not addresses:
            continue
        port = listener.port
        aggregate = udp_agg[port]
        if listener.peer_port:
            server_signal = (
                aggregate["count"] > 1           # SO_REUSEPORT proxy
                or aggregate["rqueue"] > 0       # receive backlog (from SOCK_DIAG)
                or proc_udp.get(port, {}).get("drops", 0) > 0
            )
            if not server_signal:
                continue
        state.udp.add(port)
        _record("udp", listener, addresses)
        opts: set[str] = set()
        if aggregate["count"] > 1:
            opts.add("SO_REUSEPORT")
        if aggregate["rqueue"] > 0:
            opts.add("rx_queue>0")
        if proc_udp.get(port, {}).get("drops", 0) > 0:
            opts.add("drops>0")
        if opts:
            state.udp_sock_opts[port] = frozenset(opts)

    # SCTP LISTEN
    try:
        for family in (socket.AF_INET, socket.AF_INET6):
            for listener in _dump(family, "sctp", _IPPROTO_SCTP, _SS_LISTEN):
                addresses = _exposed_addresses(listener)
                if not addresses:
                    continue
                state.sctp.add(listener.port)
                _record("sctp", listener, addresses)
    except OSError:
        pass

    return _mark_shared_endpoints(state)


def _append_published_container_endpoints(
    state: ObservedState,
    published: dict[tuple[str, int], list[ContainerIdentity]],
    *, config: cfg.ConfigSnapshot | None = None,
) -> ObservedState:
    """Add runtime endpoints implemented by container NAT rather than a host socket."""
    config = cfg.snapshot_config() if config is None else config
    exclude_nets = _discovery_exclude_networks(config=config)
    existing = {
        (
            endpoint.protocol,
            endpoint.host_port,
            endpoint.host_address.split("%", 1)[0],
            endpoint.container_runtime,
            endpoint.container_id,
        )
        for endpoint in state.endpoints
    }
    for (protocol, port), identities in published.items():
        if port in config.DISCOVERY_EXCLUDE_PORTS:
            continue
        for identity in identities:
            host_address = identity.host_ip or "0.0.0.0"
            key = (
                protocol,
                port,
                host_address.split("%", 1)[0],
                identity.runtime,
                identity.container_id,
            )
            if key in existing or not _bind_ip_is_exposed(host_address, exclude_nets, config=config):
                continue
            if protocol == "tcp":
                state.tcp.add(port)
                state.tcp_processes.setdefault(port, identity.subject)
            elif protocol == "udp":
                state.udp.add(port)
                state.udp_processes.setdefault(port, identity.subject)
            elif protocol == "sctp":
                state.sctp.add(port)
            else:
                continue
            state.endpoints.append(
                _endpoint(
                    protocol,
                    host_address,
                    port,
                    identity.subject,
                    "exact",
                    f"{identity.runtime}-inspect",
                    identity,
                    identity.instance_id,
                    config=config,
                )
            )
            state.publication_deadlines[(protocol, port)] = int(
                (_CONTAINER_METADATA_UNTIL - _CONTAINER_METADATA_TTL + _PUBLICATION_LEASE) * 1e9)
            existing.add(key)
    return _mark_shared_endpoints(state)


# psutil fallback (non-Linux)

def _collect_proc_udp_stats() -> dict[int, dict]:
    proc_udp: dict[int, dict] = {}
    for path in ("/proc/net/udp", "/proc/net/udp6"):
        for port, data in _parse_proc_udp(path).items():
            if port in proc_udp:
                proc_udp[port]["rx_queue"] += data["rx_queue"]
                proc_udp[port]["drops"] += data["drops"]
            else:
                proc_udp[port] = dict(data)
    return proc_udp


def _resolve_process_name(
    pid: int | None,
    port: int,
    pid_names: dict[int, str],
    systemd_map: dict[int, str] | None,
) -> tuple[str, dict[int, str] | None]:
    if pid is None:
        return "", systemd_map
    name = _resolve_pid_name(pid, pid_names)
    if name == "systemd":
        if systemd_map is None:
            systemd_map = _build_systemd_socket_map()
        name = systemd_map.get(port, name)
    return name, systemd_map


def _annotate_udp_sock_opts(port: int, proc_udp: dict[int, dict], state: ObservedState) -> None:
    pd = proc_udp.get(port, {})
    opts: set[str] = set()
    if pd.get("rx_queue", 0) > 0:
        opts.add("rx_queue>0")
    if pd.get("drops", 0) > 0:
        opts.add("drops>0")
    if opts:
        state.udp_sock_opts[port] = state.udp_sock_opts.get(port, frozenset()) | frozenset(opts)


def _get_listening_ports_psutil(cached_conns=None, *, config: cfg.ConfigSnapshot | None = None) -> ObservedState:
    config = cfg.snapshot_config() if config is None else config
    if psutil is None or _net_connections is None:
        sys.exit("psutil not installed. Run: pip3 install psutil")

    connections = cached_conns if cached_conns is not None else _net_connections(kind="inet")
    global _LOCAL_ADDRESS_ZONES
    _LOCAL_ADDRESS_ZONES = None
    state = ObservedState()
    exclude_nets = _discovery_exclude_networks(config=config)
    pid_names: dict[int, str] = {}
    proc_udp = _collect_proc_udp_stats()
    systemd_map: dict[int, str] | None = None

    for conn in connections:
        if not (conn.laddr and conn.laddr.port):
            continue
        port = conn.laddr.port
        if conn.type == socket.SOCK_STREAM:
            if conn.status == psutil.CONN_LISTEN:
                if not _bind_ip_is_exposed(conn.laddr.ip, exclude_nets, config=config):
                    continue
                if port in config.DISCOVERY_EXCLUDE_PORTS:
                    continue
                state.tcp.add(port)
                pid = getattr(conn, "pid", None)
                name, systemd_map = _resolve_process_name(pid, port, pid_names, systemd_map)
                if name:
                    state.tcp_processes[port] = name
                container = _container_from_pid(pid) if isinstance(pid, int) else None
                state.endpoints.append(
                    _endpoint(
                        "tcp", conn.laddr.ip, port, name,
                        "exact" if name.endswith(".service") else ("delegated" if name else "unknown"),
                        "systemd-socket" if name.endswith(".service") else ("process-name" if name else ""),
                        container,
                        f"{pid}:{getattr(conn, 'fd', -1)}",
                     process_name=name, config=config)
                )
        elif conn.type in (socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):
            if conn.raddr:
                if conn.type != socket.SOCK_DGRAM:
                    continue
                pd = proc_udp.get(port, {})
                if not (pd.get("rx_queue", 0) > 0 or pd.get("drops", 0) > 0):
                    continue
            if not _bind_ip_is_exposed(conn.laddr.ip, exclude_nets, config=config):
                continue
            if port in config.DISCOVERY_EXCLUDE_PORTS:
                continue
            if conn.type == socket.SOCK_DGRAM:
                state.udp.add(port)
                pid = getattr(conn, "pid", None)
                name, systemd_map = _resolve_process_name(pid, port, pid_names, systemd_map)
                if name:
                    state.udp_processes[port] = name
                container = _container_from_pid(pid) if isinstance(pid, int) else None
                state.endpoints.append(
                    _endpoint(
                        "udp", conn.laddr.ip, port, name,
                        "exact" if name.endswith(".service") else ("delegated" if name else "unknown"),
                        "systemd-socket" if name.endswith(".service") else ("process-name" if name else ""),
                        container,
                        f"{pid}:{getattr(conn, 'fd', -1)}",
                     process_name=name, config=config)
                )
                _annotate_udp_sock_opts(port, proc_udp, state)
            else:
                state.sctp.add(port)
                state.endpoints.append(
                    _endpoint("sctp", conn.laddr.ip, port, "", "unknown", "",
                              instance_id=f"{getattr(conn, 'pid', None)}:{getattr(conn, 'fd', -1)}",
                              config=config)
                )

    return _mark_shared_endpoints(state)


# public API

def refresh_groups(
    previous: ObservedState, groups: set[ListenerGroup], *, config: cfg.ConfigSnapshot,
) -> ObservedState:
    """Replace only complete protocol/port groups, including both address families.

    A missed event, process hint, container expiry or config change instead
    requests a new baseline. Never mutate evidence retained for revocation.
    """
    if any(group in _CONTAINER_PORTS for group in groups):
        # A proxy exit/replacement can race the normal five-second cache.
        invalidate_publications()
        return get_listening_ports(config=config)
    if not groups or not _IS_LINUX:
        return get_listening_ports(config=config)
    fresh = _get_listening_ports_netlink(config=config, groups=groups)
    for protocol in ("tcp", "udp", "sctp"):
        old_ports: set[int] = getattr(previous, protocol)
        getattr(fresh, protocol).update(port for port in old_ports if (protocol, port) not in groups)
    fresh.tcp_accept_pressure.update(p for p in previous.tcp_accept_pressure if ("tcp", p) not in groups)
    fresh.tcp_processes.update((p, n) for p, n in previous.tcp_processes.items() if ("tcp", p) not in groups)
    fresh.udp_processes.update((p, n) for p, n in previous.udp_processes.items() if ("udp", p) not in groups)
    fresh.udp_sock_opts.update((p, v) for p, v in previous.udp_sock_opts.items() if ("udp", p) not in groups)
    fresh.listener_sockets.update(s for s in previous.listener_sockets if (s[0], s[1]) not in groups)
    fresh.sockets.update((key, value) for key, value in previous.sockets.items() if key not in groups)
    fresh.publication_deadlines.update((g, t) for g, t in previous.publication_deadlines.items() if g not in groups)
    fresh.endpoints.extend(ep for ep in previous.endpoints if (ep.protocol, ep.host_port) not in groups)
    return fresh


def get_listening_ports(cached_conns=None, *, config: cfg.ConfigSnapshot | None = None) -> ObservedState:
    """Read externally reachable listening TCP/UDP/SCTP ports."""
    config = cfg.snapshot_config() if config is None else config
    if _IS_LINUX:
        published, _ = _container_metadata()
        return _append_published_container_endpoints(
            _get_listening_ports_netlink(config=config), published,
            config=config,
        )
    return _get_listening_ports_psutil(cached_conns, config=config)
