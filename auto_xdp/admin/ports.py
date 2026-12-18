"""Read active XDP/nftables ports, process attribution and configured rates."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from auto_xdp.bpf.gate import effective_ports
from auto_xdp.bpf.maps import BpfArrayMap, BpfZonePortMap, NFT_SUSPENSION_COMMENT
from auto_xdp.discovery import links
from auto_xdp.discovery.listeners import _build_systemd_socket_map


PortLists = tuple[list[int], list[int]]


def _read_zone_ports(path: Path, value_format: str) -> dict[tuple[int, int], bool]:
    if not path.exists():
        return {}
    try:
        zone_map = BpfZonePortMap(str(path), value_format)
    except OSError as exc:
        raise RuntimeError(f"Cannot open BPF map {path}: {exc}") from exc
    try:
        return {key: bool(value[0]) for key in zone_map.entries()
                if (value := zone_map.value(*key)) is not None and 0 < key[1] <= 65535}
    finally:
        zone_map.close()


def _merge_zone_ports(
    global_ports: list[int], zone_ports: dict[tuple[int, int], bool], ifindices: set[int],
) -> list[int]:
    effective: set[int] = set()
    for ifindex in ifindices:
        allowed = set(global_ports)
        for (index, port), allow in zone_ports.items():
            if index == ifindex:
                if allow:
                    allowed.add(port)
                else:
                    allowed.discard(port)
        effective.update(allowed)
    return sorted(effective)


def read_xdp_ports(
    bpf_pin_dir: str, *, interfaces: list[str] | None = None,
) -> PortLists:
    """Read global ports, or effective ports for explicitly selected interfaces."""
    tcp_path = str(Path(bpf_pin_dir) / "tcp_whitelist")
    udp_path = str(Path(bpf_pin_dir) / "udp_whitelist")

    for p in (tcp_path, udp_path):
        if not Path(p).exists():
            raise RuntimeError(f"XDP whitelist maps not found under {bpf_pin_dir}")

    def _read_array_ports(path: str) -> list[int]:
        try:
            array = BpfArrayMap(path, value_format=None)
        except OSError as exc:
            raise RuntimeError(f"Cannot open BPF map {path}: {exc}") from exc
        try:
            return sorted(port for port in array.active_ports() if 0 < port <= 65535)
        finally:
            array.close()

    global_ports = _read_array_ports(tcp_path), _read_array_ports(udp_path)
    return xdp_ports_for_interfaces(bpf_pin_dir, global_ports, interfaces)


def xdp_ports_for_interfaces(
    bpf_pin_dir: str, global_ports: PortLists, interfaces: list[str] | None,
) -> PortLists:
    """Apply zone overrides without changing the global counts for this sample."""
    if not interfaces:
        return effective_ports(Path(bpf_pin_dir), global_ports)
    tcp_ports, udp_ports = global_ports
    try:
        # Not if_nametoindex(): for a name that is no interface the kernel
        # runs modprobe twice, and this is asked again on every refresh.
        indices = {links.link_index(name) for name in interfaces}
    except OSError as exc:
        raise RuntimeError(f"Cannot resolve selected interface: {exc}") from exc
    tcp_zone = _read_zone_ports(Path(bpf_pin_dir) / "tcp_zone_whitelist", "=IIQQ")
    udp_zone = _read_zone_ports(Path(bpf_pin_dir) / "udp_zone_whitelist", "=I")
    merged = (_merge_zone_ports(tcp_ports, tcp_zone, indices),
              _merge_zone_ports(udp_ports, udp_zone, indices))
    return effective_ports(Path(bpf_pin_dir), merged)


def read_nft_ports(nft_family: str, nft_table: str) -> tuple[list[int], list[int]]:
    """Read the port sets and temporary listener suspensions in one snapshot."""
    if not shutil.which("nft"):
        raise RuntimeError("nft command not found")

    def read(*args: str) -> list[dict[str, Any]]:
        try:
            out = subprocess.check_output(["nft", "-j", "list", *args], stderr=subprocess.DEVNULL)
            data = json.loads(out)
        except (subprocess.CalledProcessError, json.JSONDecodeError, OSError):
            return []
        return data.get("nftables", []) if isinstance(data, dict) else []

    def numbers(values: list[Any]) -> set[int]:
        return {v for v in values if type(v) is int and 0 < v <= 65535}

    entries = read("table", nft_family, nft_table)
    allowed: dict[str, set[int]] = {"tcp_ports": set(), "udp_ports": set()}
    suspended: dict[str, set[int]] = {"tcp": set(), "udp": set()}
    if not entries:
        # Keep partial visibility on older nft versions that cannot dump the table.
        for name in allowed:
            for item in read("set", nft_family, nft_table, name):
                row = item.get("set") or item.get("element") or {}
                allowed[name].update(numbers(row.get("elem", [])))
    for item in entries:
        row = item.get("set") or item.get("element") or {}
        if row.get("name") in allowed:
            allowed[row["name"]].update(numbers(row.get("elem", [])))
        rule = item.get("rule") or {}
        if rule.get("chain") != "endpoint_admission" or rule.get("comment") != NFT_SUSPENSION_COMMENT:
            continue
        for expr in rule.get("expr", []):
            match = expr.get("match", {})
            payload = match.get("left", {}).get("payload", {})
            proto = payload.get("protocol")
            if proto in suspended and payload.get("field") == "dport":
                value = match.get("right")
                suspended[proto].update(numbers(value.get("set", []) if isinstance(value, dict) else [value]))
    return sorted(allowed["tcp_ports"] - suspended["tcp"]), sorted(allowed["udp_ports"] - suspended["udp"])


def _display_proc_name(
    proc_name: str,
    port: int,
    systemd_socket_map: dict[int, str] | None,
    protocol: str = "",
) -> tuple[str, dict[int, str] | None]:
    if proc_name != "systemd":
        return proc_name, systemd_socket_map
    if systemd_socket_map is None:
        systemd_socket_map = _build_systemd_socket_map(protocol)
    return systemd_socket_map.get(port, proc_name), systemd_socket_map


def lookup_port_procs(proto: str, ports: list[int]) -> dict[int, set[str]]:
    """Returns {port: set_of_process_names} by scanning /proc/net/{tcp,udp}."""
    proc_by_port: dict[int, set[str]] = {p: set() for p in ports}
    systemd_socket_map: dict[int, str] | None = None

    def _parse_proc_net(path: str, state_filter: str, check_no_remote: bool = False) -> dict[int, int]:
        result: dict[int, int] = {}
        try:
            with open(path) as f:
                next(f)
                for line in f:
                    parts = line.split()
                    if len(parts) < 10:
                        continue
                    local, remote, st, inode_str = parts[1], parts[2], parts[3], parts[9]
                    if st != state_filter:
                        continue
                    if check_no_remote and not remote.endswith(":0000"):
                        continue
                    port = int(local.split(":")[1], 16)
                    if port > 0:
                        result[port] = int(inode_str)
        except OSError:
            pass
        return result

    if proto == "tcp":
        port_to_inode: dict[int, int] = {}
        port_to_inode.update(_parse_proc_net("/proc/net/tcp", "0A"))
        port_to_inode.update(_parse_proc_net("/proc/net/tcp6", "0A"))
    else:
        port_to_inode = {}
        port_to_inode.update(_parse_proc_net("/proc/net/udp", "07", check_no_remote=True))
        port_to_inode.update(_parse_proc_net("/proc/net/udp6", "07", check_no_remote=True))

    wanted_inodes = {inode for port, inode in port_to_inode.items() if port in proc_by_port}
    inode_map: dict[int, str] = {}
    if wanted_inodes:
        try:
            for entry in os.scandir("/proc"):
                if not entry.name.isdigit():
                    continue
                pid = entry.name
                try:
                    for fd_entry in os.scandir(f"/proc/{pid}/fd"):
                        try:
                            link = os.readlink(fd_entry.path)
                            if link.startswith("socket:["):
                                inode = int(link[8:-1])
                                if inode in wanted_inodes:
                                    with open(f"/proc/{pid}/comm") as cf:
                                        proc_name = cf.read().strip()
                                    prev = inode_map.get(inode)
                                    if prev is None or prev == "systemd":
                                        inode_map[inode] = proc_name
                                    if proc_name != "systemd":
                                        wanted_inodes.discard(inode)
                        except OSError:
                            pass
                except OSError:
                    pass
                if not wanted_inodes:
                    break
        except OSError:
            pass

    for port, inode in port_to_inode.items():
        if port in proc_by_port and inode in inode_map:
            proc_name, systemd_socket_map = _display_proc_name(inode_map[inode], port, systemd_socket_map, proto)
            proc_by_port[port].add(proc_name)

    return proc_by_port


def read_rate_map(map_path: str) -> dict[int, int]:
    """Returns {port: rate_per_sec} from a BPF rate map."""
    rates: dict[int, int] = {}
    if not map_path or not Path(map_path).exists():
        return rates

    def _b(v: Any) -> int:
        if isinstance(v, int):
            return v & 0xFF
        if isinstance(v, str):
            try:
                return int(v, 0) & 0xFF
            except ValueError:
                return 0
        return 0

    try:
        out = subprocess.check_output(
            ["bpftool", "-j", "map", "dump", "pinned", map_path],
            stderr=subprocess.DEVNULL,
        )
        for row in json.loads(out):
            key = row.get("key", [])
            val = row.get("value", [])
            if isinstance(key, list) and len(key) >= 4:
                port = _b(key[0]) | (_b(key[1]) << 8) | (_b(key[2]) << 16) | (_b(key[3]) << 24)
                if isinstance(val, list) and len(val) >= 4:
                    rate = _b(val[0]) | (_b(val[1]) << 8) | (_b(val[2]) << 16) | (_b(val[3]) << 24)
                    if rate > 0:
                        rates[port] = rate
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError, ValueError):
        pass
    return rates


def collect_ports(
    backend: str,
    bpf_pin_dir: str,
    nft_family: str,
    nft_table: str,
    *,
    interfaces: list[str] | None = None,
) -> tuple[list[int], list[int]]:
    if backend == "xdp":
        return read_xdp_ports(bpf_pin_dir, interfaces=interfaces)
    if backend == "nftables":
        return read_nft_ports(nft_family, nft_table)
    raise RuntimeError("No active backend detected.")
