"""Prepare Minecraft admission data on explicit Apply. The watcher only reads it."""
from __future__ import annotations

import ctypes
import gzip
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import stat
import struct
import tempfile
import time
import urllib.request
import zlib

from auto_xdp.admin import handlers
from auto_xdp.bpf.maps import BpfLpmMap
from auto_xdp.bpf.syscall import BPF_MAP_UPDATE_ELEM, bpf, obj_get
from auto_xdp.minecraft_asn import Policy


SOURCE = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
MAX_AGE = 24 * 3600
MAX_DOWNLOAD = 32 * 1024 * 1024
MAX_EXPANDED = 160 * 1024 * 1024
MAX_PREFIXES = 65536  # per family, same as mc_asn4 and mc_asn6


def database(config: Path) -> Path:
    config = config.resolve()
    return config.with_name(config.name + ".ip2asn.tsv.gz")


def _info(path: Path) -> os.stat_result:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise RuntimeError("Minecraft ASN data missing. Run 'axdp handler apply minecraft' first.") from exc
    if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_uid not in (0, os.getuid())
            or not 0 < info.st_size <= MAX_DOWNLOAD):
        raise RuntimeError(f"Unsafe or invalid Minecraft ASN data file: {path}")
    return info


def identity(config: Path, policy: Policy | None, generations: tuple[int, ...]) -> str:
    """Bind one policy, source snapshot and set of live subject endpoints."""
    if policy is None:
        return ""
    data: tuple[int, ...] = ()
    if generations:
        info = _info(database(config))
        data = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    material = (policy.subject, policy.mode, policy.asns, generations, data)
    return hashlib.sha256(json.dumps(material).encode()).hexdigest()


def prefixes(path: Path, policy: Policy) -> dict[int, list[str]]:
    """Use the exact, non-overlapping ranges in the combined IPv4/IPv6 TSV."""
    _info(path)
    wanted = {str(number).encode() for number in policy.asns}
    found: set[bytes] = set()
    ranges: dict[int, list[str]] = {4: [], 6: []}
    last: dict[int, bytes] = {}
    expanded = 0
    try:
        with gzip.open(path, "rb") as stream:
            while line := stream.readline(4097):
                expanded += len(line)
                if len(line) > 4096 or expanded > MAX_EXPANDED:
                    raise ValueError("database exceeds size limits")
                start, end, asn, _, _ = line.rstrip(b"\r\n").split(b"\t", 4)
                version = 6 if b":" in start else 4
                family = socket.AF_INET6 if version == 6 else socket.AF_INET
                first = socket.inet_pton(family, start.decode("ascii"))
                final = socket.inet_pton(family, end.decode("ascii"))
                if not asn.isdigit() or first > final or first <= last.get(version, b""):
                    raise ValueError("invalid or overlapping ranges")
                last[version] = final
                if asn not in wanted:
                    continue
                found.add(asn)
                for net in ipaddress.summarize_address_range(ipaddress.ip_address(first), ipaddress.ip_address(final)):
                    if not net.prefixlen or len(ranges[version]) >= MAX_PREFIXES:
                        raise ValueError(f"unsafe or too many IPv{version} prefixes")
                    ranges[version].append(str(net))
    except (OSError, ValueError, EOFError, zlib.error) as exc:
        raise RuntimeError(f"Invalid Minecraft ASN database: {exc}") from exc
    if len(last) != 2:
        raise RuntimeError("Minecraft ASN database must cover both IPv4 and IPv6")
    if found != wanted:
        missing = ", ".join(n.decode() for n in sorted(wanted - found))
        raise RuntimeError(f"No IP ranges found for ASN {missing}. Check the numbers before applying.")
    return ranges


def prepare(config: Path, policy: Policy) -> None:
    """Validate before committing TOML or replacing the last usable download."""
    path = database(config)
    if path.exists() and 0 <= time.time() - _info(path).st_mtime <= MAX_AGE:
        prefixes(path, policy)
        return
    temp = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".ip2asn-", delete=False)
    candidate = Path(temp.name)
    try:
        request = urllib.request.Request(SOURCE, headers={
            "User-Agent": "Auto-XDP/1.0 (+https://github.com/Kookiejarz/Auto_XDP)",
        })
        with temp, urllib.request.urlopen(request, timeout=15) as response:
            if response.geturl() != SOURCE or response.status != 200:
                raise RuntimeError("Unexpected IPtoASN download response")
            deadline = time.monotonic() + 45
            while chunk := response.read(128 * 1024):
                if temp.tell() + len(chunk) > MAX_DOWNLOAD or time.monotonic() > deadline:
                    raise RuntimeError("IPtoASN download exceeded size or time limit")
                temp.write(chunk)
            temp.flush()
            os.fsync(temp.fileno())
        prefixes(candidate, policy)
        os.replace(candidate, path)
    except (OSError, http.client.HTTPException) as exc:
        raise RuntimeError(f"Cannot prepare Minecraft ASN data from IPtoASN: {exc}") from exc
    finally:
        candidate.unlink(missing_ok=True)


def scope_ids(values: object) -> tuple[int, ...]:
    if not isinstance(values, list) or len(values) > MAX_PREFIXES or any(
        type(n) is not int or not 0 < n < 2**64 for n in values
    ):
        raise RuntimeError("Invalid Minecraft ASN endpoint generations")
    return tuple(sorted(set(values)))


def _mode(policy: Policy) -> int:
    return {"blacklist": 1, "whitelist": 2}[policy.mode]


def _require_abi(path: Path, kind: int, key_size: int) -> None:
    if handlers.pinned_handler_map_abi(path) != handlers.HandlerMapAbi(kind, key_size, 4, MAX_PREFIXES, 1):
        raise RuntimeError(f"Incompatible Minecraft ASN map: {path.name}")


def check_scope(maps: Path, policy: Policy, generations: tuple[int, ...]) -> None:
    scope = maps / "mc_asn_scope"
    _require_abi(scope, 1, 8)
    mode = _mode(policy)
    for generation in generations:
        if handlers._pinned_u32_lookup(scope, struct.pack("=Q", generation)) != mode:
            raise RuntimeError("Minecraft ASN scope readback failed")


def stage(maps: Path, config: Path, policy: Policy, generations: tuple[int, ...], expected: str) -> None:
    """Populate and verify the candidate's private maps before publishing either hook."""
    if identity(config, policy, generations) != expected:
        raise RuntimeError("Minecraft ASN settings or database changed during activation")
    if not generations:
        return
    scope = maps / "mc_asn_scope"
    # A private map ABI mismatch must be caught before passing buffers to bpf().
    for name, kind, size in (("mc_asn_scope", 1, 8), ("mc_asn4", 11, 8), ("mc_asn6", 11, 20)):
        _require_abi(maps / name, kind, size)
    ranges = prefixes(database(config), policy)
    for version, family in ((4, socket.AF_INET), (6, socket.AF_INET6)):
        trie = BpfLpmMap(str(maps / f"mc_asn{version}"), family)
        try:
            if trie.active_keys():
                raise RuntimeError("Expected a new Minecraft ASN prefix map")
            for cidr in ranges[version]:
                if not trie.set(cidr, 1):
                    raise RuntimeError(f"Cannot install Minecraft IPv{version} prefix: {trie.last_error}")
            if trie.verify() or trie.active_keys() != set(ranges[version]):
                raise RuntimeError(f"Minecraft IPv{version} ASN prefix readback failed")
        finally:
            trie.close()
    fd = obj_get(str(scope))
    try:
        value = ctypes.c_uint32(_mode(policy))
        attr = bytearray(32)
        for generation in generations:
            key = ctypes.c_uint64(generation)
            struct.pack_into("=I4xQQQ", attr, 0, fd, ctypes.addressof(key), ctypes.addressof(value), 1)
            bpf(BPF_MAP_UPDATE_ELEM, attr)  # BPF_NOEXIST
    finally:
        os.close(fd)
    check_scope(maps, policy, generations)
    if identity(config, policy, generations) != expected:
        raise RuntimeError("Minecraft ASN database changed during activation")
