"""Persistent install/runtime state and host-interface selection.

The installer and runtime launcher share this module so backend decisions do
not grow separate interpretations of the same machine.  Persistent state is
written atomically; /run remains reserved for locks and in-flight markers.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


# 2: runtime state names who selected nftables in place of XDP (fallback_origin).
STATE_SCHEMA = 2
FALLBACK_ORIGINS = ("installer", "runtime")
# Recorded by the runtime launcher (runtime/auto_xdp_start.sh, same text)
# while nftables covers an XDP attempt, and left behind if that launcher dies.
XDP_ATTEMPT_UNFINISHED = "XDP activation is in progress or was interrupted"
_VIRTUAL_KINDS = {"veth", "dummy", "ifb", "netkit"}
_L3_KINDS = {"wireguard", "ipip", "sit", "ip6tnl", "gre", "ip6gre", "vti", "vti6"}
# The installer names a release <revision>-<UTC date>-<time>-<pid>, and a
# release copied in by hand usually follows that without the pid. A directory
# below releases/ with any other name is not the installer's to remove.
_RELEASE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*-(\d{8}-\d{6})(?:-\d+)?")
_PRUNING_PREFIX = ".pruning-"


def _link_kind(link: dict[str, Any]) -> str:
    linkinfo = link.get("linkinfo")
    if isinstance(linkinfo, dict):
        kind = linkinfo.get("info_kind")
        if isinstance(kind, str):
            if kind.lower() == "tun":
                data = linkinfo.get("info_data", {})
                if isinstance(data, dict) and data.get("type") in {"tun", "tap"}:
                    return str(data["type"])
            return kind.lower()
    kind = link.get("link_type")
    return kind.lower() if isinstance(kind, str) else ""


def interface_details(link: dict[str, Any], *, sys_class_net: Path = Path("/sys/class/net")) -> dict[str, Any]:
    """Describe kernel attributes without inferring ownership or trust."""
    details: dict[str, Any] = {"kind": _link_kind(link) or "unknown", "link_type": link.get("link_type", "unknown")}
    for key in ("ifindex", "master", "link", "link_index", "parentbus", "parentdev"):
        if key in link:
            details[key] = link[key]
    name = str(link.get("ifname", ""))
    if name and "/" not in name and name not in {".", ".."}:
        for key, relative in (("driver", "device/driver"), ("bus", "device/subsystem")):
            try:
                details[key] = (sys_class_net / name / relative).readlink().name
            except OSError:
                pass
    return details


def read_system_links() -> list[dict[str, Any]]:
    """Read a full inventory; discovery errors must never become an empty list."""
    try:
        result = subprocess.run(
            ["ip", "-j", "-d", "link", "show"], capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"Cannot discover network interfaces: {exc}") from exc
    if result.returncode:
        raise ValueError(f"Cannot discover network interfaces: {result.stderr.strip()}")
    return parse_links(result.stdout)


def parse_links(raw: str) -> list[dict[str, Any]]:
    value = json.loads(raw)
    if not isinstance(value, list) or any(
        not isinstance(link, dict) or not isinstance(link.get("ifname"), str) or not link["ifname"]
        for link in value
    ):
        raise ValueError("ip link JSON must be an array of named interfaces")
    return value


def exclusion_reason(link: dict[str, Any]) -> str | None:
    """Return why an interface is unsafe for automatic host attachment."""
    flags = {str(flag).upper() for flag in link.get("flags", []) if flag}
    kind = _link_kind(link)

    if "LOOPBACK" in flags or kind == "loopback":
        return "loopback"
    # The current XDP parser consumes Ethernet frames. TUN/WireGuard and IP
    # tunnels deliver layer-3 packets, unlike TAP/gretap/VLAN/bridge devices.
    media = str(link.get("link_type", "")).lower()
    if kind == "tun" or kind in _L3_KINDS or media not in {"", "ether", "unknown"}:
        return f"unsupported non-Ethernet interface ({kind or media})"
    if kind in _VIRTUAL_KINDS:
        return f"virtual {kind}"
    return None


def select_interfaces(
    links: Iterable[dict[str, Any]],
    *,
    explicit: Iterable[str] = (),
    allow_container: bool = False,
    excluded_names: Iterable[str] = (),
) -> tuple[list[str], dict[str, str]]:
    """Select UP host interfaces while retaining observable exclusions.

    Explicit names may opt into container/virtual links, but loopback is never
    attachable. Automatic selection uses kernel types, never name prefixes.
    Bridges/bonds/VLANs and unknown types are retained because they can be a
    host's public ingress. A bridge's type cannot prove container ownership,
    but its ports show whether outside traffic can arrive on it: a bridge is
    retained only while a port that automatic selection would itself retain
    (Ethernet, bond, VLAN, TAP) is enslaved to it. A bridge whose ports are
    all veth (Docker, Podman, CNI, LXC), or that has none, receives only what
    the host's own containers send; XDP there would filter their outgoing
    traffic, and the bogon filter drops their private source addresses.
    Naming such a bridge explicitly still covers it.
    """
    rows = {str(link.get("ifname", "")): link for link in links if link.get("ifname")}
    requested = list(dict.fromkeys(str(item) for item in explicit if item))
    configured_excludes = {str(item) for item in excluded_names if item}
    # Preserve operator intent even while an excluded device is absent, so a
    # later inventory can distinguish hotplugged exclusions from new ingress.
    excluded = {name: "configured exclusion" for name in sorted(configured_excludes)}

    if requested:
        selected: list[str] = []
        for name in requested:
            if name in configured_excludes:
                raise ValueError(f"Interface '{name}' is present in both include and exclude.")
            link = rows.get(name)
            if link is None:
                raise ValueError(f"Interface '{name}' does not exist.")
            reason = exclusion_reason(link)
            if reason == "loopback":
                raise ValueError(f"Loopback interface '{name}' cannot run Auto XDP.")
            if reason and reason.startswith("unsupported"):
                raise ValueError(f"Interface '{name}' is {reason}; this XDP parser requires Ethernet frames.")
            if reason and not allow_container:
                raise ValueError(
                    f"Interface '{name}' is classified as {reason}; "
                    "set interfaces.allow_container=true to opt in explicitly."
                )
            selected.append(name)
        return selected, excluded

    ports: dict[str, list[dict[str, Any]]] = {}
    for link in rows.values():
        master = link.get("master")
        if isinstance(master, str) and master:
            ports.setdefault(master, []).append(link)

    selected = []
    for name, link in rows.items():
        if name in configured_excludes:
            continue
        reason = exclusion_reason(link)
        if reason is None and _link_kind(link) == "bridge" and all(
            exclusion_reason(port) for port in ports.get(name, [])
        ):
            reason = "bridge without an uplink port"
        flags = {str(flag).upper() for flag in link.get("flags", []) if flag}
        operstate = str(link.get("operstate", "")).upper()
        if reason:
            excluded[name] = reason
            continue
        active = "UP" in flags if "flags" in link else operstate in {"UP", "UNKNOWN"}
        if not active:
            excluded[name] = "interface down"
            continue
        selected.append(name)
    return sorted(selected), dict(sorted(excluded.items()))


def load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        value = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def atomic_write_json(path: Path, value: dict[str, Any], mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp = Path(raw_tmp)
    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def atomic_symlink(target: str, link: Path) -> None:
    """Install or replace a symlink atomically."""
    link.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_tmp = tempfile.mkstemp(prefix=f".{link.name}.link.", dir=link.parent)
    os.close(fd)
    tmp = Path(raw_tmp)
    tmp.unlink()
    os.symlink(target, tmp)
    try:
        os.replace(tmp, link)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def merge_machine_state(
    previous: dict[str, Any],
    selected: Iterable[str],
    excluded: dict[str, str],
    *,
    selection: str,
    default_xdp_mode: str = "auto",
    links: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    old_interfaces = previous.get("interfaces", {})
    if not isinstance(old_interfaces, dict):
        old_interfaces = {}
    interfaces: dict[str, dict[str, Any]] = {}
    for name in selected:
        old = old_interfaces.get(name, {})
        if not isinstance(old, dict):
            old = {}
        interfaces[name] = {
            "xdp_mode": old.get("xdp_mode", default_xdp_mode),
            "requested_mode": default_xdp_mode,
            "last_program_id": old.get("last_program_id"),
        }
    return {
        "schema": STATE_SCHEMA,
        "selection": selection,
        "interfaces": interfaces,
        "excluded": dict(sorted(excluded.items())),
        "interface_details": {str(link["ifname"]): interface_details(link) for link in links},
    }


def summarize_xdp_mode(interface_states: dict[str, dict[str, Any]]) -> str:
    modes = {
        str(state.get("xdp_mode", ""))
        for state in interface_states.values()
        if state.get("xdp_mode") in {"native", "generic"}
    }
    if not modes:
        return "none"
    if len(modes) == 1:
        return next(iter(modes))
    return "mixed"


def runtime_state(
    *,
    requested_backend: str,
    active_backend: str,
    interfaces: dict[str, dict[str, Any]],
    generation: str,
    fallback_reason: str | None = None,
    fallback_origin: str | None = None,
    healthy: bool = True,
) -> dict[str, Any]:
    return {
        "schema": STATE_SCHEMA,
        "requested_backend": requested_backend,
        "active_backend": active_backend,
        "xdp_mode": summarize_xdp_mode(interfaces),
        "interfaces": interfaces,
        "generation": generation,
        "fallback_reason": fallback_reason,
        "fallback_origin": fallback_origin,
        "healthy": healthy,
    }


def fallback_origin(state: dict[str, Any]) -> str | None:
    """Who selected nftables where XDP was allowed; None when nobody recorded it."""
    if "fallback_origin" in state:
        value = state["fallback_origin"]
        return value if value in FALLBACK_ORIGINS else None
    # Schema 1 had no origin. Only its installer recorded a reason, and its
    # launcher erased that reason on the next enforced start: a reason that
    # survived is the installer's, a missing one identifies neither.
    return "installer" if state.get("fallback_reason") else None


def backend_commitment(state: dict[str, Any], requested: str) -> str | None:
    """Return what a start under ``requested`` inherits from the recorded state.

    "nftables" binds the launcher: the installer selected it for this request
    and reported why, and only another installer run revises that.
    "nftables-revisable" is nftables that nothing final decided: the launcher's
    own automatic fallback, a schema 1 record that cannot tell who chose, or a
    choice made for a different request. The launcher decides when to revise it.
    """
    if not state.get("healthy"):
        return None
    active = state.get("active_backend")
    if active == "xdp":
        return "xdp"
    if active != "nftables":
        return None
    if state.get("requested_backend") == requested and fallback_origin(state) == "installer":
        return "nftables"
    return "nftables-revisable"


def _cmd_select(args: argparse.Namespace) -> int:
    if args.input == "-":
        links = parse_links(sys.stdin.read())
    else:
        with open(args.input) as handle:
            links = parse_links(handle.read())
    selected, excluded = select_interfaces(
        links,
        explicit=args.interface,
        allow_container=args.allow_container,
        excluded_names=args.exclude,
    )
    previous = load_json(Path(args.machine_state)) if args.machine_state else {}
    state = merge_machine_state(
        previous,
        selected,
        excluded,
        selection="explicit" if args.interface else "auto",
        default_xdp_mode=args.default_xdp_mode,
        links=links,
    )
    if args.write:
        atomic_write_json(Path(args.write), state)
    print(json.dumps(state, sort_keys=True))
    return 0


def _parse_interface_state(raw: str) -> tuple[str, dict[str, Any]]:
    try:
        name, payload = raw.split("=", 1)
        mode, program_id = payload.split(":")
    except ValueError as exc:
        raise ValueError(f"invalid interface state: {raw}") from exc
    if mode not in {"native", "generic", "off"}:
        raise ValueError(f"invalid XDP mode for {name}: {mode}")
    return name, {
        "xdp_mode": mode,
        "program_id": None if program_id in {"", "-"} else int(program_id),
        "verified": mode == "off" or program_id not in {"", "-"},
    }


def _cmd_record(args: argparse.Namespace) -> int:
    if args.fallback_origin and not args.fallback_reason:
        raise ValueError("--fallback-origin needs --fallback-reason")
    interface_states = dict(_parse_interface_state(raw) for raw in args.interface_state)
    machine_path = Path(args.machine_state)
    machine = load_json(machine_path)
    old_interfaces = machine.get("interfaces", {})
    if not isinstance(old_interfaces, dict):
        old_interfaces = {}
    for name, state in interface_states.items():
        previous = old_interfaces.get(name, {})
        if not isinstance(previous, dict):
            previous = {}
        previous.update(
            {
                "xdp_mode": state["xdp_mode"],
                "last_program_id": state["program_id"],
            }
        )
        old_interfaces[name] = previous
    machine["schema"] = STATE_SCHEMA
    machine["interfaces"] = old_interfaces
    atomic_write_json(machine_path, machine)

    runtime_path = Path(args.runtime_state)
    reason, origin = args.fallback_reason, args.fallback_origin
    if reason:
        # Tool output cut by bytes arrives as lone surrogates, which load back
        # from JSON but cannot be printed by `axdp backend`.
        reason = reason.encode("utf-8", "replace").decode("utf-8")
    if args.keep_fallback:
        previous = load_json(runtime_path)
        # A choice made for another preferred_backend is not this request's
        # choice: carried over, it would bind the launcher under a new name.
        if previous.get("requested_backend") == args.requested_backend:
            saved = previous.get("fallback_reason")
            reason = saved if isinstance(saved, str) and saved else None
            origin = fallback_origin(previous) if reason else None
    state = runtime_state(
        requested_backend=args.requested_backend,
        active_backend=args.active_backend,
        interfaces=interface_states,
        generation=args.generation,
        fallback_reason=reason,
        fallback_origin=origin,
        healthy=all(value["verified"] for value in interface_states.values()),
    )
    atomic_write_json(runtime_path, state)
    print(json.dumps(state, sort_keys=True))
    return 0


def _cmd_commitment(args: argparse.Namespace) -> int:
    # "none" is an answer. The launcher must be able to tell it from a query
    # that failed, which it does not treat as nothing being committed.
    print(backend_commitment(load_json(Path(args.runtime_state)), args.requested_backend) or "none")
    return 0


def _cmd_link(args: argparse.Namespace) -> int:
    atomic_symlink(args.target, Path(args.link))
    return 0


def _referenced_releases(reference: object, install_root: Path) -> set[str]:
    """Name the entries of releases/ that a link target or transaction field leads into."""
    if not isinstance(reference, str) or not reference:
        return set()
    releases = install_root / "releases"
    names = set()
    # Read as written for a target that no longer exists, and resolved for one
    # reached through another link. Whatever either reading names must stay.
    for resolve in (os.path.normpath, os.path.realpath):
        try:
            relative = Path(resolve(install_root / reference)).relative_to(resolve(releases))
        except ValueError:
            continue
        if relative.parts:
            names.add(relative.parts[0])
    return names


def _linked_releases(install_root: Path, *, skip: str | None = None) -> list[str]:
    """Name the releases that the links in ``install_root`` lead to.

    current is replaced through a temporary link next to it; one left behind
    by an interrupted switch still names a release somebody chose.
    """
    names: list[str] = []
    for entry in sorted(os.scandir(install_root), key=lambda entry: entry.name):
        if entry.is_symlink() and entry.name != skip:
            names.extend(sorted(_referenced_releases(os.readlink(entry.path), install_root)))
    return names


def _is_removable_release(install_root: Path, name: str) -> bool:
    path = install_root / "releases" / name
    return bool(_RELEASE_NAME.fullmatch(name)) and path.is_dir() and not path.is_symlink()


def read_transaction(transaction_file: Path) -> dict[str, Any]:
    """Return the recorded install transaction; a file that is not one records nothing."""
    try:
        transaction = json.loads(transaction_file.read_text())
    except ValueError:
        return {}
    return transaction if isinstance(transaction, dict) else {}


def pending_recovery(install_root: Path, transaction: dict[str, Any]) -> tuple[str | None, str | None]:
    """Return what the next install does about the last one before it starts.

    First what ``current`` is pointed back at (the recorded rollback target),
    when the last install was interrupted while it switched releases. Second
    the release to discard: the candidate of an install that did not commit,
    unless a link leads to it, in which case it is in service or may be.

    The installer acts on this answer and its plan is made from the same one,
    so that the plan names the rollback target and the removed releases the
    way the install then finds them.
    """
    status, phase, previous = transaction.get("status"), transaction.get("phase"), transaction.get("previous")
    if status not in {"active", "rolled_back", "recovered", "failed"}:
        return None, None
    restore = None
    if status == "active" and phase == "switching" and isinstance(previous, str) and previous \
            and (install_root / previous).is_dir():
        restore = previous
    in_service = set(_linked_releases(install_root, skip="current" if restore else None))
    in_service |= _referenced_releases(restore or previous, install_root)
    candidates = _referenced_releases(transaction.get("candidate"), install_root)
    if len(candidates) != 1 or candidates & in_service:
        return restore, None
    (candidate,) = candidates
    return restore, candidate if _is_removable_release(install_root, candidate) else None


def discard_release(install_root: Path, name: str) -> bool:
    """Remove a release that no link leads to; say whether it was removed."""
    if not _is_removable_release(install_root, name) or name in _linked_releases(install_root):
        return False
    releases = install_root / "releases"
    # Renamed before it is emptied: a removal that is interrupted must not
    # leave half a release under a name that still reads as a release.
    trash = releases / f"{_PRUNING_PREFIX}{name}"
    os.rename(releases / name, trash)
    shutil.rmtree(trash)
    return True


def plan_release_pruning(
    install_root: Path, transaction_file: Path | None, *, keep: int, upcoming: bool = False,
) -> tuple[list[str], list[str], list[str]]:
    """Return the release directories to keep, to remove and to discard, newest first.

    Kept are the active release, every release that a link in ``install_root``
    or the transaction file refers to (the rollback target among them), and
    the newest others until ``keep`` remain. Only directories found by listing
    releases/ whose names are of the installer's making are ever returned for
    removal.

    ``upcoming`` asks for an install that has not started: its release takes
    one of the places and the active release becomes the rollback target. The
    transaction file is rewritten before pruning, so the releases it names do
    not count; where it can be read it says what recovery does first (see
    pending_recovery), and the release recovery discards is the third answer.
    """
    if keep < 1:
        raise ValueError("at least the active release is kept")
    releases = install_root / "releases"
    current = install_root / "current"
    if not current.is_symlink():
        raise ValueError(f"{current} is not a release link; no release was removed")
    directories = {
        entry.name for entry in os.scandir(releases) if entry.is_dir(follow_symlinks=False)
    }
    transaction: dict[str, Any] = {}
    if transaction_file is not None and not upcoming:
        # What must stay is named in this file: without it nothing may go.
        try:
            transaction = json.loads(transaction_file.read_text())
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot read {transaction_file} ({exc}); no release was removed") from exc
        if not isinstance(transaction, dict):
            raise ValueError(f"{transaction_file} is not a transaction record; no release was removed")

    current_target = os.readlink(current)
    repointed = None
    discarded: list[str] = []
    if upcoming:
        if transaction_file is not None:
            transaction = read_transaction(transaction_file)
        restore, abandoned = pending_recovery(install_root, transaction)
        if restore:
            # Where current points now is not where the install will find it.
            current_target, repointed = restore, "current"
        if abandoned:
            discarded.append(abandoned)
            directories.discard(abandoned)
    # The UTC stamp says when a release was built; the revision in front of
    # it says nothing about age.
    stamps = {
        name: named.group(1) for name in directories if (named := _RELEASE_NAME.fullmatch(name))
    }
    names = sorted(stamps, key=lambda name: (stamps[name], name), reverse=True)
    active = sorted(_referenced_releases(current_target, install_root) & directories)
    if not active:
        raise ValueError(f"{current} does not lead to a release directory; no release was removed")

    referenced = list(active)
    if not upcoming:
        release = transaction.get("release")
        for reference in (
            transaction.get("previous"), transaction.get("candidate"),
            f"releases/{release}" if isinstance(release, str) and release else None,
        ):
            referenced.extend(sorted(_referenced_releases(reference, install_root)))
    referenced.extend(_linked_releases(install_root, skip=repointed))

    kept = [name for name in dict.fromkeys(referenced) if name in directories]
    others = [name for name in names if name not in kept]
    places = keep - upcoming - len(kept)
    if places > 0:
        kept.extend(others[:places])
        others = others[places:]
    return kept, others, discarded


def prune_releases(
    install_root: Path, transaction_file: Path, *, keep: int,
) -> tuple[list[str], list[str], list[str]]:
    """Remove superseded releases; return those kept, removed and not removable."""
    kept, doomed, _ = plan_release_pruning(install_root, transaction_file, keep=keep)
    releases = install_root / "releases"
    removed: list[str] = []
    failed: list[str] = []
    for entry in list(os.scandir(releases)):
        if entry.name.startswith(_PRUNING_PREFIX) and entry.is_dir(follow_symlinks=False):
            try:
                shutil.rmtree(entry.path)
            except OSError:
                failed.append(entry.name[len(_PRUNING_PREFIX):])
    for name in doomed:
        # Renamed before it is emptied: a removal that is interrupted must not
        # leave half a release under a name that still reads as a release.
        trash = releases / f"{_PRUNING_PREFIX}{name}"
        try:
            os.rename(releases / name, trash)
            shutil.rmtree(trash)
        except OSError:
            failed.append(name)
        else:
            removed.append(name)
    return kept, removed, failed


def _cmd_prune(args: argparse.Namespace) -> int:
    install_root = Path(args.install_root)
    transaction = Path(args.transaction) if args.transaction else None
    discarded: list[str] = []
    failed: list[str] = []
    if args.plan:
        kept, removed, discarded = plan_release_pruning(install_root, transaction, keep=args.keep, upcoming=True)
    elif transaction:
        kept, removed, failed = prune_releases(install_root, transaction, keep=args.keep)
    else:
        raise ValueError("prune needs --transaction, or --plan to only report")
    for label, names in (("kept", kept), ("removed", removed), ("discarded", discarded), ("failed", failed)):
        for name in names:
            print(f"{label}={name}")
    return 1 if failed else 0


def _cmd_recovery(args: argparse.Namespace) -> int:
    install_root = Path(args.install_root)
    transaction = read_transaction(Path(args.transaction))
    restore, discard = pending_recovery(install_root, transaction)
    report = {
        "status": transaction.get("status"), "phase": transaction.get("phase"),
        "candidate": transaction.get("candidate"), "restore": restore, "discard": discard,
    }
    for key, value in report.items():
        # One line each: a value with a line break in it is not a release.
        if isinstance(value, str) and value and "\n" not in value:
            print(f"{key}={value}")
    return 0


def _cmd_discard(args: argparse.Namespace) -> int:
    if discard_release(Path(args.install_root), args.release):
        print(f"discarded={args.release}")
    return 0


def _cmd_transition(args: argparse.Namespace) -> int:
    path = Path(args.path)
    value = load_json(path)
    for key in ("transaction_id", "status", "phase", "previous", "candidate", "release"):
        item = getattr(args, key)
        if item is not None:
            value[key] = item
    value["schema"] = STATE_SCHEMA
    value["updated_at"] = datetime.now(timezone.utc).isoformat()
    atomic_write_json(path, value, mode=0o600)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m auto_xdp.install_state")
    subparsers = parser.add_subparsers(dest="command", required=True)
    select = subparsers.add_parser("select")
    select.add_argument("--input", default="-")
    select.add_argument("--interface", action="append", default=[])
    select.add_argument("--allow-container", action="store_true")
    select.add_argument("--exclude", action="append", default=[])
    select.add_argument("--machine-state")
    select.add_argument("--write")
    select.add_argument("--default-xdp-mode", choices=["auto", "native", "generic"], default="auto")
    select.set_defaults(func=_cmd_select)
    record = subparsers.add_parser("record")
    record.add_argument("--machine-state", required=True)
    record.add_argument("--runtime-state", required=True)
    record.add_argument("--requested-backend", required=True, choices=["auto", "xdp", "nftables"])
    record.add_argument("--active-backend", required=True, choices=["xdp", "nftables"])
    record.add_argument("--generation", default="verified")
    fallback = record.add_mutually_exclusive_group()
    fallback.add_argument("--fallback-reason")
    # For a start that honours the recorded choice instead of making one.
    fallback.add_argument("--keep-fallback", action="store_true")
    record.add_argument("--fallback-origin", choices=FALLBACK_ORIGINS)
    record.add_argument("--interface-state", action="append", default=[])
    record.set_defaults(func=_cmd_record)
    commitment = subparsers.add_parser("commitment")
    commitment.add_argument("--runtime-state", required=True)
    commitment.add_argument("--requested-backend", required=True, choices=["auto", "xdp", "nftables"])
    commitment.set_defaults(func=_cmd_commitment)
    link = subparsers.add_parser("link")
    link.add_argument("--target", required=True)
    link.add_argument("--link", required=True)
    link.set_defaults(func=_cmd_link)
    transition = subparsers.add_parser("transition")
    transition.add_argument("--path", required=True)
    transition.add_argument("--transaction-id")
    transition.add_argument("--status")
    transition.add_argument("--phase")
    transition.add_argument("--previous")
    transition.add_argument("--candidate")
    transition.add_argument("--release")
    transition.set_defaults(func=_cmd_transition)
    prune = subparsers.add_parser("prune")
    prune.add_argument("--install-root", required=True)
    prune.add_argument("--transaction")
    prune.add_argument("--keep", type=int, default=3)
    prune.add_argument("--plan", action="store_true")
    prune.set_defaults(func=_cmd_prune)
    recovery = subparsers.add_parser("recovery")
    recovery.add_argument("--install-root", required=True)
    recovery.add_argument("--transaction", required=True)
    recovery.set_defaults(func=_cmd_recovery)
    discard = subparsers.add_parser("discard")
    discard.add_argument("--install-root", required=True)
    discard.add_argument("--release", required=True)
    discard.set_defaults(func=_cmd_discard)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
