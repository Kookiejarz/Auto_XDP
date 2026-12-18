"""Detect FD inheritance and identity changes which do not rebind a socket."""
from __future__ import annotations

import os

from auto_xdp.discovery.listeners import _container_from_pid, _pid_comm, _pid_systemd_unit
from auto_xdp.state import ObservedState


class OwnerWatch:
    """Check one FD per known holder, and look for inherited FDs in new processes."""

    def __init__(self) -> None:
        self._seen: set[int] = set()

    def changed(self, observed: ObservedState) -> bool:
        if not observed.sockets:
            self._seen.clear()
            return False
        # A fork has no socket event. An exec can keep both the PID and the
        # exact socket cookie. Recheck the evidence used by the resolver.
        identities: dict[int, tuple[str, str, str]] = {}
        owners: dict[int, tuple[int, ...]] = {}
        try:
            current = {int(name) for name in os.listdir("/proc") if name.isdigit()}
            for members in observed.sockets.values():
                for member in members:
                    owners[member.inode] = member.owners
                    for holder in member.holders:
                        pid = holder.pid
                        if os.readlink(f"/proc/{pid}/fd/{holder.fd}") != f"socket:[{member.inode}]":
                            return True
                        if pid not in identities:
                            container = _container_from_pid(pid)
                            identities[pid] = (_pid_comm(pid), _pid_systemd_unit(pid),
                                               container.container_id if container else "")
                        if identities[pid] != (holder.name, holder.unit, holder.container_id):
                            return True
        except OSError:
            return True

        new = current - self._seen
        self._seen = current
        for pid in new:
            try:
                with os.scandir(f"/proc/{pid}/fd") as entries:
                    for entry in entries:
                        try:
                            link = os.readlink(entry.path)
                        except OSError:
                            continue
                        if link.startswith("socket:["):
                            known = owners.get(int(link[8:-1]))
                            if known is not None and pid not in known:
                                return True
            except OSError:
                continue  # short-lived unrelated process
        return False
