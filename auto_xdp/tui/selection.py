"""Keep the selected object across refreshes without guessing between rows."""
from __future__ import annotations

from typing import Any

from auto_xdp.tui.handlers import HandlerRow


def _handler_key(row: HandlerRow, unbound: bool) -> tuple:
    if row.module is None:
        return (None, row.kind, row.key, row.program_id, row.pin, row.source)
    kind = row.kind
    if kind == "AVAILABLE":
        kind = (row.binding_kind or row.module.kind).upper()
        if kind == "MINECRAFT":
            kind = "PROFILE"
    # ICMP combines two protocol slots. TC companions of other modules keep
    # their own kind, even if they share a target with the XDP program.
    return (row.module.id, kind, None if unbound or kind == "ICMP" else row.key)


def reselect(page: str, previous: list, current: list, cursor: int) -> int:
    """Return the unique new index, or -1 if the old selection is no longer safe."""
    if not 0 <= cursor < len(previous) or not current:
        return -1
    selected = previous[cursor]
    # A catalog entry with no target yet can follow its first unique binding.
    unbound = page == "handlers" and selected.kind == "AVAILABLE" and not selected.key

    def key(row: Any) -> Any:
        if page == "ports":
            return row[:2]
        if page == "handlers":
            return _handler_key(row, unbound)
        if page == "approvals":
            return row.get("id")
        if page == "audit":
            return (row.get("subject"), row.get("protocol"), row.get("port"),
                    row.get("zone"), row.get("address"), row.get("bind_scope"))
        return None

    target = key(selected)
    if target is None or any(i != cursor and key(row) == target for i, row in enumerate(previous)):
        return -1
    found = -1
    for i, row in enumerate(current):
        if key(row) == target:
            # Both workflows act on a particular decision. A change in status,
            # identity resolution, grant or approval reason needs fresh review.
            if found != -1 or (page in {"approvals", "audit"} and row != selected):
                return -1
            found = i
    return found
