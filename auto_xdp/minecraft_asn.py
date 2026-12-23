"""Source ASN selection for the Minecraft Java profile, independent of TUI GeoIP."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping


MODES = ("off", "blacklist", "whitelist")


def numbers(value: Any) -> tuple[int, ...]:
    """Accept bare decimal numbers in the editor, CLI, and TOML."""
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return ()
        if not re.fullmatch(r"[0-9]{1,10}(?:(?:\s*,\s*|\s+)[0-9]{1,10})*", text):
            raise ValueError("asns: enter ASN numbers separated by commas or spaces, without AS")
        value = [int(part) for part in re.split(r"[,\s]+", text)]
    elif type(value) is int:
        value = [value]
    if not isinstance(value, (list, tuple)) or any(
        type(n) is not int or not 1 <= n <= 4294967295 for n in value
    ):
        raise ValueError("asns: each ASN must be a positive 32-bit integer")
    return tuple(sorted(set(value)))


@dataclass(frozen=True)
class Policy:
    subject: str
    mode: str
    asns: tuple[int, ...]


def policy(values: Mapping[str, Any]) -> Policy | None:
    for name in values:
        if name.startswith("asn") and name not in {"asn_mode", "asns"}:
            raise ValueError(f"Unknown Minecraft setting {name!r}, use asn_mode and asns")
    mode = values.get("asn_mode", "off")
    if mode not in MODES:
        raise ValueError("asn_mode: choose off, blacklist or whitelist")
    selected = numbers(values.get("asns", ""))
    if mode == "off":
        return None
    if not selected:
        raise ValueError(f"asns: {mode} requires at least one ASN")
    subject = values.get("subject")
    if not isinstance(subject, str) or not subject.strip():
        raise ValueError("Minecraft ASN filtering requires a policy subject")
    return Policy(subject, mode, selected) if values.get("enabled", True) else None
