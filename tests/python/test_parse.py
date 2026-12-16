"""Tests for the production XDP counter dump parser."""

from unittest import mock

import pytest

from auto_xdp.admin import stats
from tests.python.support import REPO_ROOT


def _counter_enum() -> dict[str, int]:
    values: dict[str, int] = {}
    for line in (REPO_ROOT / "bpf/include/counters.h").read_text().splitlines():
        stripped = line.strip()
        if not stripped.startswith("CNT_") or "=" not in stripped:
            continue
        name, _, rest = stripped.partition("=")
        token = rest.split(",", 1)[0].split("//", 1)[0].strip()
        if token.isdigit():
            values[name.strip()] = int(token)
    return values


def test_counter_names_cover_current_drop_reasons():
    enum = _counter_enum()
    names = stats.COUNTER_NAMES
    assert names[enum["CNT_TCP_NEW_ALLOW"]] == "TCP_NEW_ALLOW"
    assert names[enum["CNT_BOGON_DROP"]] == "BOGON_DROP"
    assert names[enum["CNT_RESERVED_28"]] == "RESERVED_28"
    assert names[enum["CNT_RESERVED_32"]] == "RESERVED_32"
    assert names[enum["CNT_RESERVED_33"]] == "RESERVED_33"
    assert names[enum["CNT_ABUSEIPDB_DROP"]] == "ABUSEIPDB_DROP"
    assert len(names) == enum["CNT_MAX"]


def test_read_xdp_rows_uses_named_counters_and_byte_totals(tmp_path):
    pin = tmp_path / "xdp_fw"
    pin.mkdir()
    (pin / "pkt_counters").write_bytes(b"")
    enum = _counter_enum()

    dump = [
        {"key": ["0x01", "0x00", "0x00", "0x00"], "values": [{"cpu": 0, "value": 5}]},
        {"key": enum["CNT_RESERVED_28"], "values": [{"cpu": 0, "value": 10}]},
        {"key": enum["CNT_ABUSEIPDB_DROP"], "values": [{"cpu": 0, "value": 2}]},
    ]

    with mock.patch.object(stats.shutil, "which", return_value="/usr/sbin/bpftool"), \
         mock.patch.object(stats.subprocess, "check_output", return_value=b"[]"), \
         mock.patch.object(stats.json, "loads", return_value=dump), \
         mock.patch.object(stats, "_read_byte_counters", return_value=(100, 20, 17, 12)):
        rows = stats._read_xdp_rows(str(pin))

    by_name = {name: (packets, nbytes) for name, packets, nbytes in rows}
    assert by_name["TCP_PASS"] == (5, -1)
    assert by_name["RESERVED_28"] == (10, -1)
    assert by_name["ABUSEIPDB_DROP"] == (2, -1)
    assert by_name["XDP_TOTAL"] == (17, 100)
    assert by_name["XDP_DROP_TOTAL"] == (12, 20)
    assert by_name["EVENT_LOST"] == (-1, -1)  # absent producer counter is unknown


def test_missing_packet_totals_are_not_invented_from_overlapping_stages(tmp_path):
    pin = tmp_path / "xdp_fw"
    pin.mkdir()
    (pin / "pkt_counters").touch()
    with mock.patch.object(stats.shutil, "which", return_value="bpftool"), \
         mock.patch.object(stats.subprocess, "check_output", return_value=b'[{"key":2,"value":10},{"key":11,"value":10}]'), \
         mock.patch.object(stats, "_read_byte_counters", return_value=(-1, -1, -1, -1)):
        rows = {name: count for name, count, _ in stats._read_xdp_rows(str(pin))}
    assert rows["TCP_DROP"] == rows["SYN_RATE_DROP"] == 10
    assert rows["XDP_TOTAL"] == rows["XDP_DROP_TOTAL"] == -1


@pytest.mark.parametrize(
    ("os_release", "command"),
    [
        ({"ID": "rhel", "ID_LIKE": "centos fedora"}, "/usr/local/bin/axdp"),
        ({"ID": "rocky", "ID_LIKE": "rhel centos fedora"}, "/usr/local/bin/axdp"),
        ({"ID": "fedora"}, "/usr/local/bin/axdp"),
        ({"ID": "gentoo"}, "/usr/local/bin/axdp"),
        ({}, "/usr/local/bin/axdp"),
        (OSError("no os-release"), "/usr/local/bin/axdp"),
        ({"ID": "debian"}, "axdp"),
        ({"ID": "ubuntu", "ID_LIKE": "debian"}, "axdp"),
        ({"ID": "arch"}, "axdp"),
        ({"ID": "opensuse-leap", "ID_LIKE": "suse opensuse"}, "axdp"),
        ({"ID": "opensuse-tumbleweed"}, "axdp"),
        ({"ID": "sles", "ID_LIKE": "suse"}, "axdp"),
        ({"ID": "alpine"}, "axdp"),
    ],
)
def test_unprivileged_counter_read_hints_a_command_sudo_can_run(tmp_path, os_release, command):
    """RHEL-family sudoers leave /usr/local/bin out of secure_path: "sudo axdp" is not found there."""
    pin = tmp_path / "xdp_fw"
    pin.mkdir()
    (pin / "pkt_counters").touch()
    with mock.patch.object(stats.shutil, "which", return_value="bpftool"), \
         mock.patch.object(stats.subprocess, "check_output", side_effect=OSError("Operation not permitted")), \
         mock.patch.object(stats.platform, "freedesktop_os_release", side_effect=[os_release]), \
         mock.patch.object(stats.os, "geteuid", return_value=1000), \
         pytest.raises(RuntimeError) as failure:
        stats._read_xdp_rows(str(pin))
    assert str(failure.value).endswith(f"(reading pinned BPF maps needs root; try: sudo {command} stats)")


def test_ipv6_fragment_header_never_falls_through_to_transport_parsing():
    source = (REPO_ROOT / "bpf/include/parse.h").read_text()
    fragment_case = source.split("case IPPROTO_FRAGMENT", 1)[1].split("default:", 1)[0]

    assert "remaining < 8" in fragment_case
    assert "return IPPROTO_FRAGMENT;" in fragment_case
    assert "*trans_data +=" not in fragment_case
