"""Refreshed rows must still represent what the operator selected."""
from dataclasses import replace

import pytest

from auto_xdp.admin.handler_catalog import Module
from auto_xdp.tui.handlers import HandlerRow
from auto_xdp.tui.selection import reselect


pytestmark = pytest.mark.component
MODULE = Module("sample", "Sample", "/sample.c", "custom")
BOUND = HandlerRow("TCP", 443, 42, "sample", "loaded", module=MODULE)
REQUEST = dict(id=7, status="pending", subject="web", zone="public", protocol="tcp", ports=[443],
               resolve={"systemd_unit": "web.service"})
ENDPOINT = dict(subject="web", protocol="tcp", port=443, address="::", zone="public", bind_scope="any",
                action="deny", approval={"subject": "web", "resolve": {"systemd_unit": "web.service"}})


def test_port_keeps_protocol_and_number_across_metadata_changes():
    old = ("TCP", 443, "-", "-", "-")
    tcp = ("TCP", 443, "https", "web", "200/s")
    udp = ("UDP", 443, "https", "web", "-")
    assert reselect("ports", [old], [udp, tcp], 0) == 1
    assert reselect("ports", [old], [udp], 0) == -1


@pytest.mark.parametrize("page,row", [
    ("handlers", BOUND), ("ports", ("TCP", 443)), ("approvals", REQUEST), ("audit", ENDPOINT),
])
def test_no_fallback_to_a_neighbour_or_arbitrary_duplicate(page, row):
    assert reselect(page, [], [row], 0) == -1
    assert reselect(page, [row], [row], -1) == -1
    assert reselect(page, [row], [row], 1) == -1
    assert reselect(page, [row], [], 0) == -1
    assert reselect(page, [row], [row, row], 0) == -1
    assert reselect(page, [row, row], [row], 1) == -1


def test_handler_tracks_the_same_module_binding_across_program_replacement():
    other = [replace(BOUND, kind="TC_TCP"), replace(BOUND, key=8443),
             replace(BOUND, module=replace(MODULE, id="another"))]
    replacement = replace(BOUND, program_id=51, name="compiled")
    assert reselect("handlers", [BOUND], other + [replacement], 0) == 3
    assert reselect("handlers", [BOUND], other, 0) == -1
    catalog = replace(BOUND, kind="AVAILABLE", binding_kind="tcp", program_id=None)
    assert reselect("handlers", [catalog], other + [replacement], 0) == 3
    assert reselect("handlers", [replacement], [catalog], 0) == 0
    unset = replace(catalog, key=0)
    assert reselect("handlers", [unset], [other[0], BOUND], 0) == 1
    assert reselect("handlers", [unset], [other[1], BOUND], 0) == -1


@pytest.mark.parametrize("kind,key,binding,target", [
    ("syncookie", 0, "SYNCOOKIE", 0), ("minecraft", 1, "PROFILE", 1), ("icmp", 1, "ICMP", 58),
])
def test_builtin_appears_in_dispatch(kind, key, binding, target):
    mod = replace(MODULE, kind=kind, id=kind)
    available = replace(BOUND, kind="AVAILABLE", key=key, module=mod)
    loaded = replace(BOUND, kind=binding, key=target, module=mod)
    assert reselect("handlers", [available], [BOUND, loaded], 0) == 1


def test_approval_follows_only_the_unchanged_request():
    other = dict(REQUEST, id=9)
    assert reselect("approvals", [REQUEST], [other, dict(REQUEST)], 0) == 1
    for change in ({"status": "approved"}, {"ports": [80]}, {"resolve": {}}, {"applied_ports": [443]}):
        modified = dict(REQUEST, **change)
        assert reselect("approvals", [REQUEST], [modified], 0) == -1
        assert reselect("approvals", [REQUEST], [REQUEST, modified], 0) == -1


def test_audit_distinguishes_scope_owner_and_policy_changes():
    others = [dict(ENDPOINT, **change) for change in (
        {"address": "0.0.0.0"}, {"subject": "admin"}, {"zone": "internal"}, {"protocol": "udp"},
    )]
    assert reselect("audit", [ENDPOINT], others + [dict(ENDPOINT)], 0) == len(others)
    assert reselect("audit", [ENDPOINT], others, 0) == -1
    assert reselect("audit", [ENDPOINT], [dict(ENDPOINT, approval={"subject": "other"})], 0) == -1
    assert reselect("audit", [ENDPOINT], [dict(ENDPOINT, action="allow")], 0) == -1
