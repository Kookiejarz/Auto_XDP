"""Shared contracts across discovery, policy, and backend application."""
import collections
from dataclasses import replace
import errno
import socket
import struct
import subprocess
import threading
from unittest import mock

import pytest

from auto_xdp import config as cfg, policy, syncer
from auto_xdp.backends import xdp as xdp_module
from auto_xdp.backends.nftables import NftablesBackend
from auto_xdp.backends.xdp import XdpBackend
from auto_xdp.admin import module_runtime
from auto_xdp.bpf import maps as bpf_maps
from auto_xdp.bpf.maps import BpfEndpointScopeMap, CacheVerifyMixin, XDP_CFG_FLAG_ICMP_REPLY
from auto_xdp.state import (
    AppliedState, BackendProjection, DesiredState, EndpointPolicy, ObservedState, RuntimeEndpoint, ReconcileStep,
    compute_reconcile_plan, project_endpoint_policies,
)
from test_bpf_port_policy_map import FakeKernelHashMap
from test_xdp_port_sync import (
    FakePortMap, FakeTrustedMap, FakeRuntimeConfigMap, FakeRateOuterMap, _make_failing_backend,
)


KEY = ("tcp", "198.51.100.10", 8080, "public")


@pytest.fixture(autouse=True)
def isolated_bpf_pins(tmp_path, monkeypatch):
    # Fake maps must not inspect the host's root-only BPF filesystem, and the
    # backend must not read the running service's state under /run/auto_xdp.
    monkeypatch.setattr(cfg, "BPF_PIN_DIR", str(tmp_path / "bpf"))
    monkeypatch.setenv("RUN_STATE_DIR", str(tmp_path / "run"))


def target(policies=None, **settings):
    snapshot = cfg.ConfigSnapshot({**cfg.snapshot_config().values, **settings})
    return DesiredState(config=snapshot,
                        endpoint_policies=policies if policies is not None else {KEY: EndpointPolicy(True, "grant")})


def test_snapshot_is_deeply_immutable_and_candidate_validation_is_pure():
    before = cfg.snapshot_config()
    raw = {"zones": {"public": {"interfaces": ["eth0"]}}}
    candidate = cfg.parse_toml_config(raw)
    raw["zones"]["public"]["interfaces"].append("eth1")
    assert candidate.ZONES["public"]["interfaces"] == ("eth0",)
    with pytest.raises(TypeError):
        candidate.ZONES["public"]["interfaces"] = ()
    with pytest.raises(ValueError):
        cfg.parse_toml_config({"policy": {"mode": "invalid"}})
    assert cfg.snapshot_config().values == before.values


def test_policy_and_backend_use_the_supplied_snapshot_after_reload():
    snapshot = cfg.parse_toml_config({
        "rate_limits": {"syn_by_proc": {"web": 123}},
        "zones": {"public": {"interfaces": []}},
        "subjects": {"web": {"resolver": {"comm": "web"},
                             "exposure": {"public": {"tcp": {"ports": [8080]}}}}},
    })
    endpoint = RuntimeEndpoint("tcp", KEY[1], KEY[2], "address", "public", "web", "delegated",
                               process_name="web", instance_id="socket:1")
    with mock.patch.object(cfg, "_SYN_RATE_BY_PROC", {"web": 999}), mock.patch.object(cfg, "ZONES", {}):
        desired = policy.resolve_desired_state(ObservedState(endpoints=[endpoint]), config=snapshot)
    assert desired.config is snapshot
    assert desired.endpoint_policies[KEY].syn_rate == 123
    assert desired.endpoint_policies[KEY].instance_id == "socket:1"


def test_one_round_passes_the_identical_snapshot_to_discovery_and_policy():
    observed = ObservedState()
    with mock.patch.object(syncer, "observe_system_state", return_value=observed) as discover, \
         mock.patch.object(syncer, "resolve_desired_state", return_value=DesiredState()) as resolve:
        report = syncer.sync_once(None, False, mode="observe")
    assert discover.call_args.kwargs["config"] is report["config"]
    assert resolve.call_args.kwargs["config"] is report["config"]
    assert report["apply_result"] is None


def test_projection_preserves_address_zone_and_rejects_unrepresentable_limits():
    other = ("tcp", "198.51.100.11", 8080, "trusted")
    desired = target({KEY: EndpointPolicy(True, "grant", syn_rate=5),
                      other: EndpointPolicy(True, "grant", syn_rate=10)},
                     ZONES={"public": {"interfaces": []}, "trusted": {"interfaces": ["wg0"]}})
    effective, blocked = project_endpoint_policies(desired)
    assert set(blocked) == {KEY, other}
    assert not effective.tcp_ports and not effective.zone_tcp_ports
    assert desired.endpoint_policies[KEY].allow  # target intent remains intact
    compatible = replace(desired, endpoint_policies={key: replace(value, syn_rate=5)
                                                    for key, value in desired.endpoint_policies.items()})
    effective, blocked = project_endpoint_policies(compatible)
    assert not blocked and set(effective.endpoint_policies) == {KEY, other}
    assert effective.zone_tcp_ports == {"public": {8080}, "trusted": {8080}}


def test_listener_restart_requires_close_prepare_open_and_absence_is_unknown():
    old = EndpointPolicy(True, "grant", instance_id="1", profile="minecraft")
    desired = target({KEY: replace(old, instance_id="2")})
    plan = compute_reconcile_plan(desired, AppliedState(endpoint_policies={KEY: old}))
    assert plan.target is desired
    assert [step.operation for step in plan.steps] == ["revoke", "prepare", "admit", "cleanup"]
    assert KEY in plan.steps[0].endpoints and KEY in plan.steps[2].endpoints
    assert plan.steps[2].depends_on == ("prepare",)
    assert AppliedState().evidence.get("endpoint_policies", "unknown") == "unknown"


def test_xdp_scope_abi_and_private_tombstone_do_not_widen_ipv4_address():
    backend = XdpBackend.__new__(XdpBackend)
    desired = target(ZONES={"public": {"interfaces": []}, "trusted": {"interfaces": ["wg0"]}})
    with mock.patch.object(socket, "if_nametoindex", return_value=7):
        values, blocked, deferred = backend._scope_values(desired)
    assert not blocked
    assert not deferred
    assert values[struct.pack("=IHBB16s", 0, 8080, 6, 2, socket.inet_aton(KEY[1]) + bytes(12))] == 1
    assert values[struct.pack("=IHBB16s", 7, 8080, 6, 2, bytes(16))] == 0
    assert all(len(raw) == 24 and raw[7] == 2 for raw in values)
    private = target({("udp", "::", 53, "trusted"): EndpointPolicy(True, "grant")}, ZONES={})
    values, blocked, deferred = backend._scope_values(private)
    assert not values and blocked
    assert not deferred


class ScopeMap:
    path = "endpoint_scopes"

    def __init__(self):
        self.cache = {}
        self.writes = []
        self.fail_admit = False
        self.fail_revoke = False
        self.unreadable = False

    def active(self):
        return dict(self.cache)

    def set(self, key, value, dry_run=False):
        self.writes.append((key, value))
        if self.fail_revoke and not value:
            self.last_error = "injected revoke failure"
            return False
        if self.fail_admit and value:
            self.last_error = "injected ENOSPC"
            return False
        if not dry_run:
            self.cache[key] = value
        return True

    def delete(self, key, dry_run=False):
        if not dry_run:
            self.cache.pop(key, None)
        return True

    def verify(self):
        if self.unreadable:
            raise OSError(errno.EPERM, "injected read failure")
        return 0


def xdp_backend():
    backend = _make_failing_backend()
    for name in ("sctp_map", "syn_rate_map", "syn_agg_rate_map", "udp_rate_map", "udp_agg_rate_map",
                 "acl_maps", "global_rl_map", "sit4_map", "syn4_outer", "syn6_outer", "udprt4_outer", "udprt6_outer"):
        setattr(backend, name, None)
    backend.tcp_map, backend.udp_map, backend.trusted_map = FakePortMap(), FakePortMap(), FakeTrustedMap()
    for resource in (backend.tcp_map, backend.udp_map, backend.trusted_map):
        resource.verify = lambda: 0
    backend.runtime_config_map = FakeRuntimeConfigMap()
    backend.endpoint_map = ScopeMap()
    backend._save_policy_generations = lambda: None
    return backend


class ZoneMap:
    path = "zone_ports"

    def __init__(self):
        self.values = {}

    def entries(self):
        return set(self.values)

    def active_entries(self):
        return {key for key, value in self.values.items() if value[0]}

    def value(self, ifindex, port):
        return self.values.get((ifindex, port))

    def set(self, ifindex, port, value, dry_run=False):
        if not dry_run:
            self.values[(ifindex, port)] = value if isinstance(value, tuple) else (value,)
        return True

    def delete(self, ifindex, port, dry_run=False):
        if not dry_run:
            self.values.pop((ifindex, port), None)
        return True

    def verify(self):
        return 0


@pytest.mark.parametrize("endpoint_policy", [False, True])
def test_removed_grants_close_before_module_maintenance(monkeypatch, endpoint_policy):
    backend = xdp_backend()
    backend.sctp_map = FakePortMap({9899})
    backend.sctp_map.verify = lambda: 0
    backend.tcp_map.set(8080, 1)
    backend.udp_map.set(5353, 1)
    backend.trusted_map.set("192.0.2.1/32", 1)
    backend.tcp_zone_map, backend.udp_zone_map = ZoneMap(), ZoneMap()
    backend.tcp_zone_map.set(7, 8080, (1, 0, 0, 0))
    backend.udp_zone_map.set(7, 5353, 1)
    desired = target({KEY: EndpointPolicy(False, "revoked")}, ICMP_REPLY_ENABLED=False)
    if not endpoint_policy:
        desired = BackendProjection(config=desired.config)
    visited = []
    def maintenance(*args):
        assert not backend.tcp_map.active_ports()
        assert not backend.udp_map.active_ports()
        assert not backend.sctp_map.active_ports()
        assert not backend.trusted_map.active_keys()
        assert not backend.tcp_zone_map.active_entries()
        assert not backend.udp_zone_map.active_entries()
        visited.append(True)
        raise RuntimeError("maintenance is busy")
    monkeypatch.setattr(backend, "_ensure_profile_handlers", maintenance)
    result = backend.reconcile(desired, False)
    assert visited and not result.successful
    assert any("maintenance is busy" in failure.reason for failure in result.failures)
    assert not backend.tcp_map.active_ports() and not backend.udp_map.active_ports()


def test_acl_shrink_revokes_before_maintenance_without_admitting_added_ports(monkeypatch):
    backend = xdp_backend()
    key = ("tcp", "192.0.2.0/24")
    entries = {key: frozenset({80, 443})}
    backend.acl_maps = mock.Mock()
    backend.acl_maps.active_entries.side_effect = lambda: dict(entries)
    backend.acl_maps.verify.return_value = 0
    def write(proto, cidr, ports, dry_run=False):
        if not dry_run:
            entries[(proto, cidr)] = frozenset(ports)
        return True
    backend.acl_maps.set.side_effect = write
    desired = BackendProjection(config=target(ICMP_REPLY_ENABLED=False).config,
                                acl_rules={key: frozenset({443, 8443})})
    def maintenance(*args):
        assert entries == {key: frozenset({443})}
        raise RuntimeError("maintenance is busy")
    monkeypatch.setattr(backend, "_ensure_profile_handlers", maintenance)
    result = backend.reconcile(desired, False)
    assert not result.successful and entries == {key: frozenset({443})}


@pytest.mark.parametrize("proto,parent,child", [
    ("tcp", "192.0.2.0/24", "192.0.2.64/26"),
    ("udp", "2001:db8::/48", "2001:db8:0:1::/64"),
])
@pytest.mark.parametrize("remove_child", [False, True])
def test_acl_prefix_changes_hold_revocations_across_a_failed_prepare(
        monkeypatch, proto, parent, child, remove_child):
    backend = xdp_backend()
    wide = (proto, parent)
    narrow = (proto, child)
    broad_ports = frozenset({80, 443})
    child_ports = frozenset({443, 8443})
    entries = {wide: broad_ports}
    wanted = dict(entries)
    if remove_child:
        entries[narrow] = child_ports
    else:
        wanted[narrow] = child_ports

    acl = backend.acl_maps = mock.Mock()
    acl.verify.return_value = 0
    acl.active_entries.side_effect = lambda: dict(entries)

    def write(proto, cidr, ports, dry_run=False):
        entries[(proto, cidr)] = frozenset(ports)
        return True

    def delete(proto, cidr, dry_run=False):
        del entries[(proto, cidr)]
        return True

    acl.set.side_effect = write
    acl.delete.side_effect = delete
    desired = BackendProjection(config=target(ICMP_REPLY_ENABLED=False).config, acl_rules=wanted)
    with monkeypatch.context() as patch:
        patch.setattr(backend, "_ensure_profile_handlers", mock.Mock(side_effect=RuntimeError("busy")))
        assert not backend.reconcile(desired, False).successful
    assert entries == {wide: broad_ports, narrow: frozenset({443})}
    assert backend.reconcile(desired, False).successful
    assert entries == wanted


@pytest.mark.parametrize("maintenance", [False, True])
def test_direct_plan_revokes_before_icmp_load_failure(monkeypatch, maintenance):
    backend = xdp_backend()
    backend.module_maintenance = maintenance
    backend.tcp_map.set(8080, 1)
    desired = BackendProjection(config=target(ICMP_REPLY_ENABLED=True).config)
    def failed_load(*args, **kwargs):
        assert not backend.tcp_map.active_ports()
        raise RuntimeError("ICMP loader busy")
    monkeypatch.setattr(module_runtime, "prepare_icmp", failed_load)
    plan = backend.build_reconcile_plan(desired, backend.get_applied_state())
    if maintenance:
        # Manual apply/start reports the failure to its operator.
        with pytest.raises(RuntimeError, match="ICMP loader busy"):
            backend.apply_reconcile_plan(plan, False, desired)
    else:
        # The daemon keeps applying policy; only the reply gate stays unpublished.
        backend.apply_reconcile_plan(plan, False, desired)
        assert not backend.last_apply_failures
    assert not backend.tcp_map.active_ports()
    assert not backend.runtime_config_map.get_cfg_flags() & XDP_CFG_FLAG_ICMP_REPLY


SSH = ("tcp", "0.0.0.0", 22, "public")
WEB = ("tcp", "0.0.0.0", 8443, "public")
GRANT = EndpointPolicy(True, "grant")


def scope_keys(backend, key):
    values, _, _ = backend._scope_values(target({key: GRANT}))
    return set(values)


def confirmed_ssh_backend():
    backend = xdp_backend()
    result = backend.reconcile(target({SSH: GRANT}, ICMP_REPLY_ENABLED=False), False)
    assert result.successful and result.applied.endpoint_admission[SSH] == "admitted"
    backend.endpoint_map.writes.clear()
    return backend


def assert_ssh_served(backend, result):
    ssh = scope_keys(backend, SSH)
    assert all(backend.endpoint_map.cache[raw] == 1 for raw in ssh)
    assert not [write for write in backend.endpoint_map.writes if write[0] in ssh]
    assert 22 in backend.tcp_map.active_ports()
    assert SSH not in result.blocked_endpoints
    assert result.applied.endpoint_admission[SSH] == "admitted"


def test_unrelated_endpoint_changes_do_not_close_a_confirmed_port():
    backend = confirmed_ssh_backend()
    for policies in ({SSH: GRANT, WEB: GRANT},                                    # added
                     {SSH: GRANT, WEB: replace(GRANT, instance_id="restarted")},  # replaced
                     {SSH: GRANT}):                                               # removed
        result = backend.reconcile(target(policies, ICMP_REPLY_ENABLED=False), False)
        assert result.successful
        assert_ssh_served(backend, result)
    # The changed port itself is still closed before it is prepared and reopened.
    web = scope_keys(backend, WEB)
    assert [value for raw, value in backend.endpoint_map.writes if raw in web][:3] == [1, 0, 1]


@pytest.mark.parametrize("stage", ["prepare", "admit", "cleanup"])
def test_apply_failure_closes_only_the_ports_it_touched(monkeypatch, stage):
    backend = confirmed_ssh_backend()
    desired = target({SSH: GRANT, WEB: GRANT}, ICMP_REPLY_ENABLED=False)
    with monkeypatch.context() as patch:
        if stage == "prepare":
            patch.setattr(backend, "_ensure_profile_handlers", mock.Mock(side_effect=RuntimeError("busy")))
        elif stage == "admit":
            patch.setattr(backend.endpoint_map, "fail_admit", True)
        else:
            patch.setattr(backend, "_remove_stale_profile_handlers", mock.Mock(side_effect=RuntimeError("busy")))
        for _ in range(2):  # a persistent cause never erodes the confirmed port
            result = backend.reconcile(desired, False)
            assert result.failures and not result.successful
            assert_ssh_served(backend, result)
            assert WEB in result.blocked_endpoints
            assert result.applied.endpoint_admission[WEB] == "closed"
            assert not any(backend.endpoint_map.cache.get(raw) for raw in scope_keys(backend, WEB))
    result = backend.reconcile(desired, False)
    assert result.successful and result.applied.endpoint_admission[WEB] == "admitted"
    assert_ssh_served(backend, result)


def test_apply_failure_does_not_retain_a_port_the_round_itself_blocked(monkeypatch):
    game = ("tcp", "0.0.0.0", 25565, "public")
    profiled = {SSH: GRANT, game: replace(GRANT, profile="minecraft")}
    backend = xdp_backend()
    # The handler object is unchanged throughout, so its generation is stable
    # and the port-level entry keeps its value: only the block closes the port.
    monkeypatch.setattr(backend, "_ensure_profile_handlers", lambda *args: (set(), 0))
    assert backend.reconcile(target(profiled, ICMP_REPLY_ENABLED=False), False).successful
    backend.endpoint_map.writes.clear()
    # The unchanged port's profile handler can no longer be installed.
    monkeypatch.setattr(backend, "_ensure_profile_handlers", lambda *args: ({("public", 25565)}, 0))
    result = backend.reconcile(target(profiled, ICMP_REPLY_ENABLED=False), False)
    assert backend.tcp_map.value(25565)[0] and (6, 25565) not in backend._unsettled_groups(
        project_endpoint_policies(target(profiled, ICMP_REPLY_ENABLED=False))[0])
    assert result.blocked_endpoints[game] == "protection profile installation failed"
    assert not any(backend.endpoint_map.cache.get(raw) for raw in scope_keys(backend, game))
    assert result.applied.endpoint_admission[game] == "closed"
    assert_ssh_served(backend, result)


def test_apply_failure_does_not_retain_a_port_whose_protection_is_unsettled(monkeypatch):
    backend = confirmed_ssh_backend()
    backend.tcp_map.set(22, (0, 0, 0, 0))  # drift: the port-level admission is gone
    monkeypatch.setattr(backend, "_ensure_profile_handlers", mock.Mock(side_effect=RuntimeError("busy")))
    result = backend.reconcile(target({SSH: GRANT, WEB: GRANT}, ICMP_REPLY_ENABLED=False), False)
    assert SSH in result.blocked_endpoints
    assert not any(backend.endpoint_map.cache.values())


def protected_backend(**policy):
    """A confirmed SSH port whose limits live in real-shaped rate tables."""
    from test_xdp_port_sync import FakeGlobalRlMap, FakeRateOuterMap, FakeSynRateMap
    backend = xdp_backend()
    for name in ("syn_rate_map", "syn_agg_rate_map", "udp_rate_map", "udp_agg_rate_map"):
        setattr(backend, name, FakeSynRateMap())
    for name in ("syn4_outer", "syn6_outer", "udprt4_outer", "udprt6_outer"):
        setattr(backend, name, FakeRateOuterMap())
    backend.global_rl_map = FakeGlobalRlMap()
    for resource in (backend.syn_rate_map, backend.syn_agg_rate_map, backend.udp_rate_map,
                     backend.udp_agg_rate_map, backend.syn4_outer, backend.syn6_outer,
                     backend.udprt4_outer, backend.udprt6_outer):
        resource.verify = lambda: 0
    limited = replace(GRANT, syn_rate=2, syn_aggregate_rate=50, rate_map_entries=4096, **policy)
    desired = {SSH: limited}
    result = backend.reconcile(target(desired, ICMP_REPLY_ENABLED=False), False)
    assert result.successful, (result.failures, result.blocked_endpoints, result.unconfirmed)
    backend.endpoint_map.writes.clear()
    return backend, desired


@pytest.mark.parametrize("drift", [None, "stray_allow", "syn_rate", "aggregate", "outer", "scope"])
def test_apply_failure_retains_a_port_only_while_its_own_protection_matches(monkeypatch, drift):
    backend, desired = protected_backend()
    ssh = sorted(scope_keys(backend, SSH))
    if drift == "syn_rate":
        del backend.syn_rate_map._active[22]
    elif drift == "aggregate":
        backend.syn_agg_rate_map._active[22] = 9999
    elif drift == "outer":
        del backend.syn4_outer._active[22]
    elif drift == "scope":
        backend.endpoint_map.cache[ssh[0]] = 0
    stray = struct.pack("=IHBB16s", 9, 22, 6, 2, bytes(16))
    if drift == "stray_allow":  # an allow on the same port that the target does not contain
        backend.endpoint_map.cache[stray] = 1
    monkeypatch.setattr(backend, "_ensure_profile_handlers", mock.Mock(side_effect=RuntimeError("busy")))
    result = backend.reconcile(target({**desired, WEB: GRANT}, ICMP_REPLY_ENABLED=False), False)
    assert result.failures
    if drift in (None, "stray_allow"):
        # The port's own keys and limits are intact; a foreign allow is revoked, not kept.
        assert_ssh_served(backend, result)
        assert backend.syn_rate_map.active()[22] == 2 and backend.syn4_outer.active()[22] == 4096
        assert not backend.endpoint_map.cache.get(stray)
    else:
        assert SSH in result.blocked_endpoints
        assert not any(backend.endpoint_map.cache.values())


@pytest.mark.parametrize("failing", ["udp_global_rate", "runtime_flags"])
def test_apply_failure_retains_nothing_a_missing_global_protection_covers(monkeypatch, failing):
    dns = ("udp", "0.0.0.0", 53, "public")
    backend, desired = protected_backend()
    desired = {**desired, dns: GRANT}
    assert backend.reconcile(target(desired, ICMP_REPLY_ENABLED=False), False).successful
    tightened = target(desired, ICMP_REPLY_ENABLED=False)
    if failing == "udp_global_rate":
        tightened = replace(tightened, udp_global_byte_rate=1_000_000)
        monkeypatch.setattr(backend.global_rl_map, "set", lambda *args, **kwargs: False)
    else:
        tightened = replace(tightened, bogon_filter_enabled=not tightened.bogon_filter_enabled)
        monkeypatch.setattr(backend.runtime_config_map, "set", lambda *args, **kwargs: False)
    result = backend.reconcile(tightened, False)
    assert result.failures and dns in result.blocked_endpoints
    assert not any(backend.endpoint_map.cache.get(raw) for raw in scope_keys(backend, dns))
    # TCP does not depend on the UDP cap; the runtime flags cover every port.
    ssh_open = all(backend.endpoint_map.cache.get(raw) for raw in scope_keys(backend, SSH))
    assert ssh_open is (failing == "udp_global_rate")
    assert (SSH in result.blocked_endpoints) is (failing == "runtime_flags")


def test_apply_failure_does_not_retain_a_zone_port_without_its_zone_entry(monkeypatch):
    vpn = ("tcp", "0.0.0.0", 443, "trusted")
    zones = {"public": {"interfaces": []}, "trusted": {"interfaces": ["wg0"]}}
    monkeypatch.setattr(socket, "if_nametoindex", lambda name: 7)
    monkeypatch.setattr(socket, "if_nameindex", lambda: [(1, "lo"), (7, "wg0")])
    backend = xdp_backend()
    backend.tcp_zone_map, backend.udp_zone_map = ZoneMap(), ZoneMap()
    policies = {SSH: GRANT, vpn: GRANT}
    result = backend.reconcile(target(policies, ICMP_REPLY_ENABLED=False, ZONES=zones), False)
    assert result.successful and result.applied.endpoint_admission[vpn] == "admitted"
    monkeypatch.setattr(backend, "_ensure_profile_handlers", mock.Mock(side_effect=RuntimeError("busy")))
    desired = target({**policies, WEB: GRANT}, ICMP_REPLY_ENABLED=False, ZONES=zones)
    result = backend.reconcile(desired, False)  # intact: the zone port is kept
    assert vpn not in result.blocked_endpoints and result.applied.endpoint_admission[vpn] == "admitted"
    del backend.tcp_zone_map.values[(7, 443)]   # drift: its zone admission is gone
    result = backend.reconcile(desired, False)
    assert vpn in result.blocked_endpoints and SSH not in result.blocked_endpoints
    assert not any(backend.endpoint_map.cache.get(raw)
                   for raw in backend._scope_values(target({vpn: GRANT}, ZONES=zones))[0])


def test_port_removed_from_a_shared_port_group_closes_the_group_first():
    other = ("tcp", "198.51.100.10", 22, "public")
    backend = xdp_backend()
    assert backend.reconcile(target({SSH: GRANT, other: GRANT}, ICMP_REPLY_ENABLED=False), False).successful
    backend.endpoint_map.writes.clear()
    assert backend.reconcile(target({SSH: GRANT}, ICMP_REPLY_ENABLED=False), False).successful
    ssh = scope_keys(backend, SSH)
    # The surviving endpoint shares the port's protection entries: close, then reopen.
    assert [value for raw, value in backend.endpoint_map.writes if raw in ssh][:1] == [0]
    assert all(backend.endpoint_map.cache[raw] == 1 for raw in ssh)


def test_a_gate_published_elsewhere_is_never_withdrawn_by_a_held_daemon(monkeypatch):
    from auto_xdp.backends import xdp
    backend = confirmed_ssh_backend()
    clock = [1000.0]
    monkeypatch.setattr(xdp.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(module_runtime, "prepare_icmp", mock.Mock(side_effect=RuntimeError("not built")))
    enabled = target({SSH: GRANT}, ICMP_REPLY_ENABLED=True)
    assert backend.reconcile(enabled, False).successful and backend._icmp_gate_held
    # `axdp handler apply icmp` built the module and published the gate itself.
    backend.runtime_config_map._cfg_flags |= XDP_CFG_FLAG_ICMP_REPLY
    monkeypatch.setattr(module_runtime, "prepare_icmp", lambda root, *, enabled: None)
    clock[0] += 30.0  # still inside the hold's retry pause
    assert backend.reconcile(enabled, False).successful
    assert backend.runtime_config_map.get_cfg_flags() & XDP_CFG_FLAG_ICMP_REPLY
    assert backend._icmp_gate_held is None


def test_operator_reload_retries_a_held_icmp_module_at_once(monkeypatch):
    backend = confirmed_ssh_backend()
    load = mock.Mock(side_effect=RuntimeError("not built"))
    monkeypatch.setattr(module_runtime, "prepare_icmp", load)
    enabled = target({SSH: GRANT}, ICMP_REPLY_ENABLED=True)
    for _ in range(2):
        assert backend.reconcile(enabled, False).successful
    assert load.call_count == 1
    backend.config_reloaded()
    load.side_effect = None
    assert backend.reconcile(enabled, False).successful and load.call_count == 2
    assert backend.runtime_config_map.get_cfg_flags() & XDP_CFG_FLAG_ICMP_REPLY


def test_failed_revocation_still_closes_every_port():
    backend = confirmed_ssh_backend()
    backend.trusted_map.set("192.0.2.1/32", 1)
    backend.trusted_map.delete = lambda *args, **kwargs: False
    result = backend.reconcile(target({SSH: GRANT}, ICMP_REPLY_ENABLED=False), False)
    assert any(failure.operation.stage == "revoke" for failure in result.failures)
    assert SSH in result.blocked_endpoints
    assert not any(backend.endpoint_map.cache.values())


def test_a_backend_without_a_confirmed_round_retains_nothing(monkeypatch):
    backend = xdp_backend()
    backend.endpoint_map.cache = dict.fromkeys(scope_keys(backend, SSH), 1)
    backend.tcp_map.set(22, (1, 0, 0, 0))
    monkeypatch.setattr(backend, "_ensure_profile_handlers", mock.Mock(side_effect=RuntimeError("busy")))
    result = backend.reconcile(target({SSH: GRANT}, ICMP_REPLY_ENABLED=False), False)
    assert SSH in result.blocked_endpoints and not any(backend.endpoint_map.cache.values())


@pytest.mark.parametrize("error", ["build", "busy", "load"])
def test_config_reload_enabling_icmp_without_its_module_keeps_policy_in_sync(monkeypatch, caplog, error):
    from auto_xdp.admin import handlers, kernel_modules
    backend = confirmed_ssh_backend()
    attempts = []
    def unavailable(root, *, enabled):
        attempts.append(enabled)
        assert not kernel_modules._BUILDS_ALLOWED.get()  # the daemon still never builds
        if error == "build":
            kernel_modules._require_build("axdp_icmp", "is not installed for kernel 7.0")
        raise handlers.HandlerBusy("another loader holds the handler lock") if error == "busy" \
            else RuntimeError("verifier rejected icmp_handler.o")
    monkeypatch.setattr(module_runtime, "prepare_icmp", unavailable)
    enabled = {"ICMP_REPLY_ENABLED": True}
    with caplog.at_level("ERROR", logger="auto_xdp.backends.xdp"):
        for policies in ({SSH: GRANT}, {SSH: GRANT, WEB: GRANT}, {SSH: GRANT, WEB: GRANT}):
            result = backend.reconcile(target(policies, **enabled), False)
            # ICMP alone stays off; nothing else fails, blocks or goes unconfirmed.
            assert result.successful, (result.failures, result.blocked_endpoints, result.unconfirmed)
            assert_ssh_served(backend, result)
            assert not backend.runtime_config_map.get_cfg_flags() & XDP_CFG_FLAG_ICMP_REPLY
    assert result.applied.endpoint_admission[WEB] == "admitted"
    # A busy loader is over in moments and is tried again next round; a missing
    # build or a rejected object waits for its own retry schedule.
    assert attempts == ([True] * 3 if error == "busy" else [True])
    assert [record.getMessage() for record in caplog.records].count(caplog.records[0].getMessage()) == 1
    assert "ICMP reply validation stays off" in caplog.text and "axdp handler apply icmp" in caplog.text

    # Turning it off clears the hold; turning it on with a loadable handler publishes the gate.
    attempts.clear()
    monkeypatch.setattr(module_runtime, "prepare_icmp", lambda root, *, enabled: attempts.append(enabled))
    assert backend.reconcile(target({SSH: GRANT, WEB: GRANT}, ICMP_REPLY_ENABLED=False), False).successful
    result = backend.reconcile(target({SSH: GRANT, WEB: GRANT}, **enabled), False)
    assert result.successful and attempts == [True]
    assert backend.runtime_config_map.get_cfg_flags() & XDP_CFG_FLAG_ICMP_REPLY


@pytest.mark.parametrize("protocol", ["tcp", "udp"])
@pytest.mark.parametrize("address", ["0.0.0.0", "::"])
def test_xdp_grants_wait_for_zone_interfaces_and_follow_their_lifecycle(monkeypatch, protocol, address):
    interfaces = {}

    def index(name):
        if name not in interfaces:
            raise OSError("no interface with this name")
        return interfaces[name]

    monkeypatch.setattr(socket, "if_nametoindex", index)
    monkeypatch.setattr(socket, "if_nameindex", lambda: [(1, "lo"), (8, "eth0")] +
                        [(value, name) for name, value in interfaces.items()])
    private = (protocol, address, 443, "trusted")
    desired = target({KEY: EndpointPolicy(True, "public grant"),
                      private: EndpointPolicy(True, "VPN grant")},
                     ZONES={"public": {"interfaces": []},
                            "trusted": {"interfaces": ["tailscale0", "wg0"]}})
    backend = xdp_backend()
    backend.tcp_zone_map, backend.udp_zone_map = ZoneMap(), ZoneMap()
    for current in ({}, {"wg0": 7}, {"wg0": 7, "tailscale0": 9}, {}):
        interfaces.clear()
        interfaces.update(current)
        result = backend.reconcile(desired, False)
        assert result.successful, (result.blocked_endpoints, result.unconfirmed)
        assert result.applied.endpoint_admission[KEY] == "admitted"
        allowed_indexes = {
            struct.unpack("=IHBB16s", raw)[0]
            for raw, allow in backend.endpoint_map.active().items()
            if allow and struct.unpack("=IHBB16s", raw)[1] == 443
        }
        assert allowed_indexes == set(current.values())  # Never becomes a wildcard grant.
        assert desired.endpoint_policies[private].allow  # Preserve future intent.
        if current:
            assert not result.deferred_endpoints
            assert result.applied.endpoint_admission[private] == "admitted"
        else:
            assert set(result.deferred_endpoints) == {private}
            assert private in result.closed_endpoints
            assert result.applied.endpoint_admission[private] == "closed"
            assert not result.applied.endpoint_policies[private].allow


@pytest.mark.parametrize("failure", ["enumeration", "present_lookup", "map_read", "map_write", "gate", "dry_run"])
def test_deferred_grants_never_hide_real_apply_or_readback_failures(monkeypatch, failure):
    private = ("tcp", "0.0.0.0", 443, "trusted")
    desired = target({KEY: EndpointPolicy(True, "public grant"),
                      private: EndpointPolicy(True, "VPN grant")},
                     ZONES={"public": {"interfaces": []}, "trusted": {"interfaces": ["wg0"]}})
    backend = xdp_backend()
    monkeypatch.setattr(socket, "if_nametoindex", mock.Mock(side_effect=OSError("lookup failed")))
    monkeypatch.setattr(socket, "if_nameindex", mock.Mock(
        side_effect=OSError(errno.EPERM, "enumeration denied") if failure == "enumeration" else None,
        return_value=[(7, "wg0")] if failure == "present_lookup" else [(1, "lo")]))
    if failure == "map_read":
        backend.endpoint_map.unreadable = True
    elif failure == "map_write":
        backend.endpoint_map.fail_admit = True
    elif failure == "gate":
        backend.runtime_config_map.get_cfg_flags = lambda: 0
    result = backend.reconcile(desired, failure == "dry_run")
    assert not result.successful
    if failure in {"enumeration", "present_lookup"}:
        assert private in result.blocked_endpoints and not result.deferred_endpoints
    else:
        assert private in result.deferred_endpoints
        assert result.failures or result.unconfirmed or result.dry_run


def test_deferred_grant_is_not_confirmed_if_interface_appears_during_readback(monkeypatch):
    private = ("tcp", "0.0.0.0", 443, "trusted")
    desired = target({KEY: EndpointPolicy(True, "public grant"),
                      private: EndpointPolicy(True, "VPN grant")},
                     ZONES={"public": {"interfaces": []}, "trusted": {"interfaces": ["wg0"]}})
    backend = xdp_backend()
    reads = 0

    def index(name):
        if reads < 2:
            raise OSError("no interface with this name")
        return 7

    def readback():
        nonlocal reads
        reads += 1
        return 0

    monkeypatch.setattr(socket, "if_nametoindex", index)
    monkeypatch.setattr(socket, "if_nameindex", lambda: [(1, "lo")] + ([(7, "wg0")] if reads >= 2 else []))
    backend.endpoint_map.verify = readback
    result = backend.reconcile(desired, False)
    assert not result.successful
    assert private in result.deferred_endpoints and private not in result.closed_endpoints
    assert result.applied.endpoint_admission[private] == "unknown"


class Interfaces:
    """The kernel's interface table, counting how often the backend consults it."""

    def __init__(self, monkeypatch, **present):
        self.present = dict(present)    # primary name -> index
        self.altnames = {}              # resolvable like a name, but never listed
        self.unreadable = set()         # present, yet the lookup itself fails
        self.listing_error = None
        self.lookups = collections.Counter()
        self.listings = 0
        monkeypatch.setattr(socket, "if_nametoindex", self.index)
        monkeypatch.setattr(socket, "if_nameindex", self.listing)

    def index(self, name):
        self.lookups[name] += 1
        if name in self.unreadable:
            raise OSError(errno.EMFILE, "lookup failed")
        index = self.present.get(name, self.altnames.get(name))
        if index is None:
            raise OSError("no interface with this name")
        return index

    def listing(self):
        self.listings += 1
        if self.listing_error is not None:
            raise self.listing_error
        return [(1, "lo"), *((index, name) for name, index in self.present.items())]


VPN = ("tcp", "0.0.0.0", 443, "trusted")
VPN_ZONES = {"public": {"interfaces": []}, "trusted": {"interfaces": ["tailscale0", "wg0"]}}


def zoned_backend():
    backend = xdp_backend()
    backend.tcp_zone_map, backend.udp_zone_map = ZoneMap(), ZoneMap()
    return backend


@pytest.mark.parametrize("proto", ["tcp", "udp"])
@pytest.mark.parametrize("address", ["0.0.0.0", "::"])
@pytest.mark.parametrize("public_allowed, private_allowed", [
    (True, True), (True, False), (False, True), (False, False),
])
def test_zone_confirmation_uses_final_shared_scope_keys(
        monkeypatch, proto, address, public_allowed, private_allowed):
    Interfaces(monkeypatch, wg0=7)
    backend = zoned_backend()
    public = (proto, address, 8080, "public")
    private = (proto, address, 8080, "trusted")
    policies = {public: replace(GRANT, allow=public_allowed), private: replace(GRANT, allow=private_allowed)}
    desired = target(policies, ZONES={"public": {"interfaces": []}, "trusted": {"interfaces": ["wg0"]}})
    for _ in range(2):
        result = backend.reconcile(desired, False)
        assert result.successful, result.unconfirmed
        assert result.applied.endpoint_admission == {
            key: "admitted" if policy.allow else "closed" for key, policy in policies.items()}
        assert {struct.unpack_from("=I", raw)[0]: value for raw, value in backend.endpoint_map.active().items()} == {
            0: int(public_allowed), 7: int(private_allowed)}
    assert all(op.resource != backend.endpoint_map.path for op in result.succeeded)


def test_confirmation_still_checks_private_shadow_and_requires_explicit_allow(monkeypatch):
    Interfaces(monkeypatch, wg0=7)
    backend = zoned_backend()
    public = ("tcp", "0.0.0.0", 8080, "public")
    private = ("tcp", "0.0.0.0", 8080, "trusted")
    desired = target({public: GRANT, private: GRANT},
                     ZONES={"public": {"interfaces": []}, "trusted": {"interfaces": ["wg0"]}})
    assert backend.reconcile(desired, False).successful
    shadow = struct.pack("=IHBB16s", 7, 8080, 6, 2, bytes(16))
    reads = 0

    def drift_on_confirmation():
        nonlocal reads
        reads += 1
        if reads == 1:
            return 0  # The revoke stage reads before admission.
        backend.endpoint_map.cache[shadow] = 0
        return 1

    with mock.patch.object(backend.endpoint_map, "verify", side_effect=drift_on_confirmation):
        result = backend.reconcile(desired, False)
    assert not result.successful
    assert result.applied.endpoint_admission == {public: "unknown", private: "unknown"}
    assert backend.reconcile(desired, False).successful


def test_direct_deny_on_same_physical_key_cannot_confirm_a_grant():
    backend = xdp_backend()
    wildcard = ("tcp", "*", 8080, "public")
    v4 = ("tcp", "0.0.0.0", 8080, "public")
    result = backend.reconcile(target({wildcard: GRANT, v4: replace(GRANT, allow=False)}), False)
    assert not result.successful
    assert result.applied.endpoint_admission == {wildcard: "unknown", v4: "closed"}


def test_a_round_resolves_each_zone_interface_once_to_apply_and_once_to_confirm(monkeypatch, caplog):
    kernel = Interfaces(monkeypatch)
    desired = target({(protocol, address, base + offset, zone): GRANT
                      for protocol in ("tcp", "udp") for address in ("0.0.0.0", "::")
                      for zone, base in (("public", 20000), ("trusted", 21000)) for offset in range(40)},
                     ICMP_REPLY_ENABLED=False, ZONES=VPN_ZONES)
    backend = zoned_backend()
    # The last round repeats the one before it: the warning is per round.
    for present in ({}, {"wg0": 7}, {"wg0": 7}):
        kernel.present = dict(present)
        kernel.lookups.clear()
        kernel.listings = 0
        caplog.clear()
        result = backend.reconcile(desired, False)
        assert result.successful, (result.blocked_endpoints, result.unconfirmed)
        assert bool(result.deferred_endpoints) is not bool(present)
        # Not once per port or endpoint: the apply shares one view, and the
        # confirmation after the kernel readback takes exactly one fresh one.
        assert kernel.lookups == {"tailscale0": 2, "wg0": 2}
        assert kernel.listings == 2
        missing = [record.getMessage() for record in caplog.records
                   if "zone interface does not exist" in record.getMessage()]
        assert missing == (["Configured zone interface does not exist: tailscale0"] if present else [])
        kernel.lookups.clear()
        backend.get_applied_state()
        assert kernel.lookups == {"tailscale0": 1, "wg0": 1}
    kernel.lookups.clear()
    kernel.listings = 0
    assert backend.reconcile(desired, True).dry_run
    assert kernel.lookups == {"tailscale0": 2, "wg0": 2} and kernel.listings == 2


def test_interface_lookups_never_outlive_the_call_that_made_them(monkeypatch):
    kernel = Interfaces(monkeypatch)
    desired = target({SSH: GRANT, VPN: GRANT}, ICMP_REPLY_ENABLED=False, ZONES=VPN_ZONES)
    backend = zoned_backend()
    assert set(backend.reconcile(desired, False).deferred_endpoints) == {VPN}
    # A round that dies after its first lookups must not leave them behind.
    with mock.patch.object(backend, "build_reconcile_plan", side_effect=ValueError("interrupted")), \
         pytest.raises(ValueError):
        backend.reconcile(desired, False)
    assert kernel.lookups["wg0"] == 3
    kernel.present["wg0"] = 7
    result = backend.reconcile(desired, False)
    assert result.successful and result.applied.endpoint_admission[VPN] == "admitted"
    assert backend.get_applied_state().zone_tcp_ports == {"trusted": {443}}
    kernel.present["wg0"] = 9  # Recreated: index 7 no longer names a zone interface.
    assert backend.get_applied_state().zone_tcp_ports == {}
    del kernel.present["wg0"]
    result = backend.reconcile(desired, False)
    assert set(result.deferred_endpoints) == {VPN} and VPN in result.closed_endpoints
    assert not any(allow and struct.unpack("=IHBB16s", raw)[1] == 443
                   for raw, allow in backend.endpoint_map.active().items())


def test_an_interface_that_comes_up_after_its_lookup_failed_is_deferred_not_blocked(monkeypatch):
    kernel = Interfaces(monkeypatch)
    desired = target({SSH: GRANT, VPN: GRANT}, ICMP_REPLY_ENABLED=False, ZONES=VPN_ZONES)
    backend = zoned_backend()
    plan = backend.build_reconcile_plan

    def planned(*args, **kwargs):
        # The round has already asked for its zone interfaces; nothing is scoped yet.
        kernel.present.setdefault("wg0", 7)
        return plan(*args, **kwargs)

    monkeypatch.setattr(backend, "build_reconcile_plan", planned)
    result = backend.reconcile(desired, False)
    # Absent when the lookup failed: listed only afterwards, wg0 would pass
    # for a present interface whose lookup fails, which blocks the grant.
    assert not result.blocked_endpoints and set(result.deferred_endpoints) == {VPN}
    assert result.unconfirmed and VPN not in result.closed_endpoints
    assert not any(allow and struct.unpack("=IHBB16s", raw)[1] == 443
                   for raw, allow in backend.endpoint_map.active().items())
    result = backend.reconcile(desired, False)
    assert result.successful and result.applied.endpoint_admission[VPN] == "admitted"


@pytest.mark.parametrize("failure", ["lookup", "listing"])
def test_a_failed_interface_lookup_is_never_remembered_as_absence(monkeypatch, failure):
    kernel = Interfaces(monkeypatch, wg0=7)
    if failure == "lookup":
        kernel.unreadable.add("wg0")
        reason = "lookup failed"
    else:
        del kernel.present["wg0"]
        kernel.listing_error = OSError(errno.EPERM, "enumeration denied")
        reason = "enumeration denied"
    with xdp_module._interface_round():
        for _ in range(3):
            with pytest.raises(OSError, match=reason):
                XdpBackend._scope_indexes(("tailscale0", "wg0"))
        assert max(kernel.lookups.values()) == 1 and kernel.listings == 1
    desired = target({SSH: GRANT, VPN: GRANT}, ICMP_REPLY_ENABLED=False, ZONES=VPN_ZONES)
    backend = zoned_backend()
    result = backend.reconcile(desired, False)
    assert not result.successful and not result.deferred_endpoints
    assert reason in result.blocked_endpoints[VPN]
    assert not any(allow and struct.unpack("=IHBB16s", raw)[1] == 443
                   for raw, allow in backend.endpoint_map.active().items())


def test_a_zone_interface_given_by_an_alternative_name_is_admitted(monkeypatch):
    # The kernel resolves alternative names; its interface listing omits them.
    kernel = Interfaces(monkeypatch, wg0=7)
    kernel.altnames["vpn-uplink"] = 7
    zones = {"public": {"interfaces": []}, "trusted": {"interfaces": ["vpn-uplink"]}}
    desired = target({SSH: GRANT, VPN: GRANT}, ICMP_REPLY_ENABLED=False, ZONES=zones)
    backend = zoned_backend()
    result = backend.reconcile(desired, False)
    assert result.successful and not result.deferred_endpoints
    assert result.applied.endpoint_admission[VPN] == "admitted"
    assert backend.tcp_zone_map.value(7, 443)[0]
    assert {struct.unpack("=IHBB16s", raw)[0] for raw, allow in backend.endpoint_map.active().items()
            if allow and struct.unpack("=IHBB16s", raw)[1] == 443} == {7}
    kernel.altnames.clear()
    result = backend.reconcile(desired, False)
    assert set(result.deferred_endpoints) == {VPN} and VPN in result.closed_endpoints


def test_interface_lookups_are_not_shared_between_threads(monkeypatch):
    kernel = Interfaces(monkeypatch, wg0=7)
    elsewhere = []
    with xdp_module._interface_round():
        assert XdpBackend._scope_indexes(("wg0",)) == [7]
        del kernel.present["wg0"]
        worker = threading.Thread(target=lambda: elsewhere.append(XdpBackend._scope_indexes(("wg0",))))
        worker.start()
        worker.join()
        assert XdpBackend._scope_indexes(("wg0",)) == [7]  # This round keeps its own view.
        with xdp_module._interface_round(fresh=True):
            assert XdpBackend._scope_indexes(("wg0",)) == []
        assert XdpBackend._scope_indexes(("wg0",)) == [7]
    assert elsewhere == [[]]
    assert XdpBackend._scope_indexes(("wg0",)) == []


def test_apply_failure_does_not_retain_a_zone_port_once_another_zone_interface_appeared(monkeypatch):
    kernel = Interfaces(monkeypatch, wg0=7)
    backend = zoned_backend()
    policies = {SSH: GRANT, VPN: GRANT}
    result = backend.reconcile(target(policies, ICMP_REPLY_ENABLED=False, ZONES=VPN_ZONES), False)
    assert result.successful and result.applied.endpoint_admission[VPN] == "admitted"

    def busy(*args, **kwargs):
        kernel.present["tailscale0"] = 9  # No zone entry admits the port there yet.
        raise RuntimeError("busy")

    monkeypatch.setattr(backend, "_ensure_profile_handlers", busy)
    kernel.lookups.clear()
    result = backend.reconcile(target({**policies, WEB: GRANT}, ICMP_REPLY_ENABLED=False, ZONES=VPN_ZONES), False)
    assert result.failures and VPN in result.blocked_endpoints
    # One view to apply, a fresh one to decide what is kept, a fresh one to confirm.
    assert kernel.lookups == {"tailscale0": 3, "wg0": 3}
    assert not any(allow and struct.unpack("=IHBB16s", raw)[1] == 443
                   for raw, allow in backend.endpoint_map.active().items())


class CookieRuntimeMap:
    path = "sync_run_cfg"

    def __init__(self):
        self.ops = []
        self.value = None

    def set(self, *args):
        self.ops.append(("set", args))
        if not args[-1]:
            self.value = args[:-1]
        return True

    def get(self):
        return self.value


@pytest.mark.component
@pytest.mark.parametrize("pinned,expected,admitted", [
    (False, False, False),  # program truly unavailable: keep the endpoint closed
    (False, True, True),    # reload pre-seed: the runtime will load it next
    (True, False, True),    # steady state: the pinned program exists
])
def test_syncookie_endpoint_follows_program_or_reload_expectation(tmp_path, monkeypatch, pinned, expected, admitted):
    probe = mock.Mock(return_value=(17, 19) if pinned else None)
    monkeypatch.setattr(module_runtime, "syncookie_binding", probe)
    if pinned:
        (tmp_path / "modules/syncookie").mkdir(parents=True)
        (tmp_path / "modules/syncookie/prog").touch()
    policies = {KEY: EndpointPolicy(True, "grant", syncookie_mode="auto", syncookie_rate=1000)}
    desired = target(policies, BPF_PIN_DIR=str(tmp_path), SYNCOOKIE_ENABLED=True)
    backend, _ = rate_backend(monkeypatch, "tcp")
    backend.syncookie_runtime_map = runtime = CookieRuntimeMap()
    backend.syncookie_program_expected = expected

    result = backend.reconcile(desired, False)

    assert (KEY in result.blocked_endpoints) is not admitted
    assert result.applied.endpoint_admission[KEY] == ("admitted" if admitted else "closed")
    assert runtime.ops[-1][1][0] is admitted
    assert probe.call_count == (0 if expected else 2 if pinned else 1)


def test_syncookie_transient_preflight_failure_requests_retry(monkeypatch):
    backend, _ = rate_backend(monkeypatch, "tcp")
    backend.syncookie_runtime_map = CookieRuntimeMap()
    desired = target({KEY: replace(GRANT, syncookie_mode="auto")}, SYNCOOKIE_ENABLED=True)
    probe = mock.Mock(return_value=None)
    monkeypatch.setattr(module_runtime, "syncookie_binding", probe)
    monkeypatch.setattr(module_runtime, "degraded_reason", lambda module: None)
    failed = backend.reconcile(desired, False)
    assert KEY in failed.closed_endpoints and "syncookie" in failed.unconfirmed
    probe.return_value = (17, 19)
    assert backend.reconcile(desired, False).successful
    probe.return_value = None
    monkeypatch.setattr(module_runtime, "degraded_reason", lambda module: "unsupported")
    degraded = backend.reconcile(desired, False)
    assert KEY in degraded.closed_endpoints and "syncookie" not in degraded.unconfirmed


def test_syncookie_binding_probes_are_constant_and_unchanged_runtime_is_not_written(monkeypatch):
    backend, _ = rate_backend(monkeypatch, "tcp")
    backend.syncookie_runtime_map = runtime = CookieRuntimeMap()
    probe = mock.Mock(return_value=(17, 19))
    monkeypatch.setattr(module_runtime, "syncookie_binding", probe)
    policy = replace(GRANT, syncookie_mode="always")
    desired = target({("tcp", KEY[1], port, "public"): policy for port in range(8000, 8100)},
                     SYNCOOKIE_ENABLED=True)
    for _ in range(2):
        probe.reset_mock()
        result = backend.reconcile(desired, False)
        assert result.successful
        assert probe.call_count == 2
        assert result.applied.evidence["sync_run_cfg"] == "confirmed"
    assert len(runtime.ops) == 1
    runtime.value = None
    assert backend.reconcile(desired, False).successful
    assert len(runtime.ops) == 2


@pytest.mark.parametrize("drift", ["missing", "xdp_replaced", "tc_replaced", "unreadable", "different",
                                   "late_config", "read_error", "write_failed"])
def test_syncookie_late_drift_only_closes_cookie_ports_and_retries(monkeypatch, drift):
    backend, _ = rate_backend(monkeypatch, "tcp")
    backend.syncookie_runtime_map = runtime = CookieRuntimeMap()
    backend.tcp_zone_map = ZoneMap()
    monkeypatch.setattr(socket, "if_nametoindex", lambda name: 7)
    probe = mock.Mock(return_value=(17, 19))
    monkeypatch.setattr(module_runtime, "syncookie_binding", probe)
    policy = replace(GRANT, syncookie_mode="always")
    zoned = ("tcp", KEY[1], 8081, "vpn")
    plain = ("tcp", KEY[1], 8082, "public")
    udp = ("udp", KEY[1], KEY[2], "public")
    other = ("tcp", KEY[1], 9090, "public")
    desired = target({KEY: policy, zoned: policy, plain: GRANT, udp: GRANT}, SYNCOOKIE_ENABLED=True,
                     ZONES={"public": {"interfaces": []}, "vpn": {"interfaces": ["wg0"]}})
    assert backend.reconcile(desired, False).successful
    assert backend.tcp_zone_map.active_entries() == {(7, zoned[2])}
    backend.endpoint_map.writes.clear()
    desired = replace(desired, endpoint_policies={**desired.endpoint_policies, other: GRANT})
    with monkeypatch.context() as patch:
        if drift in {"missing", "xdp_replaced", "tc_replaced"}:
            after = {"missing": None, "xdp_replaced": (18, 19), "tc_replaced": (17, 20)}[drift]
            patch.setattr(probe, "side_effect", [(17, 19), after])
        elif drift == "write_failed":
            runtime.value = None
            patch.setattr(runtime, "set", lambda *args: False)
        elif drift == "late_config":
            patch.setattr(runtime, "get", mock.Mock(side_effect=[runtime.value, None]))
        elif drift == "read_error":
            patch.setattr(runtime, "get", mock.Mock(side_effect=OSError(errno.EIO, "read failed")))
        else:
            stale = None if drift == "unreadable" else (False, *runtime.value[1:])
            patch.setattr(runtime, "get", lambda: stale)
        result = backend.reconcile(desired, False)
    assert not result.successful and result.unconfirmed
    assert set(result.blocked_endpoints) == {KEY, zoned}
    assert result.applied.endpoint_admission == {
        KEY: "closed", zoned: "closed", plain: "admitted", udp: "admitted", other: "admitted"}
    assert backend.tcp_map.active_ports() == {plain[2], other[2]}
    assert backend.udp_map.active_ports() == {udp[2]}
    assert not any(backend._scope_group(raw) in {(6, plain[2]), (17, udp[2])}
                   for raw, _ in backend.endpoint_map.writes)
    assert not backend.tcp_zone_map.active_entries()
    retry = backend.reconcile(desired, False)
    assert retry.successful and set(retry.applied.endpoint_admission.values()) == {"admitted"}


@pytest.mark.parametrize("drift", [False, True])
def test_syncookie_retention_rechecks_binding_if_another_port_fails_prepare(monkeypatch, drift):
    backend, table = rate_backend(monkeypatch, "tcp")
    backend.syncookie_runtime_map = CookieRuntimeMap()
    probe = mock.Mock(return_value=(17, 19))
    monkeypatch.setattr(module_runtime, "syncookie_binding", probe)
    plain = ("tcp", KEY[1], 8082, "public")
    failing = ("tcp", KEY[1], 9090, "public")
    desired = target({KEY: replace(GRANT, syncookie_mode="auto"), plain: GRANT}, SYNCOOKIE_ENABLED=True)
    assert backend.reconcile(desired, False).successful
    probe.side_effect = [(17, 19), (17, 20) if drift else (17, 19)]
    desired = replace(desired, endpoint_policies={**desired.endpoint_policies,
                      failing: replace(GRANT, syn_aggregate_rate=200)})
    with mock.patch.object(table, "set_fields", return_value=False):
        result = backend.reconcile(desired, False)
    assert result.failures
    assert result.applied.endpoint_admission == {
        KEY: "closed" if drift else "admitted", plain: "admitted", failing: "closed"}


def test_xdp_reports_partial_failure_and_confirms_closed_admission():
    backend = xdp_backend()
    backend.endpoint_map.fail_admit = True
    result = backend.reconcile(target(), False)
    assert not result.successful
    assert result.failures[0].reason == "injected ENOSPC"
    assert KEY in result.blocked_endpoints and KEY in result.closed_endpoints
    assert result.applied.endpoint_admission[KEY] == "closed"
    assert all(not value for value in backend.endpoint_map.active().values())


@pytest.mark.parametrize("grant", [None, KEY, ("tcp", "0.0.0.0", 22, "public")])
def test_xdp_confirms_denied_scopes_when_vpn_interfaces_and_zone_are_absent(grant):
    policies = {
        ("tcp", address, 22, zone): EndpointPolicy(False, "no grant")
        for address in ("0.0.0.0", "::") for zone in ("public", "trusted")
    }
    policies[("udp", "10.1.0.126", 68, "unknown")] = EndpointPolicy(False, "no attribution")
    if grant is not None:
        policies[grant] = EndpointPolicy(True, "grant")
    desired = target(policies, ZONES={"public": {"interfaces": []},
                                     "trusted": {"interfaces": ["tailscale0", "wg0"]}})
    backend = xdp_backend()
    with mock.patch.object(socket, "if_nametoindex", side_effect=OSError("no interface with this name")), \
         mock.patch.object(socket, "if_nameindex", return_value=[(1, "lo"), (7, "eth0")]):
        result = backend.reconcile(desired, False)
    assert result.successful, result.unconfirmed
    assert result.closed_endpoints == {key for key, value in policies.items() if not value.allow}
    assert result.applied.endpoint_admission == {
        key: "admitted" if value.allow else "closed" for key, value in policies.items()
    }


@pytest.mark.parametrize("address,family,raw_address,ifindex", [
    ("10.1.0.126", 2, "10.1.0.126", 0),
    ("10.1.0.126", 2, "0.0.0.0", 7),
    ("0.0.0.0", 2, "10.1.0.126", 0),
    ("2001:db8::1", 10, "::", 0),
    ("::", 10, "2001:db8::1", 7),
    ("*", 10, "2001:db8::1", 0),
])
def test_unresolved_denial_stays_unknown_if_readback_finds_a_matching_allow(address, family, raw_address, ifindex):
    denied = ("udp", address, 68, "unknown")
    desired = target({denied: EndpointPolicy(False, "no attribution")}, ZONES={})
    backend = xdp_backend()
    packed = socket.inet_pton(socket.AF_INET if family == 2 else socket.AF_INET6, raw_address).ljust(16, b"\0")
    raw = struct.pack("=IHBB16s", ifindex, 68, 17, family, packed)
    reads = 0

    def readback():
        nonlocal reads
        reads += 1
        if reads == 2:
            backend.endpoint_map.cache[raw] = 1
            return 1
        return 0

    backend.endpoint_map.verify = readback
    result = backend.reconcile(desired, False)
    assert not result.successful
    assert result.applied.endpoint_admission[denied] == "unknown"
    assert denied not in result.closed_endpoints
    assert "endpoint_map" in result.unconfirmed


@pytest.mark.parametrize("failure", ["readback", "gate", "legacy_gate_disabled", "dry_run", "interface_lookup"])
def test_unresolved_denial_requires_verified_map_and_enabled_gate(failure):
    denied = ("udp", "10.1.0.126", 68, "trusted" if failure == "interface_lookup" else "unknown")
    desired = target({denied: EndpointPolicy(False, "no attribution")},
                     ZONES={"trusted": {"interfaces": ["wg0"]}})
    backend = xdp_backend()
    if failure == "readback":
        backend.endpoint_map.unreadable = True
    elif failure == "gate":
        backend.runtime_config_map.get_cfg_flags = lambda: 0
    elif failure == "legacy_gate_disabled":
        desired = BackendProjection(config=desired.config, endpoint_policies=desired.endpoint_policies)
    with mock.patch.object(socket, "if_nametoindex", side_effect=OSError("no interface with this name")), \
         mock.patch.object(socket, "if_nameindex", side_effect=OSError(errno.EPERM, "lookup denied")):
        result = backend.reconcile(desired, failure == "dry_run")
    assert not result.successful
    assert result.applied.endpoint_admission.get(denied, "unknown") == "unknown"
    assert denied not in result.closed_endpoints


def test_xdp_honors_plan_dependencies_before_admitting_endpoints():
    backend = xdp_backend()
    desired = target()
    plan = compute_reconcile_plan(desired, backend.get_applied_state())
    plan.steps = (plan.steps[0], ReconcileStep("admit", ("prepare",)))
    with mock.patch.object(backend, "build_reconcile_plan", return_value=plan):
        result = backend.reconcile(desired, False)
    assert "admit" in result.unconfirmed and not result.successful
    assert not backend.tcp_map.active_ports()
    assert result.applied.endpoint_admission.get(KEY, "unknown") == "unknown"
    assert KEY not in result.applied.endpoint_policies


def test_profile_cleanup_failure_keeps_its_reason_in_the_same_failure_journal():
    backend = xdp_backend()
    backend.tcp_profile_map = mock.Mock()
    backend.tcp_profile_map.value.return_value = (42,)
    with mock.patch.object(backend, "_pinned_program_id", return_value=None):
        result = backend.reconcile(target({}), False)
    assert backend.last_apply_failures == len(result.failures) == 1
    assert result.failures[0].operation.stage == "cleanup"
    assert "inconsistent pinned profile handler" in result.failures[0].reason


def rate_backend(monkeypatch, proto):
    backend = xdp_backend()
    cls = bpf_maps.BpfPortPolicyMap if proto == "tcp" else bpf_maps.BpfUdpPortPolicyMap
    kernel = FakeKernelHashMap(cls._STRUCT_SIZE)
    monkeypatch.setattr(bpf_maps, "obj_get", lambda path: -1)
    monkeypatch.setattr(bpf_maps, "map_max_entries", lambda fd: kernel.max_entries)
    monkeypatch.setattr(bpf_maps, "map_value_size", lambda fd: kernel.value_size)
    monkeypatch.setattr(bpf_maps, "bpf", kernel.bpf)
    table = cls(f"{proto}_port_policies")
    setattr(backend, f"_{proto}_policy_map", table)
    rate, outer = ("syn", "syn") if proto == "tcp" else ("udp", "udprt")
    for field, suffix in enumerate(("_rate_map", "_agg_rate_map")):
        setattr(backend, rate + suffix, bpf_maps.BpfPortPolicyViewMap(table, field, table.path))
    for family in (4, 6):
        setattr(backend, f"{outer}{family}_outer", FakeRateOuterMap())
    return backend, table


@pytest.mark.parametrize("rate", [0, 100])
def test_syncookie_queue_hint_changes_never_revoke_grants(monkeypatch, rate):
    backend, table = rate_backend(monkeypatch, "tcp")
    backend.syncookie_runtime_map = CookieRuntimeMap()
    backend.syncookie_program_expected = True
    desired = target({KEY: replace(GRANT, syn_rate=rate, rate_map_entries=16384,
                                   syncookie_mode="auto", syncookie_rate=1000)},
                     SYNCOOKIE_ENABLED=True, SYNCOOKIE_ADAPTIVE=True)
    assert backend.reconcile(desired, False).successful
    assert backend.runtime_config_map.get_cfg_flags() & bpf_maps.XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE
    backend.endpoint_map.writes.clear()
    busy = replace(desired, tcp_accept_pressure_until={KEY[2]: 555})

    def fingerprint(item):
        return backend._policy_fingerprint(project_endpoint_policies(item)[0], (KEY[3], KEY[2]), "minecraft")

    assert fingerprint(busy) == fingerprint(desired)
    assert backend.reconcile(busy, False).successful
    assert table._read_kernel()[KEY[2]] == (rate, 0, 1, 32, 128, 555, 1000, 0)
    with mock.patch.object(table, "set_fields", wraps=table.set_fields) as write:
        assert backend.reconcile(busy, False).successful
        write.assert_not_called()
    assert backend.reconcile(desired, False).successful
    assert not backend.endpoint_map.writes
    assert table._read_kernel()[KEY[2]] == (rate, 0, 1, 32, 128, 0, 1000, 0)
    static = replace(desired, config=cfg.ConfigSnapshot({**desired.config.values, "SYNCOOKIE_ADAPTIVE": False}))
    assert backend.reconcile(static, False).successful
    assert not backend.runtime_config_map.get_cfg_flags() & bpf_maps.XDP_CFG_FLAG_SYNCOOKIE_ADAPTIVE


def test_queue_hints_share_the_cookie_policy_record(monkeypatch):
    backend, table = rate_backend(monkeypatch, "tcp")
    backend.syncookie_runtime_map = CookieRuntimeMap()
    backend.syncookie_program_expected = True
    other = ("tcp", KEY[1], 9090, KEY[3])
    policy = replace(GRANT, syncookie_mode="auto", syncookie_rate=1000)
    hint = target({KEY: policy}, SYNCOOKIE_ENABLED=True, SYNCOOKIE_ADAPTIVE=True)
    hint.tcp_accept_pressure_until = {KEY[2]: 555, other[2]: 555}
    assert backend.reconcile(hint, False).successful
    assert set(table._read_kernel()) == {KEY[2]}
    required = replace(hint, endpoint_policies={KEY: policy, other: replace(policy, syn_aggregate_rate=20)})
    result = backend.reconcile(required, False)
    assert result.successful and result.applied.endpoint_admission == {KEY: "admitted", other: "admitted"}
    assert table._read_kernel() == {
        KEY[2]: (0, 0, 1, 32, 128, 555, 1000, 0),
        other[2]: (0, 20, 1, 32, 128, 555, 1000, 0),
    }


def test_cookie_only_endpoint_closed_if_merged_policy_pin_unavailable():
    backend = xdp_backend()
    backend.syncookie_runtime_map = CookieRuntimeMap()
    backend.syncookie_program_expected = True
    policy = replace(GRANT, syncookie_mode="always", syncookie_rate=0)
    result = backend.reconcile(target({KEY: policy}, SYNCOOKIE_ENABLED=True), False)
    assert "_tcp_policy_map" in result.blocked_endpoints[KEY]
    assert result.applied.endpoint_admission[KEY] == "closed"


def test_cookie_and_source_rate_change_together_or_fail_closed(monkeypatch):
    backend, table = rate_backend(monkeypatch, "tcp")
    backend.syncookie_runtime_map = CookieRuntimeMap()
    backend.syncookie_program_expected = True
    original = replace(GRANT, syn_aggregate_rate=200, syncookie_mode="auto", syncookie_rate=1000)
    assert backend.reconcile(target({KEY: original}, SYNCOOKIE_ENABLED=True), False).successful
    updated = replace(original, syn_aggregate_rate=100, syncookie_mode="always", syncookie_rate=0)
    desired = target({KEY: updated}, SYNCOOKIE_ENABLED=True)
    with mock.patch.object(table, "set_fields", return_value=False) as write:
        result = backend.reconcile(desired, False)
        assert not result.successful and write.call_count == 1
        assert result.applied.endpoint_admission[KEY] == "closed"
        assert table._read_kernel()[KEY[2]] == (0, 200, 1, 32, 128, 0, 1000, 0)
    with mock.patch.object(table, "set_fields", wraps=table.set_fields) as write:
        result = backend.reconcile(desired, False)
        assert result.successful and write.call_count == 1
        assert result.applied.tcp_syncookie_rate_limits == {KEY[2]: 0}
        assert result.applied.tcp_syncookie_modes == {KEY[2]: "always"}
        assert table._read_kernel()[KEY[2]] == (0, 100, 2, 32, 128, 0, 0, 0)
    assert backend.reconcile(target({KEY: GRANT}), False).successful
    assert not table._read_kernel()


@pytest.mark.parametrize("proto", ["tcp", "udp"])
def test_prefix_only_write_failure_closes_affected_port_and_retries(monkeypatch, proto):
    backend, table = rate_backend(monkeypatch, proto)
    key = (proto, "0.0.0.0", 9000, "public")
    limits = {"syn_rate": 100, "syn_aggregate_rate": 1000} if proto == "tcp" else {
        "udp_rate": 100, "udp_byte_rate": 1000}
    desired = target({key: replace(GRANT, rate_map_entries=16384, **limits), KEY: GRANT})
    assert backend.reconcile(desired, False).successful
    changed = replace(desired, rate_limit_source_prefix_v4=24, rate_limit_source_prefix_v6=64)
    with mock.patch.object(table, "set_fields", return_value=False) as write:
        failed = backend.reconcile(changed, False)
        assert write.call_count == 1
    assert not failed.successful and len(failed.failures) == 1
    assert failed.failures[0].operation.resource == table.path
    assert failed.applied.endpoint_admission == {key: "closed", KEY: "admitted"}
    assert table._read_kernel()[9000] == (100, 1000, *table.DEFAULT_FIELDS[2:])
    assert backend.reconcile(changed, False).successful
    assert table._read_kernel()[9000] == ((100, 1000, 0, 24, 64, 0, 0, 0) if proto == "tcp"
                                         else (100, 1000, 24, 64, 0, 0))


@pytest.mark.parametrize("proto", ["tcp", "udp"])
def test_rates_and_prefixes_use_one_write_then_no_zero_rate_operations(monkeypatch, proto):
    backend, table = rate_backend(monkeypatch, proto)
    key = (proto, "::", 8081, "public")
    limits = {"syn_rate": 10, "syn_aggregate_rate": 20} if proto == "tcp" else {
        "udp_rate": 10, "udp_byte_rate": 20}
    desired = replace(target({key: replace(GRANT, rate_map_entries=16384, **limits)}),
                      rate_limit_source_prefix_v4=24, rate_limit_source_prefix_v6=56)
    with mock.patch.object(table, "set_fields", wraps=table.set_fields) as write:
        result = backend.reconcile(desired, False)
        assert result.successful and write.call_count == 1
        assert len([op for op in result.succeeded if op.resource == table.path]) == 1
    with mock.patch.object(table, "delete", wraps=table.delete) as delete:
        for _ in range(2):
            assert backend.reconcile(target({key: GRANT}), False).successful
        assert delete.call_count == 1


def test_confirm_compares_actual_prefix_to_target_even_if_cache_matches_kernel(monkeypatch):
    backend, table = rate_backend(monkeypatch, "tcp")
    desired = target({KEY: replace(GRANT, syn_aggregate_rate=100)})
    assert backend.reconcile(desired, False).successful
    with mock.patch.object(table, "set_fields", return_value=True):
        result = backend.reconcile(replace(desired, rate_limit_source_prefix_v4=24), False)
    assert not result.successful and "_tcp_policy_map" in result.unconfirmed
    assert result.applied.endpoint_admission[KEY] != "admitted"


def test_policy_read_error_keeps_previous_confirmed_targets_and_recovers(monkeypatch):
    backend, table = rate_backend(monkeypatch, "udp")
    key = ("udp", "0.0.0.0", 5353, "public")
    first = target({key: replace(GRANT, udp_byte_rate=100)})
    second = target({key: replace(GRANT, udp_byte_rate=200)})
    assert backend.reconcile(first, False).successful
    with mock.patch.object(table, "_read_kernel", side_effect=OSError("policy read failed")):
        result = backend.reconcile(second, False)
    assert not result.successful and "_udp_policy_map" in result.unconfirmed
    assert result.applied.endpoint_admission[key] == "unknown"
    assert backend.get_applied_state().endpoint_policies == first.endpoint_policies
    assert backend.reconcile(second, False).successful
    assert backend.get_applied_state().endpoint_policies == second.endpoint_policies


def test_only_publish_endpoint_cache_after_readback():
    backend = xdp_backend()
    with mock.patch.object(backend.tcp_map, "verify", side_effect=OSError("read failed")):
        result = backend.reconcile(target(), False)
    assert not result.successful and "tcp_map" in result.unconfirmed
    assert not backend.get_applied_state().endpoint_policies
    assert backend.reconcile(target(), False).successful
    assert backend.get_applied_state().endpoint_policies == target().endpoint_policies


def test_readback_failure_and_dry_run_never_claim_confirmation():
    backend = xdp_backend()
    backend.endpoint_map.unreadable = True
    result = backend.reconcile(target(), False)
    assert result.applied.evidence["endpoint_map"] == "unknown"
    assert "endpoint_map" in result.unconfirmed and not result.closed_endpoints
    backend = xdp_backend()
    result = backend.reconcile(target(), True)
    assert result.dry_run and not result.successful and not result.succeeded
    assert not backend.endpoint_map.active()
    assert not getattr(backend, "_endpoint_cache", {})
    assert "confirmed" not in result.applied.evidence.values()


def test_failed_kernel_read_preserves_the_previous_cache():
    resource = BpfEndpointScopeMap.__new__(BpfEndpointScopeMap)
    resource.fd, resource.path, resource._cache = 0, "endpoint_scopes", {bytes(24): 1}
    with mock.patch("auto_xdp.bpf.maps.bpf", side_effect=OSError(errno.EPERM, "denied")):
        with pytest.raises(OSError):
            CacheVerifyMixin.verify(resource)
    resource.fd = -1
    assert resource.active() == {bytes(24): 1}


def test_nft_scope_precedes_trust_and_limits_and_transaction_failure_retains_state():
    backend = NftablesBackend.__new__(NftablesBackend)
    desired = target(ZONES={"public": {"interfaces": []}, "trusted": {"interfaces": ["wg0"]}})
    backend._config = desired.config
    effective, _ = project_endpoint_policies(desired)
    rendered = backend._render_ruleset(effective, replace=True)
    assert 'meta nfproto ipv4 ip daddr 198.51.100.10 tcp dport 8080 counter return' in rendered
    assert 'iifname != { "wg0" }' in rendered
    assert rendered.index("jump endpoint_admission") < rendered.index("ip saddr @trusted")
    assert "ct direction reply counter accept" in rendered
    # Bogon sources may answer this host's own connections, and neighbour
    # discovery passes, but neither reaches endpoint admission unfiltered.
    filtered = backend._render_ruleset(replace(effective, bogon_filter_enabled=True), replace=True)
    order = [filtered.index(rule) for rule in (
        "nd-neighbor-solicit", "ip6 saddr @martian_v6 counter drop", "ip saddr @martian_v4 counter drop",
        "ct direction reply counter accept", "ip saddr @bogon_v4 ip saddr != @trusted_v4 counter drop",
        "ip6 saddr @bogon_v6 ip6 saddr != @trusted_v6 counter drop", "jump endpoint_admission")]
    assert order == sorted(order)
    # With endpoint admission, only the reply direction of an established flow is accepted.
    assert "ct state established,related counter accept" not in filtered
    backend._policy_signature = None
    previous = AppliedState(tcp_ports={22}, evidence={"policy": "cached"})
    backend.get_applied_state = lambda: previous
    with mock.patch.object(backend, "_install_ruleset", side_effect=RuntimeError("transaction rejected")):
        result = backend.apply_reconcile_plan(compute_reconcile_plan(desired, previous), False, desired)
    assert result.applied is previous and result.failures[0].reason == "transaction rejected"
    assert result.unconfirmed and not result.closed_endpoints


@pytest.mark.parametrize("family, address, other", [
    ("ip", "198.51.100.10", "2001:db8::10"), ("ip6", "2001:db8::10", "198.51.100.10")])
def test_nft_single_family_table_omits_the_family_selector(family, address, other):
    mine, foreign, wildcard = (("tcp", address, 8080, "public"), ("tcp", other, 8080, "public"),
                               ("udp", "*", 53, "public"))
    desired = target({mine: EndpointPolicy(True, "grant"), foreign: EndpointPolicy(True, "grant"),
                      wildcard: EndpointPolicy(True, "grant")}, NFT_FAMILY=family)
    backend = NftablesBackend.__new__(NftablesBackend)
    backend._config = desired.config
    backend._policy_signature = None
    backend.get_applied_state = lambda: AppliedState()
    backend._remember_desired = lambda projection: None
    with mock.patch.object(backend, "_install_ruleset") as install:
        result = backend.apply_reconcile_plan(compute_reconcile_plan(desired, AppliedState()), False, desired)
    rendered = backend._render_ruleset(install.call_args.args[0], replace=True)
    # nft refuses `meta nfproto` outside an inet table; the table is the family.
    assert "meta nfproto" not in rendered
    keyword = "ip" if family == "ip" else "ip6"
    assert f"        {keyword} daddr {address} tcp dport 8080 counter return" in rendered
    assert other not in rendered
    assert mine not in result.blocked_endpoints and not result.failures
    assert result.blocked_endpoints[foreign] == "endpoint address family is outside the nftables table"
    assert result.blocked_endpoints[wildcard] == "wildcard endpoint requires both nftables address families"


def test_revocation_failure_preserves_protection_and_is_not_reported_closed():
    backend = xdp_backend()
    desired = target({KEY: EndpointPolicy(True, "grant", instance_id="new")})
    values, _, _ = backend._scope_values(desired)
    backend.endpoint_map.cache = values
    backend.endpoint_map.fail_revoke = True
    backend._endpoint_cache = {KEY: EndpointPolicy(True, "grant", instance_id="old")}
    with mock.patch.object(backend, "_ensure_profile_handlers") as prepare, \
         mock.patch.object(backend, "_remove_stale_profile_handlers") as cleanup:
        result = backend.reconcile(desired, False)
    prepare.assert_not_called()
    cleanup.assert_not_called()
    assert result.failures and KEY not in result.closed_endpoints
    assert backend._endpoint_cache[KEY].instance_id == "old"


def test_unresolved_denied_listener_cannot_be_shadowed_by_a_wildcard_grant():
    wildcard = ("tcp", "0.0.0.0", 8080, "public")
    denied = ("tcp", "198.51.100.10", 8080, "unknown")
    desired = target({wildcard: EndpointPolicy(True, "grant"), denied: EndpointPolicy(False, "no attribution")}, ZONES={})
    effective, blocked = project_endpoint_policies(desired)
    assert wildcard in blocked and not effective.tcp_ports


def test_nft_transaction_ack_confirms_state_but_later_cache_is_labeled_cached():
    backend = NftablesBackend.__new__(NftablesBackend)
    desired = target()
    backend._config = desired.config
    backend._remember_desired(project_endpoint_policies(DesiredState(config=desired.config))[0])
    with mock.patch.object(backend, "_install_ruleset"):
        result = backend.reconcile(desired, False)
    assert result.successful and result.applied.evidence["policy"] == "confirmed"
    assert result.applied.endpoint_admission[KEY] == "admitted"
    assert backend.get_applied_state().evidence["policy"] == "cached"


def test_canonical_listener_identity_changes_profile_generation_without_legacy_decisions():
    backend = XdpBackend.__new__(XdpBackend)
    backend._policy_generations = {}
    first = target({KEY: EndpointPolicy(True, "grant", instance_id="1", profile="minecraft")})
    second = replace(first, endpoint_policies={KEY: replace(first.endpoint_policies[KEY], instance_id="2")})
    first, _ = project_endpoint_policies(first)
    second, _ = project_endpoint_policies(second)
    old = backend._endpoint_generation(first, ("public", 8080), "minecraft")
    assert backend._endpoint_generation(first, ("public", 8080), "minecraft") == old
    assert backend._endpoint_generation(second, ("public", 8080), "minecraft") != old


@pytest.mark.parametrize("value", [-1, 1 << 32])
def test_candidate_rejects_limits_outside_the_native_rate_abi(value):
    with pytest.raises(ValueError):
        cfg.parse_toml_config({"rate_limits": {"udp_by_proc": {"web": value}}})


@pytest.mark.parametrize("outcome,expected", [(False, False), (True, True), ("error", None)])
def test_conntrack_activation_check_reports_repairs_and_never_raises(outcome, expected, caplog):
    backend = XdpBackend.__new__(XdpBackend)
    effect = (subprocess.CalledProcessError(1, ["nft"], stderr="nft: permission denied")
              if outcome == "error" else None)
    with mock.patch("auto_xdp.backends.xdp.linux_conntrack.ensure_active",
                    return_value=outcome, side_effect=effect):
        assert backend.ensure_conntrack_activation() is expected
    if outcome == "error":
        assert "permission denied" in caplog.text
    elif outcome:
        assert "re-created" in caplog.text


def test_conntrack_activation_check_logs_each_distinct_failure_once(caplog):
    backend = XdpBackend.__new__(XdpBackend)
    failure = subprocess.CalledProcessError(1, ["nft"], stderr="nft: permission denied")
    with mock.patch("auto_xdp.backends.xdp.linux_conntrack.ensure_active", side_effect=failure):
        for _ in range(3):
            assert backend.ensure_conntrack_activation() is None
    errors = [record for record in caplog.records if record.levelname == "ERROR"]
    assert len(errors) == 1
    with mock.patch("auto_xdp.backends.xdp.linux_conntrack.ensure_active", return_value=False):
        assert backend.ensure_conntrack_activation() is False
    assert backend._conntrack_check_error is None


def _minecraft_projection(**policy):
    fields = {"profile": "minecraft", "syn_rate": 100, "syncookie_rate": 100, **policy}
    projection, _ = project_endpoint_policies(target({KEY: EndpointPolicy(True, "grant", **fields)}))
    return projection


@pytest.mark.parametrize("syncookie_mode", ["off", "auto"])
def test_upgrade_to_port_wide_cookie_base_keeps_verified_session_generation(syncookie_mode):
    # Earlier releases stored syncookie_rate = per-source syn_rate (100); the
    # same endpoint now derives the built-in 1000. Nothing about authorization
    # changed, so the generation that verified Minecraft sessions carry stays.
    backend = XdpBackend.__new__(XdpBackend)
    endpoint = ("public", KEY[2])
    old = _minecraft_projection(syncookie_mode=syncookie_mode)
    backend._policy_generations = {
        endpoint: (backend._policy_fingerprint(old, endpoint, "minecraft"), 42)}
    new = _minecraft_projection(syncookie_mode=syncookie_mode,
                                syncookie_rate=cfg.SYNCOOKIE_PORT_RATE_BUILTIN)

    assert backend._endpoint_generation(new, endpoint, "minecraft") == 42
    assert backend._policy_generations[endpoint] == (
        backend._policy_fingerprint(new, endpoint, "minecraft"), 42)


def test_real_policy_changes_still_roll_the_generation_after_upgrade():
    backend = XdpBackend.__new__(XdpBackend)
    endpoint = ("public", KEY[2])
    old = _minecraft_projection()
    backend._policy_generations = {
        endpoint: (backend._policy_fingerprint(old, endpoint, "minecraft"), 42)}
    changed = _minecraft_projection(syn_rate=50, syncookie_rate=cfg.SYNCOOKIE_PORT_RATE_BUILTIN)

    assert backend._endpoint_generation(changed, endpoint, "minecraft") != 42


@pytest.mark.component
@pytest.mark.parametrize("content,refused", [("0\n", True), ("2\n", False), ("3\n", False), (None, False)])
def test_runtime_flags_mirror_host_ecn_refusal(tmp_path, content, refused):
    from auto_xdp.bpf.maps import XDP_CFG_FLAG_ECN_REFUSED
    backend = XdpBackend.__new__(XdpBackend)
    backend._TCP_ECN_SYSCTL = tmp_path / "tcp_ecn"
    if content is not None:
        backend._TCP_ECN_SYSCTL.write_text(content)
    projection, _ = project_endpoint_policies(target())
    flags = backend._cfg_flags(projection)
    assert bool(flags & XDP_CFG_FLAG_ECN_REFUSED) is refused


class TcpCacheMap:
    def __init__(self):
        self.slots = 0
        self.resizes = []
        self.last_error = ""
        self.samples = []
        self.activity = ((0,) * 64, (0,) * 64)

    def capacity(self):
        return self.slots

    def sample_activity(self, slots):
        assert self.slots == slots and slots > 0
        self.samples.append(slots)
        return self.activity

    def resize(self, slots):
        self.resizes.append(slots)
        if self.last_error:
            return False
        self.slots = slots
        self.activity = ((0,) * 64, (0,) * 64)
        return True


@pytest.fixture
def auto_tcp_cache(monkeypatch):
    backend = xdp_backend()
    cache = backend.tcp_cache_map = TcpCacheMap()
    now = 1000.0
    monkeypatch.setattr(xdp_module.time, "monotonic", lambda: now)

    def poll(*, busy=False):
        nonlocal now
        now += 5
        if busy:
            # The second CPU is busy. Averaging across CPUs would miss it.
            idle, hot = cache.activity
            cache.activity = idle, tuple(n + 1 for n in hot[:16]) + hot[16:]
        return backend.poll_tcp_cache(now)

    return backend, cache, poll


@pytest.mark.parametrize("initial", [0, 1024])
def test_tcp_cache_auto_samples_busiest_cpu_and_resizes_only_at_reconcile(auto_tcp_cache, initial):
    backend, cache, poll = auto_tcp_cache
    cache.slots = initial
    desired = target(XDP_TCP_CACHE_SLOTS_PER_CPU="auto")
    assert backend.reconcile(desired, False).successful
    current = initial or 256
    assert cache.resizes == ([] if initial else [256])
    assert cache.samples == [current]
    flags = backend.runtime_config_map.get_cfg_flags()
    assert flags & bpf_maps.XDP_CFG_FLAG_TCP_CACHE_AUTO
    shift = bpf_maps.XDP_CFG_TCP_CACHE_ORDER_SHIFT
    assert 256 << ((flags >> shift) & 7) == current
    backend.endpoint_map.writes.clear()
    admission = list(backend.tcp_map.ops)

    assert not poll(busy=True)
    # An unrelated reconciliation between samples must preserve the window.
    assert backend.reconcile(desired, False).successful
    assert cache.samples == [current, current]
    assert poll(busy=True)
    assert cache.capacity() == current
    assert backend.runtime_config_map.get_cfg_flags() == flags
    assert backend.reconcile(desired, False).successful
    assert cache.capacity() == current * 2
    assert backend.runtime_config_map.get_cfg_flags() == flags + (1 << shift)
    for _ in range(11):
        assert not poll()
    assert poll()
    assert cache.capacity() == current * 2
    assert backend.reconcile(desired, False).successful
    assert cache.capacity() == current
    assert backend.runtime_config_map.get_cfg_flags() == flags
    assert not backend.endpoint_map.writes and backend.tcp_map.ops == admission


def test_tcp_cache_auto_retry_keeps_requested_size_and_admission(auto_tcp_cache):
    backend, cache, poll = auto_tcp_cache
    desired = target(XDP_TCP_CACHE_SLOTS_PER_CPU="auto")
    assert backend.reconcile(desired, False).successful
    assert not poll(busy=True)
    assert poll(busy=True)
    cache.last_error = "injected allocation failure"
    result = backend.reconcile(desired, False)
    assert not result.successful and result.unconfirmed["tcp_fast"] == cache.last_error
    assert cache.capacity() == 256 and KEY[2] in backend.tcp_map.active_ports()
    assert not result.blocked_endpoints and not result.closed_endpoints
    # Until retry confirms the new width, do not read the old map as 512 slots.
    assert not poll(busy=True)
    assert cache.samples == [256, 256, 256]
    cache.last_error = ""
    assert backend.reconcile(desired, False).successful
    assert cache.resizes == [256, 512, 512] and cache.capacity() == 512


@pytest.mark.parametrize("enabled,slots,expected", [(True, 2048, 2048), (False, "auto", 0)])
def test_tcp_cache_auto_stops_on_manual_or_disabled_config(auto_tcp_cache, enabled, slots, expected):
    backend, cache, poll = auto_tcp_cache
    assert backend.reconcile(target(XDP_TCP_CACHE_SLOTS_PER_CPU="auto"), False).successful
    assert not poll(busy=True)
    assert poll(busy=True)
    desired = target(XDP_TCP_CACHE_ENABLED=enabled, XDP_TCP_CACHE_SLOTS_PER_CPU=slots)
    assert backend.reconcile(desired, False).successful
    assert cache.resizes == [256, expected]
    assert not backend.runtime_config_map.get_cfg_flags() & bpf_maps.XDP_CFG_FLAG_TCP_CACHE_AUTO
    samples = len(cache.samples)
    assert not poll(busy=True) and not poll(busy=True)
    assert len(cache.samples) == samples
    assert backend.reconcile(desired, False).successful
    assert cache.resizes == [256, expected]


def test_tcp_cache_auto_dry_run_does_not_start_or_interrupt_sampling(auto_tcp_cache):
    backend, cache, poll = auto_tcp_cache
    desired = target(XDP_TCP_CACHE_SLOTS_PER_CPU="auto")
    assert backend.reconcile(desired, True).dry_run
    assert not poll(busy=True)
    assert not cache.samples and not cache.resizes
    assert backend.reconcile(desired, False).successful
    assert not poll(busy=True)
    assert backend.reconcile(target(XDP_TCP_CACHE_ENABLED=False), True).dry_run
    assert cache.resizes == [256]
    assert poll(busy=True)
    assert backend.reconcile(desired, False).successful
    assert cache.resizes == [256, 512]


def test_tcp_cache_config_only_reload_resizes_without_reopening_services():
    backend = xdp_backend()
    cache = backend.tcp_cache_map = TcpCacheMap()
    runtime = backend.runtime_config_map

    def apply(**settings):
        desired = target(**settings)
        result = backend.reconcile(desired, False)
        assert result.successful and result.applied.evidence["tcp_fast"] == "confirmed"
        assert result.applied.endpoint_policies == desired.endpoint_policies
        return runtime.get_cfg_flags()

    baseline = apply()
    assert cache.resizes == [256]
    assert not baseline & (bpf_maps.XDP_CFG_FLAG_TCP_CACHE_DISABLED | bpf_maps.XDP_CFG_FLAG_TCP_CACHE_NO_HINTS)
    backend.endpoint_map.writes.clear()
    admission = list(backend.tcp_map.ops)
    order = bpf_maps.XDP_CFG_TCP_CACHE_ORDER_SHIFT
    for exponent in (1, 2, 3, 4, 0):
        slots = 256 << exponent
        assert apply(XDP_TCP_CACHE_SLOTS_PER_CPU=slots) == baseline | (exponent << order)
        assert cache.capacity() == slots
    no_hints = apply(XDP_TCP_CACHE_REPLY_HINTS=False)
    assert no_hints == baseline | bpf_maps.XDP_CFG_FLAG_TCP_CACHE_NO_HINTS
    writes = len(runtime.ops)
    assert apply(XDP_TCP_CACHE_REPLY_HINTS=False) == no_hints
    assert len(runtime.ops) == writes
    assert cache.resizes == [256, 512, 1024, 2048, 4096, 256]
    assert apply(XDP_TCP_CACHE_ENABLED=False) == baseline | bpf_maps.XDP_CFG_FLAG_TCP_CACHE_DISABLED
    assert cache.capacity() == 0
    assert apply() == baseline and cache.capacity() == 256
    assert not backend.endpoint_map.writes and backend.tcp_map.ops == admission


def test_tcp_cache_dry_run_never_resizes_or_claims_confirmation():
    backend = xdp_backend()
    cache = backend.tcp_cache_map = TcpCacheMap()
    assert backend.reconcile(target(), False).successful
    result = backend.reconcile(target(XDP_TCP_CACHE_SLOTS_PER_CPU=4096), True)
    assert result.dry_run and not result.successful
    assert "tcp_fast" not in result.applied.evidence
    assert cache.capacity() == 256 and cache.resizes == [256]
    assert backend.runtime_config_map.ops[-1][-1] is True


def test_tcp_cache_resize_failure_preserves_admission_and_retries():
    backend = xdp_backend()
    cache = backend.tcp_cache_map = TcpCacheMap()
    assert backend.reconcile(target(), False).successful
    backend.endpoint_map.writes.clear()
    admission = list(backend.tcp_map.ops)
    desired = target(XDP_TCP_CACHE_SLOTS_PER_CPU=4096)
    cache.last_error = "injected allocation failure"
    result = backend.reconcile(desired, False)
    assert not result.successful and result.unconfirmed["tcp_fast"] == cache.last_error
    assert "tcp_fast" not in result.applied.evidence
    assert not result.blocked_endpoints and not result.closed_endpoints
    assert result.applied.endpoint_policies == desired.endpoint_policies
    assert cache.capacity() == 256 and KEY[2] in backend.tcp_map.active_ports()
    cache.last_error = ""
    retried = backend.reconcile(desired, False)
    assert retried.successful and retried.applied.evidence["tcp_fast"] == "confirmed"
    assert cache.resizes == [256, 4096, 4096] and cache.capacity() == 4096
    assert not backend.endpoint_map.writes and backend.tcp_map.ops == admission


def test_tcp_scope_epoch_is_published_only_after_full_readback(tmp_path, monkeypatch):
    from test_bpf_closed_maps import install, u32

    backend = xdp_backend()
    kernel = install(monkeypatch, tmp_path)
    epoch = kernel.pin("tcp_scope_epoch", 4, 8, {u32(0): bytes(8)})
    path = kernel.pin("endpoint_scopes", 24, 4)
    table = backend.endpoint_map = BpfEndpointScopeMap(path, epoch_path=epoch)

    def generation():
        return kernel.by_path[epoch].store[u32(0)]

    try:
        assert backend.reconcile(target(), False).successful
        first = generation()
        assert first != bytes(8)
        assert backend.reconcile(target(), False).successful
        assert generation() == first
        # Simulate out-of-band drift. A preview may not invalidate the live cache.
        raw = next(iter(table.active()))
        kernel.by_path[path].store[raw] = u32(0)
        assert backend.reconcile(target(), True).dry_run
        assert generation() == first
        with mock.patch.object(backend.tcp_map, "verify", side_effect=OSError("read failed")):
            assert not backend.reconcile(target(), False).successful
        assert generation() == bytes(8)
        assert backend.reconcile(target(), False).successful
        assert generation() not in (first, bytes(8))
        assert backend.reconcile(target({}), False).successful
        assert generation() != first and not table.active()
    finally:
        table.close()
