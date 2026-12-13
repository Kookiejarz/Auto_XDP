"""Compatibility of persisted XDP policy generations across indexed projections."""
from dataclasses import replace
from unittest.mock import Mock

from auto_xdp import config as cfg
from auto_xdp.backends import xdp
from auto_xdp.state import BackendProjection, EndpointPolicy, ExposureDecision, RuntimeEndpoint


def projection():
    config = cfg.ConfigSnapshot(dict(cfg.snapshot_config().values, SYNCOOKIE_PORT_RATE_DEFAULT=0, ZONES={
        "public": {"interfaces": ["*"]},
        "edge": {"interfaces": ["uplink1", "uplink2"]},
        "isolated": {"interfaces": ["missing"]},
    }))
    desired = BackendProjection(
        config=config, tcp_ports={25565, 8080}, zone_tcp_ports={"edge": {25565, 25566}, "isolated": {25565}},
        tcp_protection_profiles={("public", 25565): "minecraft", ("edge", 25565): "minecraft",
                                 ("edge", 25566): "minecraft", ("isolated", 25565): "minecraft"},
        tcp_syn_rate_limits={25565: 100}, tcp_syn_agg_rate_limits={25565: 256},
        tcp_syncookie_modes={25565: "auto"}, tcp_syncookie_rate_limits={25565: 1000},
        acl_rules={("tcp", "192.0.2.0/24"): frozenset({25565, 25566, 8080}),
                   ("udp", "198.51.100.1/32"): frozenset({25565}),
                   ("tcp", "198.51.100.2/32"): frozenset({25565})},
    )
    for protocol, address, zone, allowed in [
        ("tcp", "::", "edge", True),
        ("tcp", "0.0.0.0", "edge", True),
        ("tcp", "0.0.0.0", "public", True),
        ("tcp", "192.0.2.1", "edge", False),
        ("udp", "0.0.0.0", "edge", True),
    ]:
        ep = RuntimeEndpoint(protocol, address, 25565, "wildcard", zone, "server", "exact",
                             "systemd-cgroup", "docker", "abc", instance_id="inode-123")
        desired.exposure_decisions.append(ExposureDecision(
            ep, "allow" if allowed else "deny", "matched", "server", "minecraft"))
        desired.endpoint_policies[ep.key] = EndpointPolicy(
            allowed, "matched", profile="minecraft", syn_rate=100, syncookie_rate=1000)
    return desired


def make_backend(monkeypatch):
    backend = xdp.XdpBackend.__new__(xdp.XdpBackend)
    backend._policy_generations = {}
    interfaces = {"uplink1": 11, "uplink2": 12}

    def lookup(name):
        if name not in interfaces:
            raise OSError("missing interface")
        return interfaces[name]

    monkeypatch.setattr(xdp.links, "link_index", lookup)
    monkeypatch.setattr(xdp.socket, "if_nameindex", lambda: [(i, n) for n, i in interfaces.items()])
    monkeypatch.setattr(xdp.secrets, "randbits", Mock(side_effect=range(100, 200)))
    return backend, interfaces


def test_indexed_fingerprints_match_pre_index_digests_and_upgrade(monkeypatch):
    backend, _ = make_backend(monkeypatch)
    desired = projection()
    # SHA-256 values from the original per-endpoint scans of projection().
    # The older cookie-base digest must upgrade without invalidating sessions.
    backend._policy_generations = {
        ("edge", 25565): ("f3be02ca916eb8c75419a8788d7799b4070acca347e28e60ca8755ae6c70a557", 42),
        ("public", 25565): ("aa4745168cba6c41a78dac530fdfd932250aa0d9dc62255dd5cf2064a9444628", 43),
    }
    desired.exposure_decisions.reverse()
    desired.endpoint_policies = dict(reversed(list(desired.endpoint_policies.items())))
    public, zones = backend._desired_tcp_values(desired, 7)
    assert backend._policy_generations == {
        ("edge", 25565): ("0e088db759850b0e7851e65389b0a8a7a080fcd06b3bf1d53020001f48002f79", 42),
        ("public", 25565): ("68ef5db0b2a679fdf646a621a0ba6f60bb87dcc4614bb07733fdf1cf8517bc63", 43),
        ("edge", 25566): ("0c5df74f9d602297490c86b39865bebc04871360dfc1b6b8ced443df66217d6b", 100),
    }
    assert public == {25565: (1, 1, 43, 7), 8080: (1, 0, 0, 0)}
    for index in (11, 12):
        assert zones[index, 25565] == (1, 1, 42, 7)
        assert zones[index, 25566] == (1, 1, 100, 7)
        assert zones[index, 8080] == (0, 0, 0, 0)


def test_only_reachable_protected_endpoints_hash_once_per_projection(monkeypatch):
    backend, interfaces = make_backend(monkeypatch)
    desired = projection()
    fingerprint = Mock(wraps=backend._policy_fingerprint)
    monkeypatch.setattr(backend, "_policy_fingerprint", fingerprint)
    _, zones = backend._desired_tcp_values(desired, 7)
    assert fingerprint.call_count == 3
    assert ("isolated", 25565) not in backend._policy_generations
    fingerprint.reset_mock()
    interfaces.update(uplink1=21, missing=31)
    _, updated = backend._desired_tcp_values(desired, 8)
    assert fingerprint.call_count == 4
    assert (11, 25565) not in updated
    assert updated[21, 25565] == (*zones[11, 25565][:3], 8)
    assert updated[31, 25565][2] == backend._policy_generations["isolated", 25565][1]


def test_index_is_rebuilt_on_policy_and_acl_changes(monkeypatch):
    backend, _ = make_backend(monkeypatch)
    desired = projection()
    public, zones = backend._desired_tcp_values(desired, 7)
    desired.exposure_decisions[0].endpoint.instance_id = "new-socket"
    current_public, updated = backend._desired_tcp_values(desired, 7)
    assert public == current_public
    assert zones[11, 25565] != updated[11, 25565]
    assert zones[11, 25566] == updated[11, 25566]
    key = "tcp", "0.0.0.0", 25565, "public"
    desired.endpoint_policies[key] = replace(desired.endpoint_policies[key], syn_rate=33)
    current_public, latest = backend._desired_tcp_values(desired, 7)
    assert current_public[25565] != public[25565]
    assert updated == latest
    # Even an unrelated port on a matching ACL rule contributes to its digest.
    desired.acl_rules["tcp", "192.0.2.0/24"] = frozenset({25565, 25566, 8090})
    changed_public, changed = backend._desired_tcp_values(desired, 7)
    assert current_public[25565] != changed_public[25565]
    for port in (25565, 25566):
        assert latest[11, port] != changed[11, port]
