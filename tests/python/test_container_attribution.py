"""Container attribution contracts for Docker/Podman-aware policy."""

from unittest import mock
from pathlib import Path
import tempfile

import pytest

from auto_xdp import config as cfg
from auto_xdp import policy
from auto_xdp.discovery import listeners as discovery
from auto_xdp.admin import approvals
from auto_xdp.state import ObservedState, RuntimeEndpoint


def test_docker_published_port_is_attributed_from_inspect(monkeypatch: pytest.MonkeyPatch) -> None:
    record = {
        "Id": "a" * 64,
        "Name": "/web",
        "Config": {"Labels": {"app": "web"}},
        "NetworkSettings": {
            "Ports": {"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "18080"}]}
        },
    }
    monkeypatch.setattr(discovery, "_CONTAINER_METADATA_UNTIL", 0.0)
    monkeypatch.setattr(
        discovery,
        "_container_inspect",
        lambda runtime: [record] if runtime == "docker" else [],
    )
    monkeypatch.setattr(discovery, "_endpoint_zone", lambda _address, **kwargs: "public")
    published, _ = discovery._container_metadata()
    endpoint, = discovery._append_published_container_endpoints(ObservedState(), published).endpoints

    assert endpoint.subject == "docker:" + "a" * 12
    assert endpoint.attribution_state == "exact"
    assert endpoint.attribution_source == "docker-inspect"
    assert endpoint.container_id == "a" * 64
    assert endpoint.container_labels == {"app": "web"}


def test_published_port_without_host_listener_is_still_discovered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    identity = discovery.ContainerIdentity("docker", "a" * 64, "web", {"app": "web"}, "0.0.0.0")
    monkeypatch.setattr(discovery, "_IS_LINUX", True)
    monkeypatch.setattr(
        discovery,
        "_container_metadata",
        lambda: ({("tcp", 18080): [identity]}, {identity.container_id: identity}),
    )
    monkeypatch.setattr(discovery, "_get_listening_ports_netlink", lambda **kwargs: ObservedState())

    state = discovery.get_listening_ports()

    assert state.tcp == {18080}
    assert len(state.endpoints) == 1
    assert state.endpoints[0].container_id == identity.container_id
    assert state.endpoints[0].attribution_source == "docker-inspect"


def test_container_port_collision_is_not_authorized(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [
        {"Id": "a" * 64, "Name": "/one", "Config": {}, "NetworkSettings": {"Ports": {"80/tcp": [{"HostPort": "18080"}]}}},
        {"Id": "b" * 64, "Name": "/two", "Config": {}, "NetworkSettings": {"Ports": {"80/tcp": [{"HostPort": "18080"}]}}},
    ]
    monkeypatch.setattr(discovery, "_CONTAINER_METADATA_UNTIL", 0.0)
    monkeypatch.setattr(discovery, "_container_inspect", lambda runtime: records if runtime == "docker" else [])
    monkeypatch.setattr(discovery, "_endpoint_zone", lambda _address, **kwargs: "public")
    published, _ = discovery._container_metadata()
    state = discovery._append_published_container_endpoints(ObservedState(), published)
    assert len(state.endpoints) == 2
    assert all(ep.attribution_state == "shared" for ep in state.endpoints)
    assert all(d.action == "drop" for d in policy.resolve_exposure_decisions(state))


def test_container_cgroup_uses_inspected_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    container_id = "c" * 64
    identity = discovery.ContainerIdentity("podman", container_id, "api", {})
    monkeypatch.setattr(discovery, "_CONTAINER_BY_ID", {container_id: identity})
    with mock.patch("builtins.open", mock.mock_open(read_data=f"0::/user.slice/libpod-{container_id}.scope\n")):
        result = discovery._container_from_pid(123)
    assert result == identity


def test_container_resolver_matches_runtime_name_and_label(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cfg, "SUBJECTS", {
        "web": {
            "resolve": {"container_runtime": "docker", "container_name": "web", "container_label": {"app": "web"}},
            "exposure": {"public": {"tcp": {"ports": [18080]}}},
        }
    })
    monkeypatch.setattr(cfg, "ZONES", {"public": {"interfaces": []}})
    endpoint = RuntimeEndpoint(
        "tcp", "0.0.0.0", 18080, "wildcard", "public", "docker:" + "a" * 12, "exact", "docker-inspect",
        "docker", "a" * 64, "web", {"app": "web"},
    )

    decisions = policy.resolve_exposure_decisions(ObservedState(endpoints=[endpoint]))

    assert decisions[0].action == "allow"
    assert decisions[0].subject == "web"


def test_container_approval_writes_runtime_resolver() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        config_path = root / "config.toml"
        store_path = root / "run" / "approval.json"
        config_path.write_text("[zones.public]\ninterfaces = []\n[subjects.web]\n")
        request = approvals.create_request(
            store_path,
            config_path,
            subject="web",
            zone="public",
            protocol="tcp",
            ports=[18080],
            reason="publish container service",
            container_runtime="docker",
            container_name="web",
        )

        approvals.approve_request(store_path, config_path, request["id"], actor="approver")

        text = config_path.read_text()
        assert 'container_runtime = "docker"' in text
        assert 'container_name = "web"' in text


def test_runtime_does_not_publish_stale_requested_or_host_network_bindings(monkeypatch):
    bindings = {"8080/tcp": [{"HostIp": "::", "HostPort": "18080"}]}
    record = {"HostConfig": {"PortBindings": bindings}, "NetworkSettings": {"Ports": {}}}
    assert discovery._container_port_bindings(record) == []
    record["NetworkSettings"]["Ports"] = bindings
    assert discovery._container_port_bindings(record) == [("tcp", 18080, "::", 8080)]
    record["HostConfig"]["NetworkMode"] = "host"
    assert discovery._container_port_bindings(record) == []
    monkeypatch.setattr(cfg, "DISCOVERY_EXCLUDE_PORTS", {18080})
    identity = discovery.ContainerIdentity("docker", "a" * 64, "web", {}, "::")
    state = discovery._append_published_container_endpoints(ObservedState(), {("tcp", 18080): [identity]})
    assert not state.endpoints and not state.tcp and not state.publication_deadlines


def test_runtime_listing_reuse_never_renews_publication(monkeypatch):
    record = {"Id": "a" * 64, "Name": "web", "State": {"Running": True},
              "NetworkSettings": {"Ports": {"80/tcp": [{"HostPort": 18080}]}}}
    clock = [100.0]
    monkeypatch.setattr(discovery, "_CONTAINER_METADATA_UNTIL", 0.0)
    monkeypatch.setattr(discovery, "_CONTAINER_LISTING_REUSED", False)
    monkeypatch.setattr(discovery, "_CONTAINER_PORTS", {})
    monkeypatch.setattr(discovery, "_CONTAINER_BY_ID", {})
    monkeypatch.setattr(discovery, "_container_inspect", lambda name: [record] if name == "docker" else [])
    monkeypatch.setattr(discovery, "_endpoint_zone", lambda *_a, **_k: "public")
    monkeypatch.setattr(discovery.time, "monotonic", lambda: clock[0])

    def inventory():
        ports, _ = discovery._container_metadata()
        return discovery._append_published_container_endpoints(ObservedState(), ports)

    first = inventory()
    assert first.publication_deadlines[("tcp", 18080)] == 115_000_000_000
    clock[0] = 104.0
    assert inventory().publication_deadlines == first.publication_deadlines
    discovery.invalidate_publications()
    assert inventory().publication_deadlines[("tcp", 18080)] == 119_000_000_000
    record["State"]["Running"] = False
    clock[0] = 110.0
    assert not inventory().endpoints


def test_reservation_requires_a_matching_runtime_not_a_process_name(monkeypatch):
    group = ("tcp", 18080)
    cid = "b" * 64
    pod = discovery.ContainerIdentity("podman", cid, "web", {}, "0.0.0.0", monitor_pid=401)
    monkeypatch.setattr(discovery, "_CONTAINER_PORTS", {group: [pod]})
    monkeypatch.setattr(discovery, "_pid_comm", lambda _: "conmon")
    monkeypatch.setattr(discovery, "_runtime_executable", lambda _: "other")
    monkeypatch.setattr(Path, "read_bytes", lambda _: b"conmon\0-c\0" + cid.encode() + b"\0")
    assert not discovery._reserved_by_runtime(401, group, ("::",))
    monkeypatch.setattr(discovery, "_runtime_executable", lambda _: "conmon")
    assert not discovery._reserved_by_runtime(402, group, ("::",))
    assert discovery._reserved_by_runtime(401, group, ("::",))
    monkeypatch.setattr(Path, "read_bytes", lambda _: b"conmon\0-c\0wrong\0")
    assert not discovery._reserved_by_runtime(401, group, ("::",))


def test_proxy_requires_the_real_daemon_parent_and_both_ends_of_the_binding(monkeypatch):
    group = ("tcp", 18080)
    identity = discovery.ContainerIdentity("docker", "b" * 64, "web", {}, "0.0.0.0",
                                           target_port=80, target_ips=("198.18.0.3",))
    monkeypatch.setattr(discovery, "_CONTAINER_PORTS", {group: [identity]})
    executables = {141: "dockerd", 142: "docker-proxy"}
    monkeypatch.setattr(discovery, "_runtime_executable", executables.get)
    monkeypatch.setattr(Path, "read_text", lambda _: "Name: docker-proxy\nPPid:\t141\n")
    args = "docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 18080 -container-ip 198.18.0.3 -container-port 80"
    monkeypatch.setattr(Path, "read_bytes", lambda _: args.replace(" ", "\0").encode())
    assert discovery._reserved_by_runtime(141, group, ("0.0.0.0",))
    assert discovery._reserved_by_runtime(142, group, ("0.0.0.0",))
    assert not discovery._reserved_by_runtime(142, group, ("::",))
    args = args.replace("198.18.0.3", "198.18.0.4")
    assert not discovery._reserved_by_runtime(142, group, ("0.0.0.0",))
    args = args.replace("198.18.0.4", "198.18.0.3")
    executables[141] = "other"
    assert not discovery._reserved_by_runtime(142, group, ("0.0.0.0",))
