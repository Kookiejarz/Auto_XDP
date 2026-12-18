"""Temporary protocol/port closures made before complete listener discovery."""
import os
import struct
import subprocess
from unittest.mock import Mock

import pytest

from auto_xdp import config as cfg
from auto_xdp.backends import nftables, xdp
from auto_xdp.bpf import maps
from auto_xdp.state import DesiredState, EndpointPolicy, project_endpoint_policies
from test_bpf_closed_maps import install, u32


def scope(proto, port, iface=0, family=2):
    return struct.pack("=IHBB16s", iface, port, proto, family, bytes(16))


@pytest.fixture
def live_maps(tmp_path, monkeypatch):
    kernel = install(monkeypatch, tmp_path)
    monkeypatch.setattr(xdp, "obj_get", kernel.obj_get)
    monkeypatch.setattr(xdp, "map_id", kernel.map_id)
    tcp = kernel.pin("tcp", 4, 4)
    epoch = kernel.pin("epoch", 4, 8, {u32(0): u32(42, 0)})
    scopes = kernel.pin("scopes", 24, 4, {
        scope(6, 80): u32(1), scope(6, 80, 3, 10): u32(1), scope(6, 80, 2): u32(0),
        scope(6, 22): u32(1), scope(17, 80): u32(1), scope(132, 88): u32(1),
    })
    backend = xdp.XdpBackend.__new__(xdp.XdpBackend)
    backend._config = cfg.ConfigSnapshot({"TCP_MAP_PATH": tcp})
    backend.tcp_map = maps.BpfArrayMap(tcp)
    backend.endpoint_map = maps.BpfEndpointScopeMap(scopes, epoch_path=epoch)
    kernel.requests.clear()
    try:
        yield backend, kernel
    finally:
        backend.endpoint_map.close()
        backend.tcp_map.close()


def test_suspend_all_target_scopes_invalidates_tcp_before_writes(live_maps):
    backend, kernel = live_maps
    backend.suspend_admission(set())
    assert not kernel.requests
    backend.suspend_admission({("tcp", 80), ("sctp", 88)})
    assert backend.endpoint_map.active() == {
        scope(6, 80): 0, scope(6, 80, 3, 10): 0, scope(6, 80, 2): 0,
        scope(6, 22): 1, scope(17, 80): 1, scope(132, 88): 0,
    }
    assert backend.endpoint_map.verify() == 0
    assert [name for name, cmd in kernel.requests if cmd == maps.BPF_MAP_UPDATE_ELEM] == [
        "epoch", "scopes", "epoch", "scopes", "scopes"]
    assert backend.endpoint_map._epoch.get(0) == 0


def test_suspend_includes_new_kernel_grants_without_invalidating_unrelated_tcp(live_maps):
    backend, kernel = live_maps
    backend.suspend_admission({("udp", 80)})
    assert backend.endpoint_map._epoch.get(0) == 1
    kernel.by_path[backend.endpoint_map.path].store[scope(17, 80, 4)] = u32(1)
    backend.suspend_admission({("udp", 80)})
    assert backend.endpoint_map.active()[scope(17, 80, 4)] == 0


@pytest.mark.parametrize("name", ["tcp", "scopes", "epoch"])
def test_suspend_refuses_stale_descriptors(live_maps, name, tmp_path):
    backend, kernel = live_maps
    os.unlink(tmp_path / name)
    kernel.pin(name, 4, 4)
    with pytest.raises(RuntimeError, match="stale"):
        backend.suspend_admission({("tcp", 80)})
    assert not kernel.requests


def test_suspend_requires_readback_and_preserves_other_closures(live_maps):
    backend, kernel = live_maps

    def fail_first_write(table, cmd):
        if table.name == "scopes" and cmd == maps.BPF_MAP_UPDATE_ELEM:
            kernel.before_request = None
            raise OSError("denied")

    kernel.before_request = fail_first_write
    with pytest.raises(RuntimeError, match="denied"):
        backend.suspend_admission({("tcp", 80)})
    assert backend.endpoint_map.active()[scope(6, 80, 3, 10)] == 0


def test_suspend_rejects_kernel_drift_on_readback(live_maps):
    backend, kernel = live_maps

    def reenable(table, cmd):
        if table.name == "scopes" and cmd == maps.BPF_MAP_LOOKUP_BATCH:
            table.store[scope(17, 80)] = u32(1)

    kernel.before_request = reenable
    with pytest.raises(RuntimeError, match="readback"):
        backend.suspend_admission({("udp", 80)})


@pytest.fixture
def nft(monkeypatch):
    backend = nftables.NftablesBackend.__new__(nftables.NftablesBackend)
    desired = DesiredState(endpoint_policies={("tcp", "0.0.0.0", 80, "public"): EndpointPolicy(True, "grant")})
    backend._config = desired.config
    projection, _ = project_endpoint_policies(desired)
    backend._remember_desired(projection)
    ruleset = backend._render_ruleset(projection, replace=False)
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=ruleset))
    monkeypatch.setattr(nftables, "_run_nft", run)
    return backend, run, desired


def test_nft_atomic_suspension_is_removed_by_full_reconcile(nft):
    backend, run, desired = nft
    backend.suspend_admission(set())
    run.assert_not_called()
    backend.suspend_admission({("tcp", 80), ("tcp", 443), ("udp", 53), ("sctp", 88)})
    assert run.call_count == 2
    prefix = f"insert rule {desired.config.NFT_FAMILY} {desired.config.NFT_TABLE} endpoint_admission "
    assert run.call_args.kwargs["input_text"].splitlines() == [
        prefix + rule + ' comment "auto_xdp:listener-suspended"' for rule in (
            "tcp dport { 80, 443 } counter drop", "udp dport { 53 } counter drop",
            "sctp dport { 88 } counter drop")]
    assert backend.reconcile(desired, False).successful
    restored = run.call_args.kwargs["input_text"]
    assert "delete table " in restored and "insert rule" not in restored and "tcp dport 80 counter return" in restored


@pytest.mark.parametrize("remove", ["policy_schema_v2", "chain endpoint_admission", "jump endpoint_admission"])
def test_nft_refuses_unowned_or_inactive_endpoint_chain(nft, remove):
    backend, run, _ = nft
    run.return_value.stdout = run.return_value.stdout.replace(remove, "missing")
    with pytest.raises(RuntimeError, match="Cannot verify"):
        backend.suspend_admission({("tcp", 80)})
    assert run.call_count == 1


def test_nft_transaction_failure_propagates(nft):
    backend, run, _ = nft
    run.side_effect = [run.return_value, subprocess.CalledProcessError(1, "nft", stderr="denied")]
    with pytest.raises(RuntimeError, match="denied"):
        backend.suspend_admission({("tcp", 80)})


@pytest.mark.parametrize("group", [("ip", 80), ("tcp", 0), ("udp", 65536)])
def test_invalid_group_does_not_reach_backend(live_maps, nft, group):
    backend, kernel = live_maps
    fallback, run, _ = nft
    for target in (backend, fallback):
        with pytest.raises(RuntimeError, match="Invalid admission group"):
            target.suspend_admission({group})
    run.assert_not_called()
    assert not kernel.requests
