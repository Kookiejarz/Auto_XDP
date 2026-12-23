"""The controller alone applies a saved module revision to the current generation."""
from __future__ import annotations

from contextlib import nullcontext
import copy
from unittest import mock

import pytest

from auto_xdp import config as cfg, syncer
from auto_xdp.admin import config_file
from auto_xdp.state import AppliedState, ApplyResult, DesiredState, ObservedState, ReconcilePlan

pytestmark = pytest.mark.component


def confirmed():
    evidence = dict.fromkeys(("sync_run_cfg", "_tcp_policy_map", "runtime_config"), "confirmed")
    return ApplyResult(plan=ReconcilePlan(), applied=AppliedState(evidence=evidence))


@pytest.mark.parametrize("mode", ["blacklist", "whitelist", "off"])
def test_minecraft_live_overlay_retains_other_settings_and_needs_no_cookie(controller, monkeypatch, mode):
    backend, path, _, pin = controller
    subjects = {"paper": {"protection": {"profile": "minecraft"}}}
    monkeypatch.setattr(cfg, "SUBJECTS", subjects)
    monkeypatch.setattr(cfg, "SYNCOOKIE_ENABLED", False)
    monkeypatch.setattr(cfg, "MINECRAFT_ASN", cfg.minecraft_asn.Policy("paper", "blacklist", (64497,)))
    doc = config_file.read_snapshot(path)
    doc.data["modules"]["minecraft"] = {
        "enabled": True, "subject": "paper", "asn_mode": mode, "asns": "64496",
        "draft": {"asns": "64498"},
    }
    revision = doc.save()

    def apply(candidate):
        assert cfg.MINECRAFT_ASN.asns == (64497,)
        assert not candidate.SYNCOOKIE_ENABLED and candidate.SYNCOOKIE_ACTIVATION_PERCENT == 90
        assert candidate.SUBJECTS == subjects and candidate.BPF_PIN_DIR == str(pin)
        result = confirmed()
        del result.applied.evidence["sync_run_cfg"]
        result.applied.evidence["tcp_profile_map"] = "confirmed"
        return {"apply_result": result}

    syncer._update_module(backend, path, revision, pin, apply, mock.Mock(), module="minecraft-asn")
    expected = None if mode == "off" else cfg.minecraft_asn.Policy("paper", mode, (64496,))
    assert cfg.snapshot_config().MINECRAFT_ASN == expected
    syncer.module_runtime.syncookie_binding.assert_not_called()


def test_minecraft_hot_update_cannot_create_or_change_a_grant(controller, monkeypatch):
    backend, path, _, pin = controller
    monkeypatch.setattr(cfg, "SUBJECTS", {"paper": {"protection": {}}})
    doc = config_file.read_snapshot(path)
    doc.data["modules"]["minecraft"] = {
        "enabled": True, "subject": "paper", "asn_mode": "blacklist", "asns": "64496",
    }
    revision = doc.save()
    apply = mock.Mock()
    with pytest.raises(ValueError, match="already be active"):
        syncer._update_module(backend, path, revision, pin, apply, mock.Mock(), module="minecraft-asn")
    apply.assert_not_called()


@pytest.fixture
def controller(monkeypatch, tmp_path):
    pin = (tmp_path / "pins").resolve()
    path = tmp_path / "config.toml"
    # Preserve aliases held by the original process while exercising publication.
    for name in cfg._COOKIE_PARAMETERS:
        monkeypatch.setattr(cfg, name, copy.deepcopy(getattr(cfg, name)))
    monkeypatch.setattr(cfg, "POLICY_MODE", "enforce")
    monkeypatch.setattr(cfg, "BPF_PIN_DIR", str(pin))
    monkeypatch.setattr(cfg, "SYNCOOKIE_RUNTIME_CFG_MAP_PATH", str(pin / "sync_run_cfg"))
    monkeypatch.setattr(cfg, "SYNCOOKIE_ENABLED", True)
    monkeypatch.setattr(cfg, "SYNCOOKIE_ACTIVATION_PERCENT", 90)
    monkeypatch.setattr(cfg, "_SYNCOOKIE_BY_PORT", {22: "always"})
    monkeypatch.setattr(cfg, "ICMP_REPLY_ENABLED", False)
    monkeypatch.setattr(cfg, "TRUSTED_SRC_IPS", {"192.0.2.8": "cli"})
    revision = config_file.write_toml(path, {
        "policy": {"mode": "enforce"},
        "modules": {
            "icmp": {"enabled": True},
            "syncookie": {"enabled": True, "activation_percent": 65, "adaptive": False,
                          "default_mode": "off", "by_proc": {"web": "always"},
                          "port_rate_by_port": {"443": 0}, "draft": {"activation_percent": 67}},
        },
        "xdp": {"bpf_pin_dir": "/unpublished", "runtime": {"icmp_rate_pps": 222}},
    })
    backend = mock.Mock(spec=syncer.XdpBackend)
    backend.name = "xdp"
    backend.is_stale.return_value = False
    backend.reconcile.side_effect = lambda *args: confirmed()
    backend.verify_kernel_state.return_value = 0
    backend.poll_tcp_cache.return_value = False
    binding = mock.Mock(return_value=(13, 17))
    monkeypatch.setattr(syncer.module_runtime, "syncookie_binding", binding)
    monkeypatch.setattr(syncer.syncookie, "_read_sysctl", lambda: 1)
    monkeypatch.setattr(syncer.syncookie, "probe_reqsk_handoff_environment", lambda: (True, ""))
    return backend, path, revision, pin


@pytest.mark.parametrize("swapped", [False, True])
def test_module_update_uses_current_watcher_and_survives_ordinary_reconcile(controller, monkeypatch, swapped):
    backend, path, revision, pin = controller
    alias = cfg._SYNCOOKIE_BY_PORT
    monkeypatch.setenv("RUN_STATE_DIR", str(path.parent))
    receiver = mock.Mock()
    monkeypatch.setattr(syncer, "NotificationReceiver", lambda *a, **kw: receiver)
    reopened = mock.Mock(spec=syncer.XdpBackend, name="replacement")
    reopened.name = "xdp"
    reopened.reconcile.return_value = confirmed()
    monkeypatch.setattr(syncer, "open_backend", mock.Mock(side_effect=[backend, reopened]))
    monkeypatch.setattr(syncer, "observe_system_state", lambda **kw: ObservedState())
    monkeypatch.setattr(syncer, "resolve_desired_state", lambda observed, config: DesiredState(config=config))
    monkeypatch.setattr(syncer.module_control, "listen", lambda directory: nullcontext(mock.Mock(pending=None)))
    answers = []
    def deliver(server, apply):
        if swapped:
            backend.is_stale.return_value = True
            with pytest.raises(RuntimeError, match="generation"):
                apply(revision, pin)
            return
        answers.append(apply(revision, pin))
    monkeypatch.setattr(syncer.module_control, "poll", deliver)
    receiver.wait.side_effect = [None if swapped else mock.Mock(first_seen=1, last_seen=1, immediate=True),
                                 KeyboardInterrupt()]
    syncer.watch(False, "xdp", str(path), monotonic=lambda: 1.0)
    if swapped:
        backend.reconcile.assert_called_once()
        backend.close.assert_called_once()
        reopened.reconcile.assert_called_once()
        assert reopened.reconcile.call_args.args[0].config.SYNCOOKIE_ACTIVATION_PERCENT == 90
        assert cfg.SYNCOOKIE_ACTIVATION_PERCENT == 90
        return
    assert answers == ["SYN Cookie parameters updated live (XDP 13, TC 17)."]
    syncer.open_backend.assert_called_once()
    assert [call.args[0].config.SYNCOOKIE_ACTIVATION_PERCENT for call in backend.reconcile.call_args_list] == [90, 65, 65]
    assert cfg._SYNCOOKIE_BY_PORT is alias and not alias
    assert cfg._SYNCOOKIE_BY_PROC == {"web": "always"}
    assert cfg._SYNCOOKIE_PORT_RATE_BY_PORT == {443: 0}
    assert not cfg.SYNCOOKIE_ADAPTIVE and cfg.SYNCOOKIE_DEFAULT_MODE == "off"
    assert not cfg.ICMP_REPLY_ENABLED and cfg.TRUSTED_SRC_IPS == {"192.0.2.8": "cli"}
    assert cfg.BPF_PIN_DIR == str(pin) and cfg.SYNCOOKIE_RUNTIME_CFG_MAP_PATH == str(pin / "sync_run_cfg")
    assert config_file.read_snapshot(path).revision == revision


@pytest.mark.parametrize("reason", ["disabled", "revision", "pin", "stale", "nat", "sysctl", "missing", "audit"])
def test_module_preflight_requires_live_generation(controller, monkeypatch, reason):
    backend, path, revision, pin = controller
    if reason == "disabled":
        monkeypatch.setattr(cfg, "SYNCOOKIE_ENABLED", False)
    elif reason == "revision":
        revision = "0" * 64
    elif reason == "pin":
        pin = pin.parent
    elif reason == "stale":
        backend.is_stale.return_value = True
    elif reason == "nat":
        monkeypatch.setattr(syncer.syncookie, "probe_reqsk_handoff_environment", lambda: (False, "NAT"))
    elif reason == "sysctl":
        monkeypatch.setattr(syncer.syncookie, "_read_sysctl", lambda: 0)
    elif reason == "missing":
        syncer.module_runtime.syncookie_binding.return_value = None
    elif reason == "audit":
        monkeypatch.setattr(cfg, "POLICY_MODE", "audit")
    apply = mock.Mock()
    with pytest.raises((RuntimeError, ValueError)):
        syncer._update_module(backend, path, revision, pin, apply, mock.Mock(), module="syncookie")
    apply.assert_not_called()
    assert cfg.SYNCOOKIE_ACTIVATION_PERCENT == 90


@pytest.mark.parametrize("fault", ["map", "binding", "revision", "exception", "rollback"])
def test_failed_update_restores_previous_snapshot_and_preserves_newer_disk_edit(controller, fault):
    backend, path, revision, pin = controller
    attempts = []
    retry = mock.Mock()
    if fault == "binding":
        syncer.module_runtime.syncookie_binding.side_effect = [(13, 17), (13, 18)]
    def apply(snapshot):
        attempts.append(snapshot.SYNCOOKIE_ACTIVATION_PERCENT)
        assert cfg.SYNCOOKIE_ACTIVATION_PERCENT == 90
        result = confirmed()
        if len(attempts) == 1:
            if fault == "revision":
                path.write_text("# newer edit\n")
            elif fault in {"map", "rollback"}:
                result.applied.evidence["sync_run_cfg"] = "unknown"
            elif fault == "exception":
                raise OSError("readback failed")
        elif fault == "rollback":
            result.unconfirmed["sync_run_cfg"] = "map unavailable"
        return {"apply_result": result}
    message = "Retry scheduled" if fault == "rollback" else "Previous live policy restored"
    with pytest.raises(RuntimeError, match=message) as failed:
        syncer._update_module(backend, path, revision, pin, apply, retry, module="syncookie")
    assert attempts == [65, 90]
    assert retry.call_count == int(fault == "rollback")
    assert cfg._SYNCOOKIE_BY_PORT == {22: "always"} and cfg.SYNCOOKIE_ACTIVATION_PERCENT == 90
    if fault == "revision":
        assert "Configuration changed during activation" in str(failed.value)
        assert "no changes saved" not in str(failed.value)
        assert path.read_text() == "# newer edit\n"
