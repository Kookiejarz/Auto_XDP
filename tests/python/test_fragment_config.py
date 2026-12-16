"""IP fragment admission must be an explicit, reloadable XDP setting."""

import pytest

from auto_xdp import config as cfg
from auto_xdp.bpf.maps import XDP_CFG_FLAG_TRACKED_FRAGMENTS
from auto_xdp.state import DesiredState
from test_reconcile_model import xdp_backend


@pytest.mark.parametrize("value", [True, False, 1, "pass", "Tracked", "", [], {}])
def test_invalid_fragment_mode_is_rejected_before_publication(value):
    before = cfg.snapshot_config()
    with pytest.raises(ValueError, match=r"firewall\.ip_fragments"):
        cfg.apply_toml_config({"firewall": {"ip_fragments": value}})
    assert cfg.snapshot_config() == before


@pytest.mark.component
def test_fragment_only_reload_updates_and_clears_the_runtime_bit(tmp_path, monkeypatch):
    monkeypatch.setenv("RUN_STATE_DIR", str(tmp_path / "run"))
    backend = xdp_backend()
    backend._TCP_ECN_SYSCTL = tmp_path / "tcp_ecn"
    backend._TCP_ECN_SYSCTL.write_text("0\n")

    def reconcile(firewall):
        snapshot = cfg.parse_toml_config({
            "firewall": firewall,
            "xdp": {"bpf_pin_dir": str(tmp_path / "pins")},
        })
        result = backend.reconcile(DesiredState(config=snapshot), dry_run=False)
        assert result.successful
        assert result.applied.evidence["runtime_config"] == "confirmed"
        return backend.runtime_config_map.get_cfg_flags()

    baseline = reconcile({})
    assert not baseline & XDP_CFG_FLAG_TRACKED_FRAGMENTS
    assert reconcile({"ip_fragments": "tracked"}) == baseline | XDP_CFG_FLAG_TRACKED_FRAGMENTS
    assert reconcile({"ip_fragments": "drop"}) == baseline
    assert reconcile({"ip_fragments": "tracked"}) == baseline | XDP_CFG_FLAG_TRACKED_FRAGMENTS
    assert reconcile({}) == baseline
