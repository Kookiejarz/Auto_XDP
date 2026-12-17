"""Only the module namespace drives managed protection; drafts stay inactive."""
from pathlib import Path

import pytest

from auto_xdp import config
from auto_xdp.admin import config_file
from auto_xdp.backends.nftables import NftablesBackend
from auto_xdp.policy import _xdp_runtime_config
from auto_xdp.state import DesiredState, project_endpoint_policies


def test_module_settings_and_overrides_are_read_from_the_new_namespace():
    values = config.parse_toml_config({"modules": {
        "icmp": {"enabled": True},
        "syncookie": {"enabled": True, "default_mode": "always",
                      "by_port": {"443": "auto"}, "port_rate_by_port": {"443": 5000}},
    }})
    assert values.ICMP_REPLY_ENABLED and values.SYNCOOKIE_ENABLED
    assert values.SYNCOOKIE_DEFAULT_MODE == "always"
    assert values._SYNCOOKIE_BY_PORT == {443: "auto"}
    assert values._SYNCOOKIE_PORT_RATE_BY_PORT == {443: 5000}


def test_drafts_do_not_enable_or_change_running_protection():
    values = config.parse_toml_config({"modules": {
        "icmp": {"draft": {"enabled": True}},
        "syncookie": {"enabled": True, "default_mode": "auto",
                      "draft": {"enabled": False, "default_mode": "always"}},
    }})
    assert not values.ICMP_REPLY_ENABLED
    assert values.SYNCOOKIE_ENABLED and values.SYNCOOKIE_DEFAULT_MODE == "auto"


@pytest.mark.parametrize("section", ["icmp", "syncookie", "handler_settings"])
@pytest.mark.parametrize("with_new", [False, True])
def test_retired_sections_are_rejected_even_when_new_config_is_also_present(section, with_new):
    data = {section: {"enabled": True}}
    if with_new:
        data["modules"] = {"icmp": {"enabled": False}}
    before = config.snapshot_config()
    with pytest.raises(ValueError, match="Unsupported module configuration"):
        config.apply_toml_config(data)
    assert config.snapshot_config() == before


@pytest.mark.parametrize("data", [
    {"modules": []}, {"modules": {"icmp": True}},
    {"modules": {"icmp": {"enabled": "true"}}},
    {"modules": {"syncookie": {"enabled": 1}}},
    {"modules": {"custom": {"draft": []}}},
    {"modules": {"custom": {"draft": {"enabled": "false"}}}},
])
def test_malformed_module_configuration_is_rejected(data):
    with pytest.raises(ValueError, match="modules"):
        config.parse_toml_config(data)


@pytest.mark.parametrize("module,option", [("icmp", "enable"), ("syncookie", "port_rat_default")])
@pytest.mark.parametrize("draft", [False, True])
def test_builtin_unknown_fields_are_rejected_even_when_disabled(module, option, draft):
    data = {option: False}
    path = f"modules.{module}."
    if draft:
        data = {"draft": data}
        path += "draft."
    with pytest.raises(ValueError, match=path + option):
        config.module_configs({"modules": {module: data}})


def test_custom_module_options_and_drafts_stay_open():
    custom = {"limit": 5, "by_port": {"tcp": "handler"}, "draft": {"another": True}}
    assert config.module_configs({"modules": {"custom": custom}})["custom"] == custom


@pytest.mark.parametrize("name,value", [
    ("activation_percent", 0), ("activation_percent", 100), ("activation_percent", True),
    ("auto_max_percent", 99), ("auto_max_percent", 10001), ("auto_max_percent", 200.0),
    ("port_rate_default", "100"), ("port_rate_default", -1), ("port_rate_default", 2**32),
    ("invalid_ack_rate_pps", 0), ("invalid_ack_rate_pps", 2**32),
    ("challenge_cooldown_seconds", False), ("challenge_cooldown_seconds", -0.1),
    ("challenge_cooldown_seconds", float("inf")), ("challenge_cooldown_seconds", float("nan")),
    ("challenge_cooldown_seconds", 2**64 / 1e9), ("challenge_cooldown_seconds", 1e-10),
])
def test_invalid_syncookie_scalar_is_rejected(name, value):
    with pytest.raises(ValueError, match=f"modules.syncookie.{name}"):
        config.parse_toml_config({"modules": {"syncookie": {name: value}}})


@pytest.mark.parametrize("scope,key", [("port", "443"), ("proc", "nginx"), ("service", "https")])
@pytest.mark.parametrize("value", ["invalid", "0", False, 0.5, 1.0, -1, 2**32, float("nan"), float("inf")])
def test_bad_syncookie_rate_override_cannot_disable_challenges(scope, key, value):
    name = f"port_rate_by_{scope}"
    with pytest.raises(ValueError, match=f"modules.syncookie.{name}.{key}"):
        config.parse_toml_config({"modules": {"syncookie": {name: {key: value}}}})


@pytest.mark.parametrize("name,value", [("by_port", "auto"), ("port_rate_by_port", 42)])
@pytest.mark.parametrize("key", ["0", "65536", "4_43", "+443", " 443", 443.1, True, "0443"])
def test_invalid_or_duplicate_ports_are_rejected(name, value, key):
    with pytest.raises(ValueError, match=f"modules.syncookie.{name}"):
        config.parse_toml_config({"modules": {"syncookie": {name: {"443": value, key: value}}}})


def test_syncookie_valid_limits_and_explicit_zero_survive_normalization():
    values = config.parse_toml_config({"modules": {"syncookie": {
        "activation_percent": 99, "auto_max_percent": 10000, "challenge_cooldown_seconds": 0,
        "invalid_ack_rate_pps": 2**32 - 1, "port_rate_default": 0,
        "port_rate_by_port": {"1": 0, "65535": 2**32 - 1},
        "port_rate_by_service": {"https": 0}, "port_rate_by_proc": {"nginx": 0},
        "by_service": {"ssh": "ALWAYS"}, "by_proc": {"nginx": "off"},
    }}})
    assert values.SYNCOOKIE_ACTIVATION_PERCENT == 99 and values.SYNCOOKIE_AUTO_MAX_PERCENT == 10000
    assert values.SYNCOOKIE_CHALLENGE_COOLDOWN_SECONDS == values.SYNCOOKIE_PORT_RATE_DEFAULT == 0
    assert values.SYNCOOKIE_INVALID_ACK_RATE_PPS == 2**32 - 1
    assert values._SYNCOOKIE_PORT_RATE_BY_PORT == {1: 0, 65535: 2**32 - 1}
    assert values._SYNCOOKIE_PORT_RATE_BY_SERVICE == {"https": 0}
    assert values._SYNCOOKIE_PORT_RATE_BY_PROC == {"nginx": 0}
    assert values._SYNCOOKIE_BY_SERVICE == {"ssh": "always"}
    assert values._SYNCOOKIE_BY_PROC == {"nginx": "off"}


def test_invalid_draft_in_toml_is_rejected_before_publish(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[modules.syncookie.draft.port_rate_by_port]\n"443" = -1\n')
    before = config.snapshot_config()
    with pytest.raises(ValueError, match="modules.syncookie.draft.port_rate_by_port.443"):
        config.apply_toml_config(config.load_toml_config(str(path), strict=True))
    assert config.snapshot_config() == before


@pytest.mark.parametrize("name,value", [
    ("icmp_burst_packets", 0), ("icmp_burst_packets", 2**64), ("icmp_burst_packets", 1.0),
    ("icmp_burst_packets", True), ("icmp_burst_packets", "10"),
    ("icmp_rate_pps", False), ("icmp_rate_pps", -1), ("icmp_rate_pps", "100"),
    ("icmp_rate_pps", float("nan")), ("icmp_rate_pps", float("inf")),
    ("icmp_rate_pps", 1e9 / 2**64), ("icmp_rate_pps", 5e-324), ("icmp_rate_pps", 1_000_000_001),
])
def test_icmp_limits_must_fit_the_runtime_abi(name, value):
    with pytest.raises(ValueError, match=f"xdp.runtime.{name}"):
        config.parse_toml_config({"xdp": {"runtime": {name: value}}})


def test_icmp_zero_rate_uses_kernel_default_for_both_backends(caplog):
    values = config.parse_toml_config({"xdp": {"runtime": {"icmp_rate_pps": 0}}})
    assert values.XDP_ICMP_RATE_PPS == 100
    assert _xdp_runtime_config(config=values)[4] == 10_000_000
    assert "xdp.runtime.icmp_rate_pps" in caplog.text
    backend = NftablesBackend.__new__(NftablesBackend)
    backend._config = values
    target, _ = project_endpoint_policies(DesiredState(config=values))
    rules = backend._render_ruleset(target, replace=False)
    assert rules.count("echo-request limit rate over 100/second burst 100 packets counter drop") == 2


@pytest.mark.parametrize("pps,interval", [(0.5, 2_000_000_000), (1_000_000_000, 1)])
def test_valid_icmp_limits_survive_runtime_conversion(pps, interval):
    values = config.parse_toml_config({"xdp": {"runtime": {
        "icmp_rate_pps": pps, "icmp_burst_packets": 2**64 - 1,
    }}})
    assert _xdp_runtime_config(config=values)[3:5] == (2**64 - 1, interval)


@pytest.mark.parametrize("name", ["config.toml", "auto_xdp/default_config.toml"])
def test_shipped_templates_use_current_module_config(name):
    data = config_file.load_toml(Path(__file__).resolve().parents[2] / name)
    assert {"icmp", "syncookie"} <= config.module_configs(data).keys()
    config.parse_toml_config(data)


def test_installer_and_packaged_templates_are_one_configuration():
    # The installer seeds /etc from the repository copy; `axdp config init`
    # uses the packaged one. A host must get the same firewall either way.
    root = Path(__file__).resolve().parents[2]
    assert (root / "config.toml").read_bytes() == (root / "auto_xdp/default_config.toml").read_bytes()
    settings = config.parse_toml_config(config_file.load_toml(root / "config.toml"))
    # Packet-event telemetry is on unless an operator opts into under-attack mode.
    assert not settings.ISATTACK_MODE and settings.DROP_EVENTS_ENABLED
