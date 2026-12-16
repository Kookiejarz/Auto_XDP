"""TOML defaults, reloads and validation for the established TCP cache."""

import pytest

from auto_xdp import config as cfg
from tests.python.support import REPO_ROOT


@pytest.mark.parametrize("path", ["config.toml", "auto_xdp/default_config.toml"])
def test_tcp_cache_templates_match_missing_section_defaults(path, monkeypatch):
    raw = cfg.load_toml_config(str(REPO_ROOT / path), strict=True)
    assert raw["xdp"]["tcp_cache"] == {"enabled": True, "slots_per_cpu": 256, "reply_hints": True}
    # Removing the section on reload must not retain the last published settings.
    monkeypatch.setattr(cfg, "XDP_TCP_CACHE_ENABLED", False)
    monkeypatch.setattr(cfg, "XDP_TCP_CACHE_SLOTS_PER_CPU", 4096)
    monkeypatch.setattr(cfg, "XDP_TCP_CACHE_REPLY_HINTS", False)
    for candidate in (raw, {}, {"xdp": {"tcp_cache": {}}}):
        snapshot = cfg.parse_toml_config(candidate)
        assert snapshot.XDP_TCP_CACHE_ENABLED is True
        assert snapshot.XDP_TCP_CACHE_SLOTS_PER_CPU == 256
        assert snapshot.XDP_TCP_CACHE_REPLY_HINTS is True


@pytest.mark.parametrize("slots", [256, 512, 1024, 2048, 4096, "auto"])
def test_tcp_cache_capacity_and_independent_flags(slots):
    for flag in ("enabled", "reply_hints"):
        snapshot = cfg.parse_toml_config({"xdp": {"tcp_cache": {flag: False, "slots_per_cpu": slots}}})
        assert snapshot.XDP_TCP_CACHE_SLOTS_PER_CPU == slots
        assert snapshot.XDP_TCP_CACHE_ENABLED is (flag != "enabled")
        assert snapshot.XDP_TCP_CACHE_REPLY_HINTS is (flag != "reply_hints")


def test_tcp_cache_auto_and_fixed_toml_snapshots_are_independent():
    raw = cfg.tomllib.loads('[xdp.tcp_cache]\nslots_per_cpu = "auto"')
    auto = cfg.parse_toml_config(raw)
    raw["xdp"]["tcp_cache"]["slots_per_cpu"] = 1024
    fixed = cfg.parse_toml_config(raw)
    assert auto.XDP_TCP_CACHE_SLOTS_PER_CPU == "auto"
    assert fixed.XDP_TCP_CACHE_SLOTS_PER_CPU == 1024


@pytest.mark.parametrize("table", [False, "on", [], 256])
def test_tcp_cache_requires_tables(table):
    with pytest.raises(ValueError, match="xdp must be a table"):
        cfg.parse_toml_config({"xdp": table})
    with pytest.raises(ValueError, match=r"xdp\.tcp_cache must be a table"):
        cfg.parse_toml_config({"xdp": {"tcp_cache": table}})


@pytest.mark.parametrize("option,value", [
    *((key, value) for key in ("enabled", "reply_hints") for value in (0, 1, "false", [], {})),
    *(("slots_per_cpu", value) for value in (
        False, -1, 0, 128, 257, 8192, "512", 256.0, [], {}, "AUTO", "auto ", " auto", "automatic",
    )),
])
def test_invalid_tcp_cache_setting_is_not_published(option, value):
    before = cfg.snapshot_config()
    with pytest.raises(ValueError, match=rf"xdp\.tcp_cache\.{option}"):
        cfg.apply_toml_config({"xdp": {"tcp_cache": {option: value}}})
    assert cfg.snapshot_config() == before
