"""Offline configuration, data integrity and publication contracts for MC admission."""
from __future__ import annotations

import gzip
import io
import json
import os
from types import SimpleNamespace
from unittest import mock

import pytest

from auto_xdp import config, minecraft_asn as asn
from auto_xdp.admin import cli, config_file, handler_catalog as catalog, handlers, minecraft_prefixes as source
from auto_xdp.backends.xdp import XdpBackend
from auto_xdp.state import EndpointPolicy


DATA = (
    b"192.0.2.0\t192.0.2.0\t0\tNone\tNot routed\n"
    b"192.0.2.1\t192.0.2.3\t64496\tZZ\tA\n"
    b"192.0.2.4\t192.0.2.7\t64497\tZZ\tB\n"
    b"2001:db8::\t2001:db8::ff\t64496\tZZ\tA\n"
)
POLICY = asn.Policy("paper", "blacklist", (64496,))


@pytest.fixture
def context(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "fchown", lambda *args: None)
    monkeypatch.setattr(os, "chown", lambda *args: None)
    result = catalog.Context(tmp_path / "custom.toml", tmp_path, tmp_path / "custom",
                             tmp_path / "bpffs", tmp_path / "run")
    (tmp_path / "handlers").mkdir()
    config_file.write_toml(result.config, {
        "policy": {"mode": "enforce"},
        "subjects": {"paper": {"resolve": {"process_name": "java"}, "protection": {"profile": "minecraft"},
                               "exposure": {"public": {"tcp": {"ports": [25565]}}}}},
    })
    return result


@pytest.mark.parametrize("value", [True, 1.0, -1, 0, 2**32, "AS123", "1.1", "1,,2", "12,", "1,-2",
                                    "1e4", "６", ["1"], [True], [0], {}, None])
def test_only_unsigned_decimal_numbers(value):
    with pytest.raises(ValueError, match="asns"):
        asn.numbers(value)


def test_policy_off_and_editor_validation(context):
    m = catalog.select(context, "minecraft")
    fields = {field.name: field for field in catalog.fields_for(m)}
    assert fields["asn_mode"].choices == ("off", "blacklist", "whitelist")
    assert fields["asns"].parse(" 64497, 64496 64497 ") == "64496,64497"
    assert asn.numbers(4200000000) == (4200000000,)
    assert asn.numbers([64496, 64496]) == (64496,)
    defaults = catalog.settings(m, config_file.load_toml(context.config))
    assert defaults == {"enabled": True, "subject": "paper", "asn_mode": "off", "asns": ""}
    assert asn.policy(defaults) is None
    for mode in ("blacklist", "whitelist"):
        with pytest.raises(ValueError, match="at least one ASN"):
            catalog.validate(m, {**defaults, "asn_mode": mode})
    with pytest.raises(ValueError, match="asn_mode"):
        asn.policy({"asn_mode": "allow"})
    with pytest.raises(ValueError, match="Unknown Minecraft setting"):
        asn.policy({"asn_mod": "blacklist", "asns": "64496"})
    with pytest.raises(ValueError, match="subject"):
        config.parse_toml_config({"modules": {"minecraft": {
            "subject": "unrelated", "asns": [64496], "asn_mode": "whitelist"}}})


@pytest.mark.component
def test_editor_accepts_digits_and_cycles_both_modes_at_80_columns(context):
    import curses
    from auto_xdp.tui import handler_editor
    from auto_xdp.tui.handlers import HandlerInventory, HandlerRow
    from test_tui_apply import Screen

    module = catalog.select(context, "minecraft")
    row = HandlerRow("PROFILE", 1, 7, module.name, "loaded", module=module)
    keys = [curses.KEY_DOWN, curses.KEY_DOWN, curses.KEY_RIGHT, curses.KEY_RIGHT,
            curses.KEY_DOWN, 10, 27]
    screen = Screen(20, 80, keys=keys)
    handler_editor.edit_handler(screen, row, context, lambda *_: "64497, 64496",
                                observe=lambda: HandlerInventory([row]))
    assert "paper" in screen.line(7)
    assert any("blacklist" in text for text, _ in screen.adds(9))
    assert "whitelist" in screen.line(9)
    assert "64496,64497" in screen.line(11)
    assert "modules" not in config_file.load_toml(context.config)


def test_cli_draft_then_apply_and_disable_without_download(context, monkeypatch):
    args = ["--config", str(context.config), "--install-dir", str(context.install_dir),
            "--handlers-dir", str(context.handlers_dir), "--bpf-pin-dir", str(context.bpf_pin_dir),
            "--run-state-dir", str(context.run_state_dir), "handler"]
    download = mock.Mock(side_effect=AssertionError("unexpected download"))
    monkeypatch.setattr(source.urllib.request, "urlopen", download)
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", lambda ctx: {})
    assert cli.main([*args, "config", "minecraft", "--set", "asn_mode=blacklist",
                     "--set", "asns=64496,64496"]) == 0
    saved = config_file.load_toml(context.config)
    assert config.parse_toml_config(saved).MINECRAFT_ASN is None
    assert saved["modules"]["minecraft"]["draft"]["asns"] == "64496"
    source.database(context.config).write_bytes(gzip.compress(DATA))
    source.database(context.config).chmod(0o600)
    assert cli.main([*args, "apply", "minecraft"]) == 0
    applied = config_file.load_toml(context.config)
    assert config.parse_toml_config(applied).MINECRAFT_ASN == POLICY
    assert applied["subjects"] == saved["subjects"]
    assert "draft" not in applied["modules"]["minecraft"]
    before = context.config.read_bytes()
    assert cli.main([*args, "apply", "minecraft", "--set", "asns=64498"]) == 1
    assert context.config.read_bytes() == before
    source.database(context.config).unlink()
    assert cli.main([*args, "apply", "minecraft", "--set", "asn_mode=off"]) == 0
    disabled = config_file.load_toml(context.config)
    assert config.parse_toml_config(disabled).MINECRAFT_ASN is None
    assert disabled["subjects"] == saved["subjects"]
    download.assert_not_called()


def test_exact_non_overlapping_dual_stack_ranges_and_refresh(context, monkeypatch):
    path = source.database(context.config)
    response = io.BytesIO(gzip.compress(DATA))
    response.geturl = lambda: source.SOURCE
    response.status = 200
    download = mock.Mock(return_value=response)
    monkeypatch.setattr(source.urllib.request, "urlopen", download)
    source.prepare(context.config, POLICY)
    source.prepare(context.config, POLICY)
    download.assert_called_once_with(mock.ANY, timeout=15)
    request = download.call_args.args[0]
    assert request.full_url == source.SOURCE and request.get_header("User-agent").startswith("Auto-XDP/")
    assert source.prefixes(path, POLICY) == {4: ["192.0.2.1/32", "192.0.2.2/31"], 6: ["2001:db8::/120"]}
    assert source.prefixes(path, asn.Policy("paper", "whitelist", (64497,))) == {4: ["192.0.2.4/30"], 6: []}
    assert source.prefixes(path, asn.Policy("paper", "whitelist", (64496, 64497)))[4][-1] == "192.0.2.4/30"
    initial = source.identity(context.config, POLICY, (123,))
    assert initial != source.identity(context.config, POLICY, (124,))
    assert initial != source.identity(context.config, asn.Policy("paper", "whitelist", (64496,)), (123,))
    os.utime(path, (1, 1))
    assert initial != source.identity(context.config, POLICY, (123,))
    download.side_effect = TimeoutError("offline")
    with pytest.raises(RuntimeError, match="offline"):
        source.prepare(context.config, POLICY)
    assert gzip.decompress(path.read_bytes()) == DATA
    assert not list(context.config.parent.glob(".ip2asn-*"))


@pytest.mark.parametrize("blob", [
    b"not a gzip", gzip.compress(DATA)[:-7], gzip.compress(b""),
    gzip.compress(DATA + DATA), gzip.compress(DATA.replace(b"::ff", b"::xxx")),
    gzip.compress(DATA.split(b"2001:")[0]), gzip.compress(DATA.replace(b"64496", b"0")),
])
def test_bad_download_keeps_last_known_database(context, monkeypatch, blob):
    path = source.database(context.config)
    previous = gzip.compress(DATA)
    path.write_bytes(previous)
    path.chmod(0o600)
    os.utime(path, (1, 1))
    response = io.BytesIO(blob)
    response.geturl = lambda: source.SOURCE
    response.status = 200
    monkeypatch.setattr(source.urllib.request, "urlopen", lambda *a, **kw: response)
    with pytest.raises(RuntimeError):
        source.prepare(context.config, POLICY)
    assert path.read_bytes() == previous


def test_unsafe_cache_never_used(context):
    path = source.database(context.config)
    path.write_bytes(gzip.compress(DATA))
    path.chmod(0o666)
    with pytest.raises(RuntimeError, match="Unsafe"):
        source.prepare(context.config, POLICY)
    path.chmod(0o600)
    target = path.with_name("external.gz")
    path.rename(target)
    path.symlink_to(target)
    with pytest.raises(RuntimeError, match="Unsafe"):
        source.identity(context.config, POLICY, (123,))


def test_scope_abi_checked_before_readback(tmp_path, monkeypatch):
    lookup = mock.Mock()
    monkeypatch.setattr(handlers, "_pinned_u32_lookup", lookup)
    wrong = handlers.HandlerMapAbi(1, 8, 16, source.MAX_PREFIXES, 1)
    monkeypatch.setattr(handlers, "pinned_handler_map_abi", lambda *_: wrong)
    with pytest.raises(RuntimeError, match="Incompatible Minecraft ASN map"):
        source.check_scope(tmp_path, POLICY, (1,))
    lookup.assert_not_called()


def test_scope_only_follows_selected_subject_and_active_endpoint():
    backend = XdpBackend.__new__(XdpBackend)
    backend._policy_generations = {("public", 25565): ("a", 101), ("vpn", 25565): ("b", 102),
                                   ("public", 25566): ("c", 103), ("public", 25567): ("d", 104)}
    paper = EndpointPolicy(True, "", subject="paper", profile="minecraft")
    projection = SimpleNamespace(config=SimpleNamespace(MINECRAFT_ASN=POLICY), endpoint_policies={
        ("tcp", "::", 25565, "public"): paper,
        ("tcp", "0.0.0.0", 25565, "public"): paper,
        ("tcp", "::", 25565, "vpn"): EndpointPolicy(True, "", subject="other", profile="minecraft"),
        ("tcp", "::", 25566, "public"): EndpointPolicy(False, "", subject="paper", profile="minecraft"),
        ("tcp", "::", 25567, "public"): paper,
    })
    assert backend._minecraft_scope(projection) == (101, 104)
    projection.config.MINECRAFT_ASN = None
    assert backend._minecraft_scope(projection) == ()


def test_staging_failure_cannot_publish_an_unfiltered_handler(tmp_path, monkeypatch):
    table = tmp_path / "tcp_profile_handlers"
    live = tmp_path / "tcp/1"
    live.mkdir(parents=True)
    (live / "prog").write_text("previous")
    swap = mock.Mock()
    monkeypatch.setattr(handlers, "_transactional_handler_pair", swap)
    monkeypatch.setattr(handlers, "_preserved_state_maps", lambda *a: (None, []))
    monkeypatch.setattr(handlers, "handler_object_programs", lambda *a: ("ingress", None))
    monkeypatch.setattr(handlers, "stage_handler_program", lambda *a: None)
    with pytest.raises(RuntimeError, match="incompatible data"):
        handlers.load_handler_object(table, 1, tmp_path / "candidate.o", live, [],
                                     prepare_maps=mock.Mock(side_effect=RuntimeError("incompatible data")))
    swap.assert_not_called()
    assert (live / "prog").read_text() == "previous"
    assert list(live.parent.iterdir()) == [live]


def test_readback_rejects_stale_program_and_empty_scope_is_only_waiting(context, monkeypatch):
    marker = context.run_state_dir / "profile-handlers/tcp/minecraft"
    marker.parent.mkdir(parents=True)
    pin = context.bpf_pin_dir / "profile_handlers/tcp/1/prog"
    pin.parent.mkdir(parents=True)
    pin.touch()
    values = {"enabled": True, "subject": "paper", "asn_mode": "blacklist", "asns": "64496"}
    module = catalog.select(context, "minecraft")
    monkeypatch.setattr(handlers, "pinned_program_id", lambda *_: 77)
    monkeypatch.setattr(handlers, "_pinned_u32_lookup", lambda *_: 77)
    record = {"program_id": 77, "asn_identity": "", "asn_generations": []}
    marker.write_text(json.dumps(record))
    with pytest.raises(RuntimeError, match="does not match"):
        catalog._managed_result(context, module, values, {})
    record["asn_identity"] = source.identity(context.config, POLICY, ())
    marker.write_text(json.dumps(record))
    assert "waiting" in catalog._managed_result(context, module, values, {})


def test_unavailable_live_control_does_not_restart_a_protected_listener(context, monkeypatch):
    pin = context.bpf_pin_dir / "profile_handlers/tcp/1/prog"
    pin.parent.mkdir(parents=True)
    pin.touch()
    context.run_state_dir.mkdir()
    (context.run_state_dir / "backend_settled").write_text("117\n")
    (context.run_state_dir / "backend").write_text("xdp\n")
    source.database(context.config).write_bytes(gzip.compress(DATA))
    source.database(context.config).chmod(0o600)
    monkeypatch.setattr(catalog, "_managed_environment", lambda _: (None, None, {}))
    monkeypatch.setattr(catalog, "_daemon_matches", lambda *a, **kw: True)
    request = mock.Mock(return_value=None)
    restart = mock.Mock(side_effect=AssertionError("restarting loses listener admission"))
    monkeypatch.setattr(catalog.module_control, "request", request)
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", restart)
    with pytest.raises(catalog.ActivationError, match="left running"):
        catalog.configure(context, catalog.select(context, "minecraft"),
                          {"asn_mode": "blacklist", "asns": "64496"}, apply=True)
    request.assert_called_once_with(context.run_state_dir, 117, config_file.read_snapshot(context.config).revision,
                                    context.bpf_pin_dir.resolve(), module="minecraft-asn")
    restart.assert_not_called()
