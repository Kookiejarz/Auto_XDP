"""Contracts for discovery, durable installation and real activation routing."""
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

from auto_xdp.admin import cli, config_file, handler_catalog as catalog, handlers
from auto_xdp.tui.handlers import HandlerCache, collect_handlers


@pytest.fixture
def context(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "chown", lambda *args: None)
    monkeypatch.setattr(os, "fchown", lambda *args: None)
    install = tmp_path / "release"
    (install / "handlers").mkdir(parents=True)
    root = tmp_path / "bpffs"
    root.mkdir()
    return catalog.Context(tmp_path / "config.toml", install, tmp_path / "custom", root, tmp_path / "run")


@pytest.fixture
def compiler(monkeypatch):
    def compile_source(source, proto, output, **kwargs):
        output.mkdir(parents=True, exist_ok=True)
        obj = output / "test.o"
        obj.write_bytes(source.read_bytes() + json.dumps(kwargs.get("defines", {})).encode())
        return obj
    compile_mock = mock.Mock(side_effect=compile_source)
    monkeypatch.setattr(handlers, "compile_handler_source", compile_mock)
    monkeypatch.setattr(handlers, "handler_object_programs", lambda path: ("ingress", None))
    return compile_mock


def write_manifest(path, **overrides):
    data = dict(version=1, id="custom", kind="udp", target=30120,
                fields=[dict(name="limit", label="Packet limit", type="int", define="PACKET_LIMIT", default=10, minimum=1, maximum=100)])
    data.update(overrides)
    path.write_text(json.dumps(data))


def test_icmp_catalog_has_one_managed_entry_and_hides_native_dependency(context):
    sdk = context.install_dir / "handlers"
    for name in ("icmp_handler.c", "icmp_handler.o", "axdp_icmp.c", "axdp_icmp.o", "axdp_icmp.mod.c", "axdp_icmp.mod.o"):
        (sdk / name).touch()
    modules = catalog.discover(context, {})
    icmp = [module for module in modules if module.id == "icmp"]
    assert len(icmp) == 1 and icmp[0].kernel_dependencies == ("axdp_icmp",)
    assert [field.name for field in catalog.fields_for(icmp[0])] == ["enabled"]
    assert not any("axdp_icmp" in module.path for module in modules)
    assert not any(module.id != "icmp" and "icmp_handler" in module.path for module in modules)


@pytest.mark.parametrize("enabled", [False, True])
def test_icmp_apply_uses_managed_runtime_and_both_family_readback(context, monkeypatch, enabled):
    context.config.write_text('[policy]\nmode="enforce"\n')
    module = next(item for item in catalog.discover(context) if item.id == "icmp")
    refresh = mock.Mock(return_value={})
    verify = mock.Mock(return_value=42 if enabled else None)
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", refresh)
    monkeypatch.setattr(catalog.module_runtime, "verify_icmp", verify)
    result = catalog.configure(context, module, {"enabled": enabled}, apply=True)
    assert config_file.load_toml(context.config)["modules"]["icmp"]["enabled"] is enabled
    refresh.assert_called_once_with(context)
    verify.assert_called_once_with(context.bpf_pin_dir, enabled=enabled)
    assert ("IPv4 and IPv6" if enabled else "disabled") in result


def test_icmp_audit_apply_saves_preference_without_claiming_protection(context, monkeypatch):
    context.config.write_text('[policy]\nmode="audit"\n')
    module = next(item for item in catalog.discover(context) if item.id == "icmp")
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", lambda context: {})
    monkeypatch.setattr(catalog.module_runtime, "verify_icmp", lambda *args, **kwargs: pytest.fail("audit readback"))
    result = catalog.configure(context, module, {"enabled": True}, apply=True)
    assert "does not activate" in result
    assert config_file.load_toml(context.config)["modules"]["icmp"]["enabled"] is True


def test_discovery_lists_unloaded_builtins_bare_objects_sources_and_external_config(context):
    sdk = context.install_dir / "handlers"
    (sdk / "gre_handler.c").touch()
    (sdk / "gre_handler.o").touch()
    context.handlers_dir.mkdir()
    (context.handlers_dir / "unusual.o").touch()  # no source/filename heuristics
    (context.handlers_dir / "plain.c").write_text('SEC("xdp") int check(void *p) { return 2; }')
    (context.handlers_dir / "plain.o").touch()
    external = context.config.parent / "external.o"
    external.touch()
    modules = catalog.discover(context, {"port_handlers": {"tcp": {"8080": str(external)}}})
    assert {m.id for m in modules} >= {"gre", "esp", "sctp", "minecraft", "syncookie"}
    assert [Path(m.path).name for m in modules].count("gre_handler.o") == 1
    assert "gre_handler.c" not in [Path(m.path).name for m in modules]
    assert "plain.c" not in [Path(m.path).name for m in modules]
    assert {Path(m.path).name for m in modules} >= {"plain.o", "unusual.o", "external.o"}


def test_manifest_parameters_choose_source_and_reject_malformed_metadata(context):
    context.handlers_dir.mkdir()
    source = context.handlers_dir / "custom.c"
    source.touch()
    source.with_suffix(".o").touch()
    manifest = source.with_suffix(".handler.json")
    write_manifest(manifest)
    module = catalog.select(context, "custom")
    assert module.path == str(source.resolve())
    assert module.fields[0].name == "limit"
    write_manifest(manifest, fields=[dict(name="limit", type="string", default="1", define="LIMIT")])
    invalid = next(m for m in catalog.discover(context) if m.id == "custom")
    assert "int and bool" in invalid.error
    with pytest.raises(ValueError, match="int and bool"):
        catalog.select(context, "custom")


@pytest.mark.parametrize("field,value", [
    (catalog.Field("v", "v", "int", minimum=1), True),
    (catalog.Field("v", "v", "int", minimum=1), 1.5),
    (catalog.Field("v", "v", "number"), "nan"),
    (catalog.Field("v", "v", "number"), "inf"),
    (catalog.Field("v", "v", "int", maximum=10), "11"),
    (catalog.Field("v", "v", "bool"), "perhaps"),
    (catalog.Field("v", "v", choices=("a", "b")), "c"),
    (catalog.Field("v", "v", "json"), "[]"),
])
def test_invalid_parameter_values_fail_before_use(field, value):
    with pytest.raises(ValueError):
        field.parse(value)


def test_install_copies_nested_headers_and_compiles_declared_defaults(context, compiler):
    package = context.config.parent / "package"
    (package / "include").mkdir(parents=True)
    (package / "main.c").write_text('#include "include/options.h"\nint value = PACKET_LIMIT;')
    (package / "include/options.h").write_text("/* options */")
    write_manifest(package / "handler.json", entry="main.c")
    module = catalog.install(context, package)
    assert Path(module.path).read_text().startswith('#include "include/options.h"')
    assert (Path(module.path).parent / "include/options.h").is_file()
    assert compiler.call_args.kwargs["defines"] == {"PACKET_LIMIT": 10}
    assert not context.config.exists()  # installing is not activation
    assert catalog.select(context, module.id).path == module.path
    assert not list((context.handlers_dir / "catalog").glob(".install-*"))
    assert not list((context.handlers_dir / "builds").iterdir())
    with pytest.raises(ValueError, match="already installed"):
        catalog.install(context, package)


def test_install_does_not_require_a_binding_and_survives_source_removal(context, compiler):
    source = context.config.parent / "filter.c"
    source.write_text("int x;")
    module = catalog.install(context, source, kind="tcp")
    source.unlink()
    obj = catalog._prepare_object(context, module, {"enabled": True, "target": 8080})
    assert obj.exists()
    assert Path(module.path).is_file()


def test_install_failure_never_publishes_partial_package(context, compiler):
    source = context.config.parent / "bad.c"
    source.write_text("invalid C")
    compiler.side_effect = RuntimeError("compiler rejected source")
    with pytest.raises(RuntimeError, match="compiler rejected"):
        catalog.install(context, source)
    assert list((context.handlers_dir / "catalog").iterdir()) == []
    assert list((context.handlers_dir / "builds").iterdir()) == []


def test_failed_install_remains_discoverable_with_diagnostics_until_success(context, compiler):
    package = context.config.parent / "external-package"
    package.mkdir()
    source = package / "main.c"
    source.write_text("invalid C")
    write_manifest(package / "handler.json", entry="main.c")
    successful_compile = compiler.side_effect
    compiler.side_effect = RuntimeError("main.c:1:1: error: unknown type name\ninvalid C\n^")
    with pytest.raises(RuntimeError, match="unknown type name"):
        catalog.install(context, package)
    module = catalog.select(context, "custom")
    assert module.path == str(source)
    assert module.build_error.endswith("invalid C\n^")
    assert not module.error and module.fields[0].name == "limit"
    assert not context.config.exists()
    assert list((context.handlers_dir / "catalog").iterdir()) == []
    compiler.side_effect = successful_compile
    source.write_text("int x;")
    installed = catalog.install(context, package)
    assert catalog.select(context, "custom").path == installed.path
    assert not catalog.select(context, "custom").build_error
    assert not list((context.handlers_dir / ".diagnostics").glob("*.json"))


def test_failed_rebuild_preserves_live_binding_and_warning_survives_draft(context, compiler, capsys):
    source = context.config.parent / "custom.c"
    source.write_text("int x;")
    write_manifest(source.with_suffix(".handler.json"))
    module = catalog.install(context, source)
    successful_compile = compiler.side_effect
    with mock.patch.object(handlers, "handler_shared_maps", return_value=[]), \
            mock.patch.object(handlers, "load_handler_object") as activate:
        catalog.configure(context, module, {}, apply=True)
        original = context.config.read_bytes()
        activate.reset_mock()
        compiler.side_effect = RuntimeError("error: expected ';'\nint x\n     ^")
        with pytest.raises(RuntimeError, match="expected"):
            catalog.configure(context, module, {"limit": 50}, apply=True)
        assert context.config.read_bytes() == original
        activate.assert_not_called()
        warning = catalog.select(context, "custom")
        assert warning.build_error and not warning.error
        catalog.configure(context, warning, {"limit": 50})
        assert catalog.select(context, "custom").build_error == warning.build_error
        (context.bpf_pin_dir / "udp_port_handlers").touch()
        def query(*args):
            return [] if args[0] == "-f" else [{"key": 30120, "value": 42}]
        with mock.patch("auto_xdp.tui.handlers._query", side_effect=query):
            inventory = collect_handlers(str(context.bpf_pin_dir), config_file.load_toml(context.config),
                                         HandlerCache(), context=context)
            row = next(row for row in inventory.rows if row.module and row.module.id == "custom")
            assert row.state == "loaded" and row.program_id == 42 and row.module.build_error
            base = ["--config", str(context.config), "--handlers-dir", str(context.handlers_dir),
                    "--install-dir", str(context.install_dir), "--bpf-pin-dir", str(context.bpf_pin_dir)]
            assert cli.main([*base, "handler", "list", "--json"]) == 0
            output = json.loads(capsys.readouterr().out)
            assert next(item for item in output["modules"] if item["id"] == "custom")["build_error"] == warning.build_error
            assert cli.main([*base, "handler", "list"]) == 0
            assert "⚠ last build/check failed" in capsys.readouterr().out
        compiler.side_effect = successful_compile
        catalog.configure(context, warning, {}, apply=True)
        activate.assert_called_once()
        assert not catalog.select(context, "custom").build_error


def test_removed_failure_candidates_and_corrupt_diagnostic_records_do_not_break_discovery(context, compiler):
    source = context.config.parent / "missing.c"
    source.write_text("bad C")
    compiler.side_effect = RuntimeError("bad C")
    with pytest.raises(RuntimeError):
        catalog.install(context, source)
    source.unlink()
    (context.handlers_dir / ".diagnostics/broken.json").write_text("{")
    assert all(module.path != str(source) for module in catalog.discover(context))


def test_failed_install_candidate_can_be_applied_then_reconfigured(context, compiler):
    package = context.config.parent / "external-package"
    package.mkdir()
    (package / "main.c").write_text("bad C")
    write_manifest(package / "handler.json", entry="main.c")
    successful_compile = compiler.side_effect
    compiler.side_effect = RuntimeError("bad C")
    with pytest.raises(RuntimeError):
        catalog.install(context, package)
    compiler.side_effect = successful_compile
    with mock.patch.object(handlers, "handler_shared_maps", return_value=[]), \
            mock.patch.object(handlers, "load_handler_object"):
        catalog.configure(context, catalog.select(context, "custom"), {}, apply=True)
        module = catalog.select(context, "custom")
        assert not module.build_error and module.fields[0].name == "limit"
        catalog.configure(context, module, {"limit": 50}, apply=True)
        assert compiler.call_args.kwargs["defines"] == {"PACKET_LIMIT": 50}


def test_compiler_diagnostics_are_returned_to_caller_without_corrupting_tui(capsys):
    with pytest.raises(RuntimeError, match="source.c:7: error: expected expression"):
        handlers.run_checked([sys.executable, "-c",
                              "import sys; sys.stderr.write('source.c:7: error: expected expression\\n'); sys.exit(1)"],
                             "Failed to compile source.c", include_detail=True)
    assert capsys.readouterr().err == ""


def test_install_rejects_directory_escape(context, compiler):
    package = context.config.parent / "package"
    package.mkdir()
    (package.parent / "outside.h").write_text("int secret;")
    (package / "main.c").write_text('#include "../outside.h"')
    with pytest.raises(ValueError, match="escapes package"):
        catalog.install(context, package / "main.c")
    compiler.assert_not_called()


def test_install_rejects_non_handler_object_without_publication(context):
    source = context.config.parent / "random.o"
    source.write_bytes(b"not BPF")
    with mock.patch.object(handlers, "handler_object_programs", side_effect=RuntimeError("not a handler")):
        with pytest.raises(RuntimeError, match="not a handler"):
            catalog.install(context, source)
    assert list((context.handlers_dir / "catalog").iterdir()) == []


def test_save_is_a_draft_and_apply_uses_validated_values_and_common_loader(context, compiler):
    source = context.config.parent / "custom.c"
    source.write_text("int x = PACKET_LIMIT;")
    write_manifest(source.with_suffix(".handler.json"))
    module = catalog.install(context, source)
    with mock.patch.object(handlers, "handler_shared_maps", return_value=[]) as maps, \
            mock.patch.object(handlers, "load_handler_object") as load:
        catalog.configure(context, module, {"limit": "25"})
        draft = config_file.load_toml(context.config)
        assert draft["modules"]["custom"]["draft"]["limit"] == 25
        assert "port_handlers" not in draft
        load.assert_not_called()
        catalog.configure(context, module, {}, apply=True)
        active = config_file.load_toml(context.config)
        obj = Path(active["port_handlers"]["udp"]["30120"])
        assert obj.is_file()
        assert compiler.call_args.kwargs["defines"] == {"PACKET_LIMIT": 25}
        assert load.call_args.args[:3] == (context.bpf_pin_dir / "udp_port_handlers", 30120, obj)
        assert maps.call_args.args == (obj, context.bpf_pin_dir)
        assert active["handler_bindings"]["udp"]["30120"]["module"] == "custom"
        assert active["modules"]["custom"]["limit"] == 25
        assert "draft" not in active["modules"]["custom"]
        assert "handler_settings" not in active


@pytest.mark.parametrize("name", ["icmp", "syncookie"])
def test_managed_module_save_keeps_current_settings_until_apply(context, monkeypatch, name):
    config_file.write_toml(context.config, {"modules": {name: {"enabled": False}}})
    module = catalog.select(context, name)
    refresh = mock.Mock(return_value={})
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", refresh)
    monkeypatch.setattr(catalog, "_managed_result", lambda *args: "applied")
    catalog.configure(context, module, {"enabled": True})
    data = config_file.load_toml(context.config)
    assert data["modules"][name]["enabled"] is False
    assert data["modules"][name]["draft"]["enabled"] is True
    refresh.assert_not_called()
    catalog.configure(context, module, {}, apply=True)
    data = config_file.load_toml(context.config)
    assert data["modules"][name]["enabled"] is True
    assert "draft" not in data["modules"][name]
    assert name not in data and "handler_settings" not in data
    refresh.assert_called_once_with(context)


@pytest.fixture
def cookie_controller(context, monkeypatch):
    (context.install_dir / "auto_xdp_start.sh").touch()
    (context.config.parent / "auto_xdp.env").write_text(
        f'TOML_CONFIG="{context.config}"\nBPF_PIN_DIR="{context.bpf_pin_dir}"\nIFACES="veth0 veth1"\n')
    context.run_state_dir.mkdir()
    (context.run_state_dir / "backend").write_text("xdp\n")
    (context.run_state_dir / "backend_settled").write_text("123\n")
    config_file.write_toml(context.config, {"policy": {"mode": "Enforce"},
                                            "modules": {"syncookie": {"enabled": True}}})
    matches = mock.Mock(return_value=True)
    verify = mock.Mock(return_value=17)
    request = mock.Mock(return_value="SYN Cookie parameters updated")
    refresh = mock.Mock(return_value={"IFACES": "veth0 veth1"})
    monkeypatch.setattr(catalog, "_daemon_matches", matches)
    monkeypatch.setattr(catalog.module_runtime, "verify_syncookie", verify)
    monkeypatch.setattr(catalog.module_control, "request", request)
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", refresh)
    return catalog.select(context, "syncookie"), request, refresh


def test_cookie_apply_updates_running_controller_and_promotes_draft(context, cookie_controller):
    module, request, refresh = cookie_controller
    catalog.configure(context, module, {"activation_percent": "75", "port_rate_by_port": '{"443": 0}'})
    request.assert_not_called()
    steps = []
    with catalog.progress_to(steps.append):
        message = catalog.configure(context, module, {"adaptive": "false"}, apply=True)
    saved = config_file.read_snapshot(context.config)
    cookie = saved.data["modules"]["syncookie"]
    assert cookie["activation_percent"] == 75 and cookie["adaptive"] is False
    assert cookie["port_rate_by_port"] == {"443": 0} and "draft" not in cookie
    catalog._daemon_matches.assert_called_once_with(context, 123, watch_only=True)
    catalog.module_runtime.verify_syncookie.assert_called_once_with(
        context.bpf_pin_dir, ["veth0", "veth1"], enabled=True)
    request.assert_called_once_with(context.run_state_dir, 123, saved.revision, context.bpf_pin_dir)
    assert message == request.return_value
    assert steps[-1] == "updating SYN Cookie parameters in the running controller"
    refresh.assert_not_called()


def test_cookie_activation_error_keeps_revision_for_retry_without_restart(context, cookie_controller):
    module, request, refresh = cookie_controller
    request.side_effect = TimeoutError("controller timed out")
    with pytest.raises(catalog.ActivationError, match="controller timed out") as failed:
        catalog.configure(context, module, {"default_mode": "always"}, apply=True)
    saved = config_file.read_snapshot(context.config)
    assert saved.revision == failed.value.revision
    assert saved.data["modules"]["syncookie"]["default_mode"] == "always"
    request.side_effect = None
    assert catalog.configure(context, module, {}, apply=True, expected_revision=saved.revision) == request.return_value
    assert request.call_count == 2
    refresh.assert_not_called()


@pytest.mark.parametrize("case", ["enable", "disable", "audit", "nftables", "no_mark", "stale", "degraded",
                                  "missing_tc", "legacy"])
def test_cookie_lifecycle_and_unavailable_hot_update_use_full_apply(context, cookie_controller, case):
    module, request, refresh = cookie_controller
    if case == "enable":
        config_file.read_snapshot(context.config).save({"policy": {"mode": "enforce"}, "modules": {
            "syncookie": {"enabled": False, "draft": {"enabled": True}},
        }})
    elif case == "audit":
        config_file.read_snapshot(context.config).save({"modules": {"syncookie": {"enabled": True}}})
    elif case == "nftables":
        (context.run_state_dir / "backend").write_text("nftables\n")
    elif case == "no_mark":
        (context.run_state_dir / "backend_settled").unlink()
    elif case == "stale":
        catalog._daemon_matches.return_value = False
    elif case == "degraded":
        (context.run_state_dir / "syncookie_degraded").write_text("TC unavailable\n")
    elif case == "missing_tc":
        catalog.module_runtime.verify_syncookie.side_effect = [RuntimeError("missing TC"), 21]
    elif case == "legacy":
        request.return_value = None
    updates = {"enabled": False} if case == "disable" else {"activation_percent": 75}
    catalog.configure(context, module, updates, apply=True)
    assert request.call_count == (1 if case == "legacy" else 0)
    refresh.assert_called_once_with(context)


def test_cookie_apply_honours_launchers_run_directory_and_rejects_foreign_pins(context, cookie_controller, tmp_path):
    module, request, refresh = cookie_controller
    elsewhere = tmp_path / "moved-run"
    context.run_state_dir.rename(elsewhere)
    env = context.config.parent / "auto_xdp.env"
    env.write_text(env.read_text() + f'RUN_STATE_DIR="{elsewhere}"\n')
    catalog.configure(context, module, {"activation_percent": 75}, apply=True)
    assert request.call_args.args[0] == elsewhere
    env.write_text(env.read_text().replace(str(context.bpf_pin_dir), "/wrong/root"))
    with pytest.raises(catalog.ActivationError, match="BPF_PIN_DIR"):
        catalog.configure(context, module, {"activation_percent": 80}, apply=True)
    assert request.call_count == 1
    refresh.assert_not_called()


@pytest.mark.parametrize("updates,match", [
    ({"bogus": 2}, "Unknown handler parameters"),
    ({"invalid_ack_rate_pps": 0}, "minimum"),
    ({"adaptive": "invalid"}, "expected true or false"),
    ({"by_port": '{"0": "always"}'}, "syncookie.by_port"),
])
def test_invalid_settings_leave_config_and_runtime_untouched(context, compiler, updates, match):
    config_file.write_toml(context.config, {"modules": {"syncookie": {"enabled": False}}})
    original = context.config.read_bytes()
    module = catalog.select(context, "syncookie")
    with mock.patch.object(catalog, "_refresh_managed_runtime") as refresh:
        with pytest.raises(ValueError, match=match):
            catalog.configure(context, module, updates, apply=True)
        refresh.assert_not_called()
    assert context.config.read_bytes() == original


@pytest.mark.parametrize("apply", [False, True])
@pytest.mark.parametrize("key,value", [
    ("port_rate_by_port", '{"443": "bad"}'), ("port_rate_by_proc", '{"nginx": -1}'),
    ("port_rate_by_port", '{"443": 500, "443": 0}'),
    ("port_rate_by_service", '{"https": false}'), ("invalid_ack_rate_pps", "4294967296"),
    ("challenge_cooldown_seconds", "18446744073.709553"), ("port_rate_default", 42.0),
])
def test_bad_syncookie_limits_cannot_be_saved_or_applied(context, apply, key, value):
    module = catalog.select(context, "syncookie")
    with mock.patch.object(catalog, "_refresh_managed_runtime") as refresh:
        with pytest.raises(ValueError, match=key):
            catalog.configure(context, module, {key: value}, apply=apply)
        refresh.assert_not_called()
    assert not context.config.exists()


def test_syncookie_editor_validates_json_values_and_accepts_explicit_zero(context):
    module = catalog.select(context, "syncookie")
    with pytest.raises(ValueError, match="port_rate_by_port.443"):
        catalog.validate(module, {"port_rate_by_port": '{"443": 0.5}'})
    values = catalog.validate(module, {"port_rate_by_port": '{"443": 0}', "challenge_cooldown_seconds": "0"})
    assert values["port_rate_by_port"] == {"443": 0}
    assert values["challenge_cooldown_seconds"] == 0


def test_runtime_failure_is_reported_as_saved_but_not_applied(context, compiler):
    module = catalog.Module("udp", "UDP check", str(context.config.parent / "input.o"), "udp", 30120)
    Path(module.path).touch()
    with mock.patch.object(handlers, "handler_shared_maps", return_value=[]), \
            mock.patch.object(handlers, "load_handler_object", side_effect=RuntimeError("old generation restored")):
        with pytest.raises(RuntimeError, match="saved, but activation failed: old generation restored"):
            catalog.configure(context, module, {}, apply=True)
    assert config_file.load_toml(context.config)["port_handlers"]["udp"]["30120"] == str(Path(module.path).resolve())


def test_slot_application_replaces_same_protocol_configuration_and_disables_owned_target(context, compiler):
    source = context.install_dir / "handlers/gre_handler.o"
    source.touch()
    config_file.write_toml(context.config, {"slots": {"enabled": ["gre", "esp", {"proto": 47, "path": "/old.o"}]}})
    module = catalog.select(context, "gre")
    with mock.patch.object(handlers, "load_protocol_handler") as load:
        catalog.configure(context, module, {}, apply=True)
        load.assert_called_once_with(context.bpf_pin_dir, 47, source.resolve())
    entries = config_file.load_toml(context.config)["slots"]["enabled"]
    assert entries == ["esp", {"proto": 47, "path": str(source.resolve())}]
    with mock.patch.object(handlers, "unload_protocol_handler") as unload:
        catalog.configure(context, module, {"enabled": False}, apply=True)
        unload.assert_called_once_with(context.bpf_pin_dir, 47)
    assert config_file.load_toml(context.config)["slots"]["enabled"] == ["esp"]


def test_disable_refuses_target_owned_by_another_module(context):
    module = catalog.Module("one", "One", "/one.o", "tcp", 80)
    config_file.write_toml(context.config, {"port_handlers": {"tcp": {"80": "/two.o"}}})
    before = context.config.read_bytes()
    with mock.patch.object(handlers, "cleanup_existing_port_handler") as unload:
        with pytest.raises(ValueError, match="No saved binding"):
            catalog.configure(context, module, {"enabled": False}, apply=True)
        unload.assert_not_called()
    assert context.config.read_bytes() == before


def test_old_catalog_binding_does_not_override_a_new_legacy_cli_assignment(context):
    module = catalog.Module("one", "One", "/one.o", "tcp", 80)
    data = {"port_handlers": {"tcp": {"80": "/two.o"}},
            "handler_bindings": {"tcp": {"80": {"module": "one", "path": "/one.o"}}}}
    config_file.write_toml(context.config, data)
    with pytest.raises(ValueError, match="No saved binding"):
        catalog.configure(context, module, {"enabled": False}, apply=True)


def test_successful_rebuild_retires_only_unreferenced_managed_builds(context, compiler):
    source = context.config.parent / "custom.c"
    source.write_text("int x;")
    module = catalog.Module("custom", "Custom", str(source), "tcp", 8080)
    unknown = context.handlers_dir / "builds/other"
    unknown.mkdir(parents=True)
    (unknown / "data").write_text("not managed")
    with mock.patch.object(handlers, "handler_shared_maps", return_value=[]), mock.patch.object(handlers, "load_handler_object"):
        catalog.configure(context, module, {}, apply=True)
        first = Path(config_file.load_toml(context.config)["port_handlers"]["tcp"]["8080"])
        catalog.configure(context, module, {"target": 9090}, apply=True)
        assert first.exists()  # still assigned to 8080
        catalog.configure(context, module, {"target": 8080}, apply=True)
        assert not first.exists()
        assert (unknown / "data").read_text() == "not managed"
        for obj in config_file.load_toml(context.config)["port_handlers"]["tcp"].values():
            assert Path(obj).is_file()


def test_post_rename_config_error_retains_referenced_object(context, compiler):
    source = context.config.parent / "custom.c"
    source.write_text("int x;")
    module = catalog.Module("custom", "Custom", str(source), "tcp", 8080)
    real_write = config_file.write_toml
    def write_then_fail(path, data, **kwargs):
        real_write(path, data, **kwargs)
        raise OSError("post-rename failure")
    with mock.patch.object(config_file, "write_toml", side_effect=write_then_fail):
        with pytest.raises(OSError, match="post-rename"):
            catalog.configure(context, module, {}, apply=True)
    obj = Path(config_file.load_toml(context.config)["port_handlers"]["tcp"]["8080"])
    assert obj.is_file()


def test_minecraft_configuration_only_changes_protection_of_existing_subject(context):
    data = {"subjects": {"paper": {"resolve": {"systemd_unit": "paper.service"},
                                    "exposure": {"public": {"tcp": {"ports": [25565]}}}}}}
    config_file.write_toml(context.config, data)
    module = catalog.select(context, "minecraft")
    with mock.patch.object(catalog, "_refresh_managed_runtime") as refresh:
        result = catalog.configure(context, module, {"subject": "paper"}, apply=True)
        assert "audit" in result
        refresh.assert_called_once()
    after = config_file.load_toml(context.config)
    assert after["subjects"]["paper"]["exposure"] == data["subjects"]["paper"]["exposure"]
    assert after["subjects"]["paper"]["protection"]["profile"] == "minecraft"
    with pytest.raises(ValueError, match="Unknown policy subject"):
        catalog.configure(context, module, {"subject": "unconfigured"}, apply=True)


def test_managed_activation_checks_runtime_context_before_launching(context):
    (context.install_dir / "auto_xdp_start.sh").touch()
    env_file = context.config.parent / "auto_xdp.env"
    env_file.write_text(f'TOML_CONFIG="{context.config}"\nBPF_PIN_DIR="/wrong/root"\nIFACES="veth0"\n')
    with mock.patch.object(catalog.subprocess, "run") as launch:
        with pytest.raises(ValueError, match="BPF_PIN_DIR"):
            catalog._refresh_managed_runtime(context)
        launch.assert_not_called()
        env_file.write_text(f'TOML_CONFIG="{context.config}"\nBPF_PIN_DIR="{context.bpf_pin_dir}"\nIFACES="veth0"\n')
        launch.return_value = subprocess.CompletedProcess([], 0, "", "")
        env = catalog._refresh_managed_runtime(context)
        assert env["IFACES"] == "veth0"
        assert launch.call_args.args[0] == ["bash", str(context.install_dir / "auto_xdp_start.sh"), "--sync-once"]
        assert launch.call_args.kwargs["env"]["CONFIG_FILE"] == str(env_file)
        assert "shell" not in launch.call_args.kwargs


def test_controller_identity_requires_the_same_install_and_config(context, tmp_path):
    proc = tmp_path / "proc/123"
    proc.mkdir(parents=True)
    def command(*args):
        (proc / "cmdline").write_bytes("\0".join(args).encode() + b"\0")
    script = str(context.install_dir / "xdp_port_sync.py")
    command("python3", script, "--config", str(context.config), "--watch")
    assert catalog._daemon_matches(context, 123, tmp_path / "proc")
    assert catalog._daemon_matches(context, 123, tmp_path / "proc", watch_only=True)
    for extra in (["--dry-run"], ["--backend", "nftables"]):
        command("python3", script, "--config", str(context.config), "--watch", *extra)
        assert not catalog._daemon_matches(context, 123, tmp_path / "proc", watch_only=True)
    command("python3", script, "--config", "/other/config.toml", "--watch")
    assert not catalog._daemon_matches(context, 123, tmp_path / "proc")
    command("python3", "/other/xdp_port_sync.py", "--config", str(context.config), "--watch")
    assert not catalog._daemon_matches(context, 123, tmp_path / "proc")
    command("python3", script, "--config", str(context.config))
    assert not catalog._daemon_matches(context, 123, tmp_path / "proc")
    env = tmp_path / "auto_xdp.env"
    env.write_text(f'TOML_CONFIG="{context.config}"\nBPF_PIN_DIR="{context.bpf_pin_dir}"\n')
    (proc / "environ").write_bytes(f"CONFIG_FILE={env}\0".encode())
    command("bash", str(context.install_dir / "auto_xdp_start.sh"))
    assert catalog._daemon_matches(context, 123, tmp_path / "proc")
    assert not catalog._daemon_matches(context, 123, tmp_path / "proc", watch_only=True)
    env.write_text('TOML_CONFIG="/another/config.toml"\n')
    assert not catalog._daemon_matches(context, 123, tmp_path / "proc")


@pytest.mark.parametrize("matches", [False, True])
@pytest.mark.parametrize("relay_active", [False, True])
def test_controller_detection_leaves_unrelated_services_alone(context, matches, relay_active):
    def query(command, **kwargs):
        return subprocess.CompletedProcess(command, 0 if command[1] == "show" or relay_active else 3, "123\n", "")
    with mock.patch.object(catalog.subprocess, "run", side_effect=query), \
            mock.patch.object(catalog, "_daemon_matches", return_value=matches):
        commands = catalog._controller_commands(context)
    start = ["systemctl", "start", "xdp-port-sync"] + (["auto-xdp-relay"] if relay_active else [])
    assert commands == ((["systemctl", "stop", "xdp-port-sync"], start) if matches else None)


@pytest.mark.parametrize("failure", [None, "apply", "interrupt", "stop", "restart", "both"])
def test_managed_apply_has_one_writer_and_always_restores_controller(context, failure):
    (context.install_dir / "auto_xdp_start.sh").touch()
    (context.config.parent / "auto_xdp.env").write_text(f'TOML_CONFIG="{context.config}"\nBPF_PIN_DIR="{context.bpf_pin_dir}"\n')
    calls = []
    def run(command, **kwargs):
        stage = "apply" if command[0] == "bash" else command[1]
        calls.append(stage)
        if failure == "interrupt" and stage == "apply":
            raise KeyboardInterrupt()
        if (failure in {"apply", "both"} and stage == "apply" or failure == "stop" and stage == "stop"
                or failure in {"restart", "both"} and stage == "start"):
            return subprocess.CompletedProcess(command, 1, "actual failure on stdout", "a preceding warning")
        return subprocess.CompletedProcess(command, 0, "", "")
    with mock.patch.object(catalog, "_controller_commands", return_value=(["systemctl", "stop", "xdp-port-sync"], ["systemctl", "start", "xdp-port-sync"])), \
            mock.patch.object(catalog.subprocess, "run", side_effect=run):
        if failure:
            with pytest.raises(KeyboardInterrupt if failure == "interrupt" else RuntimeError) as exc:
                catalog._refresh_managed_runtime(context)
            if failure != "interrupt":
                assert "actual failure on stdout" in str(exc.value) and "a preceding warning" in str(exc.value)
                if failure == "both":
                    assert "Controller restart also failed" in str(exc.value)
        else:
            catalog._refresh_managed_runtime(context)
    assert calls == (["stop", "start"] if failure == "stop" else ["stop", "apply", "start"])


@pytest.mark.parametrize("tc_program,valid", [(200, True), (201, False)])
@pytest.mark.parametrize("nested", [False, True])
def test_syncookie_apply_verifies_xdp_entry_and_tc_ingress_on_each_interface(context, tc_program, valid, nested):
    (context.bpf_pin_dir / "modules/syncookie").mkdir(parents=True)
    (context.bpf_pin_dir / "modules/syncookie/prog").touch()
    (context.bpf_pin_dir / "syncookie_prog_array").touch()
    module = catalog.select(context, "syncookie")
    with mock.patch.object(handlers, "pinned_program_id", side_effect=[100, 200]), \
            mock.patch.object(handlers, "_pinned_u32_lookup", return_value=100), \
            mock.patch.object(catalog.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, json.dumps([{"kind": "bpf", "pref": 49151, "options": {"handle": "0x2", **({"prog": {"id": tc_program}} if nested else {"id": tc_program})}}]), "")) as query:
        if valid:
            result = catalog._managed_result(context, module, {"enabled": True}, {"IFACES": "veth0 veth1"})
            assert "program 100" in result
            assert [call.args[0][-2] for call in query.call_args_list] == ["veth0", "veth1"]
        else:
            with pytest.raises(RuntimeError, match="not attached"):
                catalog._managed_result(context, module, {"enabled": True}, {"IFACES": "veth0 veth1"})


def test_missing_syncookie_program_is_not_reported_as_success(context):
    module = catalog.select(context, "syncookie")
    with pytest.raises(RuntimeError, match="not activated"):
        catalog._managed_result(context, module, {"enabled": True}, {"IFACES": "veth0"})


def test_nonroot_cannot_install_or_change_handlers(context, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 501)
    with pytest.raises(PermissionError):
        catalog.install(context, Path("file.c"))
    with pytest.raises(PermissionError):
        catalog.configure(context, catalog.select(context, "gre"), {})
    assert not context.config.exists()


def test_cli_lists_sources_and_exposes_shared_configuration_schema(context, capsys):
    base = ["--config", str(context.config), "--install-dir", str(context.install_dir),
            "--handlers-dir", str(context.handlers_dir), "--bpf-pin-dir", str(context.bpf_pin_dir)]
    with mock.patch("auto_xdp.tui.handlers._query", return_value=[]):
        assert cli.main([*base, "handler", "list", "--json"]) == 0
    listing = json.loads(capsys.readouterr().out)
    assert {m["id"] for m in listing["modules"]} >= {"minecraft", "syncookie", "gre"}
    assert cli.main([*base, "handler", "config", "syncookie"]) == 0
    schema = json.loads(capsys.readouterr().out)
    assert {item["name"] for item in schema["fields"]} >= {"default_mode", "by_port", "invalid_ack_rate_pps", "adaptive"}
    assert not context.config.exists()


@pytest.mark.parametrize("ifaces,second_tc,state", [
    ("ens5 ens6", 12, "loaded"),
    ("ens5 ens6", 13, "incomplete"),
    ("ens5 ens6", None, "incomplete"),
    ("ens5 ens6", OSError("TC unavailable"), "unknown"),
    ("", None, "unverified"),
])
def test_handler_list_and_tui_verify_the_same_syncookie_bindings(context, capsys, ifaces, second_tc, state):
    root = context.bpf_pin_dir
    (root / "syncookie_prog_array").touch()
    if ifaces:
        (context.config.parent / "auto_xdp.env").write_text(f'IFACES="{ifaces}"\nIFACE=ens5\n')
    args = ["--config", str(context.config), "--install-dir", str(context.install_dir),
            "--handlers-dir", str(context.handlers_dir), "--bpf-pin-dir", str(root)]
    if ifaces:
        args += ["--iface", "ens5"]  # A display preference must not hide a missing second hook.
    programs = [dict(id=11, name="xdp_syncookie", pinned=[str(root / "modules/syncookie/prog")]),
                dict(id=12, name="handoff", pinned=[str(root / "modules/syncookie/ingress")])]

    def query(*args):
        return programs if args[0] == "-f" else [{"key": 0, "value": 11}]

    def tc_id(iface):
        if iface == "ens5":
            return 12
        assert iface == "ens6"
        if isinstance(second_tc, Exception):
            raise second_tc
        return second_tc

    with mock.patch("auto_xdp.tui.handlers._query", side_effect=query), \
            mock.patch.object(catalog.module_runtime, "tc_program_id", side_effect=tc_id):
        inventory = collect_handlers(str(root), {}, HandlerCache(), context=context)
        cookie, = [row for row in inventory.rows if row.kind == "SYNCOOKIE"]
        assert cookie.state == state
        assert cli.main([*args, "handler", "list", "--json"]) == 0
        program, = json.loads(capsys.readouterr().out)["programs"]
        assert program["state"] == state and program["detail"] == cookie.detail
        assert cli.main([*args, "handler", "list"]) == 0
        line, = [line for line in capsys.readouterr().out.splitlines() if line.strip().startswith("SYNCOOKIE ")]
        assert line.split()[2] == state and cookie.detail in line


def test_inventory_keeps_active_programs_and_adds_available_modules_when_xdp_missing(context):
    with mock.patch("auto_xdp.tui.handlers._query", return_value=[]):
        result = collect_handlers(str(context.bpf_pin_dir), {}, HandlerCache(), context=context)
    assert {row.module.id for row in result.rows if row.module} >= {"gre", "esp", "sctp", "minecraft", "syncookie"}
    assert all(row.program_id is None and row.state != "loaded" for row in result.rows)


def test_catalog_binding_attaches_configuration_to_both_runtime_entries(context):
    obj = context.install_dir / "handlers/gre_handler.o"
    obj.touch()
    (context.bpf_pin_dir / "proto_handlers").touch()
    (context.bpf_pin_dir / "tc_proto_handlers").touch()
    data = {"handler_bindings": {"slot": {"47": {"module": "gre", "path": str(obj)}}},
            "slots": {"enabled": [{"proto": 47, "path": str(obj)}]}}
    def query(*args):
        return [] if args[0] == "-f" else [{"key": 47, "value": 11 if args[-1].endswith("/proto_handlers") else 12}]
    with mock.patch("auto_xdp.tui.handlers._query", side_effect=query):
        result = collect_handlers(str(context.bpf_pin_dir), data, HandlerCache(), context=context)
    gre = [row for row in result.rows if row.module and row.module.id == "gre"]
    assert {(row.kind, row.program_id) for row in gre} == {("SLOT", 11), ("TC_SLOT", 12)}
    assert result.loaded_modules() == [gre[0].module.name]


# -- progress for an interactive caller ---------------------------------------

def test_progress_names_each_step_of_a_custom_install_save_and_apply(context, compiler):
    source = context.config.parent / "custom.c"
    source.write_text("int x = PACKET_LIMIT;")
    write_manifest(source.with_suffix(".handler.json"))
    steps = []
    with catalog.progress_to(steps.append):
        module = catalog.install(context, source)
    assert steps == ["waiting for other handler changes", "copying the package", "building and checking custom.c"]
    with mock.patch.object(handlers, "handler_shared_maps", return_value=[]), \
            mock.patch.object(handlers, "load_handler_object"), \
            mock.patch.object(handlers, "cleanup_existing_port_handler"):
        del steps[:]
        with catalog.progress_to(steps.append):
            assert catalog.configure(context, module, {}) == "Configuration saved; select Apply to activate it."
        assert steps == ["waiting for other handler changes", "checking settings", "saving configuration"]
        del steps[:]
        with catalog.progress_to(steps.append):
            assert catalog.configure(context, module, {}, apply=True) == "Applied custom at udp/30120."
        assert steps == ["waiting for other handler changes", "checking settings", "building and checking main.c"
                         if Path(module.path).name == "main.c" else "building and checking custom.c",
                         "saving configuration", "loading into the kernel"]
        del steps[:]
        with catalog.progress_to(steps.append):
            assert catalog.configure(context, module, {"enabled": False}, apply=True) == "Disabled custom at udp/30120."
        assert steps[-2:] == ["saving configuration", "removing from the kernel"]
        # Nothing is reported once the caller has stopped listening.
        del steps[:]
        catalog.configure(context, module, {"enabled": True}, apply=True)
        assert steps == []


@pytest.mark.parametrize("failure", [None, "apply"])
def test_progress_follows_the_controller_through_a_managed_apply(context, failure):
    (context.install_dir / "auto_xdp_start.sh").touch()
    (context.config.parent / "auto_xdp.env").write_text(f'TOML_CONFIG="{context.config}"\nBPF_PIN_DIR="{context.bpf_pin_dir}"\n')
    steps = []

    def run(command, **kwargs):
        steps.append(command[1] if command[0] == "systemctl" else "sync-once")
        return subprocess.CompletedProcess(command, int(failure == "apply" and command[0] == "bash"), "", "")
    with mock.patch.object(catalog, "_controller_commands", return_value=(["systemctl", "stop", "xdp-port-sync"], ["systemctl", "start", "xdp-port-sync"])), \
            mock.patch.object(catalog.subprocess, "run", side_effect=run), catalog.progress_to(steps.append):
        if failure:
            with pytest.raises(RuntimeError, match="Runtime command failed"):
                catalog._refresh_managed_runtime(context)
        else:
            catalog._refresh_managed_runtime(context)
    assert steps == ["stopping the policy controller", "stop", "loading programs and syncing policy", "sync-once",
                     "restarting the policy controller" if failure else "starting the policy controller", "start"]
    # Without an installed controller the launcher still runs, and is still named.
    del steps[:]
    with mock.patch.object(catalog, "_controller_commands", return_value=None), \
            mock.patch.object(catalog.subprocess, "run", side_effect=run), catalog.progress_to(steps.append):
        if failure:
            with pytest.raises(RuntimeError, match="Runtime command failed"):
                catalog._refresh_managed_runtime(context)
        else:
            catalog._refresh_managed_runtime(context)
    assert steps == ["loading programs and syncing policy", "sync-once"]


@pytest.mark.parametrize("name,apply,mode,steps", [
    ("icmp", True, "enforce", ["saving configuration", "the launcher", "verifying what was loaded"]),
    ("syncookie", True, "enforce", ["saving configuration", "the launcher", "verifying what was loaded"]),
    ("icmp", True, "audit", ["saving configuration", "the launcher"]),      # nothing is loaded, so nothing is verified
    ("icmp", False, "enforce", ["saving configuration"]),
])
def test_progress_names_the_steps_of_a_built_in_module(context, monkeypatch, name, apply, mode, steps):
    context.config.write_text(f'[policy]\nmode="{mode}"\n')
    module = next(item for item in catalog.discover(context) if item.id == name)
    heard = []
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", lambda context: heard.append("the launcher") or {})
    monkeypatch.setattr(catalog, "_managed_result", lambda *args: "applied")
    with catalog.progress_to(heard.append):
        catalog.configure(context, module, {"enabled": True}, apply=apply)
    assert heard == ["waiting for other handler changes", "checking settings", *steps]


@pytest.mark.parametrize("apply", [False, True])
def test_a_faulty_or_absent_progress_listener_changes_nothing(context, monkeypatch, apply):
    context.config.write_text('[policy]\nmode="enforce"\n')
    module = next(item for item in catalog.discover(context) if item.id == "icmp")
    refresh = mock.Mock(return_value={})
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", refresh)
    monkeypatch.setattr(catalog.module_runtime, "verify_icmp", lambda *args, **kwargs: 42)
    plain = catalog.configure(context, module, {"enabled": True}, apply=apply)
    saved = context.config.read_text()
    with catalog.progress_to(mock.Mock(side_effect=RuntimeError("the screen is gone"))) as nothing:
        assert catalog.configure(context, module, {"enabled": True}, apply=apply) == plain
    assert nothing is None and context.config.read_text() == saved
    assert refresh.call_args_list == [mock.call(context)] * (2 * apply)      # same call, same arguments
    # A conflict is still raised as itself, and nothing is listening afterwards.
    with catalog.progress_to(lambda text: None):
        with pytest.raises(config_file.ConfigConflictError):
            catalog.configure(context, module, {"enabled": True}, apply=apply, expected_revision="stale")
    assert not hasattr(catalog._PROGRESS, "report")


def test_progress_is_heard_only_on_the_thread_that_asked(context):
    import threading
    heard, other = [], []
    with catalog.progress_to(heard.append):
        thread = threading.Thread(target=lambda: (catalog._phase("from another thread"),
                                                  other.append(hasattr(catalog._PROGRESS, "report"))))
        thread.start()
        thread.join()
        catalog._phase("from this thread")
    assert heard == ["from this thread"] and other == [False]


# -- a wait an interactive caller may give up ---------------------------------

@pytest.fixture
def another_change(context):
    """The handler lock as another axdp holds it in the middle of a change; call the result to let go."""
    context.handlers_dir.mkdir(parents=True)
    import fcntl
    import threading
    fd = os.open(context.handlers_dir, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    released = []

    def release():
        if not released:
            released.append(os.close(fd))
    # A wait that is wrongly never given up then fails its test instead of hanging the suite.
    safety = threading.Timer(10, release)
    safety.start()
    yield release
    safety.cancel()
    release()


@pytest.fixture
def icmp(context, monkeypatch):
    context.config.write_text('[policy]\nmode="enforce"\n')
    monkeypatch.setattr(catalog, "LOCK_RETRY_SECONDS", 0.001)
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", mock.Mock(return_value={}))
    # What configure returns says whether the locks taken under the handler lock would wait.
    monkeypatch.setattr(catalog, "_managed_result", lambda *args: f"waits for inner locks: {not handlers._NONBLOCKING_LOCKS.get()}")
    return next(item for item in catalog.discover(context) if item.id == "icmp")


def _lock_attempts(monkeypatch, then=lambda attempts: None):
    attempts, lock = [], handlers._handler_lock

    def spy(root):
        attempts.append(handlers._NONBLOCKING_LOCKS.get())
        then(attempts)
        return lock(root)
    monkeypatch.setattr(handlers, "_handler_lock", spy)
    return attempts


def test_a_cancelled_wait_for_the_handler_lock_ends_with_nothing_saved_or_loaded(context, icmp, another_change, monkeypatch):
    import threading
    cancelled = threading.Event()
    # Cancel only once the lock has been found taken and looked for again.
    attempts = _lock_attempts(monkeypatch, lambda attempts: len(attempts) == 3 and cancelled.set())
    saved, steps = context.config.read_text(), []
    with catalog.progress_to(steps.append, cancelled):
        with pytest.raises(handlers.HandlerBusy, match="Cancelled before the handler change began; nothing was saved or loaded"):
            catalog.configure(context, icmp, {"enabled": True}, apply=True)
    assert attempts == [True, True, True] and steps == ["waiting for other handler changes"]
    assert context.config.read_text() == saved and not catalog._refresh_managed_runtime.called
    assert not hasattr(catalog._PROGRESS, "cancelled")              # a later change on this thread waits as before
    # Cancelled before it had even looked: the same, with a lock that is free.
    another_change()
    source = context.config.parent / "demo.c"
    source.write_text("int x;")
    with catalog.progress_to(steps.append, cancelled):
        with pytest.raises(handlers.HandlerBusy, match="Cancelled before the handler change began"):
            catalog.configure(context, icmp, {"enabled": True}, apply=True)
        with pytest.raises(handlers.HandlerBusy, match="Cancelled before the handler change began"):
            catalog.install(context, source, name="demo")
    assert attempts == [True, True, True] and context.config.read_text() == saved
    assert not (context.handlers_dir / "catalog/demo").exists()


def test_a_wait_that_may_be_cancelled_still_takes_the_lock_when_it_comes_free(context, icmp, another_change, monkeypatch):
    import threading
    attempts = _lock_attempts(monkeypatch, lambda attempts: len(attempts) == 3 and another_change())
    with catalog.progress_to(lambda text: None, threading.Event()):
        # Only the wait is given up; what runs under the lock blocks on its own locks as always.
        assert catalog.configure(context, icmp, {"enabled": True}, apply=True) == "waits for inner locks: True"
    assert attempts == [True, True, True]
    assert config_file.load_toml(context.config)["modules"]["icmp"]["enabled"] is True
    # A change cancelled after it has taken the lock is seen through, with the lock held to its end.
    import fcntl
    cancelled = threading.Event()
    excluded = []

    def activate(context):
        cancelled.set()
        fd = os.open(context.handlers_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            excluded.append(True)
        finally:
            os.close(fd)
        return {}
    catalog._refresh_managed_runtime.side_effect = activate
    with catalog.progress_to(lambda text: None, cancelled):
        assert catalog.configure(context, icmp, {"enabled": False}, apply=True) == "waits for inner locks: True"
    assert config_file.load_toml(context.config)["modules"]["icmp"]["enabled"] is False
    assert excluded == [True]


@pytest.mark.parametrize("listening", [False, True])
def test_without_a_cancel_event_the_handler_lock_is_taken_exactly_as_before(context, icmp, another_change, monkeypatch, listening):
    import contextlib
    import threading
    reached = threading.Event()
    attempts = _lock_attempts(monkeypatch, lambda attempts: len(attempts) == 3 and reached.set())
    listener = catalog.progress_to(lambda text: None) if listening else contextlib.nullcontext()
    # A caller that never waits for locks is refused at once, in the loader's own words.
    with listener, handlers.nonblocking_locks(), pytest.raises(handlers.HandlerBusy, match="Another loader holds the handler lock"):
        catalog.configure(context, icmp, {"enabled": True}, apply=True)
    assert attempts == [True]
    with catalog.progress_to(lambda text: None, threading.Event()), handlers.nonblocking_locks(), \
            pytest.raises(handlers.HandlerBusy, match="Another loader holds the handler lock"):
        catalog.configure(context, icmp, {"enabled": True}, apply=True)
    assert attempts == [True, True]
    # Any other caller waits in the kernel for the other change to end: one blocking attempt, no polling.
    done = []
    listener = catalog.progress_to(lambda text: None) if listening else contextlib.nullcontext()

    def change():
        with listener:
            done.append(catalog.configure(context, icmp, {"enabled": True}, apply=True))
    thread = threading.Thread(target=change)
    thread.start()
    assert reached.wait(20)
    thread.join(0.05)
    assert thread.is_alive() and attempts == [True, True, False]
    another_change()
    thread.join(20)
    assert done == ["waits for inner locks: True"] and attempts == [True, True, False]


def _restartable(context, mode):
    (context.install_dir / "auto_xdp_start.sh").touch()
    (context.config.parent / "auto_xdp.env").write_text(
        f'TOML_CONFIG="{context.config}"\nBPF_PIN_DIR="{context.bpf_pin_dir}"\n')
    context.config.write_text(f'[policy]\nmode = "{mode}"\n')
    context.run_state_dir.mkdir(exist_ok=True)
    return mock.patch.object(catalog, "_controller_commands", return_value=(
        ["systemctl", "stop", "xdp-port-sync"], ["systemctl", "start", "xdp-port-sync"]))


def test_managed_apply_returns_only_when_the_restarted_controller_has_settled(context, monkeypatch):
    # What Apply reports must be what stays: the restarted controller loads
    # every module again, and ids read before that are replaced within seconds.
    marker = context.run_state_dir / "backend_settled"
    steps, polls = [], []

    def run(command, **kwargs):
        steps.append(command[1] if command[0] == "systemctl" else "sync-once")
        if command[:2] == ["systemctl", "start"]:
            # A mark the stopped controller left must be gone before the new one starts.
            steps.append("stale mark present" if marker.exists() else "stale mark cleared")
        return subprocess.CompletedProcess(command, 0, "", "")

    clock = [1000.0]

    def sleep(seconds):
        polls.append(seconds)
        clock[0] += seconds
        if steps[-1] == "waiting for the policy controller":
            steps.append("poll")  # the phase is shown before the wait begins
        if len(polls) == 3:
            marker.write_text("222\n")  # the new launcher has selected its backend
        assert len(polls) < 1000, "the wait does not end"

    monkeypatch.setattr(catalog, "_daemon_matches", lambda context, pid, proc_root=None: True)
    monkeypatch.setattr(catalog.time, "sleep", sleep)
    monkeypatch.setattr(catalog.time, "monotonic", lambda: clock[0])
    with _restartable(context, "enforce"), mock.patch.object(catalog.subprocess, "run", side_effect=run), \
            catalog.progress_to(steps.append):
        marker.write_text("111\n")  # left by the controller this change stops
        catalog._refresh_managed_runtime(context)
    assert steps == ["stopping the policy controller", "stop", "loading programs and syncing policy", "sync-once",
                     "starting the policy controller", "start", "stale mark cleared",
                     "waiting for the policy controller", "poll"]
    assert polls == [catalog._SETTLE_POLL_SECONDS] * 3


@pytest.mark.parametrize("mode", ["audit", "observe", None, PermissionError("denied"), ValueError("not TOML")])
def test_managed_apply_does_not_wait_for_a_controller_that_selects_no_backend(context, monkeypatch, mode):
    # Outside enforce mode the launcher leaves no mark; waiting would always
    # time out. A configuration without a mode, or one that cannot be read, is
    # not enforce to the launcher either.
    monkeypatch.setattr(catalog, "_await_controller", mock.Mock(side_effect=AssertionError("waited")))
    steps = []
    with _restartable(context, mode if isinstance(mode, str) else "audit"), mock.patch.object(
            catalog.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
            catalog.progress_to(steps.append):
        if mode is None:
            context.config.write_text("[daemon]\npreferred_backend = \"auto\"\n")
        elif not isinstance(mode, str):
            monkeypatch.setattr(catalog.config_file, "load_toml", mock.Mock(side_effect=mode))
        catalog._refresh_managed_runtime(context)
    assert steps[-1] == "starting the policy controller"


def test_managed_apply_does_not_wait_after_a_failed_sync(context, monkeypatch):
    monkeypatch.setattr(catalog, "_await_controller", mock.Mock(side_effect=AssertionError("waited")))

    def run(command, **kwargs):
        return subprocess.CompletedProcess(command, int(command[0] == "bash"), "", "sync failed")
    with _restartable(context, "enforce"), mock.patch.object(catalog.subprocess, "run", side_effect=run):
        with pytest.raises(RuntimeError, match="sync failed"):
            catalog._refresh_managed_runtime(context)


def test_a_controller_that_never_settles_fails_the_apply_after_the_bound(context, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(catalog.time, "monotonic", lambda: clock[0])

    def sleep(seconds):
        clock[0] += seconds
        assert seconds > 0 and clock[0] - 1000.0 < 2 * catalog.CONTROLLER_SETTLE_SECONDS, "the wait has no bound"

    monkeypatch.setattr(catalog.time, "sleep", sleep)
    assert catalog.CONTROLLER_SETTLE_SECONDS == 90.0  # the bound `axdp enable` uses
    with _restartable(context, "enforce"), mock.patch.object(
            catalog.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")):
        with pytest.raises(RuntimeError, match="did not finish starting within 90 seconds") as failure:
            catalog._refresh_managed_runtime(context)
    assert "axdp status" in str(failure.value)
    assert 90.0 <= clock[0] - 1000.0 < 90.0 + 2 * catalog._SETTLE_POLL_SECONDS


def test_controller_settled_requires_a_live_controller_behind_the_mark(context, tmp_path):
    marker = context.run_state_dir / "backend_settled"
    context.run_state_dir.mkdir(exist_ok=True)
    proc = tmp_path / "proc"
    script = context.install_dir / "xdp_port_sync.py"
    script.touch()
    context.config.touch()
    daemon = b"\x00".join(part.encode() for part in (
        "python3", str(script), "--config", str(context.config), "--watch")) + b"\x00"
    assert not catalog._controller_settled(context, context.run_state_dir, proc)  # no mark yet
    for pid in ("0", "1"):  # never a controller, whatever /proc says about them
        (proc / pid).mkdir(parents=True)
        (proc / pid / "cmdline").write_bytes(daemon)
    for text in ("", "not a pid\n", "0\n", "1\n"):
        marker.write_text(text)
        assert not catalog._controller_settled(context, context.run_state_dir, proc), text
    marker.write_text("4242\n")
    assert not catalog._controller_settled(context, context.run_state_dir, proc)  # the process is gone
    (proc / "4242").mkdir(parents=True)
    (proc / "4242/cmdline").write_bytes(b"sleep\x00600\x00")
    assert not catalog._controller_settled(context, context.run_state_dir, proc)  # the pid now belongs to something else
    (proc / "4242/cmdline").write_bytes(daemon)
    assert catalog._controller_settled(context, context.run_state_dir, proc)


def test_apply_reports_a_controller_that_did_not_settle_as_a_failed_activation(context, monkeypatch):
    module = next(item for item in catalog.discover(context) if item.kind == "icmp")
    monkeypatch.setattr(catalog, "_refresh_managed_runtime", mock.Mock(side_effect=RuntimeError(
        "The policy controller was restarted but did not finish starting within 90 seconds; check 'axdp status'")))
    with pytest.raises(catalog.ActivationError, match="did not finish starting"):
        catalog.configure(context, module, {"enabled": True}, apply=True)


def test_managed_apply_waits_whatever_the_case_of_the_mode_and_in_the_launchers_run_directory(context, monkeypatch, tmp_path):
    # The launcher lowercases the mode and takes RUN_STATE_DIR from its
    # environment file; a wait keyed differently is skipped or never ends.
    elsewhere = tmp_path / "moved-run"
    elsewhere.mkdir()
    waited = []
    monkeypatch.setattr(catalog, "_await_controller", lambda context, run_state_dir: waited.append(run_state_dir))
    with _restartable(context, "Enforce"), mock.patch.object(
            catalog.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")):
        env = context.config.parent / "auto_xdp.env"
        env.write_text(env.read_text() + f'RUN_STATE_DIR="{elsewhere}"\n')
        (elsewhere / "backend_settled").write_text("111\n")
        catalog._refresh_managed_runtime(context)
        assert waited == [elsewhere] and not (elsewhere / "backend_settled").exists()
        env.write_text(f'TOML_CONFIG="{context.config}"\nBPF_PIN_DIR="{context.bpf_pin_dir}"\n')
        catalog._refresh_managed_runtime(context)
    assert waited == [elsewhere, context.run_state_dir]


def test_managed_apply_without_a_supervised_controller_never_waits(context, monkeypatch):
    # Nobody writes the mark on a host whose controller this install does not manage.
    monkeypatch.setattr(catalog, "_await_controller", mock.Mock(side_effect=AssertionError("waited")))
    with _restartable(context, "enforce"), mock.patch.object(catalog, "_controller_commands", return_value=None), \
            mock.patch.object(catalog.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")):
        catalog._refresh_managed_runtime(context)


def test_a_mark_that_cannot_be_cleared_does_not_pass_for_the_new_controller(context, monkeypatch):
    # Only the process behind the mark makes it count: here the stopped
    # controller's mark stays, and names a process that is gone.
    marker = context.run_state_dir / "backend_settled"
    clock = [1000.0]
    real_unlink = Path.unlink

    def unlink(self, *args, **kwargs):
        if self == marker:
            raise PermissionError("immutable")
        return real_unlink(self, *args, **kwargs)

    def sleep(seconds):
        clock[0] += seconds
        assert clock[0] - 1000.0 < 2 * catalog.CONTROLLER_SETTLE_SECONDS, "the wait has no bound"

    monkeypatch.setattr(Path, "unlink", unlink)
    monkeypatch.setattr(catalog.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(catalog.time, "sleep", sleep)
    with _restartable(context, "enforce"), mock.patch.object(
            catalog.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")):
        marker.write_text("4194000\n")  # no such process
        with pytest.raises(RuntimeError, match="did not finish starting"):
            catalog._refresh_managed_runtime(context)


def test_apply_reports_the_program_the_restarted_controller_loaded(context, monkeypatch):
    # End to end: the launcher run loads program A, the restarted controller
    # replaces it with B while Apply waits, and Apply names B. Written with a
    # capital to show the mode is read as the launcher reads it.
    module = next(item for item in catalog.discover(context) if item.kind == "icmp")
    marker = context.run_state_dir / "backend_settled"
    program = ["none"]
    steps = []

    def run(command, **kwargs):
        if command[0] == "bash":
            program[0] = "A"
        steps.append(command[1] if command[0] == "systemctl" else "sync-once")
        return subprocess.CompletedProcess(command, 0, "", "")

    def sleep(seconds):
        steps.append("poll")
        program[0] = "B"
        marker.write_text("222\n")

    monkeypatch.setattr(catalog, "_daemon_matches", lambda context, pid, proc_root=None: True)
    monkeypatch.setattr(catalog.time, "sleep", sleep)
    monkeypatch.setattr(catalog.module_runtime, "verify_icmp", lambda root, enabled: program[0])
    with _restartable(context, "Enforce"), mock.patch.object(catalog.subprocess, "run", side_effect=run), \
            catalog.progress_to(steps.append):
        result = catalog.configure(context, module, {"enabled": True}, apply=True)
    assert result == "ICMP applied; program B protects IPv4 and IPv6 Echo Replies."
    assert steps[-5:] == ["starting the policy controller", "start", "waiting for the policy controller",
                          "poll", "verifying what was loaded"]
