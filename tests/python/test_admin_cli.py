import subprocess
import stat
import sys
import tempfile
import unittest
import json
from io import StringIO
from pathlib import Path
from unittest import mock

import pytest

import auto_xdp.admin.main as admin_main
import auto_xdp.admin.detect as admin_detect
import auto_xdp.admin.runtime as admin_runtime
import auto_xdp.admin.cli as admin_cli
from auto_xdp.admin import approvals
from auto_xdp.admin import config_file, formatting, handlers, ports
from auto_xdp.state import DesiredState, ExposureDecision, ObservedState, RuntimeEndpoint


pytestmark = pytest.mark.component


@pytest.mark.parametrize("command", ["tui", "stats"])
@pytest.mark.parametrize("configured,override,expected", [
    ("", None, ""),
    ("lan0", None, "lan0"),
    ("lan0 lan1", None, "lan0 lan1"),
    ("wan0", "lan0", "lan0"),
    ("lan0 lan1", "lan1", "lan1"),
    ("", "lan0", "lan0"),
])
def test_monitor_interface_selection(command, configured, override, expected):
    # The shell wrapper passes configured interfaces before the subcommand.
    argv = ["--config", "/tmp/auto_xdp.toml", "--iface", configured, command]
    if override is not None:
        argv.extend(["--interface", override])
    assert admin_cli.build_parser().parse_args(argv).iface == expected


def test_tui_interrupt_exits_quietly(tmp_path, capsys):
    with mock.patch("auto_xdp.tui.app.run_tui", side_effect=KeyboardInterrupt):
        assert admin_cli.main(["--config", str(tmp_path / "config.toml"), "tui"]) == 130
    assert capsys.readouterr().err == ""


def test_tui_graph_interval_is_independent_of_inventory():
    args = admin_cli.build_parser().parse_args(["--config", "/unused", "tui", "--interval", "5", "--graph-interval", "0.5"])
    assert (args.interval, args.graph_interval) == (5, 0.5)


@pytest.mark.parametrize("value", ["0", "-1", "0.05", "nan", "inf"])
def test_invalid_tui_graph_interval_reports_error_before_opening_terminal(value, capsys):
    assert admin_cli.main(["--config", "/unused", "tui", "--graph-interval", value]) == 1
    assert "at least 0.1 seconds" in capsys.readouterr().err


class AdminCliTests(unittest.TestCase):
    def test_shared_management_clients_work_without_importing_cli(self):
        # A fresh interpreter catches both direct and delayed imports of the CLI.
        result = subprocess.run([sys.executable, "-c", '''
import sys
sys.modules["auto_xdp.admin.cli"] = None

import tempfile
from pathlib import Path
from auto_xdp.admin import approvals
from auto_xdp.tui import app as tui
from auto_xdp.tui import traffic as tui_traffic
from auto_xdp.admin import config_file, detect, formatting, handlers, ports, stats

assert tui.collect_ports is ports.collect_ports
assert tui.collect_stats_rows is stats.collect_stats_rows
assert tui.detect_backend is detect.detect_backend
assert tui.human_bytes is tui_traffic.human_bytes is formatting.human_bytes
assert formatting.format_rate(10, 125, 1) == "10.00 pps / 1.00 Kbps"
assert set(handlers.BUILTIN_SLOT_INFO) == {"gre", "esp", "sctp"}
with tempfile.TemporaryDirectory() as directory:
    config = Path(directory) / "config.toml"
    store = Path(directory) / "approvals.json"
    config_file.write_toml(config, {
        "subjects": {"web": {"resolve": {"systemd_unit": "web.service"}}},
    })
    request = approvals.create_request(
        store, config, subject="web", zone="public", protocol="tcp",
        ports=[443], reason="management service contract",
    )
    approvals.approve_request(store, config, request["id"])
    assert approvals.list_grants(config)[0]["ports"] == [443]
    approvals.revoke_request(store, config, request["id"])
    assert approvals.list_grants(config) == []
'''], capture_output=True, text=True, cwd=Path(__file__).resolve().parents[2])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_handler_source_compile_includes_installed_shared_bpf_headers(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            source = root / "handler.c"
            source.write_text("/* compile command contract */\n")
            sdk = root / "install" / "handlers"
            with mock.patch.object(handlers, "run_checked") as run, \
                 mock.patch.object(handlers, "_resolve_target_arch", return_value=("x86", None)), \
                 mock.patch.object(handlers, "_resolve_asm_include", return_value="/usr/include"):
                handlers.compile_handler_source(source, 47, root / "output", sdk_dir=sdk)
            self.assertIn(f"-I{sdk}", run.call_args.args[0])
            self.assertIn(f"-I{sdk.parent / 'bpf' / 'include'}", run.call_args.args[0])
            self.assertTrue(run.call_args.kwargs["include_detail"])

    def test_approval_store_supports_persistent_axdp_path(self):
        with mock.patch.dict(
            "os.environ", {"AUTO_XDP_APPROVAL_STORE": "/etc/auto_xdp/approvals.json"}
        ):
            self.assertEqual(
                approvals.store_path("/run/auto_xdp"),
                Path("/etc/auto_xdp/approvals.json"),
            )

    def test_xdp_detection_preserves_offload_mode(self):
        with mock.patch.object(
            admin_detect.subprocess,
            "check_output",
            return_value='[{"ifname":"eth0","xdp":{"mode":3,"prog":{"id":77}}}]',
        ):
            self.assertEqual(admin_detect.iface_xdp_state("eth0"), "offload")

    def test_allow_and_deny_service_shortcuts_update_policy_and_audit(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "config.toml"
            run_dir = root / "run"
            config_path.write_text("[zones.public]\ninterfaces = []\n[policy]\nmode = \"audit\"\n")

            with mock.patch.object(admin_cli.os, "geteuid", return_value=0), \
                 mock.patch.object(admin_cli.os, "fchown"), mock.patch.object(admin_cli.os, "chown"), \
                 mock.patch.object(approvals, "reload_daemon"):
                self.assertEqual(admin_cli.main([
                    "--config", str(config_path), "--run-state-dir", str(run_dir),
                    "allow", "paper.service", "tcp/25565", "--profile", "minecraft",
                ]), 0)
                self.assertEqual(admin_cli.main([
                    "--config", str(config_path), "--run-state-dir", str(run_dir),
                    "deny", "paper.service", "tcp/25565",
                ]), 0)

            config = config_path.read_text()
            self.assertIn('systemd_unit = "paper.service"', config)
            self.assertIn('profile = "minecraft"', config)
            self.assertIn("ports = []", config)
            state = json.loads((run_dir / "approval_requests.json").read_text())
            self.assertEqual(
                [item["action"] for item in state["history"]],
                ["request", "approve", "deny"],
            )

    def test_allow_container_shortcut_accepts_tcp_or_udp_endpoint(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "config.toml"
            run_dir = root / "run"
            config_path.write_text("[zones.public]\ninterfaces = []\n[policy]\nmode = \"audit\"\n")

            with mock.patch.object(admin_cli.os, "geteuid", return_value=0), \
                 mock.patch.object(admin_cli.os, "fchown"), mock.patch.object(admin_cli.os, "chown"), \
                 mock.patch.object(approvals, "reload_daemon"):
                self.assertEqual(admin_cli.main([
                    "--config", str(config_path), "--run-state-dir", str(run_dir),
                    "allow", "--subject", "docker:a833cfc68335", "udp/19132",
                ]), 0)

            config = config_path.read_text()
            self.assertIn('container_runtime = "docker"', config)
            self.assertIn('container_id = "a833cfc68335"', config)
            self.assertIn("ports = [19132]", config)

    def test_admin_parser_reports_axdp_program_name(self):
        self.assertEqual(admin_cli.build_parser().prog, "axdp")

    def test_policy_mode_round_trip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "config.toml"
            config_path.write_text("[firewall]\nbogon_filter = false\n[policy]\nmode = \"audit\"\n")

            with mock.patch.object(admin_cli.os, "geteuid", return_value=0), \
                 mock.patch.object(admin_cli.os, "fchown"), mock.patch.object(admin_cli.os, "chown"):
                self.assertEqual(
                    admin_cli.main(["--config", str(config_path), "policy", "mode", "enforce"]),
                    0,
                )
            self.assertIn('mode = "enforce"', config_path.read_text())
            self.assertIn("bogon_filter = false", config_path.read_text())

    def test_deactivate_runtime_detaches_only_owned_xdp_and_removes_pins(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            env_config = root / "auto_xdp.env"
            pin_dir = root / "sys" / "fs" / "bpf" / "xdp_fw"
            run_dir = root / "run"
            pin_dir.mkdir(parents=True)
            run_dir.mkdir()
            (pin_dir / "prog").write_text("")
            staged = [pin_dir.with_name(f"xdp_fw{suffix}") for suffix in ("_next", "_rollback", "_verifier")]
            for directory in staged:
                directory.mkdir()
                (directory / "prog").write_text("")
            env_config.write_text(f'IFACES="eth0"\nRUNTIME_STATE="{root / "runtime.json"}"\n')
            attached = {"eth0": 77}

            def run_text(command):
                if command[:4] == ["ip", "link", "set", "dev"]:
                    attached[command[4]] = None
                return subprocess.CompletedProcess(command, 0, "", "")

            context = admin_runtime.RuntimeContext(env_config, pin_dir, run_dir, "inet", "auto_xdp")
            with mock.patch.object(admin_runtime, "_pinned_xdp_program_id", return_value=77), \
                 mock.patch.object(admin_runtime, "_iface_xdp_program_id", side_effect=lambda iface: attached[iface]), \
                 mock.patch.object(admin_runtime, "_iface_xdp_state", return_value="native"), \
                 mock.patch.object(admin_runtime, "_all_interface_names", return_value=[]), \
                 mock.patch.object(admin_runtime, "_command_exists", return_value=False), \
                 mock.patch.object(admin_runtime, "_run_text", side_effect=run_text):
                messages = admin_runtime.deactivate_runtime(context)

            self.assertFalse(pin_dir.exists())
            self.assertEqual([directory for directory in staged if directory.exists()], [])
            self.assertIn("detached Auto XDP from eth0", messages)

    def test_deactivate_runtime_refuses_unknown_or_multiple_modes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            env = root / "env"
            env.write_text(f'IFACES="eth0"\nRUNTIME_STATE="{root / "runtime.json"}"\n')
            context = admin_runtime.RuntimeContext(env, root / "pins", root / "run", "inet", "auto_xdp")
            for mode in ("unknown", "multi"):
                with self.subTest(mode=mode), \
                     mock.patch.object(admin_runtime, "_pinned_xdp_program_id", return_value=77), \
                     mock.patch.object(admin_runtime, "_iface_xdp_program_id", return_value=77), \
                     mock.patch.object(admin_runtime, "_all_interface_names", return_value=[]), \
                     mock.patch.object(admin_runtime, "_iface_xdp_state", return_value=mode), \
                     mock.patch.object(admin_runtime, "_run_text") as run:
                    with self.assertRaisesRegex(RuntimeError, "cannot determine a single XDP attachment mode"):
                        admin_runtime.deactivate_runtime(context)
                    run.assert_not_called()

    def test_deactivate_runtime_includes_previously_managed_interfaces(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            env_config = root / "auto_xdp.env"
            pin_dir = root / "sys" / "fs" / "bpf" / "xdp_fw"
            run_dir = root / "run"
            pin_dir.mkdir(parents=True)
            run_dir.mkdir()
            (pin_dir / "prog").write_text("")
            env_config.write_text(f'IFACES="eth0"\nRUNTIME_STATE="{root / "runtime.json"}"\n')
            attached = {"eth0": None, "eth1": 77}

            def run_text(command):
                if command[:4] == ["ip", "link", "set", "dev"]:
                    attached[command[4]] = None
                return subprocess.CompletedProcess(command, 0, "", "")

            context = admin_runtime.RuntimeContext(
                env_config, pin_dir, run_dir, "inet", "auto_xdp"
            )
            with mock.patch.object(admin_runtime, "_pinned_xdp_program_id", return_value=77), \
                 mock.patch.object(
                     admin_runtime,
                     "_iface_xdp_program_id",
                     side_effect=lambda iface: attached[iface],
                 ), \
                 mock.patch.object(admin_runtime, "_iface_xdp_state", return_value="native"), \
                 mock.patch.object(admin_runtime, "_all_interface_names", return_value=["eth0", "eth1"]), \
                 mock.patch.object(admin_runtime, "_command_exists", return_value=False), \
                 mock.patch.object(admin_runtime, "_run_text", side_effect=run_text):
                messages = admin_runtime.deactivate_runtime(context)

            self.assertIn("detached Auto XDP from eth1", messages)

    def test_deactivate_runtime_rejects_unsafe_pin_root(self):
        context = admin_runtime.RuntimeContext(
            Path("/tmp/absent-auto-xdp.env"), Path("/"), Path("/tmp/run"),
            "inet", "auto_xdp",
        )
        with self.assertRaisesRegex(RuntimeError, "unsafe BPF pin path"):
            admin_runtime.deactivate_runtime(context)

    def test_full_disable_removes_conntrack_activation_before_deleting_pins(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pins = root / "bpf" / "xdp_fw"
            pins.mkdir(parents=True)
            context = admin_runtime.RuntimeContext(root / "env", pins, root / "run", "inet", "auto_xdp")
            with mock.patch.object(admin_runtime, "_load_json_file", return_value={}), \
                 mock.patch.object(admin_runtime, "_pinned_xdp_program_id", return_value=None), \
                 mock.patch.object(admin_runtime, "_command_exists", return_value=True), \
                 mock.patch.object(admin_runtime, "_run_text", return_value=
                                   subprocess.CompletedProcess([], 1, "", "")), \
                 mock.patch("auto_xdp.bpf.conntrack.configure") as configure:
                configure.side_effect = RuntimeError("cannot remove tracking table")
                with self.assertRaisesRegex(RuntimeError, "cannot remove"):
                    admin_runtime.deactivate_runtime(context)
                self.assertTrue(pins.exists(), "cleanup failure must retain retry assets")
                configure.side_effect = None
                admin_runtime.deactivate_runtime(context)
                configure.assert_called_with(remove=True)
                self.assertFalse(pins.exists())

    def test_deactivate_runtime_refuses_foreign_xdp(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            env_config = root / "auto_xdp.env"
            pin_dir = root / "sys" / "fs" / "bpf" / "xdp_fw"
            pin_dir.mkdir(parents=True)
            (pin_dir / "prog").write_text("")
            env_config.write_text(f'IFACES="eth0"\nRUNTIME_STATE="{root / "runtime.json"}"\n')
            context = admin_runtime.RuntimeContext(env_config, pin_dir, root / "run", "inet", "auto_xdp")

            with mock.patch.object(admin_runtime, "_pinned_xdp_program_id", return_value=77), \
                 mock.patch.object(admin_runtime, "_iface_xdp_program_id", return_value=88):
                with self.assertRaisesRegex(RuntimeError, "non-Auto-XDP"):
                    admin_runtime.deactivate_runtime(context)
            self.assertTrue(pin_dir.exists())

    def test_backend_report_treats_audit_without_dataplane_as_healthy(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "config.toml"
            env_config = root / "auto_xdp.env"
            install_dir = root / "install"
            install_dir.mkdir()
            (install_dir / "release.json").write_text('{"release":"test-release"}\n')
            config_path.write_text('[policy]\nmode = "audit"\n')
            env_config.write_text(
                f'IFACES="eth0"\nTOML_CONFIG="{config_path}"\nINSTALL_DIR="{install_dir}"\n'
                f'RUNTIME_STATE="{root / "runtime.json"}"\nMACHINE_STATE="{root / "machine.json"}"\n'
                f'INSTALL_TRANSACTION_FILE="{root / "install-transaction.json"}"\n'
            )
            context = admin_runtime.RuntimeContext(
                env_config, root / "bpf", root / "run", "inet", "auto_xdp"
            )

            # The machine's own interfaces must not decide the report.
            with mock.patch.object(admin_runtime, "detect_backend", side_effect=RuntimeError("none")), \
                 mock.patch.object(admin_runtime, "_iface_xdp_state", return_value="off"), \
                 mock.patch.object(admin_runtime, "read_system_links", return_value=[]):
                report = admin_runtime.collect_backend_report(context)

            self.assertEqual(report.backend, "inactive")
            self.assertTrue(report.healthy)
            self.assertEqual(report.policy, "audit (data plane inactive)")

    def test_backend_report_audits_new_interfaces_and_discovery_failure(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            machine = root / "machine.json"
            runtime = root / "runtime.json"
            env = root / "env"
            config = root / "config.toml"
            config.write_text('[policy]\nmode="enforce"\n')
            env.write_text(f'IFACES="eth0"\nMACHINE_STATE="{machine}"\nRUNTIME_STATE="{runtime}"\nTOML_CONFIG="{config}"\nINSTALL_DIR="{root}"\n'
                           f'INSTALL_TRANSACTION_FILE="{root / "install-transaction.json"}"\n')
            runtime.write_text(json.dumps({"healthy": True, "interfaces": {"eth0": {"program_id": 10}}}))
            context = admin_runtime.RuntimeContext(env, root / "bpf", root / "run", "inet", "auto_xdp")
            links = [{"ifname": name, "flags": ["UP"], "link_type": "ether"}
                     for name in ("eth0", "new-uplink")]
            for backend, selection, inventory, expected_healthy in (
                ("xdp", "auto", links, False), ("xdp", "auto", links[:1], True),
                ("xdp", "explicit", links, True),
                ("xdp", "auto", ValueError("query failed"), False),
                ("nftables", "auto", links, True), ("inactive", "auto", links, True),
            ):
                machine.write_text(json.dumps({"selection": selection}))
                with self.subTest(backend=backend, selection=selection, inventory=inventory), \
                     mock.patch.object(admin_runtime, "read_system_links", side_effect=
                                       inventory if isinstance(inventory, ValueError) else lambda: inventory), \
                     mock.patch.object(admin_runtime, "detect_backend", return_value=backend), \
                     mock.patch.object(admin_runtime, "_iface_xdp_state", return_value=
                                       "native" if backend == "xdp" else "off"), \
                     mock.patch.object(admin_runtime, "_nft_policy_schema", return_value="policy_schema_v2"), \
                     mock.patch.object(admin_runtime, "_iface_xdp_program_id", return_value=10):
                    report = admin_runtime.collect_backend_report(context)
                self.assertEqual(report.healthy, expected_healthy)
                if isinstance(inventory, list) and len(inventory) == 2:
                    self.assertEqual(report.unprotected_interfaces, ["new-uplink"] if backend == "xdp" else [])
                    self.assertIn("new-uplink=ether", admin_runtime.render_backend_text(report))
                    if backend != "xdp":
                        self.assertNotIn("not covered", admin_runtime.render_backend_text(report))
                        self.assertEqual(json.loads(admin_runtime.render_backend_json(report))["unprotected_interfaces"], [])
                elif isinstance(inventory, ValueError):
                    self.assertEqual(report.interface_discovery_error, "query failed")

    def test_backend_report_explains_an_nftables_fallback_and_how_to_retry(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            runtime, env, config = (root / name for name in ("runtime.json", "env", "config.toml"))
            env.write_text(f'IFACES="eth0"\nRUNTIME_STATE="{runtime}"\nTOML_CONFIG="{config}"\nINSTALL_DIR="{root}"\n'
                           f'MACHINE_STATE="{root / "machine.json"}"\n'
                           f'INSTALL_TRANSACTION_FILE="{root / "install-transaction.json"}"\n')
            context = admin_runtime.RuntimeContext(env, root / "bpf", root / "run", "inet", "auto_xdp")
            reason = "XDP activation failed: XDP attach failed on eth0: native [unsupported, exit 2]: no driver support"
            cases = (
                # label, preferred, backend, recorded state, expected origin, retry text
                ("automatic", "auto", "nftables",
                 {"requested_backend": "auto", "fallback_reason": reason, "fallback_origin": "runtime"},
                 "runtime", "automatic fallback; 'axdp restart' or a reboot tries XDP again"
                 ' (daemon.preferred_backend = "nftables" stops the attempts)'),
                ("installer", "auto", "nftables",
                 {"requested_backend": "auto", "fallback_reason": "compiled XDP object not found",
                  "fallback_origin": "installer"},
                 "installer", "selected by the installer; run the installer again"),
                ("schema 1 installer", "auto", "nftables",
                 {"requested_backend": "auto", "fallback_reason": "BPF object compilation failed"},
                 "installer", "selected by the installer"),
                ("explicit nftables", "nftables", "nftables",
                 {"requested_backend": "nftables", "fallback_origin": "installer",
                  "fallback_reason": "explicitly selected by daemon.preferred_backend"}, "installer", None),
                # Recorded for preferred_backend = "nftables"; the launcher no longer keeps it.
                ("other request", "auto", "nftables",
                 {"requested_backend": "nftables", "fallback_origin": "installer",
                  "fallback_reason": "explicitly selected by daemon.preferred_backend"}, None, None),
                ("data plane off", "auto", "inactive",
                 {"requested_backend": "auto", "fallback_reason": reason, "fallback_origin": "runtime"},
                 "runtime", None),
                ("no fallback", "auto", "nftables", {"requested_backend": "auto"}, None, None),
                ("unknown origin", "auto", "nftables",
                 {"requested_backend": "auto", "fallback_reason": reason, "fallback_origin": "operator"},
                 None, None),
                ("origin without reason", "auto", "nftables",
                 {"requested_backend": "auto", "fallback_origin": "runtime"}, None, None),
                # nftables covers an attempt that may still be running: the
                # usual hint would have the operator restart into it.
                ("attempt unfinished", "auto", "nftables",
                 {"requested_backend": "auto", "fallback_origin": "runtime",
                  "fallback_reason": "XDP activation is in progress or was interrupted"},
                 "runtime", "a start is attempting XDP now, or was interrupted while doing so;"
                 " if no start is running, 'axdp restart' or a reboot tries XDP again"),
            )
            for label, preferred, backend, state, origin, retry in cases:
                config.write_text(f'[policy]\nmode="enforce"\n[daemon]\npreferred_backend="{preferred}"\n')
                runtime.write_text(json.dumps({"healthy": True, "active_backend": "nftables", **state}))
                detect = {"return_value": backend} if backend != "inactive" else {"side_effect": RuntimeError("none")}
                if backend == "inactive":
                    config.write_text(f'[policy]\nmode="audit"\n[daemon]\npreferred_backend="{preferred}"\n')
                with self.subTest(case=label), \
                     mock.patch.object(admin_runtime, "read_system_links", return_value=[]), \
                     mock.patch.object(admin_runtime, "detect_backend", **detect), \
                     mock.patch.object(admin_runtime, "_nft_policy_schema", return_value="policy_schema_v2"), \
                     mock.patch.object(admin_runtime, "_iface_xdp_state", return_value="off"):
                    report = admin_runtime.collect_backend_report(context)
                    text = admin_runtime.render_backend_text(report)
                    payload = json.loads(admin_runtime.render_backend_json(report))
                    self.assertTrue(report.healthy)
                    self.assertEqual(report.fallback_origin, origin)
                    self.assertEqual(payload["fallback_origin"], origin)
                    self.assertEqual(payload["fallback_reason"], state.get("fallback_reason"))
                    if state.get("fallback_reason"):
                        self.assertIn(f"Fallback  : {state['fallback_reason']}", text)
                    else:
                        self.assertNotIn("Fallback", text)
                    if retry:
                        self.assertIn(f"Retry XDP : {retry}", text)
                        self.assertEqual(text.count("Retry XDP"), 1)
                    else:
                        self.assertNotIn("Retry XDP", text)

    def test_deactivate_runtime_forgets_the_held_fallback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            env_config = root / "auto_xdp.env"
            run_dir = root / "run"
            run_dir.mkdir()
            env_config.write_text(f'IFACES="eth0"\nRUNTIME_STATE="{root / "runtime.json"}"\n')
            for name in ("backend", "xdp_mode", "xdp_fallback", "unrelated"):
                (run_dir / name).write_text("x\n")
            context = admin_runtime.RuntimeContext(
                env_config, root / "sys" / "fs" / "bpf" / "xdp_fw", run_dir, "inet", "auto_xdp"
            )
            with mock.patch.object(admin_runtime, "_pinned_xdp_program_id", return_value=None), \
                 mock.patch.object(admin_runtime, "_iface_xdp_program_id", return_value=None), \
                 mock.patch.object(admin_runtime, "_all_interface_names", return_value=[]), \
                 mock.patch.object(admin_runtime, "_command_exists", return_value=False):
                admin_runtime.deactivate_runtime(context)
            # The next enforced start must attempt XDP again.
            self.assertEqual(sorted(path.name for path in run_dir.iterdir()), ["unrelated"])

    def test_backend_report_preserves_exclusions_when_interfaces_appear_later(self):
        from auto_xdp import install_state

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            machine, runtime, env, config = (root / name for name in ("machine.json", "runtime.json", "env", "config.toml"))
            env.write_text(f'IFACES="eth0"\nMACHINE_STATE="{machine}"\nRUNTIME_STATE="{runtime}"\nTOML_CONFIG="{config}"\nINSTALL_DIR="{root}"\n'
                           f'INSTALL_TRANSACTION_FILE="{root / "install-transaction.json"}"\n')
            runtime.write_text(json.dumps({"healthy": True, "interfaces": {"eth0": {"program_id": 10}}}))
            context = admin_runtime.RuntimeContext(env, root / "bpf", root / "run", "inet", "auto_xdp")
            links = [{"ifname": name, "flags": ["UP"], "link_type": "ether"}
                     for name in ("eth0", "later-uplink")]
            selected, excluded = install_state.select_interfaces(links[:1], excluded_names=["later-uplink"])
            saved = install_state.merge_machine_state({}, selected, excluded, selection="auto", links=links[:1])
            for label, state, interface_config in (
                ("saved exclusion", saved, ""),
                ("legacy state", {"selection": "auto", "excluded": {}},
                 '\n[interfaces]\nexclude=["later-uplink"]\n'),
            ):
                machine.write_text(json.dumps(state))
                config.write_text('[policy]\nmode="enforce"\n' + interface_config)
                with self.subTest(case=label), \
                     mock.patch.object(admin_runtime, "read_system_links", return_value=links), \
                     mock.patch.object(admin_runtime, "detect_backend", return_value="xdp"), \
                     mock.patch.object(admin_runtime, "_iface_xdp_state", return_value="native"), \
                     mock.patch.object(admin_runtime, "_iface_xdp_program_id", return_value=10):
                    report = admin_runtime.collect_backend_report(context)
                    self.assertTrue(report.healthy)
                    self.assertEqual(report.unprotected_interfaces, [])
                    self.assertEqual(report.excluded_interfaces["later-uplink"], "configured exclusion")

    def test_approval_workflow_updates_and_reverts_service_exposure(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "config.toml"
            store_path = root / "run" / "approval_requests.json"
            config_path.write_text(
                "[zones.public]\ninterfaces = []\n"
                "[subjects.web.resolve]\nsystemd_unit = \"nginx.service\"\n"
            )

            request = approvals.create_request(
                store_path,
                config_path,
                subject="web",
                zone="public",
                protocol="tcp",
                ports=[443],
                reason="publish the website",
                actor="tester",
            )
            self.assertEqual(request["status"], "pending")
            with mock.patch.object(approvals, "reload_daemon"):
                approved = approvals.approve_request(store_path, config_path, request["id"], actor="approver")
            self.assertEqual(approved["status"], "approved")
            self.assertIn("ports = [443]", config_path.read_text())
            self.assertEqual(approvals.list_grants(config_path)[0]["ports"], [443])

            with mock.patch.object(approvals, "reload_daemon"):
                revoked = approvals.revoke_request(store_path, config_path, request["id"], actor="approver")
            self.assertEqual(revoked["status"], "revoked")
            self.assertIn("ports = []", config_path.read_text())
            state = json.loads(store_path.read_text())
            self.assertEqual(state["revision"], 3)
            self.assertEqual([item["action"] for item in state["history"]], ["request", "approve", "revoke"])

    def test_approval_history_renders_request_context_and_actor(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "config.toml"
            store_path = root / "run" / "approval_requests.json"
            config_path.write_text(
                "[zones.public]\ninterfaces = []\n"
                "[subjects.web.resolve]\nsystemd_unit = \"nginx.service\"\n"
            )
            request = approvals.create_request(
                store_path,
                config_path,
                subject="web",
                zone="public",
                protocol="tcp",
                ports=[443],
                reason="publish the website",
                actor="requester",
            )
            approvals.approve_request(store_path, config_path, request["id"], actor="approver")
            args = mock.Mock(run_state_dir=str(store_path.parent), json=False)

            with mock.patch("sys.stdout", new=StringIO()) as output:
                self.assertEqual(admin_cli._cmd_approval_history(args), 0)

            history = output.getvalue()
            self.assertIn("changed_by=requester", history)
            self.assertIn("changed_by=approver", history)
            self.assertIn("service=nginx.service", history)
            self.assertIn("subject=web", history)
            self.assertIn("zone=public", history)
            self.assertIn("endpoint=TCP/443", history)
            self.assertIn("reason=publish the website", history)

    def test_config_files_are_created_and_rewritten_root_only(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "config.toml"
            self.assertEqual(admin_cli.main(["--config", str(config_path), "config", "init"]), 0)
            self.assertEqual(stat.S_IMODE(config_path.stat().st_mode), 0o600)

            config_file.read_snapshot(config_path).save({"policy": {"mode": "enforce"}})
            self.assertEqual(stat.S_IMODE(config_path.stat().st_mode), 0o600)

    def test_approval_new_subject_requires_runtime_identity(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "config.toml"
            config_path.write_text("[zones.public]\ninterfaces = []\n")
            with self.assertRaisesRegex(ValueError, "systemd-unit or --process-name"):
                approvals.create_request(
                    root / "approval.json",
                    config_path,
                    subject="web",
                    zone="public",
                    protocol="tcp",
                    ports=[443],
                    reason="missing resolver",
                )

    def test_approval_rejects_resolver_owned_by_another_subject(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "config.toml"
            config_path.write_text(
                "[zones.public]\ninterfaces = []\n"
                "[subjects.web.resolve]\nsystemd_unit = \"nginx.service\"\n"
                "[subjects.web.exposure.public.tcp]\nports = [80]\n"
            )

            with self.assertRaisesRegex(ValueError, "resolver already belongs to subject web"):
                approvals.create_request(
                    root / "approval.json",
                    config_path,
                    subject="website",
                    zone="public",
                    protocol="tcp",
                    ports=[443],
                    reason="duplicate resolver",
                    systemd_unit="nginx.service",
                )

    def test_approval_commands_are_root_only(self):
        parser = admin_cli.build_parser()
        self.assertEqual(parser.parse_args(["--config", "/tmp/c.toml", "approval", "list"]).command, "approval")
        with mock.patch.object(admin_cli.os, "geteuid", return_value=1000), mock.patch("sys.stderr", new=StringIO()):
            self.assertEqual(admin_cli.main(["--config", "/tmp/c.toml", "approval", "list"]), 77)

    def test_exposure_and_explain_render_policy_decisions(self):
        endpoint = RuntimeEndpoint(
            "tcp", "0.0.0.0", 443, "wildcard", "public", "nginx.service", "exact", "systemd-cgroup"
        )
        decision = ExposureDecision(endpoint, "allow", "matched explicit exposure grant", "website", "web")
        args = mock.Mock(config="/tmp/config.toml", iface="", bpf_pin_dir="/tmp/bpf", run_state_dir="/tmp/run", nft_family="inet", nft_table="auto_xdp", endpoint="tcp/443")
        with mock.patch.object(admin_cli, "_policy_snapshot", return_value=(ObservedState(), DesiredState(exposure_decisions=[decision]))), \
             mock.patch.object(admin_cli, "_active_backend_name", return_value="xdp"), \
             mock.patch("sys.stdout", new=StringIO()) as output:
            self.assertEqual(admin_cli._cmd_exposure(args), 0)
            exposure = output.getvalue()
        self.assertIn("PUBLIC", exposure)
        self.assertIn("443/tcp", exposure)
        self.assertIn("grant: website.public_https", exposure)
        self.assertIn("status: allowed", exposure)

        with mock.patch.object(admin_cli, "_policy_snapshot", return_value=(ObservedState(), DesiredState(exposure_decisions=[decision]))), \
             mock.patch.object(admin_cli, "_active_backend_name", return_value="xdp"), \
             mock.patch("sys.stdout", new=StringIO()) as output:
            self.assertEqual(admin_cli._cmd_explain(args), 0)
            explanation = output.getvalue()
        self.assertIn("ALLOW", explanation)
        self.assertIn("0.0.0.0:443", explanation)
        self.assertIn("nginx.service", explanation)
        self.assertIn("public/tcp/443", explanation)
        self.assertIn("XDP", explanation)

    def test_exposure_shows_owner_for_blocked_endpoint(self):
        endpoint = RuntimeEndpoint(
            "tcp", "0.0.0.0", 25565, "wildcard", "public",
            "paper.service", "exact", "systemd-cgroup",
        )
        decision = ExposureDecision(
            endpoint, "block", "no explicit exposure grant", "", "minecraft"
        )
        args = mock.Mock(
            config="/tmp/config.toml", iface="", bpf_pin_dir="/tmp/bpf",
            run_state_dir="/tmp/run", nft_family="inet", nft_table="auto_xdp",
        )
        with mock.patch.object(
            admin_cli,
            "_policy_snapshot",
            return_value=(ObservedState(), DesiredState(exposure_decisions=[decision])),
        ), mock.patch.object(admin_cli, "_active_backend_name", return_value="inactive"), \
             mock.patch("sys.stdout", new=StringIO()) as output:
            self.assertEqual(admin_cli._cmd_exposure(args), 0)

        self.assertIn("owner: paper.service", output.getvalue())
        self.assertIn("status: blocked", output.getvalue())

    def test_explain_missing_endpoint_is_blocked(self):
        args = mock.Mock(config="/tmp/config.toml", iface="", bpf_pin_dir="/tmp/bpf", run_state_dir="/tmp/run", nft_family="inet", nft_table="auto_xdp", endpoint="tcp/443")
        with mock.patch.object(admin_cli, "_policy_snapshot", return_value=(ObservedState(), DesiredState())), \
             mock.patch.object(admin_cli, "_active_backend_name", return_value="nftables"), \
             mock.patch("sys.stdout", new=StringIO()) as output:
            self.assertEqual(admin_cli._cmd_explain(args), 0)
        self.assertIn("BLOCK", output.getvalue())
        self.assertIn("not listening", output.getvalue())

    def test_human_format_helpers_render_expected_output(self):
        # Migrated from the removed bash helpers (human_bytes / human_bps /
        # format_rate) shared by the CLI and TUI.
        self.assertEqual(formatting.human_bytes(1536), "1.50 KiB")
        self.assertEqual(formatting.human_bytes(-1), "-")
        self.assertEqual(formatting.human_bytes(512), "512 B")
        self.assertEqual(formatting.human_bps(1500), "1.50 Kbps")
        self.assertEqual(formatting.human_bps(-1), "-")
        self.assertEqual(formatting.format_rate(10, 125, 1), "10.00 pps / 1.00 Kbps")
        self.assertEqual(formatting.format_rate(-1, 125, 1), "-")

    def test_stats_parser_sets_expected_flags(self):
        parser = admin_cli.build_parser()
        args = parser.parse_args(
            ["--config", "/tmp/c.toml", "stats", "--watch", "--rates", "--interval", "5"]
        )
        self.assertTrue(args.watch)
        self.assertTrue(args.rates)
        self.assertEqual(args.interval, 5.0)

    def test_view_commands_preserve_wrapper_interfaces(self):
        parser = admin_cli.build_parser()
        for command in ("stats", "tui"):
            for interfaces in ("enp8s0", "enp1s0 enp8s0"):
                with self.subTest(command=command, interfaces=interfaces):
                    args = parser.parse_args(
                        ["--config", "/tmp/c.toml", "--iface", interfaces, command]
                    )
                    self.assertEqual(args.iface, interfaces)

    def test_view_commands_explicit_interface_overrides_wrapper(self):
        parser = admin_cli.build_parser()
        for command in ("stats", "tui"):
            with self.subTest(command=command):
                args = parser.parse_args(
                    ["--config", "/tmp/c.toml", "--iface", "enp1s0 enp8s0",
                     command, "--interface", "enp8s0"]
                )
                self.assertEqual(args.iface, "enp8s0")

    def test_view_commands_keep_global_default_without_interface(self):
        parser = admin_cli.build_parser()
        for command in ("stats", "tui"):
            with self.subTest(command=command):
                args = parser.parse_args(["--config", "/tmp/c.toml", command])
                self.assertEqual(args.iface, "")

    def test_selected_interface_ports_apply_zone_allows_and_denies(self):
        zones = {(2, 22): True, (2, 443): True, (3, 22): False,
                 (3, 18080): True, (4, 53): True}
        self.assertEqual(ports._merge_zone_ports([22, 80], zones, {3}), [80, 18080])
        self.assertEqual(ports._merge_zone_ports([22, 80], zones, {2}), [22, 80, 443])

    def test_multiple_interface_ports_merge_effective_admission(self):
        zones = {(2, 22): True, (3, 22): False, (3, 18080): True, (4, 53): True}
        self.assertEqual(ports._merge_zone_ports([22], zones, {2, 3}), [22, 18080])

    def test_zone_port_reader_preserves_explicit_denials_and_closes_map(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td, "tcp_zone_whitelist")
            path.touch()
            reader = mock.Mock()
            reader.entries.return_value = {(3, 22), (3, 18080)}
            reader.value.side_effect = lambda index, port: (int(port == 18080), 0, 0, 0)
            with mock.patch.object(ports, "BpfZonePortMap", return_value=reader) as factory:
                self.assertEqual(ports._read_zone_ports(path, "=IIQQ"),
                                 {(3, 22): False, (3, 18080): True})
            factory.assert_called_once_with(str(path), "=IIQQ")
            reader.close.assert_called_once_with()

    def test_xdp_port_collection_forwards_interface_selection(self):
        with mock.patch.object(ports, "read_xdp_ports", return_value=([18080], [18081])) as read:
            self.assertEqual(ports.collect_ports("xdp", "/tmp/bpf", "inet", "auto_xdp", interfaces=["enp8s0"]),
                             ([18080], [18081]))
            read.assert_called_once_with("/tmp/bpf", interfaces=["enp8s0"])

    def test_ports_parser_sets_expected_flags(self):
        parser = admin_cli.build_parser()
        args = parser.parse_args(
            ["--config", "/tmp/c.toml", "ports", "--watch", "--interval", "7"]
        )
        self.assertTrue(args.watch)
        self.assertEqual(args.interval, 7.0)

    def test_config_init_writes_default_template(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "config.toml"

            rc = admin_cli.main(["--config", str(config_path), "config", "init"])

            self.assertEqual(rc, 0)
            self.assertTrue(config_path.exists())
            text = config_path.read_text()
            expected = (Path(admin_cli.__file__).parents[1] / "default_config.toml").read_text()
            self.assertEqual(text, expected)
            self.assertIn("[daemon]", text)
            self.assertIn("[slots]", text)
            self.assertIn('default_action = "drop"', text)

    def test_trust_add_normalizes_cidr(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "config.toml"
            config_path.write_text("[trusted_ips]\n")

            rc = admin_cli.main(
                [
                    "--config",
                    str(config_path),
                    "trust",
                    "add",
                    "203.0.113.9",
                    "office",
                ]
            )

            self.assertEqual(rc, 0)
            text = config_path.read_text()
            self.assertIn('"203.0.113.9/32" = "office"', text)

    def test_slot_load_builtin_sctp_reuses_shared_maps_and_updates_config(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "config.toml"
            bpf_pin_dir = root / "bpf"
            handlers_dir = root / "handlers"
            (bpf_pin_dir / "handlers").mkdir(parents=True)
            handlers_dir.mkdir()

            for path in (
                bpf_pin_dir / "slot_ctx_map",
                bpf_pin_dir / "sctp_whitelist",
                bpf_pin_dir / "proto_handlers",
                bpf_pin_dir / "pkt_counters",
                bpf_pin_dir / "byte_counters",
                bpf_pin_dir / "pkt_ringbuf",
                bpf_pin_dir / "evt_budget",
                bpf_pin_dir / "xdp_runtime_cfg",
            ):
                path.touch()
            (handlers_dir / "sctp_handler.o").touch()

            names = ("slot_ctx_map", "sctp_whitelist", "pkt_counters", "byte_counters", "pkt_ringbuf",
                     "evt_budget", "xdp_runtime_cfg")
            abi = handlers.HandlerMapAbi(2, 4, 4, 1, 0)
            with mock.patch.object(handlers, "handler_object_maps", return_value={name: abi for name in names}), \
                 mock.patch.object(handlers, "pinned_handler_map_abi", return_value=abi), \
                 mock.patch.object(handlers, "_load_handler_object", return_value=False) as load:
                rc = admin_cli.main(
                    [
                        "--config",
                        str(config_path),
                        "--bpf-pin-dir",
                        str(bpf_pin_dir),
                        "--install-dir",
                        str(root),
                        "--handlers-dir",
                        str(handlers_dir),
                        "slot",
                        "load",
                        "sctp",
                    ]
                )

            self.assertEqual(rc, 0)
            load.assert_called_once_with(
                bpf_pin_dir / "proto_handlers", 132, handlers_dir / "sctp_handler.o",
                bpf_pin_dir / "protocol_handlers/132", mock.ANY)
            self.assertEqual(dict(load.call_args.args[4]), {name: bpf_pin_dir / name for name in names})
            text = config_path.read_text()
            self.assertIn('[slots]', text)
            self.assertIn('enabled = ["sctp"]', text)

    def test_profile_handler_load_reuses_shared_maps_and_profile_array(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            bpf_pin_dir = root / "bpf"
            bpf_pin_dir.mkdir()
            for name in (
                "tcp_profile_handlers",
                "slot_ctx_map",
                "profile_ctx_map",
                "pkt_counters",
                "byte_counters",
                "pkt_ringbuf",
                "evt_budget",
                "xdp_runtime_cfg",
            ):
                (bpf_pin_dir / name).touch()
            handler = root / "minecraft_handler.o"
            handler.touch()

            public = ["slot_ctx_map", "profile_ctx_map", "pkt_counters", "byte_counters", "pkt_ringbuf",
                      "evt_budget", "xdp_runtime_cfg"]
            abi = handlers.HandlerMapAbi(6, 4, 44, 1, 0)
            with mock.patch.object(handlers, "handler_object_programs", return_value=("handler", None)), \
                 mock.patch.object(handlers, "handler_object_maps", return_value={name: abi for name in [*public, "mc_l7_pending", "mc_verified"]}), \
                 mock.patch.object(handlers, "pinned_handler_map_abi", return_value=abi), \
                 mock.patch.object(handlers, "run_checked") as run, \
                 mock.patch.object(handlers, "_transactional_handler_pair") as swap:
                rc = admin_cli.main(
                    [
                        "--config",
                        str(root / "config.toml"),
                        "--bpf-pin-dir",
                        str(bpf_pin_dir),
                        "profile-handler",
                        "load",
                        "3",
                        str(handler),
                    ]
                )

            self.assertEqual(rc, 0)
            command = run.call_args.args[0]
            for name in (
                "slot_ctx_map", "profile_ctx_map",
                "pkt_counters", "byte_counters", "pkt_ringbuf", "evt_budget", "xdp_runtime_cfg",
            ):
                self.assertIn(name, command)
            self.assertNotIn("mc_l7_pending", command)
            self.assertNotIn("mc_verified", command)
            self.assertEqual(swap.call_args.args[0], bpf_pin_dir / "tcp_profile_handlers")
            self.assertEqual(swap.call_args.args[1], 3)
            self.assertEqual(
                swap.call_args.args[3],
                bpf_pin_dir / "profile_handlers" / "tcp" / "3",
            )

    def test_profile_handler_unload_retains_pin_when_array_delete_fails(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bpf_pin_dir = Path(tmpdir) / "bpf"
            handler_map = bpf_pin_dir / "tcp_profile_handlers"
            live_pin = bpf_pin_dir / "profile_handlers" / "tcp" / "3" / "prog"
            live_pin.parent.mkdir(parents=True)
            live_pin.touch()
            handler_map.touch()

            with mock.patch.object(handlers, "pinned_program_id", return_value=42), \
                 mock.patch.object(handlers, "_pinned_u32_lookup", return_value=42), \
                 mock.patch.object(handlers, "prog_array_update"), \
                 mock.patch.object(handlers, "prog_array_delete", return_value=False):
                rc = admin_cli.main(
                    [
                        "--config",
                        str(Path(tmpdir) / "config.toml"),
                        "--bpf-pin-dir",
                        str(bpf_pin_dir),
                        "profile-handler",
                        "unload",
                        "3",
                    ]
                )

            self.assertEqual(rc, 1)
            self.assertTrue(live_pin.exists())

    def test_slot_list_excludes_port_handler_candidates(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "config.toml"
            bpf_pin_dir = root / "bpf"
            handlers_dir = root / "handlers"
            handlers_dir.mkdir()
            bpf_pin_dir.mkdir()
            (bpf_pin_dir / "proto_handlers").touch()

            stdout = StringIO()
            with mock.patch("sys.stdout", stdout):
                rc = admin_cli.main(
                    [
                        "--config",
                        str(config_path),
                        "--bpf-pin-dir",
                        str(bpf_pin_dir),
                        "--handlers-dir",
                        str(handlers_dir),
                        "--install-dir",
                        str(root / "install"),
                        "slot",
                        "list",
                    ]
                )

            self.assertEqual(rc, 0)
            output = stdout.getvalue()
            self.assertIn("Available handlers:", output)
            self.assertNotIn("minecraft_handler", output)
            self.assertNotIn("minecraft", output)

    def test_port_handler_list_shows_available_local_handler_files(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "config.toml"
            bpf_pin_dir = root / "bpf"
            handlers_dir = root / "handlers"
            builtin_handlers_dir = root / "install" / "handlers"
            handlers_dir.mkdir()
            bpf_pin_dir.mkdir()
            builtin_handlers_dir.mkdir(parents=True)
            (handlers_dir / "gre_handler.o").touch()
            (handlers_dir / "custom_47_demo.o").touch()
            (builtin_handlers_dir / "minecraft_handler.c").write_text("hblk4", encoding="ascii")
            (builtin_handlers_dir / "minecraft_handler.o").touch()
            stdout = StringIO()
            with mock.patch("sys.stdout", stdout):
                rc = admin_cli.main(
                    [
                        "--config",
                        str(config_path),
                        "--bpf-pin-dir",
                        str(bpf_pin_dir),
                        "--handlers-dir",
                        str(handlers_dir),
                        "--install-dir",
                        str(root / "install"),
                        "port-handler",
                        "list",
                    ]
                )

            self.assertEqual(rc, 0)
            output = stdout.getvalue()
            self.assertIn("Available local port handler files:", output)
            self.assertNotIn("minecraft_handler", output)
            self.assertNotIn("custom_47_demo", output)
            self.assertNotIn(str(handlers_dir / "gre_handler.o"), output)

    def test_display_proc_name_resolves_systemd_socket_unit(self):
        with mock.patch("auto_xdp.admin.ports._build_systemd_socket_map", return_value={50168: "ssh"}):
            name, systemd_map = ports._display_proc_name("systemd", 50168, None)

        self.assertEqual(name, "ssh")
        self.assertEqual(systemd_map, {50168: "ssh"})

    def test_display_proc_name_keeps_systemd_when_socket_unit_unknown(self):
        with mock.patch("auto_xdp.admin.ports._build_systemd_socket_map", return_value={}):
            name, systemd_map = ports._display_proc_name("systemd", 50168, None)

        self.assertEqual(name, "systemd")
        self.assertEqual(systemd_map, {})

    def test_admin_main_backend_json_matches_backend_snapshot(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            env_config = root / "auto_xdp.env"
            run_state_dir = root / "run"
            bpf_pin_dir = root / "bpf"
            bin_dir = root / "bin"
            run_state_dir.mkdir()
            bpf_pin_dir.mkdir()
            bin_dir.mkdir()

            runtime_state = root / "runtime-state.json"
            machine_state = root / "machine-state.json"

            env_config.write_text(
                'IFACES="eth9"\nPREFERRED_BACKEND="auto"\n'
                f'RUNTIME_STATE="{runtime_state}"\nMACHINE_STATE="{machine_state}"\n'
                f'TOML_CONFIG="{root / "config.toml"}"\nINSTALL_DIR="{root / "install"}"\n'
                f'INSTALL_TRANSACTION_FILE="{root / "install-transaction.json"}"\n'
            )
            runtime_state.write_text(
                '{"generation":"verified","healthy":true,"xdp_mode":"native",'
                '"interfaces":{"eth9":{"program_id":77}}}'
            )
            machine_state.write_text('{"excluded":{"lo":"loopback"}}')
            (run_state_dir / "backend").write_text("xdp\n")
            (run_state_dir / "xdp_mode").write_text("native\n")
            (bpf_pin_dir / "pkt_counters").touch()

            (bin_dir / "ip").write_text(
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  *'-j -d'*) printf '%s\\n' '[{\"ifname\":\"eth9\",\"xdp\":{\"mode\":1,\"prog_id\":77}}]' ;;\n"
                "  *) printf '%s\\n' '2: eth9: <BROADCAST> mtu 1500 xdp' ;;\n"
                "esac\n"
            )
            (bin_dir / "bpftool").write_text(
                "#!/bin/sh\nprintf '%s\\n' '[]'\n"
            )
            for name in ("ip", "bpftool"):
                (bin_dir / name).chmod(0o755)

            with mock.patch.dict("os.environ", {"PATH": f"{bin_dir}:{Path('/usr/bin')}:{Path('/bin')}"}, clear=False), \
                 mock.patch("sys.stdout.write") as write_mock:
                rc = admin_main.main(
                    [
                        "--env-config",
                        str(env_config),
                        "--bpf-pin-dir",
                        str(bpf_pin_dir),
                        "--run-state-dir",
                        str(run_state_dir),
                        "backend",
                        "--json",
                    ]
                )

                runtime_state.write_text(runtime_state.read_text().replace('"healthy":true', '"healthy":false'))
                degraded_rc = admin_main.main([
                    "--env-config", str(env_config),
                    "--bpf-pin-dir", str(bpf_pin_dir),
                    "--run-state-dir", str(run_state_dir),
                    "backend", "--json",
                ])

            self.assertEqual(rc, 0)
            self.assertEqual(degraded_rc, 1)
            output = "".join(call.args[0] for call in write_mock.call_args_list).strip()
            self.assertIn('"backend": "xdp"', output)
            self.assertIn('"interfaces": ["eth9"]', output)
            self.assertIn('"generation": "verified"', output)
            self.assertIn('"healthy": true', output)
            self.assertIn('"excluded_interfaces": {"lo": "loopback"}', output)

    def test_exclude_port_commands_round_trip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "config.toml"
            config_path.write_text("[discovery]\nexclude_ports = []\n")

            rc = admin_cli.main(
                ["--config", str(config_path), "exclude", "port", "add", "8080", "9090"]
            )
            self.assertEqual(rc, 0)
            self.assertIn("exclude_ports = [8080, 9090]", config_path.read_text())

            rc = admin_cli.main(
                ["--config", str(config_path), "exclude", "port", "del", "8080"]
            )
            self.assertEqual(rc, 0)
            self.assertIn("exclude_ports = [9090]", config_path.read_text())


if __name__ == "__main__":
    unittest.main()
