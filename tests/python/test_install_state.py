import json
import os
import shutil
import tempfile
import unittest
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from auto_xdp import install_state


pytestmark = pytest.mark.component


def _link(name, *, kind="ether", flags=("BROADCAST", "UP"), operstate="UP", master=None):
    value = {"ifname": name, "flags": list(flags), "operstate": operstate}
    if kind:
        value["linkinfo"] = {"info_kind": kind}
    if master:
        value["master"] = master
    return value


class InstallStateTests(unittest.TestCase):
    def test_auto_selection_excludes_loopback_and_container_plumbing(self):
        selected, excluded = install_state.select_interfaces(
            [
                _link("lo", kind="loopback", flags=("LOOPBACK", "UP")),
                _link("eth0"),
                _link("ens6"),
                _link("docker0", kind="bridge"),
                _link("veth42", kind="veth", master="docker0"),
                _link("cni0", kind="bridge"),
                _link("br-public", kind="bridge"),
                _link("bond0", kind="bond", master="br-public"),
            ]
        )

        self.assertEqual(selected, ["bond0", "br-public", "ens6", "eth0"])
        self.assertEqual(excluded["lo"], "loopback")
        self.assertEqual(excluded["veth42"], "virtual veth")
        self.assertEqual(excluded["docker0"], "bridge without an uplink port")
        self.assertEqual(excluded["cni0"], "bridge without an uplink port")

    def test_bridge_is_selected_automatically_only_with_an_uplink_port(self):
        # A bridge's own type says nothing; what is enslaved to it says
        # whether traffic from outside the host can arrive on it.
        tap = _link("vnet0", kind="tun", master="virbr1")
        tap["linkinfo"]["info_data"] = {"type": "tap"}
        links = [
            _link("eth0"),
            _link("docker0", kind="bridge"),
            _link("veth1", kind="veth", master="docker0"),
            _link("veth2", kind="veth", master="docker0"),
            _link("br-5f1c", kind="bridge"),
            _link("br0", kind="bridge"),
            _link("ens6", master="br0"),
            _link("br-mixed", kind="bridge"),
            _link("veth3", kind="veth", master="br-mixed"),
            _link("ens7.100", kind="vlan", master="br-mixed"),
            _link("virbr1", kind="bridge"),
            tap,
            _link("br-dummy", kind="bridge"),
            _link("dummy0", kind="dummy", master="br-dummy"),
            # A port that is down or excluded by name still connects the
            # bridge to the outside.
            _link("br-down-port", kind="bridge"),
            _link("ens8", flags=("BROADCAST",), operstate="DOWN", master="br-down-port"),
            _link("br-excluded-port", kind="bridge"),
            _link("ens9", master="br-excluded-port"),
        ]
        selected, excluded = install_state.select_interfaces(links, excluded_names=["ens9"])
        self.assertEqual(
            [name for name in selected if name.startswith(("br", "docker", "virbr"))],
            ["br-down-port", "br-excluded-port", "br-mixed", "br0", "virbr1"],
        )
        for bridge in ("docker0", "br-5f1c", "br-dummy"):
            self.assertEqual(excluded[bridge], "bridge without an uplink port", bridge)
        self.assertEqual(excluded["ens8"], "interface down")
        self.assertEqual(excluded["ens9"], "configured exclusion")

        # A container bridge that is named is covered as asked, without the
        # opt-in that veth needs: an installation that covers it keeps it.
        selected, _ = install_state.select_interfaces(links, explicit=["eth0", "docker0"])
        self.assertEqual(selected, ["eth0", "docker0"])

        # The installer's discovery reads the same inventory through the CLI.
        with tempfile.TemporaryDirectory() as tmpdir:
            inventory = Path(tmpdir) / "links.json"
            inventory.write_text(json.dumps(links))
            out = Path(tmpdir) / "state.json"
            self.assertEqual(install_state.main(["select", "--input", str(inventory), "--write", str(out)]), 0)
            state = install_state.load_json(out)
        self.assertNotIn("docker0", state["interfaces"])
        self.assertIn("br0", state["interfaces"])
        self.assertEqual(state["excluded"]["docker0"], "bridge without an uplink port")

    def test_names_never_override_kernel_types(self):
        selected, excluded = install_state.select_interfaces([
            _link("uplink", kind="veth"), _link("wan", kind="dummy"),
            _link("docker0"), _link("veth42", kind="bond"),
            _link("cni0", kind="vlan"), _link("cali-uplink", kind=""),
            _link("unknown-device", kind="future-driver"),
        ])
        self.assertEqual(selected, ["cali-uplink", "cni0", "docker0", "unknown-device", "veth42"])
        self.assertEqual(excluded, {"uplink": "virtual veth", "wan": "virtual dummy"})

    def test_tun_tap_and_wireguard_are_classified_by_packet_format(self):
        tun = _link("sample-a", kind="tun")
        tun["linkinfo"]["info_data"] = {"type": "tun"}
        tap = _link("sample-b", kind="tun")
        tap["linkinfo"]["info_data"] = {"type": "tap"}
        wg = _link("sample-c", kind="wireguard")
        selected, excluded = install_state.select_interfaces([tun, tap, wg])
        self.assertEqual(selected, ["sample-b"])
        self.assertEqual(set(excluded), {"sample-a", "sample-c"})
        self.assertEqual(install_state.interface_details(tap)["kind"], "tap")
        for link in (tun, wg):
            with self.assertRaisesRegex(ValueError, "requires Ethernet"):
                install_state.select_interfaces([link], explicit=[link["ifname"]], allow_container=True)
        layer3_netkit = _link("netkit-l3", kind="netkit")
        layer3_netkit["link_type"] = "none"
        with self.assertRaisesRegex(ValueError, "requires Ethernet"):
            install_state.select_interfaces([layer3_netkit], explicit=["netkit-l3"], allow_container=True)

    def test_kernel_device_metadata_does_not_claim_physical_or_trusted(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            device = root / "sample" / "device"
            device.mkdir(parents=True)
            (device / "driver").symlink_to("/sys/bus/pci/drivers/ixgbe")
            (device / "subsystem").symlink_to("/sys/bus/pci")
            details = install_state.interface_details(
                {"ifname": "sample", "link_type": "ether", "parentdev": "0000:01:00.0"},
                sys_class_net=root,
            )
            self.assertEqual(details, {"kind": "ether", "link_type": "ether",
                                      "parentdev": "0000:01:00.0", "driver": "ixgbe", "bus": "pci"})

    def test_failed_or_malformed_enumeration_is_not_an_empty_inventory(self):
        cases = [
            subprocess.CompletedProcess([], 1, "", "permission denied"),
            subprocess.CompletedProcess([], 0, "not json", ""),
            subprocess.CompletedProcess([], 0, '{}', ""),
            subprocess.CompletedProcess([], 0, '[{"ifindex":1}]', ""),
        ]
        for result in cases:
            with self.subTest(result=result), mock.patch.object(install_state.subprocess, "run", return_value=result):
                with self.assertRaises(ValueError):
                    install_state.read_system_links()

    def test_persistent_inventory_includes_excluded_types(self):
        links = [_link("renamed", kind="veth"), _link("wan", kind="vlan")]
        selected, excluded = install_state.select_interfaces(links)
        state = install_state.merge_machine_state({}, selected, excluded, selection="auto", links=links)
        self.assertEqual(state["interface_details"]["renamed"]["kind"], "veth")
        self.assertEqual(state["interface_details"]["wan"]["kind"], "vlan")

    def test_explicit_container_requires_opt_in_and_loopback_is_always_rejected(self):
        links = [_link("lo", kind="loopback", flags=("LOOPBACK", "UP")), _link("veth9", kind="veth")]
        with self.assertRaisesRegex(ValueError, "allow_container"):
            install_state.select_interfaces(links, explicit=["veth9"])
        selected, _ = install_state.select_interfaces(
            links, explicit=["veth9"], allow_container=True
        )
        self.assertEqual(selected, ["veth9"])
        with self.assertRaisesRegex(ValueError, "Loopback"):
            install_state.select_interfaces(links, explicit=["lo"], allow_container=True)

    def test_configured_exclusion_wins_during_auto_selection(self):
        selected, excluded = install_state.select_interfaces(
            [_link("eth0"), _link("eth1")], excluded_names=["eth1"]
        )
        self.assertEqual(selected, ["eth0"])
        self.assertEqual(excluded["eth1"], "configured exclusion")

    def test_unknown_operstate_does_not_override_administratively_down(self):
        selected, excluded = install_state.select_interfaces([
            _link("down", flags=("BROADCAST",), operstate="UNKNOWN"),
            _link("up", flags=("BROADCAST", "UP"), operstate="UNKNOWN"),
        ])
        self.assertEqual(selected, ["up"])
        self.assertEqual(excluded, {"down": "interface down"})

    def test_machine_state_preserves_each_interfaces_previous_mode(self):
        previous = {
            "interfaces": {
                "eth0": {"xdp_mode": "native", "last_program_id": 41},
                "eth1": {"xdp_mode": "generic", "last_program_id": 42},
            }
        }
        state = install_state.merge_machine_state(
            previous, ["eth0", "eth1", "eth2"], {"lo": "loopback"}, selection="auto"
        )
        self.assertEqual(state["interfaces"]["eth0"]["xdp_mode"], "native")
        self.assertEqual(state["interfaces"]["eth1"]["xdp_mode"], "generic")
        self.assertEqual(state["interfaces"]["eth2"]["xdp_mode"], "auto")
        self.assertEqual(state["excluded"], {"lo": "loopback"})

    def test_atomic_json_write_round_trips(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "machine-state.json"
            install_state.atomic_write_json(path, {"schema": 1, "interfaces": {}})
            self.assertEqual(install_state.load_json(path)["schema"], 1)
            self.assertFalse(list(path.parent.glob(f".{path.name}.*")))

    def test_atomic_symlink_replaces_regular_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            link = root / "current"
            link.write_text("legacy")
            install_state.atomic_symlink("releases/new", link)
            self.assertTrue(link.is_symlink())
            self.assertEqual(link.readlink(), Path("releases/new"))

    def test_runtime_state_reports_mixed_xdp_mode(self):
        state = install_state.runtime_state(
            requested_backend="auto",
            active_backend="xdp",
            interfaces={
                "eth0": {"xdp_mode": "native"},
                "eth1": {"xdp_mode": "generic"},
            },
            generation="verified",
        )
        self.assertEqual(state["xdp_mode"], "mixed")

    def test_record_updates_per_interface_modes_and_runtime_health(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            machine = root / "machine-state.json"
            runtime = root / "runtime-state.json"
            install_state.atomic_write_json(
                machine,
                {"schema": 1, "interfaces": {"eth0": {"xdp_mode": "generic"}}},
            )
            rc = install_state.main(
                [
                    "record",
                    "--machine-state", str(machine),
                    "--runtime-state", str(runtime),
                    "--requested-backend", "auto",
                    "--active-backend", "xdp",
                    "--interface-state", "eth0=native:41",
                    "--interface-state", "eth1=generic:41",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(install_state.load_json(machine)["interfaces"]["eth0"]["xdp_mode"], "native")
            saved = install_state.load_json(runtime)
            self.assertTrue(saved["healthy"])
            self.assertEqual(saved["xdp_mode"], "mixed")

    def _record(self, runtime, *extra, requested="auto", active="nftables"):
        return install_state.main([
            "record",
            "--machine-state", str(runtime.with_name("machine-state.json")),
            "--runtime-state", str(runtime),
            "--requested-backend", requested,
            "--active-backend", active,
            *extra,
        ])

    def test_record_names_who_selected_nftables(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            runtime = Path(tmpdir) / "runtime-state.json"
            self.assertEqual(self._record(
                runtime, "--fallback-reason", "XDP activation failed: no driver support",
                "--fallback-origin", "runtime",
            ), 0)
            saved = install_state.load_json(runtime)
            self.assertEqual(saved["schema"], 2)
            self.assertEqual(saved["fallback_reason"], "XDP activation failed: no driver support")
            self.assertEqual(saved["fallback_origin"], "runtime")
            self.assertTrue(saved["healthy"])

            # An XDP record carries no fallback.
            self.assertEqual(self._record(runtime, "--interface-state", "eth0=native:7", active="xdp"), 0)
            saved = install_state.load_json(runtime)
            self.assertIsNone(saved["fallback_reason"])
            self.assertIsNone(saved["fallback_origin"])

            # An origin without its reason would bind the launcher to nothing an operator can read.
            self.assertEqual(self._record(runtime, "--fallback-origin", "installer"), 1)
            self.assertEqual(install_state.load_json(runtime)["active_backend"], "xdp")

            # Keeping the recorded choice and making a new one exclude each other.
            with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                self._record(runtime, "--keep-fallback", "--fallback-reason", "x")
            self.assertEqual(install_state.load_json(runtime)["active_backend"], "xdp")

    def test_record_stores_a_reason_that_can_be_printed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            runtime = Path(tmpdir) / "runtime-state.json"
            # Tool output cut inside a multi-byte character reaches argv as a
            # lone surrogate under a byte locale.
            cut = b"XDP activation failed: lan\xe4\xb8".decode("utf-8", "surrogateescape")
            self.assertEqual(self._record(runtime, "--fallback-reason", cut, "--fallback-origin", "runtime"), 0)
            saved = install_state.load_json(runtime)["fallback_reason"]
            self.assertEqual(saved, "XDP activation failed: lan??")
            saved.encode("utf-8")
            whole = "XDP activation failed: lan\u4e2d"
            self.assertEqual(self._record(runtime, "--fallback-reason", whole, "--fallback-origin", "runtime"), 0)
            self.assertEqual(install_state.load_json(runtime)["fallback_reason"], whole)

    def test_record_keep_fallback_preserves_the_recorded_choice(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            runtime = Path(tmpdir) / "runtime-state.json"
            self.assertEqual(self._record(
                runtime, "--fallback-reason", "compiled XDP object not found",
                "--fallback-origin", "installer",
            ), 0)
            self.assertEqual(self._record(runtime, "--keep-fallback", "--generation", "next"), 0)
            saved = install_state.load_json(runtime)
            self.assertEqual(saved["generation"], "next")
            self.assertEqual(saved["fallback_reason"], "compiled XDP object not found")
            self.assertEqual(saved["fallback_origin"], "installer")

            # Without --keep-fallback the previous reason is not carried over.
            self.assertEqual(self._record(runtime), 0)
            saved = install_state.load_json(runtime)
            self.assertIsNone(saved["fallback_reason"])
            self.assertIsNone(saved["fallback_origin"])

            # A schema 1 record that still has its reason was written by the installer.
            install_state.atomic_write_json(runtime, {
                "schema": 1, "requested_backend": "auto", "active_backend": "nftables",
                "fallback_reason": "BPF object compilation failed", "healthy": True,
            })
            self.assertEqual(self._record(runtime, "--keep-fallback"), 0)
            saved = install_state.load_json(runtime)
            self.assertEqual(saved["fallback_reason"], "BPF object compilation failed")
            self.assertEqual(saved["fallback_origin"], "installer")

            # Kept for preferred_backend = "nftables", it must not become a
            # choice made for "auto": that would bind the launcher for good.
            self.assertEqual(self._record(
                runtime, "--fallback-reason", "explicitly selected by daemon.preferred_backend",
                "--fallback-origin", "installer", requested="nftables",
            ), 0)
            self.assertEqual(self._record(runtime, "--keep-fallback"), 0)
            saved = install_state.load_json(runtime)
            self.assertEqual(saved["requested_backend"], "auto")
            self.assertIsNone(saved["fallback_reason"])
            self.assertIsNone(saved["fallback_origin"])
            self.assertEqual(install_state.backend_commitment(saved, "auto"), "nftables-revisable")

            runtime.unlink()
            self.assertEqual(self._record(runtime, "--keep-fallback"), 0)
            self.assertIsNone(install_state.load_json(runtime)["fallback_origin"])

    def test_backend_commitment_binds_only_the_installers_choice(self):
        def state(**fields):
            return {"schema": 2, "requested_backend": "auto", "active_backend": "nftables",
                    "fallback_reason": "why", "healthy": True, **fields}

        cases = [
            ("no record", {}, None),
            ("unhealthy", state(fallback_origin="installer", healthy=False), None),
            ("unknown backend", state(active_backend="iptables"), None),
            ("xdp", state(active_backend="xdp", fallback_reason=None, fallback_origin=None), "xdp"),
            ("installer", state(fallback_origin="installer"), "nftables"),
            ("automatic fallback", state(fallback_origin="runtime"), "nftables-revisable"),
            ("no origin", state(fallback_origin=None), "nftables-revisable"),
            ("unknown origin", state(fallback_origin="operator"), "nftables-revisable"),
            # preferred_backend was "nftables" when this was recorded and is "auto" now.
            ("other request", state(fallback_origin="installer", requested_backend="nftables"),
             "nftables-revisable"),
            # Schema 1: the launcher erased the reason, so nobody is known to have chosen.
            ("schema 1 without reason",
             {"schema": 1, "requested_backend": "auto", "active_backend": "nftables",
              "fallback_reason": None, "healthy": True}, "nftables-revisable"),
            ("schema 1 with the installer's reason",
             {"schema": 1, "requested_backend": "auto", "active_backend": "nftables",
              "fallback_reason": "compiled XDP object not found", "healthy": True}, "nftables"),
        ]
        for name, value, expected in cases:
            with self.subTest(name):
                self.assertEqual(install_state.backend_commitment(value, "auto"), expected)

    def test_commitment_command_reports_the_recorded_backend(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            runtime = Path(tmpdir) / "runtime-state.json"
            argv = ["commitment", "--runtime-state", str(runtime), "--requested-backend", "auto"]
            with mock.patch("builtins.print") as output:
                # "none" is an answer: the launcher refuses to select a backend
                # when the query itself fails, so the two must differ.
                self.assertEqual(install_state.main(argv), 0)
                output.assert_called_once_with("none")
                runtime.write_text("not json")
                output.reset_mock()
                self.assertEqual(install_state.main(argv), 0)
                output.assert_called_once_with("none")
                self.assertEqual(self._record(
                    runtime, "--fallback-reason", "XDP activation failed: x", "--fallback-origin", "runtime",
                ), 0)
                output.reset_mock()
                self.assertEqual(install_state.main(argv), 0)
                output.assert_called_once_with("nftables-revisable")


def _releases(root, *names):
    """An install root with one release per name; the last one is active."""
    for name in names:
        (root / "releases" / name).mkdir(parents=True)
        (root / "releases" / name / "release.json").write_text(name)
    os.symlink(f"releases/{names[-1]}", root / "current")
    return root / "releases"


def _transaction(root, **fields):
    path = root / "install-transaction.json"
    path.write_text(json.dumps({"status": "committed", **fields}))
    return path


def _stamped(*days):
    return [f"local-202601{day:02d}-120000-{4000 + day}" for day in days]


def test_prune_keeps_active_rollback_target_and_newest_other(tmp_path):
    one, two, three, previous, active = names = _stamped(1, 2, 3, 4, 5)
    releases = _releases(tmp_path, *names)
    transaction = _transaction(
        tmp_path, previous=f"releases/{previous}", candidate=f"releases/{active}", release=active,
    )

    kept, removed, failed = install_state.prune_releases(tmp_path, transaction, keep=3)

    assert kept == [active, previous, three]
    assert removed == [two, one] and failed == []
    assert sorted(path.name for path in releases.iterdir()) == [three, previous, active]
    assert (releases / previous / "release.json").read_text() == previous


def test_prune_orders_by_install_time_not_by_revision_prefix(tmp_path):
    # Names start with whatever revision was installed; the UTC stamp behind
    # it says when, with or without the installer's pid after it. The time a
    # directory was last written to says nothing: a copy is as new as its copying.
    newest, older, oldest = "aaa1111-20260301-000000-9", "zzz9999-20260201-000000-8", "mmm5555-20260101-000000"
    releases = _releases(tmp_path, older, oldest, newest)
    os.utime(releases / older, (0, 0))
    transaction = _transaction(tmp_path, previous="", candidate=f"releases/{newest}", release=newest)

    kept, removed, _failed = install_state.prune_releases(tmp_path, transaction, keep=2)

    assert kept == [newest, older]
    assert removed == [oldest]


def test_prune_leaves_directories_the_installer_did_not_name(tmp_path):
    old, older, active = names = _stamped(1, 2, 3)
    # Whatever an operator keeps next to the releases is theirs, however old
    # it is and however much it looks like one inside.
    foreign = ["backup", "hand-made", "v26.7.7", "local-2026-01-01", "20260101-000000", "old-20260101-0000"]
    releases = _releases(tmp_path, *foreign, *names)
    for name in foreign:
        os.utime(releases / name, (0, 0))
    transaction = _transaction(tmp_path, previous="", candidate=f"releases/{active}", release=active)

    # They do not take the place of a release either.
    kept, removed, failed = install_state.prune_releases(tmp_path, transaction, keep=2)

    assert (kept, removed, failed) == ([active, older], [old], [])
    assert sorted(path.name for path in releases.iterdir()) == sorted([*foreign, older, active])
    assert all((releases / name / "release.json").read_text() == name for name in foreign)


def test_prune_keeps_a_hand_named_release_that_is_in_service(tmp_path):
    one, two, three = names = _stamped(1, 2, 3)
    releases = _releases(tmp_path, *names, "hotfix")
    transaction = _transaction(tmp_path, previous=f"releases/{three}", candidate="releases/hotfix", release="hotfix")

    kept, removed, failed = install_state.prune_releases(tmp_path, transaction, keep=3)

    assert (kept, removed, failed) == (["hotfix", three, two], [one], [])
    assert sorted(path.name for path in releases.iterdir()) == sorted(["hotfix", three, two])


def test_prune_never_removes_what_a_link_or_the_transaction_refers_to(tmp_path):
    one, two, three, four, active = names = _stamped(1, 2, 3, 4, 5)
    releases = _releases(tmp_path, *names)
    # An interrupted switch leaves its temporary link behind, the transaction
    # still names the release it started from, and an operator's own link may
    # use an absolute path.
    os.symlink(f"releases/{one}", tmp_path / ".current.link.interrupted")
    os.symlink(releases / two / "release.json", tmp_path / "pinned-by-operator")
    transaction = _transaction(
        tmp_path, previous=f"releases/{three}", candidate=f"releases/{active}", release=active,
    )

    kept, removed, failed = install_state.prune_releases(tmp_path, transaction, keep=1)

    assert kept == [active, three, one, two]
    assert removed == [four] and failed == []
    assert sorted(path.name for path in releases.iterdir()) == sorted([one, two, three, active])


def test_prune_touches_only_real_release_directories(tmp_path):
    old, older, active = names = _stamped(1, 2, 3)
    releases = _releases(tmp_path, *names)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("not ours")
    # A link named like an old release, staging leftovers, a stray file and a
    # name the installer never produces are not releases.
    os.symlink(outside, releases / "local-20250101-000000-1")
    (releases / ".staging-local-20250102-000000-2").mkdir()
    (releases / "local-20250103-000000-3").write_text("a file")
    (releases / "not a release").mkdir()
    # Inside a release that goes, links are removed, never followed.
    os.symlink(outside, releases / old / "link-out")
    os.symlink(outside / "keep", releases / old / "file-link-out")
    transaction = _transaction(tmp_path, previous="", candidate=f"releases/{active}", release=active)

    kept, removed, failed = install_state.prune_releases(tmp_path, transaction, keep=1)

    assert (kept, removed, failed) == ([active], [older, old], [])
    assert (outside / "keep").read_text() == "not ours"
    assert sorted(path.name for path in releases.iterdir()) == sorted([
        active, "local-20250101-000000-1", ".staging-local-20250102-000000-2",
        "local-20250103-000000-3", "not a release",
    ])


@pytest.mark.parametrize("damage", ["no transaction", "not json", "not an object", "no current", "dangling current", "plain current"])
def test_prune_refuses_when_references_cannot_be_established(tmp_path, damage):
    names = _stamped(1, 2, 3)
    releases = _releases(tmp_path, *names)
    transaction = _transaction(tmp_path, previous="", candidate=f"releases/{names[-1]}", release=names[-1])
    if damage == "no transaction":
        transaction.unlink()
    elif damage == "not json":
        transaction.write_text("{")
    elif damage == "not an object":
        transaction.write_text("[]")
    else:
        (tmp_path / "current").unlink()
        if damage == "dangling current":
            os.symlink("releases/gone", tmp_path / "current")
        elif damage == "plain current":
            (tmp_path / "current").mkdir()

    with pytest.raises(ValueError, match="no release was removed"):
        install_state.prune_releases(tmp_path, transaction, keep=1)
    assert sorted(path.name for path in releases.iterdir()) == names


def test_prune_reports_a_release_it_could_not_remove_and_finishes_later(tmp_path, monkeypatch):
    one, two, active = names = _stamped(1, 2, 3)
    releases = _releases(tmp_path, *names)
    transaction = _transaction(tmp_path, previous="", candidate=f"releases/{active}", release=active)
    real_rmtree = shutil.rmtree

    def rmtree(path, *args, **kwargs):
        if Path(path).name.endswith(two):
            raise PermissionError(13, "Operation not permitted", str(path))
        return real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(install_state.shutil, "rmtree", rmtree)
    kept, removed, failed = install_state.prune_releases(tmp_path, transaction, keep=1)
    assert (kept, removed, failed) == ([active], [one], [two])
    # Half-removed is not a release any more: nothing can roll back onto it.
    assert sorted(path.name for path in releases.iterdir()) == [f".pruning-{two}", active]

    monkeypatch.setattr(install_state.shutil, "rmtree", real_rmtree)
    assert install_state.prune_releases(tmp_path, transaction, keep=1) == ([active], [], [])
    assert [path.name for path in releases.iterdir()] == [active]


def test_prune_plan_matches_what_the_install_then_does(tmp_path, capsys):
    one, two, previous, current = names = _stamped(1, 2, 3, 4)
    releases = _releases(tmp_path, *names)
    # The plan is made by an ordinary user who cannot read the transaction
    # file, whose content the install replaces anyway.
    transaction = _transaction(
        tmp_path, previous=f"releases/{previous}", candidate=f"releases/{current}", release=current,
    )
    transaction.chmod(0)

    assert install_state.main(["prune", "--install-root", str(tmp_path), "--keep", "3", "--plan"]) == 0
    planned = capsys.readouterr().out.splitlines()
    assert planned == [f"kept={current}", f"kept={previous}", f"removed={two}", f"removed={one}"]
    assert sorted(path.name for path in releases.iterdir()) == names

    new = "local-20260105-120000-4005"
    (releases / new).mkdir()
    install_state.atomic_symlink(f"releases/{new}", tmp_path / "current")
    transaction.chmod(0o600)
    _transaction(tmp_path, previous=f"releases/{current}", candidate=f"releases/{new}", release=new)
    argv = ["prune", "--install-root", str(tmp_path), "--transaction", str(transaction), "--keep", "3"]
    assert install_state.main(argv) == 0
    done = capsys.readouterr().out.splitlines()
    assert done == [f"kept={new}", f"kept={current}", f"kept={previous}", f"removed={two}", f"removed={one}"]
    assert [line for line in done if line.startswith("removed=")] == [
        line for line in planned if line.startswith("removed=")
    ]


def test_prune_command_fails_without_removing_when_it_cannot_decide(tmp_path, capsys):
    names = _stamped(1, 2)
    releases = _releases(tmp_path, *names)
    argv = ["prune", "--install-root", str(tmp_path), "--keep", "1"]
    for extra in ([], ["--transaction", str(tmp_path / "missing.json")], ["--plan", "--keep", "0"]):
        assert install_state.main(argv + extra) == 1
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err.strip()
    assert sorted(path.name for path in releases.iterdir()) == names


# The release of an install that did not commit never worked on this host. It
# is the newest directory, so left alone it would be kept as "the newest
# other" in place of a release that did work.
@pytest.mark.parametrize(("status", "phase", "current_on", "restores", "discards"), [
    # Killed while it switched releases: back to the rollback target, whichever
    # way the link points, and the candidate goes.
    ("active", "switching", "candidate", True, True),
    ("active", "switching", "previous", True, True),
    # Killed later: the candidate is in service and is adopted.
    ("active", "backend", "candidate", False, False),
    # Rolled back by the installer, or by the launcher after an interrupted
    # switch; a removal that did not happen then is caught up on.
    ("rolled_back", "rolled_back", "previous", False, True),
    ("recovered", "rolled_back", "previous", False, True),
    # A first install that failed after activation runs from its candidate.
    ("failed", "retained_fresh", "candidate", False, False),
    ("recovered", "adopted", "candidate", False, False),
    # A committed release worked, wherever an operator has pointed current since.
    ("committed", "committed", "candidate", False, False),
    ("committed", "committed", "previous", False, False),
    ("", "", "previous", False, False),
])
def test_recovery_restores_the_rollback_target_and_discards_what_did_not_commit(
    tmp_path, status, phase, current_on, restores, discards,
):
    older, previous, candidate = _stamped(1, 2, 3)
    releases = _releases(tmp_path, older, candidate, previous)
    if current_on == "candidate":
        install_state.atomic_symlink(f"releases/{candidate}", tmp_path / "current")
    transaction = {
        "status": status, "phase": phase, "previous": f"releases/{previous}",
        "candidate": f"releases/{candidate}", "release": candidate,
    }

    restore, discard = install_state.pending_recovery(tmp_path, transaction)

    assert restore == (f"releases/{previous}" if restores else None)
    assert discard == (candidate if discards else None)
    # Deciding changes nothing.
    assert sorted(path.name for path in releases.iterdir()) == [older, previous, candidate]


def test_recovery_never_gives_up_a_release_something_leads_to(tmp_path):
    older, previous, candidate = _stamped(1, 2, 3)
    _releases(tmp_path, older, candidate, previous)
    rolled_back = {"status": "rolled_back", "previous": f"releases/{previous}", "candidate": f"releases/{candidate}"}

    # The link an interrupted switch left behind names the candidate.
    os.symlink(f"releases/{candidate}", tmp_path / ".current.link.interrupted")
    assert install_state.pending_recovery(tmp_path, rolled_back) == (None, None)
    assert install_state.discard_release(tmp_path, candidate) is False
    (tmp_path / ".current.link.interrupted").unlink()

    # A record that names the rollback target as its own candidate, a
    # candidate that is not the installer's to remove, or none at all.
    for field in (f"releases/{previous}", "releases/hotfix", "../outside", "", None, 7):
        (tmp_path / "releases" / "hotfix").mkdir(exist_ok=True)
        assert install_state.pending_recovery(tmp_path, {**rolled_back, "candidate": field}) == (None, None), field
    # Without a rollback target on disk there is nothing to switch back to.
    interrupted = {"status": "active", "phase": "switching", "candidate": f"releases/{candidate}"}
    for field in ("releases/gone", "", None):
        assert install_state.pending_recovery(tmp_path, {**interrupted, "previous": field})[0] is None, field


def test_discard_removes_only_a_release_nothing_leads_to(tmp_path):
    older, failed, active = _stamped(1, 2, 3)
    releases = _releases(tmp_path, older, failed, "backup", active)
    (releases / failed / "link-out").symlink_to(releases / older)
    os.symlink(releases / older, releases / "local-20250101-000000-1")

    assert install_state.discard_release(tmp_path, active) is False
    assert install_state.discard_release(tmp_path, "backup") is False
    assert install_state.discard_release(tmp_path, "local-20250101-000000-1") is False
    assert install_state.discard_release(tmp_path, "../releases/" + failed) is False
    assert install_state.discard_release(tmp_path, "local-20260199-000000-1") is False
    assert install_state.discard_release(tmp_path, failed) is True
    assert sorted(path.name for path in releases.iterdir()) == sorted(
        ["backup", "local-20250101-000000-1", older, active])
    assert (releases / older / "release.json").read_text() == older


def test_plan_expects_the_recovery_that_precedes_the_install(tmp_path, capsys):
    one, two, previous, candidate = names = _stamped(1, 2, 3, 4)
    releases = _releases(tmp_path, one, two, previous, candidate)
    # Killed while it switched: current already points at the candidate.
    transaction = _transaction(
        tmp_path, status="active", phase="switching",
        previous=f"releases/{previous}", candidate=f"releases/{candidate}", release=candidate,
    )
    plan = ["prune", "--install-root", str(tmp_path), "--keep", "3", "--plan"]

    # Who cannot read the transaction file sees the candidate in service.
    assert install_state.main(plan) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"kept={candidate}", f"kept={previous}", f"removed={two}", f"removed={one}"]

    # Who can is told what the install will find: the candidate gone, the
    # rollback target back in service, and a release that worked in the
    # place the candidate would have taken.
    assert install_state.main(plan + ["--transaction", str(transaction)]) == 0
    planned = capsys.readouterr().out.splitlines()
    assert planned == [f"kept={previous}", f"kept={two}", f"removed={one}", f"discarded={candidate}"]
    assert sorted(path.name for path in releases.iterdir()) == sorted(names)

    # The install: recovery as the installer performs it, then a new release.
    recovery = ["recovery", "--install-root", str(tmp_path), "--transaction", str(transaction)]
    assert install_state.main(recovery) == 0
    assert capsys.readouterr().out.splitlines() == [
        "status=active", "phase=switching", f"candidate=releases/{candidate}",
        f"restore=releases/{previous}", f"discard={candidate}",
    ]
    install_state.atomic_symlink(f"releases/{previous}", tmp_path / "current")
    _transaction(tmp_path, status="recovered", phase="rolled_back",
                 previous=f"releases/{previous}", candidate=f"releases/{candidate}", release=candidate)
    assert install_state.main(["discard", "--install-root", str(tmp_path), "--release", candidate]) == 0
    assert capsys.readouterr().out.splitlines() == [f"discarded={candidate}"]
    # Asked again once recovery is done, the plan says the same.
    assert install_state.main(plan + ["--transaction", str(transaction)]) == 0
    assert capsys.readouterr().out.splitlines() == planned[:-1]

    new = "local-20260105-120000-4005"
    (releases / new).mkdir()
    install_state.atomic_symlink(f"releases/{new}", tmp_path / "current")
    _transaction(tmp_path, previous=f"releases/{previous}", candidate=f"releases/{new}", release=new)
    assert install_state.main(
        ["prune", "--install-root", str(tmp_path), "--transaction", str(transaction), "--keep", "3"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"kept={new}", f"kept={previous}", f"kept={two}", f"removed={one}"]
    assert sorted(path.name for path in releases.iterdir()) == sorted([two, previous, new])


def test_plan_does_not_count_a_release_that_current_is_about_to_leave(tmp_path, capsys):
    one, two, previous = _stamped(1, 2, 3)
    releases = _releases(tmp_path, one, two, previous, "hotfix")
    # A hand-named release was being switched to when the installer died.
    # Recovery points current back; the release is not the installer's to
    # remove, and it takes nobody's place either.
    transaction = _transaction(
        tmp_path, status="active", phase="switching",
        previous=f"releases/{previous}", candidate="releases/hotfix", release="hotfix",
    )
    argv = ["prune", "--install-root", str(tmp_path), "--keep", "3", "--plan", "--transaction", str(transaction)]

    assert install_state.main(argv) == 0
    assert capsys.readouterr().out.splitlines() == [f"kept={previous}", f"kept={two}", f"removed={one}"]
    assert install_state.pending_recovery(tmp_path, json.loads(transaction.read_text())) == (
        f"releases/{previous}", None)
    assert sorted(path.name for path in releases.iterdir()) == sorted([one, two, previous, "hotfix"])


def test_recovery_command_reads_nothing_into_a_file_that_is_no_transaction(tmp_path, capsys):
    names = _stamped(1, 2)
    _releases(tmp_path, *names)
    transaction = tmp_path / "install-transaction.json"
    argv = ["recovery", "--install-root", str(tmp_path), "--transaction", str(transaction)]
    for content in ("{", "[]", '{"status": "committed\\nrestore=releases/x"}'):
        transaction.write_text(content)
        assert install_state.main(argv) == 0
        assert capsys.readouterr().out == ""
    # A file that cannot be read is not the same as one that records nothing.
    transaction.unlink()
    assert install_state.main(argv) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err.strip()


if __name__ == "__main__":
    unittest.main()
