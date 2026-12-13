"""Disabling the runtime must detach its generic egress hook without deleting foreign filters."""
import json
import subprocess
from unittest import mock

import pytest

from auto_xdp.admin import runtime

pytestmark = pytest.mark.component


@pytest.mark.parametrize("actual_id, handle, removed", [(42, "0x2", True), (99, "0x2", False), (42, "0x3", False)])
@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("pin_name", ["tc_egress_dispatch_prog", "minecraft_egress_prog"])
def test_egress_cleanup_checks_program_identity_and_handle(tmp_path, actual_id, handle, removed, nested, pin_name):
    (tmp_path / pin_name).touch()
    calls = []
    def run(command):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, json.dumps([
            {"kind": "bpf", "options": {"handle": handle, **(
                {"prog": {"id": actual_id}} if nested else {"id": actual_id})}},
        ]), "")
    with mock.patch.object(runtime, "_pinned_xdp_program_id", side_effect=[42, None]), \
         mock.patch.object(runtime, "_command_exists", return_value=True), \
         mock.patch.object(runtime, "_run_text", side_effect=run):
        messages = runtime._detach_handler_egress(tmp_path, ["eth0"])
    assert bool(messages) == removed
    assert any("del" in command for command in calls) == removed
    if removed:
        assert calls[-1] == ["tc", "filter", "del", "dev", "eth0", "egress", "protocol", "all", "pref", "49153", "handle", "2", "bpf"]


def test_unreadable_egress_does_not_report_a_successful_cleanup(tmp_path):
    (tmp_path / "tc_egress_dispatch_prog").touch()
    with mock.patch.object(runtime, "_pinned_xdp_program_id", side_effect=[42, None]), \
         mock.patch.object(runtime, "_command_exists", return_value=True), \
         mock.patch.object(runtime, "_run_text", return_value=subprocess.CompletedProcess([], 1, "", "denied")), \
         pytest.raises(RuntimeError, match="Cannot inspect handler egress"):
        runtime._detach_handler_egress(tmp_path, ["eth0"])


@pytest.mark.parametrize("other", [
    {"chain": 1}, {"protocol": "ip"}, {"pref": 49152}, {},
])
def test_our_id_elsewhere_cannot_authorize_removing_a_foreign_filter(tmp_path, other):
    (tmp_path / "tc_egress_dispatch_prog").touch()
    target = {"kind": "bpf", "chain": 0, "pref": 49153, "protocol": "all"}
    rows = [
        {**target, **other, "options": {"handle": "0x2", "prog": {"id": 42}}},
        {**target, "options": {"handle": 2, "id": 99}},
    ]
    with mock.patch.object(runtime, "_pinned_xdp_program_id", return_value=42), \
         mock.patch.object(runtime, "_command_exists", return_value=True), \
         mock.patch.object(runtime, "_run_text", return_value=subprocess.CompletedProcess(
             [], 0, json.dumps(rows), "")) as run:
        assert runtime._detach_handler_egress(tmp_path, ["eth0"]) == []
    run.assert_called_once_with(["tc", "-j", "filter", "show", "dev", "eth0", "egress", "pref", "49153"])


@pytest.mark.parametrize("payload", [[{"id": 42}, {"id": 11}], {"id": True}, {"id": 0}, {"id": -1}])
def test_egress_requires_one_positive_integer_pin_id(tmp_path, payload):
    (tmp_path / "tc_egress_dispatch_prog").touch()
    with mock.patch.object(runtime, "_command_exists", return_value=True), \
         mock.patch.object(runtime, "_run_text", return_value=subprocess.CompletedProcess(
             [], 0, json.dumps(payload), "")) as run:
        assert runtime._detach_handler_egress(tmp_path, ["eth0"]) == []
    assert run.call_count == 1
    assert run.call_args.args[0][0] == "bpftool"


@pytest.mark.parametrize("xdp", [
    {"mode": 1, "prog": {"id": 42}, "attached": [{"mode": 1, "prog": {"id": 99}}]},
    {"mode": 1, "prog_id": True}, {"mode": 1, "prog_id": 0}, {"mode": 1},
])
def test_deactivation_retains_pins_and_attachment_for_ambiguous_xdp(tmp_path, xdp):
    pins = tmp_path / "pins"
    pins.mkdir()
    (pins / "prog").touch()
    ctx = runtime.RuntimeContext(tmp_path / "env", pins, tmp_path / "run", "inet", "auto_xdp", "eth0")
    link = json.dumps([{"ifname": "eth0", "xdp": xdp}])
    with mock.patch.object(runtime, "_load_json_file", return_value={}), \
         mock.patch.object(runtime, "_pinned_xdp_program_id", return_value=42), \
         mock.patch.object(runtime, "_run_text", return_value=subprocess.CompletedProcess([], 0, link, "")) as run, \
         pytest.raises(RuntimeError, match="single XDP program"):
        runtime.deactivate_runtime(ctx)
    run.assert_called_once_with(["ip", "-j", "-d", "link", "show", "dev", "eth0"])
    assert (pins / "prog").exists()


def test_deactivation_accepts_repeated_id_and_rechecks_before_detach(tmp_path):
    ctx = runtime.RuntimeContext(tmp_path / "env", tmp_path / "pins", tmp_path / "run", "inet", "auto_xdp", "eth0")
    def link(program_id):
        xdp = {"mode": 2, "prog": {"id": program_id, "btf_id": 71},
               "attached": [{"mode": 2, "prog_id": program_id}]}
        return subprocess.CompletedProcess([], 0, json.dumps([{"xdp": xdp}]), "")

    with mock.patch.object(runtime, "_load_json_file", return_value={}), \
         mock.patch.object(runtime, "_pinned_xdp_program_id", return_value=42), \
         mock.patch.object(runtime, "_iface_xdp_state", return_value="generic"), \
         mock.patch.object(runtime, "_run_text", side_effect=[link(42), link(99)]) as run, \
         pytest.raises(RuntimeError, match="attachment changed"):
        runtime.deactivate_runtime(ctx)
    assert run.call_args_list == [mock.call(["ip", "-j", "-d", "link", "show", "dev", "eth0"])] * 2


@pytest.mark.parametrize("xdp", [
    {"mode": 4, "prog_id": 42},
    {"mode": 1, "attached": [{"mode": 2, "prog_id": 42}]},
    {"attached": [{"mode": 1, "prog_id": 42}, {"mode": 2, "prog_id": 42}]},
])
def test_iface_id_rejects_multi_and_conflicting_modes_even_when_ids_match(xdp):
    result = subprocess.CompletedProcess([], 0, json.dumps([{"xdp": xdp}]), "")
    with mock.patch.object(runtime, "_run_text", return_value=result), \
         pytest.raises(RuntimeError, match="single XDP mode"):
        runtime._iface_xdp_program_id("eth0")


def test_iface_id_accepts_legacy_no_mode_and_explicit_off():
    def link(xdp):
        return subprocess.CompletedProcess([], 0, json.dumps([{"xdp": xdp}]), "")
    with mock.patch.object(runtime, "_run_text", side_effect=[link({"prog_id": 42}), link({"mode": 0, "attached": []})]):
        assert runtime._iface_xdp_program_id("eth0") == 42
        assert runtime._iface_xdp_program_id("eth0") is None


@pytest.mark.parametrize("second_id", [42, 88])
def test_unconfigured_multi_attachment_only_blocks_cleanup_when_it_uses_our_pin(tmp_path, second_id):
    pins = tmp_path / "pins"
    pins.mkdir()
    (pins / "prog").touch()
    ctx = runtime.RuntimeContext(tmp_path / "env", pins, tmp_path / "run", "inet", "auto_xdp")
    xdp = {"mode": 4, "attached": [{"mode": 1, "prog_id": 99}, {"mode": 2, "prog_id": second_id}]}
    result = subprocess.CompletedProcess([], 0, json.dumps([{"xdp": xdp}]), "")
    with mock.patch.object(runtime, "_load_json_file", return_value={}), \
         mock.patch.object(runtime, "_pinned_xdp_program_id", return_value=42), \
         mock.patch.object(runtime, "_all_interface_names", return_value=["other"]), \
         mock.patch.object(runtime, "_command_exists", return_value=False), \
         mock.patch.object(runtime, "_run_text", return_value=result) as run:
        if second_id == 42:
            with pytest.raises(RuntimeError, match="single XDP mode"):
                runtime.deactivate_runtime(ctx)
            assert (pins / "prog").exists()
        else:
            runtime.deactivate_runtime(ctx)
            assert not pins.exists()
    run.assert_called_once_with(["ip", "-j", "-d", "link", "show", "dev", "other"])
