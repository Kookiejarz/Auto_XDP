"""Exercise list-only Apply and conflicting edits on the real XDP watch loop."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
from unittest import mock

from auto_xdp.admin import config_file, handler_catalog as catalog, handlers, minecraft_prefixes


def check(source: Path, install: Path, run: Path, pin: Path, iface: str) -> None:
    config = run / "settings.toml"
    shutil.copyfile(source, config)
    shutil.copyfile(minecraft_prefixes.database(source), minecraft_prefixes.database(config))
    minecraft_prefixes.database(config).chmod(0o600)
    (run / "backend").write_text("xdp\n")
    (run / "auto_xdp.env").write_text(
        f'TOML_CONFIG="{config}"\nBPF_PIN_DIR="{pin}"\nIFACES="{iface}"\nRUN_STATE_DIR="{run}"\n')
    (install / "auto_xdp_start.sh").touch()
    script = install / "xdp_port_sync.py"
    # Change the file after map publication but before the controller accepts
    # this revision. Restoring the live list must not reread this newer TOML.
    script.write_text(
        "from auto_xdp import cli, config, syncer\n"
        "from auto_xdp.discovery import listeners\n"
        "listeners._CONTAINER_RUNTIMES = ()\n"
        f"config._DEFAULT_SETTINGS['RINGBUF_SOCKET_PATH'] = {str(run / 'events.sock')!r}\n"
        "confirm = syncer._confirm_module_update\n"
        "def concurrent(report, **kw):\n"
        "    confirm(report, **kw)\n"
        "    policy = report['config'].MINECRAFT_ASN\n"
        "    if policy and policy.asns == (64497,):\n"
        f"        with open({str(config)!r}, 'a') as out:\n"
        "            out.write('# competing edit\\n')\n"
        "syncer._confirm_module_update = concurrent\n"
        "cli.main()\n")
    context = catalog.Context(config, install, run / "handlers", pin, run, iface)
    module = catalog.select(context, "minecraft")
    live = pin / "profile_handlers/tcp/1"
    marker = run / "profile-handlers/tcp/minecraft"
    verified = handlers._pinned_map_id(live / "maps/mc_verified")
    watcher = subprocess.Popen([sys.executable, str(script), "--config", str(config), "--watch", "--backend", "xdp"])
    try:
        (run / "backend_settled").write_text(f"{watcher.pid}\n")
        deadline = time.monotonic() + 20
        while not (run / "module.sock").is_socket():
            assert watcher.poll() is None and time.monotonic() < deadline
            time.sleep(0.05)
        with mock.patch.object(catalog, "_refresh_managed_runtime", side_effect=AssertionError("controller restart")):
            for mode in ("blacklist", "off", "whitelist"):
                message = catalog.configure(context, module, {"asn_mode": mode}, apply=True)
                assert ("dispatch table" if mode == "off" else f"active ASN {mode}") in message, message
                assert watcher.poll() is None and handlers._pinned_map_id(live / "maps/mc_verified") == verified
            previous = json.loads(marker.read_text())
            try:
                catalog.configure(context, module, {"asns": "64497"}, apply=True)
            except catalog.ActivationError as exc:
                assert "Previous live policy restored" in str(exc), exc
            else:
                raise AssertionError("A concurrent edit must not be acknowledged")
            assert config.read_text().endswith("# competing edit\n")
            current = json.loads(marker.read_text())
            assert current["asn_identity"] == previous["asn_identity"]
            assert current["program_id"] != previous["program_id"]
            assert current["program_id"] == handlers.pinned_program_id(live / "prog")
            assert handlers._pinned_map_id(live / "maps/mc_verified") == verified
            assert watcher.poll() is None
            print("Minecraft live Apply preserved controller and proof map, conflicting edit restored the previous list")
    finally:
        watcher.terminate()
        try:
            watcher.wait(timeout=5)
        except subprocess.TimeoutExpired:
            watcher.kill()
            watcher.wait()


if __name__ == "__main__":
    check(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]), sys.argv[5])
