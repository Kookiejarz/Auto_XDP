"""Shell-started Python must import the installed package, not one in the working directory."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
RUNTIME_SHELL = (REPO / "runtime/auto_xdp_runtime_common.sh", REPO / "runtime/auto_xdp_start.sh")
GUARD = "import sys; sys.path[:] = [p for p in sys.path if p]"

pytestmark = pytest.mark.component


def _bootstrap(path: Path) -> str:
    match = re.search(r"^AUTO_XDP_PY_MODULE='(.*)'$", path.read_text(), re.M)
    assert match, f"{path.name} does not define AUTO_XDP_PY_MODULE"
    return match.group(1)


@pytest.mark.parametrize("path", RUNTIME_SHELL, ids=lambda path: path.name)
def test_runtime_never_starts_a_package_module_with_dash_m(path: Path) -> None:
    # `python -m` puts the working directory first on sys.path.
    assert not re.findall(r"-m\s+auto_xdp\b", path.read_text())


@pytest.mark.parametrize("path", RUNTIME_SHELL, ids=lambda path: path.name)
def test_every_inline_script_of_the_runtime_drops_the_working_directory(path: Path) -> None:
    lines = path.read_text().splitlines()
    unguarded = []
    for number, line in enumerate(lines, 1):
        heredoc = re.search(r"<<-?\s*'?(PY|PYEOF)'?", line)
        inline = re.search(r"""(python3?|PYTHON3_BIN(:-python3)?\}?|py_bin)"?\s+-c\s+['"]$""", line.rstrip())
        if not (heredoc or inline):
            continue
        body = lines[number:number + 3]
        if not any("sys.path[:] = [p for p in sys.path if p]" in item for item in body):
            unguarded.append(f"{path.name}:{number}: {line.strip()[:80]}")
    assert not unguarded, "inline Python that can import from the working directory:\n" + "\n".join(unguarded)


def _decoy(tmp_path: Path) -> Path:
    # What an operator's checkout of another version looks like to Python.
    package = tmp_path / "cwd" / "auto_xdp"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("raise SystemExit('imported auto_xdp from the working directory')\n")
    return package.parent


@pytest.mark.parametrize("path", RUNTIME_SHELL, ids=lambda path: path.name)
def test_module_start_ignores_a_package_in_the_working_directory(path: Path, tmp_path: Path) -> None:
    cwd = _decoy(tmp_path)
    state = tmp_path / "runtime-state.json"
    state.write_text('{"schema": 2, "active_backend": "xdp", "healthy": true}\n')
    command = [sys.executable, "-c", _bootstrap(path), "auto_xdp.install_state", "commitment",
               "--runtime-state", str(state), "--requested-backend", "auto"]
    env = {**os.environ, "PYTHONPATH": str(REPO)}
    env.pop("PYTHONSAFEPATH", None)
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=30)
    assert (result.returncode, result.stdout.strip()) == (0, "xdp"), result.stderr
    # The plain form is what the bootstrap replaces: it does load the decoy.
    plain = subprocess.run([sys.executable, "-m", "auto_xdp.install_state", "commitment",
                            "--runtime-state", str(state), "--requested-backend", "auto"],
                           cwd=cwd, env=env, capture_output=True, text=True, timeout=30)
    assert "imported auto_xdp from the working directory" in plain.stderr


def test_inline_runtime_script_ignores_a_package_in_the_working_directory(tmp_path: Path) -> None:
    cwd = _decoy(tmp_path)
    config = tmp_path / "config.toml"
    config.write_text('[daemon]\npreferred_backend = "nftables"\n')
    script = ('source "$1/runtime/auto_xdp_runtime_common.sh"; cd "$2"; '
              'PYTHON_LIB_DIR="$1" _auto_xdp_resolve_preferred_backend "$3" auto')
    env = {**os.environ}
    env.pop("PYTHONSAFEPATH", None)
    env.pop("PYTHONPATH", None)
    result = subprocess.run(["bash", "-c", script, "bash", str(REPO), str(cwd), str(config)],
                            env=env, capture_output=True, text=True, timeout=30)
    assert (result.returncode, result.stdout.strip()) == (0, "nftables"), result.stderr
