"""Nothing in `scripts/soak` reaches outside the task-named project (item 120).

The pilot's stack-up script defaulted the compose project to `aegis-dev` when the unit environment
did not carry `AEGIS_DEV_PROJECT` and ran `podman update --memory` on another checkout's four
containers on every start (measured: no effect, pod members keep `HostConfig.Memory` at 0, but it
targeted containers outside the task). These tests pin the rule instead of the incident: the project
comes from `.env`, the script refuses without it, and no script writes to a container.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SOAK = REPO / "scripts" / "soak"
MODULES = ("g24.py", "checks.py", "workload.py")
SCRIPTS = ("stack-up.sh", "watchdog.sh", "run-driver.sh", "install-units.sh")


def write_executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(stat.S_IRWXU)


def make_checkout(tmp_path: Path, env_text: str | None) -> tuple[Path, Path]:
    checkout = tmp_path / "checkout"
    (checkout / "scripts" / "soak").mkdir(parents=True)
    shutil.copy2(SOAK / "stack-up.sh", checkout / "scripts" / "soak" / "stack-up.sh")
    if env_text is not None:
        (checkout / ".env").write_text(env_text, encoding="utf-8")
    (checkout / ".venv" / "bin").mkdir(parents=True)
    write_executable(checkout / ".venv" / "bin" / "uvicorn", "#!/usr/bin/env bash\nexit 0\n")
    calls = tmp_path / "calls"
    calls.mkdir()
    binary = tmp_path / "bin"
    binary.mkdir()
    write_executable(
        binary / "make",
        f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >>{calls}/make\nexit 0\n",
    )
    write_executable(
        binary / "podman",
        f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >>{calls}/podman\nexit 0\n",
    )
    write_executable(binary / "sleep", "#!/usr/bin/env bash\nexit 0\n")
    return checkout, calls


def run_stack_up(tmp_path: Path, checkout: Path) -> subprocess.CompletedProcess[str]:
    environment = dict(os.environ)
    environment["PATH"] = f"{tmp_path / 'bin'}:{environment['PATH']}"
    return subprocess.run(
        ["bash", str(checkout / "scripts" / "soak" / "stack-up.sh")],
        capture_output=True,
        text=True,
        env=environment,
        timeout=60,
    )


def test_stack_up_refuses_without_env(tmp_path: Path) -> None:
    checkout, calls = make_checkout(tmp_path, env_text=None)
    completed = run_stack_up(tmp_path, checkout)
    assert completed.returncode == 1
    assert ".env is missing" in completed.stderr
    assert not (calls / "make").exists()


def test_stack_up_refuses_without_a_project_name(tmp_path: Path) -> None:
    checkout, calls = make_checkout(tmp_path, env_text="AEGIS_PG_PORT=23032\n")
    completed = run_stack_up(tmp_path, checkout)
    assert completed.returncode == 1
    assert "AEGIS_DEV_PROJECT" in completed.stderr
    assert not (calls / "make").exists()


def test_stack_up_runs_run_local_and_touches_no_container(tmp_path: Path) -> None:
    checkout, calls = make_checkout(
        tmp_path, env_text="AEGIS_DEV_PROJECT=aegis-soak120\nAEGIS_PG_PORT=23032\n"
    )
    completed = run_stack_up(tmp_path, checkout)
    assert completed.returncode == 0, completed.stderr
    assert "run-local" in (calls / "make").read_text(encoding="utf-8")
    assert not (calls / "podman").exists(), "stack-up must not call podman at all"
    assert "aegis-soak120" in completed.stdout


def code_lines(text: str) -> str:
    """Comment lines are documentation, not behaviour: the guards read the executable text."""
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


def test_no_script_writes_to_a_container_or_names_another_project() -> None:
    forbidden = ("podman update", "podman rm", "podman stop", "podman kill", "podman run")
    for name in MODULES:
        text = code_lines((SOAK / name).read_text(encoding="utf-8"))
        for needle in forbidden:
            assert needle not in text, f"{name}: {needle}"
        assert "aegis-dev" not in text, name
    for name in SCRIPTS:
        text = code_lines((SOAK / name).read_text(encoding="utf-8"))
        for needle in forbidden:
            assert needle not in text, f"{name}: {needle}"
        assert "aegis-dev" not in text, name
    for unit in (SOAK / "systemd").glob("*"):
        text = code_lines(unit.read_text(encoding="utf-8"))
        assert "aegis-dev" not in text, unit.name
        for needle in forbidden:
            assert needle not in text, f"{unit.name}: {needle}"


def test_only_the_task_named_units_are_installed(tmp_path: Path) -> None:
    del tmp_path
    text = (SOAK / "install-units.sh").read_text(encoding="utf-8")
    # Join backslash continuations so a wrapped enable list is one logical line.
    logical = text.replace("\\\n", " ")
    enabled = [line for line in logical.splitlines() if "systemctl --user enable" in line]
    assert len(enabled) == 1, enabled
    for unit in ("aegis-soak120.service", "aegis-soak120-driver.service",
                 "aegis-soak120-watch.timer"):
        assert unit in enabled[0], enabled[0]


def test_the_driver_restarts_only_its_own_unit() -> Any:
    import sys
    from importlib import util

    spec = util.spec_from_file_location("soak_g24_scope", SOAK / "g24.py")
    assert spec is not None and spec.loader is not None
    module = util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert module.DEFAULT_STACK_UNIT == "aegis-soak120"
    assert module.STACK_UNIT_ENV == "SOAK_STACK_UNIT"
