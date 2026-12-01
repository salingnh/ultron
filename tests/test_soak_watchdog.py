"""The G2.4 soak watchdog restarts only a dead stack, never an intentional restart (item 120).

Evidence this test encodes: at 2026-11-30T14:09:13Z the sweep ran inside the driver's deliberate
live->bulk `systemctl restart`, saw pid files still naming the processes it had just killed, and
restarted the unit a second time. Both branches are exercised here with fake `systemctl`/`podman` on
PATH and a copied script, so no unit, container or project on the host is touched.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "soak" / "watchdog.sh"
RUNNERS = ("api", "mcp", "m02-worker", "m02-dispatcher", "m23", "m06")
CONTAINERS = ("pg", "neo4j", "seaweedfs", "temporal")


def write_executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(stat.S_IRWXU)


def make_tree(tmp_path: Path, *, unit_state: str, start_ago_seconds: float) -> Path:
    """A checkout-shaped tree with the script, fake tools and live pid files."""
    live = tmp_path / "checkout"
    (live / "scripts" / "soak").mkdir(parents=True)
    shutil.copy2(SCRIPT, live / "scripts" / "soak" / "watchdog.sh")
    (live / ".env").write_text("AEGIS_DEV_PROJECT=aegis-soak120\n", encoding="utf-8")
    state = live / ".local"
    state.mkdir()
    for name in RUNNERS:
        # A live pid: this test process itself also has a readable command line.
        (state / f"{name}.pid").write_text(str(os.getpid()), encoding="utf-8")
    uptime_us = int(float(Path("/proc/uptime").read_text().split()[0]) * 1_000_000)
    started_us = uptime_us - int(start_ago_seconds * 1_000_000)
    logs = tmp_path / "calls"
    logs.mkdir()
    binary = tmp_path / "bin"
    binary.mkdir()
    write_executable(
        binary / "systemctl",
        f"""#!/usr/bin/env bash
printf '%s\\n' "$*" >>{logs}/systemctl
case "$*" in
  *"is-active"*) echo "{unit_state}" ;;
  *"ActiveEnterTimestampMonotonic"*) echo "{started_us}" ;;
esac
exit 0
""",
    )
    write_executable(
        binary / "podman",
        f"""#!/usr/bin/env bash
printf '%s\\n' "$*" >>{logs}/podman
echo "true {os.getpid()}"
exit 0
""",
    )
    return live


def run_watchdog(tmp_path: Path, checkout: Path) -> subprocess.CompletedProcess[str]:
    binary = tmp_path / "bin"
    environment = dict(os.environ)
    environment["PATH"] = f"{binary}:{environment['PATH']}"
    environment["SOAK_STACK_UNIT"] = "aegis-soak120"
    return subprocess.run(
        ["bash", str(checkout / "scripts" / "soak" / "watchdog.sh")],
        capture_output=True,
        text=True,
        env=environment,
        timeout=60,
    )


def calls(tmp_path: Path, name: str) -> str:
    path = tmp_path / "calls" / name
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def log_text(checkout: Path) -> str:
    path = checkout / ".local" / "soak120" / "watchdog.log"
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def test_a_unit_that_is_not_active_is_not_restarted(tmp_path: Path) -> None:
    checkout = make_tree(tmp_path, unit_state="activating", start_ago_seconds=600)
    (checkout / ".local" / "m06.pid").write_text("999999", encoding="utf-8")
    completed = run_watchdog(tmp_path, checkout)
    assert completed.returncode == 0
    assert "restart" not in calls(tmp_path, "systemctl")
    assert "not a recovery" in log_text(checkout)


def test_a_unit_inside_its_start_window_is_not_restarted(tmp_path: Path) -> None:
    checkout = make_tree(tmp_path, unit_state="active", start_ago_seconds=60)
    (checkout / ".local" / "m06.pid").write_text("999999", encoding="utf-8")
    completed = run_watchdog(tmp_path, checkout)
    assert completed.returncode == 0
    assert "restart" not in calls(tmp_path, "systemctl")
    assert "startup window" in log_text(checkout)


def test_a_healthy_stack_is_left_alone(tmp_path: Path) -> None:
    checkout = make_tree(tmp_path, unit_state="active", start_ago_seconds=600)
    completed = run_watchdog(tmp_path, checkout)
    assert completed.returncode == 0
    assert "restart" not in calls(tmp_path, "systemctl")
    assert log_text(checkout) == ""


def test_a_dead_component_after_startup_is_restarted_once(tmp_path: Path) -> None:
    checkout = make_tree(tmp_path, unit_state="active", start_ago_seconds=600)
    (checkout / ".local" / "m06.pid").write_text("999999", encoding="utf-8")
    completed = run_watchdog(tmp_path, checkout)
    assert completed.returncode == 0
    restart_calls = [
        line for line in calls(tmp_path, "systemctl").splitlines() if "restart" in line
    ]
    assert restart_calls == ["--user restart aegis-soak120"], restart_calls
    assert "m06: no live pid" in log_text(checkout)
    assert (checkout / ".local" / "soak120" / "restarts.log").is_file()


def test_the_restart_cap_stops_a_storm(tmp_path: Path) -> None:
    checkout = make_tree(tmp_path, unit_state="active", start_ago_seconds=600)
    (checkout / ".local" / "m06.pid").write_text("999999", encoding="utf-8")
    state = checkout / ".local" / "soak120"
    state.mkdir(parents=True, exist_ok=True)
    now = int(time.time())
    (state / "restarts.log").write_text(
        "".join(f"{now - offset} earlier\n" for offset in (10, 20, 30)), encoding="utf-8"
    )
    completed = run_watchdog(tmp_path, checkout)
    assert completed.returncode == 2
    assert "restart" not in calls(tmp_path, "systemctl")
    assert "restart cap reached" in log_text(checkout)


def test_the_watchdog_reads_the_project_and_touches_no_container() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "podman inspect" in text
    assert "podman update" not in text
    assert "podman rm" not in text and "podman stop" not in text and "podman kill" not in text
    assert "aegis-dev" not in text
