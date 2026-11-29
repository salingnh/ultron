"""A container's liveness on this shared host is pid-true, not State.Running (scripts/lib/stack.sh).

The incident (item 97): an Orca agent runs under a session process that is a child-subreaper and
tears down its process subtree when the session ends. `podman run` / `podman-compose up` leave the
container monitor (`conmon`) parented into that subtree, so the teardown kills conmon together with
the container - while podman, never told of the exit, keeps reporting the container "running" with a
`State.Pid` that no longer exists in `/proc`. Two halves of the fix live in `scripts/lib/stack.sh`
and are driven here with a stub `podman`, so no container is created or examined:

* detection - `container_alive` is true only when podman marks the container Running AND its pid is
  present in `/proc`; `container_dead_but_running` is the ghost (Running, pid recorded, pid gone),
  kept distinct from "not running" so a status/health-wait can name it loudly; and the per-stack
  `container_running` now means genuinely alive;
* detached start - `stack_run_detached` refuses loudly, with no silent fallback, when no
  `systemd --user` manager is reachable, because starting the containers as the shell's own children
  is exactly what re-introduces the bug.

The wiring tests assert the up scripts start through the detached helper and the status scripts /
health waits report the ghost by name.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
STACK_LIB = REPO / "scripts/lib/stack.sh"
LAB_LIB = REPO / "scripts/lab/lib.sh"

#: A `podman` that answers only what the liveness helpers ask: State.Running and State.Pid.
PODMAN_STUB = """#!/usr/bin/env bash
case "$1" in
  inspect)
    case "$3" in
      *State.Running*) printf '%s\\n' "${STUB_RUNNING:-}" ;;
      *State.Pid*) printf '%s\\n' "${STUB_PID:-}" ;;
    esac
    ;;
  container)
    # `container exists <name>`: exit 0 when the stub says the container is present.
    [ -n "${STUB_RUNNING:-}${STUB_PID:-}" ]
    ;;
esac
"""


def _absent_pid() -> str:
    """A pid that is not present in /proc right now (for the ghost case)."""
    candidate = 4_000_000_000
    while Path(f"/proc/{candidate}").exists():
        candidate += 1
    return str(candidate)


def _run(
    tmp_path: Path, script: str, *, env: dict[str, str] | None = None, lib: Path = STACK_LIB
) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "podman"
    stub.write_text(PODMAN_STUB, encoding="utf-8")
    stub.chmod(0o755)
    environment = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "STUB_RUNNING": "",
        "STUB_PID": "",
    }
    environment.update(env or {})
    return subprocess.run(  # noqa: S603 - this repository's own shell functions under a stub
        ["bash", "-c", f'. "{lib}"; set +e\n{script}'],
        capture_output=True,
        text=True,
        env=environment,
        timeout=60,
        check=False,
    )


# --- detection ------------------------------------------------------------------------------


def test_container_alive_true_only_when_running_and_pid_present(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        'container_alive x; echo "rc=$?"',
        env={"STUB_RUNNING": "true", "STUB_PID": str(os.getpid())},
    )
    assert result.stdout.strip() == "rc=0", result.stderr


def test_container_alive_false_when_running_but_pid_gone(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        'container_alive x; echo "rc=$?"',
        env={"STUB_RUNNING": "true", "STUB_PID": _absent_pid()},
    )
    assert result.stdout.strip() == "rc=1", result.stderr


def test_container_alive_false_when_not_running(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        'container_alive x; echo "rc=$?"',
        env={"STUB_RUNNING": "false", "STUB_PID": str(os.getpid())},
    )
    assert result.stdout.strip() == "rc=1", result.stderr


def test_dead_but_running_is_the_ghost_only(tmp_path: Path) -> None:
    ghost = _run(
        tmp_path,
        'container_dead_but_running x; echo "rc=$?"',
        env={"STUB_RUNNING": "true", "STUB_PID": _absent_pid()},
    )
    assert ghost.stdout.strip() == "rc=0", ghost.stderr

    alive = _run(
        tmp_path,
        'container_dead_but_running x; echo "rc=$?"',
        env={"STUB_RUNNING": "true", "STUB_PID": str(os.getpid())},
    )
    assert alive.stdout.strip() == "rc=1", alive.stderr

    stopped = _run(
        tmp_path,
        'container_dead_but_running x; echo "rc=$?"',
        env={"STUB_RUNNING": "false", "STUB_PID": ""},
    )
    assert stopped.stdout.strip() == "rc=1", stopped.stderr


def test_no_recorded_pid_is_not_the_ghost(tmp_path: Path) -> None:
    # A freshly-created-but-not-started container has Running=false / Pid=0; that is "not running",
    # not the item-97 ghost (which is Running=true with a pid that was alive and is now gone).
    for pid in ("0", ""):
        result = _run(
            tmp_path,
            'container_dead_but_running x; echo "ghost=$?"; container_alive x; echo "alive=$?"',
            env={"STUB_RUNNING": "true", "STUB_PID": pid},
        )
        assert result.stdout.split() == ["ghost=1", "alive=1"], (pid, result.stderr)


def test_ghost_line_names_the_container_and_pid_and_item_97(tmp_path: Path) -> None:
    pid = _absent_pid()
    result = _run(
        tmp_path,
        "stack_ghost_line aegis-lab-passive",
        env={"STUB_RUNNING": "true", "STUB_PID": pid},
    )
    assert result.returncode == 0, result.stderr
    assert "aegis-lab-passive" in result.stdout
    assert f"pid {pid}" in result.stdout
    assert "DEAD" in result.stdout
    assert "item 97" in result.stdout


def test_per_stack_container_running_now_means_alive(tmp_path: Path) -> None:
    # scripts/lab/lib.sh redefines container_running to delegate to container_alive, so a ghost is
    # never treated as up by any caller (require_lab_up, the waits, lab-check ...).
    ghost = _run(
        tmp_path,
        'container_running aegis-lab-dns; echo "rc=$?"',
        env={"STUB_RUNNING": "true", "STUB_PID": _absent_pid()},
        lib=LAB_LIB,
    )
    assert ghost.stdout.strip() == "rc=1", ghost.stderr

    alive = _run(
        tmp_path,
        'container_running aegis-lab-dns; echo "rc=$?"',
        env={"STUB_RUNNING": "true", "STUB_PID": str(os.getpid())},
        lib=LAB_LIB,
    )
    assert alive.stdout.strip() == "rc=0", alive.stderr


# --- detached start: no silent fallback -----------------------------------------------------


def test_run_detached_refuses_loudly_without_a_user_manager(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    # No reachable systemd --user manager: the helper must fail loudly and must NOT run the command
    # as our own child (that is exactly the bug). Force the gate false so the test does not depend
    # on whether this host happens to have a user manager.
    result = subprocess.run(  # noqa: S603 - this repository's own shell functions
        [
            "bash",
            "-c",
            f'. "{STACK_LIB}"; set +e\n'
            "stack_user_systemd_available() { return 1; }\n"
            f'stack_run_detached lab -- touch "{marker}"; echo "rc=$?"',
        ],
        capture_output=True,
        text=True,
        env=dict(os.environ),
        timeout=30,
        check=False,
    )
    assert result.stdout.strip().endswith("rc=1"), result.stderr
    assert "item 97" in result.stderr
    assert "systemd --user" in result.stderr
    assert not marker.exists(), "the command must not run when the stack cannot be detached"


# --- wiring: the scripts actually use the helpers -------------------------------------------


@pytest.mark.parametrize(
    ("script", "expect"),
    [
        ("scripts/lab/lab-up.sh", "compose_up"),
        ("scripts/dev/dev-up.sh", "compose_up"),
        ("scripts/vulnlab/vulnlab-up.sh", "compose_up"),
        ("scripts/llm-gateway/up.sh", "compose_up"),
    ],
)
def test_up_scripts_start_through_the_detached_helper(script: str, expect: str) -> None:
    body = (REPO / script).read_text(encoding="utf-8")
    assert expect in body
    assert "compose up -d" not in body, f"{script} must not start the stack attached to the session"


@pytest.mark.parametrize(
    "lib",
    [
        "scripts/lab/lib.sh",
        "scripts/dev/lib.sh",
        "scripts/vulnlab/lib.sh",
        "scripts/llm-gateway/lib.sh",
    ],
)
def test_compose_up_wrappers_call_stack_run_detached(lib: str) -> None:
    body = (REPO / lib).read_text(encoding="utf-8")
    assert "compose_up()" in body
    assert "stack_run_detached" in body


@pytest.mark.parametrize(
    "script",
    [
        "scripts/lab/lab-status.sh",
        "scripts/dev/dev-status.sh",
        "scripts/vulnlab/vulnlab-status.sh",
        "scripts/llm-gateway/status.sh",
    ],
)
def test_status_scripts_detect_the_ghost(script: str) -> None:
    body = (REPO / script).read_text(encoding="utf-8")
    assert "container_dead_but_running" in body


@pytest.mark.parametrize(
    ("lib", "needle"),
    [
        ("scripts/lab/lib.sh", "wait_passive_healthy"),
        ("scripts/dev/lib.sh", "wait_healthy"),
        ("scripts/llm-gateway/lib.sh", "wait_ready"),
    ],
)
def test_up_health_waits_detect_the_ghost(lib: str, needle: str) -> None:
    body = (REPO / lib).read_text(encoding="utf-8")
    assert "container_dead_but_running" in body, f"{lib}:{needle} must fail loudly on the ghost"
