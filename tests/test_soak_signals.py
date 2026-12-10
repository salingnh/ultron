"""The soak driver stops on SIGTERM/SIGINT within seconds and never loses a creation (item 120).

The pilot's journal shows what the old handler did: `stop-sigterm timed out` for 30 s, then SIGABRT
and a core dump of the driver asleep in `time.sleep`, because the flag was only read at the top of
the outer loop (a stop during the live window's `_wait_terminal` never reached it). These tests use
a real signal against a child process, and a real stop against the wait and create paths.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Any
from unittest.mock import Mock

REPO = Path(__file__).resolve().parents[1]
SOAK = REPO / "scripts" / "soak"


def load(name: str) -> Any:
    import importlib.util

    path = SOAK / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"soak_{name}_signals_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


g24 = load("g24")


def run_child(script: str) -> subprocess.Popen[str]:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.pathsep.join([str(SOAK), str(REPO / "scripts" / "demo")])
    return subprocess.Popen(
        [sys.executable, "-c", textwrap.dedent(script)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=environment,
        cwd=str(REPO),
    )


def wait_for_line(process: subprocess.Popen[str], expected: str, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    assert process.stdout is not None
    while time.monotonic() < deadline:
        line = process.stdout.readline()
        if expected in line:
            return
        if not line and process.poll() is not None:
            break
    raise AssertionError(f"child never printed {expected!r}")


def test_sigterm_exits_zero_within_a_few_seconds() -> None:
    child = run_child(
        """
        import time
        import g24

        g24.install_stop_handlers()
        print("ready", flush=True)
        while not g24.STOP.requested:
            time.sleep(0.05)
        print("stopped", flush=True)
        raise SystemExit(0)
        """
    )
    try:
        wait_for_line(child, "ready", 10.0)
        started = time.monotonic()
        child.send_signal(signal.SIGTERM)
        code = child.wait(timeout=5.0)
        elapsed = time.monotonic() - started
        output = child.stdout.read() if child.stdout else ""
    finally:
        if child.poll() is None:
            child.kill()
    assert code == 0, output
    assert elapsed < 3.0, f"stop took {elapsed:.2f}s"
    assert "stopped" in output


def test_sigint_is_the_same_stop() -> None:
    child = run_child(
        """
        import time
        import g24

        g24.install_stop_handlers()
        print("ready", flush=True)
        while not g24.STOP.requested:
            time.sleep(0.05)
        print(f"stopped {g24.STOP.signal_name}", flush=True)
        """
    )
    try:
        wait_for_line(child, "ready", 10.0)
        child.send_signal(signal.SIGINT)
        code = child.wait(timeout=5.0)
        output = child.stdout.read() if child.stdout else ""
    finally:
        if child.poll() is None:
            child.kill()
    assert code == 0, output
    assert "SIGINT" in output


def test_sleep_and_wait_end_on_a_stop_request(monkeypatch: Any, tmp_path: Path) -> None:
    monkeypatch.setattr(g24, "STOP", g24.Stop())
    monkeypatch.setattr(g24, "_campaign_status", lambda campaign_id: {"status": "RUNNING"})
    run = g24.Run(run_id="sig", directory=tmp_path)
    run.manifest = {}
    run.state = {"campaigns": {}}

    started = time.monotonic()
    g24.STOP.requested = True
    g24._sleep(30.0)
    assert time.monotonic() - started < 1.0

    g24.STOP.requested = True
    started = time.monotonic()
    status = g24._wait_terminal("01a22ccc-0000-0000-0000-000000000000", timeout=900.0, run=run)
    assert status.get("stopped") is True
    assert time.monotonic() - started < 1.0


def test_a_creation_is_recorded_before_the_request_and_reconciled(
    monkeypatch: Any, tmp_path: Path
) -> None:
    monkeypatch.setattr(g24, "STOP", g24.Stop())
    run = g24.Run(run_id="recon", directory=tmp_path)
    run.manifest = {}
    run.state = {"campaigns": {}}
    run.save_state()

    seen: list[dict[str, Any]] = []

    def fake_create(run_: Any, index: int, *, live: bool) -> str:
        # The intent must already be on disk when the POST is made; a crash here is reconcilable.
        seen.append(json.loads((tmp_path / "state.json").read_text())["campaigns"][str(index)])
        return "01a22ccc-1111-1111-1111-111111111111"

    monkeypatch.setattr(g24, "_create_campaign", fake_create)
    campaign_id = g24._ensure_created(run, 7, live=False)
    assert campaign_id == "01a22ccc-1111-1111-1111-111111111111"
    assert seen and seen[0]["creating"] is True
    assert seen[0]["idempotency_key"] == "recon-7"
    assert run.campaigns["7"]["creating"] is False

    # A process that died between the record and the answer leaves `creating` behind; the next
    # start re-POSTs with the same deterministic key (the API replays) and confirms it.
    run.campaigns["8"] = {
        "index": 8,
        "lane": "bulk",
        "creating": True,
        "idempotency_key": "recon-8",
    }
    run.save_state()
    monkeypatch.setattr(
        g24,
        "_create_campaign",
        lambda run_, index, *, live: "01a22ccc-2222-2222-2222-222222222222",
    )
    g24._reconcile_creating(run)
    assert run.campaigns["8"]["campaign_id"] == "01a22ccc-2222-2222-2222-222222222222"
    assert run.campaigns["8"]["creating"] is False


def test_expired_run_writes_failed_verdict_without_a_round(
    monkeypatch: Any, tmp_path: Path
) -> None:
    run = _expired_run(monkeypatch, tmp_path)
    run.state["violations"] = [{"id": "C1"}]
    run.save_state()
    checks = run.directory / "checks.jsonl"
    checks.write_text('{"checks": []}\n')
    monkeypatch.setattr(g24, "_connect", lambda: Mock())
    monkeypatch.setattr(
        g24,
        "_counters",
        lambda *_: dict.fromkeys(
            (
                "steps",
                "campaigns",
                "campaigns_open",
                "jobs",
                "jobs_failed",
                "cost_usd",
                "model_calls",
                "planning_sessions",
                "assessment_sessions",
            ),
            0,
        ),
    )
    round_check = Mock()
    monkeypatch.setattr(g24, "run_check_round", round_check)
    workload_loop = Mock()
    monkeypatch.setattr(g24, "bulk_loop", workload_loop)

    assert g24.main(["run", "--run-id", run.run_id]) == 0
    summary = json.loads((run.directory / "summary.json").read_text())
    assert summary["window_complete"]
    assert summary["verdict"] == "fail"
    assert summary["check_failures"] == ["C1"]
    assert checks.read_text() == '{"checks": []}\n'
    round_check.assert_not_called()
    workload_loop.assert_not_called()


def test_expired_run_with_summary_does_not_connect_or_write(
    monkeypatch: Any, tmp_path: Path
) -> None:
    run = _expired_run(monkeypatch, tmp_path)
    (run.directory / "summary.json").write_text('{"verdict": "fail"}\n')
    (run.directory / "checks.jsonl").write_text('{"checks": []}\n')
    before = {
        path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in run.directory.iterdir()
    }
    connect = Mock(side_effect=RuntimeError("database unavailable"))
    monkeypatch.setattr(g24, "_connect", connect)
    load_env = Mock(side_effect=RuntimeError("stack environment unavailable"))
    monkeypatch.setattr(g24.support, "load_demo_env", load_env)

    assert g24.main(["run", "--run-id", run.run_id]) == 0
    connect.assert_not_called()
    load_env.assert_not_called()
    assert {
        path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in run.directory.iterdir()
    } == before


def test_expired_run_without_summary_exits_nonzero_on_connection_error(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    run = _expired_run(monkeypatch, tmp_path)
    monkeypatch.setattr(g24, "_connect", Mock(side_effect=RuntimeError("database unavailable")))

    assert g24.main(["run", "--run-id", run.run_id]) == 2
    assert "database unavailable" in capsys.readouterr().err
    assert not (run.directory / "summary.json").exists()


def test_finalize_exits_zero_for_forced_failed_verdict(monkeypatch: Any, tmp_path: Path) -> None:
    run = _expired_run(monkeypatch, tmp_path)
    monkeypatch.setattr(g24, "_connect", lambda: Mock())
    monkeypatch.setattr(g24, "run_check_round", lambda *_: [])
    monkeypatch.setattr(g24, "render_report", lambda *_: "")
    monkeypatch.setattr(g24, "_verdict", lambda *_: {"verdict": "pass", "check_failures": []})

    assert g24.main(["finalize", "--run-id", run.run_id, "--verdict-fail"]) == 0
    assert json.loads((run.directory / "summary.json").read_text()) == {
        "verdict": "fail",
        "forced_fail": True,
        "check_failures": [],
    }


def _expired_run(monkeypatch: Any, tmp_path: Path) -> Any:
    monkeypatch.setattr(g24, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(g24, "_now", lambda: 3600.0)
    monkeypatch.setattr(g24, "install_stop_handlers", lambda: None)
    monkeypatch.setattr(g24.support, "load_demo_env", lambda: None)
    run = g24.load_run("expired", create=True, hours=1, live=0)
    run.manifest.update(started_at=0.0, end_at=3600.0)
    run.save_manifest()
    return run
