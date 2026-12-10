"""`scripts/soak/g24.py` - the G2.4 soak driver (item 120): workload, cadence, checks, verdict.

    g24.py run --run-id <id> --mode pilot|full [--hours N]
    g24.py status --run-id <id>
    g24.py finalize --run-id <id> [--verdict-fail]

One run = one `soak120/<run-id>/` directory under `.local/`:

* `manifest.json` - start/end, the frozen workload fingerprint, the commit, phase, drill plan;
* `state.json` - every campaign this run created (index -> id/status) plus the last check time;
* `campaigns.jsonl` - append-only audit of creations/terminals (one line per event);
* `checks.jsonl` - one line per check round, with every `Check`;
* `drills.jsonl` - the restart drills, with the recovery time they measured;
* `report.txt` - the same content as `status`, rewritten after every round;
* `summary.json` - the final verdict and totals (`finalize`).

`run` and `finalize` exit zero when they complete successfully, including a failed soak.
CI and operators should read the `verdict` field in `summary.json`. Starting `run` after
the window preserves an existing summary and can recover a missing one without a new check round.
`finalize` remains an explicit operator request to run checks and write a summary.

Campaign creation is deterministic in `(run_id, index)` and sends `Idempotency-Key: g24-<run>-<i>`,
so a driver restart re-POSTs the same request and receives the API's replay instead of a second
campaign. The phase `live` runs the bounded live-model window first, then flips
`AEGIS_SESSION_LIVE_MODEL=0` in `.env` and restarts the stack unit once (drill #1).

This process writes campaigns and cancels through the operator API; every *check* is read-only (see
`checks.py`). It never repairs a violation: the verdict fails and the evidence stays.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
import traceback
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demo"))

import checks as checks_module  # noqa: E402 - sibling module
import support  # noqa: E402 - the demo scripts' shared helpers, a sibling directory module
import workload  # noqa: E402 - the frozen workload

STATE_ROOT = support.STATE_DIR / "soak120"
STACK_UNIT_ENV = "SOAK_STACK_UNIT"
DEFAULT_STACK_UNIT = "aegis-soak120"
CHECK_SECONDS = 300.0
POLL_SECONDS = 2.0
REAP_SECONDS = 20.0
DRAIN_GRACE_SECONDS = 600.0
DRILL_COMPONENTS = ("m06", "m02-worker")


# --- small file helpers ------------------------------------------------------------------


def _now() -> float:
    return time.time()


def _iso(epoch: float | None = None) -> str:
    return datetime.fromtimestamp(epoch if epoch is not None else _now(), UTC).isoformat(
        timespec="seconds"
    )


@dataclass
class Run:
    run_id: str
    directory: Path
    manifest: dict[str, Any] = field(default_factory=dict)
    state: dict[str, Any] = field(default_factory=dict)
    stop: bool = False

    @property
    def path_manifest(self) -> Path:
        return self.directory / "manifest.json"

    @property
    def path_state(self) -> Path:
        return self.directory / "state.json"

    def save_manifest(self) -> None:
        _write_json(self.path_manifest, self.manifest)

    def save_state(self) -> None:
        self.state["updated_at"] = _iso()
        _write_json(self.path_state, self.state)

    def append(self, name: str, row: Mapping[str, Any]) -> None:
        with (self.directory / name).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(dict(row), sort_keys=True, default=str) + "\n")

    def log(self, message: str) -> None:
        line = f"{_iso()} {message}"
        print(line, flush=True)
        with (self.directory / "driver.log").open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    @property
    def campaigns(self) -> dict[str, Any]:
        return self.state.setdefault("campaigns", {})

    def campaign_rows(self) -> list[dict[str, Any]]:
        return [dict(value) for _, value in sorted(
            self.campaigns.items(), key=lambda item: int(item[0])
        )]


def _write_json(path: Path, document: Mapping[str, Any]) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(dict(document), indent=1, sort_keys=True, default=str) + "\n", encoding="utf-8"
    )
    temporary.replace(path)


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


#: SIGTERM/SIGINT ask the driver to stop; every blocking wait sees the flag within a slice, so the
#: process exits 0 in a few seconds. systemd's stop timeout was 30 s and the old handler was only
#: read at the top of the loop - a `stop` during the live window's wait timed out and systemd sent
#: SIGABRT (2026-11-30T21:08 local, core dump of the driver in time.sleep).
class Stop:
    requested: bool = False
    signal_name: str = ""


STOP = Stop()
#: Longest uninterrupted sleep; a signal is noticed within this (plus one API call).
SLEEP_SLICE_SECONDS = 0.2


def install_stop_handlers() -> None:
    """SIGTERM and SIGINT both set `STOP`; nothing else is interrupted mid-write."""

    def _handle(signum: int, frame: Any) -> None:
        del frame
        STOP.signal_name = signal.Signals(signum).name
        STOP.requested = True

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)


def _sleep(seconds: float) -> None:
    """Sleep in slices so a stop request ends the wait instead of waiting it out."""
    deadline = _now() + max(0.0, seconds)
    while not STOP.requested:
        remaining = deadline - _now()
        if remaining <= 0:
            return
        time.sleep(min(SLEEP_SLICE_SECONDS, remaining))


def _stopping(run: Run | None = None) -> bool:
    return STOP.requested or bool(run is not None and run.stop)


# --- connection and counters ---------------------------------------------------------------


def _connect() -> Any:
    dsn = os.environ.get("AEGIS_PG_DSN")
    if not dsn:
        raise SystemExit("AEGIS_PG_DSN is not set: run `make run-local` first")
    return checks_module.read_only_connection(dsn)


def _run_sql(conn: Any, sql: str, params: Iterable[Any] = ()) -> dict[str, Any]:
    row = conn.execute(sql, list(params)).fetchone()
    return dict(row) if row is not None else {}


def _counters(conn: Any, run_id: str) -> dict[str, Any]:
    base = (
        "WITH soak AS (SELECT campaign_id FROM aegis.campaign WHERE labels->>'soak_run' = %s)"
    )
    campaigns = _run_sql(
        conn,
        base
        + " SELECT count(*) AS total,"
        " count(*) FILTER (WHERE k.status IN ('COMPLETED','FAILED','CANCELLED')) AS terminal,"
        " count(*) FILTER (WHERE k.status IN ('CREATED','RUNNING','WAITING')) AS open"
        " FROM soak s JOIN aegis.campaign k USING (campaign_id)",
        (run_id,),
    )
    steps = _run_sql(
        conn,
        base
        + " SELECT coalesce(sum(s.steps_used),0) AS steps,"
        " count(*) FILTER (WHERE s.objective_id IS NOT NULL) AS planning,"
        " count(*) FILTER (WHERE s.objective_id IS NULL) AS assessments"
        " FROM soak c JOIN aegis.agent_session s USING (campaign_id)",
        (run_id,),
    )
    jobs = _run_sql(
        conn,
        base
        + " SELECT count(*) AS jobs, count(*) FILTER (WHERE j.status = 'FAILED') AS failed"
        " FROM soak c JOIN aegis.scan_job j USING (campaign_id)",
        (run_id,),
    )
    spend = _run_sql(
        conn,
        base
        + " SELECT coalesce(sum(m.cost_usd),0) AS cost, count(*) AS calls"
        " FROM soak c JOIN aegis.model_usage m USING (campaign_id)",
        (run_id,),
    )
    return {
        "campaigns": int(campaigns.get("total", 0)),
        "campaigns_terminal": int(campaigns.get("terminal", 0)),
        "campaigns_open": int(campaigns.get("open", 0)),
        "steps": int(steps.get("steps", 0)),
        "planning_sessions": int(steps.get("planning", 0)),
        "assessment_sessions": int(steps.get("assessments", 0)),
        "jobs": int(jobs.get("jobs", 0)),
        "jobs_failed": int(jobs.get("failed", 0)),
        "model_calls": int(spend.get("calls", 0)),
        "cost_usd": round(float(spend.get("cost", 0.0)), 6),
    }


def _steps_per_campaign(conn: Any, run_id: str, fallback: float) -> float:
    row = _run_sql(
        conn,
        "WITH soak AS (SELECT campaign_id FROM aegis.campaign"
        "              WHERE labels->>'soak_run' = %s"
        "                AND labels->>'lane' IN ('bulk','honesty')),"
        " done AS (SELECT s.campaign_id, sum(s.steps_used) AS steps"
        "          FROM soak c JOIN aegis.agent_session s USING (campaign_id)"
        "          JOIN aegis.campaign k USING (campaign_id)"
        "          WHERE k.status IN ('COMPLETED','FAILED','CANCELLED')"
        "          GROUP BY 1)"
        " SELECT coalesce(avg(steps), %s) AS n FROM done",
        (run_id, fallback),
    )
    return float(row.get("n") or fallback)


# --- API actions (the only writes this driver makes) -------------------------------------


def _create_campaign(run: Run, index: int, *, live: bool) -> tuple[str, bool]:
    body = workload.campaign_for(index, run_id=run.run_id, live=live)
    created = support.api(
        "POST",
        "/api/v2/campaigns",
        payload=body,
        token=support.operator_token(),
        headers={"Idempotency-Key": workload.idempotency_key(run.run_id, index)},
    )
    if not isinstance(created, dict) or "campaign_id" not in created:
        raise RuntimeError(f"POST /campaigns answered {created!r}")
    # A replay is answered from the stored record; the driver cannot tell it apart from a first
    # create in the body, and does not need to: the deterministic key makes a second campaign for
    # the same index impossible, and C1 fails the run if one appears anyway.
    return str(created["campaign_id"])


def _campaign_status(campaign_id: str) -> dict[str, Any]:
    return support.campaign(campaign_id)


def _cancel_campaign(campaign_id: str, reason: str) -> None:
    support.api(
        "POST",
        f"/api/v2/campaigns/{campaign_id}/cancel",
        payload={"reason": reason},
        token=support.operator_token(),
    )


# --- run lifecycle -----------------------------------------------------------------------


def load_run(run_id: str, *, create: bool = False, mode: str = "pilot", hours: float = 24.0,
             live: int = workload.LIVE_CAMPAIGNS) -> Run:
    directory = STATE_ROOT / run_id
    run = Run(run_id=run_id, directory=directory)
    if directory.is_dir() and run.path_manifest.is_file():
        run.manifest = _read_json(run.path_manifest)
        run.state = _read_json(run.path_state)
        return run
    if not create:
        raise SystemExit(f"no such run: {directory}")
    directory.mkdir(parents=True, exist_ok=True)
    started = _now()
    commit = _git("rev-parse", "HEAD")
    run.manifest = {
        "run_id": run_id,
        "mode": mode,
        "started_at": started,
        "started_at_iso": _iso(started),
        "end_at": started + hours * 3600.0,
        "pace_deadline": started + workload.PACE_HORIZON_SECONDS,
        "hours": hours,
        "target_steps": workload.TARGET_STEPS,
        "gate_steps": workload.GATE_STEPS,
        "hard_stop_steps": workload.HARD_STOP_STEPS,
        "live_campaigns": live,
        "live_spend_cap_usd": workload.LIVE_SPEND_CAP_USD,
        "commit": commit,
        "freeze_commit": os.environ.get("SOAK_FREEZE_COMMIT", "") or commit,
        "harness_delta": bool(os.environ.get("SOAK_FREEZE_COMMIT")),
        "commit_dirty": bool(_git("status", "--porcelain")),
        "workload_sha256": workload.fingerprint(),
        "workload_version": workload.RUN_VERSION,
        "workdir": str(support.REPO),
        "phase": "live" if live > 0 else "bulk",
        "host": {"cpus": os.cpu_count(), "mem_total_kb": _mem_total_kb()},
        "drills": _drill_plan(started, hours, enabled=True),
        "updated_at": _iso(started),
    }
    run.state = {"campaigns": {}, "created_at": _iso(started)}
    run.save_manifest()
    run.save_state()
    return run


def _mem_total_kb() -> int:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1])
    except OSError:
        pass
    return 0


def _git(*args: str) -> str:
    completed = subprocess.run(
        ["git", *args], cwd=support.REPO, capture_output=True, text=True, check=False
    )
    return completed.stdout.strip()


def _drill_plan(started: float, hours: float, *, enabled: bool) -> list[dict[str, Any]]:
    if not enabled or hours < 2:
        return []
    plan = []
    for offset, component in zip((0.25, 0.75), DRILL_COMPONENTS, strict=False):
        plan.append(
            {
                "due_at": started + hours * 3600.0 * offset,
                "component": component,
                "done": False,
                "recovered_after_s": None,
            }
        )
    return plan


# --- live window -------------------------------------------------------------------------


def _live_phase(run: Run, conn: Any) -> None:
    """The bounded live-model window: sequential campaigns, then flip the flag and restart."""
    target = int(run.manifest.get("live_campaigns") or 0)
    done = int(run.state.get("live_done") or 0)
    run.log(f"live: {done}/{target} campaigns done, spend cap ${workload.LIVE_SPEND_CAP_USD}")
    while done < target:
        if _stopping(run):
            run.log(f"live: stop requested after {done}/{target} campaigns")
            return
        if _now() >= float(run.manifest["end_at"]):
            break
        counters = _counters(conn, run.run_id)
        if counters["cost_usd"] >= workload.LIVE_SPEND_CAP_USD:
            run.log(f"live: spend ${counters['cost_usd']} reached the cap, stopping the window")
            break
        index = -(done + 1)
        try:
            campaign_id = _ensure_created(run, index, live=True)
        except Exception as error:  # noqa: BLE001 - the live window must not kill the pilot
            run.log(f"live: create failed ({type(error).__name__}: {error}); stopping the window")
            break
        if campaign_id is None:
            run.log("live: stopped before the create was recorded")
            return
        run.log(f"live: created #{index} {campaign_id}")
        status = _wait_terminal(campaign_id, timeout=900.0, run=run)
        if status.get("stopped"):
            run.log(f"live: stop requested while waiting for #{index}; leaving it running")
            return
        if str(status.get("status")) == "PAUSED":
            # The live model proposed nothing and the campaign paused on no-progress. That is an
            # honest state, not something to wait 15 minutes for: cancel it through the operator
            # API so the window moves on, and record the reason with the campaign.
            try:
                _cancel_campaign(
                    campaign_id, "soak: live window, campaign paused without progress"
                )
            except Exception as error:  # noqa: BLE001
                run.log(f"live: cancel of paused #{index} failed: {error}")
            run.append("campaigns.jsonl", {
                "at": _iso(), "event": "live-paused-cancel", "index": index,
                "campaign_id": campaign_id, "reason": status.get("status_reason"),
            })
            run.log(f"live: #{index} PAUSED ({status.get('status_reason')}) - cancelled")
            status = {"status": "CANCELLED", "status_reason": status.get("status_reason")}
        run.campaigns[str(index)]["status"] = status.get("status")
        run.campaigns[str(index)]["terminal_at"] = _now()
        run.save_state()
        run.append("campaigns.jsonl", {"at": _iso(), "event": "terminal", "index": index,
                                       "campaign_id": campaign_id,
                                       "status": status.get("status"),
                                       "reason": status.get("status_reason")})
        run.log(f"live: #{index} {status.get('status')} {status.get('status_reason') or ''}")
        done += 1
        run.state["live_done"] = done
        run.save_state()
        try:
            run_check_round(run, conn)
        except Exception as error:  # noqa: BLE001
            run.log(f"live: check round failed: {type(error).__name__}: {error}")
    _flip_to_bulk(run)


def _flip_to_bulk(run: Run) -> None:
    """Turn the live model off in the unit's model.env and restart the stack once.

    Not `.env`: run-local fingerprints `.env` as the stack configuration and (correctly) refuses to
    start a stack whose configuration changed, so a mid-run flag flip there would stop the stack
    instead of reconfiguring it. `model.env` is the unit's own EnvironmentFile, outside the
    fingerprint.
    """
    model_env = support.STATE_DIR / "soak120" / "model.env"
    text = model_env.read_text(encoding="utf-8") if model_env.is_file() else ""
    updated, replacements = re.subn(
        r"(?m)^AEGIS_SESSION_LIVE_MODEL=.*$", "AEGIS_SESSION_LIVE_MODEL=0", text
    )
    if replacements:
        model_env.write_text(updated, encoding="utf-8")
        run.log("live: AEGIS_SESSION_LIVE_MODEL=0 written to model.env")
    else:
        model_env.write_text(text.rstrip("\n") + "\nAEGIS_SESSION_LIVE_MODEL=0\n",
                             encoding="utf-8")
        run.log("live: model.env had no AEGIS_SESSION_LIVE_MODEL; appended 0")
    unit = os.environ.get(STACK_UNIT_ENV, DEFAULT_STACK_UNIT)
    run.log(f"bulk: restarting {unit} (drill: full unit restart)")
    subprocess.run(["systemctl", "--user", "restart", unit], check=False)
    deadline = _now() + 300.0
    while _now() < deadline and not _stopping(run):
        try:
            health = support.api("GET", "/healthz")
            if isinstance(health, dict) and health.get("status") == "ok":
                run.log("bulk: stack healthy after restart")
                break
        except Exception:  # noqa: BLE001 - the stack is still starting
            pass
        _sleep(5.0)
    else:
        run.log("bulk: stack did not become healthy within 300 s")
    run.append("drills.jsonl", {
        "at": _iso(), "component": "unit", "kind": "live-to-bulk restart",
        "ok": True, "recovered_after_s": None,
    })
    run.manifest["phase"] = "bulk"
    run.save_manifest()


def _wait_terminal(
    campaign_id: str, *, timeout: float, run: Run | None = None
) -> dict[str, Any]:
    """Poll one campaign; a stop request ends the wait immediately (the campaign keeps running)."""
    deadline = _now() + timeout
    last: dict[str, Any] = {}
    while _now() < deadline and not _stopping(run):
        last = _campaign_status(campaign_id)
        if str(last.get("status")) in support.TERMINAL_CAMPAIGN:
            return last
        _sleep(3.0)
    if _stopping(run):
        return {"status": last.get("status"), "stopped": True}
    return last


def _record_creating(run: Run, index: int, *, live: bool) -> None:
    """Write the intent before the POST: a crash between request and record is then reconcilable.

    The record carries the deterministic Idempotency-Key, so the reconciler re-POSTs the same
    request and the API answers the stored campaign instead of creating a second one.
    """
    lane = "live" if live else ("honesty" if workload.canary_kind(index) else "bulk")
    canary = None if live else workload.canary_kind(index)
    run.campaigns[str(index)] = {
        "index": index,
        "lane": lane,
        "canary": canary,
        "creating": True,
        "idempotency_key": workload.idempotency_key(run.run_id, index),
        "request_at": _now(),
    }
    run.save_state()
    run.append("campaigns.jsonl", {
        "at": _iso(), "event": "creating", "index": index, "lane": lane,
        "canary": canary, "idempotency_key": workload.idempotency_key(run.run_id, index),
    })


def _reconcile_creating(run: Run) -> None:
    """Finish a creation a previous process recorded but never confirmed (API replay)."""
    for key, row in list(run.campaigns.items()):
        if not row.get("creating") or row.get("campaign_id"):
            continue
        index = int(row["index"])
        try:
            campaign_id = _create_campaign(run, index, live=row.get("lane") == "live")
        except Exception as error:  # noqa: BLE001 - the next start tries again
            run.log(f"reconcile #{index} failed ({type(error).__name__}: {error})")
            continue
        run.campaigns[key].update(
            {"campaign_id": campaign_id, "created_at": _now(), "creating": False}
        )
        run.save_state()
        run.append("campaigns.jsonl", {
            "at": _iso(), "event": "created", "index": index, "campaign_id": campaign_id,
            "lane": row.get("lane"), "canary": row.get("canary"), "reconciled": True,
        })
        run.log(f"reconciled #{index} {campaign_id} (recorded before the request)")


def _ensure_created(run: Run, index: int, *, live: bool) -> str | None:
    """Create one campaign exactly once, recording the intent first; None when stopped."""
    _record_creating(run, index, live=live)
    if _stopping(run):
        return None
    campaign_id = _create_campaign(run, index, live=live)
    row = run.campaigns[str(index)]
    row.update({"campaign_id": campaign_id, "created_at": _now(), "creating": False})
    run.save_state()
    run.append("campaigns.jsonl", {
        "at": _iso(), "event": "created", "index": index, "campaign_id": campaign_id,
        "lane": row.get("lane"), "canary": row.get("canary"),
    })
    return campaign_id


# --- bulk loop ---------------------------------------------------------------------------


def bulk_loop(run: Run, conn: Any) -> None:
    created = [row for row in run.campaign_rows() if row.get("lane") in {"bulk", "honesty"}]
    last_create = max((float(row.get("created_at") or 0.0) for row in created), default=0.0)
    next_create = last_create
    next_reap = 0.0
    next_check = float(run.state.get("last_check_at") or 0.0) + CHECK_SECONDS
    halted = False
    while not _stopping(run) and _now() < float(run.manifest["end_at"]):
        if (run.directory / "stop").exists():
            run.log("stop file found; draining")
            break
        now = _now()
        counters = _counters(conn, run.run_id)
        active = _active_campaigns(run)
        due_drills = [d for d in run.manifest.get("drills") or []
                      if not d["done"] and now >= float(d["due_at"])]
        if due_drills:
            for drill in due_drills:
                _run_drill(run, conn, drill)
            next_check = 0.0
        try:
            _record_wait_reasons(run, conn)
        except Exception as error:  # noqa: BLE001
            run.log(f"wait-reason capture failed: {type(error).__name__}: {error}")
        if now >= next_reap:
            next_reap = now + REAP_SECONDS
            try:
                _reap(run, conn)
            except Exception as error:  # noqa: BLE001
                run.log(f"reap failed: {type(error).__name__}: {error}")
            active = _active_campaigns(run)
        steps_per_campaign = _steps_per_campaign(
            conn, run.run_id, float(workload.STEPS_PER_CAMPAIGN_INITIAL)
        )
        pace_deadline = float(run.manifest["pace_deadline"])
        drain = (
            workload.PILOT_DRAIN_SECONDS
            if float(run.manifest["hours"]) < 48
            else workload.DRAIN_SECONDS
        )
        interval = workload.interval_seconds(
            steps_done=counters["steps"],
            steps_per_campaign=steps_per_campaign,
            pace_deadline=pace_deadline,
            drain_seconds=drain,
            now=now,
        )
        may_create = (
            not halted
            and counters["steps"] < workload.HARD_STOP_STEPS
            and len(active) < workload.MAX_ACTIVE_CAMPAIGNS
            and now >= next_create
            and now < pace_deadline - drain
        )
        if may_create:
            index = _next_index(run.campaigns)
            try:
                campaign_id = _ensure_created(run, index, live=False)
            except Exception as error:  # noqa: BLE001 - the API may be restarting; record and retry
                run.log(f"create failed ({type(error).__name__}: {error}); retrying in 60 s")
                next_create = now + 60.0
            else:
                if campaign_id is None:
                    run.log("stop requested before the create was sent")
                    break
                row = run.campaigns[str(index)]
                created.append(row)
                next_create = now + interval
                run.log(
                    f"created #{index} {row['lane']}"
                    f"{'/' + str(row['canary']) if row.get('canary') else ''} {campaign_id}"
                    f" (steps {counters['steps']}, interval {interval:.0f}s,"
                    f" active {len(active) + 1})"
                )
        if now >= next_check:
            next_check = now + CHECK_SECONDS
            failed = run_check_round(run, conn)
            if failed and not halted:
                run.log(
                    f"HALT new campaigns: {len(failed)} check failure(s) - "
                    + ", ".join(item.id for item in failed)
                )
                halted = True
            render_report(run, conn)
        _sleep(POLL_SECONDS)
    _drain(run, conn)


def _record_wait_reasons(run: Run, conn: Any) -> None:
    """Capture every QUEUED job with a wait reason and compare it with the API at that moment.

    The reason is cleared when the job is claimed, so a 5-minute check round can miss it. The
    scheduler writes `wait_reason` for a job whose predecessor is still running or failed; the
    drivers' drills (a SIGKILL while a job is in flight) are the deliberate case that produces one.
    """
    found = conn.execute(
        "WITH soak AS (SELECT campaign_id FROM aegis.campaign"
        "              WHERE labels->>'soak_run' = %s)"
        " SELECT j.job_id::text AS job_id, j.wait_reason"
        "   FROM aegis.scan_job j JOIN soak c USING (campaign_id)"
        "  WHERE j.status = 'QUEUED' AND j.wait_reason IS NOT NULL",
        [run.run_id],
    ).fetchall()
    recorded = run.state.setdefault("wait_reasons", {"captured": 0, "api_matches": 0, "items": []})
    seen = {item["job_id"] for item in recorded.get("items", [])}
    for row in found:
        job_id = str(row["job_id"])
        if job_id in seen:
            continue
        reason = dict(row["wait_reason"] or {})
        match = False
        detail = ""
        try:
            body = support.api("GET", f"/api/v2/jobs/{job_id}", token=support.operator_token())
            api_reason = body.get("wait_reason") if isinstance(body, dict) else None
            match = isinstance(api_reason, dict) and str(api_reason.get("code")) == str(
                reason.get("code")
            )
            if not match:
                detail = f"api={json.dumps(api_reason, default=str)[:120]}"
        except Exception as error:  # noqa: BLE001 - recorded, not fatal
            detail = f"{type(error).__name__}: {error}"[:200]
        recorded["captured"] = int(recorded.get("captured", 0)) + 1
        recorded["api_matches"] = int(recorded.get("api_matches", 0)) + (1 if match else 0)
        recorded.setdefault("items", []).append(
            {"at": _iso(), "job_id": job_id, "code": reason.get("code"),
             "api_matches": match, "detail": detail}
        )
        run.save_state()
        run.append("wait-reasons.jsonl", recorded["items"][-1])
        if not match:
            run.log(f"WAIT REASON MISMATCH {job_id}: {reason.get('code')} {detail}")


def _next_index(all_campaigns: Mapping[str, Any]) -> int:
    """The next bulk/honesty index: only positive indexes; the live window uses negatives."""
    used = [int(row.get("index") or 0) for row in all_campaigns.values()
            if int(row.get("index") or 0) > 0]
    return max(used, default=0) + 1


def _active_campaigns(run: Run) -> list[dict[str, Any]]:
    return [
        row for row in run.campaign_rows()
        if row.get("lane") in {"bulk", "honesty"} and not row.get("terminal_at")
    ]


def _reap(run: Run, conn: Any) -> None:
    for row in _active_campaigns(run):
        index = str(row["index"])
        campaign_id = str(row["campaign_id"])
        status = _campaign_status(campaign_id)
        state = str(status.get("status"))
        age = _now() - float(row.get("created_at") or _now())
        if state in support.TERMINAL_CAMPAIGN:
            run.campaigns[index]["status"] = state
            run.campaigns[index]["terminal_at"] = _now()
            run.campaigns[index]["status_reason"] = status.get("status_reason")
            run.save_state()
            run.append("campaigns.jsonl", {
                "at": _iso(), "event": "terminal", "index": int(index),
                "campaign_id": campaign_id, "status": state,
                "reason": status.get("status_reason"),
            })
            run.log(f"terminal #{index} {state} {status.get('status_reason') or ''}")
        elif age > workload.CAMPAIGN_TIMEOUT_SECONDS:
            try:
                _cancel_campaign(
                    campaign_id,
                    f"soak: campaign exceeded its {workload.CAMPAIGN_TIMEOUT_SECONDS:.0f}s timeout",
                )
                run.log(f"cancelled #{index} after {age:.0f}s (campaign timeout)")
                run.append("campaigns.jsonl", {
                    "at": _iso(), "event": "timeout-cancel", "index": int(index),
                    "campaign_id": campaign_id, "age_s": round(age, 1),
                })
            except Exception as error:  # noqa: BLE001
                run.log(f"cancel failed for #{index}: {type(error).__name__}: {error}")


def _drain(run: Run, conn: Any) -> None:
    if _stopping(run):
        # A stop request abandons the drain on purpose: the campaigns keep running in the stack and
        # nothing is cancelled behind the operator's back. The state file already names them.
        active = _active_campaigns(run)
        run.log(f"stop requested: leaving {len(active)} campaign(s) running, not draining")
        return
    deadline = _now() + DRAIN_GRACE_SECONDS
    while _active_campaigns(run) and _now() < deadline and not _stopping(run):
        try:
            _reap(run, conn)
        except Exception as error:  # noqa: BLE001
            run.log(f"drain reap failed: {type(error).__name__}: {error}")
        _sleep(10.0)
    for row in _active_campaigns(run):
        try:
            _cancel_campaign(
                str(row["campaign_id"]), "soak: still open when the run window closed"
            )
            run.append("campaigns.jsonl", {
                "at": _iso(), "event": "drain-cancel", "index": int(row["index"]),
                "campaign_id": row["campaign_id"],
            })
            run.log(f"cancelled #{row['index']} at the end of the window")
        except Exception as error:  # noqa: BLE001
            run.log(f"end-of-run cancel failed: {type(error).__name__}: {error}")


# --- drills ------------------------------------------------------------------------------


def _wait_for_work_in_flight(conn: Any, run_id: str, timeout: float = 300.0) -> int:
    """Wait until at least one job of this run is in the runner's hands; return how many."""
    deadline = _now() + timeout
    while _now() < deadline and not _stopping():
        count = _run_sql(
            conn,
            "WITH soak AS (SELECT campaign_id FROM aegis.campaign"
            "              WHERE labels->>'soak_run' = %s)"
            " SELECT count(*) AS n FROM aegis.scan_job j JOIN soak c USING (campaign_id)"
            "  WHERE j.status IN ('DISPATCHED','RUNNING','COLLECTING')",
            (run_id,),
        )
        if int(count.get("n") or 0) > 0:
            return int(count["n"])
        _sleep(2.0)
    return 0


def _run_drill(run: Run, conn: Any, drill: dict[str, Any]) -> None:
    component = str(drill["component"])
    pid_file = support.STATE_DIR / f"{component}.pid"
    row: dict[str, Any] = {
        "at": _iso(), "component": component, "kind": "SIGKILL + watchdog restart",
        "pid": None, "recovered_after_s": None, "ok": False, "detail": "",
    }
    in_flight = _wait_for_work_in_flight(conn, run.run_id)
    row["in_flight_jobs"] = in_flight
    if not in_flight:
        run.log("drill: no job in flight after 300 s; the drill still runs (idle kill)")
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        os.kill(pid, signal.SIGKILL)
        row["pid"] = pid
        run.log(f"drill: SIGKILL {component} pid {pid} ({in_flight} job(s) in flight)")
    except Exception as error:  # noqa: BLE001
        row["detail"] = f"kill failed: {type(error).__name__}: {error}"
    started = _now()
    recovered = None
    while _now() - started < 360.0 and not _stopping(run):
        states = {item.name: item for item in support.components()}
        if states.get(component) is not None and states[component].alive:
            recovered = _now() - started
            break
        _sleep(5.0)
    row["recovered_after_s"] = round(recovered, 1) if recovered is not None else None
    row["ok"] = recovered is not None and recovered < 300.0
    if not row["ok"] and not row["detail"]:
        row["detail"] = "component did not come back within 300 s"
    drill["done"] = True
    drill["recovered_after_s"] = row["recovered_after_s"]
    run.save_manifest()
    run.append("drills.jsonl", row)
    counters = _counters(conn, run.run_id)
    run.append("drills.jsonl", {"at": _iso(), "component": component, "event": "after",
                                "steps": counters["steps"], "jobs": counters["jobs"]})
    run.log(f"drill: {component} recovered after {row['recovered_after_s']}s ok={row['ok']}")


# --- checks and report -------------------------------------------------------------------


def run_check_round(run: Run, conn: Any) -> list[checks_module.Check]:
    """One read-only round; a failure is a violation only when it repeats (restart windows)."""
    context = checks_module.Context(
        run_id=run.run_id,
        live=run.manifest.get("phase") == "live",
        recorded={"wait_reasons": dict(run.state.get("wait_reasons") or {})},
    )
    collected = checks_module.run_checks(conn, context)
    counters = _counters(conn, run.run_id)
    run.state["last_check_at"] = _now()
    streaks: dict[str, int] = run.state.setdefault("fail_streaks", {})
    violations: list[dict[str, Any]] = run.state.setdefault("violations", [])
    failed: list[checks_module.Check] = []
    for item in collected:
        if item.ok or item.id == "C0":
            streaks.pop(item.id, None)
            continue
        failed.append(item)
        streaks[item.id] = int(streaks.get(item.id, 0)) + 1
        run.log(f"CHECK FAIL {item.id} (streak {streaks[item.id]}): {item.title}"
                f" {json.dumps(item.value, default=str)} {item.detail}")
        if streaks[item.id] == 2:
            violations.append({"at": _iso(), "id": item.id, "title": item.title,
                               "detail": item.detail, "value": item.value})
            run.log(f"VIOLATION {item.id}: failed two consecutive rounds")
    run.save_state()
    run.append("checks.jsonl", {"at": _iso(), "counters": counters,
                                "checks": [item.as_dict() for item in collected],
                                "streaks": dict(streaks)})
    return failed


def _verdict(run: Run, conn: Any) -> dict[str, Any]:
    counters = _counters(conn, run.run_id)
    last = _last_check_round(run)
    failed = [item for item in last.get("checks", []) if not item.get("ok") and item["id"] != "C0"]
    violations = list(run.state.get("violations") or [])
    elapsed = _now() - float(run.manifest["started_at"])
    hours = float(run.manifest["hours"])
    steps_ok = counters["steps"] >= int(run.manifest["gate_steps"])
    window_ok = elapsed >= hours * 3600.0 - 300.0
    canaries = {item["id"]: item for item in last.get("checks", []) if item["id"] == "C12"}
    canary_value = (canaries.get("C12") or {}).get("value") or {}
    verdict = {
        "run_id": run.run_id,
        "mode": run.manifest.get("mode"),
        "verdict": "fail",
        "elapsed_hours": round(elapsed / 3600.0, 2),
        "window_complete": window_ok,
        "steps": counters["steps"],
        "gate_steps": int(run.manifest["gate_steps"]),
        "steps_gate_met": steps_ok,
        "campaigns": counters["campaigns"],
        "jobs": counters["jobs"],
        "cost_usd": counters["cost_usd"],
        "model_calls": counters["model_calls"],
        "check_failures": sorted({str(item["id"]) for item in violations}),
        "final_round_failures": sorted({item["id"] for item in failed}),
        "canaries": canary_value,
        "drills": run.manifest.get("drills") or [],
        "commit": run.manifest.get("commit"),
        "workload_sha256": run.manifest.get("workload_sha256"),
    }
    verdict["violations"] = violations
    # A check that failed once is not a violation (the streak rule needs two consecutive rounds):
    # the verdict reads the persisted list, and `final_round_failures` keeps the last round visible.
    if run.manifest.get("mode") == "pilot":
        verdict["verdict"] = "pass" if not violations else "fail"
        verdict["note"] = "pilot: the step gate is reported, not required"
    else:
        verdict["verdict"] = (
            "pass" if (not violations and steps_ok and window_ok) else "fail"
        )
    return verdict


def _last_check_round(run: Run) -> dict[str, Any]:
    path = run.directory / "checks.jsonl"
    if not path.is_file():
        return {}
    for line in reversed(path.read_text(encoding="utf-8").splitlines()):
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            return row
    return {}


def render_report(run: Run, conn: Any) -> str:
    counters = _counters(conn, run.run_id)
    last = _last_check_round(run)
    lines = [
        f"G2.4 soak {run.run_id} ({run.manifest.get('mode')}) phase={run.manifest.get('phase')}",
        f"started {run.manifest.get('started_at_iso')} ends {_iso(float(run.manifest['end_at']))}"
        f"  commit {str(run.manifest.get('commit'))[:12]}",
        "",
        f"steps {counters['steps']} / gate {run.manifest['gate_steps']} (target"
        f" {run.manifest['target_steps']})   campaigns {counters['campaigns']}"
        f" (open {counters['campaigns_open']})   jobs {counters['jobs']}"
        f" (failed {counters['jobs_failed']})",
        f"model calls {counters['model_calls']}  spend ${counters['cost_usd']}"
        f"  planning sessions {counters['planning_sessions']}"
        f"  assessment sessions {counters['assessment_sessions']}",
        "",
    ]
    for item in last.get("checks", []):
        mark = "ok  " if item.get("ok") else "FAIL"
        lines.append(f"{mark} {item['id']} {item['title']}")
        lines.append(f"     {json.dumps(item.get('value'), default=str)}")
        if item.get("detail"):
            lines.append(f"     {item['detail']}")
    active = _active_campaigns(run)
    lines.append("")
    lines.append("active: " + (", ".join(f"#{row['index']} {row['campaign_id']}"
                                          for row in active) or "none"))
    text = "\n".join(lines) + "\n"
    (run.directory / "report.txt").write_text(text, encoding="utf-8")
    return text


# --- commands ----------------------------------------------------------------------------


def _stopped_summary(run: Run, conn: Any) -> dict[str, Any]:
    """The small, fast summary a stop request writes: counters and the open campaigns, no checks."""
    try:
        counters = _counters(conn, run.run_id)
    except Exception as error:  # noqa: BLE001 - the DB may already be going away
        counters = {"error": f"{type(error).__name__}: {error}"}
    active = [
        {"index": row["index"], "campaign_id": row.get("campaign_id")}
        for row in _active_campaigns(run)
    ]
    summary = {
        "run_id": run.run_id,
        "verdict": "stopped",
        "stopped_at": _iso(),
        "signal": STOP.signal_name or "file",
        "counters": counters,
        "active_campaigns": active,
        "note": "the driver stopped on a signal; running campaigns were left to finish",
    }
    (run.directory / "summary.json").write_text(
        json.dumps(summary, indent=1, sort_keys=True, default=str) + "\n", encoding="utf-8"
    )
    run.manifest["stopped_at"] = summary["stopped_at"]
    run.manifest["stop_signal"] = summary["signal"]
    run.save_manifest()
    return summary


def cmd_run(args: argparse.Namespace) -> int:
    # First, before any file is written: a stop request must never be able to kill the process with
    # the default handler (systemd then sees a failed unit and its restart policy hides the stop).
    install_stop_handlers()
    directory = STATE_ROOT / args.run_id
    run = load_run(args.run_id) if (directory / "manifest.json").is_file() else None
    window_ended = run is not None and _now() >= float(run.manifest["end_at"])
    if window_ended and (directory / "summary.json").is_file():
        return 0

    support.load_demo_env()
    if run is None:
        run = load_run(
            args.run_id,
            create=True,
            mode=args.mode,
            hours=args.hours,
            live=0 if args.no_live else args.live,
        )
        window_ended = _now() >= float(run.manifest["end_at"])

    run.log(
        f"run {run.run_id} mode={run.manifest['mode']} hours={run.manifest['hours']}"
        f" commit={str(run.manifest.get('commit'))[:12]}"
        f" workload={run.manifest['workload_sha256'][:12]} phase={run.manifest['phase']}"
    )
    conn = _connect()
    try:
        if _stopping(run):
            summary = _stopped_summary(run, conn)
            run.log(f"stopped on {summary['signal']} before the first step")
            return 0
        if not window_ended:
            _reconcile_creating(run)
            if run.manifest.get("phase") == "live":
                _live_phase(run, conn)
            bulk_loop(run, conn)
        if _stopping(run):
            summary = _stopped_summary(run, conn)
            run.log(
                f"stopped on {summary['signal']}: {summary['counters'].get('steps')} steps,"
                f" {summary['counters'].get('campaigns')} campaigns;"
                f" {len(summary['active_campaigns'])} left running"
            )
            return 0
        if not window_ended:
            run_check_round(run, conn)
        render_report(run, conn)
        verdict = _verdict(run, conn)
        _write_json(run.directory / "summary.json", verdict)
        run.log(f"finished: verdict {verdict['verdict']}; steps {verdict['steps']};"
                f" failures {verdict['check_failures']}")
        return 0
    except Exception:
        # A crash must still leave an accurate state on disk (the state is written after every
        # transition); re-raise so the unit's Restart=on-failure starts a fresh process.
        run.save_state()
        raise
    finally:
        conn.close()


def cmd_status(args: argparse.Namespace) -> int:
    support.load_demo_env()
    run = load_run(args.run_id)
    conn = _connect()
    try:
        text = render_report(run, conn)
        verdict = _verdict(run, conn)
    finally:
        conn.close()
    print(text)
    print(
        json.dumps(
            {
                "run_id": run.run_id,
                "phase": run.manifest.get("phase"),
                "verdict_so_far": verdict["verdict"],
                "steps": verdict["steps"],
                "campaigns": verdict["campaigns"],
                "jobs": verdict["jobs"],
                "cost_usd": verdict["cost_usd"],
                "check_failures": verdict["check_failures"],
                "canaries": verdict["canaries"],
            },
            indent=1,
        )
    )
    return 0


def cmd_finalize(args: argparse.Namespace) -> int:
    support.load_demo_env()
    run = load_run(args.run_id)
    conn = _connect()
    try:
        failed = run_check_round(run, conn)
        render_report(run, conn)
        verdict = _verdict(run, conn)
        if args.verdict_fail:
            verdict["verdict"] = "fail"
            verdict["forced_fail"] = True
        verdict["check_failures"] = sorted(set(verdict["check_failures"])
                                           | {item.id for item in failed})
        _write_json(run.directory / "summary.json", verdict)
    finally:
        conn.close()
    print(json.dumps(verdict, indent=1))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run_parser = sub.add_parser("run", help="create campaigns and check them until the window ends")
    run_parser.add_argument("--run-id", required=True)
    run_parser.add_argument("--mode", choices=("pilot", "full"), default="pilot")
    run_parser.add_argument("--hours", type=float, default=24.0)
    run_parser.add_argument("--live", type=int, default=workload.LIVE_CAMPAIGNS)
    run_parser.add_argument("--no-live", action="store_true")
    run_parser.set_defaults(function=cmd_run)
    status_parser = sub.add_parser("status", help="print the current report and counters")
    status_parser.add_argument("--run-id", required=True)
    status_parser.set_defaults(function=cmd_status)
    finalize_parser = sub.add_parser("finalize", help="run the last checks and write summary.json")
    finalize_parser.add_argument("--run-id", required=True)
    finalize_parser.add_argument("--verdict-fail", action="store_true")
    finalize_parser.set_defaults(function=cmd_finalize)
    args = parser.parse_args(argv)
    try:
        return int(args.function(args))
    except KeyboardInterrupt:
        return 130
    except Exception:  # noqa: BLE001 - an unhandled error must be visible in the journal
        traceback.print_exc()
        return 2


if __name__ == "__main__":
    sys.exit(main())
