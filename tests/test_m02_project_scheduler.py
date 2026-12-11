"""M02 DB-backed project scheduler tests (item 297 PR C)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from psycopg.rows import dict_row

from aegis import validation
from aegis.m01_campaign.projects import (
    close_project,
    create_project,
    get_project,
    list_projects,
    start_project_campaign,
    update_project_schedule,
)
from aegis.m02_orchestrator import project_scheduler
from aegis.m02_orchestrator.project_scheduler import tick_project_scheduler
from tests import campaign_support as support

requires_postgres = pytest.mark.skipif(
    not os.environ.get(support.DSN_ENV),
    reason=f"set {support.DSN_ENV} to run project scheduler tests",
)
ACTOR = {"kind": "operator", "id": "op-sched-1"}


@pytest.fixture()
def dsn() -> Iterator[str]:
    if not os.environ.get(support.DSN_ENV):
        pytest.skip(f"set {support.DSN_ENV} to run project scheduler tests")
    with support.database() as value:
        yield value


@requires_postgres
def test_scheduler_fires_overlap_missed_and_idempotent(dsn: str) -> None:
    with psycopg.connect(dsn, row_factory=dict_row) as conn, conn.transaction():
        proj = create_project(
            conn,
            body={
                **support.campaign_body(name="Scheduled Alpha"),
                "schedule": {"kind": "interval", "every_minutes": 15},
                "start_now": False,
            },
            actor=ACTOR,
            trace_id="a" * 32,
        )
        pid = str(proj["project_id"])
        row = conn.execute(
            "SELECT created_at FROM aegis.project_schedule WHERE project_id = %s AND version = 1",
            (pid,),
        ).fetchone()
        assert row is not None
        created_at = row["created_at"]

    # 50 minutes later: 3 interval ticks are due (15, 30, 45); 2 missed, 3rd starts run #1.
    t1 = created_at + timedelta(minutes=50)
    rep1 = tick_project_scheduler(dsn, now=t1)
    assert rep1.campaigns_started == 1
    assert rep1.fires_skipped == 2

    # Running again at the same timestamp is idempotent.
    rep_idem = tick_project_scheduler(dsn, now=t1)
    assert rep_idem.campaigns_started == 0
    assert rep_idem.fires_skipped == 0

    # 20 minutes later, run #1 is still open -> next due fire is skipped as overlap.
    t2 = t1 + timedelta(minutes=20)
    rep2 = tick_project_scheduler(dsn, now=t2)
    assert rep2.campaigns_started == 0
    assert rep2.fires_skipped == 1

    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        fires = conn.execute(
            "SELECT outcome, reason, blocking_campaign_id FROM aegis.project_fire"
            " WHERE project_id = %s ORDER BY scheduled_for",
            (pid,),
        ).fetchall()
    assert [(f["outcome"], f["reason"]) for f in fires] == [
        ("skipped", "missed"),
        ("skipped", "missed"),
        ("created", None),
        ("skipped", "overlap"),
    ]
    assert fires[-1]["blocking_campaign_id"] is not None


@requires_postgres
def test_scheduler_on_expiry_cancel_active_and_skip_new_runs(dsn: str) -> None:
    past_date = (datetime.now(UTC).date() - timedelta(days=2)).isoformat()
    future_date = (datetime.now(UTC).date() + timedelta(days=10)).isoformat()
    with psycopg.connect(dsn, row_factory=dict_row) as conn, conn.transaction():
        # Create with valid future date first, then expire authorization via new policy version.
        body = support.campaign_body(
            name="Expiry Cancel",
            targets={"ips": ["10.10.0.1"]},
            policy={
                "network_profile": "internet",
                "max_parallel_jobs": 2,
                "max_duration_hours": 4,
                "authorization": {
                    "owner": "owner",
                    "reference": "item-297",
                    "date": "2026-01-01",
                    "valid_until": future_date,
                    "authorized_suffixes": ["lab.aegis.test"],
                },
            },
        )
        proj = create_project(
            conn,
            body={
                **body,
                "schedule": {"kind": "interval", "every_minutes": 15},
                "on_expiry": "cancel_active",
                "start_now": True,
            },
            actor=ACTOR,
            trace_id="b" * 32,
        )
        pid = str(proj["project_id"])
        cid = str(proj["open_campaign"]["campaign_id"])
        # Expire policy by inserting version 2 with past valid_until.
        expired_policy = dict(body["policy"])
        expired_policy["authorization"] = {
            **body["policy"]["authorization"],
            "valid_until": past_date,
        }
        from aegis.m01_campaign.projects import update_project_policy

        update_project_policy(
            conn,
            project_id=pid,
            policy=expired_policy,
            apply_to_open_campaign=False,
            actor=ACTOR,
            trace_id="c" * 32,
        )
        row = conn.execute(
            "SELECT created_at FROM aegis.project_schedule WHERE project_id = %s AND version = 1",
            (pid,),
        ).fetchone()
        assert row is not None
        created_at = row["created_at"]

    rep = tick_project_scheduler(dsn, now=created_at + timedelta(minutes=20))
    assert rep.campaigns_cancelled_on_expiry == 1
    assert rep.campaigns_started == 0
    assert rep.fires_skipped == 1

    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        camp = conn.execute(
            "SELECT status, status_reason FROM aegis.campaign WHERE campaign_id = %s",
            (cid,),
        ).fetchone()
        fire = conn.execute(
            "SELECT outcome, reason FROM aegis.project_fire WHERE project_id = %s",
            (pid,),
        ).fetchone()
    assert camp is not None and camp["status"] == "CANCELLED"
    assert camp["status_reason"] == "authorization_expired"
    assert fire is not None and (fire["outcome"], fire["reason"]) == (
        "skipped",
        "authorization_expired",
    )


@requires_postgres
def test_scheduler_failing_project_never_blocks_another(
    dsn: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def create(conn: psycopg.Connection[Any], name: str) -> str:
        proj = create_project(
            conn,
            body={
                **support.campaign_body(name=name),
                "schedule": {"kind": "interval", "every_minutes": 15},
                "start_now": False,
            },
            actor=ACTOR,
            trace_id="d" * 32,
        )
        return str(proj["project_id"])

    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        # Separate transactions: the failing project is older, so every tick reaches it first.
        with conn.transaction():
            broken = create(conn, "Broken")
        with conn.transaction():
            healthy = create(conn, "Healthy")
        row = conn.execute("SELECT max(created_at) AS at FROM aegis.project_schedule").fetchone()
        assert row is not None
        created_at = row["at"]

    real_start = start_project_campaign

    def start(conn: psycopg.Connection[Any], **kwargs: Any) -> dict[str, Any]:
        campaign = real_start(conn, **kwargs)
        if kwargs["project_id"] == broken:
            conn.execute("SELECT 1 / 0")  # a database error after this project's writes
        return campaign

    monkeypatch.setattr(project_scheduler, "start_project_campaign", start)

    def written(project_id: str) -> tuple[list[str], int]:
        with psycopg.connect(dsn, row_factory=dict_row) as conn:
            fires = conn.execute(
                "SELECT outcome, reason FROM aegis.project_fire WHERE project_id = %s"
                " ORDER BY scheduled_for",
                (project_id,),
            ).fetchall()
            runs = conn.execute(
                "SELECT count(*) AS n FROM aegis.campaign WHERE project_id = %s", (project_id,)
            ).fetchone()
        assert runs is not None
        return [f["reason"] or f["outcome"] for f in fires], runs["n"]

    first = tick_project_scheduler(dsn, now=created_at + timedelta(minutes=35))
    assert (first.projects_failed, first.campaigns_started, first.fires_skipped) == (1, 1, 1)
    assert written(healthy) == (["missed", "created"], 1)
    assert written(broken) == ([], 0)  # its whole transaction rolled back
    assert broken in caplog.text

    second = tick_project_scheduler(dsn, now=created_at + timedelta(minutes=50))
    assert (second.projects_failed, second.fires_skipped) == (1, 1)
    assert written(healthy) == (["missed", "created", "overlap"], 1)
    assert written(broken) == ([], 0)

    # The slots stayed due: once the cause is gone the project catches up.
    monkeypatch.setattr(project_scheduler, "start_project_campaign", real_start)
    third = tick_project_scheduler(dsn, now=created_at + timedelta(minutes=50))
    assert (third.projects_failed, third.campaigns_started) == (0, 1)
    assert written(broken) == (["missed", "missed", "created"], 1)


@requires_postgres
def test_scheduler_failure_is_readable_without_exception_text_until_the_next_run(
    dsn: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    with psycopg.connect(dsn, row_factory=dict_row) as conn, conn.transaction():
        pid = str(
            create_project(
                conn,
                body={
                    **support.campaign_body(name="Failing"),
                    "schedule": {"kind": "interval", "every_minutes": 15},
                    "start_now": False,
                },
                actor=ACTOR,
                trace_id="e" * 32,
            )["project_id"]
        )
        row = conn.execute("SELECT max(created_at) AS at FROM aegis.project_schedule").fetchone()
        assert row is not None
        created_at = row["at"]

    def failure() -> dict[str, Any] | None:
        with psycopg.connect(dsn, row_factory=dict_row) as conn:
            project = get_project(conn, pid)
            listed = list_projects(conn)[0]
        assert project is not None
        validation.validate("project/project.v2.schema.json", project)
        assert listed[0]["last_fire_failure"] == project["last_fire_failure"]
        value: dict[str, Any] | None = project["last_fire_failure"]
        return value

    assert failure() is None

    def fail_with(error: Exception | None) -> None:
        def start(conn: psycopg.Connection[Any], **kwargs: Any) -> dict[str, Any]:
            if error is None:
                conn.execute("SELECT 1 / 0")
            assert error is not None
            raise error

        monkeypatch.setattr(project_scheduler, "start_project_campaign", start)

    def tick(minutes: int) -> str:
        at = created_at + timedelta(minutes=minutes)
        assert tick_project_scheduler(dsn, now=at).projects_failed == 1
        return str(at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S"))

    fail_with(None)
    first_at = tick(20)
    first = failure()
    assert first is not None
    assert first["failed_at"].startswith(first_at)
    assert (first["error_class"], first["consecutive_failures"]) == ("DivisionByZero", 1)
    assert first["message"] == "Lỗi cơ sở dữ liệu khi xử lý lịch chạy (SQLSTATE 22012)."

    secret = "postgresql://aegis:hunter2@db.internal/aegis"
    for count, error, message in (
        (2, ConnectionError(secret), "Không kết nối được một dịch vụ mà hệ thống cần"),
        (3, RuntimeError(secret), "Lỗi nội bộ"),
    ):
        fail_with(error)
        at = tick(20 + count)
        latest = failure()
        assert latest is not None
        assert latest["failed_at"].startswith(at)
        assert latest["error_class"] == type(error).__name__
        assert latest["consecutive_failures"] == count
        assert latest["message"].startswith(message)
        assert "hunter2" not in str(latest)

    monkeypatch.setattr(project_scheduler, "start_project_campaign", start_project_campaign)
    assert (
        tick_project_scheduler(dsn, now=created_at + timedelta(minutes=30)).campaigns_started == 1
    )
    assert failure() is None


@requires_postgres
@pytest.mark.parametrize("end", ["disable_schedule", "close_project"])
def test_scheduler_failure_does_not_outlive_its_schedule(
    dsn: str, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    interval = {"kind": "interval", "every_minutes": 15}
    with psycopg.connect(dsn, row_factory=dict_row) as conn, conn.transaction():
        pid = str(
            create_project(
                conn,
                body={
                    **support.campaign_body(name="Ending"),
                    "schedule": interval,
                    "start_now": False,
                },
                actor=ACTOR,
                trace_id="f" * 32,
            )["project_id"]
        )

    def broken(conn: psycopg.Connection[Any], **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("induced")

    monkeypatch.setattr(project_scheduler, "start_project_campaign", broken)
    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        row = conn.execute("SELECT max(created_at) AS at FROM aegis.project_schedule").fetchone()
    assert row is not None
    at = row["at"] + timedelta(minutes=20)
    assert tick_project_scheduler(dsn, now=at).projects_failed == 1

    # A schedule edit keeps the failure until the next fire says otherwise.
    with psycopg.connect(dsn, row_factory=dict_row) as conn, conn.transaction():
        edited = update_project_schedule(
            conn,
            project_id=pid,
            spec={"kind": "interval", "every_minutes": 30},
            actor=ACTOR,
            trace_id="f" * 32,
        )
    assert edited["last_fire_failure"]["consecutive_failures"] == 1

    with psycopg.connect(dsn, row_factory=dict_row) as conn, conn.transaction():
        if end == "disable_schedule":
            ended = update_project_schedule(
                conn, project_id=pid, spec=None, actor=ACTOR, trace_id="f" * 32
            )
        else:
            ended = close_project(conn, project_id=pid, reason=None, actor=ACTOR, trace_id="f" * 32)
    assert ended["last_fire_failure"] is None

    # A pass that failed just before the user ended the schedule records nothing afterwards.
    with psycopg.connect(dsn, row_factory=dict_row, autocommit=True) as conn:
        project_scheduler._record_failure(
            conn, project_id=pid, error=RuntimeError("late"), failed_at=at
        )
        project = get_project(conn, pid)
    assert project is not None
    assert project["last_fire_failure"] is None
