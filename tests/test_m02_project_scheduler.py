"""M02 DB-backed project scheduler tests (item 297 PR C)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg.rows import dict_row

from aegis.m01_campaign.projects import create_project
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
