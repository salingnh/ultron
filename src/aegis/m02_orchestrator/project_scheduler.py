"""M02 DB-backed project scheduler and on-expiry enforcement (item 297 PR C / L-1, OQ-3)."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import psycopg
from psycopg.rows import dict_row

from aegis.common.target_authorization import TargetBinder
from aegis.m01_campaign.errors import CampaignPolicyDenied, ProjectRuleConflict
from aegis.m01_campaign.ids import new_id
from aegis.m01_campaign.projects import (
    OPEN_CAMPAIGN_STATUSES,
    check_internet_authorization_expiry,
    clear_fire_failure,
    schedule_next_fires,
    start_project_campaign,
)
from aegis.m01_campaign.status import change_status

__all__ = [
    "MODULE_ACTOR",
    "SchedulerTickReport",
    "project_scheduler_loop",
    "tick_project_scheduler",
]

LOG = logging.getLogger(__name__)
MODULE_ACTOR: dict[str, str] = {"kind": "module", "id": "M02"}


@dataclass(frozen=True, slots=True)
class SchedulerTickReport:
    """Counts produced by a single scheduler pass."""

    campaigns_started: int = 0
    fires_skipped: int = 0
    campaigns_cancelled_on_expiry: int = 0
    projects_failed: int = 0


def _trace_id() -> str:
    return new_id().replace("-", "")[:32]


def _record_fire(
    conn: psycopg.Connection[Any],
    *,
    project_id: str,
    scheduled_for: datetime,
    schedule_version: int,
    outcome: str,
    reason: str | None = None,
    campaign_id: str | None = None,
    blocking_campaign_id: str | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO aegis.project_fire
          (project_id, scheduled_for, schedule_version, outcome, reason,
           campaign_id, blocking_campaign_id)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (project_id, scheduled_for) DO NOTHING
        """,
        (
            project_id,
            scheduled_for,
            schedule_version,
            outcome,
            reason,
            campaign_id,
            blocking_campaign_id,
        ),
    )


def _failure_message(error: Exception) -> str:
    """What the user is told. Built from the error type only: exception text can carry secrets."""
    if isinstance(error, psycopg.Error):
        code = f" (SQLSTATE {error.sqlstate})" if error.sqlstate else ""
        return f"Lỗi cơ sở dữ liệu khi xử lý lịch chạy{code}."
    if isinstance(error, OSError):
        return "Không kết nối được một dịch vụ mà hệ thống cần khi xử lý lịch chạy."
    return "Lỗi nội bộ khi xử lý lịch chạy."


def _record_failure(
    conn: psycopg.Connection[Any], *, project_id: str, error: Exception, failed_at: datetime
) -> None:
    """Count one failed pass, unless the user has since closed the project or its schedule."""
    # FOR SHARE: wait for a concurrent close or schedule change, then judge the committed row.
    conn.execute(
        """
        INSERT INTO aegis.project_fire_failure AS f
          (project_id, failed_at, error_class, message, consecutive_failures)
        SELECT p.project_id, %s, %s, %s, 1
          FROM aegis.project p
          JOIN aegis.project_schedule ps
            ON ps.project_id = p.project_id AND ps.version = p.current_schedule_version
         WHERE p.project_id = %s AND p.status <> 'CLOSED' AND ps.spec IS NOT NULL
           FOR SHARE OF p
        ON CONFLICT (project_id) DO UPDATE
           SET failed_at = EXCLUDED.failed_at,
               error_class = EXCLUDED.error_class,
               message = EXCLUDED.message,
               consecutive_failures = f.consecutive_failures + 1
        """,
        (failed_at, type(error).__name__[:100], _failure_message(error), project_id),
    )


def _open_campaign_id(conn: psycopg.Connection[Any], project_id: str) -> str | None:
    row = conn.execute(
        """
        SELECT campaign_id
          FROM aegis.campaign
         WHERE project_id = %s
           AND status = ANY(%s)
         ORDER BY created_at DESC, campaign_id DESC
         LIMIT 1
        """,
        (project_id, list(OPEN_CAMPAIGN_STATUSES)),
    ).fetchone()
    return None if row is None else str(row["campaign_id"])


def _is_authorization_expired(policy: dict[str, Any], *, now: datetime) -> bool:
    try:
        check_internet_authorization_expiry(policy, now=now)
    except CampaignPolicyDenied as error:
        return error.rule == "authorization_expired"
    return False


def _tick_project(
    conn: psycopg.Connection[Any],
    proj: dict[str, Any],
    *,
    now_utc: datetime,
    binder: TargetBinder | None,
) -> SchedulerTickReport:
    """Enforce expiry and fire due runs for one locked project, in the caller's transaction."""
    started = 0
    skipped = 0
    cancelled = 0
    pid = str(proj["project_id"])
    policy = proj["policy"]
    expired = _is_authorization_expired(policy, now=now_utc)

    # OQ-3: cancel_active uses the existing M01/M02 cancel path on expiry.
    if expired and proj["on_expiry"] == "cancel_active":
        open_cid = _open_campaign_id(conn, pid)
        if open_cid is not None:
            change_status(
                conn,
                campaign_id=open_cid,
                action="cancel",
                reason="authorization_expired",
                actor=MODULE_ACTOR,
                trace_id=_trace_id(),
            )
            cancelled += 1

    if proj["status"] != "ACTIVE":
        return SchedulerTickReport(started, skipped, cancelled)
    spec = proj["schedule_spec"]
    schedule_version = proj["current_schedule_version"]
    if spec is None or schedule_version is None:
        return SchedulerTickReport(started, skipped, cancelled)

    last_row = conn.execute(
        """
        SELECT max(scheduled_for) AS last_fire
          FROM aegis.project_fire
         WHERE project_id = %s AND schedule_version = %s
        """,
        (pid, int(schedule_version)),
    ).fetchone()
    after_dt = (
        last_row["last_fire"]
        if last_row is not None and last_row["last_fire"] is not None
        else proj["schedule_created_at"]
    )
    candidates = schedule_next_fires(spec, count=64, after=after_dt)
    due = [dt for dt in candidates if dt <= now_utc]
    if not due:
        return SchedulerTickReport(started, skipped, cancelled)

    for missed_at in due[:-1]:
        _record_fire(
            conn,
            project_id=pid,
            scheduled_for=missed_at,
            schedule_version=int(schedule_version),
            outcome="skipped",
            reason="missed",
        )
        skipped += 1

    latest_due = due[-1]
    open_cid = _open_campaign_id(conn, pid)
    if open_cid is not None:
        _record_fire(
            conn,
            project_id=pid,
            scheduled_for=latest_due,
            schedule_version=int(schedule_version),
            outcome="skipped",
            reason="overlap",
            blocking_campaign_id=open_cid,
        )
        skipped += 1
        return SchedulerTickReport(started, skipped, cancelled)

    if expired:
        _record_fire(
            conn,
            project_id=pid,
            scheduled_for=latest_due,
            schedule_version=int(schedule_version),
            outcome="skipped",
            reason="authorization_expired",
        )
        skipped += 1
        return SchedulerTickReport(started, skipped, cancelled)

    try:
        campaign = start_project_campaign(
            conn,
            project_id=pid,
            actor=MODULE_ACTOR,
            trace_id=_trace_id(),
            trigger="schedule",
            scheduled_for=latest_due,
            binder=binder,
        )
    except CampaignPolicyDenied as error:
        reason = (
            "authorization_expired"
            if error.rule == "authorization_expired"
            else "authorization_denied"
        )
        _record_fire(
            conn,
            project_id=pid,
            scheduled_for=latest_due,
            schedule_version=int(schedule_version),
            outcome="skipped",
            reason=reason,
        )
        skipped += 1
    except ProjectRuleConflict:
        open_cid = _open_campaign_id(conn, pid)
        _record_fire(
            conn,
            project_id=pid,
            scheduled_for=latest_due,
            schedule_version=int(schedule_version),
            outcome="skipped",
            reason="overlap",
            blocking_campaign_id=open_cid,
        )
        skipped += 1
    else:
        _record_fire(
            conn,
            project_id=pid,
            scheduled_for=latest_due,
            schedule_version=int(schedule_version),
            outcome="created",
            campaign_id=str(campaign["campaign_id"]),
        )
        clear_fire_failure(conn, pid)
        started += 1
    return SchedulerTickReport(started, skipped, cancelled)


def tick_project_scheduler(
    dsn: str,
    *,
    now: datetime | None = None,
    binder: TargetBinder | None = None,
) -> SchedulerTickReport:
    """Run one DB-backed scheduler pass: enforce `on_expiry=cancel_active` and fire due runs.

    Each project has its own transaction. A project that fails is rolled back, logged and counted
    in `projects_failed`; its fire slot stays due for the next pass. The failure is stored for the
    project read model until the schedule next starts a run, is disabled, or the project closes.
    """
    now_utc = (now or datetime.now(UTC)).astimezone(UTC)
    started = 0
    skipped = 0
    cancelled = 0
    failed = 0

    with psycopg.connect(dsn, row_factory=dict_row, autocommit=True) as conn:
        project_ids = [
            str(row["project_id"])
            for row in conn.execute(
                """
                SELECT project_id
                  FROM aegis.project
                 WHERE status <> 'CLOSED'
                 ORDER BY created_at, project_id
                """
            ).fetchall()
        ]
        for pid in project_ids:
            try:
                with conn.transaction():
                    proj = conn.execute(
                        """
                        SELECT p.project_id,
                               p.status,
                               p.on_expiry,
                               p.current_schedule_version,
                               pp.policy,
                               ps.spec AS schedule_spec,
                               ps.created_at AS schedule_created_at
                          FROM aegis.project p
                          JOIN aegis.project_policy pp
                            ON pp.project_id = p.project_id
                           AND pp.version = p.current_policy_version
                          LEFT JOIN aegis.project_schedule ps
                            ON ps.project_id = p.project_id
                           AND ps.version = p.current_schedule_version
                         WHERE p.project_id = %s AND p.status <> 'CLOSED'
                           FOR UPDATE OF p SKIP LOCKED
                        """,
                        (pid,),
                    ).fetchone()
                    if proj is None:
                        continue
                    report = _tick_project(conn, proj, now_utc=now_utc, binder=binder)
            except Exception as error:
                LOG.exception("project_scheduler failed for project %s", pid)
                failed += 1
                try:
                    _record_failure(conn, project_id=pid, error=error, failed_at=now_utc)
                except psycopg.Error:
                    LOG.exception("project_scheduler could not record the failure of %s", pid)
            else:
                started += report.campaigns_started
                skipped += report.fires_skipped
                cancelled += report.campaigns_cancelled_on_expiry

    return SchedulerTickReport(
        campaigns_started=started,
        fires_skipped=skipped,
        campaigns_cancelled_on_expiry=cancelled,
        projects_failed=failed,
    )


async def project_scheduler_loop(dsn: str, *, interval_seconds: float = 30.0) -> None:
    """Periodic background loop run inside the M02 worker."""
    while True:
        try:
            await asyncio.to_thread(tick_project_scheduler, dsn)
        except Exception:  # pragma: no cover - defensive worker loop guard
            LOG.exception("project_scheduler tick failed")
        await asyncio.sleep(interval_seconds)
