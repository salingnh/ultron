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


def tick_project_scheduler(
    dsn: str,
    *,
    now: datetime | None = None,
    binder: TargetBinder | None = None,
) -> SchedulerTickReport:
    """Run one DB-backed scheduler pass: enforce `on_expiry=cancel_active` and fire due runs."""
    now_utc = (now or datetime.now(UTC)).astimezone(UTC)
    started = 0
    skipped = 0
    cancelled = 0

    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        with conn.transaction():
            projects = conn.execute(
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
                    ON pp.project_id = p.project_id AND pp.version = p.current_policy_version
                  LEFT JOIN aegis.project_schedule ps
                    ON ps.project_id = p.project_id AND ps.version = p.current_schedule_version
                 WHERE p.status <> 'CLOSED'
                 ORDER BY p.created_at, p.project_id
                   FOR UPDATE OF p SKIP LOCKED
                """
            ).fetchall()

            for proj in projects:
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
                    continue
                spec = proj["schedule_spec"]
                schedule_version = proj["current_schedule_version"]
                if spec is None or schedule_version is None:
                    continue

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
                    continue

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
                    continue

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
                    continue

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
                    started += 1

    return SchedulerTickReport(
        campaigns_started=started,
        fires_skipped=skipped,
        campaigns_cancelled_on_expiry=cancelled,
    )


async def project_scheduler_loop(dsn: str, *, interval_seconds: float = 30.0) -> None:
    """Periodic background loop run inside the M02 worker."""
    while True:
        try:
            await asyncio.to_thread(tick_project_scheduler, dsn)
        except Exception:  # pragma: no cover - defensive worker loop guard
            LOG.exception("project_scheduler tick failed")
        await asyncio.sleep(interval_seconds)
