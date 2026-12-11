"""M01 project repository: long-lived projects, versioned targets/policies/schedules, and runs."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, date, datetime, timedelta
from typing import Any, cast
from zoneinfo import ZoneInfo

import psycopg
from psycopg.types.json import Jsonb

from aegis.common.target_authorization import TargetBinder

from .audit import record_audit
from .campaigns import create_campaign, get_campaign, timestamp
from .errors import CampaignPolicyDenied, ProjectNotFound, ProjectRuleConflict
from .ids import new_id
from .internet import check_internet_targets
from .policy import adopt_policy
from .status import change_status
from .targets import seed_targets

__all__ = [
    "close_project",
    "create_project",
    "get_project",
    "list_project_campaigns",
    "list_projects",
    "pause_project",
    "preview_project_schedule",
    "resume_project",
    "schedule_next_fires",
    "start_project_campaign",
    "update_project",
    "update_project_policy",
    "update_project_schedule",
    "update_project_targets",
]

OPEN_CAMPAIGN_STATUSES = ("CREATED", "RUNNING", "WAITING", "PAUSED")


def _canonical_hash(payload: Mapping[str, Any] | None) -> str:
    raw = json.dumps(payload or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def check_internet_authorization_expiry(
    policy: Mapping[str, Any],
    *,
    now: datetime | None = None,
    connection: psycopg.Connection[Any] | None = None,
) -> None:
    """Refuse internet runs once `authorization.valid_until` is in the past (DB current_date)."""
    if str(policy.get("network_profile") or "internet") != "internet":
        return
    auth = policy.get("authorization")
    if not isinstance(auth, Mapping):
        return
    valid_until = auth.get("valid_until")
    if not isinstance(valid_until, str) or not valid_until:
        return
    if connection is not None and now is None:
        db_row = connection.execute("SELECT current_date AS today").fetchone()
        today = db_row["today"] if db_row is not None else datetime.now(UTC).date()
    else:
        today = (now or datetime.now(UTC)).astimezone(UTC).date()
    if date.fromisoformat(valid_until) < today:
        raise CampaignPolicyDenied(
            "authorization_expired",
            f"Ủy quyền quét internet đã hết hạn vào ngày {valid_until}.",
            field="/policy/authorization/valid_until",
        )


def schedule_next_fires(
    spec: Mapping[str, Any] | None,
    *,
    count: int = 5,
    after: datetime | None = None,
) -> list[datetime]:
    """Compute the next `count` UTC fire timestamps strictly after `after`."""
    if not spec or count <= 0:
        return []
    now_utc = (after or datetime.now(UTC)).astimezone(UTC)
    kind = str(spec["kind"])
    if kind == "interval":
        minutes = int(spec["every_minutes"])
        base = now_utc.replace(second=0, microsecond=0) + timedelta(minutes=minutes)
        return [base + timedelta(minutes=minutes * i) for i in range(count)]

    tz = ZoneInfo(str(spec.get("timezone") or "UTC"))
    hh, mm = (int(part) for part in str(spec["at"]).split(":", 1))
    now_local = now_utc.astimezone(tz)
    start_day = now_local.date()

    if kind == "daily":
        results: list[datetime] = []
        day = start_day
        while len(results) < count:
            candidate = datetime(day.year, day.month, day.day, hh, mm, tzinfo=tz).astimezone(UTC)
            if candidate > now_utc:
                results.append(candidate)
            day += timedelta(days=1)
        return results

    if kind == "weekly":
        allowed_days = {int(d) for d in spec["days_of_week"]}
        results = []
        day = start_day
        for _ in range(count * 14 + 14):
            if day.isoweekday() in allowed_days:
                candidate = datetime(day.year, day.month, day.day, hh, mm, tzinfo=tz).astimezone(
                    UTC
                )
                if candidate > now_utc:
                    results.append(candidate)
                    if len(results) >= count:
                        break
            day += timedelta(days=1)
        return results

    return []


def _daily_budget_projection(
    policy: Mapping[str, Any], schedule: Mapping[str, Any] | None
) -> tuple[float | None, int | None]:
    if not schedule:
        return None, None
    kind = str(schedule["kind"])
    if kind == "interval":
        runs_per_day = 1440.0 / float(schedule["every_minutes"])
    elif kind == "daily":
        runs_per_day = 1.0
    elif kind == "weekly":
        runs_per_day = float(len(schedule["days_of_week"])) / 7.0
    else:
        runs_per_day = 0.0
    budget = policy.get("budget") or {}
    max_cost = (
        round(float(budget["max_llm_cost_usd"]) * runs_per_day, 4)
        if budget.get("max_llm_cost_usd") is not None
        else None
    )
    max_tokens = (
        int(round(int(budget["max_llm_tokens"]) * runs_per_day))
        if budget.get("max_llm_tokens") is not None
        else None
    )
    return max_cost, max_tokens


def _campaign_summary_to_wire(row: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item: dict[str, Any] = {
        "campaign_id": str(row["campaign_id"]),
        "run_no": int(row["run_no"]),
        "name": row["name"],
        "status": row["status"],
        "trigger": row["trigger"],
        "project_target_version": int(row["project_target_version"]),
        "created_at": timestamp(row["created_at"]),
    }
    if row["status_reason"] is not None:
        item["status_reason"] = row["status_reason"]
    if row["scheduled_for"] is not None:
        item["scheduled_for"] = timestamp(row["scheduled_for"])
    if row["started_at"] is not None:
        item["started_at"] = timestamp(row["started_at"])
    if row["ended_at"] is not None:
        item["ended_at"] = timestamp(row["ended_at"])
    return item


def _project_row_to_wire(
    row: Mapping[str, Any],
    *,
    open_campaign: Mapping[str, Any] | None,
    latest_campaign: Mapping[str, Any] | None,
) -> dict[str, Any]:
    schedule = row["schedule_spec"]
    policy = row["policy"]
    max_cost_day, max_tokens_day = _daily_budget_projection(policy, schedule)
    next_fires = (
        schedule_next_fires(schedule, count=1) if row["status"] == "ACTIVE" and schedule else []
    )
    doc: dict[str, Any] = {
        "project_id": str(row["project_id"]),
        "name": row["name"],
        "objective": row["objective"],
        "status": row["status"],
        "target_version": int(row["current_target_version"]),
        "targets": row["targets"],
        "policy_version": int(row["current_policy_version"]),
        "policy": policy,
        "schedule_version": (
            int(row["current_schedule_version"])
            if row["current_schedule_version"] is not None
            else None
        ),
        "schedule": schedule,
        "on_expiry": row["on_expiry"],
        "severity_min_report": row["severity_min_report"],
        "ai_confirm_min_confidence": row["ai_confirm_min_confidence"],
        "next_fire_at": timestamp(next_fires[0]) if next_fires else None,
        "open_campaign": _campaign_summary_to_wire(open_campaign),
        "latest_campaign": _campaign_summary_to_wire(latest_campaign),
        "campaigns_total": int(row["campaigns_total"] or 0),
        "spend_to_date": {
            "llm_cost_usd": round(float(row["cost_used"] or 0.0), 6),
            "llm_tokens": int(row["tokens_used"] or 0),
            "jobs": int(row["jobs_used"] or 0),
        },
        "max_cost_per_day_usd": max_cost_day,
        "max_tokens_per_day": max_tokens_day,
        "chat_max_cost_usd_per_day": float(row["chat_max_cost_usd_per_day"]),
        "labels": dict(row["labels"] or {}),
        "created_at": timestamp(row["created_at"]),
        "closed_at": timestamp(row["closed_at"]) if row["closed_at"] is not None else None,
        "last_fire_failure": (
            {
                "failed_at": timestamp(row["failed_at"]),
                "error_class": row["error_class"],
                "message": row["failure_message"],
                "consecutive_failures": int(row["consecutive_failures"]),
            }
            if row["failed_at"] is not None
            else None
        ),
    }
    if row["status_reason"] is not None:
        doc["status_reason"] = row["status_reason"]
    return doc


def _insert_project_targets(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    version: int,
    targets: Mapping[str, Any],
    actor: Mapping[str, Any],
) -> None:
    seeds = seed_targets(targets)
    connection.execute(
        """
        INSERT INTO aegis.project_target_version
          (project_id, version, targets, targets_hash, created_by)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (project_id, version, Jsonb(dict(targets)), _canonical_hash(targets), Jsonb(dict(actor))),
    )
    for seed in seeds:
        connection.execute(
            """
            INSERT INTO aegis.project_target
              (target_id, project_id, version, kind, raw_value, canonical_key)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (new_id(), project_id, version, seed.kind, seed.raw_value, seed.canonical_key),
        )


def _insert_project_policy(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    version: int,
    policy: Mapping[str, Any],
    actor: Mapping[str, Any],
) -> None:
    connection.execute(
        """
        INSERT INTO aegis.project_policy
          (project_id, version, policy, policy_hash, created_by)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (project_id, version, Jsonb(dict(policy)), _canonical_hash(policy), Jsonb(dict(actor))),
    )


def _lock_project(connection: psycopg.Connection[Any], project_id: str) -> Mapping[str, Any]:
    row = connection.execute(
        """
        SELECT p.*,
               ptv.targets,
               pp.policy,
               ps.spec AS schedule_spec
          FROM aegis.project p
          JOIN aegis.project_target_version ptv
            ON ptv.project_id = p.project_id AND ptv.version = p.current_target_version
          JOIN aegis.project_policy pp
            ON pp.project_id = p.project_id AND pp.version = p.current_policy_version
          LEFT JOIN aegis.project_schedule ps
            ON ps.project_id = p.project_id AND ps.version = p.current_schedule_version
         WHERE p.project_id = %s
         FOR UPDATE OF p
        """,
        (project_id,),
    ).fetchone()
    if row is None:
        raise ProjectNotFound(project_id)
    return cast(Mapping[str, Any], row)


def clear_fire_failure(connection: psycopg.Connection[Any], project_id: str) -> None:
    """Drop the stored scheduler failure: a run started, or there is no schedule left to fail."""
    connection.execute(
        "DELETE FROM aegis.project_fire_failure WHERE project_id = %s", (project_id,)
    )


def _open_campaign_for_project(
    connection: psycopg.Connection[Any], project_id: str
) -> Mapping[str, Any] | None:
    return connection.execute(
        """
        WITH numbered AS (
            SELECT c.campaign_id, c.name, c.status, c.status_reason, c.trigger,
                   c.scheduled_for, c.project_target_version, c.created_at,
                   c.started_at, c.ended_at,
                   row_number() OVER (ORDER BY c.created_at, c.campaign_id)::integer AS run_no
              FROM aegis.campaign c
             WHERE c.project_id = %s
        )
        SELECT *
          FROM numbered
         WHERE status = ANY(%s)
         ORDER BY created_at DESC, campaign_id DESC
         LIMIT 1
        """,
        (project_id, list(OPEN_CAMPAIGN_STATUSES)),
    ).fetchone()


def _campaign_summaries(
    connection: psycopg.Connection[Any], project_ids: list[str]
) -> dict[tuple[str, str], Mapping[str, Any]]:
    if not project_ids:
        return {}
    rows = connection.execute(
        """
        WITH numbered AS (
            SELECT c.project_id, c.campaign_id, c.name, c.status, c.status_reason, c.trigger,
                   c.scheduled_for, c.project_target_version, c.created_at,
                   c.started_at, c.ended_at,
                   row_number() OVER (
                       PARTITION BY c.project_id ORDER BY c.created_at, c.campaign_id
                   )::integer AS run_no
              FROM aegis.campaign c
             WHERE c.project_id = ANY(%s)
        )
        SELECT DISTINCT ON (n.project_id, s.kind) n.*, s.kind
          FROM numbered n
          CROSS JOIN (VALUES ('latest'), ('open')) s(kind)
         WHERE s.kind = 'latest' OR n.status = ANY(%s)
         ORDER BY n.project_id, s.kind, n.run_no DESC
        """,
        (project_ids, list(OPEN_CAMPAIGN_STATUSES)),
    ).fetchall()
    return {(str(row["project_id"]), row["kind"]): row for row in rows}


def create_project(
    connection: psycopg.Connection[Any],
    *,
    body: Mapping[str, Any],
    actor: Mapping[str, Any],
    trace_id: str,
    binder: TargetBinder | None = None,
) -> dict[str, Any]:
    """Create a project with v1 targets, policy, optional schedule, and optional initial run."""
    targets = body["targets"]
    policy = body["policy"]
    schedule = body.get("schedule")
    start_now = bool(body.get("start_now", True))

    if start_now:
        check_internet_authorization_expiry(policy, connection=connection)
    check_internet_targets(seeds=seed_targets(targets), policy=policy, binder=binder)

    project_id = new_id()
    schedule_version = 1 if schedule is not None else None
    on_expiry = str(body.get("on_expiry") or "skip_new_runs")
    labels = dict(body.get("labels") or {})

    connection.execute(
        """
        INSERT INTO aegis.project
          (project_id, name, objective, status, current_target_version, current_policy_version,
           current_schedule_version, on_expiry, labels, created_by)
        VALUES (%s, %s, %s, 'ACTIVE', 1, 1, %s, %s, %s, %s)
        """,
        (
            project_id,
            body["name"],
            body["objective"],
            schedule_version,
            on_expiry,
            Jsonb(labels),
            Jsonb(dict(actor)),
        ),
    )
    _insert_project_targets(
        connection, project_id=project_id, version=1, targets=targets, actor=actor
    )
    _insert_project_policy(connection, project_id=project_id, version=1, policy=policy, actor=actor)
    if schedule is not None:
        connection.execute(
            """
            INSERT INTO aegis.project_schedule (project_id, version, spec, created_by)
            VALUES (%s, 1, %s, %s)
            """,
            (project_id, Jsonb(dict(schedule)), Jsonb(dict(actor))),
        )
    connection.execute(
        """
        INSERT INTO aegis.project_status_change
          (project_id, seq, from_status, to_status, reason, actor, trace_id)
        VALUES (%s, 1, NULL, 'ACTIVE', 'created', %s, %s)
        """,
        (project_id, Jsonb(dict(actor)), trace_id),
    )
    record_audit(
        connection,
        actor=actor,
        action="project.create",
        trace_id=trace_id,
        details={"project_id": project_id, "start_now": start_now, "on_expiry": on_expiry},
    )

    if start_now:
        start_project_campaign(
            connection,
            project_id=project_id,
            actor=actor,
            trace_id=trace_id,
            trigger="manual",
            binder=binder,
        )

    result = get_project(connection, project_id)
    assert result is not None
    return result


def get_project(connection: psycopg.Connection[Any], project_id: str) -> dict[str, Any] | None:
    """Return the project.v2 read model for one project, or None if not found."""
    row = connection.execute(
        """
        SELECT p.*,
               ptv.targets,
               pp.policy,
               ps.spec AS schedule_spec,
               pff.failed_at,
               pff.error_class,
               pff.message AS failure_message,
               pff.consecutive_failures,
               (
                 SELECT count(*)::integer FROM aegis.campaign c WHERE c.project_id = p.project_id
               ) AS campaigns_total,
               coalesce((
                 SELECT sum(u.cost_usd)::double precision
                   FROM aegis.model_usage u
                   JOIN aegis.campaign c ON c.campaign_id = u.campaign_id
                  WHERE c.project_id = p.project_id
               ), 0.0) AS cost_used,
               coalesce((
                 SELECT sum(u.input_tokens::bigint + u.output_tokens::bigint)::bigint
                   FROM aegis.model_usage u
                   JOIN aegis.campaign c ON c.campaign_id = u.campaign_id
                  WHERE c.project_id = p.project_id
               ), 0) AS tokens_used,
               coalesce((
                 SELECT count(*) FILTER (WHERE j.status <> 'CANCELLED')::bigint
                   FROM aegis.scan_job j
                   JOIN aegis.campaign c ON c.campaign_id = j.campaign_id
                  WHERE c.project_id = p.project_id
               ), 0) AS jobs_used
          FROM aegis.project p
          JOIN aegis.project_target_version ptv
            ON ptv.project_id = p.project_id AND ptv.version = p.current_target_version
          JOIN aegis.project_policy pp
            ON pp.project_id = p.project_id AND pp.version = p.current_policy_version
          LEFT JOIN aegis.project_schedule ps
            ON ps.project_id = p.project_id AND ps.version = p.current_schedule_version
          LEFT JOIN aegis.project_fire_failure pff ON pff.project_id = p.project_id
         WHERE p.project_id = %s
        """,
        (project_id,),
    ).fetchone()
    if row is None:
        return None
    summaries = _campaign_summaries(connection, [project_id])
    return _project_row_to_wire(
        row,
        open_campaign=summaries.get((project_id, "open")),
        latest_campaign=summaries.get((project_id, "latest")),
    )


def list_projects(
    connection: psycopg.Connection[Any],
    *,
    status: str | None = None,
    limit: int = 50,
    after: tuple[datetime, str] | None = None,
) -> tuple[list[dict[str, Any]], tuple[datetime, str] | None]:
    """Keyset-paginated list of projects, newest first."""
    after_at = after[0] if after else None
    after_id = after[1] if after else None
    rows = connection.execute(
        """
        WITH page AS (
            SELECT p.*
              FROM aegis.project p
             WHERE (%(status)s::text IS NULL OR p.status = %(status)s::text)
               AND (
                 %(after_at)s::timestamptz IS NULL
                 OR (p.created_at, p.project_id) <
                    (%(after_at)s::timestamptz, %(after_id)s::uuid)
               )
             ORDER BY p.created_at DESC, p.project_id DESC
             LIMIT %(limit)s
        ), runs AS (
            SELECT c.project_id, c.campaign_id
              FROM page p JOIN aegis.campaign c USING (project_id)
        ), campaigns AS (
            SELECT project_id, count(*) AS total FROM runs GROUP BY project_id
        ), usage AS (
            SELECT r.project_id, sum(u.cost_usd)::double precision AS cost_used,
                   sum(u.input_tokens::bigint + u.output_tokens::bigint)::bigint AS tokens_used
              FROM runs r JOIN aegis.model_usage u USING (campaign_id)
             GROUP BY r.project_id
        ), jobs AS (
            SELECT r.project_id, count(*) AS jobs_used
              FROM runs r JOIN aegis.scan_job j USING (campaign_id)
             WHERE j.status <> 'CANCELLED'
             GROUP BY r.project_id
        )
        SELECT p.*,
               ptv.targets,
               pp.policy,
               ps.spec AS schedule_spec,
               pff.failed_at,
               pff.error_class,
               pff.message AS failure_message,
               pff.consecutive_failures,
               campaigns.total AS campaigns_total,
               usage.cost_used,
               usage.tokens_used,
               jobs.jobs_used
          FROM page p
          JOIN aegis.project_target_version ptv
            ON ptv.project_id = p.project_id AND ptv.version = p.current_target_version
          JOIN aegis.project_policy pp
            ON pp.project_id = p.project_id AND pp.version = p.current_policy_version
          LEFT JOIN aegis.project_schedule ps
            ON ps.project_id = p.project_id AND ps.version = p.current_schedule_version
          LEFT JOIN aegis.project_fire_failure pff ON pff.project_id = p.project_id
          LEFT JOIN campaigns ON campaigns.project_id = p.project_id
          LEFT JOIN usage ON usage.project_id = p.project_id
          LEFT JOIN jobs ON jobs.project_id = p.project_id
         ORDER BY p.created_at DESC, p.project_id DESC
        """,
        {"status": status, "after_at": after_at, "after_id": after_id, "limit": limit + 1},
    ).fetchall()

    page = rows[:limit]
    next_after: tuple[datetime, str] | None = None
    if len(rows) > limit and page:
        last = page[-1]
        next_after = (last["created_at"], str(last["project_id"]))

    summaries = _campaign_summaries(connection, [str(row["project_id"]) for row in page])
    items = [
        _project_row_to_wire(
            row,
            open_campaign=summaries.get((str(row["project_id"]), "open")),
            latest_campaign=summaries.get((str(row["project_id"]), "latest")),
        )
        for row in page
    ]
    return items, next_after


def update_project(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    body: Mapping[str, Any],
    actor: Mapping[str, Any],
    trace_id: str,
) -> dict[str, Any]:
    """PATCH /projects/{id}: update editable project settings."""
    row = _lock_project(connection, project_id)
    if row["status"] == "CLOSED":
        raise ProjectRuleConflict(project_id, "project_closed", "Dự án đã đóng vĩnh viễn.")

    new_name = body["name"] if "name" in body else row["name"]
    new_on_expiry = body["on_expiry"] if "on_expiry" in body else row["on_expiry"]
    new_labels = body["labels"] if "labels" in body else row["labels"]
    new_chat_cap = body.get("chat_max_cost_usd_per_day")
    severity_min_report = body.get("severity_min_report", row["severity_min_report"])
    ai_confirm_min_confidence = body.get(
        "ai_confirm_min_confidence", row["ai_confirm_min_confidence"]
    )

    connection.execute(
        """
        UPDATE aegis.project
           SET name = %s,
               on_expiry = %s,
               labels = %s,
               severity_min_report = %s,
               ai_confirm_min_confidence = %s,
               chat_max_cost_usd_per_day = coalesce(%s, chat_max_cost_usd_per_day)
         WHERE project_id = %s
        """,
        (
            new_name,
            new_on_expiry,
            Jsonb(dict(new_labels or {})),
            severity_min_report,
            ai_confirm_min_confidence,
            new_chat_cap,
            project_id,
        ),
    )
    record_audit(
        connection,
        actor=actor,
        action="project.update",
        trace_id=trace_id,
        details={"project_id": project_id, "fields": sorted(body.keys())},
    )
    result = get_project(connection, project_id)
    assert result is not None
    return result


def update_project_targets(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    targets: Mapping[str, Any],
    actor: Mapping[str, Any],
    trace_id: str,
    binder: TargetBinder | None = None,
) -> dict[str, Any]:
    """Save a new project target version (OQ-1, takes effect on the next run)."""
    row = _lock_project(connection, project_id)
    if row["status"] == "CLOSED":
        raise ProjectRuleConflict(project_id, "project_closed", "Dự án đã đóng vĩnh viễn.")

    check_internet_targets(seeds=seed_targets(targets), policy=row["policy"], binder=binder)
    next_version = int(row["current_target_version"]) + 1
    _insert_project_targets(
        connection, project_id=project_id, version=next_version, targets=targets, actor=actor
    )
    connection.execute(
        "UPDATE aegis.project SET current_target_version = %s WHERE project_id = %s",
        (next_version, project_id),
    )
    record_audit(
        connection,
        actor=actor,
        action="project.targets.update",
        trace_id=trace_id,
        details={"project_id": project_id, "target_version": next_version},
    )
    result = get_project(connection, project_id)
    assert result is not None
    return result


def update_project_policy(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    policy: Mapping[str, Any],
    apply_to_open_campaign: bool,
    actor: Mapping[str, Any],
    trace_id: str,
    binder: TargetBinder | None = None,
) -> dict[str, Any]:
    """Save a new RoE policy version and optionally adopt it onto the open campaign."""
    row = _lock_project(connection, project_id)
    if row["status"] == "CLOSED":
        raise ProjectRuleConflict(project_id, "project_closed", "Dự án đã đóng vĩnh viễn.")

    check_internet_targets(seeds=seed_targets(row["targets"]), policy=policy, binder=binder)
    next_version = int(row["current_policy_version"]) + 1
    _insert_project_policy(
        connection, project_id=project_id, version=next_version, policy=policy, actor=actor
    )
    connection.execute(
        "UPDATE aegis.project SET current_policy_version = %s WHERE project_id = %s",
        (next_version, project_id),
    )

    if apply_to_open_campaign:
        open_c = _open_campaign_for_project(connection, project_id)
        if open_c is not None:
            adopt_policy(
                connection,
                campaign_id=str(open_c["campaign_id"]),
                policy=policy,
                reason="project_policy_update",
                actor=actor,
                trace_id=trace_id,
                binder=binder,
            )

    record_audit(
        connection,
        actor=actor,
        action="project.policy.update",
        trace_id=trace_id,
        details={
            "project_id": project_id,
            "policy_version": next_version,
            "apply_to_open_campaign": apply_to_open_campaign,
        },
    )
    result = get_project(connection, project_id)
    assert result is not None
    return result


def update_project_schedule(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    spec: Mapping[str, Any] | None,
    actor: Mapping[str, Any],
    trace_id: str,
) -> dict[str, Any]:
    """Save or disable (`spec=None`) the project's periodic schedule."""
    row = _lock_project(connection, project_id)
    if row["status"] == "CLOSED":
        raise ProjectRuleConflict(project_id, "project_closed", "Dự án đã đóng vĩnh viễn.")

    next_version = int(row["current_schedule_version"] or 0) + 1
    connection.execute(
        """
        INSERT INTO aegis.project_schedule (project_id, version, spec, created_by)
        VALUES (%s, %s, %s, %s)
        """,
        (
            project_id,
            next_version,
            Jsonb(dict(spec)) if spec is not None else None,
            Jsonb(dict(actor)),
        ),
    )
    connection.execute(
        "UPDATE aegis.project SET current_schedule_version = %s WHERE project_id = %s",
        (next_version, project_id),
    )
    if spec is None:
        clear_fire_failure(connection, project_id)
    record_audit(
        connection,
        actor=actor,
        action="project.schedule.update",
        trace_id=trace_id,
        details={"project_id": project_id, "schedule_version": next_version},
    )
    result = get_project(connection, project_id)
    assert result is not None
    return result


def preview_project_schedule(
    connection: psycopg.Connection[Any], project_id: str
) -> dict[str, Any]:
    """Return the current schedule and up to 5 next UTC fire timestamps."""
    row = connection.execute(
        """
        SELECT p.status, ps.spec
          FROM aegis.project p
          LEFT JOIN aegis.project_schedule ps
            ON ps.project_id = p.project_id AND ps.version = p.current_schedule_version
         WHERE p.project_id = %s
        """,
        (project_id,),
    ).fetchone()
    if row is None:
        raise ProjectNotFound(project_id)
    spec = row["spec"]
    fires = (
        [timestamp(dt) for dt in schedule_next_fires(spec, count=5)]
        if spec is not None and row["status"] != "CLOSED"
        else []
    )
    return {"schedule": spec, "next_fires": fires}


def _record_project_status_change(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    from_status: str,
    to_status: str,
    reason: str,
    actor: Mapping[str, Any],
    trace_id: str,
) -> None:
    seq_row = connection.execute(
        "SELECT COALESCE(max(seq), 0) + 1 AS next_seq"
        " FROM aegis.project_status_change WHERE project_id = %s",
        (project_id,),
    ).fetchone()
    next_seq = int(seq_row["next_seq"]) if seq_row is not None else 1
    connection.execute(
        """
        INSERT INTO aegis.project_status_change
          (project_id, seq, from_status, to_status, reason, actor, trace_id)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (project_id, next_seq, from_status, to_status, reason, Jsonb(dict(actor)), trace_id),
    )


def pause_project(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    reason: str | None,
    actor: Mapping[str, Any],
    trace_id: str,
) -> dict[str, Any]:
    """Pause the project schedule (open campaign keeps running)."""
    row = _lock_project(connection, project_id)
    if row["status"] == "CLOSED":
        raise ProjectRuleConflict(project_id, "project_closed", "Dự án đã đóng vĩnh viễn.")
    if row["status"] == "ACTIVE":
        why = (reason or "").strip() or "paused_by_operator"
        connection.execute(
            "UPDATE aegis.project SET status = 'PAUSED', status_reason = %s WHERE project_id = %s",
            (why, project_id),
        )
        _record_project_status_change(
            connection,
            project_id=project_id,
            from_status="ACTIVE",
            to_status="PAUSED",
            reason=why,
            actor=actor,
            trace_id=trace_id,
        )
        record_audit(
            connection,
            actor=actor,
            action="project.pause",
            trace_id=trace_id,
            details={"project_id": project_id, "reason": why},
        )
    result = get_project(connection, project_id)
    assert result is not None
    return result


def resume_project(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    reason: str | None,
    actor: Mapping[str, Any],
    trace_id: str,
) -> dict[str, Any]:
    """Resume the project schedule from now."""
    row = _lock_project(connection, project_id)
    if row["status"] == "CLOSED":
        raise ProjectRuleConflict(project_id, "project_closed", "Dự án đã đóng vĩnh viễn.")
    if row["status"] == "PAUSED":
        why = (reason or "").strip() or "resumed_by_operator"
        connection.execute(
            "UPDATE aegis.project SET status = 'ACTIVE', status_reason = %s WHERE project_id = %s",
            (why, project_id),
        )
        _record_project_status_change(
            connection,
            project_id=project_id,
            from_status="PAUSED",
            to_status="ACTIVE",
            reason=why,
            actor=actor,
            trace_id=trace_id,
        )
        record_audit(
            connection,
            actor=actor,
            action="project.resume",
            trace_id=trace_id,
            details={"project_id": project_id, "reason": why},
        )
    result = get_project(connection, project_id)
    assert result is not None
    return result


def close_project(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    reason: str | None,
    actor: Mapping[str, Any],
    trace_id: str,
) -> dict[str, Any]:
    """Permanently close the project and cancel any open campaign."""
    row = _lock_project(connection, project_id)
    if row["status"] == "CLOSED":
        existing = get_project(connection, project_id)
        assert existing is not None
        return existing

    why = (reason or "").strip() or "closed_by_operator"
    open_c = _open_campaign_for_project(connection, project_id)
    if open_c is not None:
        change_status(
            connection,
            campaign_id=str(open_c["campaign_id"]),
            action="cancel",
            reason="project_closed",
            actor=actor,
            trace_id=trace_id,
        )

    connection.execute(
        """
        UPDATE aegis.project
           SET status = 'CLOSED',
               status_reason = %s,
               closed_at = now(),
               closed_by = %s
         WHERE project_id = %s
        """,
        (why, Jsonb(dict(actor)), project_id),
    )
    clear_fire_failure(connection, project_id)
    _record_project_status_change(
        connection,
        project_id=project_id,
        from_status=str(row["status"]),
        to_status="CLOSED",
        reason=why,
        actor=actor,
        trace_id=trace_id,
    )
    record_audit(
        connection,
        actor=actor,
        action="project.close",
        trace_id=trace_id,
        details={"project_id": project_id, "reason": why},
    )
    result = get_project(connection, project_id)
    assert result is not None
    return result


def start_project_campaign(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    actor: Mapping[str, Any],
    trace_id: str,
    trigger: str = "manual",
    scheduled_for: datetime | None = None,
    binder: TargetBinder | None = None,
) -> dict[str, Any]:
    """Start a new campaign run under `project_id`."""
    row = _lock_project(connection, project_id)
    status = str(row["status"])
    if status == "CLOSED":
        raise ProjectRuleConflict(project_id, "project_closed", "Dự án đã đóng vĩnh viễn.")
    if status != "ACTIVE":
        raise ProjectRuleConflict(
            project_id, "project_not_active", f"Dự án đang ở trạng thái {status}."
        )
    if _open_campaign_for_project(connection, project_id) is not None:
        raise ProjectRuleConflict(
            project_id, "project_run_active", "Dự án đang có một chiến dịch chưa kết thúc."
        )

    policy = row["policy"]
    targets = row["targets"]
    check_internet_authorization_expiry(policy, connection=connection)
    check_internet_targets(seeds=seed_targets(targets), policy=policy, binder=binder)

    count_row = connection.execute(
        "SELECT count(*)::integer AS cnt FROM aegis.campaign WHERE project_id = %s",
        (project_id,),
    ).fetchone()
    run_no = (int(count_row["cnt"]) if count_row is not None else 0) + 1
    run_name = f"{row['name']} · #{run_no}"[:180]

    try:
        created = create_campaign(
            connection,
            body={
                "name": run_name,
                "objective": row["objective"],
                "targets": targets,
                "policy": policy,
                "labels": dict(row["labels"] or {}),
            },
            actor=actor,
            trace_id=trace_id,
            project_id=project_id,
            project_target_version=int(row["current_target_version"]),
            trigger=trigger,
            scheduled_for=scheduled_for,
            binder=binder,
        )
    except psycopg.errors.UniqueViolation as exc:
        raise ProjectRuleConflict(
            project_id,
            "project_run_active",
            "Dự án đang có một chiến dịch chưa kết thúc.",
        ) from exc
    record_audit(
        connection,
        actor=actor,
        action="project.campaign_start",
        trace_id=trace_id,
        details={
            "project_id": project_id,
            "campaign_id": created.campaign_id,
            "run_no": run_no,
            "trigger": trigger,
        },
    )
    campaign = get_campaign(connection, created.campaign_id)
    assert campaign is not None
    return campaign


def list_project_campaigns(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    limit: int = 50,
    after: tuple[datetime, str] | None = None,
) -> tuple[list[dict[str, Any]], tuple[datetime, str] | None]:
    """List runs (`campaign`) and non-created fires (`project_fire`) for a project."""
    exists = connection.execute(
        "SELECT 1 FROM aegis.project WHERE project_id = %s", (project_id,)
    ).fetchone()
    if exists is None:
        raise ProjectNotFound(project_id)

    after_at = after[0] if after else None
    after_id = after[1] if after else None
    rows = connection.execute(
        """
        WITH numbered_campaigns AS (
          SELECT c.campaign_id,
                 c.name,
                 c.status,
                 c.status_reason,
                 c.trigger,
                 c.scheduled_for,
                 c.project_target_version,
                 c.created_at,
                 c.started_at,
                 c.ended_at,
                 row_number() OVER (ORDER BY c.created_at, c.campaign_id)::integer AS run_no
            FROM aegis.campaign c
           WHERE c.project_id = %(project_id)s::uuid
        ),
        combined AS (
          SELECT 'campaign'::text AS item_kind,
                 c.created_at AS sort_at,
                 c.campaign_id::text AS sort_id,
                 c.campaign_id,
                 c.run_no,
                 c.name,
                 c.status,
                 c.status_reason,
                 c.trigger,
                 c.scheduled_for,
                 c.project_target_version,
                 c.created_at,
                 c.started_at,
                 c.ended_at,
                 NULL::integer AS schedule_version,
                 NULL::text AS outcome,
                 NULL::text AS reason,
                 NULL::uuid AS blocking_campaign_id
            FROM numbered_campaigns c
          UNION ALL
          SELECT 'fire'::text AS item_kind,
                 pf.created_at AS sort_at,
                 to_char(
                     pf.scheduled_for AT TIME ZONE 'UTC',
                     'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
                 ) AS sort_id,
                 pf.campaign_id,
                 NULL::integer AS run_no,
                 NULL::text AS name,
                 NULL::text AS status,
                 NULL::text AS status_reason,
                 NULL::text AS trigger,
                 pf.scheduled_for,
                 NULL::integer AS project_target_version,
                 pf.created_at AS created_at,
                 NULL::timestamptz AS started_at,
                 NULL::timestamptz AS ended_at,
                 pf.schedule_version,
                 pf.outcome,
                 pf.reason,
                 pf.blocking_campaign_id
            FROM aegis.project_fire pf
           WHERE pf.project_id = %(project_id)s::uuid
             AND pf.outcome <> 'created'
        )
        SELECT *
          FROM combined
         WHERE (
           %(after_at)s::timestamptz IS NULL
           OR (sort_at, sort_id) < (%(after_at)s::timestamptz, %(after_id)s::text)
         )
         ORDER BY sort_at DESC, sort_id DESC
         LIMIT %(limit)s
        """,
        {"project_id": project_id, "after_at": after_at, "after_id": after_id, "limit": limit + 1},
    ).fetchall()

    page = rows[:limit]
    next_after: tuple[datetime, str] | None = None
    if len(rows) > limit and page:
        last = page[-1]
        next_after = (last["sort_at"], str(last["sort_id"]))

    items: list[dict[str, Any]] = []
    for row in page:
        if row["item_kind"] == "campaign":
            items.append(
                {
                    "kind": "campaign",
                    "campaign": _campaign_summary_to_wire(row),
                }
            )
        else:
            fire: dict[str, Any] = {
                "scheduled_for": timestamp(row["scheduled_for"]),
                "fired_at": timestamp(row["created_at"]),
                "schedule_version": int(row["schedule_version"]),
                "outcome": row["outcome"],
            }
            if row["reason"] is not None:
                fire["reason"] = row["reason"]
            if row["campaign_id"] is not None:
                fire["campaign_id"] = str(row["campaign_id"])
            if row["blocking_campaign_id"] is not None:
                fire["blocking_campaign_id"] = str(row["blocking_campaign_id"])
            items.append({"kind": "fire", "fire": fire})

    return items, next_after
