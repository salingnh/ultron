"""M01 project run-to-run diff (item 297 PR D / contract: project/project-diff.v2)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import psycopg

from aegis.common.finding_transitions import OPEN_FINDING_STATUSES

from .campaigns import timestamp
from .errors import ProjectNotFound, ProjectRuleConflict

__all__ = ["DIFF_BUCKET_LIMIT", "diff_project_campaigns"]

DIFF_BUCKET_LIMIT = 200
_VERSION_PREDICATES = ("service.product", "http.technology", "tls.certificate")


def _load_project_runs(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    campaign_id: str | None,
    base_campaign_id: str | None,
) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    exists = connection.execute(
        "SELECT 1 FROM aegis.project WHERE project_id = %s",
        (project_id,),
    ).fetchone()
    if exists is None:
        raise ProjectNotFound(project_id)

    runs = connection.execute(
        """
        SELECT c.campaign_id, c.status, c.status_reason, c.project_target_version,
               c.created_at, c.started_at, c.ended_at,
               row_number() OVER (ORDER BY c.created_at ASC, c.campaign_id ASC)::integer AS run_no
          FROM aegis.campaign c
         WHERE c.project_id = %s
         ORDER BY c.created_at DESC, c.campaign_id DESC
        """,
        (project_id,),
    ).fetchall()
    by_id = {str(r["campaign_id"]): r for r in runs}

    if campaign_id is not None:
        if campaign_id not in by_id:
            raise ProjectNotFound(campaign_id)
        target_row = by_id[campaign_id]
    else:
        if not runs:
            raise ProjectRuleConflict(
                project_id, "project_not_active", "Dự án chưa có lần chạy nào để so sánh."
            )
        target_row = runs[0]

    if base_campaign_id is not None:
        if base_campaign_id not in by_id:
            raise ProjectNotFound(base_campaign_id)
        base_row = by_id[base_campaign_id]
    else:
        target_cid = str(target_row["campaign_id"])
        idx = next(i for i, r in enumerate(runs) if str(r["campaign_id"]) == target_cid)
        if idx + 1 >= len(runs):
            raise ProjectRuleConflict(
                project_id,
                "project_not_active",
                "Cần ít nhất hai lần chạy để so sánh.",
            )
        base_row = runs[idx + 1]

    return target_row, base_row


def _side_to_wire(row: Mapping[str, Any]) -> dict[str, Any]:
    side: dict[str, Any] = {
        "campaign_id": str(row["campaign_id"]),
        "run_no": int(row["run_no"]),
        "status": row["status"],
        "target_version": int(row["project_target_version"]),
        "created_at": timestamp(row["created_at"]),
    }
    if row["status_reason"] is not None:
        side["status_reason"] = row["status_reason"]
    if row["started_at"] is not None:
        side["started_at"] = timestamp(row["started_at"])
    if row["ended_at"] is not None:
        side["ended_at"] = timestamp(row["ended_at"])
    return side


def _side_coverage(
    connection: psycopg.Connection[Any], campaign_id: str
) -> tuple[dict[str, int], set[str]]:
    job_row = connection.execute(
        """
        SELECT count(*) FILTER (WHERE j.status = 'SUCCEEDED')::integer AS succeeded,
               count(*) FILTER (
                 WHERE j.status IN ('FAILED', 'CANCELLED')
                    OR (ii.coverage IS NOT NULL AND (ii.coverage->>'complete')::boolean = false)
               )::integer AS incomplete
          FROM aegis.scan_job j
          LEFT JOIN aegis.ingestion_inbox ii ON ii.event_id = j.envelope_event_id
         WHERE j.campaign_id = %s
        """,
        (campaign_id,),
    ).fetchone()
    covered_keys = covered_subjects(connection, [campaign_id]).get(campaign_id, set())
    cov = {
        "jobs_succeeded": int(job_row["succeeded"]) if job_row is not None else 0,
        "jobs_incomplete": int(job_row["incomplete"]) if job_row is not None else 0,
        "subjects_covered": len(covered_keys),
    }
    return cov, covered_keys


def covered_subjects(
    connection: psycopg.Connection[Any], campaign_ids: list[str]
) -> dict[str, set[str]]:
    """Canonical subjects covered by a successful job with complete ingestion coverage."""
    covered_rows = connection.execute(
        """
        SELECT DISTINCT j.campaign_id, subject.canonical_key
          FROM aegis.scan_job j
          JOIN aegis.ingestion_inbox ii ON ii.event_id = j.envelope_event_id
          CROSS JOIN LATERAL jsonb_array_elements_text(ii.coverage->'subjects')
              AS subject(canonical_key)
         WHERE j.campaign_id = ANY(%s) AND j.status = 'SUCCEEDED'
           AND (ii.coverage->>'complete')::boolean
        """,
        (campaign_ids,),
    ).fetchall()
    covered: dict[str, set[str]] = {}
    for row in covered_rows:
        covered.setdefault(str(row["campaign_id"]), set()).add(row["canonical_key"])
    return covered


def _seen_assets(
    connection: psycopg.Connection[Any], campaign_ids: list[Any]
) -> list[Mapping[str, Any]]:
    """Assets that a job of one of these campaigns actually saw (membership alone is not enough)."""
    return connection.execute(
        """
        WITH jobs AS (
            SELECT job_id FROM aegis.scan_job WHERE campaign_id = ANY(%s)
        ), seen AS (
            SELECT o.subject_asset_id AS asset_id
              FROM aegis.observation o
              JOIN jobs j ON j.job_id = o.scan_id
             WHERE o.polarity = 'present'
            UNION
            SELECT p.asset_id
              FROM aegis.asset_provenance p
              JOIN jobs j ON j.job_id = p.source_job_id
            UNION
            SELECT endpoint.asset_id
              FROM aegis.relationship_sighting rs
              JOIN jobs j ON j.job_id = rs.scan_id
              JOIN aegis.relationship r ON r.relationship_id = rs.relationship_id
              CROSS JOIN LATERAL (VALUES (r.from_asset_id), (r.to_asset_id)) AS endpoint(asset_id)
        )
        SELECT a.canonical_key, a.kind
          FROM seen
          JOIN aegis.asset a USING (asset_id)
         ORDER BY a.canonical_key
        """,
        (campaign_ids,),
    ).fetchall()


def _campaign_assets_by_kind(
    connection: psycopg.Connection[Any], campaign_id: str
) -> tuple[dict[str, str], dict[str, str]]:
    non_service: dict[str, str] = {}
    services: dict[str, str] = {}
    for row in _seen_assets(connection, [campaign_id]):
        key = str(row["canonical_key"])
        kind = str(row["kind"])
        if kind == "service":
            services[key] = kind
        else:
            non_service[key] = kind
    return non_service, services


def _prior_seen_keys(
    connection: psycopg.Connection[Any], *, project_id: str, before_campaign_id: str
) -> set[str]:
    """Assets that a job of an earlier run of the project actually saw."""
    earlier = connection.execute(
        """
        SELECT campaign_id
          FROM aegis.campaign
         WHERE project_id = %s
           AND (created_at, campaign_id) < (
               SELECT created_at, campaign_id FROM aegis.campaign WHERE campaign_id = %s
           )
        """,
        (project_id, before_campaign_id),
    ).fetchall()
    rows = _seen_assets(connection, [r["campaign_id"] for r in earlier])
    return {str(r["canonical_key"]) for r in rows}


def _symmetric_bucket(
    *,
    curr_items: dict[str, str],
    base_items: dict[str, str],
    curr_covered: set[str],
    base_covered: set[str],
    prior_seen: set[str],
) -> tuple[dict[str, Any], bool]:
    new_list: list[dict[str, Any]] = []
    base_uncovered_list: list[dict[str, Any]] = []
    gone_list: list[dict[str, Any]] = []
    uncovered_list: list[dict[str, Any]] = []

    for key in sorted(curr_items):
        if key in base_items:
            continue
        tag = "returned" if key in prior_seen else "first_time"
        item = {"canonical_key": key, "kind": curr_items[key], "tag": tag}
        if key in base_covered:
            new_list.append(item)
        else:
            base_uncovered_list.append(item)

    for key in sorted(base_items):
        if key in curr_items:
            continue
        item = {"canonical_key": key, "kind": base_items[key]}
        if key in curr_covered:
            gone_list.append(item)
        else:
            uncovered_list.append(item)

    counts = {
        "new": len(new_list),
        "base_uncovered": len(base_uncovered_list),
        "gone": len(gone_list),
        "uncovered": len(uncovered_list),
    }
    truncated = any(v > DIFF_BUCKET_LIMIT for v in counts.values())
    return (
        {
            "new": new_list[:DIFF_BUCKET_LIMIT],
            "base_uncovered": base_uncovered_list[:DIFF_BUCKET_LIMIT],
            "gone": gone_list[:DIFF_BUCKET_LIMIT],
            "uncovered": uncovered_list[:DIFF_BUCKET_LIMIT],
            "counts": counts,
        },
        truncated,
    )


def _version_observations(
    connection: psycopg.Connection[Any], campaign_id: str
) -> dict[tuple[str, str], str]:
    rows = connection.execute(
        """
        SELECT a.canonical_key, o.predicate, o.value
          FROM aegis.observation o
          JOIN aegis.asset a ON a.asset_id = o.subject_asset_id
         WHERE o.campaign_id = %s
           AND o.predicate = ANY(%s)
         ORDER BY o.observed_at ASC, o.observation_id ASC
        """,
        (campaign_id, list(_VERSION_PREDICATES)),
    ).fetchall()
    result: dict[tuple[str, str], str] = {}
    for row in rows:
        val = row["value"]
        text = val if isinstance(val, str) else json.dumps(val, sort_keys=True, ensure_ascii=False)
        result[(str(row["canonical_key"]), str(row["predicate"]))] = text
    return result


def finding_comparison_rows(
    connection: psycopg.Connection[Any], head_ids: list[str], base_ids: list[str]
) -> tuple[dict[str, dict[str, Mapping[str, Any]]], dict[str, set[str]]]:
    """Fetch latest finding assessments and earlier sightings for a page of run pairs."""
    rows = connection.execute(
        """
        WITH latest AS (
            SELECT DISTINCT ON (j.campaign_id, fr.finding_id)
                   j.campaign_id, fr.finding_id, fr.seen, fr.status, fr.severity,
                   f.rule_id, f.title, a.canonical_key AS asset_key
              FROM aegis.scan_job j
              JOIN aegis.finding_run fr ON fr.scan_id = j.job_id
              JOIN aegis.finding f ON f.finding_id = fr.finding_id
              JOIN aegis.asset a ON a.asset_id = f.asset_id
             WHERE j.campaign_id = ANY(%s)
             ORDER BY j.campaign_id, fr.finding_id, fr.observed_at DESC, fr.scan_id DESC
        ), earlier AS (
            SELECT DISTINCT head.campaign_id, fr.finding_id
              FROM aegis.campaign head
              JOIN aegis.campaign prior ON prior.project_id = head.project_id
               AND (prior.created_at, prior.campaign_id) < (head.created_at, head.campaign_id)
              JOIN aegis.scan_job j ON j.campaign_id = prior.campaign_id
              JOIN aegis.finding_run fr ON fr.scan_id = j.job_id
             WHERE head.campaign_id = ANY(%s) AND fr.seen
        )
        SELECT *, false AS prior FROM latest
        UNION ALL
        SELECT campaign_id, finding_id, NULL, NULL, NULL, NULL, NULL, NULL, true FROM earlier
        """,
        (head_ids + base_ids, head_ids),
    ).fetchall()
    by_campaign: dict[str, dict[str, Mapping[str, Any]]] = {}
    prior_seen: dict[str, set[str]] = {}
    for row in rows:
        cid, fid = str(row["campaign_id"]), str(row["finding_id"])
        if row["prior"]:
            prior_seen.setdefault(cid, set()).add(fid)
        else:
            by_campaign.setdefault(cid, {})[fid] = row
    return by_campaign, prior_seen


def finding_diff_buckets(
    curr_findings: Mapping[str, Mapping[str, Any]],
    base_findings: Mapping[str, Mapping[str, Any]],
    prior_findings: set[str],
    base_covered: set[str],
) -> dict[str, list[dict[str, Any]]]:
    """Classify findings before truncation for the diff and project overview."""
    f_buckets: dict[str, list[dict[str, Any]]] = {
        "new": [],
        "base_uncovered": [],
        "open": [],
        "fixed": [],
        "regressed": [],
        "unverified": [],
    }
    for fid in sorted(set(curr_findings) | set(base_findings)):
        cur = curr_findings.get(fid)
        prev = base_findings.get(fid)
        row = cur or prev
        assert row is not None
        item: dict[str, Any] = {
            "finding_id": fid,
            "rule_id": row["rule_id"],
            "asset_key": row["asset_key"],
            "title": row["title"],
            "severity": row["severity"],
            "status": row["status"],
        }
        if cur is not None and prev is None:
            item["tag"] = "returned" if fid in prior_findings else "first_time"
            if str(row["asset_key"]) in base_covered:
                f_buckets["new"].append(item)
            else:
                f_buckets["base_uncovered"].append(item)
        elif cur is not None and prev is not None:
            if prev["status"] == "FIXED" and cur["seen"]:
                f_buckets["regressed"].append(item)
            elif not cur["seen"] or cur["status"] == "FIXED":
                f_buckets["fixed"].append(item)
            elif cur["status"] in OPEN_FINDING_STATUSES:
                f_buckets["open"].append(item)
            else:
                f_buckets["unverified"].append(item)
        elif prev is not None:
            f_buckets["unverified"].append(item)

    return f_buckets


def diff_project_campaigns(
    connection: psycopg.Connection[Any],
    *,
    project_id: str,
    campaign_id: str | None = None,
    base_campaign_id: str | None = None,
) -> dict[str, Any]:
    """Compute the symmetric coverage-aware project diff (`project-diff.v2`)."""
    curr_row, base_row = _load_project_runs(
        connection,
        project_id=project_id,
        campaign_id=campaign_id,
        base_campaign_id=base_campaign_id,
    )
    curr_id = str(curr_row["campaign_id"])
    base_id = str(base_row["campaign_id"])

    curr_cov, curr_covered = _side_coverage(connection, curr_id)
    base_cov, base_covered = _side_coverage(connection, base_id)
    curr_assets, curr_services = _campaign_assets_by_kind(connection, curr_id)
    base_assets, base_services = _campaign_assets_by_kind(connection, base_id)
    prior_seen = _prior_seen_keys(connection, project_id=project_id, before_campaign_id=curr_id)

    assets_bucket, t_assets = _symmetric_bucket(
        curr_items=curr_assets,
        base_items=base_assets,
        curr_covered=curr_covered,
        base_covered=base_covered,
        prior_seen=prior_seen,
    )
    services_bucket, t_services = _symmetric_bucket(
        curr_items=curr_services,
        base_items=base_services,
        curr_covered=curr_covered,
        base_covered=base_covered,
        prior_seen=prior_seen,
    )

    curr_vers = _version_observations(connection, curr_id)
    base_vers = _version_observations(connection, base_id)
    v_changed: list[dict[str, Any]] = []
    v_base_uncovered: list[dict[str, Any]] = []
    for (key, pred), curr_val in sorted(curr_vers.items()):
        prev_val = base_vers.get((key, pred))
        if prev_val == curr_val:
            continue
        entry = {
            "canonical_key": key,
            "predicate": pred,
            "previous": prev_val,
            "current": curr_val,
        }
        if key in base_covered:
            v_changed.append(entry)
        else:
            v_base_uncovered.append(entry)

    t_versions = len(v_changed) > DIFF_BUCKET_LIMIT or len(v_base_uncovered) > DIFF_BUCKET_LIMIT
    versions_bucket = {
        "changed": v_changed[:DIFF_BUCKET_LIMIT],
        "base_uncovered": v_base_uncovered[:DIFF_BUCKET_LIMIT],
        "counts": {"changed": len(v_changed), "base_uncovered": len(v_base_uncovered)},
    }

    finding_runs, earlier = finding_comparison_rows(connection, [curr_id], [base_id])
    f_buckets = finding_diff_buckets(
        finding_runs.get(curr_id, {}),
        finding_runs.get(base_id, {}),
        earlier.get(curr_id, set()),
        base_covered,
    )
    f_counts = {k: len(v) for k, v in f_buckets.items()}
    t_findings = any(c > DIFF_BUCKET_LIMIT for c in f_counts.values())
    findings_bucket: dict[str, Any] = {
        **{k: v[:DIFF_BUCKET_LIMIT] for k, v in f_buckets.items()},
        "counts": f_counts,
    }

    lo_dt = min(base_row["created_at"], curr_row["created_at"])
    hi_dt = max(base_row["created_at"], curr_row["created_at"])
    intel_row = connection.execute(
        """
        SELECT count(*)::integer AS cnt
          FROM aegis.intel_sync_run
         WHERE status = 'SUCCEEDED'
           AND finished_at IS NOT NULL
           AND finished_at BETWEEN %s AND %s
        """,
        (lo_dt, hi_dt),
    ).fetchone()
    intel_count = int(intel_row["cnt"]) if intel_row is not None else 0

    return {
        "project_id": project_id,
        "campaign": _side_to_wire(curr_row),
        "base": _side_to_wire(base_row),
        "coverage": {"campaign": curr_cov, "base": base_cov},
        "assets": assets_bucket,
        "services": services_bucket,
        "versions": versions_bucket,
        "findings": findings_bucket,
        "intel_between": {"count": intel_count, "link": "/intel"},
        "truncated": bool(t_assets or t_services or t_versions or t_findings),
        "limits_applied": {"max_items_per_bucket": DIFF_BUCKET_LIMIT},
    }
