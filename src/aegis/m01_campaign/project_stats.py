"""Read-only defensive inventory and finding statistics for a page of projects."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import psycopg

from aegis.m20_vuln.severity import ASSESSABLE_STATUSES

from .campaigns import timestamp
from .project_diff import covered_subjects, finding_comparison_rows, finding_diff_buckets

STALE_ASSET_DAYS = 30
SEVERITIES = ("critical", "high", "medium", "low", "info")

_PROJECT_ASSETS = """
    SELECT DISTINCT c.project_id, ac.asset_id
      FROM aegis.campaign c
      JOIN aegis.asset_campaign ac ON ac.campaign_id = c.campaign_id
     WHERE c.project_id = ANY(%s)
"""


def project_stats(
    connection: psycopg.Connection[Any], versions: Mapping[str, int]
) -> dict[str, dict[str, Any]]:
    if not versions:
        return {}

    ids = list(versions)
    as_of = datetime.now(UTC)
    stats: dict[str, dict[str, Any]] = {
        pid: {
            "as_of": timestamp(as_of),
            "targets_total": None,
            "assets_by_kind": {},
            "exposed_services": 0,
            "findings_open_by_severity": dict.fromkeys(SEVERITIES, 0),
            "confirmed_cves": 0,
            "corroborated_cves": 0,
            "kev_open": 0,
            "last_run_delta": None,
            "coverage_last_run": None,
            "stale_assets": {"count": 0, "stale_after_days": STALE_ASSET_DAYS},
        }
        for pid in ids
    }
    targets = connection.execute(
        """
        SELECT t.project_id, count(*) AS total
          FROM unnest(%s::uuid[], %s::int[]) page(project_id, version)
          JOIN aegis.project_target t USING (project_id, version)
         GROUP BY t.project_id
        """,
        (ids, list(versions.values())),
    ).fetchall()
    for row in targets:
        stats[str(row["project_id"])]["targets_total"] = row["total"]

    inventory = connection.execute(
        "WITH project_assets AS ("
        + _PROJECT_ASSETS
        + """),
        assets AS (
            SELECT pa.project_id, a.asset_id, a.kind, a.last_seen
              FROM project_assets pa
              JOIN aegis.asset a USING (asset_id)
        ), services AS (
            SELECT DISTINCT asset_id FROM assets WHERE kind = 'service'
        ), latest_port AS (
            SELECT DISTINCT ON (o.subject_asset_id) o.subject_asset_id, o.value
              FROM services s
              JOIN aegis.observation o ON o.subject_asset_id = s.asset_id
             WHERE o.predicate = 'net.port_state'
             ORDER BY o.subject_asset_id, o.observed_at DESC, o.observation_id DESC
        )
        SELECT a.project_id, a.kind, count(*) AS total,
               count(*) FILTER (
                   WHERE a.last_seen < %s - make_interval(days => %s)
               ) AS stale,
               count(*) FILTER (WHERE port.value = '"open"'::jsonb) AS exposed
          FROM assets a
          LEFT JOIN latest_port port ON port.subject_asset_id = a.asset_id
         GROUP BY a.project_id, a.kind
        """,
        (ids, as_of, STALE_ASSET_DAYS),
    ).fetchall()
    for row in inventory:
        doc = stats[str(row["project_id"])]
        doc["assets_by_kind"][row["kind"]] = row["total"]
        doc["exposed_services"] += row["exposed"]
        doc["stale_assets"]["count"] += row["stale"]

    finding_rows = connection.execute(
        "WITH project_assets AS ("
        + _PROJECT_ASSETS
        + """),
        open_findings AS (
            SELECT pa.project_id, f.finding_id, f.status, f.severity, f.vulnerability_ids
              FROM project_assets pa
              JOIN aegis.finding f USING (asset_id)
             WHERE f.status = ANY(%s)
        )
        SELECT project_id,
               count(DISTINCT finding_id) FILTER (WHERE severity = 'CRITICAL') AS critical,
               count(DISTINCT finding_id) FILTER (WHERE severity = 'HIGH') AS high,
               count(DISTINCT finding_id) FILTER (WHERE severity = 'MEDIUM') AS medium,
               count(DISTINCT finding_id) FILTER (WHERE severity = 'LOW') AS low,
               count(DISTINCT finding_id) FILTER (WHERE severity = 'INFO') AS info,
               count(DISTINCT vid) FILTER (WHERE status = 'VERIFIED') AS confirmed_cves,
               count(DISTINCT vid) FILTER (WHERE status = 'CORROBORATED') AS corroborated_cves,
               count(DISTINCT finding_id) FILTER (WHERE kev.vulnerability_id IS NOT NULL)
                   AS kev_open
          FROM open_findings
          LEFT JOIN LATERAL unnest(vulnerability_ids) AS ids(vid) ON true
          LEFT JOIN aegis.vulnerability_current kev
            ON kev.vulnerability_id = vid AND kev.source = 'kev' AND NOT kev.withdrawn
         GROUP BY project_id
        """,
        (ids, list(ASSESSABLE_STATUSES)),
    ).fetchall()
    for row in finding_rows:
        doc = stats[str(row["project_id"])]
        doc["findings_open_by_severity"] = {severity: row[severity] for severity in SEVERITIES}
        for name in ("confirmed_cves", "corroborated_cves", "kev_open"):
            doc[name] = row[name]

    _add_run_stats(connection, stats)
    return stats


def _add_run_stats(connection: psycopg.Connection[Any], stats: dict[str, dict[str, Any]]) -> None:
    runs = connection.execute(
        """
        WITH ranked AS (
            SELECT project_id, campaign_id, scope_id,
                   row_number() OVER (
                       PARTITION BY project_id ORDER BY created_at DESC, campaign_id DESC
                   ) AS position
              FROM aegis.campaign
             WHERE project_id = ANY(%s) AND status = 'COMPLETED'
        )
        SELECT r.project_id, r.campaign_id, r.position,
               array_agg(t.canonical_key)
                   FILTER (WHERE t.target_id IS NOT NULL) AS target_keys
          FROM ranked r
          LEFT JOIN aegis.campaign_target t ON r.position = 1 AND t.scope_id = r.scope_id
         WHERE r.position <= 2
         GROUP BY r.project_id, r.campaign_id, r.position
        """,
        (list(stats),),
    ).fetchall()
    if not runs:
        return
    covered = covered_subjects(connection, [str(row["campaign_id"]) for row in runs])
    heads = {str(row["project_id"]): row for row in runs if row["position"] == 1}
    bases = {
        str(row["project_id"]): str(row["campaign_id"]) for row in runs if row["position"] == 2
    }
    for pid, head in heads.items():
        target_keys = head["target_keys"]
        if target_keys:
            keys = covered.get(str(head["campaign_id"]), set())
            stats[pid]["coverage_last_run"] = {
                "covered_targets": sum(key in keys for key in target_keys),
                "total_targets": len(target_keys),
            }
    if not bases:
        return
    rows, prior = finding_comparison_rows(
        connection, [str(heads[pid]["campaign_id"]) for pid in bases], list(bases.values())
    )
    for pid, base_id in bases.items():
        head_id = str(heads[pid]["campaign_id"])
        buckets = finding_diff_buckets(
            rows.get(head_id, {}),
            rows.get(base_id, {}),
            prior.get(head_id, set()),
            covered.get(base_id, set()),
        )
        stats[pid]["last_run_delta"] = {
            **_finding_delta(buckets),
            "base_campaign_id": base_id,
            "head_campaign_id": head_id,
        }


def _finding_delta(buckets: Mapping[str, list[dict[str, Any]]]) -> dict[str, int]:
    tagged = buckets["new"] + buckets["base_uncovered"]
    returned = sum(item["tag"] == "returned" for item in tagged)
    return {
        "new": sum(item["tag"] == "first_time" for item in tagged),
        "resolved": len(buckets["fixed"]),
        "returned": len(buckets["regressed"]) + returned,
    }
