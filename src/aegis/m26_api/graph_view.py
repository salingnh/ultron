"""Operator-only project graph over the PostgreSQL evidence projection."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from psycopg import errors
from psycopg.types.json import Jsonb

from aegis import validation
from aegis.contracts_gen.finding.finding_status_v2_schema import FindingStatus
from aegis.contracts_gen.graph.graph_view_v2_schema import EdgeType, NodeKind, Severity
from aegis.m01_campaign.targets import seed_targets
from aegis.m18_intel.current import current_intel_join
from aegis.m20_vuln.cpe import CpeError, parse_cpe
from aegis.m20_vuln.visibility import latest_decision_cte
from aegis.m23_graph.queries import STALE_AFTER, iso_z
from aegis.m26_api.app import API_PREFIX
from aegis.m26_api.db import ConnectionDep
from aegis.m26_api.errors import INPUT_INVALID, ApiError
from aegis.m26_api.operator import Principal, require_principal
from aegis.m26_api.registry import RouterEntry, RouterRegistry
from aegis.m26_api.tracing import TRACEPARENT_HEADER, current_trace_id, traceparent

ID = "common/ids.v2.schema.json#/$defs/Id"
TIMESTAMP = "common/ids.v2.schema.json#/$defs/Timestamp"
MAX_NODES = 2000
MAX_EDGES = 5000
TIMEOUT_MS = 3000
router = APIRouter(tags=["graph"])

CAMP_ROWS = """
    SELECT campaign_id::text, project_id::text, coalesce(started_at, created_at) AS visible_at
      FROM campaign
     WHERE CASE WHEN %(campaigns)s::uuid[] IS NULL
                THEN project_id = %(project)s::uuid
                ELSE campaign_id = ANY(%(campaigns)s::uuid[]) END
     ORDER BY campaign_id
"""


def _bad(field: str, message: str, *, status: int = 400) -> ApiError:
    return ApiError(status, INPUT_INVALID, message, next_action="FIX_INPUT", field=f"/{field}")


def resolve_scope(
    db: ConnectionDep, project: str | None, campaigns: list[str] | None
) -> tuple[str, list[dict[str, Any]]]:
    if project is None and not campaigns:
        raise _bad("project_id", "project_id is required when campaign_id is absent")
    if project is not None:
        if validation.errors(ID, project):
            raise _bad("project_id", "project_id is not a valid id")
        if db.execute("SELECT 1 FROM project WHERE project_id = %s", (project,)).fetchone() is None:
            raise _bad("project_id", "project does not exist", status=404)
    if campaigns is not None and any(validation.errors(ID, value) for value in campaigns):
        raise _bad("campaign_id", "campaign_id is not a valid id")
    rows = db.execute(CAMP_ROWS, {"project": project, "campaigns": campaigns}).fetchall()
    if campaigns is not None and len(rows) != len(set(campaigns)):
        raise _bad("campaign_id", "campaign does not exist", status=404)
    if project is None:
        project = rows[0]["project_id"]
    if any(row["project_id"] != project for row in rows):
        raise _bad("campaign_id", "all campaigns must belong to the same project")
    return project, rows


def _cursor(scope: str, revision: int, last: str) -> str:
    value = json.dumps([scope, revision, last], separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def _page_after(cursor: str | None, scope: str, revision: int) -> str | None:
    if cursor is None:
        return None
    try:
        value = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
        if (
            isinstance(value, list)
            and len(value) == 3
            and value[:2] == [scope, revision]
            and isinstance(value[2], str)
            and len(value[2]) <= 80
        ):
            return value[2]
    except ValueError, UnicodeError, binascii.Error:
        pass
    raise _bad("cursor", "cursor does not match this graph view or revision")


# Membership on nodes is explicit asset_campaign; relationship sighting is authoritative for edges.
# No M23 projection or caller-provided SQL is involved.
SCOPED_CTES = r"""
scope AS (
    SELECT unnest(%(campaigns)s::uuid[]) AS campaign_id
), scoped_assets AS MATERIALIZED (
    SELECT a.asset_id, a.kind, a.canonical_key, a.exposure, a.criticality,
           min(ac.first_seen) AS first_seen,
           array_agg(ac.campaign_id ORDER BY ac.campaign_id) AS campaign_ids,
           CASE WHEN NOT %(host)s THEN NULL
                WHEN a.kind = 'service' THEN
                    'ip:' || substring(a.canonical_key FROM '^service:(.+):[0-9]+/[a-z]+$')
                WHEN a.kind = 'application' THEN
                    CASE WHEN substring(a.canonical_key FROM '^app:https?://(.+):[0-9]+$')
                                   ~ '^(\[|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$)'
                         THEN 'ip:' ELSE 'dns:' END ||
                    substring(a.canonical_key FROM '^app:https?://(.+):[0-9]+$')
           END AS group_key
      FROM scope
      JOIN asset_campaign ac USING (campaign_id)
      JOIN asset a USING (asset_id)
     WHERE ac.first_seen <= %(at)s AND a.first_seen <= %(at)s
     GROUP BY a.asset_id
), scoped_sightings AS MATERIALIZED (
    SELECT r.relationship_id, r.type, r.from_asset_id, r.to_asset_id,
           r.valid_from, r.valid_to, s.scan_id, s.observed_at, s.confidence, j.campaign_id
      FROM scope
      JOIN scan_job j USING (campaign_id)
      JOIN relationship_sighting s ON s.scan_id = j.job_id
      JOIN relationship r USING (relationship_id)
     WHERE s.observed_at <= %(at)s
)
"""


# A canonical seed key is an asset identity. Targets without one need their own identity.
# Guard the cast because older declared ranges were stored as unrestricted raw strings.
TARGET_VALUE = r"""
CASE WHEN t.canonical_key IS NOT NULL THEN t.canonical_key
     WHEN t.kind = 'keyword' THEN lower(btrim(regexp_replace(t.raw_value, '\s+', ' ', 'g')))
     WHEN t.kind = 'cidr' AND pg_input_is_valid(btrim(t.raw_value), 'inet')
         THEN network(btrim(t.raw_value)::inet)::text
     ELSE btrim(t.raw_value)
END
"""

SCOPED_TARGETS = (
    """
scoped_targets AS MATERIALIZED (
    SELECT t.*, c.campaign_id, c.project_target_version, k.value,
           encode(sha256(convert_to(jsonb_build_array(c.project_id, t.kind, k.value)::text,
                                   'UTF8')), 'hex') AS target_key
      FROM scope JOIN campaign c USING (campaign_id)
      JOIN campaign_target t USING (scope_id)
      CROSS JOIN LATERAL (SELECT """
    + TARGET_VALUE
    + """ AS value) k
     WHERE t.created_at <= %(at)s
)
"""
)


OVERVIEW = (
    "WITH "
    + SCOPED_CTES
    + ", "
    + latest_decision_cte(historical=True)
    + r"""
, candidate_ids AS (
    SELECT DISTINCT vulnerability_id FROM latest WHERE matched
), intel AS MATERIALIZED (
    SELECT r.vulnerability_id,
           coalesce(upper(nvd.cvss->>'base_severity'), 'NONE') AS severity,
           kev.kev IS NOT NULL AS kev
      FROM candidate_ids r
    """
    + current_intel_join("r", "nvd", "nvd", "cvss")
    + current_intel_join("r", "kev", "kev", "kev")
    + r"""
), candidates AS MATERIALIZED (
    SELECT l.package_asset_id AS asset_id, l.vulnerability_id, i.severity, i.kev
      FROM latest l JOIN intel i USING (vulnerability_id)
     WHERE l.matched
       AND (%(severity)s::text[] IS NULL OR i.severity = ANY(%(severity)s))
       AND (%(kev)s::boolean IS NULL OR i.kev = %(kev)s)
), scoped_findings AS (
    SELECT DISTINCT ON (f.finding_id)
           f.finding_id, f.asset_id, f.vulnerability_ids, fr.status, fr.severity
      FROM scope
      JOIN scan_job j USING (campaign_id)
      JOIN finding_run fr ON fr.scan_id = j.job_id
      JOIN finding f USING (finding_id)
      JOIN scoped_assets a USING (asset_id)
     WHERE fr.seen AND fr.observed_at <= %(at)s
     ORDER BY f.finding_id, fr.observed_at DESC, fr.scan_id DESC
), status_counts AS (
    SELECT f.asset_id, coalesce(t.to_status, f.status) AS status, count(*) AS count
      FROM scoped_findings f
      LEFT JOIN LATERAL (
          SELECT to_status FROM finding_transition t
           WHERE t.finding_id = f.finding_id AND t.created_at <= %(at)s
           ORDER BY t.seq DESC LIMIT 1
      ) t ON true
     WHERE (%(severity)s::text[] IS NULL OR f.severity = ANY(%(severity)s))
       AND (%(statuses)s::text[] IS NULL OR coalesce(t.to_status, f.status) = ANY(%(statuses)s))
       AND (%(kev)s::boolean IS NULL OR %(kev)s = EXISTS (
           SELECT 1 FROM unnest(f.vulnerability_ids) AS id(vulnerability_id)
    """
    + current_intel_join("id", "k", "kev", "kev")
    + r"""
            WHERE k.kev IS NOT NULL
       ))
     GROUP BY f.asset_id, coalesce(t.to_status, f.status)
), findings AS MATERIALIZED (
    SELECT asset_id, jsonb_object_agg(status, count) AS counts, sum(count)::bigint AS total
      FROM status_counts GROUP BY asset_id
), assets AS MATERIALIZED (
    SELECT a.*, f.counts AS finding_counts, f.total AS finding_total
      FROM scoped_assets a LEFT JOIN findings f USING (asset_id)
     WHERE (%(asset_ids)s::uuid[] IS NULL OR a.asset_id = ANY(%(asset_ids)s))
       AND (%(group_key)s::text IS NULL OR a.group_key = %(group_key)s)
       AND (%(root)s::uuid IS NULL OR a.asset_id = %(root)s OR EXISTS (
           SELECT 1 FROM scoped_sightings s
            WHERE s.valid_from <= %(at)s AND (s.valid_to IS NULL OR s.valid_to > %(at)s)
              AND (%(types)s::text[] IS NULL OR s.type = ANY(%(types)s))
              AND ((s.from_asset_id = %(root)s AND s.to_asset_id = a.asset_id)
                OR (s.to_asset_id = %(root)s AND s.from_asset_id = a.asset_id))))
       AND (%(q)s::text IS NULL OR a.canonical_key ILIKE %(q)s
            OR EXISTS (SELECT 1 FROM candidates c WHERE c.asset_id = a.asset_id
                         AND c.vulnerability_id ILIKE %(q)s))
       AND (%(statuses)s::text[] IS NULL OR f.total IS NOT NULL)
       AND ((%(severity)s::text[] IS NULL AND %(kev)s::boolean IS NULL)
            OR f.total IS NOT NULL OR EXISTS (
                SELECT 1 FROM candidates c WHERE c.asset_id = a.asset_id))
), cve_anchors AS (
    SELECT 'asset:' || a.asset_id AS anchor, c.vulnerability_id, c.severity, c.kev
      FROM candidates c JOIN assets a USING (asset_id)
    UNION
    SELECT a.group_key, c.vulnerability_id, c.severity, c.kev
      FROM candidates c JOIN assets a USING (asset_id)
     WHERE a.group_key IS NOT NULL
       AND (%(kinds)s::text[] IS NULL OR a.kind = ANY(%(kinds)s))
), cve_counts AS (
    SELECT anchor, count(*) AS total, jsonb_build_object(
        'total', count(*), 'critical', count(*) FILTER (WHERE severity = 'CRITICAL'),
        'high', count(*) FILTER (WHERE severity = 'HIGH'),
        'medium', count(*) FILTER (WHERE severity = 'MEDIUM'),
        'low', count(*) FILTER (WHERE severity = 'LOW'),
        'none', count(*) FILTER (WHERE severity NOT IN ('CRITICAL','HIGH','MEDIUM','LOW')),
        'kev', count(*) FILTER (WHERE kev)
    ) AS counts
      FROM cve_anchors GROUP BY anchor
)
, """
    + SCOPED_TARGETS
    + """,
project_target_versions AS (
    SELECT t.kind, k.value, array_agg(DISTINCT t.version ORDER BY t.version) AS versions,
           min(t.canonical_key) AS canonical_key,
           (array_agg(t.raw_value ORDER BY t.version, t.raw_value))[1] AS label,
           min(t.created_at) AS first_seen,
           %(q)s::text IS NULL OR k.value ILIKE %(q)s OR bool_or(t.raw_value ILIKE %(q)s)
               AS matches_query
      FROM jsonb_to_recordset(%(saved_targets)s::jsonb)
           t(kind text, raw_value text, canonical_key text, version integer, created_at timestamptz)
      CROSS JOIN LATERAL (SELECT """
    + TARGET_VALUE
    + """ AS value) k
     GROUP BY t.kind, k.value
), merged_targets AS (
    SELECT t.target_key, t.kind, t.value, min(t.canonical_key) AS canonical_key,
           (array_agg(t.raw_value ORDER BY t.created_at, t.target_id))[1] AS label,
           array_agg(DISTINCT t.campaign_id ORDER BY t.campaign_id) AS campaigns,
           array_agg(DISTINCT t.project_target_version ORDER BY t.project_target_version)
               AS run_versions,
           min(t.created_at) AS first_seen,
           %(q)s::text IS NULL OR t.value ILIKE %(q)s OR bool_or(t.raw_value ILIKE %(q)s)
               AS matches_query
      FROM scoped_targets t
     WHERE %(asset_ids)s::uuid[] IS NULL AND %(root)s::uuid IS NULL
       AND %(group_key)s::text IS NULL AND %(statuses)s::text[] IS NULL
       AND %(severity)s::text[] IS NULL AND %(kev)s::boolean IS NULL
     GROUP BY t.target_key, t.kind, t.value
), node_rows AS (
    SELECT 'asset:' || a.asset_id AS id, a.kind, a.canonical_key AS sort_key, jsonb_strip_nulls(
        jsonb_build_object('type', 'asset', 'kind', a.kind, 'asset_id', a.asset_id,
          'canonical_key', a.canonical_key, 'label', split_part(a.canonical_key, ':', 1),
          'campaign_ids', a.campaign_ids, 'first_seen', a.first_seen,
          'exposure', a.exposure, 'criticality', a.criticality,
          'group_key', a.group_key, 'group_cve_counts', g.counts,
          'finding_counts', coalesce(a.finding_counts, '{}'::jsonb))) AS data
      FROM assets a LEFT JOIN cve_counts g ON g.anchor = a.group_key
    UNION ALL
    SELECT 'target:' || t.target_key, 'target', t.value,
           jsonb_strip_nulls(jsonb_build_object(
             'type','target', 'kind','target', 'label', t.label,
             'canonical_key', t.canonical_key, 'target_kind', t.kind,
             'campaign_ids', t.campaigns, 'first_seen', t.first_seen,
             'project_target_versions', coalesce(v.versions, t.run_versions)))
      FROM merged_targets t LEFT JOIN project_target_versions v USING (kind, value)
     WHERE t.matches_query OR (%(project_only)s AND v.matches_query)
    UNION ALL
    SELECT 'target:' || encode(sha256(convert_to(
               jsonb_build_array(%(project)s::uuid, v.kind, v.value)::text, 'UTF8'
           )), 'hex'), 'target', v.value,
           jsonb_strip_nulls(jsonb_build_object(
             'type','target', 'kind','target', 'label', v.label,
             'canonical_key', v.canonical_key, 'target_kind', v.kind,
             'campaign_ids', '[]'::jsonb, 'first_seen', v.first_seen,
             'project_target_versions', v.versions))
      FROM project_target_versions v
     WHERE %(project_only)s AND v.matches_query
       AND %(asset_ids)s::uuid[] IS NULL AND %(root)s::uuid IS NULL
       AND %(group_key)s::text IS NULL AND %(statuses)s::text[] IS NULL
       AND %(severity)s::text[] IS NULL AND %(kev)s::boolean IS NULL
       AND NOT EXISTS (SELECT 1 FROM merged_targets t WHERE t.kind = v.kind AND t.value = v.value)
    UNION ALL
    SELECT 'cve-cluster:' || a.asset_id, 'cve_cluster', a.canonical_key,
           jsonb_build_object('type','cve_cluster', 'kind','cve_cluster',
                              'anchor', v.anchor, 'counts', v.counts)
      FROM assets a JOIN cve_counts v ON v.anchor = 'asset:' || a.asset_id
     WHERE (%(types)s::text[] IS NULL OR 'AFFECTED_BY' = ANY(%(types)s))
       AND (%(root)s::uuid IS NULL OR a.asset_id = %(root)s)
       AND %(group_key)s::text IS NULL
    UNION ALL
    SELECT 'finding-cluster:' || a.asset_id, 'finding_cluster', a.canonical_key,
           jsonb_build_object('type','finding_cluster', 'kind','finding_cluster',
                              'anchor','asset:' || a.asset_id, 'counts',a.finding_counts,
                              'total',a.finding_total)
      FROM assets a WHERE a.finding_total IS NOT NULL
       AND (%(root)s::uuid IS NULL OR a.asset_id = %(root)s)
       AND %(group_key)s::text IS NULL
       AND (%(types)s::text[] IS NULL OR 'HAS_FINDING' = ANY(%(types)s))
), ordered AS MATERIALIZED (
    SELECT id, kind, data, row_number() OVER (
       ORDER BY CASE kind WHEN 'target' THEN 0 WHEN 'domain' THEN 1 WHEN 'ip' THEN 2
                          WHEN 'service' THEN 3 WHEN 'application' THEN 4
                          WHEN 'cve_cluster' THEN 6 WHEN 'finding_cluster' THEN 7 ELSE 5 END,
                kind, sort_key, id
    ) AS pos
      FROM node_rows WHERE %(kinds)s::text[] IS NULL OR kind = ANY(%(kinds)s)
), page_start AS (
    SELECT CASE WHEN %(after)s::text IS NULL THEN 0 ELSE (
         SELECT pos FROM ordered WHERE id = %(after)s
    ) END AS after_pos
), page_nodes AS MATERIALIZED (
    SELECT o.* FROM ordered o CROSS JOIN page_start
     WHERE pos > after_pos ORDER BY pos LIMIT %(limit)s + 1
), page_assets AS (
    SELECT (data->>'asset_id')::uuid AS asset_id, id, kind, pos
      FROM page_nodes WHERE data->>'type' = 'asset'
), latest_fingerprints AS MATERIALIZED (
    SELECT DISTINCT ON (o.subject_asset_id, o.predicate)
           o.subject_asset_id AS asset_id, o.predicate, o.value
      FROM page_assets a
      JOIN observation o ON o.subject_asset_id = a.asset_id
      JOIN scope USING (campaign_id)
     WHERE a.kind IN ('service', 'application')
       AND o.predicate IN ('service.product', 'http.technology')
       AND o.polarity = 'present' AND o.observed_at <= %(at)s
     ORDER BY o.subject_asset_id, o.predicate, o.observed_at DESC,
              o.ingested_at DESC, o.observation_id DESC
), page_fingerprints AS MATERIALIZED (
    SELECT asset_id, jsonb_object_agg(predicate, value) AS fingerprints
      FROM latest_fingerprints GROUP BY asset_id
), asset_last_seen AS MATERIALIZED (
    SELECT seen.asset_id, max(seen.at) AS at
      FROM (
        SELECT a.asset_id, p.observed_at AS at FROM page_assets a
          JOIN asset_provenance p USING (asset_id) JOIN scope USING (campaign_id)
         WHERE p.observed_at <= %(at)s
        UNION ALL
        SELECT a.asset_id, o.observed_at FROM page_assets a
          JOIN observation o ON o.subject_asset_id = a.asset_id JOIN scope USING (campaign_id)
         WHERE o.polarity = 'present' AND o.observed_at <= %(at)s
        UNION ALL
        SELECT a.asset_id, s.observed_at FROM page_assets a
          JOIN scoped_sightings s ON a.asset_id = s.from_asset_id
        UNION ALL
        SELECT a.asset_id, s.observed_at FROM page_assets a
          JOIN scoped_sightings s ON a.asset_id = s.to_asset_id
      ) seen GROUP BY seen.asset_id
), edge_candidates AS (
    SELECT s.*
      FROM scoped_sightings s
      JOIN ordered a ON a.id = 'asset:' || s.from_asset_id
      JOIN ordered b ON b.id = 'asset:' || s.to_asset_id
      CROSS JOIN page_start
     WHERE greatest(a.pos, b.pos) > after_pos AND greatest(a.pos,b.pos) <= after_pos + %(limit)s
       AND s.valid_from <= %(at)s AND (s.valid_to IS NULL OR s.valid_to > %(at)s)
       AND (%(root)s::uuid IS NULL OR %(root)s IN (s.from_asset_id, s.to_asset_id))
       AND (%(types)s::text[] IS NULL OR s.type = ANY(%(types)s))

-- Aggregate the ranked sightings once per relationship.
), ranked_sightings AS (
    SELECT *, row_number() OVER (
               PARTITION BY relationship_id ORDER BY observed_at DESC, scan_id DESC
           ) AS newest
      FROM edge_candidates
), scoped_edges AS (
    SELECT relationship_id, type, from_asset_id, to_asset_id, valid_from, valid_to,
           array_agg(DISTINCT campaign_id ORDER BY campaign_id) AS campaigns,
           (array_agg(scan_id) FILTER (WHERE newest = 1))[1] AS scan_id,
           max(observed_at) AS observed_at,
           max(confidence) FILTER (WHERE newest = 1) AS confidence
      FROM ranked_sightings
     GROUP BY relationship_id, type, from_asset_id, to_asset_id, valid_from, valid_to
), seed_links AS (
    -- Paths also accept explicit target provenance or the declared canonical asset.
    SELECT t.target_key, a.asset_id, t.campaign_id, t.created_at AS observed_at,
           NULL::uuid AS provenance_id, NULL::uuid AS source_job_id
      FROM page_assets pa JOIN asset a USING (asset_id)
      JOIN scoped_targets t ON t.canonical_key = a.canonical_key
    UNION ALL
    SELECT t.target_key, p.asset_id, p.campaign_id, p.observed_at,
           p.provenance_id, p.source_job_id
      FROM page_assets pa JOIN asset_provenance p USING (asset_id)
      JOIN scoped_targets t ON t.target_id = p.from_target_id AND t.campaign_id = p.campaign_id
     WHERE p.observed_at <= %(at)s
), ranked_seeds AS (
    SELECT s.*, row_number() OVER (
        PARTITION BY s.target_key, s.asset_id
        ORDER BY s.provenance_id IS NOT NULL DESC, s.observed_at DESC,
                 s.provenance_id DESC, s.campaign_id DESC
    ) AS newest
      FROM seed_links s
      JOIN ordered t ON t.id = 'target:' || s.target_key
      JOIN page_assets a USING (asset_id)
      JOIN asset_campaign ac ON ac.asset_id = s.asset_id AND ac.campaign_id = s.campaign_id
      CROSS JOIN page_start
     WHERE a.pos <= after_pos + %(limit)s AND ac.first_seen <= %(at)s
       AND (%(types)s::text[] IS NULL OR 'SEED' = ANY(%(types)s))
), page_seeds AS (
    SELECT target_key, asset_id,
           array_agg(DISTINCT campaign_id ORDER BY campaign_id) AS campaigns,
           max(observed_at) FILTER (WHERE newest = 1) AS observed_at,
           (array_agg(provenance_id) FILTER (WHERE newest = 1))[1] AS provenance_id,
           (array_agg(source_job_id) FILTER (WHERE newest = 1))[1] AS source_job_id
      FROM ranked_seeds
     GROUP BY target_key, asset_id
), page_edges AS (
    SELECT 'rel:' || s.relationship_id AS id,
           jsonb_build_object('type', s.type, 'from', 'asset:' || s.from_asset_id,
              'to', 'asset:' || s.to_asset_id, 'campaign_ids', s.campaigns,
              'observed_at', s.observed_at, 'source_job_id', s.scan_id,
              'valid_from', s.valid_from, 'valid_to', s.valid_to, 'confidence', s.confidence)
             AS data
      FROM scoped_edges s
    UNION ALL
    SELECT 'seed:' || target_key || ':' || asset_id, jsonb_strip_nulls(jsonb_build_object(
              'type', 'SEED', 'from', 'target:' || target_key, 'to', 'asset:' || asset_id,
              'campaign_ids', campaigns, 'observed_at', observed_at,
              'provenance_id', provenance_id, 'source_job_id', source_job_id))
      FROM page_seeds
    UNION ALL
    SELECT 'aggregate:' || b.id, jsonb_build_object(
              'type', CASE WHEN b.kind = 'cve_cluster' THEN 'AFFECTED_BY' ELSE 'HAS_FINDING' END,
              'from', a.id, 'to', b.id,
              'aggregated_count', coalesce(b.data->'total', b.data->'counts'->'total'))
      FROM page_nodes b JOIN ordered a ON a.id = b.data->>'anchor'
      CROSS JOIN page_start
     WHERE b.kind IN ('cve_cluster', 'finding_cluster')
       AND greatest(a.pos,b.pos) > after_pos AND greatest(a.pos,b.pos) <= after_pos + %(limit)s
    ORDER BY id LIMIT %(edge_limit)s + 1
)
SELECT (SELECT after_pos FROM page_start) AS offset_pos, coalesce((
       SELECT jsonb_agg(p.data || jsonb_build_object('id',p.id) ||
                CASE WHEN p.data->>'type' = 'asset' THEN
                     jsonb_build_object(
                       'label', substring(p.data->>'canonical_key' FROM '^[^:]+:(.*)$'),
                       '_fingerprints', fingerprints.fingerprints,
                       'last_seen', greatest(seen.at, (p.data->>'first_seen')::timestamptz),
                       'stale', greatest(seen.at, (p.data->>'first_seen')::timestamptz)
                                  < %(at)s::timestamptz - %(stale_after)s)
                     ELSE '{}'::jsonb END ORDER BY p.pos)
         FROM page_nodes p LEFT JOIN page_assets a USING (id)
         LEFT JOIN asset_last_seen seen USING (asset_id)
         LEFT JOIN page_fingerprints fingerprints USING (asset_id)
      ),'[]'::jsonb) AS nodes,
       coalesce((SELECT jsonb_agg(data || jsonb_build_object('id',id) ORDER BY id) FROM page_edges),
                '[]'::jsonb) AS edges
"""
)


def _search_pattern(value: str | None) -> str | None:
    if not value:
        return None
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@router.get(
    "/graph",
    operation_id="getGraphView",
    responses={code: {"description": "Lỗi chuẩn (error.v2)"} for code in (400, 401, 404)},
)
def get_graph_view(
    request: Request,
    response: Response,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    project_id: Annotated[str | None, Query()] = None,
    campaign_id: Annotated[list[str] | None, Query(min_length=1, max_length=5)] = None,
    as_of: Annotated[str | None, Query(max_length=64)] = None,
    node_kinds: Annotated[list[NodeKind] | None, Query(max_length=16)] = None,
    edge_types: Annotated[list[EdgeType] | None, Query(max_length=12)] = None,
    severity: Annotated[list[Severity] | None, Query(max_length=7)] = None,
    kev: Annotated[bool | None, Query()] = None,
    finding_status: Annotated[
        list[FindingStatus] | None, Query(max_length=len(FindingStatus))
    ] = None,
    group_by: Annotated[Literal["asset", "host"], Query()] = "host",
    q: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_NODES)] = 1000,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> dict[str, Any]:
    response.headers[TRACEPARENT_HEADER] = traceparent(current_trace_id(request))
    if q is not None and "\0" in q:
        raise _bad("q", "q must not contain a null character")
    if as_of is not None and validation.errors(TIMESTAMP, as_of):
        raise _bad("as_of", "as_of is not an RFC 3339 timestamp")
    db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
    project, rows = resolve_scope(db, project_id, campaign_id)
    at = datetime.fromisoformat(as_of) if as_of else datetime.now(UTC)
    campaigns = [row["campaign_id"] for row in rows if row["visible_at"] <= at]
    filters: dict[str, Any] = {
        "campaigns": campaigns,
        "project_only": campaign_id is None,
        "host": group_by == "host",
        "kinds": sorted(set(node_kinds)) if node_kinds else None,
        "types": sorted(set(edge_types)) if edge_types else None,
        "severity": sorted(set(severity)) if severity else None,
        "statuses": sorted(set(finding_status)) if finding_status else None,
        "kev": kev,
        "q": _search_pattern(q),
    }
    body: dict[str, Any] = {
        "project_id": project,
        "campaign_ids": campaigns,
        "as_of": as_of,
        "revision": 0,
        "nodes": [],
        "edges": [],
        "truncated": False,
        "limits_applied": {
            "max_nodes": MAX_NODES,
            "max_edges": MAX_EDGES,
            "timeout_ms": TIMEOUT_MS,
            "page_size": limit,
        },
        "next_cursor": None,
    }
    try:
        with db.transaction():
            db.execute("SET LOCAL statement_timeout = '3000ms'")
            target_versions = db.execute(
                "SELECT version, created_at, targets FROM project_target_version"
                " WHERE project_id = %s AND created_at <= %s ORDER BY version",
                (project, at),
            ).fetchall()
            saved_targets = [
                {
                    "kind": target.kind,
                    "raw_value": target.raw_value,
                    "canonical_key": target.canonical_key,
                    "version": row["version"],
                    "created_at": iso_z(row["created_at"]),
                }
                for row in target_versions
                for target in seed_targets(row["targets"])
            ]
            scope = hashlib.sha256(
                json.dumps(
                    [project, as_of, filters, [row["version"] for row in target_versions]],
                    sort_keys=True,
                ).encode()
            ).hexdigest()
            revision_row = db.execute(
                "SELECT coalesce(max(revision), 0) AS revision FROM graph_revision"
                " WHERE campaign_id = ANY(%s::uuid[]) AND created_at <= %s",
                (campaigns, at),
            ).fetchone()
            assert revision_row is not None
            revision = revision_row["revision"]
            body["revision"] = revision
            after = _page_after(cursor, scope, revision)
            page = db.execute(
                OVERVIEW,
                {
                    **filters,
                    "project": project,
                    "saved_targets": Jsonb(saved_targets),
                    "asset_ids": None,
                    "group_key": None,
                    "root": None,
                    "at": at,
                    "limit": limit,
                    "after": after,
                    "edge_limit": MAX_EDGES,
                    "stale_after": STALE_AFTER,
                },
            ).fetchone()
    except errors.QueryCanceled:
        body.update(truncated=True, truncation_reasons=["timeout"])
        return body

    assert page is not None
    if page["offset_pos"] is None:
        raise _bad("cursor", "cursor node is no longer in this graph view")
    nodes = page["nodes"][:limit]
    edges = page["edges"][:MAX_EDGES]
    _wire_times(nodes, edges)
    reasons: list[str] = []
    if len(page["nodes"]) > limit:
        reasons.append("nodes")
        body["next_cursor"] = _cursor(scope, revision, nodes[limit - 1]["id"])
    if len(page["edges"]) > MAX_EDGES:
        reasons.append("edges")
    body.update(nodes=nodes, edges=edges, truncated=bool(reasons), truncation_reasons=reasons)
    return body


def _wire_times(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> None:
    for node in nodes:
        fingerprints = node.pop("_fingerprints", None)
        if fingerprints:
            _attach_product(node, fingerprints)
    for item in (*nodes, *edges):
        for field in ("first_seen", "last_seen", "observed_at", "valid_from", "valid_to"):
            if item.get(field) is not None:
                item[field] = iso_z(datetime.fromisoformat(item[field]))


def _attach_product(node: dict[str, Any], fingerprints: dict[str, Any]) -> None:
    """Project structured product evidence without exposing the observation payload."""
    product = fingerprints.get("service.product")
    if isinstance(product, dict):
        for field in ("product", "version", "cpe"):
            value = product.get(field)
            if isinstance(value, str) and value.strip():
                node[field] = value.strip()
        if any(field in node for field in ("product", "version", "cpe")):
            return

    technology = fingerprints.get("http.technology")
    if not isinstance(technology, list):
        return
    for value in technology:
        try:
            cpe = parse_cpe(value)
        except CpeError:
            continue
        node["cpe"] = value.strip()
        if cpe.product not in {"", "-", "*"}:
            node["product"] = cpe.product
        if cpe.has_version:
            node["version"] = cpe.version
        return


def register(registry: RouterRegistry, *, prefix: str = API_PREFIX) -> RouterEntry:
    return registry.register("graph_view", router, prefix=prefix)
