"""Operator graph expansion and observed discovery lineage."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response
from psycopg.errors import QueryCanceled

from aegis import validation
from aegis.contracts_gen.graph.graph_view_v2_schema import EdgeType
from aegis.m18_intel.current import current_intel_join
from aegis.m20_vuln.visibility import latest_decision_cte
from aegis.m23_graph.queries import STALE_AFTER, iso_z
from aegis.m26_api import graph_view as view
from aegis.m26_api.app import API_PREFIX
from aegis.m26_api.db import ConnectionDep
from aegis.m26_api.operator import Principal, require_principal
from aegis.m26_api.registry import RouterEntry, RouterRegistry
from aegis.m26_api.tracing import TRACEPARENT_HEADER, current_trace_id, traceparent

router = APIRouter(tags=["graph"])
MAX_NEIGHBORS = 200
MAX_PATHS = 5
MAX_DEPTH = 8
_ERRORS: dict[int | str, dict[str, Any]] = {
    code: {"description": "Lỗi chuẩn (error.v2)"} for code in (400, 401, 404)
}

_CANDIDATES = (
    "WITH "
    + view.SCOPED_CTES
    + ", "
    + latest_decision_cte(historical=True)
    + """
, ranked AS (
    SELECT l.*, n.cvss->>'base_score' AS cvss_base, (k.kev IS NOT NULL) AS kev,
           e.epss->>'score' AS epss,
           row_number() OVER (
             ORDER BY (k.kev IS NOT NULL) DESC,
                      coalesce((n.cvss->>'base_score')::double precision, -1) DESC,
                      coalesce((e.epss->>'score')::double precision, -1) DESC, l.vulnerability_id
           ) AS pos
      FROM latest l
    """
    + current_intel_join("l", "n", "nvd", "cvss")
    + current_intel_join("l", "k", "kev", "kev")
    + current_intel_join("l", "e", "epss", "epss")
    + """
     WHERE l.package_asset_id = %(asset)s::uuid AND l.matched
)
SELECT (SELECT count(*) FROM ranked) AS total,
       (%(after)s::text IS NULL OR EXISTS (
         SELECT 1 FROM ranked WHERE vulnerability_id = %(after)s
       )) AS cursor_valid,
       ARRAY(
         SELECT to_jsonb(item) FROM (
           SELECT r.*, (SELECT f.finding_id::text
              FROM finding f
             WHERE f.asset_id = r.package_asset_id AND r.vulnerability_id = ANY(f.vulnerability_ids)
               AND EXISTS (
                 SELECT 1 FROM finding_run fr JOIN scan_job j ON j.job_id = fr.scan_id
                  WHERE fr.finding_id = f.finding_id AND fr.seen AND fr.observed_at <= %(at)s
                    AND j.campaign_id = ANY(%(campaigns)s::uuid[])
               )
             ORDER BY f.finding_id LIMIT 1) AS finding_id
           FROM ranked r
           WHERE pos > coalesce((SELECT pos FROM ranked WHERE vulnerability_id = %(after)s), 0)
           ORDER BY pos LIMIT %(limit)s + 1
         ) item
       ) AS items
"""
)

# Traverse recorded discovery edges in one run at a time. An asset known in two runs
# does not let a path cross between the runs' observations.
_PATHS = (
    "WITH RECURSIVE "
    + view.SCOPED_CTES
    + ", "
    + view.SCOPED_TARGETS
    + """
, discovery AS MATERIALIZED (
    SELECT DISTINCT ON (s.campaign_id, s.from_asset_id, s.to_asset_id) s.*
      FROM scoped_sightings s
     WHERE s.type = 'DISCOVERED_FROM'
       AND s.valid_from <= %(at)s AND (s.valid_to IS NULL OR s.valid_to > %(at)s)
     ORDER BY s.campaign_id, s.from_asset_id, s.to_asset_id,
              s.observed_at DESC, s.scan_id DESC, s.relationship_id
), walked AS (
    SELECT ac.campaign_id, ac.asset_id, ARRAY[ac.asset_id] AS assets,
           '[]'::jsonb AS edges, 0 AS depth
      FROM asset_campaign ac JOIN scope USING (campaign_id)
     WHERE ac.asset_id = %(asset)s::uuid AND ac.first_seen <= %(at)s
    UNION ALL
    SELECT w.campaign_id, d.from_asset_id, array_prepend(d.from_asset_id, w.assets),
           jsonb_build_array(jsonb_build_object(
             'id', 'rel:' || d.relationship_id, 'type', d.type,
             'from', 'asset:' || d.from_asset_id, 'to', 'asset:' || d.to_asset_id,
             'campaign_ids', ARRAY[d.campaign_id], 'observed_at', d.observed_at,
             'valid_from', d.valid_from, 'valid_to', d.valid_to,
             'source_job_id', d.scan_id, 'confidence', d.confidence)) || w.edges,
           w.depth + 1
      FROM walked w JOIN discovery d ON d.campaign_id = w.campaign_id
                                     AND d.to_asset_id = w.asset_id
     WHERE w.depth < %(depth)s AND NOT d.from_asset_id = ANY(w.assets)
), seeds AS (
    SELECT DISTINCT ON (w.campaign_id, t.target_id, w.assets)
           w.campaign_id::text, w.assets, w.depth, w.edges, t.target_id::text,
           t.target_key, t.project_target_version, t.kind, t.raw_value,
           t.canonical_key, t.created_at,
           p.provenance_id::text, p.observed_at, p.source_job_id::text
      FROM walked w
      JOIN scoped_targets t USING (campaign_id)
      LEFT JOIN LATERAL (
          SELECT p.provenance_id, p.observed_at, p.source_job_id
            FROM asset_provenance p
           WHERE p.asset_id = w.asset_id AND p.campaign_id = w.campaign_id
             AND p.from_target_id = t.target_id AND p.observed_at <= %(at)s
           ORDER BY p.observed_at DESC, p.provenance_id DESC LIMIT 1
      ) p ON true
      JOIN asset a ON a.asset_id = w.asset_id
     WHERE p.provenance_id IS NOT NULL OR t.canonical_key = a.canonical_key
     ORDER BY w.campaign_id, t.target_id, w.assets
)
SELECT ARRAY(SELECT to_jsonb(s) FROM seeds s ORDER BY depth, campaign_id, target_id, assets
             LIMIT %(max_paths)s + 1) AS paths,
       EXISTS (SELECT 1 FROM walked w JOIN discovery d ON d.campaign_id = w.campaign_id
                     AND d.to_asset_id = w.asset_id
                WHERE w.depth = %(depth)s AND NOT d.from_asset_id = ANY(w.assets)) AS depth_limited
"""
)


def _setup(
    db: ConnectionDep, project: str | None, campaigns: list[str] | None, as_of: str | None
) -> tuple[str, dict[str, Any]]:
    if as_of is not None and validation.errors(view.TIMESTAMP, as_of):
        raise view._bad("as_of", "as_of is not a UTC RFC 3339 timestamp")
    db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
    project, rows = view.resolve_scope(db, project, campaigns)
    moment = datetime.fromisoformat(as_of) if as_of else datetime.now(UTC)
    return project, {
        "project": project,
        "campaigns": [row["campaign_id"] for row in rows if row["visible_at"] <= moment],
        "at": moment,
        "host": True,
    }


def _anchor(raw: str, field: str) -> tuple[str, str]:
    kind, _, key = raw.partition(":")
    if kind == "host" and key.startswith(("dns:", "ip:")):
        return kind, key
    if kind in {
        "asset",
        "cve-cluster",
        "finding-cluster",
        "finding",
    } and not validation.errors(view.ID, key):
        return kind, key
    if kind == "target" and len(key) == 64 and all(ch in "0123456789abcdef" for ch in key):
        return kind, key
    raise view._bad(field, "node id does not identify a graph asset, cluster, seed or finding")


def _fragment(
    db: ConnectionDep,
    params: dict[str, Any],
    *,
    ids: list[str] | None = None,
    root: str | None = None,
    group: str | None = None,
    limit: int = view.MAX_NODES,
    after: str | None = None,
) -> dict[str, Any]:
    row = db.execute(
        view.OVERVIEW,
        {
            **params,
            "saved_targets": "[]",
            "project_only": False,
            "asset_ids": ids,
            "root": root,
            "group_key": group,
            "limit": limit,
            "after": after,
            "edge_limit": view.MAX_EDGES,
            "kinds": None,
            "severity": None,
            "statuses": None,
            "kev": None,
            "q": None,
            "stale_after": STALE_AFTER,
        },
    ).fetchone()
    assert row is not None
    view._wire_times(row["nodes"], row["edges"])
    return dict(row)


def _revision(db: ConnectionDep, params: dict[str, Any]) -> int:
    row = db.execute(
        "SELECT coalesce(max(revision), 0) AS revision FROM graph_revision"
        " WHERE campaign_id = ANY(%(campaigns)s::uuid[]) AND created_at <= %(at)s",
        params,
    ).fetchone()
    assert row is not None
    return int(row["revision"])


@router.get("/graph/nodes/{node_id}/neighbors", operation_id="getGraphNeighbors", responses=_ERRORS)
def neighbors(
    request: Request,
    response: Response,
    node_id: str,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    project_id: Annotated[str | None, Query()] = None,
    campaign_id: Annotated[list[str] | None, Query(min_length=1, max_length=5)] = None,
    as_of: Annotated[str | None, Query(max_length=64)] = None,
    edge_types: Annotated[list[EdgeType] | None, Query(max_length=12)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_NEIGHBORS)] = 20,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> dict[str, Any]:
    response.headers[TRACEPARENT_HEADER] = traceparent(current_trace_id(request))
    if len(node_id) > 512:
        raise view._bad("node_id", "node id is too long")
    kind, key = _anchor(node_id, "node_id")
    if kind not in {"host", "asset", "cve-cluster", "finding-cluster"}:
        raise view._bad("node_id", "this graph node has no expandable neighbors")
    project, params = _setup(db, project_id, campaign_id, as_of)
    params.update(types=sorted(set(edge_types)) if edge_types else None)
    body: dict[str, Any] = {
        "project_id": project,
        "campaign_ids": params["campaigns"],
        "as_of": as_of,
        "revision": 0,
        "nodes": [],
        "edges": [],
        "next_cursor": None,
        "truncated": False,
        "truncation_reasons": [],
        "limits_applied": {
            "max_nodes": MAX_NEIGHBORS,
            "max_edges": view.MAX_EDGES,
            "timeout_ms": view.TIMEOUT_MS,
            "page_size": limit,
        },
    }
    try:
        with db.transaction():
            db.execute("SET LOCAL statement_timeout = '3000ms'")
            body["revision"] = _revision(db, params)
            scope = hashlib.sha256(
                json.dumps(
                    [
                        project,
                        params["campaigns"],
                        as_of,
                        params["types"],
                        node_id,
                    ]
                ).encode()
            ).hexdigest()
            after = view._page_after(cursor, scope, body["revision"])
            if kind == "cve-cluster":
                items = _expand_cves(db, params, key, node_id, after, limit, body)
            else:
                items = _expand_assets(db, params, kind, key, after, limit, body)
            if len(items) > limit:
                body["next_cursor"] = view._cursor(scope, body["revision"], items[limit - 1])
                body["truncation_reasons"].append("nodes")
    except QueryCanceled:
        body.update(nodes=[], edges=[], next_cursor=None, truncation_reasons=["timeout"])
    body["truncated"] = bool(body["truncation_reasons"])
    return body


def _expand_cves(
    db: ConnectionDep,
    params: dict[str, Any],
    key: str,
    node_id: str,
    after: str | None,
    limit: int,
    body: dict[str, Any],
) -> list[str]:
    if params["types"] is not None and "AFFECTED_BY" not in params["types"]:
        return []
    page = db.execute(
        _CANDIDATES,
        {**params, "asset": key, "after": after, "limit": limit},
    ).fetchone()
    assert page is not None
    if not page["cursor_valid"]:
        raise view._bad("cursor", "cursor candidate is no longer in this graph view")
    rows = page["items"]
    for row in rows[:limit]:
        vulnerability = row["vulnerability_id"]
        identifier = "vulnerability:" + vulnerability
        node = {
            "id": identifier,
            "kind": "vulnerability",
            "type": "vulnerability",
            "label": vulnerability,
            "vulnerability_id": vulnerability,
            "kev": row["kev"],
            "match_method": row["match_method"],
        }
        for field in ("cvss_base", "epss"):
            if row[field] is not None:
                node[field] = float(row[field])
        if row["finding_id"] is not None:
            node["finding_id"] = row["finding_id"]
        body["nodes"].append(node)
        body["edges"].append(
            {
                "id": "match:" + str(row["match_id"]),
                "type": "AFFECTED_BY",
                "from": node_id,
                "to": identifier,
                "match_id": str(row["match_id"]),
                **(
                    {"snapshot_id": str(row["snapshot_id"])}
                    if row["snapshot_id"] is not None
                    else {}
                ),
            }
        )
    body["total_items"] = page["total"]
    return [str(row["vulnerability_id"]) for row in rows]


def _expand_assets(
    db: ConnectionDep,
    params: dict[str, Any],
    kind: str,
    key: str,
    after: str | None,
    limit: int,
    body: dict[str, Any],
) -> list[str]:
    if kind == "finding-cluster":
        return []
    page = _fragment(
        db,
        params,
        root=key if kind == "asset" else None,
        group=key if kind == "host" else None,
        limit=limit,
        after=after,
    )
    if page["offset_pos"] is None:
        raise view._bad("cursor", "cursor node is no longer in this graph view")
    body["nodes"] = page["nodes"][:limit]
    body["edges"] = page["edges"][: view.MAX_EDGES]
    if len(page["edges"]) > view.MAX_EDGES:
        body["truncation_reasons"].append("edges")
    return [node["id"] for node in page["nodes"]]


def _finding_asset(db: ConnectionDep, params: dict[str, Any], key: str) -> str | None:
    row = db.execute(
        """
        SELECT f.asset_id::text
          FROM finding f
         WHERE f.finding_id = %(finding)s::uuid AND EXISTS (
             SELECT 1 FROM finding_run fr JOIN scan_job j ON j.job_id = fr.scan_id
              WHERE fr.finding_id = f.finding_id AND fr.seen AND fr.observed_at <= %(at)s
                AND j.campaign_id = ANY(%(campaigns)s::uuid[])
         )
    """,
        {**params, "finding": key},
    ).fetchone()
    return str(row["asset_id"]) if row else None


@router.get("/graph/paths", operation_id="getGraphPaths", responses=_ERRORS)
def paths(
    request: Request,
    response: Response,
    to: Annotated[str, Query(max_length=80)],
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    project_id: Annotated[str | None, Query()] = None,
    campaign_id: Annotated[list[str] | None, Query(min_length=1, max_length=5)] = None,
    as_of: Annotated[str | None, Query(max_length=64)] = None,
    max_depth: Annotated[int, Query(ge=1, le=MAX_DEPTH)] = MAX_DEPTH,
) -> dict[str, Any]:
    response.headers[TRACEPARENT_HEADER] = traceparent(current_trace_id(request))
    kind, key = _anchor(to, "to")
    if kind not in {"asset", "cve-cluster", "finding-cluster", "finding", "target"}:
        raise view._bad("to", "choose an individual asset, target, cluster or finding")
    project, params = _setup(db, project_id, campaign_id, as_of)
    result: dict[str, Any] = {
        "project_id": project,
        "campaign_ids": params["campaigns"],
        "as_of": as_of,
        "paths": [],
        "truncated": False,
        "truncation_reasons": [],
        "limits_applied": {
            "max_depth": max_depth,
            "max_paths": MAX_PATHS,
            "timeout_ms": view.TIMEOUT_MS,
        },
    }
    try:
        with db.transaction():
            db.execute("SET LOCAL statement_timeout = '3000ms'")
            if kind == "target":
                return result
            asset = _finding_asset(db, params, key) if kind == "finding" else key
            if not asset:
                return result
            row = db.execute(
                _PATHS,
                {
                    **params,
                    "asset": asset,
                    "depth": max_depth,
                    "max_paths": MAX_PATHS,
                },
            ).fetchone()
            assert row is not None
            rows = row["paths"]
            if len(rows) > MAX_PATHS:
                result["truncation_reasons"].append("paths")
            if row["depth_limited"]:
                result["truncation_reasons"].append("depth")
            if rows:
                fragment = _fragment(
                    db,
                    {**params, "types": None},
                    ids=list({item for branch in rows[:MAX_PATHS] for item in branch["assets"]}),
                )
                result["paths"] = _assemble_paths(rows[:MAX_PATHS], fragment, to, kind)
    except QueryCanceled:
        result.update(paths=[], truncation_reasons=["timeout"])
    result["truncated"] = bool(result["truncation_reasons"])
    return result


def _assemble_paths(
    rows: list[dict[str, Any]], fragment: dict[str, Any], to: str, kind: str
) -> list[dict[str, Any]]:
    nodes = {node["id"]: node for node in fragment["nodes"]}
    aggregates = {edge["to"]: edge for edge in fragment["edges"] if "aggregated_count" in edge}
    result = []
    for row in rows:
        ids = ["asset:" + value for value in row["assets"]]
        if not all(value in nodes for value in ids):
            continue
        target_id = "target:" + row["target_key"]
        target = {
            "id": target_id,
            "kind": "target",
            "type": "target",
            "label": row["raw_value"],
            "target_id": row["target_id"],
            "target_kind": row["kind"],
            "campaign_ids": [row["campaign_id"]],
            "project_target_versions": [row["project_target_version"]],
            "first_seen": iso_z(datetime.fromisoformat(row["created_at"])),
        }
        if row["canonical_key"]:
            target["canonical_key"] = row["canonical_key"]
        seed = {
            "id": "seed:" + row["target_key"] + ":" + row["assets"][0],
            "type": "SEED",
            "from": target_id,
            "to": ids[0],
            "campaign_ids": [row["campaign_id"]],
            "observed_at": iso_z(datetime.fromisoformat(row["observed_at"] or row["created_at"])),
        }
        if row["provenance_id"]:
            seed["provenance_id"] = row["provenance_id"]
        if row["source_job_id"]:
            seed["source_job_id"] = row["source_job_id"]
        path_nodes = [target, *(nodes[value] for value in ids)]
        path_edges = [seed, *row["edges"]]
        if kind in {"cve-cluster", "finding-cluster"}:
            if to not in nodes or to not in aggregates:
                continue
            path_nodes.append(nodes[to])
            path_edges.append(aggregates[to])
        if kind == "finding":
            path_nodes.append(
                {"id": to, "type": "finding", "kind": "finding", "finding_id": to[8:]}
            )
            path_edges.append(
                {
                    "id": "link:" + to,
                    "from": ids[-1],
                    "to": to,
                    "type": "HAS_FINDING",
                    "aggregated_count": 1,
                }
            )
        view._wire_times(path_nodes, path_edges)
        result.append({"nodes": path_nodes, "edges": path_edges})
    return result


def register(registry: RouterRegistry, *, prefix: str = API_PREFIX) -> RouterEntry:
    return registry.register("graph_expansion", router, prefix=prefix)
