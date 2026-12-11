"""M26 operator reads for asset inventory, graph neighbourhoods and history.

The inventory uses PostgreSQL asset membership and a stable asset ID keyset. The graph
neighbourhood uses the MCP get_asset_neighbors projection. Response shapes are published in
contracts/api/openapi.v2.yaml.
"""

from __future__ import annotations

import base64
import binascii
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

import psycopg
from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi import status as http_status
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from aegis import validation
from aegis.contracts_gen.common.ids_v2_schema import Id, Timestamp
from aegis.m23_graph import queries
from aegis.m26_api.app import API_PREFIX
from aegis.m26_api.db import ConnectionDep
from aegis.m26_api.errors import INPUT_INVALID, ApiError
from aegis.m26_api.operator import (
    EvidenceHistoryGrant,
    EvidenceHistoryGrants,
    Principal,
    require_principal,
)
from aegis.m26_api.registry import RouterEntry, RouterRegistry
from aegis.m26_api.tracing import TRACEPARENT_HEADER, current_trace_id, traceparent

__all__ = [
    "ASSET_OPERATIONS",
    "ID_REFERENCE",
    "NEIGHBORS_OUTPUT",
    "decode_cursor",
    "encode_cursor",
    "register",
    "router",
]

ID_REFERENCE = "common/ids.v2.schema.json#/$defs/Id"
NEIGHBORS_OUTPUT = "mcp/graph-queries.v2.schema.json#/$defs/get_asset_neighbors/properties/output"

#: Operations this router implements; the conformance test compares it with the contract.
ASSET_OPERATIONS = (
    "listAssets",
    "getAssetGraph",
    "getAssetHistory",
    "getOperatorAssetEvidenceHistory",
)

_ERROR_400 = {"description": "Lỗi chuẩn (error.v2): tham số sai"}
_ERROR_401 = {"description": "Lỗi chuẩn (error.v2): thiếu hoặc sai operator token"}
_ERROR_404 = {"description": "Lỗi chuẩn (error.v2): tài sản không tồn tại"}

router = APIRouter(tags=["graph"])

ALIAS_LIMIT = 50

_ASSET_LIST_QUERY = """
    SELECT a.asset_id, a.canonical_key, a.kind, a.owner, a.exposure, a.criticality,
           a.first_seen, a.last_seen
      FROM asset a
     WHERE ((%(campaign)s::uuid IS NULL AND %(project)s::uuid IS NULL) OR EXISTS (
             SELECT 1 FROM asset_campaign ac JOIN campaign c USING (campaign_id)
              WHERE ac.asset_id = a.asset_id
                AND (%(campaign)s::uuid IS NULL OR ac.campaign_id = %(campaign)s::uuid)
                AND (%(project)s::uuid IS NULL OR c.project_id = %(project)s::uuid)))
       AND (%(kind)s::text IS NULL OR a.kind = %(kind)s)
       AND (%(q)s::text IS NULL OR starts_with(lower(a.canonical_key), lower(%(q)s))
            OR EXISTS (SELECT 1 FROM asset_alias aa WHERE aa.asset_id = a.asset_id
                        AND starts_with(lower(aa.alias_value), lower(%(q)s))))
       AND (%(after)s::uuid IS NULL OR a.asset_id > %(after)s::uuid)
     ORDER BY a.asset_id
     LIMIT %(count)s
"""


def _is_id(value: str) -> bool:
    return not validation.errors(ID_REFERENCE, value)


def _trace(request: Request, response: Response) -> str:
    trace_id = current_trace_id(request)
    response.headers[TRACEPARENT_HEADER] = traceparent(trace_id)
    return trace_id


def _bad_request(message: str, field: str) -> ApiError:
    return ApiError(
        http_status.HTTP_400_BAD_REQUEST,
        INPUT_INVALID,
        message,
        next_action="FIX_INPUT",
        field=field,
    )


def _not_found(asset_id: str) -> ApiError:
    return ApiError(
        http_status.HTTP_404_NOT_FOUND,
        INPUT_INVALID,
        f"asset {asset_id} does not exist",
        next_action="FIX_INPUT",
    )


def encode_cursor(observed_at: datetime, observation_id: str) -> str:
    """Opaque keyset cursor of `(observed_at, observation_id)`, newest first."""
    raw = f"{queries.iso_z(observed_at)}|{observation_id}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, str]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        observed_at_text, separator, observation_id = raw.partition("|")
        if not separator:
            raise ValueError("cursor has no separator")
        observed_at = datetime.fromisoformat(observed_at_text.replace("Z", "+00:00"))
    except (ValueError, UnicodeError, binascii.Error) as error:
        raise _bad_request("cursor is not one this endpoint issued", "/cursor") from error
    if not _is_id(observation_id):
        raise _bad_request("cursor does not carry an observation id", "/cursor")
    return observed_at, observation_id


def _driver(request: Request) -> Any:
    driver = getattr(request.app.state, "graph_driver", None)
    if driver is None:
        raise RuntimeError(
            "the app has no graph driver: build it with create_app(graph_driver=...) or set "
            "AEGIS_NEO4J_URI, AEGIS_NEO4J_USER and AEGIS_NEO4J_PASSWORD for create_production_app()"
        )
    return driver


def _asset_row(db: psycopg.Connection[Any], asset_id: str) -> dict[str, Any] | None:
    row = db.execute(
        "SELECT asset_id, canonical_key, kind, owner, exposure, criticality, first_seen, last_seen"
        "  FROM asset WHERE asset_id = %s",
        (asset_id,),
    ).fetchone()
    return None if row is None else dict(row)


def _asset_view(db: psycopg.Connection[Any], row: dict[str, Any]) -> dict[str, Any]:
    """The OpenAPI `Asset` component: the PG row plus aliases and the provenance keys."""
    asset_id = str(row["asset_id"])
    aliases = db.execute(
        "SELECT namespace, alias_value FROM asset_alias WHERE asset_id = %s"
        " ORDER BY observed_at DESC LIMIT %s",
        (asset_id, ALIAS_LIMIT),
    ).fetchall()
    origins = db.execute(
        "SELECT DISTINCT a.canonical_key FROM asset_provenance p"
        "  JOIN asset a ON a.asset_id = p.from_asset_id"
        " WHERE p.asset_id = %s",
        (asset_id,),
    ).fetchall()
    return {
        **_asset_summary(row),
        "aliases": [
            {"namespace": alias["namespace"], "value": alias["alias_value"]} for alias in aliases
        ],
        "discovered_from": sorted(str(origin["canonical_key"]) for origin in origins),
    }


def _asset_summary(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "asset_id": str(row["asset_id"]),
        "canonical_key": row["canonical_key"],
        "kind": row["kind"],
        "owner": row["owner"],
        "exposure": row["exposure"],
        "criticality": row["criticality"],
        "first_seen": queries.iso_z(row["first_seen"]),
        "last_seen": queries.iso_z(row["last_seen"]),
    }


@router.get(
    "/assets",
    operation_id="listAssets",
    summary="Tìm tài sản theo dự án, chiến dịch, kind hoặc tiền tố khóa",
    responses={400: _ERROR_400, 401: _ERROR_401},
)
def list_assets(
    request: Request,
    response: Response,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    campaign_id: Annotated[str | None, Query()] = None,
    project_id: Annotated[str | None, Query()] = None,
    kind: Annotated[str | None, Query()] = None,
    q: Annotated[str | None, Query(max_length=256)] = None,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> dict[str, Any]:
    _trace(request, response)
    del principal
    for name, value in (("campaign_id", campaign_id), ("project_id", project_id)):
        if value is not None and not _is_id(value):
            raise _bad_request(f"{name} is not a valid id", f"/{name}")
    if kind is not None and validation.errors("common/ids.v2.schema.json#/$defs/AssetKind", kind):
        raise _bad_request("kind is not a valid asset kind", "/kind")
    if cursor is not None and not _is_id(cursor):
        raise _bad_request("cursor is not one this endpoint issued", "/cursor")
    rows = db.execute(
        _ASSET_LIST_QUERY,
        {
            "campaign": campaign_id,
            "project": project_id,
            "kind": kind,
            "q": q,
            "after": cursor,
            "count": limit + 1,
        },
    ).fetchall()
    items = [_asset_summary(row) for row in rows[:limit]]
    body: dict[str, Any] = {"items": items}
    if len(rows) > limit:
        body["next_cursor"] = items[-1]["asset_id"]
    return body


@router.get(
    "/assets/{asset_id}/graph",
    operation_id="getAssetGraph",
    summary="Vùng lân cận có giới hạn (cùng truy vấn get_asset_neighbors của agent)",
    responses={400: _ERROR_400, 401: _ERROR_401, 404: _ERROR_404},
)
def get_asset_graph(
    request: Request,
    response: Response,
    asset_id: str,
    campaign_id: Annotated[str, Query(alias="campaign_id")],
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    max_hops: Annotated[int, Query(ge=1, le=2)] = 1,
    as_of: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> dict[str, Any]:
    _trace(request, response)
    if not _is_id(campaign_id):
        raise _bad_request("campaign_id is not a valid id", "/campaign_id")
    if not _is_id(asset_id):
        raise _not_found(asset_id)
    if as_of is not None:
        try:
            datetime.fromisoformat(as_of.replace("Z", "+00:00"))
        except ValueError as error:
            raise _bad_request("as_of is not an RFC 3339 timestamp", "/as_of") from error
    row = _asset_row(db, asset_id)
    if row is None:
        raise _not_found(asset_id)
    result = queries.get_asset_neighbors(
        _driver(request),
        campaign_id=campaign_id,
        canonical_key=str(row["canonical_key"]),
        limit=limit,
        max_hops=max_hops,
        as_of=as_of,
    )
    try:
        validation.validate(NEIGHBORS_OUTPUT, result)
    except validation.ContractViolation:
        # A producer (M23's projection or this read model) built a row the output contract does
        # not describe. That is a server-side bug, but the operator needs a code and a pointer,
        # not the validator's pattern dump (D2/D3, item 61 trial).
        problems = validation.problems(NEIGHBORS_OUTPUT, result)
        pointers = ", ".join(pointer for pointer, _ in problems[:3]) or "/"
        raise ApiError(
            http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            "OUTPUT_INVALID",
            f"the asset graph read model violates {NEIGHBORS_OUTPUT} at {pointers} "
            f"({len(problems)} problem(s)); the producer must be fixed",
            next_action="REVIEW_QUARANTINE",
        ) from None
    return result


@router.get(
    "/assets/{asset_id}/history",
    operation_id="getAssetHistory",
    summary="Dòng thời gian tài sản theo từng lần chạy (observation gắn scan_id)",
    responses={400: _ERROR_400, 401: _ERROR_401, 404: _ERROR_404},
)
def get_asset_history(
    request: Request,
    response: Response,
    asset_id: str,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> dict[str, Any]:
    _trace(request, response)
    if not _is_id(asset_id):
        raise _not_found(asset_id)
    row = _asset_row(db, asset_id)
    if row is None:
        raise _not_found(asset_id)
    after = decode_cursor(cursor) if cursor else None
    rows = db.execute(
        "SELECT o.observation_id, o.scan_id, j.capability, j.provider, o.observed_at,"
        "       o.predicate, o.value, o.polarity, o.evidence_ids"
        "  FROM observation o JOIN scan_job j ON j.job_id = o.scan_id"
        " WHERE o.subject_asset_id = %s"
        "   AND (%s::timestamptz IS NULL OR (o.observed_at, o.observation_id)"
        "        < (%s::timestamptz, %s::uuid))"
        " ORDER BY o.observed_at DESC, o.observation_id DESC LIMIT %s",
        (
            asset_id,
            after[0] if after else None,
            after[0] if after else None,
            after[1] if after else None,
            limit + 1,
        ),
    ).fetchall()
    page = rows[:limit]
    items: list[dict[str, Any]] = []
    for observation in page:
        item: dict[str, Any] = {
            "scan_id": str(observation["scan_id"]),
            "capability": observation["capability"],
            "provider": observation["provider"],
            "observed_at": queries.iso_z(observation["observed_at"]),
            "predicate": observation["predicate"],
            "polarity": observation["polarity"],
        }
        if observation["value"] is not None:
            item["value"] = observation["value"]
        evidence = list(observation["evidence_ids"] or ())
        if evidence:
            item["evidence_ids"] = [str(evidence_id) for evidence_id in evidence]
        items.append(item)
    body: dict[str, Any] = {"asset": _asset_view(db, row), "items": items}
    if len(rows) > limit and page:
        body["next_cursor"] = encode_cursor(
            page[-1]["observed_at"], str(page[-1]["observation_id"])
        )
    return body


class _EvidenceObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observation_id: Id
    campaign_id: Id
    observed_at: Timestamp
    provider: str | None
    provider_version: str | None
    polarity: Literal["present", "absent", "negated"]
    evidence_ids: list[Id]


class _BooleanObservation(_EvidenceObservation):
    predicate: Literal["asset.seen", "dns.resolves", "dns.wildcard"]
    value: StrictBool


class _PortObservation(_EvidenceObservation):
    predicate: Literal["net.port_state"]
    value: Literal["open", "closed", "filtered"]


class _DiscoveryObservation(_EvidenceObservation):
    predicate: Literal["web.discovered_by"]
    value: Literal["crawl", "archive", "js", "sitemap", "robots"]


class _HttpStatusObservation(_EvidenceObservation):
    predicate: Literal["http.status"]
    value: Annotated[int, Field(strict=True, ge=100, le=599)]


class EvidenceHistoryPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: Id
    items: Annotated[
        list[
            Annotated[
                _BooleanObservation
                | _PortObservation
                | _DiscoveryObservation
                | _HttpStatusObservation,
                Field(discriminator="predicate"),
            ]
        ],
        Field(max_length=200),
    ]
    next_cursor: Annotated[str, Field(max_length=512)] | None


def _require_evidence_history_grant(
    request: Request, principal: Annotated[Principal, Depends(require_principal)]
) -> EvidenceHistoryGrant:
    grants = getattr(request.app.state, "evidence_history_grants", None)
    grant = grants.root.get(principal.id) if isinstance(grants, EvidenceHistoryGrants) else None
    if grant is None or not grant.campaign_ids:
        raise ApiError(
            http_status.HTTP_403_FORBIDDEN,
            "POLICY_DENIED",
            "no campaign access is configured for asset evidence history",
            next_action="ESCALATE",
        )
    return grant


# Filter authorization and the exact inventory value shapes before pagination. Only evidence IDs
# with their own grant and matching source provenance are selected from the catalog.
_EVIDENCE_HISTORY_SQL = """
    WITH page AS MATERIALIZED (
        SELECT o.observation_id, o.campaign_id, o.scan_id, o.observed_at,
               NULLIF(o.provider, '') AS provider,
               NULLIF(o.provider_version, '') AS provider_version,
               o.predicate, o.value, o.polarity, o.evidence_ids
          FROM observation o
         WHERE o.subject_asset_id = %(asset)s
           AND o.campaign_id = ANY(%(campaigns)s::uuid[])
           AND o.predicate IN (
               'asset.seen', 'dns.resolves', 'dns.wildcard',
               'net.port_state', 'web.discovered_by', 'http.status'
           )
           AND CASE o.predicate
               WHEN 'net.port_state' THEN o.value IN ('"open"', '"closed"', '"filtered"')
               WHEN 'web.discovered_by' THEN o.value IN (
                   '"crawl"', '"archive"', '"js"', '"sitemap"', '"robots"'
               )
               WHEN 'http.status' THEN o.value::text ~ '^[1-5][0-9]{2}$'
               ELSE jsonb_typeof(o.value) = 'boolean'
               END
           AND (%(time)s::timestamptz IS NULL OR (o.observed_at, o.observation_id)
                < (%(time)s::timestamptz, %(id)s::uuid))
         ORDER BY o.observed_at DESC, o.observation_id DESC
         LIMIT %(limit)s
    )
    SELECT p.observation_id::text, p.campaign_id::text, p.observed_at, p.provider,
           p.provider_version, p.predicate, p.value, p.polarity,
           ARRAY(
               SELECT e.evidence_id::text
                 FROM evidence e
                WHERE e.evidence_id = ANY(%(evidence)s::uuid[])
                  AND e.evidence_id = ANY(p.evidence_ids)
                  AND e.campaign_id = p.campaign_id AND e.job_id = p.scan_id
                  AND e.classification IN ('PUBLIC', 'INTERNAL')
                ORDER BY e.evidence_id
           ) AS evidence_ids
      FROM page p
     ORDER BY p.observed_at DESC, p.observation_id DESC
"""


@router.get(
    "/assets/{asset_id}/evidence-history",
    operation_id="getOperatorAssetEvidenceHistory",
    summary="Lịch sử quan sát tài sản theo quyền của người vận hành",
    responses={
        400: _ERROR_400,
        401: _ERROR_401,
        403: {"description": "Lỗi chuẩn (error.v2): thiếu quyền đọc chiến dịch"},
        404: {
            "description": "Lỗi chuẩn (error.v2): tài sản không có trong chiến dịch được cấp quyền"
        },
    },
)
def get_operator_asset_evidence_history(
    request: Request,
    response: Response,
    asset_id: str,
    grant: Annotated[EvidenceHistoryGrant, Depends(_require_evidence_history_grant)],
    db: ConnectionDep,
    cursor: Annotated[str | None, Query(min_length=1, max_length=512)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> EvidenceHistoryPage:
    _trace(request, response)
    response.headers["Cache-Control"] = "no-store"
    if not _is_id(asset_id):
        raise _not_found(asset_id)
    after = decode_cursor(cursor) if cursor is not None else None
    if after and (after[0].utcoffset() != timedelta(0) or cursor != encode_cursor(*after)):
        raise _bad_request("cursor is not one this endpoint issued", "/cursor")
    campaign_ids = [item.root for item in grant.campaign_ids]
    if (
        db.execute(
            "SELECT 1 FROM asset_campaign WHERE asset_id = %s"
            " AND campaign_id = ANY(%s::uuid[]) LIMIT 1",
            (asset_id, campaign_ids),
        ).fetchone()
        is None
    ):
        raise _not_found(asset_id)
    rows = db.execute(
        _EVIDENCE_HISTORY_SQL,
        {
            "asset": asset_id,
            "campaigns": campaign_ids,
            "time": after[0] if after else None,
            "id": after[1] if after else None,
            "limit": limit + 1,
            "evidence": [item.root for item in grant.evidence_ids],
        },
    ).fetchall()
    page = rows[:limit]
    next_cursor = (
        encode_cursor(page[-1]["observed_at"], page[-1]["observation_id"])
        if len(rows) > limit
        else None
    )
    for observation in page:
        observation["observed_at"] = observation["observed_at"].astimezone(UTC)
    return EvidenceHistoryPage.model_validate(
        {"asset_id": asset_id, "items": page, "next_cursor": next_cursor}
    )


def register(registry: RouterRegistry, *, prefix: str = API_PREFIX) -> RouterEntry:
    """Mount the asset graph router on an app registry (called by the app entrypoint)."""
    return registry.register("assets", router, prefix=prefix)
