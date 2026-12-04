"""`BuildContext`'s read model: what a session may know before it reasons (read-only, one shot).

`fetch_delta(campaign_id, cursor) -> ContextBundle` is the interface activity (interfaces §7). This
module is its M03 half: a set of read-only queries over the campaign's own rows (M01's targets,
M27's observations and assets, M05's `scan_job` status, M04's `model_usage` spend, M03's
`agent_session` count) that fills a `context-bundle.v2` document. Nothing here writes except the
ledger entries the session records elsewhere.

The completeness carriers are `services` (every open service) and `surface` (every host asset with
its discovery fact); the observation window is a recency digest (item 117). `surface.py` owns both
the map's construction and the one "needs work" definition the scripted policy shares.

Why the database and not only `graph.*`: M23's projection is the authoritative read path
(`contracts/interfaces/README.md` §ContextBundle), and the session prefers it -
`nodes.build_context` asks `graph.get_recent_observations` first and uses its typed output. Until
G1.4b wires M23 that call
answers `DEPENDENCY_MISSING`, so this read model is the honest fallback: it reads the same M27 rows
the projector would, records a `blocker` ledger entry saying the graph path is unavailable, and
keeps
the campaign runnable on the lab.

Every field a session puts in front of the model is either typed data or text that
`prompt.py` wraps as untrusted; a seed's raw value is the reason `Observation.untrusted` exists.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from aegis.common import service_names
from aegis.m03_agent import surface as surface_map

__all__ = [
    "CampaignContext",
    "ContextSource",
    "ContextSourceError",
    "MAX_SERVICES",
    "PostgresContextSource",
    "UNBOUNDED",
    "read_service_inventory",
]

#: `Budget.remaining_tokens`/`remaining_cost_usd` are plain numbers (M04); a policy that sets no
#: token or cost ceiling is expressed as this ceiling rather than as a zero budget.
UNBOUNDED = 1_000_000_000
#: context-bundle.v2 caps: 10..30 observations (design), 2000 chars of untrusted text per item.
MAX_OBSERVATIONS = 30
MAX_UNTRUSTED = 2000
MAX_SUMMARY = 1000
#: The complete open-service inventory carried beside the observation window: the agent selects
#: fingerprint/probe targets from it, so a cut observation window cannot drop a service. Over this
#: cap the session records a `CONTEXT_TRUNCATED` coverage limitation (M02 finalize refuses
#: `objective_met` for it).
MAX_SERVICES = 256


class ContextSourceError(RuntimeError):
    """The campaign the session was asked to work on cannot be read (missing or no policy)."""


@dataclass(frozen=True, slots=True)
class CampaignContext:
    """The read model one session builds its bundle from."""

    campaign_id: str
    objective_text: str
    policy_version: str
    policy: Mapping[str, Any]
    graph_revision: int
    #: M01 seed targets: [{"target_id", "kind", "raw_value", "canonical_key"}]
    targets: tuple[Mapping[str, Any], ...] = ()
    #: M27 observations (newest first): [{"observation_id", "subject", "predicate", "value",
    #: "revision", "confidence"}]
    observations: tuple[Mapping[str, Any], ...] = ()
    #: The campaign's complete open-service inventory with its fingerprint/probe coverage
    #: (`read_service_inventory`). Never derived from the observation window.
    services: tuple[Mapping[str, Any], ...] = ()
    #: How many open services exist; > len(services) means the inventory itself was cut.
    services_total: int = 0
    #: One row per host asset (`surface.build_surface`): the whole surface, including assets with
    #: no open service, and whether each was scanned at all. Never derived from the model.
    surface: tuple[Mapping[str, Any], ...] = ()
    #: How many host assets exist; > len(surface) means the map itself was cut.
    surface_total: int = 0
    #: M05 jobs of the campaign: [{"job_id", "capability", "status"}]
    jobs: tuple[Mapping[str, Any], ...] = ()
    spent_tokens: int = 0
    spent_cost_usd: float = 0.0
    sessions_used: int = 0
    idle_cycles: int = 0
    detail: dict[str, Any] = field(default_factory=dict)

    def budget_item(self, key: str, default: Any = None) -> Any:
        budget = self.policy.get("budget") or {}
        return budget.get(key, default) if isinstance(budget, Mapping) else default


class ContextSource(Protocol):
    """Read-only campaign view for one session (the `fetch_delta` seam)."""

    def load(self, campaign_id: str, *, cursor: int) -> CampaignContext: ...


class PostgresContextSource:
    """The read model over PostgreSQL; one connection, one transaction, read-only statements."""

    def __init__(self, connect: Any) -> None:
        self._connect = connect

    def load(self, campaign_id: str, *, cursor: int) -> CampaignContext:
        del cursor  # the caller passes the cursor to the graph query; the read model is current
        with self._connect() as conn, conn.transaction():
            conn.execute("SET TRANSACTION READ ONLY")
            campaign = conn.execute(
                """
                SELECT c.objective, c.current_policy_version, p.policy, c.scope_id
                  FROM campaign c
                  JOIN policy_snapshot p ON p.policy_version = c.current_policy_version
                 WHERE c.campaign_id = %s
                """,
                (campaign_id,),
            ).fetchone()
            if campaign is None:
                raise ContextSourceError(
                    f"campaign {campaign_id} does not exist or has no policy snapshot"
                )
            targets = conn.execute(
                """
                SELECT target_id, kind, raw_value, canonical_key
                  FROM campaign_target WHERE scope_id = %s
                 ORDER BY created_at, target_id
                """,
                (str(campaign["scope_id"]),),
            ).fetchall()
            observations = conn.execute(
                """
                SELECT o.observation_id, o.predicate, o.value, o.revision, o.confidence,
                       a.canonical_key AS subject
                  FROM observation o
                  JOIN asset a ON a.asset_id = o.subject_asset_id
                 WHERE o.campaign_id = %s
                 ORDER BY o.revision DESC, o.observed_at DESC
                 LIMIT %s
                """,
                (campaign_id, MAX_OBSERVATIONS),
            ).fetchall()
            revision = conn.execute(
                "SELECT coalesce(max(revision), 0) AS revision FROM graph_revision "
                "WHERE campaign_id = %s",
                (campaign_id,),
            ).fetchone()
            jobs = conn.execute(
                """
                SELECT job_id, capability, status, targets, error->>'code' AS error_code
                  FROM scan_job
                 WHERE campaign_id = %s ORDER BY created_at DESC, job_id DESC LIMIT 200
                """,
                (campaign_id,),
            ).fetchall()
            host_rows = conn.execute(
                """
                SELECT h.canonical_key AS key, h.kind, h.observations, h.last_revision, h.total,
                       j.job_id, j.status, j.error->>'code' AS error_code
                  FROM (
                        SELECT a.asset_id, a.canonical_key, a.kind,
                               count(o.observation_id) AS observations,
                               coalesce(max(o.revision), 0) AS last_revision,
                               count(*) OVER () AS total
                          FROM asset a
                          JOIN asset_campaign ac
                            ON ac.asset_id = a.asset_id AND ac.campaign_id = %s
                          LEFT JOIN observation o
                            ON o.subject_asset_id = a.asset_id AND o.campaign_id = %s
                         WHERE a.kind IN ('domain', 'ip')
                         GROUP BY a.asset_id, a.canonical_key, a.kind
                  ) h
                  LEFT JOIN LATERAL (
                        SELECT j.job_id, j.status, j.error
                          FROM scan_job j
                         WHERE j.campaign_id = %s
                           AND j.capability = ANY(%s)
                           AND (
                                h.canonical_key = ANY(j.targets)
                                OR EXISTS (
                                    SELECT 1
                                      FROM jsonb_array_elements(j.target_refs) AS ref
                                      JOIN campaign_target ct
                                        ON ct.target_id = (ref->>'seed_id')::uuid
                                     WHERE ct.canonical_key = h.canonical_key
                                )
                           )
                         ORDER BY j.created_at DESC, j.job_id DESC
                         LIMIT 1
                  ) j ON true
                 ORDER BY h.canonical_key
                 LIMIT %s
                """,
                (
                    campaign_id,
                    campaign_id,
                    campaign_id,
                    list(surface_map.DISCOVERY_CAPABILITIES),
                    surface_map.MAX_SURFACE,
                ),
            ).fetchall()
            services, services_total = read_service_inventory(conn, campaign_id)
            spend = conn.execute(
                """
                SELECT coalesce(sum(input_tokens + output_tokens), 0) AS tokens,
                       coalesce(sum(cost_usd), 0) AS cost
                  FROM model_usage WHERE campaign_id = %s
                """,
                (campaign_id,),
            ).fetchone()
            sessions = conn.execute(
                "SELECT count(*) AS n FROM agent_session WHERE campaign_id = %s", (campaign_id,)
            ).fetchone()
            idle = conn.execute(
                """
                SELECT kind FROM campaign_ledger
                 WHERE campaign_id = %s AND kind IN ('cycle_finished', 'idle_cycle')
                 ORDER BY seq DESC LIMIT 50
                """,
                (campaign_id,),
            ).fetchall()
        return CampaignContext(
            campaign_id=campaign_id,
            objective_text=str(campaign["objective"]),
            policy_version=str(campaign["current_policy_version"]),
            policy=dict(campaign["policy"] or {}),
            graph_revision=int(revision["revision"]) if revision else 0,
            targets=tuple(
                {
                    "target_id": str(row["target_id"]),
                    "kind": str(row["kind"]),
                    "raw_value": str(row["raw_value"]),
                    "canonical_key": (
                        None if row["canonical_key"] is None else str(row["canonical_key"])
                    ),
                }
                for row in targets
            ),
            observations=tuple(
                {
                    "observation_id": str(row["observation_id"]),
                    "subject": str(row["subject"]),
                    "predicate": str(row["predicate"]),
                    "value": row["value"],
                    "revision": int(row["revision"]),
                    "confidence": None if row["confidence"] is None else float(row["confidence"]),
                }
                for row in observations
            ),
            jobs=tuple(
                {
                    "job_id": str(row["job_id"]),
                    "capability": str(row["capability"]),
                    "status": str(row["status"]),
                    "targets": [str(item) for item in (row["targets"] or ())],
                    "error_code": None if row["error_code"] is None else str(row["error_code"]),
                }
                for row in jobs
            ),
            services=tuple(services),
            services_total=services_total,
            surface=tuple(
                surface_map.build_surface([_host_row(row) for row in host_rows], services)
            ),
            surface_total=int(host_rows[0]["total"]) if host_rows else 0,
            spent_tokens=int(spend["tokens"]) if spend else 0,
            spent_cost_usd=float(spend["cost"]) if spend else 0.0,
            sessions_used=int(sessions["n"]) if sessions else 0,
            idle_cycles=_trailing_idle(idle),
        )


def _host_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """One host asset as the map's `build_surface` takes it: its coverage facts, no services yet."""
    state, reason = surface_map.discovery_from_status(
        None if row["status"] is None else str(row["status"]),
        None if row["error_code"] is None else str(row["error_code"]),
    )
    host: dict[str, Any] = {
        "key": str(row["key"]),
        "kind": str(row["kind"]),
        "observations": int(row["observations"]),
        "last_revision": int(row["last_revision"]),
        "discovery": state,
    }
    if row["job_id"] is not None:
        host["discovery_job_id"] = str(row["job_id"])
    if reason is not None:
        host["discovery_reason"] = reason
    return host


#: The campaign's open services with their newest fingerprint/probe job, in one read. The lateral
#: joins are per service (not a newest-200 job list), so a service fingerprinted early in a long
#: campaign is still `done` at finalize. `read_service_inventory` is the only production read of
#: this inventory: M03 builds its bundle from it and M02's finalize decides the verdict from it.
SERVICE_INVENTORY_SQL = """
WITH latest_port AS (
    SELECT DISTINCT ON (o.subject_asset_id)
           o.subject_asset_id, o.value #>> '{}' AS value
      FROM observation o
     WHERE o.campaign_id = %s AND o.predicate = 'net.port_state'
     ORDER BY o.subject_asset_id, o.revision DESC, o.observed_at DESC,
              o.observation_id DESC
), latest_protocol AS (
    SELECT DISTINCT ON (o.subject_asset_id)
           o.subject_asset_id, o.value #>> '{}' AS value
      FROM observation o
     WHERE o.campaign_id = %s AND o.predicate = 'service.protocol'
     ORDER BY o.subject_asset_id, o.revision DESC,
              CASE WHEN o.value #>> '{}' = 'tcp' THEN 1 ELSE 0 END,
              o.observed_at DESC, o.observation_id DESC
)
SELECT a.canonical_key AS key,
       coalesce(lp.value, 'tcp') AS protocol,
       fp.job_id AS fingerprint_job_id, fp.status AS fingerprint_status,
       fp.error->>'code' AS fingerprint_error,
       pr.job_id AS probe_job_id, pr.status AS probe_status,
       pr.error->>'code' AS probe_error,
       tls.job_id AS tls_job_id, tls.status AS tls_status,
       tls.error->>'code' AS tls_error,
       count(*) OVER () AS total
  FROM latest_port lo
  JOIN asset a ON a.asset_id = lo.subject_asset_id
  LEFT JOIN latest_protocol lp ON lp.subject_asset_id = lo.subject_asset_id
  LEFT JOIN LATERAL (
        SELECT job_id, status, error
          FROM scan_job
         WHERE campaign_id = %s
           AND capability = 'service.fingerprint'
           AND a.canonical_key = ANY(targets)
         ORDER BY created_at DESC, job_id DESC
         LIMIT 1
  ) fp ON true
  LEFT JOIN LATERAL (
        SELECT job_id, status, error
          FROM scan_job
         WHERE campaign_id = %s
           AND capability = 'web.probe_http'
           AND a.canonical_key = ANY(targets)
         ORDER BY created_at DESC, job_id DESC
         LIMIT 1
  ) pr ON true
  LEFT JOIN LATERAL (
        SELECT job_id, status, error
          FROM scan_job
         WHERE campaign_id = %s
           AND capability = 'tls.fingerprint'
           AND a.canonical_key = ANY(targets)
         ORDER BY created_at DESC, job_id DESC
         LIMIT 1
  ) tls ON true
 WHERE lo.value = 'open'
 ORDER BY a.canonical_key
 LIMIT %s
"""


def read_service_inventory(
    connection: Any, campaign_id: str, *, limit: int = MAX_SERVICES
) -> tuple[list[dict[str, Any]], int]:
    """The campaign's open services with their fingerprint/probe coverage; `(services, total)`.

    Target selection must not come from the observation window (30 items): this inventory is every
    service whose newest `net.port_state` is `open`, its newest application protocol, and the newest
    `service.fingerprint` / `web.probe_http` job that names it (job `targets` are the service keys,
    so a result exists even when the tool emitted no observation, e.g. AJP):

    * `done`    - the newest job naming it SUCCEEDED (a result exists, even an empty one);
    * `pending` - that job is still QUEUED/VALIDATING/RUNNING (the policy waits, never re-queues);
    * `failed`  - it FAILED/CANCELLED; `reason` carries the `error.v2` code (or the status);
    * `none`    - no job ever named it: the policy must propose one (and finalize refuses
      `objective_met`, item 122).

    Item 171: the newest `tls.fingerprint` job naming the service is the `tls` state (same
    none/pending/done/failed mapping). It is not a finalize gate; the prompt uses it to keep a
    probed, named service actionable for the per-name TLS step.

    Item 137: a service whose address the campaign also knows by name carries `names` - the
    `dns:` assets whose current A/AAAA answer is that address (`common.service_names`, the same
    read M05 uses). A virtual-host probe is a (service, name) pair from that list; no other name
    is ever offered.

    The connection is either M03's read-only one or M20/M02's `dict_row` one; the statements are
    read-only and independent of the row factory. The inventory is capped at `MAX_SERVICES`; the
    caller compares `total` to detect it.
    """
    rows = connection.execute(
        SERVICE_INVENTORY_SQL,
        (campaign_id, campaign_id, campaign_id, campaign_id, campaign_id, limit),
    ).fetchall()
    # Item 137: the names the campaign resolved to each address, from the same read M05 uses to
    # validate a virtual-host probe. Attached per service so the agent can choose a (service, name)
    # pair without a second lookup path.
    names_by_address = service_names.current_names(connection, campaign_id)
    services: list[dict[str, Any]] = []
    for row in rows:
        fingerprint, fingerprint_reason = surface_map.discovery_from_status(
            None if row["fingerprint_status"] is None else str(row["fingerprint_status"]),
            None if row["fingerprint_error"] is None else str(row["fingerprint_error"]),
        )
        probe, probe_reason = surface_map.discovery_from_status(
            None if row["probe_status"] is None else str(row["probe_status"]),
            None if row["probe_error"] is None else str(row["probe_error"]),
        )
        tls, tls_reason = surface_map.discovery_from_status(
            None if row["tls_status"] is None else str(row["tls_status"]),
            None if row["tls_error"] is None else str(row["tls_error"]),
        )
        key = str(row["key"])
        item: dict[str, Any] = {
            "key": key,
            "protocol": str(row["protocol"] or "tcp")[:32],
            "fingerprint": fingerprint,
            "probe": probe,
        }
        names = service_names.names_for_service(key, names_by_address)
        if names:
            item["names"] = list(names)
        if row["fingerprint_job_id"] is not None:
            item["fingerprint_job_id"] = str(row["fingerprint_job_id"])
        if fingerprint_reason is not None:
            item["fingerprint_reason"] = fingerprint_reason[:200]
        if row["probe_job_id"] is not None:
            item["probe_job_id"] = str(row["probe_job_id"])
        if probe_reason is not None:
            item["probe_reason"] = probe_reason[:200]
        item["tls"] = tls
        if row["tls_job_id"] is not None:
            item["tls_job_id"] = str(row["tls_job_id"])
        if tls_reason is not None:
            item["tls_reason"] = tls_reason[:200]
        services.append(item)
    total = int(rows[0]["total"]) if rows else 0
    return services, total


def _trailing_idle(rows: list[Mapping[str, Any]]) -> int:
    """Consecutive idle cycles at the end of the campaign's ledger (newest first)."""
    count = 0
    for row in rows:
        if str(row["kind"]) != "idle_cycle":
            break
        count += 1
    return count
