"""Read-only invariant checks for the G2.4 soak (item 120 §4 C1-C16).

Every check answers one question about the campaigns of one run (`campaign.labels->>'soak_run'`)
from PostgreSQL, the API and the host, and returns a `Check` with a pass/fail and the measured
value. Nothing here writes: the SQL connection is opened read-only, and the API calls are GETs.

Thresholds are absolute; a violation is never repaired by this module. The driver records the list
and a non-canary failure makes the run's verdict `fail` - a soak that hides a duplicate proves
nothing (the 2026-11-24 soak ended with the projector dead and `errors: []`).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demo"))

import support  # noqa: E402 - the demo scripts' shared helpers, a sibling directory module

#: Leader decision (item 120): absolute disk thresholds on a host that is already 85 % used.
DISK_WARN_BYTES = 60 * 1024**3
DISK_FAIL_BYTES = 30 * 1024**3
#: Projector lag ceiling: one batch, from the G1.5c soak.
PROJECTOR_LAG_LIMIT = 1000
#: The projector's own cursor (`m23-projector#g<N>`). Its `#delta` emitter is another consumer of
#: the same generation and must not be read as one: `#g1#delta` is not an int.
PROJECTOR_CURSOR = re.compile(r"^m23-projector#g(\d+)$")
#: Absolute limits a stuck component may not cross.
QUEUED_STUCK_SECONDS = 600
RUNNING_STUCK_SECONDS = 1200
SESSION_STUCK_SECONDS = 900
CAMPAIGN_IDLE_STUCK_SECONDS = 1800
#: The live window's measured spend ceiling; the driver also stops creating live campaigns at 0.35.
SPEND_HARD_CAP_USD = 0.60
#: Dependency depth of the lab chain is <= 5; anything deeper is a shape change worth flagging.
MAX_DEPENDENCY_DEPTH = 6


@dataclass
class Check:
    id: str
    title: str
    ok: bool
    value: Any
    threshold: str
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Context:
    run_id: str
    live: bool = False
    repo: Path = support.REPO
    #: Names of the four dev containers, derived from the stack's own project. Empty when the
    #: environment does not name it: C13 reports that instead of probing another checkout's names.
    project: str = field(default_factory=lambda: os.environ.get("AEGIS_DEV_PROJECT", ""))
    recorded: dict[str, Any] = field(default_factory=dict)


def run_checks(conn: Any, context: Context) -> list[Check]:
    """Every check, even when one raises: a broken query is a failure line, not a crash."""
    collected: list[Check] = []
    for function in _CHECKS:
        try:
            collected.extend(function(conn, context))
        except Exception as error:  # noqa: BLE001 - the run records it and keeps going
            collected.append(
                Check(
                    id=f"{function.__name__.upper()}",
                    title=getattr(function, "__doc__", "").strip().splitlines()[0]
                    if getattr(function, "__doc__", None)
                    else function.__name__,
                    ok=False,
                    value=None,
                    threshold="check runs",
                    detail=f"{type(error).__name__}: {error}"[:500],
                )
            )
    return collected


# --- helpers ---------------------------------------------------------------------------------


def _one(conn: Any, sql: str, params: Sequence[Any] = ()) -> dict[str, Any]:
    row = conn.execute(sql, list(params)).fetchone()
    return dict(row) if row is not None else {}


def _n(conn: Any, sql: str, *params: Any) -> int:
    row = _one(conn, sql, params)
    return int(next(iter(row.values()))) if row else 0


def _run_campaigns(recursive: bool = False) -> str:
    """The CTE every check starts from; `%s` is the run id."""
    prefix = "WITH RECURSIVE" if recursive else "WITH"
    return (
        f"{prefix} soak AS (SELECT campaign_id, coalesce(labels->>'canary','') AS canary"
        " FROM aegis.campaign WHERE labels->>'soak_run' = %s)"
    )


def _api(path: str) -> Any:
    """One operator GET; `/healthz` is served outside `/api/v2`, everything else inside it."""
    suffix = path if path.startswith("/healthz") else f"/api/v2{path}"
    return support.api("GET", suffix, token=support.operator_token())


def _podman(*args: str) -> str:
    completed = subprocess.run(
        ["podman", *args], capture_output=True, text=True, timeout=60, check=False
    )
    return completed.stdout.strip() if completed.returncode == 0 else ""


# --- C0: counters (informational) -------------------------------------------------------


def c0_counters(conn: Any, context: Context) -> list[Check]:
    """C0 run counters: steps, campaigns, jobs and spend, as the gate counts them."""
    campaigns = _one(
        conn,
        _run_campaigns() + " SELECT count(*) AS campaigns,"
        " count(*) FILTER (WHERE k.status = 'COMPLETED') AS completed,"
        " count(*) FILTER (WHERE k.status = 'FAILED') AS failed,"
        " count(*) FILTER (WHERE k.status = 'CANCELLED') AS cancelled,"
        " count(*) FILTER (WHERE k.status IN ('RUNNING','WAITING','CREATED')) AS open"
        " FROM soak s JOIN aegis.campaign k USING (campaign_id)",
        (context.run_id,),
    )
    steps = _one(
        conn,
        _run_campaigns() + " SELECT coalesce(sum(s.steps_used),0) AS steps,"
        " count(*) FILTER (WHERE s.objective_id IS NOT NULL) AS planning_sessions,"
        " count(*) FILTER (WHERE s.objective_id IS NULL) AS assessment_sessions"
        " FROM soak c JOIN aegis.agent_session s USING (campaign_id)",
        (context.run_id,),
    )
    jobs = _one(
        conn,
        _run_campaigns() + " SELECT count(*) AS jobs,"
        " count(*) FILTER (WHERE j.status = 'SUCCEEDED') AS succeeded,"
        " count(*) FILTER (WHERE j.status = 'FAILED') AS failed"
        " FROM soak c JOIN aegis.scan_job j USING (campaign_id)",
        (context.run_id,),
    )
    spend = _one(
        conn,
        _run_campaigns() + " SELECT coalesce(sum(m.cost_usd),0) AS cost_usd, count(*) AS calls"
        " FROM soak c JOIN aegis.model_usage m USING (campaign_id)",
        (context.run_id,),
    )
    value = {
        "campaigns": int(campaigns.get("campaigns", 0)),
        "campaigns_completed": int(campaigns.get("completed", 0)),
        "campaigns_failed": int(campaigns.get("failed", 0)),
        "campaigns_cancelled": int(campaigns.get("cancelled", 0)),
        "campaigns_open": int(campaigns.get("open", 0)),
        "steps": int(steps.get("steps", 0)),
        "planning_sessions": int(steps.get("planning_sessions", 0)),
        "assessment_sessions": int(steps.get("assessment_sessions", 0)),
        "jobs": int(jobs.get("jobs", 0)),
        "jobs_succeeded": int(jobs.get("succeeded", 0)),
        "jobs_failed": int(jobs.get("failed", 0)),
        "model_calls": int(spend.get("calls", 0)),
        "cost_usd": round(float(spend.get("cost_usd", 0.0)), 6),
    }
    return [Check("C0", "run counters (informational)", True, value, "n/a")]


# --- C1: duplicate work -----------------------------------------------------------------


@dataclass(frozen=True)
class JobRow:
    """One `scan_job` row as C1 needs it: identity, grouping and the signed target list."""

    job_id: str
    campaign_id: str
    capability: str
    provider: str
    status: str
    targets: tuple[str, ...]


#: A job that can still be a duplicate: failed/cancelled work may be retried, and a transient state
#: (VALIDATING/DISPATCHED/COLLECTING) is the same attempt moving.
DUPLICATE_CAPABLE_STATUSES = frozenset({"QUEUED", "RUNNING", "SUCCEEDED"})


def overlapping_job_pairs(rows: Iterable[JobRow]) -> list[tuple[str, str]]:
    """Two non-failed jobs of one campaign/capability/provider that share at least one target.

    The 2026-12-01 C1 violation was a false positive: the live model ran naabu, fingerprintx and
    httpx twice in one campaign, each on *disjoint* targets (an incremental scan), and the old rule
    counted any repeat of a capability as a duplicate. A duplicate is the same work twice, so the
    target sets must intersect; two providers of one capability (`vuln.scan_artifact`) and a retry
    after a failure are different work by design.
    """
    groups: dict[tuple[str, str, str], list[JobRow]] = {}
    for row in rows:
        if row.status not in DUPLICATE_CAPABLE_STATUSES:
            continue
        groups.setdefault((row.campaign_id, row.capability, row.provider), []).append(row)
    pairs: list[tuple[str, str]] = []
    for group in groups.values():
        for index, first in enumerate(group):
            first_targets = set(first.targets)
            for second in group[index + 1 :]:
                if first_targets & set(second.targets):
                    pairs.append((first.job_id, second.job_id))
    return pairs


def c1_duplicate_jobs(conn: Any, context: Context) -> list[Check]:
    """C1 no duplicate campaign/job, no duplicate fingerprint/asset, no overlapping work."""
    job_rows = [
        JobRow(
            job_id=str(row["job_id"]),
            campaign_id=str(row["campaign_id"]),
            capability=str(row["capability"]),
            provider=str(row["provider"]),
            status=str(row["status"]),
            targets=tuple(str(target) for target in (row["targets"] or ())),
        )
        for row in support.rows(
            conn,
            _run_campaigns()
            + " SELECT j.job_id, j.campaign_id, j.capability, j.provider, j.status, j.targets"
            " FROM soak c JOIN aegis.scan_job j USING (campaign_id)",
            (context.run_id,),
        )
    ]
    overlaps = overlapping_job_pairs(job_rows)
    overlapping_campaigns = {pair[0] for pair in overlaps}
    fingerprints = _n(
        conn,
        "SELECT count(*) AS n FROM ("
        " SELECT job_fingerprint FROM aegis.scan_job GROUP BY 1 HAVING count(*) > 1) d",
    )
    assets = _n(
        conn,
        "SELECT count(*) AS n FROM ("
        " SELECT canonical_key FROM aegis.asset GROUP BY 1 HAVING count(*) > 1) d",
    )
    campaigns = _n(
        conn,
        "SELECT count(*) AS n FROM ("
        " SELECT labels->>'index' AS index FROM aegis.campaign"
        " WHERE labels->>'soak_run' = %s GROUP BY 1 HAVING count(*) > 1) d",
        context.run_id,
    )
    ok = not overlaps and fingerprints == 0 and assets == 0 and campaigns == 0
    return [
        Check(
            "C1",
            "no duplicate campaign/job (overlapping targets), no duplicate fingerprint/asset",
            ok,
            {
                "overlapping_job_pairs": len(overlaps),
                "overlapping_campaigns": len(overlapping_campaigns),
                "overlapping_examples": [
                    {"first": pair[0], "second": pair[1]} for pair in overlaps[:5]
                ],
                "duplicate_campaign_indexes": campaigns,
                "fingerprint_groups": fingerprints,
                "asset_key_groups": assets,
            },
            "0 pairs; 0 / 0 / 0",
        )
    ]


# --- C2: one result per job -------------------------------------------------------------


def c2_result_duplicates(conn: Any, context: Context) -> list[Check]:
    """C2 every SUCCEEDED job has exactly one ingested envelope.

    Set-based on purpose: the first version counted the inbox with a correlated subquery, and
    `ingestion_inbox` has no index on `job_id` (the product never looks an envelope up by job), so
    PostgreSQL scanned the whole inbox once per SUCCEEDED job. At ~7,250 jobs that crossed the
    checker's 20 s statement timeout (2026-12-07T00:55:38Z, a check defect that halted the soak,
    not a product failure: the same query run to completion answered 0). One GROUP BY over the
    inbox (24 ms) replaces N scans.
    """
    wrong = _n(
        conn,
        _run_campaigns()
        + " , jobs AS (SELECT j.job_id FROM soak c JOIN aegis.scan_job j USING (campaign_id)"
        "             WHERE j.status = 'SUCCEEDED'),"
        " envelopes AS (SELECT job_id, count(*) AS n FROM aegis.ingestion_inbox GROUP BY job_id)"
        " SELECT count(*) AS n FROM jobs"
        " LEFT JOIN envelopes i USING (job_id)"
        " WHERE coalesce(i.n, 0) <> 1",
        context.run_id,
    )
    return [
        Check(
            "C2",
            "exactly one envelope per SUCCEEDED job",
            wrong == 0,
            {"jobs_with_wrong_envelopes": wrong},
            "0",
        )
    ]


# --- C3/C4: provenance ------------------------------------------------------------------


def c3_observation_provenance(conn: Any, context: Context) -> list[Check]:
    """C3 no observation cites evidence that does not exist."""
    dangling = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.observation o USING (campaign_id)"
        " WHERE EXISTS (SELECT 1 FROM unnest(o.evidence_ids) e"
        "               WHERE NOT EXISTS (SELECT 1 FROM aegis.evidence v"
        "                                  WHERE v.evidence_id = e))",
        context.run_id,
    )
    empty = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.observation o USING (campaign_id)"
        " WHERE cardinality(o.evidence_ids) = 0",
        context.run_id,
    )
    return [
        Check(
            "C3",
            "observation evidence ids resolve (empty ids are counted, seeds are legitimate)",
            dangling == 0,
            {"dangling_evidence_refs": dangling, "observations_without_evidence": empty},
            "0 dangling",
        )
    ]


def c4_finding_provenance(conn: Any, context: Context) -> list[Check]:
    """C4 every finding has a source, every source's evidence exists, every job kept its raw."""
    no_source = _n(
        conn,
        _run_campaigns() + " SELECT count(*) AS n FROM soak c JOIN aegis.finding f"
        " ON f.first_campaign_id = c.campaign_id"
        " WHERE NOT EXISTS (SELECT 1 FROM aegis.finding_source s"
        "                   WHERE s.finding_id = f.finding_id)",
        context.run_id,
    )
    dangling = _n(
        conn,
        _run_campaigns() + " SELECT count(*) AS n FROM soak c JOIN aegis.finding f"
        " ON f.first_campaign_id = c.campaign_id"
        " JOIN aegis.finding_source s ON s.finding_id = f.finding_id"
        " WHERE EXISTS (SELECT 1 FROM unnest(s.evidence_ids) e"
        "               WHERE NOT EXISTS (SELECT 1 FROM aegis.evidence v"
        "                                  WHERE v.evidence_id = e))",
        context.run_id,
    )
    no_evidence = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.scan_job j USING (campaign_id)"
        " WHERE j.status = 'SUCCEEDED'"
        "   AND NOT EXISTS (SELECT 1 FROM aegis.evidence e WHERE e.job_id = j.job_id)",
        context.run_id,
    )
    ok = no_source == 0 and dangling == 0 and no_evidence == 0
    return [
        Check(
            "C4",
            "findings have sources, sources' evidence exists, SUCCEEDED jobs kept evidence",
            ok,
            {
                "findings_without_source": no_source,
                "dangling_source_evidence": dangling,
                "succeeded_jobs_without_evidence": no_evidence,
            },
            "0 / 0 / 0",
        )
    ]


# --- C5/C6: dependency order ------------------------------------------------------------


def c5_dependency_order(conn: Any, context: Context) -> list[Check]:
    """C5 a job is dispatched only after its predecessor SUCCEEDED; no cross-campaign edge."""
    early = _n(
        conn,
        _run_campaigns() + " , d AS (SELECT jd.job_id, jd.depends_on_job_id FROM soak c"
        "           JOIN aegis.job_dependency jd USING (campaign_id)),"
        " fd AS (SELECT job_id, min(created_at) AS at FROM aegis.job_status_change"
        "        WHERE to_status IN ('DISPATCHED','RUNNING') GROUP BY 1),"
        " p AS (SELECT job_id, min(created_at) FILTER (WHERE to_status = 'SUCCEEDED') AS ok_at"
        "       FROM aegis.job_status_change GROUP BY 1)"
        " SELECT count(*) AS n FROM d JOIN fd ON fd.job_id = d.job_id"
        " LEFT JOIN p ON p.job_id = d.depends_on_job_id"
        " WHERE p.ok_at IS NULL OR fd.at < p.ok_at",
        context.run_id,
    )
    cross = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.job_dependency jd USING (campaign_id)"
        " JOIN aegis.scan_job child ON child.job_id = jd.job_id"
        " JOIN aegis.scan_job parent ON parent.job_id = jd.depends_on_job_id"
        " WHERE child.campaign_id <> parent.campaign_id",
        context.run_id,
    )
    depth = _one(
        conn,
        _run_campaigns(recursive=True)
        + " , edges AS (SELECT jd.job_id, jd.depends_on_job_id FROM soak c"
        "               JOIN aegis.job_dependency jd USING (campaign_id)),"
        " walk AS (SELECT job_id AS start_id, depends_on_job_id AS node, 1 AS depth FROM edges"
        "          UNION ALL"
        "          SELECT w.start_id, e.depends_on_job_id, w.depth + 1"
        "          FROM walk w JOIN edges e ON e.job_id = w.node WHERE w.depth < 10)"
        " SELECT coalesce(max(depth), 0) AS n FROM walk",
        (context.run_id,),
    )
    deepest = int(depth.get("n", 0))
    ok = early == 0 and cross == 0 and deepest <= MAX_DEPENDENCY_DEPTH
    return [
        Check(
            "C5",
            "no dispatch before the predecessor succeeded; no cross-campaign edge",
            ok,
            {
                "dispatched_before_predecessor": early,
                "cross_campaign_edges": cross,
                "max_dependency_depth": deepest,
            },
            f"0 / 0 / depth <= {MAX_DEPENDENCY_DEPTH}",
        )
    ]


def c6_wait_reasons(conn: Any, context: Context) -> list[Check]:
    """C6 a QUEUED job whose predecessor has not succeeded carries a wait reason."""
    missing = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.scan_job j USING (campaign_id)"
        " WHERE j.status = 'QUEUED' AND j.wait_reason IS NULL"
        "   AND EXISTS (SELECT 1 FROM aegis.job_dependency d"
        "               JOIN aegis.scan_job p ON p.job_id = d.depends_on_job_id"
        "               WHERE d.job_id = j.job_id AND p.status <> 'SUCCEEDED')",
        context.run_id,
    )
    return [
        Check(
            "C6",
            "waiting jobs name why they wait",
            missing == 0,
            {"queued_without_wait_reason": missing},
            "0",
        )
    ]


# --- C7/C8: stuck states ----------------------------------------------------------------


def c7_stuck_jobs(conn: Any, context: Context) -> list[Check]:
    """C7 no job sits beyond its ceiling (a job waiting on a failed predecessor is honest)."""
    stuck = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.scan_job j USING (campaign_id)"
        " WHERE c.canary NOT IN ('missing-input','denied-target')"
        "   AND j.status IN ('QUEUED','VALIDATING','DISPATCHED','RUNNING','COLLECTING')"
        "   AND now() - coalesce(j.started_at, j.created_at) > CASE"
        "        WHEN j.status IN ('QUEUED','VALIDATING') THEN (%s * interval '1 second')"
        "        ELSE (%s * interval '1 second') END"
        "   AND NOT (j.status = 'QUEUED' AND EXISTS ("
        "        SELECT 1 FROM aegis.job_dependency d"
        "        JOIN aegis.scan_job p ON p.job_id = d.depends_on_job_id"
        "        WHERE d.job_id = j.job_id AND p.status IN ('FAILED','CANCELLED')))",
        context.run_id,
        QUEUED_STUCK_SECONDS,
        RUNNING_STUCK_SECONDS,
    )
    return [
        Check(
            "C7",
            "no job stuck past its ceiling",
            int(stuck) == 0,
            {"stuck_jobs": int(stuck)},
            f"0 ({QUEUED_STUCK_SECONDS}s queued / {RUNNING_STUCK_SECONDS}s running)",
        )
    ]


def c8_stuck_sessions_and_campaigns(conn: Any, context: Context) -> list[Check]:
    """C8 no stuck session, no silent campaign, no PAUSED without a reason."""
    sessions = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.agent_session s USING (campaign_id)"
        " WHERE s.status = 'RUNNING' AND now() - s.started_at > (%s * interval '1 second')",
        context.run_id,
        SESSION_STUCK_SECONDS,
    )
    silent = _n(
        conn,
        _run_campaigns() + " , last AS (SELECT campaign_id, max(created_at) AS at"
        "             FROM aegis.campaign_status_change GROUP BY 1),"
        " open_jobs AS (SELECT campaign_id, count(*) AS n FROM aegis.scan_job"
        "               WHERE status NOT IN ('SUCCEEDED','FAILED','CANCELLED') GROUP BY 1),"
        " open_sessions AS (SELECT campaign_id, count(*) AS n FROM aegis.agent_session"
        "                   WHERE status = 'RUNNING' GROUP BY 1)"
        " SELECT count(*) AS n FROM soak s JOIN aegis.campaign k USING (campaign_id)"
        " LEFT JOIN last l USING (campaign_id)"
        " LEFT JOIN open_jobs j USING (campaign_id)"
        " LEFT JOIN open_sessions x USING (campaign_id)"
        " WHERE k.status IN ('RUNNING','WAITING')"
        "   AND now() - coalesce(l.at, k.started_at, k.created_at) > (%s * interval '1 second')"
        "   AND coalesce(j.n, 0) = 0 AND coalesce(x.n, 0) = 0",
        context.run_id,
        CAMPAIGN_IDLE_STUCK_SECONDS,
    )
    paused = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.campaign k USING (campaign_id)"
        " WHERE k.status = 'PAUSED' AND k.status_reason IS NULL",
        context.run_id,
    )
    ok = sessions == 0 and silent == 0 and paused == 0
    return [
        Check(
            "C8",
            "no stuck session, no campaign idle while RUNNING/WAITING, PAUSED names a reason",
            ok,
            {
                "stuck_sessions": sessions,
                "silent_campaigns": silent,
                "paused_without_reason": paused,
            },
            "0 / 0 / 0",
        )
    ]


# --- C9/C10: ledger, usage, policy limits ----------------------------------------------


def c9_ledger_consistency(conn: Any, context: Context) -> list[Check]:
    """C9 one budget ledger row per assessment session, equal to its recorded model usage."""
    missing = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.agent_session s USING (campaign_id)"
        " WHERE s.objective_id IS NULL"
        "   AND (SELECT count(*) FROM aegis.campaign_ledger l"
        "        WHERE l.campaign_id = s.campaign_id AND l.kind = 'budget'"
        "          AND l.payload->>'session_id' = s.session_id::text) <> 1",
        context.run_id,
    )
    mismatch = _n(
        conn,
        _run_campaigns() + " , sess AS (SELECT s.session_id, s.campaign_id,"
        "   coalesce((SELECT sum(m.input_tokens + m.output_tokens) FROM aegis.model_usage m"
        "             WHERE m.session_id = s.session_id), 0) AS tokens,"
        "   coalesce((SELECT sum(m.cost_usd) FROM aegis.model_usage m"
        "             WHERE m.session_id = s.session_id), 0)::numeric AS cost"
        "   FROM soak c JOIN aegis.agent_session s USING (campaign_id)"
        "   WHERE s.objective_id IS NULL)"
        " SELECT count(*) AS n FROM sess s JOIN aegis.campaign_ledger l"
        "   ON l.campaign_id = s.campaign_id AND l.kind = 'budget'"
        "  AND l.payload->>'session_id' = s.session_id::text"
        " WHERE (l.payload->>'sent_tokens')::bigint <> s.tokens"
        "    OR abs((l.payload->>'sent_cost_usd')::numeric - s.cost) > 0.000001",
        context.run_id,
    )
    orphans = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.model_usage m USING (campaign_id)"
        " LEFT JOIN aegis.agent_session s USING (session_id) WHERE s.session_id IS NULL",
        context.run_id,
    )
    ok = missing == 0 and mismatch == 0 and orphans == 0
    return [
        Check(
            "C9",
            "assessment sessions: exactly one budget row matching recorded usage; no orphan usage",
            ok,
            {
                "sessions_with_wrong_budget_rows": missing,
                "amount_mismatches": mismatch,
                "usage_without_session": orphans,
            },
            "0 / 0 / 0",
        )
    ]


def c10_policy_limits(conn: Any, context: Context) -> list[Check]:
    """C10 no campaign exceeded its policy's job or planning-session cap."""
    jobs = _n(
        conn,
        _run_campaigns() + " SELECT count(*) AS n FROM ("
        " SELECT j.campaign_id FROM soak c JOIN aegis.scan_job j USING (campaign_id)"
        " GROUP BY 1 HAVING count(*) > 20) d",
        context.run_id,
    )
    sessions = _n(
        conn,
        _run_campaigns() + " SELECT count(*) AS n FROM ("
        " SELECT s.campaign_id FROM soak c JOIN aegis.agent_session s USING (campaign_id)"
        " WHERE s.objective_id IS NOT NULL GROUP BY 1 HAVING count(*) > 20) d",
        context.run_id,
    )
    return [
        Check(
            "C10",
            "no campaign over max_jobs/max_agent_sessions (20 in this workload)",
            jobs == 0 and sessions == 0,
            {"campaigns_over_jobs": jobs, "campaigns_over_sessions": sessions},
            "0 / 0",
        )
    ]


# --- C11: graph and projector -----------------------------------------------------------


#: The edge types `aegis.relationship` owns (`m23_graph/contract.RELATIONSHIP_TYPES`). The graph
#: also holds `HAS_FINDING`/`SUPPORTED_BY` (finding template) and `AFFECTED_BY` (M20 candidates),
#: which have no `relationship` row, so counting every edge compares two different things - that is
#: how the first smoke run "found" 70 graph edges against 58 PG rows.
RELATIONSHIP_EDGE_TYPES = (
    "SUBDOMAIN_OF",
    "RESOLVES_TO",
    "EXPOSES",
    "SERVES",
    "HAS_ENDPOINT",
    "HAS_ARTIFACT",
    "CONTAINS_PACKAGE",
    "DISCOVERED_FROM",
    "SNAPSHOT_OF",
    "ALIAS_OF",
)


def c11_graph_and_projection(conn: Any, context: Context) -> list[Check]:
    """C11 the graph holds what PostgreSQL holds and the projector keeps up with the outbox."""
    head = _n(conn, "SELECT coalesce(max(seq), 0) AS n FROM aegis.outbox_event")
    rows = support.rows(
        conn,
        "SELECT consumer, last_seq FROM aegis.consumer_cursor"
        " WHERE consumer LIKE %s ORDER BY consumer",
        ("m23-projector#%",),
    )
    generations = {
        int(match.group(1)): int(row["last_seq"])
        for row in rows
        if (match := PROJECTOR_CURSOR.match(str(row["consumer"])))
    }
    generation = max(generations) if generations else None
    cursor = generations.get(generation) if generation is not None else None
    lag = None if cursor is None else head - cursor
    pg_assets = _n(conn, "SELECT count(*) AS n FROM aegis.asset")
    pg_edges = _n(conn, "SELECT count(*) AS n FROM aegis.relationship WHERE valid_to IS NULL")
    types = ", ".join(f"'{name}'" for name in RELATIONSHIP_EDGE_TYPES)
    graph, graph_error = _graph_counts(types)
    graph_assets = graph.get("assets", -1)
    graph_edges = graph.get("edges", -1)
    graph_findings = graph.get("findings", -1)
    pg_findings = _n(conn, "SELECT count(*) AS n FROM aegis.finding")
    # Exact equality is only meaningful once the projector reached the head: while it has work
    # left, `lag` itself is the measurement (the first check round of a fresh stack is one batch
    # behind and that is not a mismatch).
    caught_up = lag == 0
    ok = (
        graph_error is None
        and lag is not None
        and lag <= PROJECTOR_LAG_LIMIT
        and (
            not caught_up
            or (
                graph_assets == pg_assets
                and graph_edges == pg_edges
                and graph_findings == pg_findings
            )
        )
    )
    return [
        Check(
            "C11",
            "graph == PostgreSQL (assets, open edges) and projector lag bounded",
            ok,
            {
                "projector_generation": f"m23-projector#g{generation}" if generation else None,
                "outbox_head": head,
                "projector_cursor": cursor,
                "projector_lag": lag,
                "postgres_assets": pg_assets,
                "graph_assets": graph_assets,
                "postgres_open_edges": pg_edges,
                "graph_edges": graph_edges,
                "postgres_findings": pg_findings,
                "graph_has_finding": graph_findings,
            },
            f"lag <= {PROJECTOR_LAG_LIMIT}, assets/edges/findings equal",
            "" if graph_error is None else f"graph read failed: {graph_error}"[:300],
        )
    ]


def _graph_counts(edge_types: str) -> tuple[dict[str, int], str | None]:
    """The three graph counts in ONE Bolt round-trip, or the read error.

    The first version ran three `podman exec cypher-shell` calls (3.2 s each on this host: the JVM
    CLI's startup dominates a 30-asset graph) and took 9.7 s per round. The checks already have the
    connection settings in the environment (`run-local.env`), so they use the driver the stack
    itself uses: the whole round-trip is now ~60 ms.
    """
    cypher = (
        "CALL () { MATCH (a:Asset) RETURN count(a) AS assets } "
        f"CALL () {{ MATCH ()-[r]->() WHERE type(r) IN [{edge_types}] RETURN count(r) AS edges }} "
        "CALL () { MATCH ()-[r:HAS_FINDING]->() RETURN count(r) AS findings } "
        "RETURN assets, edges, findings"
    )
    try:
        from neo4j import GraphDatabase  # noqa: PLC0415 - only this check reads the graph

        uri = os.environ.get("AEGIS_NEO4J_URI", "")
        password = os.environ.get("AEGIS_NEO4J_PASSWORD", "")
        if not uri or not password:
            raise RuntimeError("AEGIS_NEO4J_URI/AEGIS_NEO4J_PASSWORD are not set")
        user = os.environ.get("AEGIS_NEO4J_USER", "neo4j")
        with GraphDatabase.driver(uri, auth=(user, password)) as driver:
            with driver.session() as session:
                record = session.run(cypher).single()
        if record is None:  # pragma: no cover - the three counts always return one row
            return {}, "graph returned no row"
        return (
            {
                "assets": int(record["assets"]),
                "edges": int(record["edges"]),
                "findings": int(record["findings"]),
            },
            None,
        )
    except Exception as error:  # noqa: BLE001 - a graph that cannot be read is a mismatch
        return {}, f"{type(error).__name__}: {error}"[:300]


# --- C12: honesty canaries ---------------------------------------------------------------


def c12_canaries(conn: Any, context: Context) -> list[Check]:
    """C12 every finished canary shows its expected truthful outcome."""
    seen = _one(
        conn,
        _run_campaigns() + " SELECT count(*) FILTER (WHERE c.canary = 'empty') AS empty,"
        " count(*) FILTER (WHERE c.canary = 'missing-input') AS missing_input,"
        " count(*) FILTER (WHERE c.canary = 'denied-target') AS denied_target"
        " FROM soak c JOIN aegis.campaign k USING (campaign_id)"
        " WHERE k.status IN ('COMPLETED','FAILED','CANCELLED')",
        (context.run_id,),
    )
    empty_bad = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.campaign k USING (campaign_id)"
        " WHERE c.canary = 'empty' AND k.status IN ('COMPLETED','FAILED','CANCELLED')"
        "   AND NOT EXISTS (SELECT 1 FROM aegis.scan_job j"
        "                   WHERE j.campaign_id = c.campaign_id"
        "                     AND j.capability = 'network.discover_services'"
        "                     AND j.status = 'SUCCEEDED')",
        context.run_id,
    )
    empty_findings = _n(
        conn,
        _run_campaigns() + " SELECT count(*) AS n FROM soak c"
        " JOIN aegis.finding f ON f.first_campaign_id = c.campaign_id"
        " WHERE c.canary = 'empty'",
        context.run_id,
    )
    missing_bad = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.campaign k USING (campaign_id)"
        " WHERE c.canary = 'missing-input' AND k.status IN ('COMPLETED','FAILED','CANCELLED')"
        "   AND NOT EXISTS (SELECT 1 FROM aegis.scan_job j"
        "                   WHERE j.campaign_id = c.campaign_id AND j.status = 'FAILED'"
        "                     AND j.error->>'code' = 'DEPENDENCY_MISSING')",
        context.run_id,
    )
    denied_bad = _n(
        conn,
        _run_campaigns()
        + " SELECT count(*) AS n FROM soak c JOIN aegis.campaign k USING (campaign_id)"
        " WHERE c.canary = 'denied-target' AND k.status IN ('COMPLETED','FAILED','CANCELLED')"
        "   AND NOT EXISTS (SELECT 1 FROM aegis.policy_decision d"
        "                   WHERE d.campaign_id = c.campaign_id"
        "                     AND d.error->>'code' IN"
        "                         ('OUT_OF_SCOPE','POLICY_DENIED','target_denied','TARGET_EXCLUDED',"
        "                          'target_out_of_scope','capability_denied'))"
        "   AND NOT EXISTS (SELECT 1 FROM aegis.campaign_ledger l"
        "                   WHERE l.campaign_id = c.campaign_id AND l.kind = 'blocker')",
        context.run_id,
    )
    bad = empty_bad + empty_findings + missing_bad + denied_bad
    value = {
        "empty": int(seen.get("empty", 0)),
        "missing_input": int(seen.get("missing_input", 0)),
        "denied_target": int(seen.get("denied_target", 0)),
        "unexpected_outcome": bad,
    }
    return [
        Check(
            "C12",
            "honesty canaries: empty scan finds nothing, missing input fails loudly, denial shown",
            bad == 0,
            value,
            "0 unexpected outcomes (and >= 1 of each kind per day, reported)",
        )
    ]


# --- C13: stack and host -----------------------------------------------------------------


def c13_stack_health(conn: Any, context: Context) -> list[Check]:
    """C13 every stack component alive, the API healthy, the host above its absolute limits."""
    components = support.components()
    rss_mb: dict[str, float] = {}
    for item in components:
        if item.pid and item.alive:
            try:
                rss_mb[item.name] = round(support.rss_kb(item.pid) / 1024.0, 1)
            except Exception:  # noqa: BLE001 - a vanished pid is already a dead component
                pass
    dead = [f"{item.name}: {item.problem}" for item in components if not item.alive]
    containers: dict[str, str] = {}
    if not context.project:
        problems_project = ["AEGIS_DEV_PROJECT is not set: container liveness was not checked"]
    else:
        problems_project = []
    for name in ("pg", "neo4j", "seaweedfs", "temporal") if context.project else ():
        container = f"{context.project}-{name}"
        running = _podman("inspect", "--format", "{{.State.Running}} {{.State.Pid}}", container)
        state, _, pid = running.partition(" ")
        if state != "true":
            containers[container] = "not running"
            continue
        alive = bool(pid) and pid != "0" and Path(f"/proc/{pid}").exists()
        containers[container] = "alive" if alive else f"DEAD (pid {pid} gone)"
    healthz: dict[str, Any] = {}
    try:
        healthz = _api("/healthz")
    except Exception as error:  # noqa: BLE001
        healthz = {"error": f"{type(error).__name__}: {error}"}
    usage = shutil.disk_usage(context.repo)
    free = usage.free
    meminfo = _meminfo()
    load = os.getloadavg()[0] if hasattr(os, "getloadavg") else 0.0
    cpus = os.cpu_count() or 1
    problems: list[str] = (
        list(dead)
        + problems_project
        + [f"{name}: {state}" for name, state in containers.items() if state != "alive"]
    )
    if "error" in healthz:
        problems.append(f"healthz: {healthz['error']}")
    if free < DISK_FAIL_BYTES:
        problems.append(f"host free {free / 1024**3:.1f} GiB < 30 GiB")
    if meminfo["available_kb"] * 1024 < 6 * 1024**3:
        problems.append(f"memory available {meminfo['available_kb'] / 1024**2:.1f} GiB < 6 GiB")
    if load > 1.5 * cpus:
        problems.append(f"load1 {load:.1f} over 1.5 x {cpus} CPUs")
    value = {
        "components": {item.name: (item.problem or "alive") for item in components},
        "containers": containers,
        "healthz": {key: healthz.get(key) for key in ("status", "model") if key in healthz},
        "rss_mb": rss_mb,
        "disk_free_gib": round(free / 1024**3, 1),
        "disk_warn": free < DISK_WARN_BYTES,
        "memory_available_gib": round(meminfo["available_kb"] / 1024**2, 1),
        "load1": round(load, 2),
    }
    return [
        Check(
            "C13",
            "stack components/containers alive; API healthy; host disk, memory and load in limits",
            not problems,
            value,
            "no dead component; disk >= 30 GiB (warn < 60); memory >= 6 GiB; load1 <= 1.5x CPUs",
            "; ".join(problems)[:500],
        )
    ]


def _meminfo() -> dict[str, int]:
    values: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            name, _, rest = line.partition(":")
            if name in {"MemAvailable", "MemTotal"}:
                values[name] = int(rest.strip().split()[0])
    except OSError:
        pass
    return {
        "available_kb": values.get("MemAvailable", 0),
        "total_kb": values.get("MemTotal", 0),
    }


# --- C14: database hygiene ---------------------------------------------------------------


def c14_database_hygiene(conn: Any, context: Context) -> list[Check]:
    """C14 no idle-in-transaction blocker, no long transaction, connections and growth bounded."""
    idle = _n(
        conn,
        "SELECT count(*) AS n FROM pg_stat_activity"
        " WHERE state IN ('idle in transaction', 'idle in transaction (aborted)')"
        "   AND now() - state_change > interval '60 seconds'",
    )
    long_running = _n(
        conn,
        "SELECT count(*) AS n FROM pg_stat_activity"
        " WHERE state = 'active' AND now() - query_start > interval '300 seconds'"
        "   AND position('pg_stat_activity' in query) = 0",
    )
    max_connections = _n(conn, "SELECT current_setting('max_connections')::int AS n")
    connections = _n(conn, "SELECT count(*) AS n FROM pg_stat_activity")
    dead = _n(
        conn,
        "SELECT coalesce(sum(n_dead_tup), 0)::bigint AS n FROM pg_stat_user_tables"
        " WHERE schemaname = 'aegis'",
    )
    size = _n(conn, "SELECT pg_database_size(current_database()) AS n")
    problems = []
    if idle:
        problems.append(f"{idle} idle-in-transaction > 60 s")
    if long_running:
        problems.append(f"{long_running} query > 300 s")
    if connections > 0.8 * max_connections:
        problems.append(f"{connections}/{max_connections} connections")
    value = {
        "idle_in_transaction": idle,
        "long_running_queries": long_running,
        "connections": connections,
        "max_connections": max_connections,
        "dead_tuples": dead,
        "database_bytes": size,
    }
    return [
        Check(
            "C14",
            "no transaction holds the watermark open; connections and DB size bounded",
            not problems,
            value,
            "0 idle-in-tx > 60 s, 0 query > 300 s, connections < 80 %",
            "; ".join(problems),
        )
    ]


# --- C15: spend --------------------------------------------------------------------------


def c15_spend(conn: Any, context: Context) -> list[Check]:
    """C15 measured model spend stays under the task's ceiling."""
    row = _one(
        conn,
        _run_campaigns() + " SELECT coalesce(sum(m.cost_usd), 0) AS cost, count(*) AS calls,"
        " count(*) FILTER (WHERE m.served_model IS NOT NULL) AS served"
        " FROM soak c JOIN aegis.model_usage m USING (campaign_id)",
        (context.run_id,),
    )
    cost = float(row.get("cost", 0.0))
    return [
        Check(
            "C15",
            "model spend under the hard cap",
            cost <= SPEND_HARD_CAP_USD,
            {
                "cost_usd": round(cost, 6),
                "calls": int(row.get("calls", 0)),
                "calls_with_served_model": int(row.get("served", 0)),
            },
            f"<= ${SPEND_HARD_CAP_USD:.2f}",
        )
    ]


# --- C16: API consistency ----------------------------------------------------------------


def c16_api_consistency(conn: Any, context: Context) -> list[Check]:
    """C16 the API reports the same status, reason, findings and wait reason as PostgreSQL."""
    problems: list[str] = []
    recorded = context.recorded.get("wait_reasons") or {}
    if recorded and not all(bool(item.get("api_matches")) for item in recorded.get("items", [])):
        problems.append("a captured wait reason did not match between API and database")
    sampled: list[dict[str, Any]] = []
    rows = support.rows(
        conn,
        _run_campaigns() + " SELECT k.campaign_id::text AS campaign_id, k.status, k.status_reason"
        " FROM soak s JOIN aegis.campaign k USING (campaign_id)"
        " WHERE k.status IN ('COMPLETED','FAILED','CANCELLED')"
        " ORDER BY k.created_at DESC LIMIT 3",
        (context.run_id,),
    )
    for row in rows:
        campaign_id = str(row["campaign_id"])
        try:
            body = _api(f"/campaigns/{campaign_id}")
        except Exception as error:  # noqa: BLE001
            problems.append(f"{campaign_id}: {type(error).__name__}: {error}"[:200])
            continue
        sampled.append({"campaign_id": campaign_id, "status": row["status"]})
        if str(body.get("status")) != str(row["status"]):
            problems.append(
                f"{campaign_id}: API status {body.get('status')!r} != DB {row['status']!r}"
            )
        if (body.get("status_reason") or None) != (row["status_reason"] or None):
            problems.append(f"{campaign_id}: status_reason differs")
        try:
            findings = _api(f"/findings?campaign_id={campaign_id}&limit=1")
            if not isinstance(findings, dict) or "items" not in findings:
                problems.append(f"{campaign_id}: findings response shape")
        except Exception as error:  # noqa: BLE001
            problems.append(f"{campaign_id}: findings: {type(error).__name__}: {error}"[:200])
    waiting = support.rows(
        conn,
        _run_campaigns() + " SELECT j.job_id::text AS job_id, j.wait_reason FROM soak c"
        " JOIN aegis.scan_job j USING (campaign_id)"
        " WHERE j.status = 'QUEUED' AND j.wait_reason IS NOT NULL LIMIT 1",
        (context.run_id,),
    )
    if waiting:
        job = waiting[0]
        try:
            body = _api(f"/jobs/{job['job_id']}")
            if str(body.get("wait_reason") or "") != str(job["wait_reason"] or ""):
                problems.append(f"job {job['job_id']}: wait_reason differs")
        except Exception as error:  # noqa: BLE001
            problems.append(f"job {job['job_id']}: {type(error).__name__}: {error}"[:200])
    return [
        Check(
            "C16",
            "API status/status_reason/findings/wait_reason agree with PostgreSQL",
            not problems,
            {
                "sampled_campaigns": sampled,
                "waiting_job_checked": bool(waiting),
                "wait_reasons_captured": int(recorded.get("captured", 0)),
                "wait_reason_api_matches": int(recorded.get("api_matches", 0)),
            },
            "0 mismatches",
            "; ".join(problems)[:500],
        )
    ]


_CHECK_ORDER = (
    c0_counters,
    c1_duplicate_jobs,
    c2_result_duplicates,
    c3_observation_provenance,
    c4_finding_provenance,
    c5_dependency_order,
    c6_wait_reasons,
    c7_stuck_jobs,
    c8_stuck_sessions_and_campaigns,
    c9_ledger_consistency,
    c10_policy_limits,
    c11_graph_and_projection,
    c12_canaries,
    c13_stack_health,
    c14_database_hygiene,
    c15_spend,
    c16_api_consistency,
)
_CHECKS = _CHECK_ORDER


def read_only_connection(dsn: str) -> Any:
    """A dict-row connection that cannot write: every statement runs read-only."""
    import psycopg
    from psycopg.rows import dict_row

    connection = psycopg.connect(dsn, autocommit=True, row_factory=dict_row)
    connection.execute("SET default_transaction_read_only = on")
    connection.execute("SET statement_timeout = '20s'")
    connection.execute("SET search_path = aegis, public")
    return connection


def render(check: Check) -> str:
    status = "ok  " if check.ok else "FAIL"
    detail = f" - {check.detail}" if check.detail else ""
    return f"{status} {check.id} {check.title} value={json.dumps(check.value, default=str)}{detail}"
