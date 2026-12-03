"""Temporal activities of M02 (interfaces/README.md §7) — thin wrappers over the scheduler.

Every activity is idempotent and does its own short database transaction; Temporal may retry it
after a worker crash and the result must be the same. The DSN is configured once by the worker
entry point (`python -m aegis.m02_orchestrator.worker`), or read from `AEGIS_PG_DSN`.

`run_agent_session` is deliberately **not** here: it belongs to M03 (G1.2c) and is registered on the
`aegis-agent` queue. This module only defines the seam (`SessionRequest`/`SessionOutcome`).
"""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from collections.abc import Callable
from typing import Any

import psycopg
from temporalio import activity

from . import db
from .finalize import finalize, run_incremental
from .scheduler import PostgresScheduler
from .types import (
    CampaignSnapshot,
    CancelOutcome,
    DispatchPlan,
    FinalCampaign,
    IncrementalFindings,
    SeverityBatch,
)

__all__ = [
    "ACTIVITIES",
    "INCREMENTAL_FINDINGS_FAILED",
    "assess_severity_batch",
    "cancel_jobs",
    "configure",
    "dispatch_ready",
    "finalize_campaign",
    "finish_campaign",
    "load_campaign",
    "produce_findings",
]

#: The `campaign_ledger` blocker code a mid-campaign finding-production failure records (item 87).
#: `blocker` is an existing ledger kind (0001 CHECK, append-only) and the M26 activity feed already
#: publishes a blocker's `code`/`context`, so the failure is visible to the operator without a new
#: contract shape. A distinct code keeps it clear of finalize's `CONTEXT_TRUNCATED` coverage read.
INCREMENTAL_FINDINGS_FAILED = "INCREMENTAL_FINDINGS_FAILED"

#: Set by the worker entry point; tests set it to the throwaway database before starting a worker.
_dsn: str | None = None
_connect: Callable[[], psycopg.Connection[Any]] | None = None
_scheduler_factory: Callable[[], PostgresScheduler] | None = None
_evidence_reader: Callable[[], Any] | None = None
logger = logging.getLogger("aegis.m02.activities")


def configure(
    *,
    dsn: str | None = None,
    connect: Callable[[], psycopg.Connection[Any]] | None = None,
    scheduler: Callable[[], PostgresScheduler] | None = None,
    evidence: Callable[[], Any] | None = None,
) -> None:
    """Point the activities at a database (DSN, a connect factory, or a scheduler factory).

    `evidence` builds the M21 evidence reader (the object store); tests and the demo inject an
    in-memory reader, production reads `AEGIS_S3_ENDPOINT`/`AEGIS_S3_BUCKET`.
    """
    global _dsn, _connect, _scheduler_factory, _evidence_reader
    _dsn = dsn
    _connect = connect
    _scheduler_factory = scheduler
    _evidence_reader = evidence


def _scheduler() -> PostgresScheduler:
    if _scheduler_factory is not None:
        return _scheduler_factory()
    if _connect is not None:
        return PostgresScheduler(_connect)
    return PostgresScheduler(lambda: db.connect(_dsn))


@activity.defn(name="load_campaign")
async def load_campaign(campaign_id: str) -> CampaignSnapshot:
    """Read the campaign row a workflow needs at start-up (status, objective, policy limits)."""
    return _scheduler().snapshot(campaign_id)


@activity.defn(name="dispatch_ready")
async def dispatch_ready(campaign_id: str) -> DispatchPlan:
    """One scheduler tick: write wait reasons, claim what may start, and decide verify runs.

    The verification pass is part of this tick because a completed `verify.check` job is a
    *decision* the campaign state depends on (a VERIFIED finding changes the plan the next session
    reads). It is idempotent by job id and a no-op when there is nothing to decide; a decision
    error is logged and left for the next tick, because a broken evidence object must not stop the
    campaign's scheduling loop.
    """
    plan = _scheduler().dispatch(campaign_id)
    decide_verifications(campaign_id)
    return plan


@activity.defn(name="cancel_jobs")
async def cancel_jobs(campaign_id: str, reason: str | None = None) -> CancelOutcome:
    """Record the cancel intent and terminalise QUEUED jobs (C06 intent-first cancellation)."""
    return _scheduler().cancel_jobs(campaign_id, reason)


@activity.defn(name="finish_campaign")
async def finish_campaign(campaign_id: str, action: str, reason: str) -> bool:
    """Apply a workflow-owned campaign transition (start/complete/fail/cancel)."""
    trace_id = uuid.uuid4().hex
    return _scheduler().finish(campaign_id, action, reason, trace_id=trace_id)


@activity.defn(name="finalize_campaign")
async def finalize_campaign(campaign_id: str, proposed: str, assess: bool = True) -> FinalCampaign:
    """The chain's last step: match the campaign's products, raise their findings, verify coverage.

    Runs on one M20 connection (`dict_row`, autocommit, `search_path`), which is what the matcher
    and the finding producers need; a matching or finding-production failure is returned, not
    raised, so the campaign still finishes - with `matching_failed`/`findings_failed` instead of a
    false `objective_met`. The whole activity retries idempotently (unique fingerprints, keyed
    rows, dedup events), so a replay or Continue-As-New adds nothing. Severity is assessed with the
    deployment's model (`model_from_env`); a scripted deployment has none and records UNRATED.

    The matcher and the finding producers are blocking (synchronous psycopg, and the severity
    assessor uses `asyncio.run`), so the work runs in a worker thread via `asyncio.to_thread` - the
    same pattern as `run_intel_sync`. Calling `asyncio.run` directly on the activity's event loop
    would raise `asyncio.run() cannot be called from a running event loop` and the campaign would
    end `findings_failed` with every finding unwritten.

    Item 151: `assess=False` makes this the bounded verdict step only. Severity assessment is a
    sequence of `assess_severity_batch` activities, because 100+ sequential model calls do not fit
    one activity and a timed-out `asyncio.to_thread` keeps running beside its retry.
    """
    from aegis.m20_vuln import severity
    from aegis.m20_vuln.matching import connect as matcher_connect

    # A verify job that finished just before the campaign ends is decided first, so the final
    # verdict sees the VERIFIED transition it wrote (and a stale request is still INCONCLUSIVE).
    decide_verifications(campaign_id)
    dsn = _dsn_or_env()

    def _finalize() -> FinalCampaign:
        client = severity.model_from_env(dsn)
        model, provider, model_name = (None, None, None) if client is None else client
        connection = matcher_connect(dsn)
        try:
            return finalize(
                connection,
                campaign_id,
                proposed,
                assess=assess,
                model=model,
                provider=provider,
                model_name=model_name,
            )
        finally:
            connection.close()

    return await asyncio.to_thread(_finalize)


#: Item 151: findings one `assess_severity_batch` activity may assess. At the measured p95 of 62 s
#: per call a full batch is ~3 minutes; even four worst-case 120 s calls stay under the activity's
#: start-to-close timeout, so a timeout is an anomaly, not the normal path.
SEVERITY_BATCH_SIZE = 3


@activity.defn(name="assess_severity_batch")
async def assess_severity_batch(
    campaign_id: str, limit: int = SEVERITY_BATCH_SIZE
) -> SeverityBatch:
    """Assess at most `limit` pending findings of a campaign (item 151).

    Runs in the activity's own event loop, not `asyncio.to_thread`: a Temporal timeout cancels the
    coroutine, and the assessment loop observes it between findings instead of continuing to spend
    the campaign's budget beside the retry. The in-flight model call is cancelled too (its
    `agent_session` row is closed FAILED); a retried batch re-reads the queue and skips every
    revision that already has a record, which is the resume. The queue is ordered KEV, CVSS, EPSS,
    so a finite budget rates the most urgent findings first; each assessment re-reads `model_usage`
    and refuses once the campaign cap is spent, so a batch can overshoot by at most one call.
    """
    from aegis.m20_vuln import severity
    from aegis.m20_vuln.matching import connect as matcher_connect

    dsn = _dsn_or_env()
    client = severity.model_from_env(dsn)
    model, provider, model_name = (None, None, None) if client is None else client
    connection = matcher_connect(dsn)
    try:
        report = await severity.assess_pending_batch(
            connection,
            campaign_id=campaign_id,
            limit=limit,
            model=model,
            provider=provider,
            model_name=model_name,
            heartbeat=activity.heartbeat,
        )
        remaining = len(severity.pending_findings(connection, campaign_id=campaign_id))
    finally:
        connection.close()
    return SeverityBatch(
        candidates=report.candidates,
        assessed=report.assessed,
        created=report.created,
        unrated=report.unrated,
        model_calls=report.model_calls,
        remaining=remaining,
    )


@activity.defn(name="produce_findings")
async def produce_findings(campaign_id: str) -> IncrementalFindings:
    """Raise the campaign's findings mid-campaign, after M27 ingests a SUCCEEDED job (item 87).

    The owner decision (2026-11-29): findings must appear as job results arrive, not only at
    finalize, so an operator can request a dynamic verification while the campaign is still active.
    The workflow calls this after a SUCCEEDED `job_completed` signal (ingestion is done by then: M06
    ingests through M27, then publishes `job.completed.v2`). It runs the matcher and both finding
    producers with `assess=False` - the findings exist (CANDIDATE, evidence, source, seq-1 +
    `finding.changed` event) while the campaign is RUNNING, but no model is called mid-campaign;
    severity stays the single bounded pass at finalize.

    Runs on one M20 connection via `asyncio.to_thread` (blocking psycopg), the same pattern as
    `finalize_campaign`, and is idempotent (unique fingerprints, keyed rows, dedup events), so a
    duplicate SUCCEEDED signal, a replay or a Continue-As-New pass adds nothing - and `finalize`
    stays the catch-up pass if the signal is ever lost. A producer failure is never raised: it is
    carried back to the workflow and recorded as a `blocker` ledger note (visible in the M26 feed),
    so the campaign keeps scheduling and finalize still downgrades to `findings_failed` if the
    producer is still broken.
    """
    from aegis.m20_vuln.matching import connect as matcher_connect

    dsn = _dsn_or_env()

    def _produce() -> IncrementalFindings:
        connection = matcher_connect(dsn)
        try:
            result = run_incremental(connection, campaign_id)
        finally:
            connection.close()
        if result.error is not None:
            _record_findings_failure(dsn, campaign_id, result.error)
        return result

    return await asyncio.to_thread(_produce)


def _record_findings_failure(dsn: str, campaign_id: str, error: str) -> None:
    """Record a mid-campaign finding-production failure as a visible `blocker`, never silently.

    Logged loudly and appended to `campaign_ledger` as a `blocker` (code
    `INCREMENTAL_FINDINGS_FAILED`, the error text in `context`), so the operator sees it in the M26
    activity feed. Deduplicated by (code, context) so a retried activity does not flood the ledger.
    Recording the note must never take the campaign down, so a ledger error is itself only logged.
    """
    logger.warning(
        "incremental finding production failed mid-campaign; the campaign keeps running",
        extra={"campaign_id": campaign_id, "error": error},
    )
    from aegis.m03_agent import ledger as ledger_module

    payload = {"code": INCREMENTAL_FINDINGS_FAILED, "context": error[:200]}
    try:
        ledger = ledger_module.PostgresCampaignLedger(lambda: ledger_module.connect(dsn))
        if ledger.find(campaign_id, "blocker", match=payload) is not None:
            return
        ledger.append(campaign_id, "blocker", payload)
    except Exception as note_error:  # noqa: BLE001 - a note must not take the campaign down
        logger.warning(
            "could not record the incremental finding-production blocker note",
            extra={"campaign_id": campaign_id, "error": f"{type(note_error).__name__}"},
        )


def decide_verifications(campaign_id: str) -> list[dict[str, Any]]:
    """Decide the campaign's completed-but-undecided `verify.check` jobs (M21).

    Returns the written run records (empty on a replay or when there is nothing to decide). Any
    failure is logged and swallowed: the campaign keeps scheduling, the run stays undecided, and
    the operator CLI (`python -m aegis.m21_verify decide --job`) reports the same error loudly.
    """
    from aegis.m20_vuln.matching import connect as matcher_connect
    from aegis.m21_verify import writer as verification

    connection = matcher_connect(_dsn_or_env())
    try:
        if not verification.open_runs(connection, campaign_id):
            return []
        reader = _evidence_reader() if _evidence_reader is not None else None
        if reader is None:
            from aegis.m21_verify.evidence import reader_from_env

            reader = reader_from_env()
        records = verification.decide_campaign(connection, campaign_id, reader=reader)
        return [record.as_dict() for record in records]
    except Exception as error:  # noqa: BLE001 - never take the campaign down for a verify run
        logger.warning(
            "verification decision left for the next tick",
            extra={"campaign_id": campaign_id, "error": f"{type(error).__name__}: {error}"},
        )
        return []
    finally:
        connection.close()


def _dsn_or_env() -> str:
    """The DSN this worker was configured with, else `AEGIS_PG_DSN` (the worker's own rule)."""
    if _dsn:
        return _dsn
    value = os.environ.get("AEGIS_PG_DSN", "")
    if not value:
        raise RuntimeError(
            "the finalize activity needs AEGIS_PG_DSN (or configure(dsn=...)) to run the matcher"
        )
    return value


#: The activities the orchestrator worker registers (G1.2c adds the session activity to the
#: `aegis-agent` queue, not to this list).
ACTIVITIES: list[Callable[..., Any]] = [
    load_campaign,
    dispatch_ready,
    cancel_jobs,
    finalize_campaign,
    finish_campaign,
    assess_severity_batch,
    produce_findings,
]
