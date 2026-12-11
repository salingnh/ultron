"""M02 finishing a campaign: the matcher runs in the chain and coverage decides the reason.

Item 83 trial: the mandated 2 req/s active run found 4 services and 0 candidates, and the campaign
still said `objective_met`. Two defects, one test file:

* **the matcher never ran** - it was an operator step, so a campaign that had found a versioned
  service showed an empty vulnerability column until someone remembered the CLI. `finalize` now runs
  it for the campaign as the discovery chain's last step;
* **the scan's own coverage was ignored** - a paced probe the tool gave up on (`EGRESS_PACED`), a
  capped/denied connection or a partial run leaves `coverage.complete = false` on the job's current
  result, and the campaign must end `coverage_incomplete`, never `objective_met`.

Everything runs on the real contract chain, M27 ingestion and the M20 matcher; the intel is the
committed fixture slice (no network).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Sequence
from typing import Any, cast

import psycopg
import pytest
from psycopg.types.json import Jsonb

from aegis.m02_orchestrator.finalize import (
    COVERAGE_INCOMPLETE,
    FINDINGS_FAILED,
    MATCHING_FAILED,
    NO_EVIDENCE,
    OBJECTIVE_MET,
    finalize,
    has_evidence,
    incomplete_jobs,
)
from aegis.m02_orchestrator.scheduler import PostgresScheduler
from aegis.m27_ingestion.service import IngestionService
from tests import g16c_support as fixtures
from tests import m23_support
from tests.db_support import requires_postgres
from tests.m02_support import complete_job, run_job
from tests.m23_support import CAMPAIGN_ID, connect, ingest, pipeline_database
from tests.support_ingestion import build_envelope, seed_evidence

pytestmark = requires_postgres

#: The paced probe M06 records: the broker allowed the connection, the tool had already given up.
PACED = {
    "subjects": ["ip:171.244.52.17"],
    "complete": False,
    "limitations": [
        {
            "code": "EGRESS_PACED",
            "message": (
                "1 port probe(s) on 171.244.52.17 waited longer than the tool's 1000 ms connect "
                "budget for an RoE slot and the tool had already given up; they are unprobed, not "
                "closed (ports 22)"
            ),
            "subjects": ["ip:171.244.52.17"],
        }
    ],
}


@pytest.fixture()
def database() -> Iterator[tuple[str, list[str]]]:
    # One job per test: a fixture convenience, not part of the scenario. Item 133 makes a
    # non-terminal job a coverage hole, so an unused second QUEUED fixture job would change every
    # verdict below; a test that needs a second job creates it (or uses its own pipeline_database).
    with pipeline_database(jobs=1) as value:
        yield value


def _ingest_with_coverage(dsn: str, job_id: str, coverage: dict[str, Any]) -> Any:
    """One envelope whose coverage is the interesting part (the assets are the g16c fixtures)."""
    with connect(dsn) as connection:
        # The fixture's helper is typed for the tuple row factory M27 uses; the row factory is
        # irrelevant to this INSERT (tests/m23_support.ingest casts the same way).
        seed_evidence(
            cast(psycopg.Connection[tuple[object, ...]], connection),
            job_id,
            sha256=m23_support.EVIDENCE_SHA,
            size_bytes=len(m23_support.RAW_EVIDENCE),
        )
    envelope = build_envelope(
        job_id,
        assets=fixtures.service_assets(),
        observations=fixtures.service_observations(),
        coverage=fixtures.coverage(),
        evidence=[m23_support.evidence_entry(job_id)],
    )
    envelope["coverage"] = coverage
    receipt = IngestionService.from_dsn(dsn).submit_payload(envelope)
    # The collector's callback is what links the job to the accepted result; M27 stores the
    # envelope and never terminalises a job itself (service.py:27).
    with connect(dsn) as connection, connection.transaction():
        connection.execute(
            "UPDATE scan_job SET envelope_event_id = %s, status = 'SUCCEEDED', finished_at = now()"
            " WHERE job_id = %s",
            (str(envelope["event_id"]), job_id),
        )
    return receipt


def _succeed_job(dsn: str, job_id: str) -> None:
    """Mark the ingesting job SUCCEEDED.

    A real campaign reaches finalize after its jobs are terminal (M06 completes them, then the
    workflow finalizes), and item 133 makes a still-open job a coverage hole in its own right. The
    M23 `ingest` helper posts the envelope but does not terminalise the job (the collector's
    callback does), so a test that only cares about the result marks it here.
    """
    with connect(dsn) as connection, connection.transaction():
        connection.execute(
            "UPDATE scan_job SET status = 'SUCCEEDED', finished_at = now() WHERE job_id = %s",
            (job_id,),
        )


def _current_reason(dsn: str, campaign_id: str) -> tuple[str, str]:
    with connect(dsn) as connection:
        row = connection.execute(
            "SELECT status, status_reason FROM campaign WHERE campaign_id = %s", (campaign_id,)
        ).fetchone()
    assert row is not None
    return str(row["status"]), str(row["status_reason"])


def test_a_versioned_service_becomes_a_candidate_in_one_finalize(
    database: tuple[str, list[str]],
) -> None:
    """The chain's last step: no operator CLI, no empty vulnerability column on a finished run."""
    dsn, jobs = database
    fixtures.seed_intel(dsn)
    ingest(
        dsn,
        jobs[0],
        assets=fixtures.service_assets(),
        observations=fixtures.service_observations(),
        coverage=fixtures.coverage(),
    )
    _succeed_job(dsn, jobs[0])
    with connect(dsn) as connection:
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
        found = fixtures.matches(connection)

    assert result.reason == OBJECTIVE_MET
    assert result.matching_error is None
    assert result.matches == 3
    assert {row["vulnerability_id"] for row in found} == {
        "CVE-2021-41773",
        "CVE-2021-23017",
        "CVE-2022-22965",
    }


def _campaign_findings(dsn: str, campaign_id: str) -> list[dict[str, Any]]:
    """Every finding of the campaign with its lifecycle facts (status, seq, source, evidence)."""
    with connect(dsn) as connection:
        return connection.execute(
            "SELECT f.finding_id, f.rule_id, f.status, f.transition_seq, f.first_campaign_id,"
            "       array_remove(array_agg(DISTINCT fs.provider), NULL) AS providers,"
            "       count(DISTINCT fr.scan_id) FILTER (WHERE fr.evidence_id IS NOT NULL)"
            "         AS evidenced,"
            "       (SELECT count(*) FROM finding_transition t WHERE t.finding_id = f.finding_id)"
            "         AS transitions"
            "  FROM finding f"
            "  JOIN asset_campaign ac ON ac.asset_id = f.asset_id AND ac.campaign_id = %s"
            "  LEFT JOIN finding_source fs ON fs.finding_id = f.finding_id"
            "  LEFT JOIN finding_run fr ON fr.finding_id = f.finding_id"
            " GROUP BY f.finding_id ORDER BY f.rule_id",
            (campaign_id,),
        ).fetchall()


def test_finalize_raises_findings_in_the_product_path(
    database: tuple[str, list[str]],
) -> None:
    """The item 102 defect: a finished campaign must leave finding rows, not only candidates.

    Before this, `finalize` ran the matcher (candidates/AFFECTED_BY) but never the finding
    producer, so a normal campaign showed dozens of candidates and 0 rows in /findings - the
    producer lived only in demo scripts and the M20 CLI.
    """
    dsn, jobs = database
    fixtures.seed_intel(dsn)
    ingest(
        dsn,
        jobs[0],
        assets=fixtures.service_assets(),
        observations=fixtures.service_observations(),
        coverage=fixtures.coverage(),
    )
    _succeed_job(dsn, jobs[0])
    with connect(dsn) as connection:
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)

    assert result.reason == OBJECTIVE_MET
    assert result.findings_error is None
    assert result.matches == 3
    assert result.findings == 3
    rows = _campaign_findings(dsn, CAMPAIGN_ID)
    assert {row["rule_id"] for row in rows} == {
        "cve:CVE-2021-41773",
        "cve:CVE-2021-23017",
        "cve:CVE-2022-22965",
    }
    for row in rows:
        assert row["status"] == "CANDIDATE"
        assert row["transition_seq"] == 1
        assert row["transitions"] == 1  # the seq-1 creation transition
        assert str(row["first_campaign_id"]) == CAMPAIGN_ID
        assert row["providers"], f"{row['rule_id']} has no source provider"
        assert row["evidenced"] >= 1, f"{row['rule_id']} has no evidence-bearing run"


def test_finalize_findings_are_idempotent_on_a_repeated_run(
    database: tuple[str, list[str]],
) -> None:
    """A re-run of the chain (retry, Continue-As-New) adds no finding, run, source or transition."""
    dsn, jobs = database
    fixtures.seed_intel(dsn)
    ingest(
        dsn,
        jobs[0],
        assets=fixtures.service_assets(),
        observations=fixtures.service_observations(),
        coverage=fixtures.coverage(),
    )
    _succeed_job(dsn, jobs[0])
    with connect(dsn) as connection:
        first = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
        second = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert first.findings == 3
    assert second.findings == 0  # nothing new created the second time
    rows = _campaign_findings(dsn, CAMPAIGN_ID)
    assert len(rows) == 3
    for row in rows:
        assert row["transition_seq"] == 1
        assert row["transitions"] == 1


def test_finalize_activity_produces_findings_from_inside_an_event_loop(
    database: tuple[str, list[str]],
) -> None:
    """The live-proof regression: the activity runs in Temporal's event loop.

    The matcher and the finding producers are blocking, and the severity assessor calls
    `asyncio.run`; calling that on the running loop raised `asyncio.run() cannot be called from a
    running event loop`, so a real campaign ended `findings_failed` with every finding unwritten.
    The activity offloads the work to a thread, so the assessment runs and the findings are raised.
    """
    import asyncio

    from aegis.m02_orchestrator import activities

    dsn, jobs = database
    fixtures.seed_intel(dsn)
    ingest(
        dsn,
        jobs[0],
        assets=fixtures.service_assets(),
        observations=fixtures.service_observations(),
        coverage=fixtures.coverage(),
    )
    _succeed_job(dsn, jobs[0])
    activities.configure(dsn=dsn)
    try:
        result = asyncio.run(activities.finalize_campaign(CAMPAIGN_ID, OBJECTIVE_MET))
    finally:
        activities.configure()
    assert result.findings_error is None, result.reason
    assert result.reason == OBJECTIVE_MET
    assert result.findings == 3
    rows = _campaign_findings(dsn, CAMPAIGN_ID)
    assert len(rows) == 3


def _cve_matching_rows(dsn: str, campaign_id: str) -> list[dict[str, Any]]:
    with connect(dsn) as connection:
        return connection.execute(
            "SELECT matching_error_code, findings_error_code, candidates, findings_created"
            "  FROM campaign_cve_matching WHERE campaign_id = %s ORDER BY record_id",
            (campaign_id,),
        ).fetchall()


def test_finalize_records_the_matching_outcome_and_a_retry_keeps_the_counts(
    database: tuple[str, list[str]],
) -> None:
    """Item 343: the step bar reads this record; an idempotent retry must not zero it."""
    dsn, jobs = database
    fixtures.seed_intel(dsn)
    ingest(
        dsn,
        jobs[0],
        assets=fixtures.service_assets(),
        observations=fixtures.service_observations(),
        coverage=fixtures.coverage(),
    )
    _succeed_job(dsn, jobs[0])
    with connect(dsn) as connection:
        first = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
        finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    rows = _cve_matching_rows(dsn, CAMPAIGN_ID)
    assert rows == [
        {
            "matching_error_code": None,
            "findings_error_code": None,
            "candidates": first.matches,
            "findings_created": first.findings,
        }
    ]
    assert first.matches == 3


def test_finalize_records_a_failed_engine_by_class_name_only(
    database: tuple[str, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis.m20_vuln.findings import FindingsEngine

    def boom(self: FindingsEngine, **_kwargs: Any) -> Any:
        raise psycopg.OperationalError("finding writer lost its connection")

    dsn, jobs = database
    fixtures.seed_intel(dsn)
    ingest(
        dsn,
        jobs[0],
        assets=fixtures.service_assets(),
        observations=fixtures.service_observations(),
        coverage=fixtures.coverage(),
    )
    _succeed_job(dsn, jobs[0])
    monkeypatch.setattr(FindingsEngine, "run", boom)
    with connect(dsn) as connection:
        finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    rows = _cve_matching_rows(dsn, CAMPAIGN_ID)
    assert [(r["matching_error_code"], r["findings_error_code"]) for r in rows] == [
        (None, "OperationalError")
    ]
    assert rows[0]["candidates"] == 3 and rows[0]["findings_created"] == 0


def test_a_findings_failure_is_reported_as_findings_failed(
    database: tuple[str, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A finding-producer crash gets its own reason; the objective is never claimed over it."""
    from aegis.m20_vuln.findings import FindingsEngine

    def boom(self: FindingsEngine, **_kwargs: Any) -> Any:
        raise psycopg.OperationalError("finding writer lost its connection")

    dsn, jobs = database
    fixtures.seed_intel(dsn)
    ingest(
        dsn,
        jobs[0],
        assets=fixtures.service_assets(),
        observations=fixtures.service_observations(),
        coverage=fixtures.coverage(),
    )
    _succeed_job(dsn, jobs[0])
    monkeypatch.setattr(FindingsEngine, "run", boom)
    with connect(dsn) as connection:
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert result.reason.startswith(f"{FINDINGS_FAILED}:")
    assert "OperationalError" in (result.findings_error or "")
    assert OBJECTIVE_MET not in result.reason
    # The matcher still ran: candidates are not lost when finding production fails.
    assert result.matches == 3


def test_a_paced_scan_ends_coverage_incomplete_not_objective_met(
    database: tuple[str, list[str]],
) -> None:
    """The item 83 test: a probe the tool gave up on is unknown, so the objective was not met."""
    dsn, jobs = database
    fixtures.seed_intel(dsn)
    receipt = _ingest_with_coverage(dsn, jobs[0], PACED)
    assert receipt.accepted is True
    with connect(dsn) as connection:
        pending = incomplete_jobs(connection, CAMPAIGN_ID)
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
        PostgresScheduler(lambda: m23_support.connect(dsn)).finish(
            CAMPAIGN_ID, "complete", result.reason
        )

    assert [row["job_id"] for row in pending] == [jobs[0]]
    assert result.reason.startswith(f"{COVERAGE_INCOMPLETE}:")
    assert "EGRESS_PACED" in result.reason
    assert "the objective is not claimed" in result.reason
    assert result.incomplete_jobs == (jobs[0],)
    assert result.limitation_codes == ("EGRESS_PACED",)
    # The candidates are still recorded (the service was found): only the claim is withheld.
    assert result.matches == 3
    status, reason = _current_reason(dsn, CAMPAIGN_ID)
    assert status == "COMPLETED"
    assert reason.startswith(COVERAGE_INCOMPLETE)
    assert OBJECTIVE_MET not in reason
    assert result.reason == reason


def test_a_completed_job_does_not_block_the_objective(
    database: tuple[str, list[str]],
) -> None:
    dsn, jobs = database
    fixtures.seed_intel(dsn)
    receipt = _ingest_with_coverage(dsn, jobs[0], {"subjects": ["ip:192.0.2.10"], "complete": True})
    assert receipt.accepted is True
    with connect(dsn) as connection:
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert result.reason == OBJECTIVE_MET
    assert result.incomplete_jobs == ()


def test_a_matching_failure_is_reported_not_hidden(
    database: tuple[str, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """No candidates and no signal is exactly the trial's bug: a failure has its own reason."""
    from aegis.m20_vuln.matching import Matcher

    def boom(self: Matcher, **_kwargs: Any) -> Any:
        raise psycopg.OperationalError("catalog connection lost")

    dsn, jobs = database
    ingest(dsn, jobs[0], assets=fixtures.service_assets(), coverage=fixtures.coverage())
    _succeed_job(dsn, jobs[0])
    monkeypatch.setattr(Matcher, "run", boom)
    with connect(dsn) as connection:
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert result.reason.startswith(f"{MATCHING_FAILED}:")
    assert "OperationalError" in (result.matching_error or "")
    assert OBJECTIVE_MET not in result.reason


def test_another_stop_reason_keeps_its_name_and_carries_the_note(
    database: tuple[str, list[str]],
) -> None:
    """A campaign that stopped on its budget still says so; the coverage note is added."""
    dsn, jobs = database
    receipts = _ingest_with_coverage(dsn, jobs[0], PACED)
    assert receipts.accepted is True
    with connect(dsn) as connection:
        result = finalize(connection, CAMPAIGN_ID, "budget_exhausted")
    assert result.reason.startswith("budget_exhausted (")
    assert "EGRESS_PACED" in result.reason


# --- review round 1: a failed scan is a hole too -------------------------------------------------

TIMEOUT_ERROR = {
    "code": "EXECUTION_TIMEOUT",
    "message": "the sandbox ended the job with state timeout",
    "next_action": "RETRY",
    "retryable": True,
}


def _fail_job(dsn: str, job_id: str, error: dict[str, Any] | None = None) -> None:
    """Terminalise a job the way M06's callback would (FAILED needs an error.v2 object)."""
    run_job(dsn, job_id)  # a FAILED callback is only legal for a job the runner started
    assert (
        complete_job(dsn, job_id, status="FAILED", error=error or TIMEOUT_ERROR) == "terminalized"
    )


def _cancel_job(dsn: str, job_id: str) -> None:
    """An operator cancel of a queued job: intent, then the one terminal CAS (C06)."""
    with connect(dsn) as connection, connection.transaction():
        connection.execute(
            "SELECT aegis.request_job_cancel(%s, %s, %s)",
            (job_id, Jsonb({"kind": "operator", "id": "op-finalize"}), "test cancel"),
        )
    assert complete_job(dsn, job_id, status="CANCELLED") == "terminalized"


def _reopen_job(dsn: str, job_id: str) -> None:
    """Reopen a terminal job the way M06's re-execution does (generation+1, clean result)."""
    with connect(dsn) as connection, connection.transaction():
        connection.execute(
            "UPDATE scan_job SET status = 'QUEUED', generation = generation + 1, attempt = 1,"
            " started_at = NULL, finished_at = NULL, envelope_event_id = NULL, error = NULL"
            " WHERE job_id = %s",
            (job_id,),
        )


def test_a_failed_scan_job_ends_coverage_incomplete(database: tuple[str, list[str]]) -> None:
    """A scan that never produced a result is not "nothing found": it is an unknown surface.

    Review round 1 (item 83): the campaign could still end `objective_met` while its only port scan
    had failed - the model's stop proposal was never checked against the jobs that produced no
    result at all.
    """
    dsn, jobs = database
    fixtures.seed_intel(dsn)
    failure = {**TIMEOUT_ERROR, "code": "EXECUTION_TIMEOUT"}
    _fail_job(dsn, jobs[0], failure)
    with connect(dsn) as connection:
        pending = incomplete_jobs(connection, CAMPAIGN_ID)
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
        PostgresScheduler(lambda: m23_support.connect(dsn)).finish(
            CAMPAIGN_ID, "complete", result.reason
        )

    assert [row["job_id"] for row in pending] == [jobs[0]]
    assert pending[0]["status"] == "FAILED"
    assert pending[0]["error_code"] == "EXECUTION_TIMEOUT"
    assert result.reason.startswith(f"{COVERAGE_INCOMPLETE}:")
    assert "1 job(s) did not complete" in result.reason
    assert "EXECUTION_TIMEOUT" in result.reason
    assert "the objective is not claimed" in result.reason
    assert result.incomplete_jobs == (jobs[0],)
    assert result.failure_codes == ("EXECUTION_TIMEOUT",)
    status, reason = _current_reason(dsn, CAMPAIGN_ID)
    assert status == "COMPLETED"
    assert reason.startswith(COVERAGE_INCOMPLETE)
    assert OBJECTIVE_MET not in reason


def test_a_cancelled_scan_job_ends_coverage_incomplete(
    database: tuple[str, list[str]],
) -> None:
    dsn, jobs = database
    _cancel_job(dsn, jobs[0])
    with connect(dsn) as connection:
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert result.reason.startswith(f"{COVERAGE_INCOMPLETE}:")
    assert "did not complete" in result.reason
    assert "CANCELLED" in result.reason
    assert result.failure_codes == ("CANCELLED",)


def test_a_job_still_not_terminal_is_a_coverage_hole(database: tuple[str, list[str]]) -> None:
    """Item 133: a job that is not terminal covered nothing, exactly like a failed one.

    The workflow drains a session stop before finalizing, so this shape is either work that could
    never start (queued behind a failed predecessor) or a direct `finalize` call. It must not be
    invisible: the job is listed, the code carries its status, and the objective is not claimed.
    """
    dsn, jobs = database  # one QUEUED job that was never dispatched
    with connect(dsn) as connection:
        pending = incomplete_jobs(connection, CAMPAIGN_ID)
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
        PostgresScheduler(lambda: m23_support.connect(dsn)).finish(
            CAMPAIGN_ID, "complete", result.reason
        )
    assert {row["job_id"] for row in pending} == set(jobs)
    assert {row["status"] for row in pending} == {"QUEUED"}
    assert result.reason.startswith(f"{COVERAGE_INCOMPLETE}:")
    assert "still not finished" in result.reason
    assert "QUEUED" in result.reason
    assert "the objective is not claimed" in result.reason
    assert set(result.incomplete_jobs) == set(jobs)
    # An unfinished job is not a failure: `failure_codes` stays empty (that is finalize's FAILED/
    # CANCELLED read, and the unfinished note names its status instead).
    assert result.failure_codes == ()
    status, reason = _current_reason(dsn, CAMPAIGN_ID)
    assert status == "COMPLETED"
    assert reason.startswith(COVERAGE_INCOMPLETE)
    assert OBJECTIVE_MET not in reason


def test_a_budget_stop_lists_a_job_that_failed_while_draining(
    database: tuple[str, list[str]],
) -> None:
    """Item 133: a stop keeps its own reason, and the job the drain saw fail is listed in it."""
    dsn, jobs = database
    _fail_job(dsn, jobs[0], TIMEOUT_ERROR)
    with connect(dsn) as connection:
        result = finalize(connection, CAMPAIGN_ID, "budget_exhausted")
    assert result.reason.startswith("budget_exhausted (")
    assert "1 job(s) did not complete" in result.reason
    assert "EXECUTION_TIMEOUT" in result.reason
    assert result.failure_codes == ("EXECUTION_TIMEOUT",)


def test_a_budget_stop_lists_a_job_that_is_still_unfinished(
    database: tuple[str, list[str]],
) -> None:
    """Item 133: the unfinished-job note rides on a non-objective stop too, without renaming it."""
    dsn, jobs = database
    with connect(dsn) as connection:
        result = finalize(connection, CAMPAIGN_ID, "budget_exhausted")
    assert result.reason.startswith("budget_exhausted (")
    assert "still not finished" in result.reason
    assert "QUEUED" in result.reason
    assert set(result.incomplete_jobs) == set(jobs)
    assert result.failure_codes == ()


def test_a_job_that_failed_then_succeeded_does_not_block_objective_met(
    database: tuple[str, list[str]],
) -> None:
    """The verdict is the job's *current* state: a successful re-run replaces the failure."""
    dsn, jobs = database
    fixtures.seed_intel(dsn)
    _fail_job(dsn, jobs[0])
    _reopen_job(dsn, jobs[0])
    receipt = _ingest_with_coverage(dsn, jobs[0], {"subjects": ["ip:192.0.2.10"], "complete": True})
    assert receipt.accepted is True
    assert receipt.duplicate is False
    with connect(dsn) as connection:
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert result.reason == OBJECTIVE_MET
    assert result.incomplete_jobs == ()
    assert result.failure_codes == ()


def test_a_failed_job_and_a_paced_job_are_named_together() -> None:
    """Two kinds of hole, one reason: the count, the capabilities and the codes, not a summary."""
    with pipeline_database(jobs=2) as (dsn, jobs):
        fixtures.seed_intel(dsn)
        _fail_job(dsn, jobs[0])
        receipt = _ingest_with_coverage(dsn, jobs[1], PACED)
        assert receipt.accepted is True
        with connect(dsn) as connection:
            result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert result.reason.startswith(f"{COVERAGE_INCOMPLETE}:")
    assert "1 job(s) report incomplete scan coverage" in result.reason
    assert "EGRESS_PACED" in result.reason
    assert "1 job(s) did not complete" in result.reason
    assert "EXECUTION_TIMEOUT" in result.reason
    assert set(result.incomplete_jobs) == set(jobs)
    assert result.failure_codes == ("EXECUTION_TIMEOUT",)
    assert result.limitation_codes == ("EGRESS_PACED",)


# --- item 101: no objective_met without evidence -------------------------------------------------


def _succeed_job_without_result(dsn: str, job_id: str) -> None:
    """Mark a job SUCCEEDED with no envelope, as a scan that ran and found nothing would look.

    No observation, no coverage row: the job itself is the evidence that a tool ran and concluded.
    """
    with connect(dsn) as connection, connection.transaction():
        connection.execute(
            "UPDATE scan_job SET status = 'SUCCEEDED', finished_at = now() WHERE job_id = %s",
            (job_id,),
        )


def test_a_campaign_with_no_job_and_no_observation_cannot_claim_the_objective() -> None:
    """The item 101 bug: a live model answered `stop / objective_met` on step 1 with an empty job
    list and an invented summary. Nothing was dispatched or observed, so the database holds no
    evidence and the fabricated claim is refused - the verdict is computed, not read from words."""
    with pipeline_database(jobs=0) as (dsn, jobs):
        assert jobs == []
        with connect(dsn) as connection:
            assert has_evidence(connection, CAMPAIGN_ID) is False
            result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
            PostgresScheduler(lambda: m23_support.connect(dsn)).finish(
                CAMPAIGN_ID, "complete", result.reason
            )
            status, reason = _current_reason(dsn, CAMPAIGN_ID)

        assert result.reason.startswith(f"{NO_EVIDENCE}:")
        assert OBJECTIVE_MET not in result.reason
        assert "the objective is not claimed" in result.reason
        assert result.incomplete_jobs == ()
        assert result.failure_codes == ()
        assert result.matches == 0
        # Verdict precedence (items 101 + 102): the finding producers run here too, but on an empty
        # campaign they run on nothing - no candidate, no finding, no error. So the verdict is
        # `no_evidence` (the floor), never `findings_failed` and never `objective_met`.
        assert result.findings == 0
        assert result.findings_error is None
        assert FINDINGS_FAILED not in result.reason
        assert MATCHING_FAILED not in result.reason
        assert status == "COMPLETED"
        assert reason.startswith(NO_EVIDENCE)
        assert OBJECTIVE_MET not in reason
        assert result.reason == reason


def test_queued_jobs_that_never_ran_are_not_evidence(database: tuple[str, list[str]]) -> None:
    """Jobs can exist as QUEUED and never be dispatched; a plan is not a result. Only a SUCCEEDED
    job or an observation counts as evidence.

    Item 133 changes the *verdict* of this shape, not the evidence rule: a job that never became
    terminal is now a hole in the surface too, so an `objective_met` proposal over nothing but
    QUEUED work ends `coverage_incomplete` (the unfinished job is named) rather than `no_evidence`.
    The no-evidence floor still applies to a campaign whose job list is empty (the test above)."""
    dsn, jobs = database  # one QUEUED job, never dispatched
    with connect(dsn) as connection:
        assert has_evidence(connection, CAMPAIGN_ID) is False
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert result.reason.startswith(f"{COVERAGE_INCOMPLETE}:")
    assert "still not finished" in result.reason
    assert "the objective is not claimed" in result.reason
    assert set(result.incomplete_jobs) == set(jobs)
    assert OBJECTIVE_MET not in result.reason
    assert result.failure_codes == ()


def test_a_succeeded_job_with_no_observation_still_meets_the_objective(
    database: tuple[str, list[str]],
) -> None:
    """A scan that ran and concluded is evidence even if it saw nothing: a port scan that finds
    every port closed is a real, complete result. The job's SUCCEEDED state is the evidence, so the
    objective can still be claimed - the no-evidence guard must not swallow this honest case."""
    dsn, jobs = database
    fixtures.seed_intel(dsn)
    _succeed_job_without_result(dsn, jobs[0])
    with connect(dsn) as connection:
        assert has_evidence(connection, CAMPAIGN_ID) is True
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert result.reason == OBJECTIVE_MET
    assert result.incomplete_jobs == ()
    assert result.matches == 0


def test_an_observation_without_a_succeeded_job_is_evidence(
    database: tuple[str, list[str]],
) -> None:
    """The other half of the OR: a recorded observation is evidence on its own.

    The job row is still QUEUED here (the test ingests without terminalising it), and item 133
    makes that a coverage hole, so the verdict is `coverage_incomplete` naming the job - never
    `no_evidence`: the campaign did see something, it just did not finish the work.
    """
    dsn, jobs = database
    fixtures.seed_intel(dsn)
    ingest(
        dsn,
        jobs[0],
        assets=fixtures.service_assets(),
        observations=fixtures.service_observations(),
        coverage=fixtures.coverage(),
    )
    with connect(dsn) as connection:
        assert has_evidence(connection, CAMPAIGN_ID) is True
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert result.reason.startswith(f"{COVERAGE_INCOMPLETE}:")
    assert "still not finished" in result.reason
    assert NO_EVIDENCE not in result.reason


def test_no_evidence_does_not_override_a_non_objective_stop() -> None:
    """A budget/step stop already says why the campaign ended and never claimed the objective, so
    the no-evidence guard leaves it alone (it only downgrades a proposed `objective_met`).

    No jobs at all: with a queued job the item-133 note would (correctly) be appended to the stop's
    reason, which is a different scenario from the one this test pins.
    """
    with pipeline_database(jobs=0) as (dsn, _jobs):
        with connect(dsn) as connection:
            result = finalize(connection, CAMPAIGN_ID, "budget_exhausted")
    assert result.reason == "budget_exhausted"
    assert NO_EVIDENCE not in result.reason


# --- item 122: the surface the agent never targeted -------------------------------------------

#: 14 open services, all http: the live 12-seed shape (11/14 fingerprinted was the gap).
SERVICE_KEYS = [f"service:10.9.0.{index}:80/tcp" for index in range(1, 15)]
RAW_REF = [{"local_ref": "raw"}]


def _open_services(
    dsn: str, job_id: str, keys: Sequence[str] = (), *, protocols: dict[str, str] | None = None
) -> None:
    """Ingest `keys` as open services of the fixture campaign (M27's own rows)."""
    from tests.support_ingestion import SEED_ASSET_KEY, asset, observation

    selected = list(keys or SERVICE_KEYS)
    protocol_of = protocols or {}
    assets = [asset(SEED_ASSET_KEY, "domain")] + [
        asset(key, "service", discovered_from=(SEED_ASSET_KEY,)) for key in selected
    ]
    observations = [
        observation(key, "net.port_state", "open", evidence_refs=RAW_REF) for key in selected
    ] + [
        observation(key, "service.protocol", protocol_of.get(key, "http"), evidence_refs=RAW_REF)
        for key in selected
    ]
    ingest(dsn, job_id, assets=assets, observations=observations, coverage=selected)
    _succeed_job(dsn, job_id)


def _coverage_job(
    dsn: str, capability: str, keys: Sequence[str], *, status: str = "SUCCEEDED"
) -> str:
    """A terminal job naming `keys`, the way M06 leaves it (no envelope needed for coverage)."""
    from tests.support_ingestion import seed_job

    with connect(dsn) as connection, connection.transaction():
        job_id = seed_job(
            cast(psycopg.Connection[tuple[object, ...]], connection),
            f"item122:{capability}:{status}:{len(keys)}:{uuid.uuid4().hex[:8]}",
            capability=capability,
            targets=keys,
        )
        connection.execute(
            "UPDATE scan_job SET status = %s, finished_at = now(), error = %s WHERE job_id = %s",
            (
                status,
                Jsonb({"code": "TOOL_ERROR", "message": "fixture failure", "trace_id": "a" * 32})
                if status == "FAILED"
                else None,
                job_id,
            ),
        )
    return job_id


def test_services_never_fingerprinted_block_objective_met() -> None:
    """Item 122: 11/14 fingerprinted -> coverage_incomplete, naming the three services.

    This is the live opencode-go gap: the model stopped after 11 services and the campaign still
    claimed `objective_met`. The verdict is read from the same inventory M03 gives the model and
    the same `surface.services_missing_fingerprint` definition, so the two cannot disagree.
    """
    with pipeline_database(jobs=1) as (dsn, jobs):
        _open_services(dsn, jobs[0])
        fingerprinted = SERVICE_KEYS[:11]
        _coverage_job(dsn, "service.fingerprint", fingerprinted)
        _coverage_job(dsn, "web.probe_http", fingerprinted)
        with connect(dsn) as connection:
            result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)

    missing = tuple(sorted(SERVICE_KEYS[11:]))
    assert result.reason.startswith(f"{COVERAGE_INCOMPLETE}: ")
    assert result.surface_gaps == missing
    for key in missing:
        assert key in result.reason
    assert "3 open service(s) never got a fingerprint or probe result" in result.reason
    assert result.reason.endswith("the objective is not claimed")


def test_every_service_fingerprinted_and_probed_keeps_objective_met() -> None:
    """14/14 fingerprinted and probed -> the surface is complete, `objective_met` stays."""
    with pipeline_database(jobs=1) as (dsn, jobs):
        _open_services(dsn, jobs[0])
        _coverage_job(dsn, "service.fingerprint", SERVICE_KEYS)
        _coverage_job(dsn, "web.probe_http", SERVICE_KEYS)
        with connect(dsn) as connection:
            result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)

    assert result.reason == OBJECTIVE_MET
    assert result.surface_gaps == ()


def test_an_http_service_never_probed_is_a_surface_gap() -> None:
    """A fingerprinted http service without a probe result still needs work (item 122)."""
    with pipeline_database(jobs=1) as (dsn, jobs):
        _open_services(dsn, jobs[0])
        _coverage_job(dsn, "service.fingerprint", SERVICE_KEYS)
        _coverage_job(dsn, "web.probe_http", SERVICE_KEYS[:-1])
        with connect(dsn) as connection:
            result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)

    assert result.reason.startswith(f"{COVERAGE_INCOMPLETE}: ")
    assert result.surface_gaps == (SERVICE_KEYS[-1],)
    assert SERVICE_KEYS[-1] in result.reason
    assert "1 open service(s) never got a fingerprint or probe result" in result.reason


def test_a_failed_fingerprint_job_keeps_the_existing_coverage_path() -> None:
    """A recorded failure is a job hole, not a surface gap: the existing path names the job.

    The failed service is ssh (no probe to make) and has an older SUCCEEDED job before the newer
    FAILED one, so the read must take the newest job (state `failed`, not `done` or `none`).
    """
    with pipeline_database(jobs=1) as (dsn, jobs):
        failed_key = "service:10.9.0.14:22/tcp"
        _open_services(
            dsn,
            jobs[0],
            SERVICE_KEYS[:-1] + [failed_key],
            protocols={failed_key: "ssh"},
        )
        # ssh has no probe; the other 13 are http and get their results.
        _coverage_job(dsn, "service.fingerprint", SERVICE_KEYS[:-1])
        _coverage_job(dsn, "web.probe_http", SERVICE_KEYS[:-1])
        _coverage_job(dsn, "service.fingerprint", [failed_key])
        _coverage_job(dsn, "service.fingerprint", [failed_key], status="FAILED")
        with connect(dsn) as connection:
            result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)

    assert result.reason.startswith(f"{COVERAGE_INCOMPLETE}: ")
    assert "job(s) did not complete" in result.reason
    assert failed_key not in result.surface_gaps
    assert result.surface_gaps == ()
    assert result.failure_codes == ("TOOL_ERROR",)
