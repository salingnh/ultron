"""Item 87: findings appear while the campaign is still RUNNING, not only at finalize.

The owner decision (2026-11-29): finding production must run as a SUCCEEDED job's results are
ingested, so an operator can request a dynamic verification while the campaign is active. The
workflow triggers a new `produce_findings` activity after M27 has ingested a SUCCEEDED job; the
activity runs the matcher and both finding producers with `assess=False` (no model call
mid-campaign), idempotently, without the verdict/finish logic. `finalize` keeps its run as the
final pass and the single bounded severity assessment.

Everything runs on the real contract chain, M27 ingestion and the M20 matcher; the intel is the
committed fixture slice (no network).
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest

from aegis.m02_orchestrator import activities
from aegis.m02_orchestrator.finalize import OBJECTIVE_MET, finalize, run_incremental
from tests import g16c_support as fixtures
from tests.db_support import requires_postgres
from tests.m23_support import CAMPAIGN_ID, connect, ingest, pipeline_database

pytestmark = requires_postgres

RUNNING = "RUNNING"


@pytest.fixture()
def database() -> Iterator[tuple[str, list[str]]]:
    with pipeline_database(jobs=2) as value:
        yield value


def _set_status(dsn: str, campaign_id: str, status: str) -> None:
    with connect(dsn) as connection:
        connection.execute(
            "UPDATE campaign SET status = %s WHERE campaign_id = %s", (status, campaign_id)
        )


def _campaign_status(dsn: str, campaign_id: str) -> str:
    with connect(dsn) as connection:
        row = connection.execute(
            "SELECT status FROM campaign WHERE campaign_id = %s", (campaign_id,)
        ).fetchone()
    assert row is not None
    return str(row["status"])


def _findings(dsn: str, campaign_id: str) -> list[dict[str, Any]]:
    with connect(dsn) as connection:
        return connection.execute(
            "SELECT f.finding_id, f.rule_id, f.status, f.transition_seq,"
            "       (SELECT count(*) FROM finding_transition t WHERE t.finding_id = f.finding_id)"
            "         AS transitions,"
            "       (SELECT count(*) FROM finding_source fs WHERE fs.finding_id = f.finding_id)"
            "         AS sources,"
            "       (SELECT count(*) FROM finding_run fr"
            "          WHERE fr.finding_id = f.finding_id AND fr.evidence_id IS NOT NULL)"
            "         AS evidenced,"
            "       (SELECT count(*) FROM severity_assessment sa"
            "          WHERE sa.finding_id = f.finding_id) AS assessments"
            "  FROM finding f"
            "  JOIN asset_campaign ac ON ac.asset_id = f.asset_id AND ac.campaign_id = %s"
            " GROUP BY f.finding_id ORDER BY f.rule_id",
            (campaign_id,),
        ).fetchall()


def _blockers(dsn: str, campaign_id: str, code: str) -> list[dict[str, Any]]:
    with connect(dsn) as connection:
        return connection.execute(
            "SELECT seq, payload FROM campaign_ledger"
            " WHERE campaign_id = %s AND kind = 'blocker' AND payload->>'code' = %s"
            " ORDER BY seq",
            (campaign_id, code),
        ).fetchall()


def _seed_running_campaign(dsn: str, job_id: str) -> None:
    fixtures.seed_intel(dsn)
    ingest(
        dsn,
        job_id,
        assets=fixtures.service_assets(),
        observations=fixtures.service_observations(),
        coverage=fixtures.coverage(),
    )
    _set_status(dsn, CAMPAIGN_ID, RUNNING)


def test_a_succeeded_job_produces_a_finding_while_the_campaign_is_running(
    database: tuple[str, list[str]],
) -> None:
    """The core of item 87: the finding exists (CANDIDATE, seq-1, evidence) while still RUNNING."""
    dsn, jobs = database
    _seed_running_campaign(dsn, jobs[0])

    activities.configure(dsn=dsn)
    try:
        result = asyncio.run(activities.produce_findings(CAMPAIGN_ID))
    finally:
        activities.configure()

    assert result.error is None
    assert result.findings == 3
    assert _campaign_status(dsn, CAMPAIGN_ID) == RUNNING  # produce_findings never finalises
    rows = _findings(dsn, CAMPAIGN_ID)
    assert {row["rule_id"] for row in rows} == {
        "cve:CVE-2021-41773",
        "cve:CVE-2021-23017",
        "cve:CVE-2022-22965",
    }
    for row in rows:
        assert row["status"] == "CANDIDATE"
        assert row["transition_seq"] == 1
        assert row["transitions"] == 1  # the seq-1 creation transition
        assert row["sources"] >= 1
        assert row["evidenced"] >= 1
        assert row["assessments"] == 0  # assess=False: no model call mid-campaign


def test_repeated_incremental_triggers_create_no_new_finding(
    database: tuple[str, list[str]],
) -> None:
    """A duplicate SUCCEEDED signal (or a retried activity) raises nothing new."""
    dsn, jobs = database
    _seed_running_campaign(dsn, jobs[0])
    with connect(dsn) as connection:
        first = run_incremental(connection, CAMPAIGN_ID)
        second = run_incremental(connection, CAMPAIGN_ID)
    assert first.findings == 3
    assert second.findings == 0
    rows = _findings(dsn, CAMPAIGN_ID)
    assert len(rows) == 3
    for row in rows:
        assert row["transition_seq"] == 1
        assert row["transitions"] == 1


def test_findings_raised_while_running_emit_finding_changed_events(
    database: tuple[str, list[str]],
) -> None:
    """`finding.changed` flows as findings appear, not only at finalize."""
    from tests.m23_support import outbox

    dsn, jobs = database
    _seed_running_campaign(dsn, jobs[0])
    with connect(dsn) as connection:
        run_incremental(connection, CAMPAIGN_ID)
    events = outbox(dsn, "finding.changed.v2")
    assert len(events) == 3
    assert all(event["payload"]["new_status"] == "CANDIDATE" for event in events)


def test_mid_campaign_findings_are_assessed_exactly_once_at_finalize(
    database: tuple[str, list[str]],
) -> None:
    """Condition 3: incremental leaves no severity record; finalize assesses each finding once."""
    dsn, jobs = database
    _seed_running_campaign(dsn, jobs[0])
    with connect(dsn) as connection:
        run_incremental(connection, CAMPAIGN_ID)
    before = _findings(dsn, CAMPAIGN_ID)
    assert all(row["assessments"] == 0 for row in before)

    with connect(dsn) as connection:
        first = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
        second = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert first.findings == 0  # the findings already exist; finalize creates none
    assert second.findings == 0
    after = _findings(dsn, CAMPAIGN_ID)
    assert len(after) == 3
    for row in after:
        assert row["assessments"] == 1  # exactly one record, no finding left unassessed, no dup


def test_finalize_is_the_catch_up_when_the_incremental_pass_never_ran(
    database: tuple[str, list[str]],
) -> None:
    """Condition 2: a lost SUCCEEDED signal must not leave findings missing - finalize produces."""
    dsn, jobs = database
    _seed_running_campaign(dsn, jobs[0])
    with connect(dsn) as connection:
        result = finalize(connection, CAMPAIGN_ID, OBJECTIVE_MET)
    assert result.findings == 3
    rows = _findings(dsn, CAMPAIGN_ID)
    assert len(rows) == 3
    for row in rows:
        assert row["status"] == "CANDIDATE"
        assert row["assessments"] == 1


def test_an_incremental_producer_failure_is_recorded_and_the_campaign_continues(
    database: tuple[str, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Condition 6: an engine crash mid-campaign is surfaced (ledger blocker), never silent."""
    from aegis.m20_vuln.findings import FindingsEngine

    def boom(self: FindingsEngine, **_kwargs: Any) -> Any:
        raise psycopg.OperationalError("finding writer lost its connection")

    dsn, jobs = database
    _seed_running_campaign(dsn, jobs[0])
    monkeypatch.setattr(FindingsEngine, "run", boom)

    activities.configure(dsn=dsn)
    try:
        result = asyncio.run(activities.produce_findings(CAMPAIGN_ID))
    finally:
        activities.configure()

    assert result.error is not None
    assert "OperationalError" in result.error
    assert _campaign_status(dsn, CAMPAIGN_ID) == RUNNING  # the campaign keeps running
    notes = _blockers(dsn, CAMPAIGN_ID, "INCREMENTAL_FINDINGS_FAILED")
    assert len(notes) == 1
    assert "OperationalError" in str(notes[0]["payload"].get("context"))
    # The matcher still ran: candidates are not lost when finding production fails.
    assert result.matches == 3


def test_a_repeated_incremental_failure_records_one_blocker(
    database: tuple[str, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A retried failing activity must not flood the ledger with duplicate blockers."""
    from aegis.m20_vuln.findings import FindingsEngine

    def boom(self: FindingsEngine, **_kwargs: Any) -> Any:
        raise psycopg.OperationalError("finding writer lost its connection")

    dsn, jobs = database
    _seed_running_campaign(dsn, jobs[0])
    monkeypatch.setattr(FindingsEngine, "run", boom)

    activities.configure(dsn=dsn)
    try:
        asyncio.run(activities.produce_findings(CAMPAIGN_ID))
        asyncio.run(activities.produce_findings(CAMPAIGN_ID))
    finally:
        activities.configure()
    notes = _blockers(dsn, CAMPAIGN_ID, "INCREMENTAL_FINDINGS_FAILED")
    assert len(notes) == 1
