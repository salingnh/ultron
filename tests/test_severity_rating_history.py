"""A refused assessment is history, not a new verdict (item 109).

A finding's `severity`/`current_assessment` are the *current* answer; `severity_assessment` is
the append-only history. The live UI run showed the two mixed up: a fresh intel revision
re-assessed both findings against an exhausted campaign, the refusals (correctly stored with their
reason) also overwrote the finding's columns, and two findings rated **HIGH** became **UNRATED**.

The rule tested here:

* a refused or failed assessment (POLICY_DENIED, INTERNAL_ERROR, OUTPUT_INVALID, any fallback) is
  stored as its own row with its reason and **never** replaces a rated finding's verdict;
* a finding that was never rated adopts the refusal, so its detail shows UNRATED *with* the reason;
* a later real answer replaces the rating, as before.

No contract shape changes: the refusal is a valid `severity-assessment.v2` record (UNRATED +
`failure`), `finding.v2` keeps `severity` + the optional `severity_assessment` of the current row,
and the history endpoint already lists every row.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from aegis.m04_model.fake import FakeModelClient
from aegis.m04_model.usage import PostgresUsageSink
from aegis.m20_vuln import severity
from aegis.m20_vuln.findings import FindingsEngine
from aegis.m20_vuln.matching import Matcher
from tests import g16c_support as fixtures
from tests import severity_support as support
from tests.db_support import policy_document, requires_postgres
from tests.m23_support import CAMPAIGN_ID, connect, ingest, pipeline_database

pytestmark = requires_postgres

MODEL = "severity-test-model"
PROVIDER = "openai"
CVE = "CVE-2021-41773"


@contextmanager
def _database() -> Iterator[str]:
    with pipeline_database(
        jobs=2,
        policy=_json(
            policy_document(
                budget={"max_jobs": 50, "max_llm_tokens": 100_000, "max_llm_cost_usd": 5.0}
            )
        ),
    ) as (dsn, jobs):
        receipt = ingest(
            dsn,
            jobs[0],
            assets=fixtures.service_assets(),
            observations=list(fixtures.service_observations()),
            coverage=fixtures.coverage(),
        )
        assert receipt.accepted and not receipt.quarantined, receipt
        with connect(dsn) as connection:
            fixtures.seed_intel(dsn)
            Matcher(connection).run()
            FindingsEngine(connection).run(campaign_id=CAMPAIGN_ID, assess=False)
        yield dsn


def _json(document: dict[str, Any]) -> str:
    import json

    return json.dumps(document)


def _client(dsn: str, *, severity_name: str = "HIGH", count: int = 4) -> FakeModelClient:
    with connect(dsn) as connection:
        evidence = support.evidence_of(
            connection, str(support.findings_by_cve(connection)[CVE]["finding_id"])
        )
    return FakeModelClient(
        responses=[support.completed_response(evidence, severity=severity_name)] * count,
        usage=PostgresUsageSink(dsn),
    )


def _assess(dsn: str, campaign_id: str | None, client: FakeModelClient) -> severity.QueueReport:
    with connect(dsn) as connection:
        return severity.assess_pending(
            connection,
            campaign_id=campaign_id,
            only_vulnerabilities=[CVE],
            model=client,
            provider=PROVIDER,
            model_name=MODEL,
        )


def _finding(connection: Any, finding_id: str) -> dict[str, Any]:
    row = connection.execute(
        "SELECT severity, current_assessment FROM finding WHERE finding_id = %s", (finding_id,)
    ).fetchone()
    assert row is not None
    return dict(row)


def _new_revision(dsn: str) -> None:
    """Move the content-addressed revision on: the finding row is part of the digest."""
    with connect(dsn) as connection:
        connection.execute(
            "UPDATE finding SET last_seen = last_seen + interval '1 second' WHERE finding_id = %s",
            (str(support.findings_by_cve(connection)[CVE]["finding_id"]),),
        )


def _exhaust(dsn: str, campaign_id: str, cost: float) -> None:
    from aegis.m27_ingestion.ids import uuid7

    with connect(dsn) as connection:
        connection.execute(
            "INSERT INTO model_usage (usage_id, campaign_id, session_id, provider, model,"
            " input_tokens, output_tokens, cost_usd, latency_ms, status, trace_id)"
            " VALUES (%s, %s, NULL, 'openai', 'spent', 1, 1, %s, 1, 'ok', %s)",
            (str(uuid7()), campaign_id, cost, "0" * 32),
        )


def _history(dsn: str, finding_id: str) -> list[dict[str, Any]]:
    with connect(dsn) as connection:
        return [
            dict(row["assessment"])
            for row in connection.execute(
                "SELECT assessment FROM severity_assessment WHERE finding_id = %s"
                " ORDER BY created_at",
                (finding_id,),
            ).fetchall()
        ]


def test_a_refused_reassessment_keeps_the_rated_severity_and_stays_in_history() -> None:
    """The live case: rated HIGH, then a refusal at a new revision - HIGH survives."""
    with _database() as dsn:
        dsn_campaign = CAMPAIGN_ID
        with connect(dsn) as connection:
            finding_id = str(support.findings_by_cve(connection)[CVE]["finding_id"])
        _assess(dsn, dsn_campaign, _client(dsn, severity_name="HIGH"))
        with connect(dsn) as connection:
            rated = _finding(connection, finding_id)
            assert rated["severity"] == "HIGH"

        _new_revision(dsn)
        _exhaust(dsn, dsn_campaign, 5.0)  # the owner campaign is spent now
        report = _assess(dsn, dsn_campaign, _client(dsn, severity_name="LOW"))

        assert report.unrated == 1
        with connect(dsn) as connection:
            current = _finding(connection, finding_id)
            assert current["severity"] == "HIGH", "a refusal never replaces a rating"
            assert current["current_assessment"] == rated["current_assessment"]
            history = _history(dsn, finding_id)
        assert [entry["severity"] for entry in history] == ["HIGH", "UNRATED"]
        refusal = history[-1]
        assert refusal["failure"]["code"] == "POLICY_DENIED"
        assert dsn_campaign in refusal["failure"]["message"], "the reason names the campaign"


def test_a_never_rated_finding_adopts_the_refusal_with_its_reason() -> None:
    """No rating yet: the refusal is what the finding shows, and the reason comes with it."""
    with _database() as dsn:
        with connect(dsn) as connection:
            finding_id = str(support.findings_by_cve(connection)[CVE]["finding_id"])
        _exhaust(dsn, CAMPAIGN_ID, 5.0)
        _assess(dsn, CAMPAIGN_ID, _client(dsn))
        with connect(dsn) as connection:
            current = _finding(connection, finding_id)
            assert current["severity"] == "UNRATED"
            assert current["current_assessment"] is not None, "the reason is the current record"
            rows = connection.execute(
                "SELECT severity, assessment->'failure'->>'code' AS code FROM severity_assessment"
                " WHERE assessment_id = %s",
                (current["current_assessment"],),
            ).fetchone()
        assert rows is not None
        assert (rows["severity"], rows["code"]) == ("UNRATED", "POLICY_DENIED")


def test_a_later_successful_reassessment_replaces_the_rating() -> None:
    """A real answer always wins: HIGH -> (refusal kept out) -> MEDIUM."""
    with _database() as dsn:
        with connect(dsn) as connection:
            finding_id = str(support.findings_by_cve(connection)[CVE]["finding_id"])
        _assess(dsn, CAMPAIGN_ID, _client(dsn, severity_name="HIGH"))
        _new_revision(dsn)
        _exhaust(dsn, CAMPAIGN_ID, 5.0)
        _assess(dsn, CAMPAIGN_ID, _client(dsn))
        _new_revision(dsn)

        payer = support.second_campaign(dsn, tokens=100_000, cost=5.0, share=10)
        report = _assess(dsn, payer, _client(dsn, severity_name="MEDIUM"))

        assert report.unrated == 0
        with connect(dsn) as connection:
            current = _finding(connection, finding_id)
            assert current["severity"] == "MEDIUM"
            history = _history(dsn, finding_id)
        assert [entry["severity"] for entry in history] == ["HIGH", "UNRATED", "MEDIUM"]
