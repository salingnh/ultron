"""One `budget` ledger entry per assessment session, from what was recorded (item 111).

The Activity feed reads a session's routing group, tokens and cost from `campaign_ledger`
(`budget`), and M03 writes that entry for its planning sessions. A severity-assessment session had
none, so the UI showed a session with no group, no tokens and no cost even though its `model_usage`
rows existed.

The entry M20 writes now:

* carries the **recorded** `model_usage` sums for that session (never an estimate), and
  `remaining_*` read after the charge;
* exists exactly once per assessment session, including a refused/failed one (zero tokens + the
  refusal code, so the reason is visible next to the missing spend);
* is idempotent: a retry that finds the stored assessment (or a crash between the assessment row and
  the ledger append) does not add a second entry.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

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

MODEL = "opencode-go"
CVE = "CVE-2021-41773"


@pytest.fixture()
def database() -> Iterator[str]:
    import json

    policy = policy_document(
        budget={"max_jobs": 50, "max_llm_tokens": 100_000, "max_llm_cost_usd": 5.0}
    )
    with pipeline_database(jobs=2, policy=json.dumps(policy)) as (dsn, jobs):
        receipt = ingest(
            dsn,
            jobs[0],
            assets=fixtures.service_assets(),
            observations=list(fixtures.service_observations()),
            coverage=fixtures.coverage(),
        )
        assert receipt.accepted
        with connect(dsn) as connection:
            fixtures.seed_intel(dsn)
            Matcher(connection).run()
            FindingsEngine(connection).run(campaign_id=CAMPAIGN_ID, assess=False)
        yield dsn


def _finding(dsn: str) -> tuple[str, str]:
    with connect(dsn) as connection:
        finding = str(support.findings_by_cve(connection)[CVE]["finding_id"])
        return finding, support.evidence_of(connection, finding)


def _entries(dsn: str) -> list[dict[str, Any]]:
    with connect(dsn) as connection:
        return [
            dict(row["payload"])
            for row in connection.execute(
                "SELECT payload FROM campaign_ledger WHERE campaign_id = %s AND kind = 'budget'"
                " ORDER BY seq",
                (CAMPAIGN_ID,),
            ).fetchall()
        ]


def _usage(dsn: str, session_id: str) -> tuple[int, float]:
    with connect(dsn) as connection:
        row = connection.execute(
            "SELECT coalesce(sum(input_tokens + output_tokens), 0) AS tokens,"
            "       coalesce(sum(cost_usd), 0) AS spent"
            "  FROM model_usage WHERE session_id = %s",
            (session_id,),
        ).fetchone()
    assert row is not None
    return int(row["tokens"]), float(row["spent"])


def _assess(dsn: str, client: FakeModelClient) -> severity.QueueReport:
    with connect(dsn) as connection:
        return severity.assess_pending(
            connection,
            campaign_id=CAMPAIGN_ID,
            only_vulnerabilities=[CVE],
            model=client,
            provider="openai",
            model_name=MODEL,
        )


def test_one_entry_per_session_with_the_recorded_tokens_cost_and_group(database: str) -> None:
    finding, evidence = _finding(database)
    client = FakeModelClient(
        [support.completed_response(evidence)], usage=PostgresUsageSink(database)
    )
    report = _assess(database, client)
    assert report.model_calls == 1

    entries = _entries(database)
    assert len(entries) == 1, entries
    entry = entries[0]
    with connect(database) as connection:
        session_row = connection.execute(
            "SELECT session_id FROM severity_assessment WHERE finding_id = %s"
            " ORDER BY created_at DESC LIMIT 1",
            (finding,),
        ).fetchone()
        assert session_row is not None
        session_id = str(session_row["session_id"])
        remaining = connection.execute(
            "SELECT p.policy -> 'budget' ->> 'max_llm_cost_usd' AS cap FROM policy_snapshot p"
            " JOIN campaign c ON c.current_policy_version = p.policy_version"
            "  AND c.campaign_id = p.campaign_id WHERE c.campaign_id = %s",
            (CAMPAIGN_ID,),
        ).fetchone()
    tokens, spent = _usage(database, session_id)
    with connect(database) as connection:
        recorded_models = [
            str(row["model"])
            for row in connection.execute(
                "SELECT DISTINCT model FROM model_usage WHERE session_id = %s ORDER BY model",
                (session_id,),
            ).fetchall()
        ]
    assert entry["session_id"] == session_id
    assert entry["sent_tokens"] == tokens > 0, "the recorded tokens, not an estimate"
    assert entry["sent_cost_usd"] == pytest.approx(spent)
    assert entry["models"] == recorded_models, "the group the usage rows name, not a guess"
    assert remaining is not None
    assert float(remaining["cap"]) - entry["sent_cost_usd"] == pytest.approx(
        entry["remaining_cost_usd"]
    ), "remaining is read after the charge"
    assert "code" not in entry


def test_a_refused_assessment_still_gets_one_entry_that_names_its_reason(
    database: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A session that never reached the provider: zero tokens, and the refusal code is visible."""
    finding, _evidence = _finding(database)
    connection = connect(database)
    assessor = severity.SeverityAssessor(
        connection, model=FakeModelClient([]), provider="openai", model_name=MODEL
    )

    monkeypatch.setattr(assessor, "_session_visible", lambda _session_id: False)
    import asyncio

    try:
        outcome = asyncio.run(assessor.assess(finding, trigger="scan", campaign_id=CAMPAIGN_ID))
    finally:
        connection.close()
    assert outcome.severity == "UNRATED"

    entries = _entries(database)
    assert len(entries) == 1, entries
    assert entries[0]["sent_tokens"] == 0 and entries[0]["sent_cost_usd"] == 0.0
    assert entries[0]["models"] == []
    assert entries[0]["code"] == "INTERNAL_ERROR"


def test_a_retry_does_not_add_a_second_entry(database: str) -> None:
    finding, evidence = _finding(database)
    client = FakeModelClient(
        [support.completed_response(evidence)], usage=PostgresUsageSink(database)
    )
    with connect(database) as connection:
        assessor = severity.SeverityAssessor(
            connection, model=client, provider="openai", model_name=MODEL
        )
        import asyncio

        first = asyncio.run(assessor.assess(finding, trigger="scan", campaign_id=CAMPAIGN_ID))
        second = asyncio.run(assessor.assess(finding, trigger="scan", campaign_id=CAMPAIGN_ID))
    assert first.created is True and second.created is False
    assert len(_entries(database)) == 1
