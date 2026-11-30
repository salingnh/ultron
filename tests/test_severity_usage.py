"""A severity assessment's model call is recorded on the database that references it (item 106).

The live defect this module pins: `assess_pending` holds the caller's connection in a transaction
(and a `FOR UPDATE` on the finding) for the whole model call. The assessment's `agent_session` row
used to be inserted on that same connection, so M04's usage sink - which writes `model_usage` from
its **own** connection - could not see it, and `model_usage_session_id_fkey` refused the row. Every
live assessment ended `UNRATED` with `INTERNAL_ERROR`, and the provider calls were spent without a
usage row.

The tests use the production sink (`PostgresUsageSink`, a second connection), not the in-memory
fake, so the FK is real. Three rules are proven:

* a live assessment succeeds, stores an agent severity, writes exactly one usage row for its own
  session and charges that cost to the campaign's budget;
* the `agent_session` row is committed before the provider is called (the sink's own FK is the
  proof: it can only pass on a committed row);
* a failing sink leaves no orphan (the session is FAILED, never RUNNING) and no silent spend (the
  attempt is reported, the assessment names the failure and no budget is charged).
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest

from aegis.m04_model.fake import FakeModelClient
from aegis.m04_model.usage import ModelUsage, PostgresUsageSink
from aegis.m20_vuln import severity
from aegis.m20_vuln.findings import FindingsEngine
from aegis.m20_vuln.matching import Matcher
from tests import g16c_support as fixtures
from tests import severity_support as support
from tests.db_support import requires_postgres
from tests.m23_support import CAMPAIGN_ID, connect, ingest, pipeline_database

pytestmark = requires_postgres

MODEL = "severity-test-model"
CVE = "CVE-2021-41773"
PROVIDER = "openai"
BASE_COST_LIMIT = 5.0
CALL_COST = 0.00105  # `contracts/fixtures/valid/model-response.completed.anthropic.json`


@dataclass
class CountingSink:
    """A sink that counts attempts (and can fail), for the paths that must not reach it."""

    fail: bool = False
    rows: list[ModelUsage] = field(default_factory=list)

    async def record(self, row: ModelUsage) -> None:
        self.rows.append(row)
        if self.fail:
            raise RuntimeError("the usage sink is unavailable")


@pytest.fixture()
def database() -> Iterator[str]:
    with pipeline_database(jobs=2) as (dsn, jobs):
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


def live_client(dsn: str, sink: Any) -> FakeModelClient:
    """A client with scripted answers whose usage goes to a real sink on its own connection."""
    with connect(dsn) as connection:
        finding_id = str(support.findings_by_cve(connection)[CVE]["finding_id"])
        evidence_id = support.evidence_of(connection, finding_id)
    return FakeModelClient(responses=[support.completed_response(evidence_id)], usage=sink)


def assess(dsn: str, client: FakeModelClient) -> severity.QueueReport:
    with connect(dsn) as connection:
        return severity.assess_pending(
            connection,
            campaign_id=CAMPAIGN_ID,
            only_vulnerabilities=[CVE],
            model=client,
            provider=PROVIDER,
            model_name=MODEL,
        )


def usage_rows(connection: Any) -> list[dict[str, Any]]:
    return [
        dict(row)
        for row in connection.execute(
            "SELECT usage_id, campaign_id, session_id, provider, model, input_tokens,"
            "       output_tokens, cost_usd, status"
            "  FROM model_usage ORDER BY created_at"
        ).fetchall()
    ]


def session_rows(connection: Any) -> list[dict[str, Any]]:
    return [
        dict(row)
        for row in connection.execute(
            "SELECT session_id, status, decision, stop_reason, steps_used FROM agent_session"
            "  ORDER BY started_at"
        ).fetchall()
    ]


def remaining_cost(dsn: str) -> float:
    """The campaign budget the next assessment would see (the same read the assessor makes)."""
    with connect(dsn) as connection:
        finding_id = str(support.findings_by_cve(connection)[CVE]["finding_id"])
        return (
            severity.SeverityAssessor(connection)
            .context(finding_id, trigger="scan")
            .budget.remaining_cost_usd
        )


def test_the_default_output_budget_leaves_room_for_a_reasoning_answer() -> None:
    """Item 106's live run: 1 024 tokens were consumed entirely by reasoning, with no content."""
    assert severity.DEFAULT_MAX_OUTPUT_TOKENS >= 4096


def test_a_live_assessment_records_its_usage_and_charges_the_campaign_budget(database: str) -> None:
    before = remaining_cost(database)
    client = live_client(database, PostgresUsageSink(database))

    report = assess(database, client)

    assert report.candidates == 1 and report.assessed == 1
    assert report.unrated == 0, report.findings
    assert report.model_calls == 1
    with connect(database) as connection:
        assessments = support.assessment_rows(connection)
        [row] = [item for item in assessments if item["kind"] == "agent"]
        assert row["severity"] == "MEDIUM"
        assert row["assessment"]["assessed_by"]["model"] == MODEL
        assert row["assessment"]["assessed_by"]["session_id"] == client.calls[0].session_id.root

        rows = usage_rows(connection)
        assert len(rows) == 1, rows
        assert str(rows[0]["session_id"]) == row["assessment"]["assessed_by"]["session_id"]
        assert rows[0]["status"] == "ok"
        assert rows[0]["model"], "the usage row names the model that answered"
        assert float(rows[0]["cost_usd"]) == pytest.approx(CALL_COST)

        [session] = session_rows(connection)
        assert str(session["session_id"]) == str(rows[0]["session_id"])
        assert session["status"] == "SUCCEEDED"
        assert session["steps_used"] == 1

    assert remaining_cost(database) == pytest.approx(before - CALL_COST)


def test_a_failing_sink_leaves_no_orphan_and_no_silent_spend(database: str) -> None:
    before = remaining_cost(database)
    sink = CountingSink(fail=True)
    client = live_client(database, sink)

    report = assess(database, client)

    assert len(sink.rows) == 1, "the assessment must have tried to record exactly one call"
    assert report.unrated == 1
    assert report.model_calls == 1, "a provider call was attempted and must be reported"
    with connect(database) as connection:
        [row] = support.assessment_rows(connection)
        failure = row["assessment"]["failure"]
        assert row["severity"] == "UNRATED"
        assert failure["code"] == "INTERNAL_ERROR"
        assert "model call failed" in failure["message"]
        assert "not in model_usage" in failure["message"]
        # no orphan: the row exists and is closed, not RUNNING
        [session] = session_rows(connection)
        assert str(session["session_id"]) == failure["session_id"]
        assert session["status"] == "FAILED"
        assert session["stop_reason"] == "INTERNAL_ERROR"
        # no silent spend: nothing was charged (the sink failed, so nothing could be)
        assert usage_rows(connection) == []
    assert remaining_cost(database) == pytest.approx(before)


def test_no_provider_call_is_made_when_the_session_row_is_not_visible(
    database: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pre-flight: a call whose usage could not be written is not made at all."""
    sink = CountingSink()
    client = live_client(database, sink)
    monkeypatch.setattr(severity.SeverityAssessor, "_session_visible", lambda self, _sid: False)

    report = assess(database, client)

    assert sink.rows == [], "no provider call may happen when the row is not visible"
    assert client.calls == [], "the provider must not be reached"
    assert report.unrated == 1
    assert report.model_calls == 0
    with connect(database) as connection:
        [row] = support.assessment_rows(connection)
        assert row["assessment"]["failure"]["code"] == "INTERNAL_ERROR"
        assert "no provider call was made" in row["assessment"]["failure"]["message"]
        [session] = session_rows(connection)
        assert session["status"] == "FAILED", "the row must not be left RUNNING"
