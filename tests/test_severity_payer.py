"""Who pays for a severity assessment (item 106): the campaign that asks, else the finding's owner.

A finding belongs to the asset, not to a campaign: a second campaign that re-observes the same host
sees the same `finding` row. Before this rule, every assessment of that row was booked to
`finding.first_campaign_id`, so when the first campaign had spent its LLM budget, every later
campaign's finalize was refused `POLICY_DENIED` and the finding stayed UNRATED for good (live:
`01a22ac0…` exhausted, `01a22ac3…` had 180 852 tokens left and both assessments still said
"tokens=0").

The rule tested here:

* `assess_pending(campaign_id=X)` books the assessment to X - budget, policy version, the
  `agent_session` row and the `model_usage` row - so X pays for what X observed;
* a campaign is never charged for a finding whose asset it did not observe: the queue is X's
  `asset_campaign` membership, and a finding outside it gets no assessment at all;
* with no campaign (the intel re-assessment consumer, an operator request) the finding's owner pays,
  and when that budget is spent the UNRATED reason **names the campaign** that refused it.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from psycopg.types.json import Jsonb

from aegis.m04_model.fake import FakeModelClient
from aegis.m04_model.usage import PostgresUsageSink
from aegis.m20_vuln import severity
from aegis.m20_vuln.findings import FindingsEngine
from aegis.m20_vuln.matching import Matcher
from aegis.m27_ingestion.ids import uuid7
from tests import g16c_support as fixtures
from tests import severity_support as support
from tests.db_support import policy_document, requires_postgres
from tests.m23_support import CAMPAIGN_ID, connect, ingest, pipeline_database

pytestmark = requires_postgres

MODEL = "severity-test-model"
PROVIDER = "openai"
CVE = "CVE-2021-41773"
ACTOR = {"kind": "operator", "id": "fixture-operator"}


def _policy(*, tokens: int, cost: float) -> str:
    document = policy_document(
        budget={"max_jobs": 50, "max_llm_tokens": tokens, "max_llm_cost_usd": cost}
    )
    return json.dumps(document)


@contextmanager
def _database(*, owner_tokens: int = 0, owner_cost: float = 0.0) -> Iterator[str]:
    """One pipeline database whose owner campaign (the finding's `first_campaign_id`) is bounded."""
    policy = _policy(tokens=owner_tokens, cost=owner_cost)
    with pipeline_database(jobs=2, policy=policy) as (dsn, jobs):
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


def _second_campaign(dsn: str, *, tokens: int = 100_000, cost: float = 5.0, share: int = 0) -> str:
    """A campaign that asks for an assessment; `share` copies that many of the assets into it."""
    campaign_id, scope_id = str(uuid7()), str(uuid7())
    with connect(dsn) as connection, connection.transaction():
        connection.execute(
            "INSERT INTO policy_snapshot (policy_version, campaign_id, policy, policy_hash,"
            " created_by) VALUES ('roe-2', %s, %s, %s, %s)",
            (
                campaign_id,
                Jsonb(json.loads(_policy(tokens=tokens, cost=cost))),
                "2" * 64,
                Jsonb(ACTOR),
            ),
        )
        connection.execute(
            "INSERT INTO scope_snapshot (scope_id, campaign_id, targets) VALUES (%s, %s, %s)",
            (scope_id, campaign_id, Jsonb({"domains": ["seed.internal.example"]})),
        )
        connection.execute(
            "INSERT INTO campaign (campaign_id, name, objective, current_policy_version, scope_id,"
            " created_by) VALUES (%s, 'payer', 'budget attribution', 'roe-2', %s, %s)",
            (campaign_id, scope_id, Jsonb(ACTOR)),
        )
        connection.execute(
            "INSERT INTO asset_campaign (asset_id, campaign_id, first_seen)"
            " SELECT asset_id, %s, now() FROM asset WHERE kind = 'service' ORDER BY asset_id"
            " LIMIT %s",
            (campaign_id, share),
        )
    return campaign_id


def _client(dsn: str) -> FakeModelClient:
    sink = PostgresUsageSink(dsn)
    with connect(dsn) as connection:
        evidence = support.evidence_of(
            connection, str(support.findings_by_cve(connection)[CVE]["finding_id"])
        )
    return FakeModelClient(responses=[support.completed_response(evidence)] * 4, usage=sink)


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


def _usage(dsn: str) -> list[dict[str, Any]]:
    with connect(dsn) as connection:
        return [
            dict(row)
            for row in connection.execute(
                "SELECT campaign_id, session_id, model, cost_usd FROM model_usage"
                " ORDER BY created_at"
            ).fetchall()
        ]


def test_the_campaign_that_asks_pays_even_when_the_finders_first_campaign_is_spent() -> None:
    """Live case (item 106): Y exhausted, X has room → X's finalize rates the finding."""
    with _database(owner_tokens=0, owner_cost=0.0) as dsn:
        payer = _second_campaign(dsn, share=10)
        report = _assess(dsn, payer, _client(dsn))
        assert report.unrated == 0 and report.model_calls == 1
        with connect(dsn) as connection:
            [row] = support.assessment_rows(connection)
            assert row["severity"] == "MEDIUM" and "failure" not in row["assessment"]
            [usage] = _usage(dsn)
            assert str(usage["campaign_id"]) == payer
            [session] = connection.execute(
                "SELECT campaign_id, status FROM agent_session"
            ).fetchall()
            assert str(session["campaign_id"]) == payer
            assert session["status"] == "SUCCEEDED"


def test_a_campaign_never_pays_for_a_finding_it_did_not_observe() -> None:
    """X's queue is X's assets: a finding of another campaign is neither assessed nor charged."""
    with _database(owner_tokens=100_000, owner_cost=5.0) as dsn:
        stranger = _second_campaign(dsn, share=0)
        assert severity.pending_findings(_connect(dsn), campaign_id=stranger) == [], (
            "a campaign with no assets has an empty queue"
        )
        report = _assess(dsn, stranger, _client(dsn))
        assert report.candidates == 0 and report.model_calls == 0
        assert _usage(dsn) == []
        with connect(dsn) as connection:
            assert support.assessment_rows(connection) == []


def test_the_unrated_reason_names_the_campaign_whose_budget_ran_out() -> None:
    """The operator can tell which campaign refused the assessment without a database query."""
    with _database(owner_tokens=0, owner_cost=0.0) as dsn:
        own = _second_campaign(dsn, tokens=0, cost=0.0, share=10)
        report = _assess(dsn, own, _client(dsn))
        assert report.unrated == 1
        with connect(dsn) as connection:
            [row] = support.assessment_rows(connection)
            message = row["assessment"]["failure"]["message"]
            assert own in message, message
            assert "budget is exhausted" in message


def test_without_a_campaign_the_findings_owner_pays_and_is_named() -> None:
    """Intel re-assessment and operator requests have no campaign: the owner's budget decides."""
    with _database(owner_tokens=0, owner_cost=0.0) as dsn:
        report = _assess(dsn, None, _client(dsn))
        assert report.unrated == 1
        with connect(dsn) as connection:
            [row] = support.assessment_rows(connection)
            assert CAMPAIGN_ID in row["assessment"]["failure"]["message"]
            assert _usage(dsn) == []


def _connect(dsn: str) -> Any:
    return connect(dsn)
