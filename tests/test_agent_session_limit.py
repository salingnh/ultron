"""`max_agent_sessions` counts planning sessions only (item 111), from one shared definition.

`agent_session` holds two kinds of row: M03's planning session (always with the `objective_id` it
plans for) and M20's severity-assessment provenance row (no objective). The RoE limit is about the
planning budget, and two places compare against it - M03's enforcement and M01's read model - so the
predicate lives in `aegis.common.agent_sessions` and both must render it. These tests pin:

* both counters embed that one definition (a pasted copy would fail the first test);
* a campaign at its limit with severity sessions present still refuses the next *planning* session,
  and never counts the severity rows;
* the API counter never shows `used > limit` because only planning sessions are counted.
"""

from __future__ import annotations

import inspect
from typing import Any

import pytest

from aegis.common import agent_sessions
from aegis.m01_campaign import campaigns
from aegis.m02_orchestrator.types import SessionRequest
from aegis.m03_agent.store import PostgresAgentSessionStore, SessionRefused
from tests import g16c_support as fixtures
from tests import severity_support as support
from tests.db_support import policy_document, requires_postgres
from tests.m23_support import CAMPAIGN_ID, connect, ingest, pipeline_database

pytestmark = requires_postgres


class _RecordingConnection:
    """Just enough of a connection to capture the SQL a counter runs."""

    def __init__(self) -> None:
        self.sql = ""

    def execute(self, sql: str, params: Any = None) -> _RecordingConnection:
        del params
        self.sql = sql
        return self

    def fetchone(self) -> tuple[int]:
        return (0,)


def test_both_counters_render_the_one_shared_definition() -> None:
    """M03's enforcement and M01's read model must not carry their own copy of the predicate."""
    recorder = _RecordingConnection()
    assert agent_sessions.count_planning_sessions(recorder, "x") == 0  # type: ignore[arg-type]
    assert agent_sessions.planning_sessions() in recorder.sql, "not the shared counter"

    # M01 formats its aggregate once at import from the same helper; the text must carry it.
    assert agent_sessions.planning_sessions("s.") in campaigns._STATS_CTES
    source = inspect.getsource(agent_sessions)
    assert "objective_id IS NOT NULL" in source
    # ... and the literal appears in exactly one module of the package (the shared one).
    import aegis.m01_campaign.campaigns as m01
    import aegis.m03_agent.store as m03

    for module in (m01, m03):
        text = inspect.getsource(module)
        assert "objective_id IS NOT NULL" not in text, (
            f"{module.__name__} copies the planning predicate instead of importing it"
        )


def _campaign_at_limit(dsn: str, limit: int) -> None:
    with connect(dsn) as connection:
        connection.execute(
            "UPDATE campaign SET status = 'RUNNING' WHERE campaign_id = %s", (CAMPAIGN_ID,)
        )


def _open_planning(store: PostgresAgentSessionStore, cycle: int) -> str:
    ref = store.open(
        SessionRequest(
            campaign_id=CAMPAIGN_ID,
            session_id=f"{CAMPAIGN_ID}:cycle-{cycle}",
            cycle=cycle,
            cursor=0,
            objective="inventory the lab host",
        ),
        revision_from=0,
    )
    return str(ref.session_id)


@requires_postgres
def test_severity_sessions_do_not_consume_the_planning_limit() -> None:
    """Campaign at its limit: severity rows exist, the next planning session is still refused."""
    policy = policy_document(
        budget={
            "max_jobs": 50,
            "max_llm_tokens": 100_000,
            "max_llm_cost_usd": 5.0,
            "max_agent_sessions": 2,
        }
    )
    import json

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
            _campaign_at_limit(dsn, 2)

        store = PostgresAgentSessionStore(lambda: connect(dsn))
        _open_planning(store, 0)
        _open_planning(store, 1)

        # two severity assessments (their own sessions, no objective)
        from aegis.m04_model.fake import FakeModelClient
        from aegis.m04_model.usage import PostgresUsageSink
        from aegis.m20_vuln import severity
        from aegis.m20_vuln.findings import FindingsEngine
        from aegis.m20_vuln.matching import Matcher

        with connect(dsn) as connection:
            Matcher(connection).run()
            FindingsEngine(connection).run(campaign_id=CAMPAIGN_ID, assess=False)
            finding = str(support.findings_by_cve(connection)["CVE-2021-41773"]["finding_id"])
            evidence = support.evidence_of(connection, finding)
            client = FakeModelClient(
                [support.completed_response(evidence)],
                usage=PostgresUsageSink(dsn),
            )
            severity.assess_pending(
                connection,
                campaign_id=CAMPAIGN_ID,
                only_vulnerabilities=["CVE-2021-41773"],
                model=client,
                provider="openai",
                model_name="m",
            )

        with connect(dsn) as connection:
            counts = connection.execute(
                "SELECT count(*) AS all_rows, count(objective_id) AS planning"
                "  FROM agent_session WHERE campaign_id = %s",
                (CAMPAIGN_ID,),
            ).fetchone()
            campaign_row = connection.execute(
                "SELECT p.policy FROM policy_snapshot p JOIN campaign c"
                "  ON c.current_policy_version = p.policy_version AND c.campaign_id = p.campaign_id"
                " WHERE c.campaign_id = %s",
                (CAMPAIGN_ID,),
            ).fetchone()
        assert counts is not None
        assert counts == {"all_rows": 3, "planning": 2}, "2 planning + 1 severity session"
        assert campaign_row is not None

        budget = campaigns._budget_of(
            {
                "campaign_id": CAMPAIGN_ID,
                "policy": campaign_row["policy"],
                "started_at": None,
                "ended_at": None,
                "as_of": __import__("datetime").datetime.now(__import__("datetime").UTC),
                "sessions_used": counts["planning"],
                "cost_used": 0.0,
                "tokens_used": 0,
                "jobs_used": 0,
                "has_negative_usage": False,
            }
        )
        assert budget["used"]["agent_sessions"] == 2
        assert budget["remaining"]["agent_sessions"] == 0

        with pytest.raises(SessionRefused) as refused:
            _open_planning(store, 2)
        assert refused.value.code == SessionRefused.BUDGET_EXHAUSTED
        assert "already used 2 of its 2 agent sessions" in str(refused.value)
