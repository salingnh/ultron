"""Item 96: the decision context may be cut, but target selection must not be.

Two regressions are pinned here, both from the live G5 finding:

* **the complete service inventory** - the observation window is 30 items (and the graph answer
  is paginated), so a campaign with many seeds lost open services before the scripted policy
  could propose `service.fingerprint`. `PostgresContextSource` now reads every open service and
  its fingerprint/probe coverage from the campaign's own rows; this module proves that read is
  complete while the observation window is cut.
* **the honest verdict** - when a decision context WAS cut, the session records a
  `CONTEXT_TRUNCATED` limitation in the campaign ledger and M02's finalize turns `objective_met`
  into `coverage_incomplete`; the campaign must never claim a surface it could not see.

The task tests (policy targeting) are in `test_m03_demo.py`; these need PostgreSQL because they
read the real schema and the real ledger.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import psycopg

from aegis.m02_orchestrator.finalize import CONTEXT_TRUNCATED, finalize
from aegis.m03_agent.config import SessionConfig
from aegis.m03_agent.context import PostgresContextSource
from aegis.m03_agent.session import build_deps, run_session
from aegis.m04_model.fake import FakeModelClient
from aegis.m05_registry.mcp.session import PostgresSessionDirectory
from tests.db_support import (
    connect as tuple_connect,
)
from tests.db_support import (
    migrated_database,
    requires_postgres,
    seed_campaign,
)
from tests.m03_support import (
    InProcessToolClient,
    decision_response,
    graph_answers,
    run,
    service,
    session_request,
)
from tests.m23_support import (
    CAMPAIGN_ID,
    ingest,
    pipeline_database,
)
from tests.m23_support import (
    connect as dict_connect,
)
from tests.support_ingestion import SEED_ASSET_KEY, asset, observation

pytestmark = requires_postgres

CONFIG = SessionConfig(model="scripted-test", max_steps=6, in_session_idle_rounds=2)
RAW_REF = [{"local_ref": "raw"}]


def _service_keys(count: int) -> list[str]:
    return [f"service:10.114.53.{10 + index}:80/tcp" for index in range(count)]


def _m05_connect(dsn: str) -> Any:
    """M05 reads rows by position; M03's own connections use `dict_row` (never shared)."""
    connection = psycopg.connect(dsn, autocommit=True)
    connection.execute("SET search_path = aegis, public")
    return connection


def test_the_inventory_is_complete_when_the_observation_window_is_cut() -> None:
    """15 open services, 45 observations: the window keeps 30 rows, the inventory keeps all 15.

    This is the root-cause read: `services` is a DISTINCT ON over the campaign's observations and
    `scan_job.targets`, not a slice of the newest 30 rows the model sees.
    """
    keys = _service_keys(15)
    with pipeline_database(jobs=1) as (dsn, jobs):
        assets = [asset(SEED_ASSET_KEY, "domain")] + [
            asset(key, "service", discovered_from=(SEED_ASSET_KEY,)) for key in keys
        ]
        observations = [
            observation(key, "net.port_state", "open", evidence_refs=RAW_REF) for key in keys
        ] + [observation(key, "service.protocol", "http", evidence_refs=RAW_REF) for key in keys]
        # Filler rows so the 30-row observation window cannot hold the whole campaign.
        observations += [
            observation(
                SEED_ASSET_KEY,
                "dns.record",
                {"type": "A", "value": f"10.0.9.{index}"},
                evidence_refs=RAW_REF,
            )
            for index in range(15)
        ]
        ingest(dsn, jobs[0], assets=assets, observations=observations, coverage=keys)

        context = PostgresContextSource(lambda: dict_connect(dsn)).load(CAMPAIGN_ID, cursor=0)

    assert len(context.observations) == 30  # the window the model is given
    assert context.services_total == 15
    assert [item["key"] for item in context.services] == keys
    assert all(item["protocol"] == "http" for item in context.services)
    assert all(
        item["fingerprint"] == "none" and item["probe"] == "none" for item in context.services
    )


def _seed_targets(dsn: str, campaign_id: str, scope_id: str, count: int) -> None:
    """Add `count` IP seed targets, so `build_context`'s window overflows before any scan."""
    from aegis.m05_registry.ids import uuid7

    with tuple_connect(dsn) as connection, connection.transaction():
        for index in range(count):
            connection.execute(
                "INSERT INTO campaign_target (target_id, scope_id, kind, raw_value, canonical_key)"
                " VALUES (%s, %s, 'ip', %s, %s)",
                (str(uuid7()), scope_id, f"10.8.0.{index + 1}", f"ip:10.8.0.{index + 1}"),
            )


def _graph_observations(count: int) -> list[dict[str, Any]]:
    return [
        {
            "observation_id": f"01900000-0000-7000-8000-{index + 1:012d}",
            "subject": f"ip:10.9.0.{index + 1}",
            "predicate": "asset.seen",
            "value_summary": "true",
            "confidence": 1.0,
            "observed_at": "2026-11-29T00:00:00Z",
        }
        for index in range(count)
    ]


def _session_deps(dsn: str, observations: list[dict[str, Any]]) -> Any:
    tool_client = InProcessToolClient(
        service(
            sessions=PostgresSessionDirectory(lambda: _m05_connect(dsn)),
            graph=graph_answers(observations=observations, revision=1),
        )
    )

    @asynccontextmanager
    async def _open() -> AsyncIterator[Any]:
        try:
            yield tool_client
        finally:
            await tool_client.aclose()

    return build_deps(
        config=CONFIG,
        dsn=dsn,
        tools=_open,
        model=FakeModelClient(responses=[decision_response("wait", "context built")]),
    )


def test_a_cut_decision_context_is_recorded_and_refuses_objective_met() -> None:
    """12 seeds + 20 observations = 32 > 30: the session records what it lost, and finalize obeys.

    The campaign is plain `seed_campaign` (2 targets); ten more IP targets make 12. The graph
    answer carries 20 M23 observations, so `build_context` has to drop two - the condition the
    live 12-seed campaign hit. `finalize(objective_met)` must answer `coverage_incomplete`, even
    though there is no failed job and no incomplete result.
    """
    with migrated_database() as dsn:
        seeded = seed_campaign(dsn)
        _seed_targets(dsn, seeded.campaign_id, seeded.scope_id, 10)
        deps = _session_deps(dsn, _graph_observations(20))
        request = session_request(
            campaign_id=seeded.campaign_id,
            session_id=f"{seeded.campaign_id}:cycle-0",
            objective="Discover ports and services on the campaign's addresses",
        )

        session = run(run_session(request, deps))

        with dict_connect(dsn) as connection:
            blockers = connection.execute(
                "SELECT payload FROM campaign_ledger"
                " WHERE campaign_id = %s AND kind = 'blocker' AND payload->>'code' = %s",
                (seeded.campaign_id, CONTEXT_TRUNCATED),
            ).fetchall()
            result = finalize(connection, seeded.campaign_id, "objective_met")

    assert session.outcome.job_ids == ()
    assert len(blockers) == 1
    payload = blockers[0]["payload"]
    assert payload["observations_omitted"] == 2  # 12 seed observations + 20 rows - 30
    assert payload["services_omitted"] == 0
    assert result.context_truncated is True
    assert CONTEXT_TRUNCATED in result.limitation_codes
    assert result.reason.startswith("coverage_incomplete:")
    assert "truncated decision context" in result.reason
