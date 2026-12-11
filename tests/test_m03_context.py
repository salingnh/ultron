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
from aegis.m03_agent.context import PostgresContextSource, read_service_inventory
from aegis.m03_agent.session import build_deps, run_session
from aegis.m04_model.fake import FakeModelClient
from aegis.m05_registry.mcp.session import PostgresSessionDirectory
from tests.db_support import (
    connect as tuple_connect,
)
from tests.db_support import (
    migrated_database,
    policy_document,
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
    """Add `count` IP seed targets *as assets*, the way campaign creation does.

    `insert_seed_assets` (M01) makes a seed an asset and an `asset_campaign` member before any job
    runs; the surface map reads `asset_campaign`, so a target row alone would not be on it.
    """
    from aegis.m05_registry.ids import uuid7

    with tuple_connect(dsn) as connection, connection.transaction():
        for index in range(count):
            key = f"ip:10.8.0.{index + 1}"
            connection.execute(
                "INSERT INTO campaign_target (target_id, scope_id, kind, raw_value, canonical_key)"
                " VALUES (%s, %s, 'ip', %s, %s)",
                (str(uuid7()), scope_id, f"10.8.0.{index + 1}", key),
            )
            asset_id = str(uuid7())
            connection.execute(
                "INSERT INTO asset (asset_id, canonical_key, kind, first_seen, last_seen,"
                " normalization_version) VALUES (%s, %s, 'ip', now(), now(), 'aegis-norm/1')",
                (asset_id, key),
            )
            connection.execute(
                "INSERT INTO asset_campaign (asset_id, campaign_id, first_seen)"
                " VALUES (%s, %s, now())",
                (asset_id, campaign_id),
            )


def _host_assets(dsn: str, campaign_id: str, count: int) -> None:
    """`count` IP host assets on the campaign's surface, none of them scanned yet."""
    from aegis.m05_registry.ids import uuid7

    with tuple_connect(dsn) as connection, connection.transaction():
        for index in range(count):
            asset_id = str(uuid7())
            connection.execute(
                "INSERT INTO asset (asset_id, canonical_key, kind, first_seen, last_seen,"
                " normalization_version) VALUES (%s, %s, 'ip', now(), now(), 'aegis-norm/1')",
                (asset_id, f"ip:10.7.0.{index + 1}"),
            )
            connection.execute(
                "INSERT INTO asset_campaign (asset_id, campaign_id, first_seen)"
                " VALUES (%s, %s, now())",
                (asset_id, campaign_id),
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


def _session_deps(
    dsn: str, observations: list[dict[str, Any]], *, model: FakeModelClient | None = None
) -> Any:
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
        model=model or FakeModelClient(responses=[decision_response("wait", "context built")]),
    )


def test_excluded_discovered_host_is_absent_from_planning_context() -> None:
    with migrated_database() as dsn:
        seeded = seed_campaign(
            dsn, policy=policy_document(scope_exclusions={"hosts": ["10.9.0.1"]})
        )
        model = FakeModelClient(responses=[decision_response("wait", "scope checked")])
        deps = _session_deps(dsn, _graph_observations(2), model=model)
        request = session_request(
            campaign_id=seeded.campaign_id,
            session_id=f"{seeded.campaign_id}:scope",
            objective="Check the currently discovered addresses",
        )

        result = run(run_session(request, deps))

        assert result.outcome.job_ids == ()
        assert len(model.calls) == 1
        sent = model.calls[0].model_dump_json()
        assert "ip:10.9.0.1" not in sent
        assert "ip:10.9.0.2" in sent


def test_a_cut_observation_window_is_not_a_cut_decision_context() -> None:
    """12 seeds + 20 observations > 30: the window is cut, the surface map is not (item 117).

    The map and the complete service inventory are the completeness carriers; the window is a
    recency digest. A campaign whose window overflowed therefore records no `CONTEXT_TRUNCATED`,
    and M02's finalize does not turn `objective_met` into `coverage_incomplete` for it.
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
            surface = connection.execute(
                "SELECT count(*) AS n FROM asset_campaign WHERE campaign_id = %s",
                (seeded.campaign_id,),
            ).fetchone()
            result = finalize(connection, seeded.campaign_id, "objective_met")

    assert session.outcome.job_ids == ()
    assert blockers == []
    assert surface is not None
    assert surface["n"] == 11  # the fixture's known asset + the 10 added seed assets
    assert result.context_truncated is False
    assert CONTEXT_TRUNCATED not in result.limitation_codes


def test_a_cut_surface_map_is_recorded_and_refuses_objective_met() -> None:
    """61 host assets needing work: the prompt's 60-line block hides one, so the gate is honest.

    Item 117 condition 1: the limitation is not only about the DB cap (256). A host asset line the
    prompt drops, whose gap no rendered service line names, is a cut decision context - recorded
    with the count, and M02's finalize refuses `objective_met`.
    """
    with migrated_database() as dsn:
        seeded = seed_campaign(dsn)
        _host_assets(dsn, seeded.campaign_id, 61)
        deps = _session_deps(dsn, _graph_observations(0))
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
    assert payload["assets_omitted"] == 0  # the map itself fits (61 < 256)
    assert payload["assets_hidden"] == 2  # 61 needing work + the fixture's known asset
    assert payload["services_omitted"] == 0
    assert result.context_truncated is True
    assert result.reason.startswith("coverage_incomplete:")


def test_the_inventory_carries_the_names_that_resolve_to_a_service() -> None:
    """Item 137: the agent is offered exactly the names the campaign resolved to the address.

    The same read (`common.service_names`) is what M05 checks a `hosts` pair against, so the
    inventory and the signer cannot disagree. A name resolving elsewhere is not attached.
    """
    name = "dns:web.lab.aegis.test"
    elsewhere = "dns:elsewhere.lab.aegis.test"
    key = "service:10.114.53.10:443/tcp"
    with pipeline_database(jobs=1) as (dsn, jobs):
        assets = [
            asset(SEED_ASSET_KEY, "domain"),
            asset(name, "domain"),
            asset(elsewhere, "domain"),
            asset(key, "service", discovered_from=(SEED_ASSET_KEY,)),
        ]
        observations = [
            observation(key, "net.port_state", "open", evidence_refs=RAW_REF),
            observation(key, "service.protocol", "https", evidence_refs=RAW_REF),
            observation(
                name, "dns.record", {"type": "A", "value": "10.114.53.10"}, evidence_refs=RAW_REF
            ),
            observation(
                name,
                "dns.record",
                {"type": "AAAA", "value": "2001:db8::10"},
                evidence_refs=RAW_REF,
            ),
            observation(
                elsewhere,
                "dns.record",
                {"type": "A", "value": "10.114.53.99"},
                evidence_refs=RAW_REF,
            ),
        ]
        ingest(dsn, jobs[0], assets=assets, observations=observations, coverage=[key])

        context = PostgresContextSource(lambda: dict_connect(dsn)).load(CAMPAIGN_ID, cursor=0)

    assert [item["key"] for item in context.services] == [key]
    assert context.services[0]["names"] == [name]


def test_the_inventory_carries_the_tls_state_per_service() -> None:
    """Item 171: the TLS step needs the newest tls.fingerprint job of each service, not a guess.

    A service with no TLS job is `none` (actionable when its probe is done); a successful TLS job
    makes it `done` so the prompt does not offer the same work again.
    """
    key = "service:10.114.53.10:443/tcp"
    with pipeline_database(jobs=2) as (dsn, jobs):
        assets = [
            asset(SEED_ASSET_KEY, "domain"),
            asset(key, "service", discovered_from=(SEED_ASSET_KEY,)),
        ]
        observations = [
            observation(key, "net.port_state", "open", evidence_refs=RAW_REF),
            observation(key, "service.protocol", "https", evidence_refs=RAW_REF),
        ]
        ingest(dsn, jobs[0], assets=assets, observations=observations, coverage=[key])
        with dict_connect(dsn) as connection:
            before, _ = read_service_inventory(connection, CAMPAIGN_ID)
        assert before[0]["tls"] == "none"

        from tests.support_ingestion import seed_job

        with tuple_connect(dsn) as connection:
            tls_job = seed_job(
                connection, "item171:tls", capability="tls.fingerprint", targets=[key]
            )
        with dict_connect(dsn) as connection:
            after, _ = read_service_inventory(connection, CAMPAIGN_ID)
        # A queued TLS job is `pending`; the same newest-job mapping as fingerprint/probe.
        assert after[0]["tls"] == "pending"
        assert after[0]["tls_job_id"] == tls_job
