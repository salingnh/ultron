"""Every G2.4 soak check runs, read-only, against the contract chain (item 120).

A check with a typo in a column name would only show up after the pilot started, so the SQL is
exercised here against a migrated throwaway database. The checks that need the running stack (C13)
or its API (C16) are covered by the stack itself; C11's graph half is stubbed because Neo4j is the
stack's own dependency and the projector lag is what the SQL can prove.
"""

from __future__ import annotations

import importlib.util
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.db_support import migrated_database, requires_postgres

REPO = Path(__file__).resolve().parents[1]
SOAK = REPO / "scripts" / "soak"

pytestmark = requires_postgres


def load(name: str) -> Any:
    path = SOAK / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"soak_{name}_sql_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


checks = load("checks")
workload = load("workload")

RUN = "g24-test"


@pytest.fixture()
def connection(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    # Neo4j is not part of the database test; the graph half of C11 is stubbed to "same as PG".
    # C11 asks for one graph read that returns `assets,edges,findings` in a single string column.
    monkeypatch.setattr(checks.support, "neo4j_query", lambda cypher: [{"counts": "0,0,0"}])
    import psycopg
    from psycopg.rows import dict_row

    with (
        migrated_database() as dsn,
        psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as conn,
    ):
        conn.execute("SET search_path = aegis, public")
        yield conn


def context() -> Any:
    return checks.Context(run_id=RUN, live=False)


def test_sql_checks_run_on_an_empty_run(connection: Any) -> None:
    ctx = context()
    passing = [
        checks.c0_counters,
        checks.c1_duplicate_jobs,
        checks.c2_result_duplicates,
        checks.c3_observation_provenance,
        checks.c4_finding_provenance,
        checks.c5_dependency_order,
        checks.c6_wait_reasons,
        checks.c7_stuck_jobs,
        checks.c8_stuck_sessions_and_campaigns,
        checks.c9_ledger_consistency,
        checks.c10_policy_limits,
        checks.c12_canaries,
        checks.c14_database_hygiene,
        checks.c15_spend,
        checks.c16_api_consistency,
    ]
    for function in passing:
        collected = function(connection, ctx)
        assert collected, function.__name__
        for item in collected:
            assert item.ok, (function.__name__, item)
            assert item.value is not None


def test_projection_check_reports_the_missing_projector(connection: Any) -> None:
    (item,) = checks.c11_graph_and_projection(connection, context())
    # A fresh database has no `m23-projector#g<N>` cursor, so the check must say so - not crash.
    assert item.ok is False
    assert "no cursor" not in item.title  # the title is stable; the value carries the detail
    assert item.value["projector_lag"] is None
    assert item.value["postgres_assets"] == 0


def test_the_workload_fits_the_policy_cap(connection: Any) -> None:
    body = workload.campaign_for(1, run_id=RUN)
    assert body["policy"]["budget"]["max_agent_sessions"] >= workload.STEPS_PER_CAMPAIGN_INITIAL


#: C2 as it was written before 2026-12-07: a correlated count per SUCCEEDED job. `ingestion_inbox`
#: has no index on `job_id` (the product never looks a result up by job), so that form seq-scanned
#: the inbox once per job and answered 18-21 s at ~7,250 jobs - past `read_only_connection`'s 20 s
#: statement timeout (the `g24-7d` C2 violation). The set-based rewrite must answer the same count.
OLD_C2_SQL = (
    "WITH soak AS (SELECT campaign_id, coalesce(labels->>'canary','') AS canary"
    " FROM aegis.campaign WHERE labels->>'soak_run' = %s)"
    " SELECT count(*) AS n FROM soak c JOIN aegis.scan_job j USING (campaign_id)"
    " WHERE j.status = 'SUCCEEDED'"
    "   AND (SELECT count(*) FROM aegis.ingestion_inbox i WHERE i.job_id = j.job_id) <> 1"
)


def test_c2_answers_what_the_correlated_query_answered(connection: Any) -> None:
    """0, 1 and 2 envelopes on one SUCCEEDED job each: both queries name the same two bad jobs."""
    from tests.support_ingestion import CAMPAIGN_ID, seed_campaign, seed_job

    seed_campaign(connection)
    connection.execute(
        "UPDATE campaign SET labels = %s::jsonb WHERE campaign_id = %s",
        ('{"soak_run": "' + RUN + '"}', CAMPAIGN_ID),
    )
    jobs = [seed_job(connection, f"c2-envelopes-{index}") for index in range(3)]
    for job_id, envelopes in zip(jobs, (0, 1, 2), strict=True):
        connection.execute("UPDATE scan_job SET status = 'SUCCEEDED' WHERE job_id = %s", (job_id,))
        for index in range(envelopes):
            connection.execute(
                "INSERT INTO ingestion_inbox (event_id, dedup_key, job_id, payload_hash, status,"
                " hash_version) VALUES (%s, %s, %s, %s, 'accepted', 'aegis-c14n/1')",
                (str(uuid.uuid4()), f"{job_id}:{index}", job_id, "a" * 64),
            )
    old = connection.execute(OLD_C2_SQL, (RUN,)).fetchone()["n"]
    (item,) = checks.c2_result_duplicates(connection, context())
    assert old == 2
    assert item.value["jobs_with_wrong_envelopes"] == old
