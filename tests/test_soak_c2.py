"""C2's set-based query answers exactly what the old per-job subquery answered (item 120).

The 7-day soak's second halt (2026-12-07T00:55:38Z) was a check defect: the old C2 counted the
inbox with `(SELECT count(*) FROM ingestion_inbox WHERE job_id = j.job_id)` and the table has no
index on `job_id` (the product never looks an envelope up by job), so PostgreSQL scanned the whole
inbox once per SUCCEEDED job. At ~7,250 jobs that crossed the checker's 20 s statement timeout.
The rewrite groups the inbox once and left-joins; this test pins that it counts the same jobs as
wrong on a fixture with 0, 1 and 2 envelopes per job, so the fix cannot hide a real gap.
"""

from __future__ import annotations

import importlib.util
import sys
import uuid
from pathlib import Path
from typing import Any

from tests.db_support import migrated_database, requires_postgres

REPO = Path(__file__).resolve().parents[1]
SOAK = REPO / "scripts" / "soak"
RUN = "c2-equivalence"

#: The query C2 used before the fix, kept here on purpose: the test compares answers.
OLD_C2_SQL = """
WITH soak AS (SELECT campaign_id FROM aegis.campaign WHERE labels->>'soak_run' = %s)
SELECT count(*) AS n FROM soak c JOIN aegis.scan_job j USING (campaign_id)
WHERE j.status = 'SUCCEEDED'
  AND (SELECT count(*) FROM aegis.ingestion_inbox i WHERE i.job_id = j.job_id) <> 1
"""

pytestmark = requires_postgres


def load(name: str) -> Any:
    path = SOAK / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"soak_{name}_c2_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


checks = load("checks")


def _seed(connection: Any, cases: list[tuple[int, str]], monkeypatch: Any) -> None:
    import tests.support_ingestion as ingestion_support

    ingestion_support.seed_campaign(connection)
    connection.execute(
        "UPDATE campaign SET labels = %s WHERE campaign_id = %s",
        ('{"soak_run": "c2-equivalence"}', ingestion_support.CAMPAIGN_ID),
    )
    for index, (envelopes, status) in enumerate(cases):
        job_id = ingestion_support.seed_job(connection, f"c2-{index}")
        # One transition from QUEUED: the DDL makes a terminal status final, and FAILED needs an
        # error row (scan_job_check) the way a real failure carries one.
        connection.execute(
            "UPDATE scan_job SET status = %s, finished_at = now(),"
            " error = CASE WHEN %s = 'FAILED' THEN %s::jsonb ELSE NULL END WHERE job_id = %s",
            (status, status, '{"code": "EXECUTION_TIMEOUT", "message": "fixture"}', job_id),
        )
        for copy in range(envelopes):
            connection.execute(
                "INSERT INTO ingestion_inbox (event_id, dedup_key, job_id, payload_hash, status,"
                " hash_version) VALUES (%s, %s, %s, %s, 'accepted', 'aegis-c14n/1')",
                (str(uuid.uuid4()), f"c2-{index}-{copy}", job_id, "a" * 64),
            )
    monkeypatch.setattr(checks.support, "neo4j_query", lambda *a, **k: [{"n": 0}])


def _old_count(connection: Any) -> int:
    return int(connection.execute(OLD_C2_SQL, [RUN]).fetchone()["n"])


def test_zero_one_and_two_envelopes_count_the_same_under_both_queries(monkeypatch: Any) -> None:
    with migrated_database() as dsn:
        import psycopg
        from psycopg.rows import dict_row

        with psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as connection:
            connection.execute("SET search_path = aegis, public")
            _seed(
                connection,
                [(0, "SUCCEEDED"), (1, "SUCCEEDED"), (2, "SUCCEEDED"), (0, "FAILED")],
                monkeypatch,
            )
            ctx = checks.Context(run_id=RUN)
            (item,) = checks.c2_result_duplicates(connection, ctx)
            new = int(item.value["jobs_with_wrong_envelopes"])
            old = _old_count(connection)
    # Jobs: 0 envelopes (wrong), 1 (right), 2 (wrong), and one FAILED job (not counted).
    assert old == 2, old
    assert new == old
    assert item.ok is False


def test_a_clean_fixture_is_zero_under_both_queries(monkeypatch: Any) -> None:
    with migrated_database() as dsn:
        import psycopg
        from psycopg.rows import dict_row

        with psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as connection:
            connection.execute("SET search_path = aegis, public")
            _seed(connection, [(1, "SUCCEEDED"), (1, "SUCCEEDED"), (1, "SUCCEEDED")], monkeypatch)
            ctx = checks.Context(run_id=RUN)
            (item,) = checks.c2_result_duplicates(connection, ctx)
            new = int(item.value["jobs_with_wrong_envelopes"])
            old = _old_count(connection)
    assert old == 0 and new == 0
    assert item.ok is True
