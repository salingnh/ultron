"""0027 preserves old snapshots while changing current writable RoE policies."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest
from psycopg.types.json import Jsonb

from aegis import validation
from aegis.m06_runner.loop import _signed_policy
from aegis.migrations import apply_migrations, contract_migrations
from scripts.roe_host_cutover_preflight import inspect_cutover
from tests.db_support import OPERATOR, policy_document, requires_postgres, seed_campaign
from tests.pg import throwaway_database

pytestmark = requires_postgres

CUTOVER = "0027_roe_host_cutover.sql"


def _cutover_position() -> int:
    """Index of the cutover in the chain; later migrations must not move the test's boundary."""
    return next(i for i, m in enumerate(contract_migrations()) if m.path.name == CUTOVER)


@pytest.fixture
def before_cutover() -> Iterator[tuple[str, psycopg.Connection]]:
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        apply_migrations(connection, contract_migrations()[: _cutover_position()])
        yield dsn, connection


def _one(conn: psycopg.Connection, query: str, params: tuple[Any, ...] = ()) -> tuple[Any, ...]:
    result = conn.execute(query, params).fetchone()
    assert result is not None
    return result


def test_converts_each_current_policy_and_keeps_old_signed_snapshots(
    before_cutover: tuple[str, psycopg.Connection],
) -> None:
    dsn, conn = before_cutover
    original = policy_document(
        target_denylist=[
            " ExAmPle.test. ",
            "ip:192.0.2.1",
            "::ffff:192.0.2.1",
            "198.51.100.1/0.0.0.255",
            "198.51.100.2/255.255.255.0",
        ],
        scope_exclusions={"hosts": ["example.test", "keep.test"], "url_paths": [{"prefix": "/p"}]},
        budget={"max_llm_cost_usd": 1.2e-7},
    )
    run = seed_campaign(dsn, policy=original)
    project_id = _one(
        conn, "SELECT project_id FROM aegis.campaign WHERE campaign_id = %s", (run.campaign_id,)
    )[0]

    separate = policy_document(
        target_denylist=["parent.test"],
        max_parallel_jobs=7,
        scope_exclusions={"hosts": ["bücher.test"]},
        budget={"max_llm_cost_usd": 1.2e-7},
        rate_limits={"requests_per_second_per_host": 3.0},
    )
    conn.execute(
        "INSERT INTO aegis.project_policy (project_id, version, policy, policy_hash, created_by)"
        " VALUES (%s, 2, %s, %s, %s)",
        (project_id, Jsonb(separate), "f" * 64, Jsonb(OPERATOR)),
    )
    conn.execute(
        "UPDATE aegis.project SET current_policy_version = 2 WHERE project_id = %s", (project_id,)
    )

    closed = seed_campaign(
        dsn, status="COMPLETED", policy=policy_document(target_denylist=["opaque legacy keyword"])
    )
    old_state = conn.execute(
        "SELECT to_jsonb(p) FROM aegis.policy_snapshot p ORDER BY policy_version"
    ).fetchall()
    closed_project = _one(
        conn, "SELECT project_id FROM aegis.campaign WHERE campaign_id = %s", (closed.campaign_id,)
    )[0]
    conn.execute(
        "INSERT INTO aegis.project_policy (project_id, version, policy, policy_hash, created_by)"
        " VALUES (%s, 2, %s, %s, %s)",
        (closed_project, Jsonb(policy_document()), "e" * 64, Jsonb(OPERATOR)),
    )
    conn.execute(
        "UPDATE aegis.project SET current_policy_version = 2 WHERE project_id = %s",
        (closed_project,),
    )

    preflight = inspect_cutover(conn)
    assert len(preflight) == 2 and all(not row["issues"] for row in preflight)
    migration = contract_migrations()[_cutover_position()]
    assert apply_migrations(conn, [migration]).applied == (migration.version,)
    assert not inspect_cutover(conn)
    assert apply_migrations(conn, [migration]).skipped == (migration.version,)
    for (row,) in old_state:
        assert (
            _one(
                conn,
                "SELECT to_jsonb(p) FROM aegis.policy_snapshot p WHERE policy_version = %s",
                (row["policy_version"],),
            )[0]
            == row
        )

    project_policy, digest, version = _one(
        conn,
        "SELECT pp.policy, pp.policy_hash, pp.version FROM aegis.project p"
        " JOIN aegis.project_policy pp ON (pp.project_id, pp.version) ="
        " (p.project_id, p.current_policy_version) WHERE p.project_id = %s",
        (project_id,),
    )
    assert version == 3 and project_policy["max_parallel_jobs"] == 7
    assert project_policy["scope_exclusions"]["hosts"] == [
        "*.parent.test",
        "bücher.test",
        "parent.test",
    ]
    compact = json.dumps(project_policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert digest == hashlib.sha256(compact.encode()).hexdigest()

    run_policy, run_version, correct_hash = _one(
        conn,
        "SELECT p.policy, p.policy_version, p.policy_hash = aegis.policy_hash(p.policy)"
        " FROM aegis.campaign c JOIN aegis.policy_snapshot p"
        " ON p.policy_version = c.current_policy_version WHERE c.campaign_id = %s",
        (run.campaign_id,),
    )
    assert run_version != run.policy_version and correct_hash
    assert run_policy["scope_exclusions"] == {
        "hosts": ["*.example.test", "192.0.2.1", "198.51.100.0/24", "example.test", "keep.test"],
        "url_paths": [{"prefix": "/p"}],
    }
    assert "target_denylist" not in run_policy
    validation.validate("campaign/roe-policy-write.v2.schema.json", run_policy)
    old_limits, old_scope, legacy = _signed_policy(conn, run.policy_version)
    new_limits, new_scope, new_legacy = _signed_policy(conn, run_version)
    assert old_limits == new_limits
    assert legacy == tuple(original["target_denylist"])
    assert not old_scope.excludes_host("keep.test")
    assert new_scope.excludes_host("sub.example.test") and not new_legacy
    assert (
        _one(
            conn,
            "SELECT current_policy_version FROM aegis.campaign WHERE campaign_id = %s",
            (closed.campaign_id,),
        )[0]
        == closed.policy_version
    )
    with pytest.raises(psycopg.errors.CheckViolation, match="scope_exclusions"):
        conn.execute(
            "INSERT INTO aegis.policy_snapshot"
            " (campaign_id, policy_version, policy, policy_hash, created_by)"
            " VALUES (%s, 'roe-9999999', %s, %s, %s)",
            (run.campaign_id, Jsonb(original), "0" * 64, Jsonb(OPERATOR)),
        )


def test_preflight_reports_all_blockers_and_the_migration_changes_nothing(
    before_cutover: tuple[str, psycopg.Connection],
) -> None:
    dsn, conn = before_cutover
    seed_campaign(dsn, policy=policy_document(target_denylist=["some keyword", "bücher.test"]))
    seed_campaign(
        dsn, policy=policy_document(target_denylist=[f"child{i}.example.test" for i in range(501)])
    )
    seed_campaign(dsn, policy=policy_document(target_denylist=["valid.example"]))
    rows = inspect_cutover(conn)
    issues = [issue for row in rows for issue in row["issues"]]
    assert {issue["reason"] for issue in issues} == {
        "unrepresentable_legacy_entry",
        "legacy_unicode_requires_ascii_a_label",
        "hosts_cap_exceeded",
    }
    assert any(issue.get("count") == 1002 for issue in issues)
    assert len(rows) == 6
    with pytest.raises(psycopg.errors.CheckViolation, match="0027 RoE host exclusion preflight"):
        conn.execute(contract_migrations()[_cutover_position()].path.read_text())
    conn.execute("ROLLBACK")
    assert inspect_cutover(conn) == rows
    assert (
        _one(
            conn,
            "SELECT count(*) FROM aegis.audit_log"
            " WHERE details->>'reason' = '0027_roe_host_cutover'",
        )[0]
        == 0
    )
