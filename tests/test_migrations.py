"""The migration runner applies the README chain, records what it applied and refuses drift.

The database tests need a PostgreSQL 18 server (`AEGIS_TEST_PG_DSN`, the same variable the contract
harnesses use). They create their own throwaway database and drop it again; they never touch a
shared schema.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.types.json import Jsonb

from aegis import migrations as migrations_module
from aegis.migrations import (
    BOOKKEEPING_TABLE,
    PENDING_TABLE,
    ApplyReport,
    Migration,
    MigrationDrift,
    MigrationError,
    UnfinishedMigration,
    apply_contract_migrations,
    apply_migrations,
    contract_migrations,
    contract_plan,
    discard_attempt,
    mark_applied,
    read_migration,
)
from tests.pg import drop_throwaway_database

DSN_ENV = "AEGIS_TEST_PG_DSN"
requires_postgres = pytest.mark.skipif(
    not os.environ.get(DSN_ENV),
    reason=f"set {DSN_ENV} to a PostgreSQL 18 server to run the migration database tests",
)


def test_chain_is_the_readme_order_and_matches_disk() -> None:
    plan = contract_plan()
    migrations = contract_migrations()
    versions = [migration.version for migration in migrations]

    on_disk = sorted(
        path.relative_to(Path(__file__).resolve().parents[1]).as_posix()
        for path in (Path(__file__).resolve().parents[1] / "contracts/db/postgres").glob("0*.sql")
    )
    assert versions == on_disk, "the runner must apply every migration in numeric order"
    assert all(version in plan.clean_chain for version in versions)
    assert all(migration.sha256 and len(migration.sha256) == 64 for migration in migrations)


def test_advisory_lock_key_is_the_documented_constant() -> None:
    # A change here would silently stop two runner processes from meeting on the same lock.
    assert migrations_module.ADVISORY_LOCK_KEY == 7_399_474_447_980_216_404
    assert migrations_module.LOCK_NAME == "aegis.contract_migration"


def test_missing_ci_reader_is_a_loud_error(tmp_path: Path) -> None:
    with pytest.raises(MigrationError, match="read-contract-gate"):
        contract_plan(tmp_path)


def write_chain(tmp_path: Path, statements: dict[str, str]) -> list[Migration]:
    """Write a temporary migration chain (same shape as contracts/db/postgres) and read it."""
    chain: list[Migration] = []
    for name, sql in statements.items():
        path = tmp_path / name
        path.write_text(sql, encoding="utf-8")
        chain.append(read_migration(path, name))
    return chain


@contextmanager
def throwaway_database() -> Iterator[str]:
    """Create an empty database on the test server and drop it afterwards."""
    base_dsn = os.environ[DSN_ENV]
    name = f"aegis_g11a_{uuid.uuid4().hex[:12]}"
    parameters = conninfo_to_dict(base_dsn)
    parameters["dbname"] = "postgres"
    with psycopg.connect(make_conninfo("", **parameters), autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    parameters["dbname"] = name
    dsn = make_conninfo("", **parameters)
    try:
        yield dsn
    finally:
        with psycopg.connect(
            make_conninfo("", **{**parameters, "dbname": "postgres"}), autocommit=True
        ) as admin:
            drop_throwaway_database(admin, name)


def bookkeeping(dsn: str, table: str) -> list[tuple[str, str]]:
    with psycopg.connect(dsn, autocommit=True) as connection:
        rows = connection.execute(
            f"SELECT version, sha256 FROM {table} ORDER BY version"
        ).fetchall()
    return [(str(version), str(sha256)) for version, sha256 in rows]


@requires_postgres
def test_contract_chain_applies_once_and_is_rerunnable() -> None:
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        report = apply_contract_migrations(connection)
        assert report.applied, "the README chain has migrations to apply"
        assert report.skipped == ()
        assert len(bookkeeping(dsn, BOOKKEEPING_TABLE)) == len(report.applied)
        assert bookkeeping(dsn, PENDING_TABLE) == []

        # The chain really built the contract schema, not just bookkeeping rows.
        assert connection.execute("SELECT to_regclass('aegis.scan_job')").fetchone() != (None,)
        assert connection.execute(
            "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace"
            " WHERE n.nspname = 'aegis' AND p.proname = 'record_job_callback'"
        ).fetchone() != (0,)

        again = apply_contract_migrations(connection)
        assert again.applied == ()
        assert again.skipped == report.applied


@requires_postgres
def test_replaced_chain_is_refused_with_the_reset_command() -> None:
    # The old 0001..0016 chain (or the same objects applied by hand with psql) is never adopted:
    # the baseline creates the final schema directly, so the only correct action is a reset.
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        connection.execute("CREATE SCHEMA aegis")
        connection.execute("CREATE TABLE aegis.scan_job (job_id uuid PRIMARY KEY)")
        with pytest.raises(migrations_module.ReplacedChain) as refused:
            apply_contract_migrations(connection)
        message = str(refused.value)
        assert "make dev-reset" in message
        assert "0001_baseline.sql" in message
        # It refused before touching anything: no bookkeeping was written.
        assert connection.execute(
            "SELECT to_regclass('aegis_migrations.contract_migration')"
        ).fetchone() == (None,)


@requires_postgres
def test_a_recorded_old_version_is_refused() -> None:
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        connection.execute("CREATE SCHEMA aegis_migrations")
        connection.execute(
            "CREATE TABLE aegis_migrations.contract_migration ("
            " version text PRIMARY KEY, sha256 text NOT NULL,"
            " applied_at timestamptz NOT NULL DEFAULT now())"
        )
        connection.execute(
            "INSERT INTO aegis_migrations.contract_migration (version, sha256)"
            " VALUES ('contracts/db/postgres/0016_manifest_registry_and_signed_task.sql', %s)",
            ("0" * 64,),
        )
        with pytest.raises(migrations_module.ReplacedChain, match="0016_manifest_registry"):
            apply_contract_migrations(connection)


@requires_postgres
def test_edited_migration_is_refused(tmp_path: Path) -> None:
    first = tmp_path / "0001_probe.sql"
    second = tmp_path / "0002_probe.sql"
    first.write_text("CREATE SCHEMA g11a_probe; CREATE TABLE g11a_probe.first(x int);\n")
    second.write_text("CREATE TABLE g11a_probe.second(y int);\n")

    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        report = apply_migrations(
            connection,
            [read_migration(first, "0001_probe.sql"), read_migration(second, "0002_probe.sql")],
        )
        assert report.applied == ("0001_probe.sql", "0002_probe.sql")
        assert connection.execute("SELECT count(*) FROM g11a_probe.second").fetchone() == (0,)

        second.write_text("CREATE TABLE g11a_probe.second(y int, z int);\n")
        with pytest.raises(MigrationDrift, match="0002_probe.sql"):
            apply_migrations(
                connection,
                [read_migration(first, "0001_probe.sql"), read_migration(second, "0002_probe.sql")],
            )


@requires_postgres
def test_two_concurrent_runs_apply_each_migration_once(tmp_path: Path) -> None:
    migrations = write_chain(
        tmp_path,
        {
            # The file owns a transaction and is slow enough for the second run to arrive while
            # the first one is between BEGIN and COMMIT; without the advisory lock the second run
            # would insert the same attempt marker, or re-run the DDL and fail on duplicate objects.
            "0001_slow.sql": (
                "BEGIN;\n"
                "SELECT pg_sleep(0.3);\n"
                "CREATE SCHEMA g11a_conc;\n"
                "CREATE TABLE g11a_conc.marker(x int);\n"
                "INSERT INTO g11a_conc.marker VALUES (1);\n"
                "COMMIT;\n"
            ),
            "0002_next.sql": "CREATE TABLE g11a_conc.marker2(y int);\n",
        },
    )
    reports: list[ApplyReport] = []
    errors: list[BaseException] = []

    def run(dsn: str) -> None:
        try:
            with psycopg.connect(dsn, autocommit=True) as connection:
                connection.execute("SET lock_timeout = '30s'")
                reports.append(apply_migrations(connection, migrations))
        except BaseException as error:  # noqa: BLE001 - re-raised by the assertions below
            errors.append(error)

    with throwaway_database() as dsn, ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(run, dsn)
        time.sleep(0.1)
        second = pool.submit(run, dsn)
        first.result(timeout=120)
        second.result(timeout=120)

        assert errors == [], f"a concurrent run failed: {errors}"
        applied = [version for report in reports for version in report.applied]
        assert sorted(applied) == sorted(migration.version for migration in migrations), (
            "each migration must be applied by exactly one run"
        )
        assert connection_count(dsn, "g11a_conc.marker") == 1
        assert len(bookkeeping(dsn, BOOKKEEPING_TABLE)) == len(migrations)
        assert bookkeeping(dsn, PENDING_TABLE) == []


def connection_count(dsn: str, table: str) -> int:
    with psycopg.connect(dsn, autocommit=True) as connection:
        row = connection.execute(f"SELECT count(*) FROM {table}").fetchone()
    assert row is not None
    return int(row[0])


@requires_postgres
def test_unrecorded_attempt_is_detected_with_the_recovery_commands(tmp_path: Path) -> None:
    migrations = write_chain(
        tmp_path,
        {
            "0001_half.sql": (
                "CREATE SCHEMA g11a_half;\n"
                "CREATE TABLE g11a_half.t(x int);\n"
                "SELECT * FROM g11a_half.does_not_exist;\n"
            )
        },
    )
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        with pytest.raises(MigrationError, match="does_not_exist"):
            apply_migrations(connection, migrations)

        with pytest.raises(UnfinishedMigration) as failure:
            apply_migrations(connection, migrations)
        message = str(failure.value)
        assert "0001_half.sql" in message
        assert f"mark-applied 0001_half.sql --sha256 {migrations[0].sha256}" in message
        assert "discard-attempt 0001_half.sql" in message
        assert "Inspect the database" in message

        # The operator decided the file's effects are complete: record it, then the run skips it.
        assert "recorded" in mark_applied(connection, migrations[0], migrations[0].sha256)
        report = apply_migrations(connection, migrations)
        assert report.applied == () and report.skipped == ("0001_half.sql",)
        assert bookkeeping(dsn, PENDING_TABLE) == []


@requires_postgres
def test_objects_without_a_marker_are_detected(tmp_path: Path) -> None:
    migrations = write_chain(
        tmp_path,
        {"0001_manual.sql": ("CREATE SCHEMA g11a_manual;\nCREATE TABLE g11a_manual.t(x int);\n")},
    )
    with throwaway_database() as dsn:
        # Applied by hand (or by an older runner): objects exist, no bookkeeping row, no marker.
        with psycopg.connect(dsn, autocommit=True) as manual:
            manual.execute("CREATE SCHEMA g11a_manual; CREATE TABLE g11a_manual.t(x int);")
        with psycopg.connect(dsn, autocommit=True) as connection:
            with pytest.raises(UnfinishedMigration) as failure:
                apply_migrations(connection, migrations)
            assert "already contains objects" in str(failure.value)
            assert "mark-applied 0001_manual.sql" in str(failure.value)

            # The marker this run wrote now blocks a blind retry, naming the earlier attempt.
            with pytest.raises(UnfinishedMigration, match="earlier run started"):
                apply_migrations(connection, migrations)

            mark_applied(connection, migrations[0], migrations[0].sha256)
            report = apply_migrations(connection, migrations)
            assert report.applied == () and report.skipped == ("0001_manual.sql",)


@requires_postgres
def test_crash_between_commit_and_bookkeeping_is_detected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    migrations = write_chain(
        tmp_path,
        {"0001_commit.sql": "CREATE SCHEMA g11a_crash;\nCREATE TABLE g11a_crash.t(x int);\n"},
    )
    original = migrations_module._record_committed
    calls = {"count": 0}

    def flaky(connection: psycopg.Connection[tuple[object, ...]], migration: Migration) -> None:
        calls["count"] += 1
        if calls["count"] == 1:
            raise psycopg.OperationalError("simulated crash before the bookkeeping row")
        original(connection, migration)

    monkeypatch.setattr(migrations_module, "_record_committed", flaky)
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        with pytest.raises(UnfinishedMigration, match="bookkeeping row"):
            apply_migrations(connection, migrations)
        # The file committed; only its bookkeeping row is missing.
        assert connection.execute("SELECT to_regclass('g11a_crash.t')").fetchone() != (None,)
        assert bookkeeping(dsn, BOOKKEEPING_TABLE) == []
        assert len(bookkeeping(dsn, PENDING_TABLE)) == 1

        with pytest.raises(UnfinishedMigration, match="earlier run started"):
            apply_migrations(connection, migrations)

        mark_applied(connection, migrations[0], migrations[0].sha256)
        assert apply_migrations(connection, migrations).skipped == ("0001_commit.sql",)
        assert bookkeeping(dsn, PENDING_TABLE) == []


@requires_postgres
def test_mark_applied_refuses_any_sha_mismatch(tmp_path: Path) -> None:
    path = tmp_path / "0001_mark.sql"
    path.write_text("CREATE SCHEMA g11a_mark;\n")
    migration = read_migration(path, "0001_mark.sql")

    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        # A wrong sha is refused before any write: no bookkeeping row is created by the refusal.
        with pytest.raises(MigrationError, match="not the file's sha256"):
            mark_applied(connection, migration, "0" * 64)

        mark_applied(connection, migration, migration.sha256)
        assert bookkeeping(dsn, BOOKKEEPING_TABLE) == [("0001_mark.sql", migration.sha256)]

        # Same version, different bytes now: applying or marking it is drift, not an update.
        path.write_text("CREATE SCHEMA g11a_mark;\nCREATE TABLE g11a_mark.t(x int);\n")
        edited = read_migration(path, "0001_mark.sql")
        assert edited.sha256 != migration.sha256
        with pytest.raises(MigrationDrift, match="0001_mark.sql"):
            mark_applied(connection, edited, edited.sha256)
        with pytest.raises(MigrationDrift, match="0001_mark.sql"):
            apply_migrations(connection, [edited])


@requires_postgres
def test_discard_attempt_allows_a_clean_retry(tmp_path: Path) -> None:
    path = tmp_path / "0001_retry.sql"
    path.write_text("CREATE SCHEMA g11a_retry;\nTHIS IS NOT SQL;\n")
    broken = read_migration(path, "0001_retry.sql")

    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        with pytest.raises(MigrationError, match="syntax error"):
            apply_migrations(connection, [broken])
        with pytest.raises(UnfinishedMigration):
            apply_migrations(connection, [broken])

        with pytest.raises(MigrationError, match="no interrupted attempt"):
            discard_attempt(connection, "0002_not_attempted.sql")

        assert "discarded" in discard_attempt(connection, "0001_retry.sql")
        assert bookkeeping(dsn, PENDING_TABLE) == []

        path.write_text("CREATE SCHEMA g11a_retry;\nCREATE TABLE g11a_retry.t(x int);\n")
        fixed = read_migration(path, "0001_retry.sql")
        report = apply_migrations(connection, [fixed])
        assert report.applied == ("0001_retry.sql",)


@requires_postgres
def test_recorded_version_with_a_leftover_marker_is_cleaned_on_the_next_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    migrations = write_chain(tmp_path, {"0001_ok.sql": "CREATE SCHEMA g11a_leftover;\n"})
    original = migrations_module._clear_pending
    calls = {"count": 0}

    def flaky(connection: psycopg.Connection[tuple[object, ...]], version: str) -> None:
        calls["count"] += 1
        if calls["count"] == 1:
            raise psycopg.OperationalError("simulated crash after the bookkeeping row")
        original(connection, version)

    monkeypatch.setattr(migrations_module, "_clear_pending", flaky)
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        with pytest.raises(psycopg.OperationalError):
            apply_migrations(connection, migrations)
        # The version is recorded and only the stale attempt marker is left.
        assert [version for version, _ in bookkeeping(dsn, BOOKKEEPING_TABLE)] == ["0001_ok.sql"]
        assert len(bookkeeping(dsn, PENDING_TABLE)) == 1

        report = apply_migrations(connection, migrations)
        assert report.applied == () and report.skipped == ("0001_ok.sql",)
        assert bookkeeping(dsn, PENDING_TABLE) == []


@requires_postgres
def test_cli_refuses_mark_applied_with_a_wrong_sha(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    with throwaway_database() as dsn:
        exit_code = migrations_module.main(
            [
                "mark-applied",
                "contracts/db/postgres/0001_baseline.sql",
                "--sha256",
                "0" * 64,
                "--dsn",
                dsn,
            ]
        )
    assert exit_code == 1
    assert "not the file's sha256" in capsys.readouterr().err


def test_write_chain_helper_versions(tmp_path: Path) -> None:
    chain: Sequence[Migration] = write_chain(tmp_path, {"0001_a.sql": "SELECT 1;\n"})
    assert [migration.version for migration in chain] == ["0001_a.sql"]


@requires_postgres
def test_0015_adds_the_served_columns_to_a_database_built_before_it() -> None:
    """Upgrade check: a database at 0014 keeps its usage rows and gains the two nullable columns."""
    fifteen = "0015_model_usage_served.sql"
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        connection.execute("SET search_path = aegis, public")
        plan = contract_migrations()
        before = tuple(m for m in plan if m.path.name < fifteen)
        assert before and before[-1].path.name == "0014_verification_run.sql"
        apply_migrations(connection, before)
        connection.execute(
            "INSERT INTO model_usage (usage_id, campaign_id, session_id, provider, model,"
            " input_tokens, output_tokens, cost_usd, latency_ms, status, trace_id)"
            " VALUES (gen_random_uuid(), NULL, NULL, 'openai', 'old-group', 1, 1, 0.5, 1, 'ok',"
            " %s)",
            ("0" * 32,),
        )

        through_fifteen = tuple(m for m in plan if m.path.name <= fifteen)
        applied = apply_migrations(connection, through_fifteen)

        assert [version.rsplit("/", 1)[-1] for version in applied.applied] == [fifteen], (
            "only the new migration ran"
        )
        columns = {
            row[0]
            for row in connection.execute(
                "SELECT column_name FROM information_schema.columns"
                " WHERE table_schema = 'aegis' AND table_name = 'model_usage'"
            ).fetchall()
        }
        assert {"served_model", "served_endpoint"} <= columns
        legacy = connection.execute(
            "SELECT served_model, served_endpoint, cost_usd FROM model_usage"
            " WHERE model = 'old-group'"
        ).fetchone()
        assert legacy is not None
        assert (legacy[0], legacy[1]) == (None, None), "history: NULL means not recorded"
        assert float(legacy[2]) == 0.5
        connection.execute(
            "INSERT INTO model_usage (usage_id, campaign_id, session_id, provider, model,"
            " input_tokens, output_tokens, cost_usd, latency_ms, status, trace_id,"
            " served_model, served_endpoint)"
            " VALUES (gen_random_uuid(), NULL, NULL, 'openai', 'group', 1, 1, 0.5, 1, 'ok', %s,"
            " 'opencode_go/deepseek-v4.1-flash', 'opencode-go')",
            ("1" * 32,),
        )
        with pytest.raises(psycopg.errors.CheckViolation):
            connection.execute(
                "INSERT INTO model_usage (usage_id, campaign_id, session_id, provider, model,"
                " input_tokens, output_tokens, cost_usd, latency_ms, status, trace_id,"
                " served_model)"
                " VALUES (gen_random_uuid(), NULL, NULL, 'openai', 'group', 1, 1, 0.5, 1, 'ok',"
                " %s, %s)",
                ("2" * 32, "x" * 201),
            )


@requires_postgres
def test_0016_adds_a_write_once_result_summary_to_a_database_built_before_it() -> None:
    """Upgrade check: history keeps NULL, and the new column is written once with the receipt."""
    from tests.support_ingestion import seed_campaign, seed_job

    sixteen = "0016_job_result_summary.sql"
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        connection.execute("SET search_path = aegis, public")
        plan = contract_migrations()
        before = tuple(migration for migration in plan if migration.path.name < sixteen)
        assert before and before[-1].path.name == "0015_model_usage_served.sql"
        apply_migrations(connection, before)
        seed_campaign(connection)
        job_id = seed_job(connection, "upgrade:0016")
        legacy_event = str(uuid.uuid4())
        connection.execute(
            "INSERT INTO ingestion_inbox (event_id, dedup_key, job_id, payload_hash,"
            " hash_version, status) VALUES (%s, %s, %s, %s, 'aegis-c14n/1', 'received')",
            (legacy_event, f"job:{job_id}:legacy", job_id, "b" * 64),
        )

        through_sixteen = tuple(migration for migration in plan if migration.path.name <= sixteen)
        applied = apply_migrations(connection, through_sixteen)

        assert [version.rsplit("/", 1)[-1] for version in applied.applied] == [sixteen]
        legacy = connection.execute(
            "SELECT result_summary FROM ingestion_inbox WHERE event_id = %s", (legacy_event,)
        ).fetchone()
        assert legacy is not None and legacy[0] is None, "history: NULL means not recorded"

        summary = {
            "counts": {"net.port_state": 1},
            "new_assets": {"service": 1},
            "coverage": {"complete": True, "limitations": 0},
            "quarantined": 0,
        }
        event = str(uuid.uuid4())
        payload_hash = "c" * 64
        connection.execute(
            "INSERT INTO ingestion_inbox (event_id, dedup_key, job_id, payload_hash,"
            " hash_version, status, receipt, result_summary)"
            " VALUES (%s, %s, %s, %s, 'aegis-c14n/1', 'accepted', %s, %s)",
            (
                event,
                f"job:{job_id}:new",
                job_id,
                payload_hash,
                Jsonb(
                    {
                        "event_id": event,
                        "payload_hash": payload_hash,
                        "hash_version": "aegis-c14n/1",
                    }
                ),
                Jsonb(summary),
            ),
        )
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute(
                "UPDATE ingestion_inbox SET result_summary = '{}'::jsonb WHERE event_id = %s",
                (event,),
            )
        bad_event = str(uuid.uuid4())
        with pytest.raises(psycopg.errors.CheckViolation):
            connection.execute(
                "INSERT INTO ingestion_inbox (event_id, dedup_key, job_id, payload_hash,"
                " hash_version, status, receipt, result_summary)"
                " VALUES (%s, %s, %s, %s, 'aegis-c14n/1', 'accepted', %s, %s)",
                (
                    bad_event,
                    f"job:{job_id}:bad",
                    job_id,
                    "d" * 64,
                    Jsonb(
                        {
                            "event_id": bad_event,
                            "payload_hash": "d" * 64,
                            "hash_version": "aegis-c14n/1",
                        }
                    ),
                    Jsonb({**summary, "quarantined": -1}),
                ),
            )


@requires_postgres
def test_0017_maps_legacy_stop_reasons_and_enforces_the_vocabulary() -> None:
    """Upgrade check: off-vocabulary history is mapped (the code stays in the assessment), then a
    CHECK refuses any new drift.

    Item 139: M20 copied the raw assessment failure code into `agent_session.stop_reason`, which
    the activity read model validates against session-result.v2, so one failed assessment made
    `GET /campaigns/{id}/activity` answer 500. `POLICY_DENIED` maps to `budget_exhausted`, every
    other off-vocabulary value to `blocked`; the six enum values are untouched.
    """
    from tests.support_ingestion import CAMPAIGN_ID, POLICY_VERSION, seed_campaign

    seventeen = "0017_agent_session_stop_reason.sql"
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        connection.execute("SET search_path = aegis, public")
        plan = contract_migrations()
        upto = [migration.path.name for migration in plan].index(seventeen)
        before, plan = plan[:upto], plan[: upto + 1]
        assert before and before[-1].path.name == "0016_job_result_summary.sql"
        apply_migrations(connection, before)
        seed_campaign(connection)

        legacy = {
            "POLICY_DENIED": "budget_exhausted",
            "OUTPUT_INVALID": "blocked",
            "INTERNAL_ERROR": "blocked",
            "RATE_LIMITED": "blocked",
            "budget_exhausted": "budget_exhausted",
            "objective_met": "objective_met",
        }
        seeded: dict[str, str] = {}
        for reason in legacy:
            row = connection.execute(
                "INSERT INTO agent_session (session_id, campaign_id, policy_version,"
                " revision_from, status, decision, stop_reason)"
                " VALUES (gen_random_uuid(), %s, %s, 0, 'FAILED', 'stop', %s)"
                " RETURNING session_id",
                (CAMPAIGN_ID, POLICY_VERSION, reason),
            ).fetchone()
            assert row is not None
            seeded[str(row[0])] = reason

        applied = apply_migrations(connection, plan)

        assert [version.rsplit("/", 1)[-1] for version in applied.applied] == [seventeen]
        mapped = {
            str(row[0]): str(row[1])
            for row in connection.execute(
                "SELECT session_id, stop_reason FROM agent_session"
            ).fetchall()
        }
        for session_id, reason in seeded.items():
            assert mapped[session_id] == legacy[reason], (reason, mapped[session_id])

        # The CHECK rejects a new off-vocabulary value on both write paths.
        with pytest.raises(psycopg.errors.CheckViolation):
            connection.execute(
                "INSERT INTO agent_session (session_id, campaign_id, policy_version,"
                " revision_from, status, decision, stop_reason)"
                " VALUES (gen_random_uuid(), %s, %s, 0, 'FAILED', 'stop', 'OUTPUT_INVALID')",
                (CAMPAIGN_ID, POLICY_VERSION),
            )
        with pytest.raises(psycopg.errors.CheckViolation):
            connection.execute(
                "UPDATE agent_session SET stop_reason = 'POLICY_DENIED' WHERE session_id = %s",
                (next(iter(seeded)),),
            )


@requires_postgres
def test_0018_adds_a_status_limit_to_a_database_built_before_it() -> None:
    """Upgrade check (item 265): old rows stay NULL, the shape is enforced, and the recreated
    `cols_only` trigger allows the new column while still protecting the others.
    """
    from tests.support_ingestion import CAMPAIGN_ID, seed_campaign

    eighteen = "0018_campaign_status_limit.sql"
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        connection.execute("SET search_path = aegis, public")
        plan = contract_migrations()
        upto = [migration.path.name for migration in plan].index(eighteen)
        before, plan = plan[:upto], plan[: upto + 1]
        assert before and before[-1].path.name == "0017_agent_session_stop_reason.sql"
        apply_migrations(connection, before)
        seed_campaign(connection)
        connection.execute(
            "UPDATE campaign SET status_reason = 'paused before the upgrade'"
            " WHERE campaign_id = %s",
            (CAMPAIGN_ID,),
        )

        applied = apply_migrations(connection, plan)

        assert [version.rsplit("/", 1)[-1] for version in applied.applied] == [eighteen]
        row = connection.execute(
            "SELECT status_limit, status_reason FROM campaign WHERE campaign_id = %s",
            (CAMPAIGN_ID,),
        ).fetchone()
        assert row == (None, "paused before the upgrade")

        update = "UPDATE campaign SET status_limit = %s WHERE campaign_id = %s"
        invalid: tuple[object, ...] = ([1], {})
        for refused in invalid:
            with pytest.raises(psycopg.errors.CheckViolation):
                connection.execute(update, (Jsonb(refused), CAMPAIGN_ID))
        connection.execute(update, (Jsonb({"code": "CAMPAIGN_ADDRESS_BUDGET"}), CAMPAIGN_ID))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute(
                "UPDATE campaign SET name = 'renamed' WHERE campaign_id = %s", (CAMPAIGN_ID,)
            )


def test_0019_adds_projects_and_preserves_existing_campaigns() -> None:
    """Upgrade check (item 297 PR A): pre-existing open campaigns stay valid with NULL project
    columns, status updates still work, project_id stays immutable, and the one-open index refuses
    a second open campaign once both rows have a project_id.
    """
    from tests.support_ingestion import CAMPAIGN_ID, seed_campaign

    nineteen = "0019_projects.sql"
    second_campaign = "01900000-0000-7000-8000-0000000c0002"
    proj_id = "01900000-0000-7000-8000-0000000aa001"
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        connection.execute("SET search_path = aegis, public")
        plan = contract_migrations()
        upto = [migration.path.name for migration in plan].index(nineteen)
        before, plan = plan[:upto], plan[: upto + 1]
        assert before and before[-1].path.name == "0018_campaign_status_limit.sql"
        apply_migrations(connection, before)
        seed_campaign(connection)
        connection.execute(
            "UPDATE campaign SET status = 'PAUSED' WHERE campaign_id = %s", (CAMPAIGN_ID,)
        )
        connection.execute(
            "INSERT INTO campaign"
            " (campaign_id, name, objective, status,"
            "  current_policy_version, scope_id, created_by)"
            " SELECT %s, 'Pre-0019 Running', objective, 'RUNNING',"
            "  current_policy_version, scope_id, created_by"
            " FROM campaign WHERE campaign_id = %s",
            (second_campaign, CAMPAIGN_ID),
        )

        applied = apply_migrations(connection, plan)
        assert [version.rsplit("/", 1)[-1] for version in applied.applied] == [nineteen]

        for cid in (CAMPAIGN_ID, second_campaign):
            row = connection.execute(
                "SELECT project_id, project_target_version, trigger, scheduled_for"
                " FROM campaign WHERE campaign_id = %s",
                (cid,),
            ).fetchone()
            assert row == (None, None, None, None)

        connection.execute(
            "UPDATE campaign SET status = 'RUNNING' WHERE campaign_id = %s", (CAMPAIGN_ID,)
        )

        with connection.transaction():
            connection.execute(
                "INSERT INTO project (project_id, name, objective, status, created_by)"
                " VALUES (%s, 'Upgrade Project', 'Verify 0019', 'ACTIVE', %s)",
                (proj_id, Jsonb({"kind": "operator", "id": "op-1"})),
            )
            connection.execute(
                "INSERT INTO project_target_version"
                " (project_id, version, targets, targets_hash, created_by)"
                " VALUES (%s, 1, '{\"domains\":[\"lab.aegis.test\"]}', repeat('a', 64), %s)",
                (proj_id, Jsonb({"kind": "operator", "id": "op-1"})),
            )
            policy_doc = '{"network_profile":"lab","max_parallel_jobs":2,"max_duration_hours":4}'
            connection.execute(
                "INSERT INTO project_policy (project_id, version, policy, policy_hash, created_by)"
                " VALUES (%s, 1, %s, repeat('b', 64), %s)",
                (proj_id, policy_doc, Jsonb({"kind": "operator", "id": "op-1"})),
            )

        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute(
                "UPDATE campaign SET project_id = %s WHERE campaign_id = %s",
                (proj_id, CAMPAIGN_ID),
            )

        c3 = "01900000-0000-7000-8000-0000000c0003"
        c4 = "01900000-0000-7000-8000-0000000c0004"
        connection.execute(
            "INSERT INTO campaign"
            " (campaign_id, name, objective, status, current_policy_version, scope_id,"
            "  created_by, project_id, project_target_version, trigger)"
            " VALUES (%s, 'Upgrade · #1', 'Verify', 'RUNNING', 'roe-1',"
            "  (SELECT scope_id FROM campaign WHERE campaign_id = %s), %s, %s, 1, 'manual')",
            (c3, CAMPAIGN_ID, Jsonb({"kind": "operator", "id": "op-1"}), proj_id),
        )
        with pytest.raises(psycopg.errors.UniqueViolation):
            connection.execute(
                "INSERT INTO campaign"
                " (campaign_id, name, objective, status, current_policy_version, scope_id,"
                "  created_by, project_id, project_target_version, trigger)"
                " VALUES (%s, 'Upgrade · #2', 'Verify', 'CREATED', 'roe-1',"
                "  (SELECT scope_id FROM campaign WHERE campaign_id = %s), %s, %s, 1, 'manual')",
                (c4, CAMPAIGN_ID, Jsonb({"kind": "operator", "id": "op-1"}), proj_id),
            )


def test_0019_project_contract_bounds_and_enums_pinned() -> None:
    """Pin duplicated project bounds/enums across JSON schemas, OpenAPI, and 0019 DDL."""
    import json

    import yaml

    root = Path(__file__).resolve().parents[1] / "contracts"
    create = json.loads((root / "project/project-create.v2.schema.json").read_text())
    update = json.loads((root / "project/project-update.v2.schema.json").read_text())
    project = json.loads((root / "project/project.v2.schema.json").read_text())
    schedule = json.loads((root / "project/project-schedule.v2.schema.json").read_text())
    openapi = yaml.safe_load((root / "api/openapi.v2.yaml").read_text())
    ddl = (root / "db/postgres/0019_projects.sql").read_text()

    assert create["properties"]["name"]["maxLength"] == 180
    assert update["properties"]["name"]["maxLength"] == 180
    assert "BETWEEN 1 AND 180" in ddl
    assert create["properties"]["objective"]["maxLength"] == 4000
    assert "BETWEEN 1 AND 4000" in ddl

    on_expiry = ["skip_new_runs", "cancel_active"]
    assert create["properties"]["on_expiry"]["enum"] == on_expiry
    assert update["properties"]["on_expiry"]["enum"] == on_expiry
    assert project["properties"]["on_expiry"]["enum"] == on_expiry
    assert "('skip_new_runs', 'cancel_active')" in ddl

    assert schedule["properties"]["every_minutes"]["minimum"] == 15
    assert schedule["properties"]["every_minutes"]["maximum"] == 10080
    assert "is_json_int(v->'every_minutes', 15, 10080)" in ddl

    fire_reasons = openapi["components"]["schemas"]["ProjectFire"]["properties"]["reason"]["enum"]
    for reason in fire_reasons:
        assert f"'{reason}'" in ddl


@requires_postgres
def test_0020_projects_cutover_backfills_and_enforces_not_null() -> None:
    """Upgrade check: 0020 pre-checks loudly, groups 5 sets, closes all-cancelled, keeps index."""
    twenty = "0020_projects_cutover.sql"
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as connection:
        connection.execute("SET search_path = aegis, public")
        plan = contract_migrations()
        before = tuple(m for m in plan if m.path.name < twenty)
        assert before and before[-1].path.name == "0019_projects.sql"
        apply_migrations(connection, before)

        actor = Jsonb({"kind": "operator", "id": "op-1"})
        lab_policy = Jsonb(
            {"network_profile": "lab", "max_parallel_jobs": 2, "max_duration_hours": 2}
        )
        inet_policy = Jsonb(
            {
                "network_profile": "internet",
                "max_parallel_jobs": 2,
                "max_duration_hours": 2,
                "rate_limits": {
                    "requests_per_second_per_host": 2,
                    "max_concurrent_connections_per_host": 2,
                },
                "authorization": {
                    "owner": "owner",
                    "reference": "ticket #297",
                    "date": "2026-12-01",
                    "authorized_suffixes": ["example.com"],
                },
            }
        )

        def _insert_legacy(
            idx: int,
            *,
            status: str,
            domains: list[str],
            policy: Jsonb = lab_policy,
            ended: bool = True,
        ) -> tuple[str, str]:
            cid = f"01900000-0000-7000-8000-0000000c00{idx:02x}"
            sid = f"01900000-0000-7000-8000-0000000b00{idx:02x}"
            pv = f"roe-{idx}"
            with connection.transaction():
                connection.execute(
                    "INSERT INTO campaign"
                    " (campaign_id, name, objective, status, current_policy_version,"
                    "  scope_id, created_by, ended_at)"
                    " VALUES (%s, %s, 'Verify', %s, %s, %s, %s,"
                    " CASE WHEN %s THEN now() ELSE NULL END)",
                    (cid, f"Legacy {idx}", status, pv, sid, actor, ended),
                )
                connection.execute(
                    "INSERT INTO scope_snapshot (scope_id, campaign_id, targets)"
                    " VALUES (%s, %s, %s)",
                    (sid, cid, Jsonb({"domains": domains})),
                )
                connection.execute(
                    "INSERT INTO policy_snapshot"
                    " (policy_version, campaign_id, policy, policy_hash, created_by)"
                    " VALUES (%s, %s, %s, %s, %s)",
                    (pv, cid, policy, f"{idx:064x}", actor),
                )
                for dom in domains:
                    connection.execute(
                        "INSERT INTO campaign_target"
                        " (target_id, scope_id, kind, raw_value, canonical_key)"
                        " VALUES (gen_random_uuid(), %s, 'domain', %s, %s)",
                        (sid, dom, f"dns:{dom}"),
                    )
            return cid, sid

        # Test 1: pre-check refusals on a throwaway DB (WAITING, >1 open, mixed network_profile).
        _insert_legacy(1, status="PAUSED", domains=["a.test", "b.test"], ended=False)
        c_dup_open, _ = _insert_legacy(
            2, status="PAUSED", domains=["b.test", "a.test"], ended=False
        )
        _insert_legacy(3, status="COMPLETED", domains=["p2.test"])
        c_mixed, _ = _insert_legacy(4, status="COMPLETED", domains=["p2.test"], policy=inet_policy)
        c_wait, _ = _insert_legacy(5, status="WAITING", domains=["wait.test"], ended=False)

        through_twenty = tuple(m for m in plan if m.path.name <= twenty)
        twenty_sql = through_twenty[-1].path.read_text(encoding="utf-8")
        with pytest.raises(psycopg.errors.RaiseException) as exc_info:
            connection.execute(twenty_sql)
        connection.rollback()
        msg = str(exc_info.value)
        assert c_wait in msg and "WAITING" in msg
        assert c_dup_open in msg
        assert c_mixed in msg and "mixed network_profile" in msg

        # cols_only trigger must still be enabled after failure.
        trig = connection.execute(
            "SELECT tgenabled FROM pg_trigger"
            " WHERE tgrelid = 'aegis.campaign'::regclass AND tgname = 'cols_only'"
        ).fetchone()
        assert trig is not None and trig[0] == "O"

    # Test 2: clean 5-group demo-shaped cutover, CLOSED groups, index check, unchanged counts.
    with throwaway_database() as dsn2, psycopg.connect(dsn2, autocommit=True) as connection:
        connection.execute("SET search_path = aegis, public")
        apply_migrations(connection, before)

        def _insert_clean(
            idx: int,
            *,
            status: str,
            values: list[str],
            kind: str = "domain",
            policy: Jsonb = lab_policy,
            ended: bool = True,
        ) -> tuple[str, str]:
            cid = f"01900000-0000-7000-8000-0000000c10{idx:02x}"
            sid = f"01900000-0000-7000-8000-0000000b10{idx:02x}"
            pv = f"roe-{idx}"
            with connection.transaction():
                connection.execute(
                    "INSERT INTO campaign"
                    " (campaign_id, name, objective, status, current_policy_version,"
                    "  scope_id, created_by, ended_at)"
                    " VALUES (%s, %s, 'Verify', %s, %s, %s, %s,"
                    " CASE WHEN %s THEN now() ELSE NULL END)",
                    (cid, f"Clean {idx}", status, pv, sid, actor, ended),
                )
                connection.execute(
                    "INSERT INTO scope_snapshot (scope_id, campaign_id, targets)"
                    " VALUES (%s, %s, %s)",
                    (sid, cid, Jsonb({f"{kind}s": values})),
                )
                connection.execute(
                    "INSERT INTO policy_snapshot"
                    " (policy_version, campaign_id, policy, policy_hash, created_by)"
                    " VALUES (%s, %s, %s, %s, %s)",
                    (pv, cid, policy, f"{idx:064x}", actor),
                )
                for value in values:
                    prefix = "dns" if kind == "domain" else "ip"
                    connection.execute(
                        "INSERT INTO campaign_target"
                        " (target_id, scope_id, kind, raw_value, canonical_key)"
                        " VALUES (gen_random_uuid(), %s, %s, %s, %s)",
                        (sid, kind, value, f"{prefix}:{value}"),
                    )
                connection.execute(
                    "INSERT INTO campaign_status_change (campaign_id, seq, to_status, actor)"
                    " VALUES (%s, 1, %s, %s)",
                    (cid, status, actor),
                )
            return cid, sid

        internet_names = [f"host-{i}.example.com" for i in range(1, 8)]
        c1, _ = _insert_clean(1, status="COMPLETED", values=internet_names, policy=inet_policy)
        c2, _ = _insert_clean(
            2, status="PAUSED", values=internet_names[::-1], policy=inet_policy, ended=False
        )
        for idx in range(3, 10):
            status = "CANCELLED" if idx == 9 else "COMPLETED"
            _insert_clean(idx, status=status, values=internet_names, policy=inet_policy)
        for idx in (10, 11):
            _insert_clean(idx, status="COMPLETED", values=["lab.example.com"])
        for idx in range(12, 16):
            status = "CANCELLED" if idx == 15 else "COMPLETED"
            _insert_clean(idx, status=status, values=["192.0.2.211"], kind="ip")
        c5, _ = _insert_clean(16, status="CANCELLED", values=["192.0.2.62"], kind="ip")
        c6, _ = _insert_clean(17, status="CANCELLED", values=internet_names[:1], policy=inet_policy)

        campaigns_before = connection.execute(
            "SELECT to_jsonb(c) - '{project_id,project_target_version,trigger}'::text[]"
            " FROM campaign c ORDER BY campaign_id"
        ).fetchall()
        history_before = connection.execute(
            "SELECT to_jsonb(sc) FROM campaign_status_change sc ORDER BY campaign_id, seq"
        ).fetchall()
        jobs_before = connection.execute("SELECT count(*) FROM scan_job").fetchone()
        assert len(campaigns_before) == len(history_before) == 17
        applied = apply_migrations(connection, through_twenty)
        assert [version.rsplit("/", 1)[-1] for version in applied.applied] == [twenty]
        assert (
            connection.execute(
                "SELECT to_jsonb(c) - '{project_id,project_target_version,trigger}'::text[]"
                " FROM campaign c ORDER BY campaign_id"
            ).fetchall()
            == campaigns_before
        )
        assert (
            connection.execute(
                "SELECT to_jsonb(sc) FROM campaign_status_change sc ORDER BY campaign_id, seq"
            ).fetchall()
            == history_before
        )
        assert connection.execute("SELECT count(*) FROM scan_job").fetchone() == jobs_before

        proj_count = connection.execute("SELECT count(*) FROM project").fetchone()
        assert proj_count is not None and proj_count[0] == 5

        p1 = connection.execute(
            "SELECT p.project_id, p.status, c.project_target_version, c.trigger"
            " FROM campaign c JOIN project p ON p.project_id = c.project_id"
            " WHERE c.campaign_id = %s",
            (c1,),
        ).fetchone()
        p1_reordered = connection.execute(
            "SELECT project_id FROM campaign WHERE campaign_id = %s",
            (c2,),
        ).fetchone()
        assert p1 is not None and p1_reordered is not None
        assert p1[0] == p1_reordered[0]
        assert p1[1] == "ACTIVE" and p1[2] == 1 and p1[3] == "manual"

        for cancelled_cid in (c5, c6):
            closed_row = connection.execute(
                "SELECT p.status, p.closed_at, p.closed_by, sc.to_status, c.ended_at"
                " FROM campaign c"
                " JOIN project p ON p.project_id = c.project_id"
                " JOIN project_status_change sc ON sc.project_id = p.project_id AND sc.seq = 2"
                " WHERE c.campaign_id = %s",
                (cancelled_cid,),
            ).fetchone()
            assert closed_row is not None
            assert closed_row[0] == "CLOSED"
            assert closed_row[1] is not None and closed_row[1] == closed_row[4]
            assert closed_row[2] == {"kind": "module", "id": "M01"}
            assert closed_row[3] == "CLOSED"

        # Index check: CREATED on P1 (which already has PAUSED c2) is refused.
        s_idx = "01900000-0000-7000-8000-0000000b0098"
        c_idx = "01900000-0000-7000-8000-0000000c0098"
        with pytest.raises(psycopg.errors.UniqueViolation), connection.transaction():
            connection.execute(
                "INSERT INTO scope_snapshot (scope_id, campaign_id, targets) VALUES (%s, %s, %s)",
                (s_idx, c_idx, Jsonb({"domains": ["idx.test"]})),
            )
            connection.execute(
                "INSERT INTO policy_snapshot"
                " (policy_version, campaign_id, policy, policy_hash, created_by)"
                " VALUES ('roe-98', %s, %s, %s, %s)",
                (c_idx, lab_policy, f"{98:064x}", actor),
            )
            connection.execute(
                "INSERT INTO campaign"
                " (campaign_id, name, objective, status, current_policy_version,"
                "  scope_id, created_by, project_id, project_target_version, trigger)"
                " VALUES (%s, 'Dup CREATED', 'Verify',"
                "  'CREATED', 'roe-98', %s, %s, %s, 1, 'manual')",
                (c_idx, s_idx, actor, p1[0]),
            )

        # project_id is now NOT NULL.
        with pytest.raises(psycopg.errors.NotNullViolation):
            connection.execute(
                "INSERT INTO campaign"
                " (campaign_id, name, objective, status, current_policy_version,"
                "  scope_id, created_by)"
                " VALUES ('01900000-0000-7000-8000-0000000c0099', 'Bad', 'Verify',"
                "  'CREATED', 'roe-1', %s, %s)",
                (s_idx, actor),
            )


@requires_postgres
def test_0026_preserves_saved_targets_without_the_old_projection() -> None:
    from tests.support_ingestion import CAMPAIGN_ID, seed_campaign

    plan = contract_migrations()
    index = next(
        index
        for index, migration in enumerate(plan)
        if migration.path.name == "0026_project_targets_from_versions.sql"
    )
    with throwaway_database() as dsn, psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("SET search_path = aegis, public")
        apply_migrations(conn, plan[:index])
        seed_campaign(conn)
        sql = (
            "SELECT v.targets, v.targets_hash FROM project_target_version v"
            " JOIN campaign c ON c.project_id = v.project_id"
            " AND c.project_target_version = v.version WHERE c.campaign_id = %s"
        )
        before = conn.execute(sql, (CAMPAIGN_ID,)).fetchone()
        assert before is not None and before[0] == {"domains": ["seed.internal.example"]}
        assert conn.execute(
            "SELECT to_regclass('aegis.project_target') IS NOT NULL"
        ).fetchone() == (True,)

        result = apply_migrations(conn, plan)
        assert plan[index].version in result.applied
        assert conn.execute("SELECT to_regclass('aegis.project_target')").fetchone() == (None,)
        assert conn.execute(sql, (CAMPAIGN_ID,)).fetchone() == before
