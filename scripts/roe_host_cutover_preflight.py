#!/usr/bin/env python3
"""Read-only 0027 preflight. Run with uv and PostgreSQL's PG* connection settings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row

MIGRATION = Path(__file__).resolve().parents[1] / "contracts/db/postgres/0027_roe_host_cutover.sql"


def preflight_query() -> str:
    migration = MIGRATION.read_text(encoding="utf-8")
    _, start, after_start = migration.partition("-- BEGIN READ-ONLY PREFLIGHT\n")
    query, end, _ = after_start.partition("\n-- END READ-ONLY PREFLIGHT")
    if not start or not end:
        raise RuntimeError("cannot locate the read-only query in migration 0027")
    return query


def inspect_cutover(connection: psycopg.Connection[Any]) -> list[dict[str, Any]]:
    with connection.transaction():
        connection.execute("SET TRANSACTION READ ONLY")
        with connection.cursor(row_factory=dict_row) as cursor:
            cursor.execute(
                "SELECT owner_kind, owner_id::text, old_version, issues "
                f"FROM ({preflight_query()}) plan ORDER BY owner_kind, owner_id"
            )
            return cursor.fetchall()


def main() -> int:
    with psycopg.connect() as connection:
        rows = inspect_cutover(connection)
    blocked = [row for row in rows if row["issues"]]
    print(json.dumps({"policies_to_convert": len(rows), "blocked": blocked}, ensure_ascii=False))
    return 1 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
