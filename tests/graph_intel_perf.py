"""Opt-in PostgreSQL performance gate: pytest -s tests/graph_intel_perf.py."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from time import perf_counter
from typing import Any

from aegis.m20_vuln import visibility
from aegis.m23_graph.queries import STALE_AFTER
from aegis.m26_api import graph_expansion, graph_view, vulnerabilities
from tests import campaign_support as support
from tests.db_support import migrated_database, requires_postgres
from tests.m23_support import connect
from tests.test_graph_view_api import PATH, client_for

pytestmark = requires_postgres


def _seed_runs(dsn: str) -> tuple[str, list[str]]:
    client, _ = support.build_app(dsn)
    project = client.post(
        f"{support.API}/projects",
        json={**support.campaign_body(), "start_now": True},
        headers={**support.auth(), "Idempotency-Key": "graph-intel-project"},
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["project_id"]
    runs = [project.json()["open_campaign"]["campaign_id"]]
    for run_no in range(2, 10):
        cancel = client.post(
            f"{support.API}/campaigns/{runs[-1]}/cancel",
            headers=support.auth(),
            json={"reason": "done"},
        )
        assert cancel.status_code == 200, cancel.text
        run = client.post(
            f"{support.API}/projects/{project_id}/campaigns",
            headers={**support.auth(), "Idempotency-Key": f"graph-intel-run-{run_no}"},
        )
        assert run.status_code == 202, run.text
        runs.append(run.json()["campaign_id"])
    return project_id, runs


def _seed_catalogue(dsn: str, runs: list[str]) -> str:
    with connect(dsn) as conn:
        conn.execute("""
            INSERT INTO intel_snapshot
                (snapshot_id, feed, version, snapshot_at, record_count, source_uri)
            SELECT uuidv7(), feed, 'perf-' || rev, now(), last_id - first_id + 1, 'fixture'
              FROM (VALUES ('nvd', 1, 200000, 2), ('epss', 1, 200000, 3),
                           ('kev', 199925, 199927, 2)) feeds(feed, first_id, last_id, revisions)
              CROSS JOIN LATERAL generate_series(1, revisions) AS rev
        """)
        conn.execute("""
            INSERT INTO vulnerability_revision
                (vuln_rev_id, vulnerability_id, source, snapshot_id, cvss, epss, kev,
                 withdrawn, content_hash, created_at)
            SELECT uuidv7(), 'CVE-2026-' || lpad(i::text, 6, '0'), feed, snapshot_id,
                   CASE WHEN feed = 'nvd' THEN jsonb_build_object(
                       'base_score', CASE WHEN version = 'perf-2' THEN 8.0 ELSE 9.5 END,
                       'base_severity',
                       CASE WHEN version = 'perf-2' THEN 'HIGH' ELSE 'CRITICAL' END)
                   END,
                   CASE WHEN feed = 'epss' THEN jsonb_build_object(
                       'score', CASE WHEN version = 'perf-3' THEN 0.2 ELSE 0.9 END)
                   END,
                   CASE WHEN feed = 'kev' THEN '{"listed": true}'::jsonb END,
                   i = 199925 AND version <> 'perf-1',
                   md5(feed || version || i) || md5(feed || version || i),
                   now() + right(version, 1)::int * interval '1 millisecond'
              FROM intel_snapshot
              CROSS JOIN LATERAL generate_series(
                  CASE WHEN feed = 'kev' THEN 199925 ELSE 1 END,
                  CASE WHEN feed = 'kev' THEN 199927 ELSE 200000 END
              ) AS i
        """)
        conn.execute("""
            INSERT INTO asset
                (asset_id, canonical_key, kind, first_seen, last_seen, normalization_version)
            SELECT uuidv7(), 'dns:perf-' || i || '.example.test', 'domain',
                   now(), now(), 'aegis-norm/1'
              FROM generate_series(1, 54) i
        """)
        conn.execute(
            """
            INSERT INTO asset_campaign (asset_id, campaign_id, first_seen)
            SELECT a.asset_id, run.id, now()
              FROM unnest(%s::uuid[]) WITH ORDINALITY AS run(id, n)
              CROSS JOIN LATERAL generate_series(1, run.n::int * 6) i
              JOIN asset a ON a.canonical_key = 'dns:perf-' || i || '.example.test'
            """,
            (runs,),
        )
        conn.execute("""
            INSERT INTO package_vuln_match
                (match_id, package_asset_id, vulnerability_id, vuln_rev_id, match_method,
                 matched, snapshot_id)
            SELECT uuidv7(), a.asset_id, v.vulnerability_id, v.vuln_rev_id, 'cpe_range',
                   true, v.snapshot_id
              FROM asset a
              CROSS JOIN generate_series(199925, 200000) AS i
              JOIN vulnerability_revision v
                ON v.vulnerability_id = 'CVE-2026-' || lpad(i::text, 6, '0') AND v.source = 'nvd'
              JOIN intel_snapshot s ON s.snapshot_id = v.snapshot_id AND s.version = 'perf-1'
             WHERE a.canonical_key LIKE 'dns:perf-%'
        """)
        conn.execute("ANALYZE")
        row = conn.execute(
            "SELECT asset_id::text FROM asset WHERE canonical_key = 'dns:perf-1.example.test'"
        ).fetchone()
        assert row is not None
        return str(row["asset_id"])


def _plan_nodes(node: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield node
    for child in node.get("Plans", []):
        yield from _plan_nodes(child)


def test_graph_intel_lookups_scale_with_candidates() -> None:
    with migrated_database() as dsn:
        project, runs = _seed_runs(dsn)
        asset = _seed_catalogue(dsn, runs)
        common = {
            "at": datetime.now(UTC),
            "project": project,
            "asset": asset,
            "asset_ids": None,
            "host": True,
            "kinds": None,
            "types": None,
            "severity": None,
            "statuses": None,
            "kev": None,
            "q": None,
            "group_key": None,
            "root": None,
            "limit": 1000,
            "after": None,
            "edge_limit": graph_view.MAX_EDGES,
            "stale_after": STALE_AFTER,
        }
        catalogue_scans = {}
        with connect(dsn) as conn, conn.transaction():
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            for label, sql, params in (
                ("overview-one", graph_view.OVERVIEW, common | {"campaigns": runs[:1]}),
                ("overview-nine", graph_view.OVERVIEW, common | {"campaigns": runs}),
                (
                    "cluster-76",
                    graph_expansion._CANDIDATES,
                    common | {"campaigns": runs, "limit": 20},
                ),
                (
                    "asset-vulnerabilities",
                    vulnerabilities.QUERY,
                    ([asset], [asset], asset, None, None, None, None, False, 21),
                ),
                (
                    "asset-vulnerabilities-kev",
                    vulnerabilities.QUERY,
                    ([asset], [asset], asset, runs[0], runs[0], None, None, True, 21),
                ),
                ("visibility", visibility.CANDIDATE_ROWS_QUERY, ([asset], [asset])),
            ):
                row = conn.execute(
                    "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + sql, params
                ).fetchone()
                assert row is not None
                plan = row["QUERY PLAN"][0]
                print(f"EXPLAIN ANALYZE {label}: {json.dumps(plan)}")
                catalogue_scans[label] = [
                    scan
                    for scan in _plan_nodes(plan["Plan"])
                    if scan.get("Relation Name") == "vulnerability_revision"
                ]

        for label, scans in catalogue_scans.items():
            assert scans, label
            for scan in scans:
                index = scan.get("Index Name")
                assert index in {
                    "vulnerability_revision_id",
                    "vulnerability_revision_nvd_current",
                }, (label, scan)
                condition = scan.get("Index Cond", "")
                assert "vulnerability_id =" in condition, (label, scan)
                if index == "vulnerability_revision_id":
                    assert "source =" in condition, (label, scan)
                assert scan["Actual Rows"] <= 1, (label, scan)
                assert scan["Actual Loops"] <= 76, (label, scan)

        client = client_for(dsn)
        samples = []
        for _ in range(23):
            started = perf_counter()
            response = client.get(PATH, params={"campaign_id": runs[0]}, headers=support.auth())
            samples.append(perf_counter() - started)
            assert response.status_code == 200, response.text
            body = response.json()
            assert body["nodes"] and "timeout" not in body["truncation_reasons"]
        p95 = sorted(samples[3:])[18]
        print(f"HTTP overview-one p95={p95:.3f}s (20 samples after 3 warm-ups)")
        assert p95 <= 1.5

        started = perf_counter()
        response = client.get(PATH, params={"project_id": project}, headers=support.auth())
        elapsed = perf_counter() - started
        assert response.status_code == 200, response.text
        body = response.json()
        print(
            f"HTTP overview-nine {elapsed:.3f}s runs={len(body['campaign_ids'])} "
            f"nodes={len(body['nodes'])}"
        )
        assert len(body["campaign_ids"]) == 9 and body["nodes"]
        assert "timeout" not in body["truncation_reasons"]
        cluster = next(node for node in body["nodes"] if node["id"] == f"cve-cluster:{asset}")
        assert cluster["counts"]["total"] == 76
        assert cluster["counts"]["high"] == 75 and cluster["counts"]["none"] == 1
        assert cluster["counts"]["kev"] == 2

        started = perf_counter()
        response = client.get(
            f"{PATH}/nodes/{cluster['id']}/neighbors",
            params={"project_id": project},
            headers=support.auth(),
        )
        elapsed = perf_counter() - started
        assert response.status_code == 200, response.text
        body = response.json()
        print(
            f"HTTP cluster-76 {elapsed:.3f}s page={len(body['nodes'])} "
            f"total={body.get('total_items')}"
        )
        assert elapsed <= 1.5
        assert "timeout" not in body["truncation_reasons"]
        assert len(body["nodes"]) == 20 and body["total_items"] == 76 and body["next_cursor"]
        assert [node["vulnerability_id"] for node in body["nodes"][:2]] == [
            "CVE-2026-199926",
            "CVE-2026-199927",
        ]
        assert body["nodes"][0]["cvss_base"] == 8.0 and body["nodes"][0]["epss"] == 0.2

        path = f"{support.API}/assets/{asset}/vulnerabilities"
        started = perf_counter()
        response = client.get(path, params={"limit": 20}, headers=support.auth())
        print(f"HTTP asset-vulnerabilities {perf_counter() - started:.3f}s")
        assert response.status_code == 200, response.text
        first_page = response.json()
        assert len(first_page["items"]) == 20 and first_page["next_cursor"]
        withdrawn, current = first_page["items"][:2]
        assert withdrawn["vulnerability_id"] == "CVE-2026-199925" and not withdrawn["kev"]
        assert "cvss_base" not in withdrawn and "epss" not in withdrawn
        assert current["vulnerability_id"] == "CVE-2026-199926" and current["kev"]
        assert current["cvss_base"] == 8.0 and current["epss"] == 0.2
        response = client.get(
            path, params={"cursor": first_page["next_cursor"], "limit": 20}, headers=support.auth()
        )
        assert response.status_code == 200, response.text
        assert response.json()["items"][0]["vulnerability_id"] == "CVE-2026-199945"
        response = client.get(
            path, params={"campaign_id": runs[0], "kev_only": True}, headers=support.auth()
        )
        assert response.status_code == 200, response.text
        assert [row["vulnerability_id"] for row in response.json()["items"]] == [
            "CVE-2026-199926",
            "CVE-2026-199927",
        ]

        with connect(dsn) as conn:
            started = perf_counter()
            candidates = visibility.candidate_rows(conn, [asset])
            print(f"M20 candidate_rows {perf_counter() - started:.3f}s")
        assert len(candidates) == 76
        withdrawn, current = candidates[:2]
        assert withdrawn["vulnerability_id"] == "CVE-2026-199925" and not withdrawn["kev"]
        assert withdrawn["cvss_base"] is None and withdrawn["epss"] is None
        assert current["vulnerability_id"] == "CVE-2026-199926" and current["kev"]
        assert current["cvss_base"] == "8.0" and current["epss"] == "0.2"
