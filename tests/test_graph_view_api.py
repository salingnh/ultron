"""Operator graph view over project runs, with actual PostgreSQL history."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from aegis import validation
from aegis.m18_intel.sync import FeedSync
from aegis.m20_vuln.matching import Matcher
from aegis.m26_api import graph_expansion, graph_view, vulnerabilities
from aegis.m26_api.app import create_app
from aegis.m26_api.operator import TokenAuthenticator
from aegis.m26_api.registry import RouterRegistry
from aegis.m27_ingestion.ids import uuid7
from tests import campaign_support as support
from tests import g16c_support as intel
from tests.db_support import migrated_database, requires_postgres
from tests.m23_support import CAMPAIGN_ID, connect, ingest, pipeline_database
from tests.support_ingestion import asset as fixture_asset
from tests.support_ingestion import observation
from tests.test_projects_diff import _cover, _seed_finding, _seed_finding_run, _seed_job

PATH = f"{support.API}/graph"
SCHEMA = "graph/graph-view.v2.schema.json"


def client_for(dsn: str) -> TestClient:
    registry = RouterRegistry()
    graph_view.register(registry)
    graph_expansion.register(registry)
    vulnerabilities.register(registry)
    return TestClient(
        create_app(
            registry,
            database_dsn=dsn,
            operator_authenticator=TokenAuthenticator(support.operator_tokens()),
        )
    )


def get_graph(client: TestClient, **params: Any) -> dict[str, Any]:
    response = client.get(PATH, params=params, headers=support.auth())
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    validation.validate(SCHEMA, body)
    return body


@pytest.fixture(scope="module")
def project_runs() -> Iterator[dict[str, Any]]:
    with migrated_database() as dsn:
        client, _ = support.build_app(dsn)
        project = client.post(
            f"{support.API}/projects",
            json={
                **support.campaign_body(
                    targets={"domains": ["one.lab.aegis.test", "two.lab.aegis.test"]}
                ),
                "start_now": True,
            },
            headers={**support.auth(), "Idempotency-Key": "graph-prj"},
        )
        assert project.status_code == 201, project.text
        project_id = project.json()["project_id"]
        first = project.json()["open_campaign"]["campaign_id"]
        cancel = client.post(
            f"{support.API}/campaigns/{first}/cancel",
            headers=support.auth(),
            json={"reason": "done"},
        )
        assert cancel.status_code == 200, cancel.text
        run = client.post(
            f"{support.API}/projects/{project_id}/campaigns",
            headers={**support.auth(), "Idempotency-Key": "graph-run-2"},
        )
        assert run.status_code == 202, run.text
        second = run.json()["campaign_id"]
        other = client.post(
            f"{support.API}/projects",
            json={**support.campaign_body(name="Other project"), "start_now": True},
            headers={**support.auth(), "Idempotency-Key": "graph-prj-other"},
        )
        assert other.status_code == 201, other.text
        with psycopg.connect(dsn) as conn:
            job1, evidence1 = _seed_job(conn, first)
            job2, _ = _seed_job(conn, second)
            assets = conn.execute(
                "SELECT asset_id FROM aegis.asset WHERE canonical_key IN (%s, %s)"
                " ORDER BY canonical_key",
                ("dns:one.lab.aegis.test", "dns:two.lab.aegis.test"),
            ).fetchall()
            (left,), (right,) = assets
            now = datetime.now(UTC)
            t1 = now
            t2 = now + timedelta(microseconds=1)
            rel, expired = uuid7(), uuid7()
            conn.execute(
                "INSERT INTO aegis.relationship (relationship_id,type,from_asset_id,to_asset_id,"
                " observed_at,valid_from,source_job_id,confidence,campaign_id)"
                " VALUES (%s,'SUBDOMAIN_OF',%s,%s,%s,%s,%s,.91,%s),"
                " (%s,'ALIAS_OF',%s,%s,%s,%s,%s,.70,%s)",
                (rel, left, right, t2, t1, job2, second, expired, right, left, t1, t1, job1, first),
            )
            conn.execute(
                "UPDATE aegis.relationship SET valid_to=%s, closed_by_job_id=%s"
                " WHERE relationship_id=%s",
                (t2, job2, expired),
            )
            conn.execute(
                "INSERT INTO aegis.relationship_sighting"
                " (relationship_id,scan_id,observed_at,confidence)"
                " VALUES (%s,%s,%s,.51),(%s,%s,%s,.91),(%s,%s,%s,.70)",
                (rel, job1, t1, rel, job2, t2, expired, job1, t1),
            )

            finding = _seed_finding(conn, "graph-review", first, job1, "dns:one.lab.aegis.test")
            _seed_finding_run(conn, finding, (job1, evidence1), seen=True, minute=0)

        yield {
            "dsn": dsn,
            "client": client_for(dsn),
            "project": project_id,
            "first": first,
            "second": second,
            "other": other.json()["open_campaign"]["campaign_id"],
            "job1": job1,
            "job2": job2,
            "left": str(left),
            "right": str(right),
            "rel": f"rel:{rel}",
            "t1": t1.isoformat().replace("+00:00", "Z"),
        }


@requires_postgres
def test_project_scope_and_edge_provenance(project_runs: dict[str, Any]) -> None:
    sample = project_runs
    client = sample["client"]
    default = get_graph(client, project_id=sample["project"])
    assert set(default["campaign_ids"]) == {sample["first"], sample["second"]}
    edges = [edge for edge in default["edges"] if edge["id"].startswith("rel:")]
    assert len(edges) == 1
    edge = edges[0]
    assert edge["id"] == sample["rel"]
    assert edge["source_job_id"] == sample["job2"]
    assert set(edge["campaign_ids"]) == {sample["first"], sample["second"]}
    shared = next(node for node in default["nodes"] if node["id"] == f"asset:{sample['left']}")
    assert set(shared["campaign_ids"]) == set(default["campaign_ids"])

    one = get_graph(client, campaign_id=[sample["first"]])
    assert one["project_id"] == sample["project"]
    scoped_edge = next(edge for edge in one["edges"] if edge["id"] == sample["rel"])
    assert scoped_edge["source_job_id"] == sample["job1"]
    assert scoped_edge["confidence"] == 0.51
    assert scoped_edge["campaign_ids"] == [sample["first"]]

    history = get_graph(client, project_id=sample["project"], as_of=sample["t1"])
    edge = next(edge for edge in history["edges"] if edge["id"] == sample["rel"])
    assert edge["source_job_id"] == sample["job1"]
    assert edge["observed_at"] == sample["t1"]
    assert any(edge["type"] == "ALIAS_OF" for edge in history["edges"])
    before = get_graph(client, project_id=sample["project"], as_of="2000-01-01T00:00:00Z")
    assert (before["nodes"], before["edges"], before["truncated"]) == ([], [], False)


@requires_postgres
def test_paging_keeps_edges_on_the_page_of_the_later_endpoint(project_runs: dict[str, Any]) -> None:
    client, project = project_runs["client"], project_runs["project"]
    complete = get_graph(client, project_id=project)
    seen: list[str] = []
    edges: list[dict[str, Any]] = []
    cursor = None
    for _ in complete["nodes"]:
        query: dict[str, str] = {"cursor": cursor} if cursor else {}
        page = get_graph(client, project_id=project, limit=1, **query)
        seen.extend(node["id"] for node in page["nodes"])
        for edge in page["edges"]:
            assert edge["from"] in seen and edge["to"] in seen
            edges.append(edge)
        cursor = page["next_cursor"]
        assert page["truncated"] == bool(cursor)
        assert page["limits_applied"]["page_size"] == 1
        if not cursor:
            break
    assert seen == [node["id"] for node in complete["nodes"]]
    assert sorted(edges, key=lambda edge: edge["id"]) == complete["edges"]


@requires_postgres
def test_scope_validation_and_search(project_runs: dict[str, Any]) -> None:
    client, project = project_runs["client"], project_runs["project"]
    for params, status in (
        ({}, 400),
        ({"project_id": project, "campaign_id": project_runs["other"]}, 400),
        ({"campaign_id": [project_runs["first"], project_runs["other"]]}, 400),
        ({"project_id": uuid7()}, 404),
        ({"campaign_id": uuid7()}, 404),
        ({"project_id": project, "node_kinds": "invalid"}, 400),
        ({"project_id": project, "limit": 2001}, 400),
        ({"project_id": project, "cursor": "invalid"}, 400),
    ):
        result = client.get(PATH, params=params, headers=support.auth())
        assert result.status_code == status, result.text
    assert client.get(PATH, params={"project_id": project}).status_code == 401
    assert get_graph(client, project_id=project, q="%")["nodes"] == []
    match = get_graph(client, project_id=project, q="one.lab", node_kinds=["domain"])
    assert [node["canonical_key"] for node in match["nodes"]] == ["dns:one.lab.aegis.test"]


@requires_postgres
def test_cluster_respects_candidate_visibility_and_as_of() -> None:
    peer_app = "app:http://10.114.53.10:81"
    with pipeline_database(jobs=1) as (dsn, jobs):
        ingest(
            dsn,
            jobs[0],
            assets=[
                *intel.service_assets(),
                fixture_asset(peer_app, "application", discovered_from=(intel.SERVICE_KEY,)),
            ],
            observations=[
                *intel.service_observations(),
                observation(
                    peer_app, "http.technology", [intel.APACHE_CPE], evidence_refs=intel.RAW_REF
                ),
            ],
            coverage=[*intel.coverage(), peer_app],
        )
        with connect(dsn) as conn:
            intel.seed_intel(dsn)
            Matcher(conn).run()
        client = client_for(dsn)
        body = get_graph(client, campaign_id=CAMPAIGN_ID)
        asset = next(
            n
            for n in body["nodes"]
            if n.get("canonical_key") == intel.SERVICE_KEY and n["type"] == "asset"
        )
        cluster = next(n for n in body["nodes"] if n.get("anchor") == asset["id"])
        candidates = client.get(
            f"{support.API}/assets/{asset['asset_id']}/vulnerabilities",
            headers=support.auth(),
        )
        assert candidates.status_code == 200
        assert cluster["counts"]["total"] == len(candidates.json()["items"]) == 1
        assert cluster["counts"]["critical"] == cluster["counts"]["kev"] == 1
        peer = next(n for n in body["nodes"] if n.get("canonical_key") == peer_app)
        assert peer["cpe"] == intel.APACHE_CPE
        assert peer["product"] == "http_server"
        assert peer["version"] == "2.4.49"
        peer_cluster = next(n for n in body["nodes"] if n.get("anchor") == peer["id"])
        assert peer_cluster["counts"]["total"] == 1
        assert asset["group_cve_counts"] == peer["group_cve_counts"]
        assert asset["group_cve_counts"]["total"] == 3
        ungrouped = get_graph(client, campaign_id=CAMPAIGN_ID, group_by="asset")
        assert all("group_key" not in n for n in ungrouped["nodes"])
        cutoff = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with connect(dsn) as conn:
            FeedSync(intel.connector(dsn), intel.MemoryStore()).sync(
                "nvd",
                "2026-11-27",
                intel.nvd_with_retracted_match(),
                source_uri="nvd-retraction.json",
                snapshot_at=intel.SNAPSHOT_AT,
            )
            Matcher(conn).run()
        after = get_graph(client, campaign_id=CAMPAIGN_ID)
        assert all(n.get("anchor") != asset["id"] for n in after["nodes"])
        historical = get_graph(client, campaign_id=CAMPAIGN_ID, as_of=cutoff)
        assert any(n.get("anchor") == asset["id"] for n in historical["nodes"])


@requires_postgres
def test_finding_counts_are_scoped_and_status_filterable(project_runs: dict[str, Any]) -> None:
    client, sample = project_runs["client"], project_runs
    result = get_graph(client, campaign_id=sample["first"], finding_status=["CANDIDATE"])
    assert len(result["nodes"]) == 2
    asset, cluster = result["nodes"]
    assert asset["finding_counts"] == cluster["counts"] == {"CANDIDATE": 1}
    assert cluster["total"] == result["edges"][0]["aggregated_count"] == 1
    assert result["edges"][0]["type"] == "HAS_FINDING"
    other = get_graph(client, campaign_id=sample["second"], finding_status=["CANDIDATE"])
    assert other["nodes"] == []


@requires_postgres
def test_timeout_drops_the_page_and_reports_the_limit(project_runs: dict[str, Any]) -> None:
    with psycopg.connect(project_runs["dsn"]) as lock:
        lock.execute("LOCK TABLE aegis.asset IN ACCESS EXCLUSIVE MODE")
        body = get_graph(project_runs["client"], project_id=project_runs["project"])
    assert body["truncated"] is True
    assert body["truncation_reasons"] == ["timeout"]
    assert body["limits_applied"]["timeout_ms"] == 3000
    assert (body["nodes"], body["edges"], body["next_cursor"]) == ([], [], None)
    assert get_graph(project_runs["client"], project_id=project_runs["project"])["nodes"]


@requires_postgres
def test_dense_page_returns_the_edge_cap_before_the_sql_timeout() -> None:
    with pipeline_database(jobs=1) as (dsn, jobs):
        with connect(dsn) as db:
            db.execute(
                """
                INSERT INTO asset (asset_id, canonical_key, kind, first_seen, last_seen,
                                   first_job_id, normalization_version)
                SELECT uuidv7(), format(%s, n), 'domain', now(), now(), %s, 'aegis-norm/1'
                  FROM generate_series(1, 105) n
                """,
                ("dns:host%s.example.test", jobs[0]),
            )
            db.execute(
                """
                INSERT INTO asset_campaign (asset_id, campaign_id, first_seen, first_job_id)
                SELECT asset_id, %s, first_seen, first_job_id FROM asset
                 WHERE canonical_key LIKE %s
                """,
                (CAMPAIGN_ID, "dns:host%"),
            )
            db.execute(
                """
                WITH new_edges AS (
                    INSERT INTO relationship (
                        relationship_id, type, from_asset_id, to_asset_id, observed_at,
                        valid_from, source_job_id, confidence, campaign_id
                    )
                    SELECT uuidv7(), 'ALIAS_OF', a.asset_id, b.asset_id,
                           now(), now(), %s, .9, %s
                      FROM asset a CROSS JOIN asset b
                     WHERE a.asset_id < b.asset_id
                       AND a.canonical_key LIKE %s AND b.canonical_key LIKE %s
                     LIMIT 5201
                    RETURNING relationship_id, observed_at, source_job_id, confidence
                )
                INSERT INTO relationship_sighting
                    (relationship_id, scan_id, observed_at, confidence)
                SELECT relationship_id, source_job_id, observed_at, confidence FROM new_edges
                """,
                (jobs[0], CAMPAIGN_ID, "dns:host%", "dns:host%"),
            )
        page = get_graph(client_for(dsn), campaign_id=CAMPAIGN_ID)
    assert page["truncated"]
    assert page["truncation_reasons"] == ["edges"]
    assert page["next_cursor"] is None
    assert page["limits_applied"]["max_edges"] == len(page["edges"]) == 5000
    ids = {node["id"] for node in page["nodes"]}
    assert all(edge["from"] in ids and edge["to"] in ids for edge in page["edges"])


@requires_postgres
def test_service_table_fields_use_latest_observation_in_scope_and_as_of(
    project_runs: dict[str, Any],
) -> None:
    sample = project_runs
    client: TestClient = sample["client"]
    asset_id = uuid7()
    first_time = datetime.fromisoformat(sample["t1"])
    second_time = first_time + timedelta(microseconds=1)
    key = "service:192.0.2.4:443/tcp"
    with psycopg.connect(sample["dsn"]) as db:
        db.execute(
            "INSERT INTO aegis.asset (asset_id, canonical_key, kind, first_seen, last_seen,"
            " exposure, criticality, normalization_version)"
            " VALUES (%s,%s,'service',%s,%s,'internal','high','aegis-norm/1')",
            (asset_id, key, first_time, second_time),
        )
        for campaign, job, observed_at, version in (
            (sample["first"], sample["job1"], first_time, "1.4.2"),
            (sample["second"], sample["job2"], second_time, "2.0.0"),
        ):
            db.execute(
                "INSERT INTO aegis.asset_campaign (asset_id,campaign_id,first_seen,first_job_id)"
                " VALUES (%s,%s,%s,%s)",
                (asset_id, campaign, observed_at, job),
            )
            _cover(db, job, key)
            revision = db.execute(
                "INSERT INTO aegis.graph_revision (campaign_id,causal_job_id,envelope_event_id)"
                " VALUES (%s,%s,%s) RETURNING revision",
                (campaign, job, job),
            ).fetchone()
            assert revision is not None
            db.execute(
                "INSERT INTO aegis.observation"
                " (observation_id,campaign_id,scan_id,envelope_event_id,revision,subject_asset_id,"
                " predicate,value,value_hash,provider,provider_version,observed_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,'service.product',%s,%s,'fixture','1',%s)",
                (
                    uuid7(),
                    campaign,
                    job,
                    job,
                    revision[0],
                    asset_id,
                    Jsonb(
                        {
                            "product": "Example server",
                            "version": version,
                            "cpe": f"cpe:2.3:a:example:server:{version}:*:*:*:*:*:*:*",
                            "private_fixture_field": "never returned",
                        }
                    ),
                    uuid4().hex * 2,
                    observed_at,
                ),
            )
    queries = [
        ({"project_id": sample["project"]}, "2.0.0"),
        ({"campaign_id": sample["first"]}, "1.4.2"),
        ({"project_id": sample["project"], "as_of": sample["t1"]}, "1.4.2"),
    ]
    for params, version in queries:
        response = get_graph(client, **params)
        node = next(item for item in response["nodes"] if item.get("asset_id") == str(asset_id))
        assert node["product"] == "Example server"
        assert node["version"] == version
        assert node["cpe"] == f"cpe:2.3:a:example:server:{version}:*:*:*:*:*:*:*"
        assert (node["exposure"], node["criticality"]) == ("internal", "high")
        assert "private_fixture_field" not in str(response) and "_fingerprints" not in str(response)
