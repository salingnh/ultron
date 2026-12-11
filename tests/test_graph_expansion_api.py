"""PostgreSQL proofs for scoped expansion and the recorded seed lineage."""

from datetime import UTC, datetime
from typing import Any

from aegis import validation
from aegis.m20_vuln.matching import Matcher
from tests import campaign_support as support
from tests import g16c_support as intel
from tests.db_support import requires_postgres
from tests.m23_support import CAMPAIGN_ID, connect, ingest, pipeline_database
from tests.test_graph_view_api import SCHEMA, client_for
from tests.test_graph_view_api import get_graph as get_overview

pytestmark = requires_postgres


def _load(client: Any, suffix: str, **params: Any) -> dict[str, Any]:
    response = client.get(
        f"{support.API}/graph/{suffix}",
        params={"campaign_id": CAMPAIGN_ID, **params},
        headers=support.auth(),
    )
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    validation.validate(SCHEMA + ("#/$defs/GraphPaths" if suffix == "paths" else ""), body)
    return body


def test_asset_and_host_neighbors_use_the_requested_scope_and_page_cap() -> None:
    with pipeline_database(jobs=1) as (dsn, jobs):
        ingest(
            dsn,
            jobs[0],
            assets=intel.service_assets(),
            observations=intel.service_observations(),
            coverage=intel.coverage(),
        )
        client = client_for(dsn)
        body = get_overview(client, campaign_id=CAMPAIGN_ID)
        asset = next(n for n in body["nodes"] if n.get("canonical_key") == intel.SERVICE_KEY)
        endpoint = f"nodes/{asset['id']}/neighbors"
        full = _load(client, endpoint)
        assert {edge["source_job_id"] for edge in full["edges"]} == {jobs[0]}
        nodes, edges = [], []
        page = _load(client, endpoint, limit=1)
        while True:
            assert len(page["nodes"]) == 1
            nodes.extend(page["nodes"])
            edges.extend(page["edges"])
            if page["next_cursor"] is None:
                break
            page = _load(client, endpoint, limit=1, cursor=page["next_cursor"])
        assert nodes == full["nodes"]
        assert sorted(edges, key=lambda edge: edge["id"]) == full["edges"]
        host = _load(client, "nodes/host:ip:10.114.53.10/neighbors")
        assert {n["canonical_key"] for n in host["nodes"]} == set(intel.coverage())
        before = _load(client, endpoint, as_of="2000-01-01T00:00:00Z")
        assert before["nodes"] == [] and before["truncated"] is False
        response = client.get(
            f"{support.API}/graph/{endpoint}", params={"campaign_id": CAMPAIGN_ID}
        )
        assert response.status_code == 401


def test_candidate_and_path_expansion_use_recorded_evidence() -> None:
    with pipeline_database(jobs=1) as (dsn, jobs):
        ingest(
            dsn,
            jobs[0],
            assets=intel.service_assets(),
            observations=intel.service_observations(),
            coverage=intel.coverage(),
        )
        before = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with connect(dsn) as db:
            intel.seed_intel(dsn)
            Matcher(db).run()

        client = client_for(dsn)
        body = get_overview(client, campaign_id=CAMPAIGN_ID)
        asset = next(n for n in body["nodes"] if n.get("canonical_key") == intel.APP_KEY)
        cluster = "cve-cluster:" + asset["asset_id"]
        endpoint = f"nodes/{cluster}/neighbors"
        result = _load(client, endpoint)
        assert result["total_items"] == 1
        assert result["nodes"][0]["vulnerability_id"] == "CVE-2022-22965"
        assert result["edges"][0]["from"] == cluster
        assert result["edges"][0]["snapshot_id"]
        assert _load(client, endpoint, as_of=before)["nodes"] == []

        path = _load(client, "paths", to=cluster)
        assert len(path["paths"]) == 1
        subgraph = path["paths"][0]
        seeds = [edge for edge in body["edges"] if edge["type"] == "SEED"]
        assert subgraph["edges"][0] in seeds
        assert len(seeds) == 1
        filtered = get_overview(client, campaign_id=CAMPAIGN_ID, edge_types=["SEED"])
        assert filtered["edges"] == seeds
        excluded = get_overview(client, campaign_id=CAMPAIGN_ID, edge_types=["DISCOVERED_FROM"])
        assert all(edge["type"] != "SEED" for edge in excluded["edges"])
        assert [node["type"] for node in subgraph["nodes"]] == [
            "target",
            "asset",
            "asset",
            "asset",
            "cve_cluster",
        ]
        assert [edge["type"] for edge in subgraph["edges"]] == [
            "SEED",
            "DISCOVERED_FROM",
            "DISCOVERED_FROM",
            "AFFECTED_BY",
        ]
        assert all(
            edge["from"] == source["id"] and edge["to"] == target["id"]
            for edge, source, target in zip(
                subgraph["edges"], subgraph["nodes"][:-1], subgraph["nodes"][1:], strict=True
            )
        )
        assert {
            edge["source_job_id"] for edge in subgraph["edges"] if edge["type"] == "DISCOVERED_FROM"
        } == {jobs[0]}
        capped = _load(client, "paths", to=cluster, max_depth=1)
        assert capped["paths"] == [] and capped["truncation_reasons"] == ["depth"]
