"""A job over the campaign address budget is refused and the campaign stays paused.

M05 pauses the campaign through M01 on its own tuple-row connection. When M01 depended on the
caller's `row_factory`, the pause raised, the API answered 500 and the pause, `status_limit` and
the refusal decision all rolled back. Both submit paths are covered over the production builders'
connection shape: `POST /jobs` and the agent's MCP tool call.
"""

from __future__ import annotations

from typing import Any

import psycopg
from fastapi.testclient import TestClient

from aegis import validation
from aegis.m01_campaign.status import apply_workflow_action
from aegis.m05_registry.caps import MAX_CAMPAIGN_TARGET_ADDRESSES, MAX_CAMPAIGN_TARGET_PREFIXES
from aegis.m05_registry.mcp.campaign import PostgresCampaignPolicies
from aegis.m05_registry.mcp.graph import UnavailableGraphQueries
from aegis.m05_registry.mcp.service import McpToolService
from aegis.m05_registry.mcp.session import PostgresSessionDirectory
from aegis.m05_registry.signing import KeyRing
from aegis.m26_api import campaigns, jobs, projects
from aegis.m26_api.app import create_app
from aegis.m26_api.operator import TokenAuthenticator
from aegis.m26_api.registry import RouterRegistry
from tests import campaign_support
from tests.db_support import connect
from tests.mcp_support import OBJECTIVE_ID, SESSION_ID, meta, seed_agent_session
from tests.support import REPO_ROOT

pytestmark = campaign_support.requires_postgres()

ADDRESSES = [f"10.20.0.{index}" for index in range(1, 72)]
TARGETS = [f"ip:{address}" for address in ADDRESSES]
STATUS_LIMIT = {
    "code": "CAMPAIGN_ADDRESS_BUDGET",
    "addresses": len(ADDRESSES),
    "max_addresses": MAX_CAMPAIGN_TARGET_ADDRESSES,
    "prefixes": 1,
    "max_prefixes": MAX_CAMPAIGN_TARGET_PREFIXES,
}


def _app(dsn: str) -> tuple[TestClient, Any]:
    """The campaign and job routers, with M05 built by the production builder."""
    manifest = (REPO_ROOT / "contracts/fixtures/valid/manifest.naabu.yaml").read_bytes()
    service = jobs.build_job_service(dsn, key_ring=KeyRing.dev(), manifests=lambda: [manifest])
    routers = RouterRegistry()
    campaigns.register(routers)
    projects.register(routers)
    jobs.register(routers)
    app = create_app(
        routers,
        operator_authenticator=TokenAuthenticator(campaign_support.operator_tokens()),
        database_dsn=dsn,
    )
    jobs.install_job_service(app, service)
    return TestClient(app, raise_server_exceptions=False), service


def _running_campaign(dsn: str, http: TestClient) -> dict[str, Any]:
    body = campaign_support.campaign_body(targets={"ips": ADDRESSES})
    created = campaign_support.create_campaign(http, key="budget-campaign", body=body)
    assert created.status_code == 201, created.text
    payload: dict[str, Any] = campaign_support.open_campaign_from_project(http, created)
    with psycopg.connect(dsn) as conn, conn.transaction():
        apply_workflow_action(
            conn,
            campaign_id=payload["campaign_id"],
            action="start",
            reason="test",
            actor={"kind": "module", "id": "M02"},
            trace_id="d" * 32,
        )
    return payload


def _assert_paused(dsn: str, http: TestClient, campaign_id: str) -> None:
    read = http.get(
        f"{campaign_support.API}/campaigns/{campaign_id}", headers=campaign_support.auth()
    )
    assert read.status_code == 200, read.text
    campaign = read.json()
    assert campaign["status"] == "PAUSED"
    assert campaign["status_limit"] == STATUS_LIMIT
    with connect(dsn) as conn:
        decisions = conn.execute(
            "SELECT decision, rule FROM policy_decision WHERE campaign_id = %s", (campaign_id,)
        ).fetchall()
        job_count = conn.execute(
            "SELECT count(*) FROM scan_job WHERE campaign_id = %s", (campaign_id,)
        ).fetchone()
    assert decisions == [("denied", "campaign_address_budget")]
    assert job_count == (0,)


def test_post_jobs_over_the_address_budget_is_refused_and_pauses_the_campaign() -> None:
    with campaign_support.database() as dsn:
        http, _ = _app(dsn)
        campaign_id = _running_campaign(dsn, http)["campaign_id"]

        refused = http.post(
            f"{campaign_support.API}/jobs",
            json={
                "campaign_id": campaign_id,
                "capability": "network.discover_services",
                "input": {"targets": TARGETS, "ports": [443]},
                "rationale": "exceed the campaign address budget",
            },
            headers={**campaign_support.auth(), "Idempotency-Key": "over-budget-1"},
        )

        assert refused.status_code == 403, refused.text
        error = refused.json()
        validation.validate("common/error.v2.schema.json", error)
        assert error["code"] == "POLICY_DENIED"
        assert "the campaign was paused" in error["message"]
        _assert_paused(dsn, http, campaign_id)


def test_an_mcp_tool_call_over_the_address_budget_is_denied_and_pauses_the_campaign() -> None:
    with campaign_support.database() as dsn:
        http, job_service = _app(dsn)
        created = _running_campaign(dsn, http)
        seed_agent_session(
            dsn,
            created["campaign_id"],
            SESSION_ID,
            policy_version=created["policy_version"],
            objective_id=OBJECTIVE_ID,
        )
        opener = lambda: psycopg.connect(dsn)  # noqa: E731
        mcp = McpToolService(
            registry=job_service._registry,
            jobs=job_service,
            sessions=PostgresSessionDirectory(opener),
            policies=PostgresCampaignPolicies(opener),
            graph=UnavailableGraphQueries(),
        )

        result = mcp.call(
            tool_name="network.discover_services",
            arguments={
                "objective_id": OBJECTIVE_ID,
                "input": {"targets": TARGETS, "ports": [443]},
                "rationale": "exceed the campaign address budget",
            },
            request_meta=meta(**{"aegis.io/campaign_id": created["campaign_id"]}),
            mcp_session_id="transport-1",
        )

        assert result.structured_content is not None
        response = dict(result.structured_content)
        assert response["decision"] == "denied", response
        assert response["error"]["code"] == "POLICY_DENIED"
        _assert_paused(dsn, http, created["campaign_id"])
