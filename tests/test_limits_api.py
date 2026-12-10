"""Item 265: `GET /api/v2/limits` publishes the caps the modules really enforce."""

from __future__ import annotations

from fastapi.testclient import TestClient

from aegis import validation
from aegis.common.target_authorization import AUTHORIZATION_RULES
from aegis.m03_agent.config import MAX_STEPS
from aegis.m05_registry import caps
from aegis.m26_api import limits
from aegis.m26_api.app import API_PREFIX, create_app
from aegis.m26_api.operator import TokenAuthenticator
from aegis.m26_api.registry import RouterRegistry
from tests import campaign_support as support


def test_the_rules_published_are_exactly_the_contract_rule_codes() -> None:
    enum = validation.document("common/error.v2.schema.json")["$defs"]["TargetAuthorizationRule"]
    assert sorted(rule for rule, _stages in AUTHORIZATION_RULES) == sorted(enum["enum"])
    # Create never resolves the seed itself, so these two are refused only when a job is signed.
    stages = dict(AUTHORIZATION_RULES)
    assert stages["target_unresolvable"] == ("job",)
    assert stages["target_lookup_failed"] == ("job",)


def test_the_document_satisfies_the_contract_and_reads_the_enforced_constants() -> None:
    document = limits.platform_limits()
    validation.validate("campaign/platform-limits.v2.schema.json", document)
    assert document["agent_session"]["max_steps"] == MAX_STEPS
    assert document["campaign_target_budget"]["max_addresses"] == (
        caps.MAX_CAMPAIGN_TARGET_ADDRESSES
    )


@support.requires_postgres()
def test_the_endpoint_serves_the_document_to_an_operator_only() -> None:
    registry = RouterRegistry()
    limits.register(registry)
    client = TestClient(
        create_app(registry, operator_authenticator=TokenAuthenticator(support.operator_tokens()))
    )
    assert client.get(f"{API_PREFIX}/limits").status_code == 401
    response = client.get(f"{API_PREFIX}/limits", headers=support.auth())
    assert response.status_code == 200, response.text
    assert response.json() == limits.platform_limits()
