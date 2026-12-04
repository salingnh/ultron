"""Item 134: a model-facing tool schema must not allow what the pinned manifest refuses.

The demo defect: a live model proposed `network.discover_services concurrency 8` (the contract
schema's maximum is 64), M05 refused it against naabu's `budget.maxConcurrency: 4`, and the model
answered `wait` - the campaign paused instead of scanning. The published `tools/list` schema is what
a model reads (M03 derives its copy from it), so the bound M05 enforces has to be visible there.

The bound comes from the same `ManifestRecord` M05 signs against (`budget.maxConcurrency` for
`concurrency`), and from the campaign's `rate_limits.requests_per_second_per_host` for `rate_limit`
(the RoE-derived cap M05 checks). It is always `min(contract, cap)`: it can tighten, never loosen.
M05's acceptance check stays, and its refusal names the allowed maximum.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator

from aegis import validation
from aegis.m03_agent.model_schema import model_parameters
from aegis.m05_registry.registry import InMemoryManifestRegistry
from tests.mcp_support import (
    CAMPAIGN_ID,
    DISCOVER,
    ENUMERATE,
    RESOLVE,
    make_service,
    manifest_bytes,
    meta,
)

#: capability -> (provider fixture manifest, contract maximum, pinned maxConcurrency).
#: The pinned caps are the manifests' `budget.maxConcurrency` (subfinder 4, dnsx 8, naabu 4,
#: httpx 8, tlsx 16); the contract allows 64 on each, so the manifest is what tightens.
BOUNDED = {
    ENUMERATE: ("manifest.subfinder.yaml", 64, 4),
    RESOLVE: ("manifest.dnsx.yaml", 64, 8),
    DISCOVER: ("manifest.naabu.yaml", 64, 4),
    "web.probe_http": ("manifest.httpx.yaml", 64, 8),
    "tls.fingerprint": ("manifest.tlsx.yaml", 64, 16),
}


def _tools(service: Any) -> dict[str, Any]:
    listed = service.list_tools(request_meta=meta(), mcp_session_id="bounds-1")
    tools: dict[str, Any] = {tool.name: tool for tool in listed.tools}
    return tools


def _input_properties(tool: Any) -> dict[str, Any]:
    properties: dict[str, Any] = tool.input_schema["properties"]["input"]["properties"]
    return properties


def _registry_with(*raw_manifests: bytes) -> InMemoryManifestRegistry:
    registry = InMemoryManifestRegistry()
    for raw in raw_manifests:
        registry.register(raw, registered_by={"kind": "test", "id": "bounds"})
    return registry


def _with_budget(raw: bytes, **budget: Any) -> bytes:
    """The same manifest document with its `budget` keys overridden (a mutation, not a pin bump)."""
    document = yaml.safe_load(raw)
    document["spec"]["budget"].update(budget)
    return yaml.safe_dump(document, sort_keys=False).encode()


def test_every_capped_input_publishes_the_pinned_manifest_maximum() -> None:
    tools = _tools(make_service())
    for capability, (fixture, contract_maximum, pinned_maximum) in BOUNDED.items():
        tool = tools[capability]
        concurrency = _input_properties(tool)["concurrency"]
        assert concurrency["maximum"] == min(contract_maximum, pinned_maximum), capability
        manifest = next(
            raw
            for raw in manifest_bytes()
            if yaml.safe_load(raw)["metadata"]["name"]
            == {
                ENUMERATE: "subfinder",
                RESOLVE: "dnsx",
                DISCOVER: "naabu",
                "web.probe_http": "httpx",
                "tls.fingerprint": "tlsx",
            }[capability]
        )
        pinned = yaml.safe_load(manifest)["spec"]["budget"]["maxConcurrency"]
        assert concurrency["maximum"] == pinned, (capability, fixture)


def test_the_contract_document_is_never_mutated_or_loosened() -> None:
    """The published copy is a copy: the contract schema keeps its own (looser) maximum."""
    service = make_service()
    tools = _tools(service)
    assert _input_properties(tools[DISCOVER])["concurrency"]["maximum"] == 4
    contract = validation.document("capabilities/network/discover-services.v2.schema.json")
    assert contract["properties"]["concurrency"]["maximum"] == 64
    # The same cached request schema is still the contract's: a second list does not accumulate
    # a tighter maximum.
    assert _input_properties(_tools(service)[DISCOVER])["concurrency"]["maximum"] == 4


def test_the_model_facing_copy_carries_the_published_bound() -> None:
    """M03 derives its tool schema from `tools/list`; the manifest bound must survive that."""
    tool = _tools(make_service())[DISCOVER]
    derived = model_parameters(tool.input_schema)
    concurrency = derived["properties"]["input"]["properties"]["concurrency"]
    assert concurrency["maximum"] == 4

    validator = Draft202012Validator(derived, format_checker=validation.format_checker())
    arguments = {
        "input": {"targets": ["service:10.114.53.211:80/tcp"], "concurrency": 8},
        "rationale": "probe the service surface",
        "objective_id": "01934f6a-0000-7000-8000-000000000005",
    }
    assert list(validator.iter_errors(arguments)), "the derived copy must refuse concurrency 8"


def test_a_changed_manifest_cap_changes_the_published_bound() -> None:
    """The derived bound follows the pin (mutation), not a constant in the code."""
    naabu = next(
        raw for raw in manifest_bytes() if yaml.safe_load(raw)["metadata"]["name"] == "naabu"
    )
    tighter = _tools(
        make_service(manifest_registry=_registry_with(_with_budget(naabu, maxConcurrency=2)))
    )
    assert _input_properties(tighter[DISCOVER])["concurrency"]["maximum"] == 2

    # The manifest schema caps maxConcurrency at 50, still below the contract's 64: the published
    # bound follows it, and it can never exceed the contract (tested directly below).
    other = _tools(
        make_service(manifest_registry=_registry_with(_with_budget(naabu, maxConcurrency=50)))
    )
    assert _input_properties(other[DISCOVER])["concurrency"]["maximum"] == 50


def test_the_clamp_never_loosens_the_contract() -> None:
    """`min(contract, cap)`: a cap above the contract's own maximum cannot widen it."""
    from aegis.m05_registry.caps import tighten_input_maximums
    from aegis.m05_registry.mcp import schemas

    request = schemas.capability_request_schema(
        "capabilities/network/discover-services.v2.schema.json"
    ).schema
    bounded = tighten_input_maximums(request, {"concurrency": 1000})
    properties = bounded["properties"]["input"]["properties"]
    assert properties["concurrency"]["maximum"] == 64


def test_the_campaign_rate_cap_bounds_the_published_rate_limit() -> None:
    from aegis.m05_registry.mcp.campaign import InMemoryCampaignPolicies

    service = make_service()
    service.policies = InMemoryCampaignPolicies({}, {CAMPAIGN_ID: 3})
    assert _input_properties(_tools(service)[ENUMERATE])["rate_limit"]["maximum"] == 3

    service.policies = InMemoryCampaignPolicies({}, {CAMPAIGN_ID: 5000})
    assert _input_properties(_tools(service)[ENUMERATE])["rate_limit"]["maximum"] == 1000, (
        "min(contract, campaign cap) never exceeds the contract"
    )


def test_no_capped_input_is_published_above_its_pin() -> None:
    """A whole-catalogue sweep: nothing a model reads allows more than its pin."""
    tools = _tools(make_service())
    for capability, tool in tools.items():
        if capability.startswith("graph."):
            continue
        properties = _input_properties(tool)
        if "concurrency" not in properties or capability not in BOUNDED:
            continue
        assert properties["concurrency"]["maximum"] == BOUNDED[capability][2]


@pytest.mark.parametrize("capability", sorted(BOUNDED))
def test_the_published_schema_is_still_a_valid_json_schema(capability: str) -> None:
    tool = _tools(make_service())[capability]
    Draft202012Validator.check_schema(dict(tool.input_schema))
    # A tightened maximum is still readable JSON and keeps the contract's other constraints.
    assert json.dumps(tool.input_schema)
    assert _input_properties(tool)["concurrency"]["minimum"] == 1


def test_the_campaign_connection_cap_bounds_the_published_concurrency() -> None:
    """Item 169: the RoE's per-host connection cap is part of the published bound.

    naabu `concurrency: 4` against a 2-connection RoE made the broker deny instead of pace; a model
    that reads the schema must see 2, and M05 refuses 4 with the allowed maximum.
    """
    from aegis.m05_registry.mcp.campaign import InMemoryCampaignPolicies

    service = make_service()
    service.policies = InMemoryCampaignPolicies({}, {}, connection_caps={CAMPAIGN_ID: 2})
    assert _input_properties(_tools(service)[DISCOVER])["concurrency"]["maximum"] == 2
    # min(contract, manifest, campaign): a looser campaign cap never exceeds the manifest's 4.
    service.policies = InMemoryCampaignPolicies({}, {}, connection_caps={CAMPAIGN_ID: 100})
    assert _input_properties(_tools(service)[DISCOVER])["concurrency"]["maximum"] == 4
    # A resolver tool's concurrency is query parallelism, not target connections: unchanged.
    service.policies = InMemoryCampaignPolicies({}, {}, connection_caps={CAMPAIGN_ID: 2})
    assert _input_properties(_tools(service)[RESOLVE])["concurrency"]["maximum"] == 8


def test_the_campaign_packet_cap_bounds_the_published_packet_rate() -> None:
    from aegis.m05_registry.mcp.campaign import InMemoryCampaignPolicies

    service = make_service()
    service.policies = InMemoryCampaignPolicies({}, {}, packet_caps={CAMPAIGN_ID: 100})
    assert _input_properties(_tools(service)[DISCOVER])["packets_per_second"]["maximum"] == 100
    service.policies = InMemoryCampaignPolicies({}, {}, packet_caps={CAMPAIGN_ID: 100000})
    assert _input_properties(_tools(service)[DISCOVER])["packets_per_second"]["maximum"] == 10000
