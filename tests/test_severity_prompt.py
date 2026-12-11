"""The severity prompt states the answer contract, generated from the severity schema (item 106).

A provider that ignores `response_format: json_schema` (the owner's OpenCode Go route does) leaves
the model to guess the keys. The live answer was `{"severity", "summary", "confidence",
"citations"}` - four wrong keys - and the assessment ended `OUTPUT_INVALID` after a paid call. The
prompt now carries the keys, the enums and the "non-empty" rules read from the contract itself, so
a contract change cannot leave the prose behind. An answer that still breaks the contract is
refused exactly as before: UNRATED with the reason, never a made-up severity.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from aegis import validation
from aegis.common.ports import Budget
from aegis.m20_vuln import severity

REPOSITORY = Path(__file__).resolve().parents[1]
SEVERITY = "finding/severity-assessment.v2.schema.json"


def contract() -> dict[str, Any]:
    return dict(validation.schemas()[SEVERITY])


def test_the_shape_names_every_required_key_and_every_enum_of_the_contract() -> None:
    document = contract()
    output = document["$defs"]["ModelOutput"]
    shape = severity.answer_shape()
    for key in output["required"]:
        assert key in shape, key
    for enum_name in ("Severity",):
        for value in document["$defs"][enum_name]["enum"]:
            assert value in shape, value
    branch = document["properties"]["source_refs"]["items"]["properties"]["kind"]["enum"]
    for value in branch:
        assert value in shape, value
    # Optional fields stay distinct from required fields.
    for key in output.get("properties") or {}:
        if key not in output["required"]:
            assert f"{key} (" in shape.split("Optional keys: ", 1)[1], key


def test_the_prompt_carries_the_generated_shape() -> None:
    """The prose is not a copy: the prompt is built from `answer_shape()`, so they cannot drift."""
    prompt = severity._prompt_inputs  # the builder, called through a real context below
    assert prompt is not None
    assert severity.answer_shape() in _prompt_for_one_finding()


def test_a_changed_contract_changes_the_shape() -> None:
    """A new required key or a new enum value reaches the prompt without touching this module."""
    document = copy.deepcopy(contract())
    output = document["$defs"]["ModelOutput"]
    output["required"].append("confidence")
    output["properties"]["confidence"] = {"type": "integer", "minimum": 0, "maximum": 1}
    document["$defs"]["Severity"]["enum"].append("SEVERE")
    document["properties"]["reasons"]["minItems"] = 0

    shape = severity.answer_shape(document)

    assert "confidence (an integer)" in shape
    assert "SEVERE" in shape
    assert "a non-empty array of strings" not in shape.split("source_refs")[0]


def _prompt_for_one_finding() -> str:
    """`_prompt_inputs` over a context built here: no database, no model, no schema loader."""
    context = severity._Context(
        finding={
            "finding_id": "01934f6a-0000-7000-8000-0000000000f1",
            "asset_key": "service:10.114.53.211:443/tcp",
            "asset_kind": "service",
            "rule_id": "cve:CVE-2021-23017",
            "category": "vulnerability",
            "title": "CVE-2021-23017 on nginx 1.18.0",
            "vulnerability_ids": ["CVE-2021-23017"],
            "status": "CANDIDATE",
            "match_method": "cpe_range",
            "confidence": 0.6,
            "first_seen": "2026-11-30T00:00:00Z",
            "last_seen": "2026-11-30T00:00:00Z",
        },
        campaign_id="01934f6a-0000-7000-8000-0000000000c1",
        input_revision=1,
        dedup_key="severity:01934f6a-0000-7000-8000-0000000000f1:1",
        evidence=[],
        inputs={"cvss": {"base_score": 7.7}, "epss": {"score": 0.01}, "exposure": "unknown"},
        signals=[],
        budget=Budget(remaining_tokens=1000, remaining_cost_usd=1.0),
        policy_version="roe-1",
    )
    return severity._prompt_inputs(context)
