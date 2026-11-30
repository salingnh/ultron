"""What the model sees and what it is told when a call is refused (item 105).

Two acceptance rules live here, and both are about the *model boundary*, not the contract:

* the plan request carries the derived, model-facing tool schema (no `$defs`, `$ref` or `allOf`),
  while the catalogue M03 validates against stays the contract schema from `tools/list`;
* an `INPUT_INVALID` refusal reaches the model as one sentence naming the path and the expected
  type - `/input must be an object, not a JSON-encoded string` for the shape a real provider
  returned (item 105), `/input.targets must be an array, ...` for the per-field version of it.

Both drive the real graph and the real M05 boundary; only the model client is a script.
"""

from __future__ import annotations

import json
from typing import Any, cast

import pytest

from aegis.m03_agent.config import SessionConfig
from aegis.m03_agent.session import run_session
from aegis.m04_model.fake import FakeModelClient
from tests.m03_support import (
    ENUMERATE,
    decision_response,
    deps_for,
    run,
    session_request,
    tool_call_response,
)

TARGETS = {"targets": ["internal.example"]}
RATIONALE = "Enumerate the lab domain's subdomains for the campaign objective"


def arguments(**overrides: Any) -> dict[str, Any]:
    value: dict[str, Any] = {"input": dict(TARGETS), "rationale": RATIONALE}
    value.update(overrides)
    return value


@pytest.fixture()
def config() -> SessionConfig:
    return SessionConfig(model="scripted-test", max_steps=4, in_session_idle_rounds=2)


def _model(deps: Any) -> FakeModelClient:
    return cast(FakeModelClient, deps.deps.model)


def refusal_text(call: dict[str, Any]) -> tuple[Any, str]:
    """Drive one session whose first call is `call`; return the session and the refusal text."""
    deps = deps_for(
        responses=[tool_call_response(ENUMERATE, call, call_id="call-schema"), decision_response()],
        config=SessionConfig(model="scripted-test", max_steps=4, in_session_idle_rounds=2),
    )
    session = run(run_session(session_request(), deps.deps))
    assert _model(deps).calls, "the session must have planned"
    messages = [
        block["result"]
        for message in session.state.get("messages") or []
        if message.get("role") == "tool"
        for block in message["content"]
    ]
    assert messages, "the refusal must be visible to the model"
    assert messages[0]["is_error"] is True
    assert session.result is not None
    assert session.result["requested_jobs"] == []
    return deps, messages[0]["content"][0]["text"]


def test_a_stringified_input_is_refused_with_the_expected_type_and_the_path() -> None:
    """The live provider's shape (item 105): `input` sent as a JSON-encoded string."""
    deps, text = refusal_text(arguments(input=json.dumps(TARGETS)))

    assert "/input must be an object, not a JSON-encoded string" in text
    assert deps.client.calls == []  # refused before M05, so nothing was dispatched


def test_a_stringified_array_is_refused_with_its_own_path() -> None:
    """The flat variant of the same provider mistake: `targets` as a JSON-encoded string."""
    _, text = refusal_text(arguments(input={"targets": json.dumps(["internal.example"])}))

    assert "/input/targets must be an array, not a JSON-encoded string" in text


def test_a_missing_required_property_is_named() -> None:
    _, text = refusal_text({"input": dict(TARGETS)})

    assert "/rationale is required and the call did not send it" in text


def test_an_extra_property_is_named() -> None:
    _, text = refusal_text(arguments(input={**TARGETS, "sudo": True}))

    assert "/input does not accept the property 'sudo'" in text


def test_a_value_outside_a_bound_keeps_the_pointer() -> None:
    _, text = refusal_text(arguments(input={"targets": ["internal.example"], "concurrency": 9999}))

    assert "/input/concurrency" in text
    assert "9999" in text


def test_the_refusal_is_one_sentence() -> None:
    """The detail is a sentence, not a validator dump: the wrapper may add a summary line."""
    _, text = refusal_text(arguments(input=json.dumps(TARGETS)))

    assert "<UNTRUSTED_TOOL_OUTPUT" in text
    inner = text.split(">", 1)[1].split("</UNTRUSTED_TOOL_OUTPUT>", 1)[0].strip()
    assert inner, text
    assert "\n" not in inner, inner
    assert inner.endswith(("string", "it", "allows", "65535", "-")) or "." in inner


def test_the_plan_request_carries_the_model_facing_schema() -> None:
    """No `$defs`/`$ref`/`allOf` reaches a provider, but the wrapper's contract is kept."""
    deps = deps_for(
        responses=[decision_response()],
        config=SessionConfig(model="scripted-test", max_steps=4, in_session_idle_rounds=2),
    )
    run(run_session(session_request(), deps.deps))

    request = _model(deps).calls[0]
    assert request.tools, "the plan call carries the catalogue"
    for tool in request.tools:
        raw = json.dumps(tool.input_schema)
        assert '"$ref"' not in raw, tool.name
        assert '"allOf"' not in raw, tool.name
        assert '"$defs"' not in raw, tool.name
        assert '"$schema"' not in raw, tool.name
        envelope = tool.input_schema["properties"]["input"]
        assert envelope["type"] == "object"
        assert set(tool.input_schema["required"]) >= {"input", "rationale", "objective_id"}
    # the same call also proves the catalogue is still the contract schema: the session refused
    # nothing and M03 validated against what MCP published (the refusal tests above do the rest).
    assert request.tools[0].input_schema["additionalProperties"] is False
