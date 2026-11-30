"""The plan prompt carries what the published tool schema requires.

`capability-request.v2` requires `objective_id` on every capability call, and the session - not the
model - owns it: M03 refuses a call that names another objective. A live model that is not told the
value can only invent one, and every call is refused (`INPUT_INVALID`, measured on item 95: two
sessions made no progress that way before the value was added here). These tests pin the value the
model is given, and that it is the session's own.
"""

from __future__ import annotations

from aegis.m03_agent import prompt
from tests.mcp_support import OBJECTIVE_ID


def context_text(objective_id: str = OBJECTIVE_ID) -> str:
    prompted = prompt.context_message(
        objective_text="Resolve the lab zone.",
        objective_id=objective_id,
        cycle=2,
        budget={"max_steps": 30, "tokens_remaining": 1000, "cost_remaining": 0.5},
        capabilities=[{"name": "dns.resolve", "description": "Resolve names"}],
        observations=[],
        pending_job_ids=[],
        completed_objectives=[],
        idle_cycles=0,
    )
    message = prompted.message
    return "\n".join(
        str(block.get("text") or "") for block in message["content"] if block.get("type") == "text"
    )


def test_the_context_names_the_session_objective_id() -> None:
    text = context_text()

    assert OBJECTIVE_ID in text
    assert "objective_id" in text
    # It is the session's own configuration, not untrusted data: the value sits outside the wrapper.
    assert '<UNTRUSTED_TOOL_OUTPUT source="tools/list">' in text
    head, _, _ = text.partition("<UNTRUSTED_TOOL_OUTPUT")
    assert OBJECTIVE_ID in head


def test_the_system_prompt_says_where_the_objective_id_comes_from() -> None:
    text = prompt.system_message()["content"][0]["text"]

    assert "objective_id" in text
    assert "this context" in text


def test_another_sessions_objective_id_is_not_leaked() -> None:
    text = context_text(objective_id="01934f6a-0000-7000-8000-0000000000aa")

    assert "01934f6a-0000-7000-8000-0000000000aa" in text
    assert OBJECTIVE_ID not in text
