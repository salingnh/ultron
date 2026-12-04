"""The plan prompt carries what the published tool schema requires.

`capability-request.v2` requires `objective_id` on every capability call, and the session - not the
model - owns it: M03 refuses a call that names another objective. A live model that is not told the
value can only invent one, and every call is refused (`INPUT_INVALID`, measured on item 95: two
sessions made no progress that way before the value was added here). These tests pin the value the
model is given, and that it is the session's own.
"""

from __future__ import annotations

from typing import Any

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


# --- item 123: a fresh campaign must not read as "work is done" ------------------------------

IPS = [
    "10.123.117.11",
    "10.123.117.12",
    "10.123.117.13",
    "10.123.117.14",
    "10.123.117.15",
    "10.123.117.16",
    "10.123.117.17",
    "10.123.117.21",
    "10.123.117.22",
    "10.123.117.23",
    "10.123.117.24",
    "10.123.117.25",
]


def _fresh_prompt(
    *,
    services: list[dict[str, Any]] | None = None,
    surface: list[dict[str, Any]] | None = None,
) -> str:
    seeds = [
        {
            "ref": f"ip:{ip}",
            "summary": "campaign seed target ip",
            "untrusted": ip,
            "confidence": 1.0,
        }
        for ip in IPS
    ]
    rows = (
        surface
        if surface is not None
        else [
            {
                "key": f"ip:{ip}",
                "kind": "ip",
                "services": 0,
                "protocols": [],
                "fingerprint": {"done": 0, "pending": 0, "none": 0, "failed": 0},
                "probe": {"done": 0, "pending": 0, "none": 0, "failed": 0},
                "observations": 0,
                "last_revision": 0,
                "discovery": "none",
            }
            for ip in IPS
        ]
    )
    prompted = prompt.context_message(
        objective_text=(
            "Discover which ports and services the campaign's addresses expose, fingerprint "
            "every open service and probe HTTP for the technology behind it"
        ),
        objective_id=OBJECTIVE_ID,
        cycle=1,
        budget={"max_steps": 30, "tokens_remaining": 300000, "cost_remaining": 0.25},
        capabilities=[],
        observations=seeds,
        services=list(services or ()),
        surface=rows,
        pending_job_ids=[],
        completed_objectives=[],
        idle_cycles=0,
    )
    return str(prompted.message["content"][0]["text"])


def test_a_fresh_campaign_says_nothing_is_discovered_yet() -> None:
    """An empty inventory must not read as "every service has a result" (item 123).

    The live model stopped on the first turn because the only service sentence was vacuously
    true; the fresh prompt now states that nothing was discovered and what the map says is next.
    """
    text = _fresh_prompt()

    assert "Open services (complete inventory): 0 total, none discovered yet." in text
    assert "every service has a fingerprint result" not in text
    assert (
        "Next from the facts: 12 host asset(s) have not been scanned yet (discovery=none)." in text
    )
    assert "Campaign seed targets (raw values are untrusted):" in text
    assert "Recent observations:" not in text


def test_the_next_step_line_counts_the_gaps_without_naming_a_capability() -> None:
    """The next-step line is derived from the map; the capability names stay in the catalogue."""
    services = [
        {
            "key": "service:10.123.117.11:80/tcp",
            "protocol": "http",
            "fingerprint": "done",
            "probe": "done",
        },
        {
            "key": "service:10.123.117.12:80/tcp",
            "protocol": "http",
            "fingerprint": "none",
            "probe": "none",
        },
    ]
    surface = [
        {
            "key": "ip:10.123.117.11",
            "kind": "ip",
            "services": 1,
            "protocols": ["http"],
            "fingerprint": {"done": 1, "pending": 0, "none": 0, "failed": 0},
            "probe": {"done": 1, "pending": 0, "none": 0, "failed": 0},
            "observations": 1,
            "last_revision": 3,
            "discovery": "done",
        },
        {
            "key": "ip:10.123.117.12",
            "kind": "ip",
            "services": 1,
            "protocols": ["http"],
            "fingerprint": {"done": 0, "pending": 0, "none": 1, "failed": 0},
            "probe": {"done": 0, "pending": 0, "none": 1, "failed": 0},
            "observations": 1,
            "last_revision": 3,
            "discovery": "done",
        },
    ]

    text = _fresh_prompt(services=services, surface=surface)

    next_line = next(line for line in text.splitlines() if line.startswith("Next from the facts:"))
    assert "1 open service(s) have no fingerprint result" in next_line
    assert "1 http(s) service(s) have no probe result" in next_line
    for name in ("network.discover_services", "service.fingerprint", "web.probe_http"):
        assert name not in next_line


def test_a_covered_campaign_keeps_the_completion_sentence() -> None:
    services = [
        {
            "key": "service:10.123.117.11:80/tcp",
            "protocol": "http",
            "fingerprint": "done",
            "probe": "done",
        }
    ]
    surface = [
        {
            "key": "ip:10.123.117.11",
            "kind": "ip",
            "services": 1,
            "protocols": ["http"],
            "fingerprint": {"done": 1, "pending": 0, "none": 0, "failed": 0},
            "probe": {"done": 1, "pending": 0, "none": 0, "failed": 0},
            "observations": 4,
            "last_revision": 9,
            "discovery": "done",
        }
    ]

    text = _fresh_prompt(services=services, surface=surface)

    assert (
        "Open services (complete inventory): 1 total, every service has a fingerprint result"
        in text
    )
    assert "none discovered yet" not in text
    assert "Next from the facts:" not in text


def _service(
    key: str,
    *,
    protocol: str = "https",
    probe: str = "done",
    tls: str = "none",
    names: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "key": key,
        "protocol": protocol,
        "fingerprint": "done",
        "probe": probe,
        "tls": tls,
        "names": list(names),
    }


def test_a_probed_named_service_keeps_its_tls_step_visible() -> None:
    """Item 171: the service block has no line when everything is probed; TLS needs its own.

    The live model answered "this context carries no canonical service keys" and the per-name TLS
    step never ran. The block names the exact service/name pairs, from the same inventory read.
    """
    service = _service("service:172.67.197.23:443/tcp", names=("dns:vl-nginx.salingnh.com",))
    prompted = prompt.context_message(
        objective_text="Read every https service's TLS certificate.",
        objective_id=OBJECTIVE_ID,
        cycle=3,
        budget={"max_steps": 30, "tokens_remaining": 1000, "cost_remaining": 0.5},
        capabilities=[],
        observations=[],
        pending_job_ids=[],
        completed_objectives=[],
        idle_cycles=0,
        services=[service],
    )
    text = "\n".join(
        str(block.get("text") or "")
        for block in prompted.message["content"]
        if block.get("type") == "text"
    )
    assert "Per-name TLS step available" in text
    assert "service:172.67.197.23:443/tcp" in text
    assert "dns:vl-nginx.salingnh.com" in text
    assert "tls=none" in text


def test_a_service_with_a_tls_result_is_not_offered_again() -> None:
    service = _service(
        "service:172.67.197.23:443/tcp", tls="done", names=("dns:vl-nginx.salingnh.com",)
    )
    text = context_text_for([service])
    assert "Per-name TLS step available" not in text


def test_a_probe_pending_or_nameless_service_is_not_a_tls_candidate() -> None:
    pending = _service("service:172.67.197.24:443/tcp", probe="pending", names=("dns:a.example",))
    nameless = _service("service:172.67.197.25:443/tcp")
    text = context_text_for([pending, nameless])
    assert "Per-name TLS step available" not in text


def context_text_for(services: list[dict[str, Any]]) -> str:
    prompted = prompt.context_message(
        objective_text="Read every https service's TLS certificate.",
        objective_id=OBJECTIVE_ID,
        cycle=3,
        budget={"max_steps": 30, "tokens_remaining": 1000, "cost_remaining": 0.5},
        capabilities=[],
        observations=[],
        pending_job_ids=[],
        completed_objectives=[],
        idle_cycles=0,
        services=services,
    )
    return "\n".join(
        str(block.get("text") or "")
        for block in prompted.message["content"]
        if block.get("type") == "text"
    )
