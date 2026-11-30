"""Item 117: the surface map, its prompt block, and the one "needs work" definition.

The observation window is a recency digest; the map and the complete service inventory are the
completeness carriers. These tests pin the map's construction from rows only, the two discovery
facts it must keep apart ("scanned, nothing open" vs "never scanned"), and the honesty rule for a
prompt block that cannot show every host asset needing work.
"""

from __future__ import annotations

from aegis.m03_agent import prompt
from aegis.m03_agent.surface import (
    asset_needs_work,
    build_surface,
    discovery_state,
    service_host,
    service_needs_work,
    services_missing_fingerprint,
    services_missing_probe,
    surface_entries,
)


def _host(
    key: str,
    *,
    kind: str = "ip",
    observations: int = 0,
    discovery: str = "none",
    discovery_job_id: str | None = None,
    discovery_reason: str | None = None,
) -> dict[str, object]:
    row: dict[str, object] = {
        "key": key,
        "kind": kind,
        "observations": observations,
        "last_revision": observations,
        "discovery": discovery,
    }
    if discovery_job_id is not None:
        row["discovery_job_id"] = discovery_job_id
    if discovery_reason is not None:
        row["discovery_reason"] = discovery_reason
    return row


def _service(
    key: str, *, protocol: str = "http", fingerprint: str = "done", probe: str = "done"
) -> dict[str, object]:
    return {"key": key, "protocol": protocol, "fingerprint": fingerprint, "probe": probe}


def test_a_service_key_maps_to_the_host_asset_that_exposes_it() -> None:
    assert service_host("service:10.114.53.10:80/tcp") == "ip:10.114.53.10"
    assert service_host("service:[::1]:443/udp") == "ip:[::1]"
    assert service_host("app:https://10.0.0.1:443") is None
    assert service_host("ip:10.0.0.1") is None
    assert service_host("service:10.0.0.1/tcp") is None


def test_the_map_counts_every_service_and_keeps_discovery_facts_per_host() -> None:
    surface = build_surface(
        [
            _host("ip:10.0.0.1", observations=3, discovery="done", discovery_job_id="job-1"),
            _host("ip:10.0.0.2", observations=1, discovery="failed", discovery_reason="TIMEOUT"),
            _host("ip:10.0.0.3"),
        ],
        [
            _service("service:10.0.0.1:80/tcp", fingerprint="done", probe="done"),
            _service("service:10.0.0.1:443/tcp", fingerprint="none", probe="none"),
            _service("service:10.0.0.2:22/tcp", protocol="ssh", fingerprint="failed", probe="none"),
        ],
    )

    by_key = {row["key"]: row for row in surface}
    assert by_key["ip:10.0.0.1"]["services"] == 2
    assert by_key["ip:10.0.0.1"]["protocols"] == ["http"]
    assert by_key["ip:10.0.0.1"]["fingerprint"] == {
        "done": 1,
        "pending": 0,
        "none": 1,
        "failed": 0,
    }
    assert by_key["ip:10.0.0.1"]["probe"] == {"done": 1, "pending": 0, "none": 1, "failed": 0}
    assert by_key["ip:10.0.0.1"]["discovery"] == "done"
    assert by_key["ip:10.0.0.1"]["discovery_job_id"] == "job-1"
    # "scanned, nothing open" and "never scanned" are different facts, not an absence of services.
    assert by_key["ip:10.0.0.3"]["services"] == 0
    assert by_key["ip:10.0.0.3"]["discovery"] == "none"
    assert by_key["ip:10.0.0.2"]["discovery"] == "failed"
    assert by_key["ip:10.0.0.2"]["discovery_reason"] == "TIMEOUT"
    # A non-HTTP service has no probe to make; it is not a probe gap.
    assert by_key["ip:10.0.0.2"]["probe"] == {"done": 0, "pending": 0, "none": 0, "failed": 0}
    assert by_key["ip:10.0.0.2"]["fingerprint"]["failed"] == 1


def test_needs_work_covers_discovery_and_both_service_states() -> None:
    assert asset_needs_work(_host("ip:10.0.0.1", discovery="none")) is True
    assert asset_needs_work(_host("ip:10.0.0.1", discovery="failed")) is True
    assert asset_needs_work(_host("ip:10.0.0.1", discovery="done")) is False
    done = _host("ip:10.0.0.1", discovery="done")
    done["fingerprint"] = {"done": 1, "pending": 0, "none": 0, "failed": 0}
    done["probe"] = {"done": 1, "pending": 0, "none": 0, "failed": 0}
    assert asset_needs_work(done) is False
    for field in ("fingerprint", "probe"):
        for state in ("none", "pending", "failed"):
            row: dict[str, object] = dict(done)
            counts: dict[str, int] = {"done": 0, "pending": 0, "none": 0, "failed": 0}
            counts[state] = 1
            row[field] = counts
            assert asset_needs_work(row) is True


def test_the_policy_and_the_map_share_the_service_definition() -> None:
    services = [
        _service("service:10.0.0.1:80/tcp", fingerprint="done", probe="done"),
        _service("service:10.0.0.1:81/tcp", fingerprint="none", probe="none"),
        _service("service:10.0.0.1:22/tcp", protocol="ssh", fingerprint="done", probe="none"),
        _service("service:10.0.0.1:443/tcp", fingerprint="failed", probe="failed"),
    ]
    assert service_needs_work(services[0]) is False
    assert service_needs_work(services[1]) is True
    assert service_needs_work(services[2]) is False  # ssh has no probe
    assert [item["key"] for item in services_missing_fingerprint(services)] == [
        "service:10.0.0.1:81/tcp"
    ]
    assert [item["key"] for item in services_missing_probe(services)] == ["service:10.0.0.1:81/tcp"]


def test_discovery_state_reads_the_newest_job_that_named_the_host() -> None:
    jobs = [
        {
            "job_id": "job-2",
            "capability": "network.discover_services",
            "status": "FAILED",
            "targets": ["ip:10.0.0.1"],
            "error_code": "EGRESS_DENIED",
        },
        {
            "job_id": "job-1",
            "capability": "network.discover_services",
            "status": "SUCCEEDED",
            "targets": ["ip:10.0.0.1"],
        },
    ]
    assert discovery_state("ip:10.0.0.1", jobs) == ("failed", "job-2", "EGRESS_DENIED")
    assert discovery_state("ip:10.0.0.2", jobs) == ("none", None, None)
    assert discovery_state(
        "ip:10.0.0.1",
        [
            {
                "job_id": "job-1",
                "capability": "network.discover_services",
                "status": "SUCCEEDED",
                "targets": ["ip:10.0.0.1"],
            }
        ],
    ) == ("done", "job-1", None)


def _prompted(
    surface: list[dict[str, object]], services: list[dict[str, object]]
) -> prompt.ContextPrompt:
    return prompt.context_message(
        objective_text="Discover ports and services on the campaign's addresses",
        objective_id="01934f6a-0000-7000-8000-0000000000e1",
        cycle=1,
        budget={"max_steps": 30, "tokens_remaining": 100000, "cost_remaining": 1.0},
        capabilities=[],
        observations=[],
        pending_job_ids=[],
        completed_objectives=[],
        idle_cycles=0,
        services=services,
        surface=surface,
    )


def test_a_surface_line_dropped_by_the_block_cap_is_counted_when_no_service_line_shows_it() -> None:
    surface = [_host(f"ip:10.6.0.{index + 1}") for index in range(61)]

    prompted = _prompted(surface, [])

    assert prompted.hidden_assets == 1  # 61 needing work, 60 lines, no service line names the gap
    text = prompted.message["content"][0]["text"]
    assert "Surface map" in text
    assert "1 more host asset(s) needing work" in text


def test_a_dropped_surface_line_is_not_a_cut_when_the_inventory_names_its_gap() -> None:
    # 60 hosts with no services (their lines must be shown) and one host whose only gap is a
    # service that the inventory renders; the dropped line hides nothing the prompt does not say.
    services = [_service("service:10.6.1.1:80/tcp", fingerprint="none", probe="none")]
    surface = build_surface(
        [_host(f"ip:10.6.0.{index + 1}") for index in range(60)]
        + [_host("ip:10.6.1.1", discovery="done")],
        services,
    )

    prompted = _prompted(surface, services)

    assert len(surface_entries(surface)) == 61
    assert prompted.hidden_assets == 0
    assert "service:10.6.1.1:80/tcp" in prompted.message["content"][0]["text"]


def test_the_character_budget_cannot_cut_the_map_silently() -> None:
    # Ten 2042-char canonical keys (the contract's maximum) overflow the prompt's character budget;
    # the lines the budget drops are counted, not silently lost.
    surface = [_host("ip:" + f"{index}" * 2040) for index in range(10)]

    prompted = _prompted(surface, [])

    assert prompted.hidden_assets >= 1
    assert len(prompted.message["content"][0]["text"]) <= prompt.MAX_CONTEXT_CHARS
