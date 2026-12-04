"""Item 169: the campaign RoE's own caps are part of the signed input bound.

A live model proposed naabu `concurrency: 4` against a 2-connection RoE; the broker refused instead
of pacing, the scanner read the refusal as a closed port, and the campaign paused. M05 now refuses
the request with the allowed maximum (the same mechanical rule as the pinned-manifest cap, item
134), and `tools/list` publishes the same bound so the model never sees a value M05 would refuse.
"""

from __future__ import annotations

from typing import Any, cast

import psycopg
import pytest

from aegis.m05_registry.caps import (
    CampaignPolicy,
    apply_campaign_cap_from_roe,
    campaign_input_maximums,
    check_campaign_caps,
)
from aegis.m05_registry.errors import M05Error
from tests import m06_support


class _Rows:
    """The two count queries `check_campaign_caps` runs, both empty."""

    def execute(self, *_args: Any, **_kwargs: Any) -> _Rows:
        return self

    def fetchone(self) -> tuple[Any, ...]:
        return (0, None)


def _policy(**rate_limits: Any) -> CampaignPolicy:
    return CampaignPolicy(
        campaign_id="01a23a49-0000-7000-8000-000000000001",
        policy_version="roe-1",
        scope_id="01a23a49-0000-7000-8000-000000000002",
        policy={
            "rate_limits": {
                "requests_per_second_per_host": 2,
                "jobs_per_minute": 100,
                **rate_limits,
            }
        },
    )


def _input(**values: Any) -> dict[str, Any]:
    return {"targets": ["ip:104.21.92.182"], "ports": [80], "rate_limit": 2, **values}


def test_concurrency_above_the_campaign_connection_cap_is_refused() -> None:
    record = m06_support.record("manifest.naabu.yaml")
    with pytest.raises(M05Error, match="allowed maximum is 2") as caught:
        check_campaign_caps(
            cast(psycopg.Connection[Any], _Rows()),
            policy=_policy(max_concurrent_connections_per_host=2),
            record=record,
            merged_input=_input(concurrency=4, packets_per_second=100),
            raw_targets=["104.21.92.182"],
        )
    assert str(caught.value.refusal.code) == "POLICY_DENIED"
    assert caught.value.refusal.field == "/input/concurrency"


def test_the_cap_is_a_maximum_not_a_clamp() -> None:
    """M05 refuses and names the bound; it never silently lowers the caller's value."""
    record = m06_support.record("manifest.naabu.yaml")
    check_campaign_caps(
        cast(psycopg.Connection[Any], _Rows()),
        policy=_policy(max_concurrent_connections_per_host=2),
        record=record,
        merged_input=_input(concurrency=2, packets_per_second=100),
        raw_targets=["104.21.92.182"],
    )


def test_packets_per_second_above_the_campaign_packet_cap_is_refused() -> None:
    record = m06_support.record("manifest.naabu.yaml")
    with pytest.raises(M05Error, match="allowed maximum is 50") as caught:
        check_campaign_caps(
            cast(psycopg.Connection[Any], _Rows()),
            policy=_policy(max_concurrent_connections_per_host=2, packets_per_second=50),
            record=record,
            merged_input=_input(concurrency=2, packets_per_second=100),
            raw_targets=["104.21.92.182"],
        )
    assert caught.value.refusal.field == "/input/packets_per_second"


def test_campaign_input_maximums_reads_only_known_rate_limits() -> None:
    maximums = campaign_input_maximums(
        {"rate_limits": {"max_concurrent_connections_per_host": 2, "packets_per_second": 50}}
    )
    assert maximums == {"concurrency": 2.0, "packets_per_second": 50.0}
    assert campaign_input_maximums({}) == {}
    # A boolean is not a number here, and a missing cap leaves the input alone.
    assert (
        campaign_input_maximums({"rate_limits": {"max_concurrent_connections_per_host": True}})
        == {}
    )


def test_an_omitted_default_is_lowered_to_the_campaign_cap() -> None:
    """The merged value is a platform default, not the caller's choice: derive it from the RoE.

    The safety test on this head showed why this matters: naabu's schema default `concurrency: 4`
    against a 1-connection RoE would otherwise refuse every scan before the target check runs.
    """
    record = m06_support.record("manifest.naabu.yaml")
    policy = _policy(max_concurrent_connections_per_host=1)
    derived = apply_campaign_cap_from_roe(
        record,
        {
            "targets": ["ip:104.21.92.182"],
            "ports": [80],
            "concurrency": 4,
            "packets_per_second": 100,
        },
        submitted={"targets": ["ip:104.21.92.182"], "ports": [80]},
        policy=policy,
    )
    assert derived["concurrency"] == 1
    # An explicit caller value is never silently lowered; the acceptance check refuses it.
    explicit = apply_campaign_cap_from_roe(
        record,
        {"targets": ["ip:104.21.92.182"], "ports": [80], "concurrency": 4},
        submitted={"targets": ["ip:104.21.92.182"], "ports": [80], "concurrency": 4},
        policy=policy,
    )
    assert explicit["concurrency"] == 4


def test_a_resolver_tool_is_not_bound_by_the_target_connection_cap() -> None:
    """dnsx's `concurrency` is query parallelism, not connections to the target host."""
    record = m06_support.record("manifest.dnsx.yaml")
    derived = apply_campaign_cap_from_roe(
        record,
        {"targets": ["lab.aegis.test"], "concurrency": 8},
        submitted={"targets": ["lab.aegis.test"]},
        policy=_policy(max_concurrent_connections_per_host=1),
    )
    assert derived["concurrency"] == 8
    assert (
        campaign_input_maximums(
            _policy(max_concurrent_connections_per_host=1).policy, "dns.resolve"
        )
        == {}
    )
