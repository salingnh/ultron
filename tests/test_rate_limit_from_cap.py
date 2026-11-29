"""`apply_rate_limit_from_cap`: derive Subfinder's `rate_limit` from the campaign cap (item 95, A1).

Unit-level, no database: the function takes the pinned manifest record, the merged input and the
campaign policy snapshot. The service/DB coverage (signed input, idempotent retry, the cap check on
an explicit value) lives in `tests/test_m05_service.py`.
"""

from __future__ import annotations

from typing import Any

import pytest

from aegis.m05_registry.caps import CampaignPolicy, apply_rate_limit_from_cap
from aegis.m05_registry.errors import M05Error
from tests import m06_support


def _policy(**rate_limits: Any) -> CampaignPolicy:
    return CampaignPolicy(
        campaign_id="01934f6a-0000-7000-8000-000000000001",
        policy_version="roe-1",
        scope_id="01934f6a-0000-7000-8000-000000000002",
        policy={"rate_limits": rate_limits} if rate_limits else {},
    )


def test_derives_the_cap_when_subfinder_omits_rate_limit() -> None:
    record = m06_support.record("manifest.subfinder.yaml")
    merged = apply_rate_limit_from_cap(
        record, {"targets": ["x.example"]}, policy=_policy(requests_per_second_per_host=3)
    )
    assert merged["rate_limit"] == 3


def test_leaves_an_explicit_rate_limit_untouched() -> None:
    # An explicit value is the caller's; the cap check (check_campaign_caps) owns it, not this step.
    record = m06_support.record("manifest.subfinder.yaml")
    merged = apply_rate_limit_from_cap(
        record,
        {"targets": ["x.example"], "rate_limit": 2},
        policy=_policy(requests_per_second_per_host=5),
    )
    assert merged["rate_limit"] == 2


def test_refuses_when_the_campaign_declares_no_cap() -> None:
    record = m06_support.record("manifest.subfinder.yaml")
    with pytest.raises(M05Error) as caught:
        apply_rate_limit_from_cap(record, {"targets": ["x.example"]}, policy=_policy())
    assert caught.value.refusal.rule == "rate_limit_unbounded"
    assert "requests_per_second_per_host" in caught.value.refusal.message


def test_a_capability_without_a_rate_limit_field_is_untouched() -> None:
    # dns.resolve (DNSx) has no rate_limit in its schema: no derivation, and no refusal even with no
    # cap - the fail-closed rule only applies to a capability that would use the flag.
    record = m06_support.record("manifest.dnsx.yaml")
    merged = apply_rate_limit_from_cap(record, {"targets": ["x.example"]}, policy=_policy())
    assert "rate_limit" not in merged
