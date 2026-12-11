"""An internet campaign is refused at create/adopt when its seeds are not authorized (item 130).

Before this check only M05 enforced the RoE's `authorized_suffixes` at job signing, so
`POST /campaigns` accepted an internet campaign whose active targets could never be signed: it
started, stayed passive-only and ended without coverage (item 127 finding). M01 now applies the
same `aegis.common.target_authorization` rule to the seeds before a row is written, and M26
answers `error.v2` `POLICY_DENIED` (403) - the shape the create screen already renders.

No test asks the host resolver: the binder is a deterministic fake and the CNAME chain is stubbed.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from aegis import validation
from aegis.common import dns_cname
from aegis.common.target_authorization import (
    ActiveProvenance,
    TargetNotAuthorized,
    check_address_authorization,
)

from . import campaign_support as support

ERROR = "common/error.v2.schema.json"
requires_postgres = support.requires_postgres()


class FakeBinder:
    """A deterministic resolver for the creation check; wildcard probes answer or miss on demand."""

    def __init__(self, *, wildcard_zones: tuple[str, ...] = ()) -> None:
        self.wildcard_zones = wildcard_zones
        self.calls: list[str] = []

    def addresses(self, value: str) -> tuple[str, ...]:
        self.calls.append(value)
        if value.startswith("aegis-wildcard-"):
            parent = value.split(".", 1)[1]
            if parent in self.wildcard_zones:
                return ("192.0.2.99",)
            raise TargetNotAuthorized("target_unresolvable", f"{value} does not exist")
        # The creation check only probes wildcard labels; a name target is not resolved here.
        raise TargetNotAuthorized("target_unresolvable", f"{value} does not exist")


def internet_policy(**overrides: Any) -> dict[str, Any]:
    """A roe-policy.v2 document for the internet profile (authorization + rate limits)."""
    policy: dict[str, Any] = {
        "network_profile": "internet",
        "max_parallel_jobs": 2,
        "max_duration_hours": 24,
        "rate_limits": {
            "requests_per_second_per_host": 1,
            "max_concurrent_connections_per_host": 1,
            "jobs_per_minute": 2,
        },
        "budget": {"max_jobs": 20, "idle_cycles_before_pause": 3},
        "authorization": {
            "owner": "owner",
            "reference": "owner, item 130, 2026-12-02",
            "date": "2026-12-02",
            "authorized_suffixes": ["example.com"],
        },
    }
    policy.update(overrides)
    return policy


@pytest.fixture(autouse=True)
def _no_live_cname(monkeypatch: pytest.MonkeyPatch) -> None:
    # The guardrail reads the CNAME chain; a test must never ask the host resolver.
    monkeypatch.setattr(dns_cname, "cname_chain", lambda host: ())


@pytest.fixture(scope="module")
def dsn() -> Iterator[str]:
    if not os.environ.get(support.DSN_ENV):
        pytest.skip(f"set {support.DSN_ENV} to run the campaign internet-authorization tests")
    with support.database() as value:
        yield value


@pytest.fixture(scope="module")
def app(dsn: str) -> Any:
    return support.build_app(dsn)[1]


@pytest.fixture
def client(app: Any) -> TestClient:
    app.state.campaign_target_binder = FakeBinder()
    return TestClient(app)


def _error(response: Any, status_code: int, code: str) -> dict[str, Any]:
    assert response.status_code == status_code, response.text
    payload: dict[str, Any] = response.json()
    validation.validate(ERROR, payload)
    assert payload["code"] == code
    assert payload["trace_id"]
    return payload


def _counts(dsn: str) -> dict[str, int]:
    return {
        table: support.count(dsn, table)
        for table in (
            "campaign",
            "scope_snapshot",
            "campaign_target",
            "policy_snapshot",
            "audit_log",
        )
    }


def _body(
    domains: list[str] | None, policy: dict[str, Any], *, ips: list[str] | None = None
) -> Any:
    targets: dict[str, list[str]] = {}
    if domains:
        targets["domains"] = domains
    if ips:
        targets["ips"] = ips
    return support.campaign_body(targets=targets, policy=policy)


# --------------------------------------------------------------------------- create: refused


@requires_postgres
def test_a_foreign_name_is_refused_before_anything_is_written(dsn: str, client: TestClient) -> None:
    before = _counts(dsn)
    response = support.create_campaign(
        client, key="foreign-name", body=_body(["evil.test"], internet_policy())
    )
    payload = _error(response, 403, "POLICY_DENIED")
    assert payload["next_action"] == "FIX_INPUT"
    assert payload["field"] == "/targets"
    assert payload["rule"] == "target_passive_only"
    assert "evil.test" in payload["message"]
    assert "example.com" in payload["message"], "the refusal names the authorized suffixes"
    assert _counts(dsn) == before, "a refused campaign leaves no scope, seed, snapshot or audit row"


@requires_postgres
def test_a_foreign_cname_is_refused(
    dsn: str, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        dns_cname,
        "cname_chain",
        lambda host: ("edge.cloudflare.net",) if host == "cdn.example.com" else (),
    )
    response = support.create_campaign(
        client, key="foreign-cname", body=_body(["cdn.example.com"], internet_policy())
    )
    payload = _error(response, 403, "POLICY_DENIED")
    assert payload["rule"] == "target_cname_outside_authorization"
    assert "edge.cloudflare.net" in payload["message"]
    assert "outside the authorized suffixes" in payload["message"]


@requires_postgres
def test_a_wildcard_zone_is_refused(dsn: str, client: TestClient, app: Any) -> None:
    app.state.campaign_target_binder = FakeBinder(wildcard_zones=("example.com",))
    response = support.create_campaign(
        client, key="wildcard-zone", body=_body(["www.example.com"], internet_policy())
    )
    payload = _error(response, 403, "POLICY_DENIED")
    assert payload["rule"] == "wildcard_dns"
    assert "answers a random label" in payload["message"]


@requires_postgres
def test_an_uncheckable_cname_chain_is_refused(
    dsn: str, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _broken(host: str) -> tuple[str, ...]:
        raise OSError("Temporary failure in name resolution")

    monkeypatch.setattr(dns_cname, "cname_chain", _broken)
    response = support.create_campaign(
        client, key="cname-unknown", body=_body(["www.example.com"], internet_policy())
    )
    payload = _error(response, 403, "POLICY_DENIED")
    assert payload["rule"] == "target_cname_lookup_failed"
    assert "cannot be checked" in payload["message"]


@requires_postgres
def test_the_contract_already_refuses_an_internet_policy_without_authorization(
    dsn: str, client: TestClient
) -> None:
    """The HTTP body is caught earlier; M01 still refuses a direct caller (defence in depth)."""
    policy = internet_policy()
    del policy["authorization"]
    response = support.create_campaign(
        client, key="no-authorization", body=_body(["www.example.com"], policy)
    )
    payload = _error(response, 400, "INPUT_INVALID")
    assert payload["field"] == "/policy"

    import psycopg

    from aegis.m01_campaign import CampaignPolicyDenied, create_project

    with psycopg.connect(dsn) as connection, pytest.raises(CampaignPolicyDenied) as caught:
        create_project(
            connection,
            body={
                **support.campaign_body(targets={"domains": ["www.example.com"]}, policy=policy),
                "start_now": True,
            },
            actor={"kind": "operator", "id": "op-soc-1"},
            trace_id="c" * 32,
            binder=FakeBinder(),
        )
    assert caught.value.rule == "authorization_missing"
    assert caught.value.field == "/policy/authorization"


# --------------------------------------------------------------------------- create: accepted


@requires_postgres
def test_an_authorized_name_is_accepted(dsn: str, client: TestClient) -> None:
    response = support.create_campaign(
        client, key="authorized-name", body=_body(["www.example.com"], internet_policy())
    )
    assert response.status_code == 201, response.text
    assert response.json()["open_campaign"]["status"] == "CREATED"


@requires_postgres
def test_an_ip_seed_is_authorized_by_itself(dsn: str, client: TestClient) -> None:
    """Same rule as M05: an explicit `ip` seed authorizes its own /32, no name provenance needed."""
    response = support.create_campaign(
        client, key="ip-seed-1", body=_body([], internet_policy(), ips=["203.0.113.7"])
    )
    assert response.status_code == 201, response.text


@requires_postgres
def test_a_lab_campaign_is_untouched(dsn: str, client: TestClient) -> None:
    response = support.create_campaign(
        client,
        key="lab-foreign",
        body=_body(["evil.test"], support.policy(network_profile="lab")),
    )
    assert response.status_code == 201, response.text


# --------------------------------------------------------------------------- RoE adopt


@requires_postgres
def test_adopting_a_policy_that_excludes_a_seed_is_refused(dsn: str, client: TestClient) -> None:
    created = support.create_campaign(
        client, key="adopt-narrow", body=_body(["www.example.com"], internet_policy())
    )
    assert created.status_code == 201, created.text
    campaign_id = created.json()["open_campaign"]["campaign_id"]
    version = support.open_campaign_from_project(client, created)["policy_version"]

    narrow = internet_policy(
        authorization={
            "owner": "owner",
            "reference": "owner, item 130, 2026-12-02",
            "date": "2026-12-02",
            "authorized_suffixes": ["other.test"],
        }
    )
    response = client.post(
        f"{support.API}/campaigns/{campaign_id}/policy",
        json={"policy": narrow, "reason": "narrow the scope"},
        headers={**support.auth(), "Idempotency-Key": "adopt-narrow"},
    )
    payload = _error(response, 403, "POLICY_DENIED")
    assert payload["field"] == "/policy"
    assert payload["rule"] == "target_passive_only"
    assert "www.example.com" in payload["message"]
    assert "other.test" in payload["message"]

    campaign = client.get(f"{support.API}/campaigns/{campaign_id}", headers=support.auth())
    assert campaign.json()["policy_version"] == version, "a refused adopt keeps the old snapshot"
    snapshots = support.fetch_all(
        dsn,
        "SELECT policy_version FROM aegis.policy_snapshot WHERE campaign_id = %s",
        (campaign_id,),
    )
    assert [row["policy_version"] for row in snapshots] == [version]


@requires_postgres
def test_adopting_the_internet_profile_checks_the_existing_seeds(
    dsn: str, client: TestClient
) -> None:
    created = support.create_campaign(
        client, key="adopt-profile", body=_body(["www.example.com"], support.policy())
    )
    assert created.status_code == 201, created.text
    campaign_id = created.json()["open_campaign"]["campaign_id"]

    response = client.post(
        f"{support.API}/campaigns/{campaign_id}/policy",
        json={"policy": internet_policy(), "reason": "move the campaign to the internet"},
        headers={**support.auth(), "Idempotency-Key": "adopt-profile"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["policy_version"] != created.json()["policy_version"]


@requires_postgres
def test_adopting_the_internet_profile_with_an_unauthorized_seed_is_refused(
    dsn: str, client: TestClient
) -> None:
    created = support.create_campaign(
        client, key="adopt-profile-forbidden", body=_body(["internal.example"], support.policy())
    )
    assert created.status_code == 201, created.text
    campaign_id = created.json()["open_campaign"]["campaign_id"]
    version = support.open_campaign_from_project(client, created)["policy_version"]

    response = client.post(
        f"{support.API}/campaigns/{campaign_id}/policy",
        json={"policy": internet_policy(), "reason": "move the campaign to the internet"},
        headers={**support.auth(), "Idempotency-Key": "adopt-profile-forbidden"},
    )
    payload = _error(response, 403, "POLICY_DENIED")
    assert "internal.example" in payload["message"]
    campaign = client.get(f"{support.API}/campaigns/{campaign_id}", headers=support.auth())
    assert campaign.json()["policy_version"] == version


# --------------------------------------------------------------------------- the rule itself


def test_an_address_without_a_seed_or_authorized_provenance_is_refused() -> None:
    """The `ip` guardrail at the rule level: no seed network and no clean name means passive-only.

    M01 cannot produce this case from a campaign-create body (an `ip` seed is always inside its
    own seed network, exactly as M05 reads it), so the shared function is pinned directly: an
    address learned later without authorized provenance is refused with the M05 rule.
    """
    with pytest.raises(TargetNotAuthorized) as caught:
        check_address_authorization(
            raw="ip:203.0.113.10",
            address="203.0.113.10",
            authorized_suffixes=("example.com",),
            binder=FakeBinder(),
            provenance=ActiveProvenance(),
            wildcard_zones={},
        )
    assert caught.value.rule == "target_passive_only"
    assert "no authorized DNS resolution provenance" in caught.value.message


def test_a_seed_network_authorizes_the_address_without_any_lookup() -> None:
    """The other half of the same rule: an address inside the campaign's seed CIDR is authorized."""
    check_address_authorization(
        raw="ip:203.0.113.10",
        address="203.0.113.10",
        authorized_suffixes=("example.com",),
        binder=FakeBinder(),
        provenance=ActiveProvenance(seed_networks=(ipaddress.ip_network("203.0.113.0/24"),)),
        wildcard_zones={},
    )
