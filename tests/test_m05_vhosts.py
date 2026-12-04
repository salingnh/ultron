"""Item 137 (M05): a virtual host is only a name the campaign itself resolved to the service.

`resolve_vhosts` reads the same resolution map M03 puts in the context bundle, so a name the agent
was never offered is `INPUT_INVALID`; on the internet profile the signed binding then carries
`dns:<name>` and the name passes the same authorization a domain target does.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from aegis.m05_registry import egress
from aegis.m05_registry.egress import build_egress_binding
from aegis.m05_registry.errors import M05Error
from aegis.m05_registry.targets import ResolvedTargets
from aegis.m05_registry.vhosts import resolve_vhosts
from tests.db_support import connect, requires_postgres
from tests.m23_support import CAMPAIGN_ID, ingest, pipeline_database
from tests.support_ingestion import SEED_ASSET_KEY, asset, observation

pytestmark = requires_postgres

ADDRESS = "104.21.92.182"
SERVICE = f"service:{ADDRESS}:443/tcp"
NAME = "dns:vl-nginx.salingnh.com"
OTHER_NAME = "dns:vl-elsewhere.salingnh.com"
UNKNOWN = "dns:vl-guessed.salingnh.com"


def _seed(dsn: str, jobs: list[str]) -> None:
    assets = [
        asset(SEED_ASSET_KEY, "domain"),
        asset(NAME, "domain"),
        asset(OTHER_NAME, "domain"),
        asset(SERVICE, "service", discovered_from=(SEED_ASSET_KEY,)),
    ]
    observations = [
        observation(NAME, "dns.record", {"type": "A", "value": ADDRESS}),
        observation(OTHER_NAME, "dns.record", {"type": "A", "value": "203.0.113.5"}),
        observation(SERVICE, "net.port_state", "open"),
    ]
    ingest(
        dsn,
        jobs[0],
        assets=assets,
        observations=observations,
        coverage=[SERVICE],
    )


def _input(hosts: list[dict[str, str]] | None = None) -> dict[str, Any]:
    return {
        "targets": [SERVICE],
        "ports": [443],
        "hosts": hosts or [{"service": SERVICE, "name": NAME}],
    }


def test_a_campaign_resolved_name_is_accepted_for_its_service() -> None:
    with pipeline_database(jobs=1) as (dsn, jobs):
        _seed(dsn, jobs)
        with connect(dsn) as connection:
            signed = resolve_vhosts(connection, campaign_id=CAMPAIGN_ID, merged_input=_input())
    assert signed == (NAME,)


@pytest.mark.parametrize(
    ("name", "message"),
    [
        (UNKNOWN, "is not a campaign name resolving to"),
        (OTHER_NAME, "is not a campaign name resolving to"),
    ],
)
def test_a_name_the_campaign_did_not_resolve_to_this_service_is_input_invalid(
    name: str, message: str
) -> None:
    with pipeline_database(jobs=1) as (dsn, jobs):
        _seed(dsn, jobs)
        with connect(dsn) as connection:
            with pytest.raises(M05Error, match=message) as caught:
                resolve_vhosts(
                    connection,
                    campaign_id=CAMPAIGN_ID,
                    merged_input=_input([{"service": SERVICE, "name": name}]),
                )
    assert str(caught.value.refusal.code) == "INPUT_INVALID"
    assert caught.value.refusal.field == "/input/hosts/0/name"


def test_a_hosts_row_cannot_introduce_a_service_outside_the_targets() -> None:
    with pipeline_database(jobs=1) as (dsn, jobs):
        _seed(dsn, jobs)
        with connect(dsn) as connection:
            with pytest.raises(M05Error, match="is not one of input.targets") as caught:
                resolve_vhosts(
                    connection,
                    campaign_id=CAMPAIGN_ID,
                    merged_input={
                        "targets": ["service:10.0.0.9:443/tcp"],
                        "ports": [443],
                        "hosts": [{"service": SERVICE, "name": NAME}],
                    },
                )
    assert str(caught.value.refusal.code) == "INPUT_INVALID"


class _Binder:
    def addresses(self, value: str) -> tuple[str, ...]:
        return (ADDRESS,)


def _record() -> Any:
    return SimpleNamespace(
        permissions={
            "networkAccess": "egress",
            "egressMode": "broker",
            "targetBinding": "required",
            "targetPorts": "from_input",
            "egressSources": [],
        },
        provider="httpx",
    )


def _targets() -> ResolvedTargets:
    return ResolvedTargets(refs=({"canonical_key": SERVICE},), kinds=("service",), raw=(SERVICE,))


def test_the_internet_binding_signs_the_authorized_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    authorized: list[str] = []

    def _authorized(host: str, **_: Any) -> None:
        authorized.append(host)

    monkeypatch.setattr(egress, "check_address_authorization", lambda *a, **k: None)
    monkeypatch.setattr(egress, "check_domain_authorization", _authorized)
    binding = build_egress_binding(
        _record(),
        merged_input=_input(),
        targets=_targets(),
        binder=_Binder(),
        network_profile="internet",
        authorized_suffixes=("salingnh.com",),
        vhost_names=(NAME,),
    )
    assert authorized == ["vl-nginx.salingnh.com"]
    assert f"{ADDRESS}:443" in binding.entries
    assert NAME in binding.entries
    # The name is not a target address: the signed target set stays the service's address.
    assert binding.target_addresses == (ADDRESS,)


def test_the_lab_binding_does_not_sign_a_dns_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    # The lab has its own resolver and no broker; signing dns: there would mean nothing.
    monkeypatch.setattr(egress, "check_address_authorization", lambda *a, **k: None)
    binding = build_egress_binding(
        _record(),
        merged_input=_input(),
        targets=_targets(),
        binder=_Binder(),
        network_profile="lab",
        vhost_names=(NAME,),
    )
    assert NAME not in binding.entries
    assert f"{ADDRESS}:443" in binding.entries
