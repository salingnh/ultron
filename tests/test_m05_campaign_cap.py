"""Item 169: M05 signs the campaign's connection cap, or refuses the request.

The autonomous campaign asked naabu for `concurrency: 4` against a RoE of 2 connections per host;
the broker refused instead of pacing and the scan lost its IPv4 probes. M05 now refuses the request
with the allowed maximum (a policy decision), and an accepted request is signed with the value it
was checked against.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import pytest

from aegis.contracts_gen.capability.job_submit_v2_schema import JobSubmit
from aegis.m05_registry.errors import M05Error
from aegis.m05_registry.registry import PostgresManifestRegistry
from aegis.m05_registry.service import PostgresJobService
from aegis.m05_registry.signing import KeyRing
from tests.db_support import (
    OPERATOR,
    SeededCampaign,
    connect,
    migrated_database,
    policy_document,
    requires_postgres,
    seed_campaign,
)
from tests.support import REPO_ROOT

pytestmark = requires_postgres


class FakeBinder:
    def addresses(self, value: str) -> tuple[str, ...]:
        return ("198.51.100.10",)


@contextmanager
def service(dsn: str) -> Iterator[PostgresJobService]:
    registry = PostgresManifestRegistry(lambda: connect(dsn))
    registry.register(
        (REPO_ROOT / "contracts/fixtures/valid/manifest.naabu.yaml").read_bytes(),
        registered_by={"kind": "module", "id": "M05"},
    )
    yield PostgresJobService(
        lambda: connect(dsn), registry=registry, key_ring=KeyRing.dev(), binder=FakeBinder()
    )


def body(campaign: SeededCampaign, concurrency: int) -> JobSubmit:
    return JobSubmit.model_validate(
        {
            "campaign_id": campaign.campaign_id,
            "capability": "network.discover_services",
            "input": {
                "targets": [f"ip:{campaign.seed_ip}"],
                "ports": [80, 443],
                "concurrency": concurrency,
                "packets_per_second": 100,
            },
            "rationale": "item 169 cap test",
        }
    )


def test_a_concurrency_above_the_campaign_connection_cap_is_a_policy_decision() -> None:
    with migrated_database() as dsn:
        campaign = seed_campaign(
            dsn,
            policy=policy_document(
                rate_limits={
                    "requests_per_second_per_host": 2,
                    "max_concurrent_connections_per_host": 2,
                    "jobs_per_minute": 100,
                }
            ),
        )
        with service(dsn) as jobs:
            with pytest.raises(M05Error, match="allowed maximum is 2") as caught:
                jobs.submit(
                    body(campaign, 4), requested_by=OPERATOR, idempotency_key="item169-refused"
                )
    assert str(caught.value.refusal.code) == "POLICY_DENIED"
    assert caught.value.refusal.rule == "concurrency_cap"


def test_an_accepted_request_is_signed_with_the_cap_it_was_checked_against() -> None:
    with migrated_database() as dsn:
        campaign = seed_campaign(
            dsn,
            policy=policy_document(
                rate_limits={
                    "requests_per_second_per_host": 2,
                    "max_concurrent_connections_per_host": 2,
                    "jobs_per_minute": 100,
                }
            ),
        )
        with service(dsn) as jobs:
            accepted = jobs.submit(
                body(campaign, 2), requested_by=OPERATOR, idempotency_key="item169-accepted"
            )
        assert accepted.job["status"] == "QUEUED"
        with connect(dsn) as conn:
            task = conn.execute(
                "SELECT approved_task FROM scan_job WHERE job_id = %s", (accepted.job["job_id"],)
            ).fetchone()
        assert task is not None and task[0]["input"]["concurrency"] == 2
