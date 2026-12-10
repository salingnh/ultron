"""M26 evidence history against a migrated, isolated PostgreSQL database."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from psycopg.types.json import Jsonb
from pydantic import ValidationError

from aegis.common.repo import repository_root
from aegis.m26_api.app import API_PREFIX, create_app
from aegis.m26_api.assets import EvidenceHistoryPage, register
from aegis.m26_api.operator import EvidenceHistoryGrants, TokenAuthenticator
from aegis.m26_api.registry import RouterRegistry
from tests import campaign_support as support
from tests import db_support, m02_support


def record_id(suffix: int) -> str:
    return f"01900000-0000-7000-8000-{suffix:012d}"


ASSET = record_id(100)
PRIVATE_ASSET = record_id(101)
VISIBLE_EVIDENCE = record_id(111)
UNGRANTED_EVIDENCE = record_id(112)
RESTRICTED_EVIDENCE = record_id(113)
WRONG_CAMPAIGN_EVIDENCE = record_id(114)
MISSING_EVIDENCE = record_id(115)
WRONG_JOB_EVIDENCE = record_id(116)
RECENT_A, RECENT_B, STALE = (record_id(n) for n in (121, 122, 123))
RECENT_TIME = datetime(2026, 11, 4, 1, 2, 3, 456789, UTC)
STALE_TIME = datetime(2019, 4, 3, 2, 1, 0, 123456, UTC)
SECRET = "fixture-sensitive-value"
ROUTE = f"{API_PREFIX}/assets/{ASSET}/evidence-history"


def client(dsn: str | None = None, grants: EvidenceHistoryGrants | None = None) -> TestClient:
    registry = RouterRegistry()
    register(registry)
    return TestClient(
        create_app(
            registry,
            database_dsn=dsn,
            evidence_history_grants=grants,
            operator_authenticator=TokenAuthenticator(support.operator_tokens()),
        )
    )


def test_denies_missing_auth_and_missing_campaign_grants_before_opening_database() -> None:
    with client() as api:
        served = api.get(f"{API_PREFIX}/openapi.json").json()
        operation = served["paths"][f"{API_PREFIX}/assets/{{asset_id}}/evidence-history"]["get"]
        assert operation["security"] == [{"operatorToken": []}]
        assert api.get(ROUTE).status_code == 401
        assert api.get(ROUTE, headers={"X-Aegis-Service-Token": "fixture"}).status_code == 401
        denied = api.get(ROUTE, headers=support.auth())
        assert denied.status_code == 403
        assert denied.json()["code"] == "POLICY_DENIED"


@pytest.mark.parametrize(
    "document",
    [
        '{"op-soc-1":{"campaign_ids":["*"]}}',
        '{"op-soc-1":{"campaign_ids":[],"all_evidence":true}}',
        '{"op-soc-1":{"campaign_ids":[]},"op-soc-1":{"campaign_ids":[]}}',
        '{"op-soc-1":{"evidence_ids":[]}}',
    ],
)
def test_rejects_malformed_or_ambiguous_grant_configuration(tmp_path: Path, document: str) -> None:
    path = tmp_path / "operator-history.json"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(ValueError, match="AEGIS_EVIDENCE_HISTORY_GRANTS_FILE"):
        EvidenceHistoryGrants.from_file(path)


@pytest.mark.parametrize(
    ("predicate", "value"),
    [("net.port_state", "filtered"), ("web.discovered_by", "sitemap"), ("http.status", 204)],
)
def test_typed_inventory_response_matches_contract(predicate: str, value: str | int) -> None:
    observation: dict[str, Any] = {
        "observation_id": RECENT_A,
        "campaign_id": record_id(190),
        "observed_at": RECENT_TIME.isoformat(),
        "predicate": predicate,
        "value": value,
        "provider": None,
        "provider_version": None,
        "polarity": "present",
        "evidence_ids": [],
    }
    body = {"asset_id": ASSET, "items": [observation], "next_cursor": None}
    _validate_response(EvidenceHistoryPage.model_validate(body).model_dump(mode="json"))
    observation["value"] = SECRET
    with pytest.raises(ValidationError):
        EvidenceHistoryPage.model_validate(body)


def _seed_observation_source(dsn: str, campaign_id: str, job_id: str) -> int:
    event_id = job_id
    with db_support.connect(dsn) as conn:
        conn.execute(
            "INSERT INTO ingestion_inbox (event_id, dedup_key, job_id, payload_hash, status,"
            " hash_version) VALUES (%s, %s, %s, %s, 'accepted', 'aegis-c14n/1')",
            (event_id, f"fixture:{event_id}", job_id, "0" * 64),
        )
        row = conn.execute(
            "INSERT INTO graph_revision (campaign_id, causal_job_id, envelope_event_id)"
            " VALUES (%s, %s, %s) RETURNING revision",
            (campaign_id, job_id, event_id),
        ).fetchone()
    assert row is not None
    return int(row[0])


def _observe(
    dsn: str,
    campaign_id: str,
    job_id: str,
    revision: int,
    observation_id: str,
    predicate: str,
    value: Any,
    *,
    at: datetime = RECENT_TIME,
    evidence: tuple[str, ...] = (),
    asset: str = ASSET,
    version: str = "1.2.3",
) -> None:
    with db_support.connect(dsn) as conn:
        conn.execute(
            "INSERT INTO observation (observation_id, campaign_id, scan_id, envelope_event_id,"
            " revision, subject_asset_id, predicate, value, value_hash, provider, provider_version,"
            " observed_at, evidence_ids) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,"
            " %s, %s::uuid[])",
            (
                observation_id,
                campaign_id,
                job_id,
                job_id,
                revision,
                asset,
                predicate,
                Jsonb(value),
                observation_id[-12:].zfill(64),
                "fixture-inventory",
                version,
                at,
                list(evidence),
            ),
        )


@db_support.requires_postgres
def test_cross_campaign_history_filters_before_keyset_and_redacts_evidence(
    tmp_path: Path, record_property: Callable[[str, object], None]
) -> None:
    with db_support.migrated_database() as dsn:
        a, b, private = [db_support.seed_campaign(dsn) for _ in range(3)]
        with m02_support.service(dsn) as jobs:
            job_a, job_b, job_private = [m02_support.accept_job(jobs, c) for c in (a, b, private)]
            other_job_a = m02_support.accept_job(jobs, a)
        rev_a = _seed_observation_source(dsn, a.campaign_id, job_a)
        rev_b = _seed_observation_source(dsn, b.campaign_id, job_b)
        rev_private = _seed_observation_source(dsn, private.campaign_id, job_private)

        with db_support.connect(dsn) as conn:
            conn.execute(
                "INSERT INTO asset (asset_id, canonical_key, kind, first_seen, last_seen,"
                " normalization_version) VALUES (%s, 'dns:shared.example', 'domain', %s, now(),"
                " 'aegis-norm/1'),"
                " (%s, 'dns:private.example', 'domain', %s, now(), 'aegis-norm/1')",
                (ASSET, STALE_TIME, PRIVATE_ASSET, RECENT_TIME),
            )
            for asset, campaign, job in (
                (ASSET, a, job_a),
                (ASSET, b, job_b),
                (ASSET, private, job_private),
                (PRIVATE_ASSET, private, job_private),
            ):
                conn.execute(
                    "INSERT INTO asset_campaign (asset_id, campaign_id, first_seen, first_job_id)"
                    " VALUES (%s, %s, %s, %s)",
                    (asset, campaign.campaign_id, RECENT_TIME, job),
                )
            for evidence, campaign, job, classification in (
                (VISIBLE_EVIDENCE, a, job_a, "INTERNAL"),
                (UNGRANTED_EVIDENCE, a, job_a, "PUBLIC"),
                (RESTRICTED_EVIDENCE, a, job_a, "RESTRICTED"),
                (WRONG_CAMPAIGN_EVIDENCE, private, job_private, "INTERNAL"),
                (WRONG_JOB_EVIDENCE, a, other_job_a, "INTERNAL"),
            ):
                conn.execute(
                    "INSERT INTO evidence (evidence_id, sha256, storage_uri, campaign_id, job_id,"
                    " size_bytes, media_type, classification, source_tool)"
                    " VALUES (%s, %s, %s, %s, %s, 3, 'application/json', %s, 'fixture-inventory')",
                    (
                        evidence,
                        evidence[-12:].zfill(64),
                        f"s3://fixture/{evidence}/{SECRET}",
                        campaign.campaign_id,
                        job,
                        classification,
                    ),
                )

        _observe(
            dsn,
            a.campaign_id,
            job_a,
            rev_a,
            RECENT_A,
            "dns.resolves",
            True,
            evidence=(
                VISIBLE_EVIDENCE,
                UNGRANTED_EVIDENCE,
                RESTRICTED_EVIDENCE,
                WRONG_CAMPAIGN_EVIDENCE,
                MISSING_EVIDENCE,
                WRONG_JOB_EVIDENCE,
            ),
        )
        _observe(dsn, b.campaign_id, job_b, rev_b, RECENT_B, "dns.wildcard", False, version="")
        _observe(dsn, a.campaign_id, job_a, rev_a, STALE, "asset.seen", True, at=STALE_TIME)
        _observe(
            dsn, private.campaign_id, job_private, rev_private, record_id(140), "asset.seen", True
        )
        _observe(
            dsn,
            private.campaign_id,
            job_private,
            rev_private,
            record_id(141),
            "asset.seen",
            True,
            asset=PRIVATE_ASSET,
        )
        for suffix, predicate, value in (
            (150, "http.headers", {"authorization": SECRET}),
            (151, "credential.value", SECRET),
            (152, "asset.seen", {"raw": SECRET}),
            (153, "net.port_state", SECRET),
            (154, "http.status", "200"),
            (155, "http.status", 200.0),
            (156, "http.status", True),
            (157, "http.status", 600),
        ):
            _observe(dsn, a.campaign_id, job_a, rev_a, record_id(suffix), predicate, value)

        grants_path = tmp_path / "grants.json"
        grants_path.write_text(
            json.dumps(
                {
                    "op-soc-1": {
                        "campaign_ids": [a.campaign_id, b.campaign_id],
                        "evidence_ids": [
                            VISIBLE_EVIDENCE,
                            RESTRICTED_EVIDENCE,
                            MISSING_EVIDENCE,
                            WRONG_CAMPAIGN_EVIDENCE,
                            WRONG_JOB_EVIDENCE,
                        ],
                    },
                    "op-soc-2": {"campaign_ids": [b.campaign_id]},
                }
            ),
            encoding="utf-8",
        )
        with client(dsn, EvidenceHistoryGrants.from_file(grants_path)) as api:
            for label, campaign in (
                ("campaign_a", a),
                ("campaign_b", b),
                ("campaign_denied", private),
            ):
                record_property(label, campaign.campaign_id)
            headers = support.auth()
            first = api.get(ROUTE, params={"limit": 1}, headers=headers)
            assert first.status_code == 200, first.text
            assert first.headers["cache-control"] == "no-store"
            first_body = first.json()
            assert first_body["items"] == [
                {
                    "observation_id": RECENT_B,
                    "campaign_id": b.campaign_id,
                    "observed_at": "2026-11-04T01:02:03.456789Z",
                    "provider": "fixture-inventory",
                    "provider_version": None,
                    "predicate": "dns.wildcard",
                    "value": False,
                    "polarity": "present",
                    "evidence_ids": [],
                }
            ]
            second = api.get(
                ROUTE, params={"limit": 1, "cursor": first_body["next_cursor"]}, headers=headers
            )
            assert second.status_code == 200, second.text
            second_body = second.json()
            assert second_body["items"][0]["observation_id"] == RECENT_A
            assert second_body["items"][0]["campaign_id"] == a.campaign_id
            assert second_body["items"][0]["provider_version"] == "1.2.3"
            assert second_body["items"][0]["evidence_ids"] == [VISIBLE_EVIDENCE]
            third = api.get(
                ROUTE, params={"limit": 1, "cursor": second_body["next_cursor"]}, headers=headers
            )
            assert third.status_code == 200, third.text
            third_body = third.json()
            assert third_body["items"][0]["observation_id"] == STALE
            assert third_body["items"][0]["observed_at"] == "2019-04-03T02:01:00.123456Z"
            assert third_body["next_cursor"] is None

            all_rows = api.get(ROUTE, headers=headers)
            assert all_rows.json() == {
                "asset_id": ASSET,
                "items": first_body["items"] + second_body["items"] + third_body["items"],
                "next_cursor": None,
            }
            _validate_response(all_rows.json())
            for hidden in (
                SECRET,
                private.campaign_id,
                UNGRANTED_EVIDENCE,
                RESTRICTED_EVIDENCE,
                WRONG_CAMPAIGN_EVIDENCE,
                WRONG_JOB_EVIDENCE,
                MISSING_EVIDENCE,
            ):
                assert hidden not in all_rows.text

            private_route = f"{API_PREFIX}/assets/{PRIVATE_ASSET}/evidence-history"
            absent_route = f"{API_PREFIX}/assets/{record_id(999)}/evidence-history"
            for unknown in (private_route, absent_route):
                assert api.get(unknown, headers=headers).status_code == 404
            other = api.get(
                ROUTE, headers={**support.auth("op-soc-2"), "X-Operator-Id": "op-soc-1"}
            )
            assert other.json()["items"] == first_body["items"]
            assert api.get(ROUTE, params={"cursor": "bogus"}, headers=headers).status_code == 400
            assert api.get(ROUTE, params={"limit": 201}, headers=headers).status_code == 400


def _validate_response(body: dict[str, Any]) -> None:
    contract = yaml.safe_load(
        (repository_root() / "contracts/api/openapi.v2.yaml").read_text(encoding="utf-8")
    )
    operation = contract["paths"]["/assets/{asset_id}/evidence-history"]["get"]
    assert operation["security"] == [{"operatorToken": []}]
    schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
    # Resolve component refs locally and shared contracts through the existing in-memory registry.
    document = {**schema, "components": contract["components"]}
    validator = Draft202012Validator(
        support._absolute_refs(document), registry=support.registry_documents()
    )
    validator.validate(body)
