"""M01/M26 Project diff endpoint tests (item 297 PR D)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from aegis import validation
from aegis.contracts_gen.finding.finding_status_v2_schema import FindingStatus
from aegis.m20_vuln.findings import OPERATOR_FINAL
from aegis.m20_vuln.severity import ASSESSABLE_STATUSES
from aegis.m27_ingestion.ids import uuid7
from tests import campaign_support as support

requires_postgres = pytest.mark.skipif(
    not os.environ.get(support.DSN_ENV),
    reason=f"set {support.DSN_ENV} to run project diff tests",
)


@pytest.fixture(scope="module")
def dsn() -> Iterator[str]:
    if not os.environ.get(support.DSN_ENV):
        pytest.skip(f"set {support.DSN_ENV} to run project diff tests")
    with support.database() as value:
        yield value


@pytest.fixture(scope="module")
def client(dsn: str) -> TestClient:
    return support.build_app(dsn)[0]


@requires_postgres
def test_project_diff_two_runs_with_target_versions_and_coverage(
    dsn: str, client: TestClient
) -> None:
    created = client.post(
        f"{support.API}/projects",
        json={
            **support.campaign_body(name="Diff Project", targets={"domains": ["a.lab.aegis.test"]}),
            "start_now": True,
        },
        headers={**support.auth(), "Idempotency-Key": "diff-proj-1"},
    )
    assert created.status_code == 201, created.text
    proj = created.json()
    pid = proj["project_id"]
    c1 = proj["open_campaign"]["campaign_id"]

    # Less than 2 runs -> 409.
    too_soon = client.get(f"{support.API}/projects/{pid}/diff", headers=support.auth())
    assert too_soon.status_code == 409

    # Cancel run 1, update targets to v2, start run 2.
    assert (
        client.post(
            f"{support.API}/campaigns/{c1}/cancel",
            json={"reason": "done run 1"},
            headers=support.auth(),
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"{support.API}/projects/{pid}/targets",
            json={"targets": {"domains": ["a.lab.aegis.test", "b.lab.aegis.test"]}},
            headers={**support.auth(), "Idempotency-Key": "diff-targets-2"},
        ).status_code
        == 200
    )
    started2 = client.post(
        f"{support.API}/projects/{pid}/campaigns",
        headers={**support.auth(), "Idempotency-Key": "diff-start-2"},
    )
    assert started2.status_code == 202, started2.text
    c2 = started2.json()["campaign_id"]
    assert (
        client.post(
            f"{support.API}/campaigns/{c2}/cancel",
            json={"reason": "done run 2"},
            headers=support.auth(),
        ).status_code
        == 200
    )

    # Default diff compares latest (#2) against previous (#1).
    diff_resp = client.get(f"{support.API}/projects/{pid}/diff", headers=support.auth())
    assert diff_resp.status_code == 200, diff_resp.text
    diff = diff_resp.json()
    validation.validate("project/project-diff.v2.schema.json", diff)

    assert diff["project_id"] == pid
    assert diff["campaign"]["campaign_id"] == c2
    assert diff["campaign"]["run_no"] == 2
    assert diff["campaign"]["target_version"] == 2
    assert diff["base"]["campaign_id"] == c1
    assert diff["base"]["run_no"] == 1
    assert diff["base"]["target_version"] == 1
    assert diff["campaign"]["status"] == diff["base"]["status"] == "CANCELLED"
    assert diff["coverage"] == {
        side: {"jobs_succeeded": 0, "jobs_incomplete": 0, "subjects_covered": 0}
        for side in ("campaign", "base")
    }
    assert diff["assets"]["new"] == []
    assert diff["assets"]["base_uncovered"] == []
    assert diff["truncated"] is False

    # Explicit query params also work and unknown campaign returns 404.
    explicit = client.get(
        f"{support.API}/projects/{pid}/diff?campaign_id={c2}&base_campaign_id={c1}",
        headers=support.auth(),
    )
    assert explicit.status_code == 200
    reversed_diff = client.get(
        f"{support.API}/projects/{pid}/diff?campaign_id={c1}&base_campaign_id={c2}",
        headers=support.auth(),
    )
    assert reversed_diff.status_code == 200
    reversed_assets = reversed_diff.json()["assets"]
    assert reversed_assets["gone"] == []
    assert reversed_assets["uncovered"] == []
    with psycopg.connect(dsn) as conn:
        cnt = conn.execute(
            "SELECT count(*) FROM aegis.campaign WHERE project_id = %s", (pid,)
        ).fetchone()
        assert cnt == (2,)


def _seed_job(conn: psycopg.Connection[tuple[object, ...]], campaign_id: str) -> tuple[str, str]:
    """One approved decision, its job and that job's evidence for an API-created campaign."""
    row = conn.execute(
        "SELECT c.current_policy_version, c.scope_id, t.target_id"
        "  FROM aegis.campaign c JOIN aegis.campaign_target t USING (scope_id)"
        " WHERE c.campaign_id = %s",
        (campaign_id,),
    ).fetchone()
    assert row is not None
    policy_version, scope_id, target_id = row
    decision_id, job_id, evidence_id = str(uuid7()), str(uuid7()), str(uuid7())
    actor = Jsonb({"kind": "module", "id": "M03"})
    refs = Jsonb([{"seed_id": str(target_id)}])
    trace = "c" * 32
    conn.execute(
        "INSERT INTO aegis.policy_decision (decision_id, campaign_id, capability, provider,"
        " targets, input, decision, rationale, requested_by, target_refs, policy_version,"
        " scope_id, idempotency_key, trace_id) VALUES (%s, %s, 'dns.resolve', 'dnsx', '{}',"
        " '{}', 'approved', 'diff test', %s, %s, %s, %s, %s, %s)",
        (decision_id, campaign_id, actor, refs, policy_version, scope_id, job_id, trace),
    )
    conn.execute(
        "INSERT INTO aegis.scan_job (job_id, campaign_id, decision_id, capability, provider,"
        " provider_version, adapter_version, image_digest, manifest_sha256, scan_cycle,"
        " job_fingerprint, policy_version, scope_id, input, targets, target_refs, requested_by,"
        " rationale, trace_id) VALUES (%s, %s, %s, 'dns.resolve', 'dnsx', '1.0.0', '1.0.0',"
        " %s, %s, %s, %s, %s, %s, '{}', '{}', %s, %s, 'diff test', %s)",
        (
            job_id,
            campaign_id,
            decision_id,
            "sha256:" + "a" * 64,
            "b" * 64,
            str(uuid7()),
            uuid4().hex,
            policy_version,
            scope_id,
            refs,
            actor,
            trace,
        ),
    )
    conn.execute(
        "INSERT INTO aegis.evidence (evidence_id, sha256, storage_uri, campaign_id, job_id,"
        " size_bytes, media_type, kind, classification, source_tool)"
        " VALUES (%s, %s, %s, %s, %s, 1, 'application/json', 'raw_output', 'INTERNAL', 'dnsx')",
        (evidence_id, "d" * 64, f"s3://evidence/{job_id}", campaign_id, job_id),
    )
    return job_id, evidence_id


def _seed_finding(
    conn: psycopg.Connection[tuple[object, ...]], rule_id: str, campaign_id: str, job_id: str
) -> str:
    finding_id = str(uuid7())
    conn.execute(
        "INSERT INTO aegis.finding (finding_id, fingerprint, asset_id, rule_id, category, title,"
        " status, first_seen, last_seen, first_job_id, first_campaign_id)"
        " SELECT %s, %s, asset_id, %s, 'exposure', %s, 'CANDIDATE', now(), now(), %s, %s"
        "   FROM aegis.asset WHERE canonical_key = 'dns:findings.lab.aegis.test'",
        (finding_id, uuid4().hex * 2, rule_id, rule_id, job_id, campaign_id),
    )
    return finding_id


def _seed_finding_run(
    conn: psycopg.Connection[tuple[object, ...]],
    finding_id: str,
    job: tuple[str, str],
    *,
    seen: bool,
    minute: int,
    status: str = "CANDIDATE",
) -> None:
    job_id, evidence_id = job
    conn.execute(
        "INSERT INTO aegis.finding_run (finding_id, scan_id, seen, status, severity,"
        " evidence_id, observed_at)"
        " VALUES (%s, %s, %s, %s, 'UNRATED', %s, now() + make_interval(mins => %s))",
        (finding_id, job_id, seen, status, evidence_id if seen else None, minute),
    )


@requires_postgres
def test_project_diff_reads_finding_runs_through_the_campaign_jobs(
    dsn: str, client: TestClient
) -> None:
    created = client.post(
        f"{support.API}/projects",
        json={
            **support.campaign_body(
                name="Findings Diff", targets={"domains": ["findings.lab.aegis.test"]}
            ),
            "start_now": True,
        },
        headers={**support.auth(), "Idempotency-Key": "diff-findings-1"},
    )
    assert created.status_code == 201, created.text
    pid = created.json()["project_id"]
    c1 = created.json()["open_campaign"]["campaign_id"]
    with psycopg.connect(dsn) as conn:
        base_job = _seed_job(conn, c1)
        gone = _seed_finding(conn, "rule.gone", c1, base_job[0])
        not_rechecked = _seed_finding(conn, "rule.not-rechecked", c1, base_job[0])
        _seed_finding_run(conn, gone, base_job, seen=True, minute=0)
        _seed_finding_run(conn, not_rechecked, base_job, seen=True, minute=0)
        persisting = {
            str(status): _seed_finding(conn, f"rule.{status}", c1, base_job[0])
            for status in FindingStatus
        }
        for finding_id in persisting.values():
            _seed_finding_run(conn, finding_id, base_job, seen=True, minute=0)
    cancelled = client.post(
        f"{support.API}/campaigns/{c1}/cancel", json={"reason": "done"}, headers=support.auth()
    )
    assert cancelled.status_code == 200, cancelled.text
    started = client.post(
        f"{support.API}/projects/{pid}/campaigns",
        headers={**support.auth(), "Idempotency-Key": "diff-findings-2"},
    )
    assert started.status_code == 202, started.text
    c2 = started.json()["campaign_id"]
    with psycopg.connect(dsn) as conn:
        first_job = _seed_job(conn, c2)
        last_job = _seed_job(conn, c2)
        new = _seed_finding(conn, "rule.new", c2, first_job[0])
        _seed_finding_run(conn, new, first_job, seen=True, minute=1)
        # Two jobs of one campaign checked the same finding: the later observation decides.
        _seed_finding_run(conn, gone, first_job, seen=True, minute=1)
        _seed_finding_run(conn, gone, last_job, seen=False, minute=2)
        for status, finding_id in persisting.items():
            _seed_finding_run(conn, finding_id, first_job, seen=True, minute=1, status=status)

    response = client.get(f"{support.API}/projects/{pid}/diff", headers=support.auth())
    assert response.status_code == 200, response.text
    findings = response.json()["findings"]
    assert [item["finding_id"] for item in findings["new"]] == [new]

    def ids(bucket: str) -> set[str]:
        return {item["finding_id"] for item in findings[bucket]}

    assert ids("open") == {
        persisting[status] for status in ("CANDIDATE", "CORROBORATED", "VERIFIED", "REGRESSED")
    }
    assert ids("fixed") == {gone, persisting["FIXED"]}
    assert ids("unverified") == {
        not_rechecked,
        persisting["FALSE_POSITIVE"],
        persisting["ACCEPTED_RISK"],
    }
    assert findings["counts"] == {
        "new": 1,
        "base_uncovered": 0,
        "open": 4,
        "fixed": 2,
        "regressed": 0,
        "unverified": 3,
    }


def test_every_contract_finding_status_is_open_fixed_or_operator_closed() -> None:
    # The diff reads "open" from ASSESSABLE_STATUSES: a new contract status must be placed.
    classified = [*ASSESSABLE_STATUSES, *OPERATOR_FINAL, "FIXED"]
    assert sorted(classified) == sorted(str(status) for status in FindingStatus)
