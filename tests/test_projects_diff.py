"""M01/M26 Project diff endpoint tests (item 297 PR D)."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from datetime import datetime
from time import perf_counter
from typing import Any
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from aegis import validation
from aegis.contracts_gen.finding.finding_status_v2_schema import FindingStatus
from aegis.m01_campaign.project_stats import _finding_delta
from aegis.m20_vuln.findings import OPERATOR_FINAL
from aegis.m20_vuln.severity import ASSESSABLE_STATUSES
from aegis.m27_ingestion.ids import uuid7
from tests import campaign_support as support
from tests.severity_support import KEV_ADDED_CVE, sync_kev_added
from tests.support_ingestion import CAMPAIGN_ID, seed_campaign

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
    conn: psycopg.Connection[tuple[object, ...]],
    rule_id: str,
    campaign_id: str,
    job_id: str,
    asset_key: str = "dns:findings.lab.aegis.test",
    *,
    vulnerability_ids: tuple[str, ...] = (),
) -> str:
    finding_id = str(uuid7())
    conn.execute(
        "INSERT INTO aegis.finding (finding_id, fingerprint, asset_id, rule_id, category, title,"
        " status, first_seen, last_seen, first_job_id, first_campaign_id, vulnerability_ids)"
        " SELECT %s, %s, asset_id, %s, 'exposure', %s, 'CANDIDATE', now(), now(), %s, %s, %s"
        "   FROM aegis.asset WHERE canonical_key = %s",
        (
            finding_id,
            uuid4().hex * 2,
            rule_id,
            rule_id,
            job_id,
            campaign_id,
            list(vulnerability_ids),
            asset_key,
        ),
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
        _cover(conn, base_job[0], "dns:findings.lab.aegis.test")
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
        persisting[status]
        for status in ("CANDIDATE", "CORROBORATED", "CONFIRMED", "VERIFIED", "REGRESSED")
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
        "open": 5,
        "fixed": 2,
        "regressed": 0,
        "unverified": 3,
    }


def _cover(conn: psycopg.Connection[tuple[object, ...]], job_id: str, *subjects: str) -> None:
    """Give a seeded job the evidence that it completely checked `subjects`."""
    conn.execute(
        "INSERT INTO aegis.ingestion_inbox (event_id, dedup_key, job_id, payload_hash, status,"
        " hash_version, coverage) VALUES (%s, %s, %s, %s, 'accepted', 'aegis-c14n/1', %s)",
        (
            job_id,
            f"diff:{job_id}",
            job_id,
            "0" * 64,
            Jsonb({"subjects": list(subjects), "complete": True}),
        ),
    )
    conn.execute(
        "UPDATE aegis.scan_job SET status = 'SUCCEEDED', envelope_event_id = %s WHERE job_id = %s",
        (job_id, job_id),
    )


def _observe_version(
    conn: psycopg.Connection[tuple[object, ...]], campaign_id: str, job_id: str, version: str
) -> None:
    row = conn.execute(
        "INSERT INTO aegis.graph_revision (campaign_id, causal_job_id, envelope_event_id)"
        " VALUES (%s, %s, %s) RETURNING revision",
        (campaign_id, job_id, job_id),
    ).fetchone()
    assert row is not None
    conn.execute(
        "INSERT INTO aegis.observation (observation_id, campaign_id, scan_id, envelope_event_id,"
        " revision, subject_asset_id, predicate, value, value_hash, provider, provider_version,"
        " observed_at) SELECT %s, %s, %s, %s, %s, asset_id, 'service.product', %s, %s, 'dnsx',"
        " '1.0.0', now() FROM aegis.asset WHERE canonical_key = 'dns:evidence.lab.aegis.test'",
        (str(uuid7()), campaign_id, job_id, job_id, row[0], Jsonb(version), uuid4().hex * 2),
    )


@requires_postgres
def test_project_diff_needs_base_coverage_and_tags_returned_by_finding(
    dsn: str, client: TestClient
) -> None:
    key = "dns:evidence.lab.aegis.test"
    created = client.post(
        f"{support.API}/projects",
        json={
            **support.campaign_body(
                name="Evidence Diff", targets={"domains": ["evidence.lab.aegis.test"]}
            ),
            "start_now": True,
        },
        headers={**support.auth(), "Idempotency-Key": "diff-evidence-1"},
    )
    assert created.status_code == 201, created.text
    pid = created.json()["project_id"]
    runs = [created.json()["open_campaign"]["campaign_id"]]

    def next_run() -> str:
        cancelled = client.post(
            f"{support.API}/campaigns/{runs[-1]}/cancel",
            json={"reason": "done"},
            headers=support.auth(),
        )
        assert cancelled.status_code == 200, cancelled.text
        started = client.post(
            f"{support.API}/projects/{pid}/campaigns",
            headers={**support.auth(), "Idempotency-Key": f"diff-evidence-{len(runs) + 1}"},
        )
        assert started.status_code == 202, started.text
        campaign_id = str(started.json()["campaign_id"])
        runs.append(campaign_id)
        return campaign_id

    # Run 1 sees one finding and checks another without seeing it.
    with psycopg.connect(dsn) as conn:
        job1 = _seed_job(conn, runs[0])
        returned = _seed_finding(conn, "rule.returned", runs[0], job1[0], key)
        checked_only = _seed_finding(conn, "rule.checked-only", runs[0], job1[0], key)
        _seed_finding_run(conn, returned, job1, seen=True, minute=0)
        _seed_finding_run(conn, checked_only, job1, seen=False, minute=0)

    # Run 2, the base, reports neither of them and has no coverage evidence at all.
    base = next_run()
    with psycopg.connect(dsn) as conn:
        base_job = _seed_job(conn, base)

    current = next_run()
    with psycopg.connect(dsn) as conn:
        job3 = _seed_job(conn, current)
        _cover(conn, job3[0], key)
        _observe_version(conn, current, job3[0], "2.0")
        first = _seed_finding(conn, "rule.first", current, job3[0], key)
        for finding_id in (returned, checked_only, first):
            _seed_finding_run(conn, finding_id, job3, seen=True, minute=2)

    def diff() -> dict[str, Any]:
        response = client.get(f"{support.API}/projects/{pid}/diff", headers=support.auth())
        assert response.status_code == 200, response.text
        body: dict[str, Any] = response.json()
        assert body["base"]["campaign_id"] == base
        return body

    def tags(items: list[dict[str, Any]]) -> dict[str, str]:
        return {item["finding_id"]: item["tag"] for item in items}

    expected_tags = {returned: "returned", checked_only: "first_time", first: "first_time"}

    # No coverage evidence in the base: nothing can be called new or changed.
    uncovered = diff()
    assert uncovered["findings"]["new"] == []
    assert tags(uncovered["findings"]["base_uncovered"]) == expected_tags
    assert uncovered["versions"]["changed"] == []
    assert [item["canonical_key"] for item in uncovered["versions"]["base_uncovered"]] == [key]

    with psycopg.connect(dsn) as conn:
        _cover(conn, base_job[0], key)
    covered = diff()
    assert covered["findings"]["base_uncovered"] == []
    assert tags(covered["findings"]["new"]) == expected_tags
    assert covered["versions"]["base_uncovered"] == []
    assert [item["canonical_key"] for item in covered["versions"]["changed"]] == [key]


def _observe_assets(
    conn: psycopg.Connection[tuple[object, ...]], campaign_id: str, job_id: str, *keys: str
) -> None:
    """The job reports each of `keys` as present."""
    _cover(conn, job_id)
    row = conn.execute(
        "INSERT INTO aegis.graph_revision (campaign_id, causal_job_id, envelope_event_id)"
        " VALUES (%s, %s, %s) RETURNING revision",
        (campaign_id, job_id, job_id),
    ).fetchone()
    assert row is not None
    for key in keys:
        conn.execute(
            "INSERT INTO aegis.observation (observation_id, campaign_id, scan_id,"
            " envelope_event_id, revision, subject_asset_id, predicate, value, value_hash,"
            " provider, provider_version, observed_at) SELECT %s, %s, %s, %s, %s, asset_id,"
            " 'dns.record', %s, %s, 'dnsx', '1.0.0', now() FROM aegis.asset"
            " WHERE canonical_key = %s",
            (str(uuid7()), campaign_id, job_id, job_id, row[0], Jsonb(key), uuid4().hex * 2, key),
        )


@requires_postgres
def test_project_diff_tags_returned_assets_only_after_a_job_saw_them(
    dsn: str, client: TestClient
) -> None:
    domains = ["dns:seen.lab.aegis.test", "dns:unseen.lab.aegis.test"]
    services = ["service:10.9.0.1:443/tcp", "service:10.9.0.2:443/tcp"]
    seen_before = [domains[0], services[0]]
    created = client.post(
        f"{support.API}/projects",
        json={
            **support.campaign_body(
                name="Sighting Diff",
                targets={"domains": [key.removeprefix("dns:") for key in domains]},
            ),
            "start_now": True,
        },
        headers={**support.auth(), "Idempotency-Key": "diff-sighting-1"},
    )
    assert created.status_code == 201, created.text
    pid = created.json()["project_id"]
    runs = [created.json()["open_campaign"]["campaign_id"]]

    def next_run() -> str:
        cancelled = client.post(
            f"{support.API}/campaigns/{runs[-1]}/cancel",
            json={"reason": "done"},
            headers=support.auth(),
        )
        assert cancelled.status_code == 200, cancelled.text
        started = client.post(
            f"{support.API}/projects/{pid}/campaigns",
            headers={**support.auth(), "Idempotency-Key": f"diff-sighting-{len(runs) + 1}"},
        )
        assert started.status_code == 202, started.text
        runs.append(str(started.json()["campaign_id"]))
        return str(runs[-1])

    # Run 1: all four assets are members of the campaign, but its job sees only two of them.
    with psycopg.connect(dsn) as conn:
        for key in services:
            conn.execute(
                "WITH added AS (INSERT INTO aegis.asset (asset_id, canonical_key, kind,"
                " first_seen, last_seen, normalization_version)"
                " VALUES (%s, %s, 'service', now(), now(), 'aegis-norm/1') RETURNING asset_id)"
                " INSERT INTO aegis.asset_campaign (asset_id, campaign_id, first_seen)"
                " SELECT asset_id, %s, now() FROM added",
                (str(uuid7()), key, runs[0]),
            )
        job1 = _seed_job(conn, runs[0])
        _observe_assets(conn, runs[0], job1[0], *seen_before)

    # Run 2, the base, checks all four completely and sees none.
    base = next_run()
    with psycopg.connect(dsn) as conn:
        _cover(conn, _seed_job(conn, base)[0], *domains, *services)

    current = next_run()
    with psycopg.connect(dsn) as conn:
        job3 = _seed_job(conn, current)
        _observe_assets(conn, current, job3[0], *domains, *services)

    response = client.get(f"{support.API}/projects/{pid}/diff", headers=support.auth())
    assert response.status_code == 200, response.text
    body = response.json()
    for bucket, keys in (("assets", domains), ("services", services)):
        assert {item["canonical_key"]: item["tag"] for item in body[bucket]["new"]} == {
            keys[0]: "returned",
            keys[1]: "first_time",
        }


def test_every_contract_finding_status_is_open_fixed_or_operator_closed() -> None:
    # The diff reads "open" from ASSESSABLE_STATUSES: a new contract status must be placed.
    classified = [*ASSESSABLE_STATUSES, *OPERATOR_FINAL, "FIXED"]
    assert sorted(classified) == sorted(str(status) for status in FindingStatus)


def _complete(conn: psycopg.Connection[tuple[object, ...]], cid: str) -> None:
    conn.execute(
        "UPDATE aegis.campaign SET status = 'COMPLETED', ended_at = now() WHERE campaign_id = %s",
        (cid,),
    )


def _stats(client: TestClient, pid: str) -> dict[str, Any]:
    response = client.get(f"{support.API}/projects/{pid}", headers=support.auth())
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()["stats"]
    return result


@requires_postgres
def test_project_stats_counts_saved_targets() -> None:
    # The G1.4a fixture reserves roe-1 directly, so keep it in its own database.
    with support.database() as seeded_dsn:
        client, _ = support.build_app(seeded_dsn)
        with psycopg.connect(seeded_dsn) as conn:
            conn.execute("SET search_path = aegis, public")
            seed_campaign(conn, policy=json.dumps(support.policy()))
            row = conn.execute(
                "SELECT project_id FROM campaign WHERE campaign_id = %s",
                (CAMPAIGN_ID,),
            ).fetchone()
            assert row is not None
            (project_id,) = row

        detail = client.get(f"{support.API}/projects/{project_id}", headers=support.auth())
        assert detail.status_code == 200, detail.text
        listed = client.get(f"{support.API}/projects", headers=support.auth())
        assert listed.status_code == 200, listed.text
        list_item = next(
            item for item in listed.json()["items"] if item["project_id"] == str(project_id)
        )
        for project in (detail.json(), list_item):
            assert project["targets"] == {"domains": ["seed.internal.example"]}
            assert project["stats"]["targets_total"] == 1


@requires_postgres
def test_project_stats_uses_completed_run_evidence(dsn: str, client: TestClient) -> None:
    key = "dns:stats.lab.aegis.test"
    project = client.post(
        f"{support.API}/projects",
        json={
            **support.campaign_body(name="Project Stats", targets={"domains": [key[4:]]}),
            "start_now": False,
        },
        headers={**support.auth(), "Idempotency-Key": "stats-create"},
    )
    assert project.status_code == 201, project.text
    pid = project.json()["project_id"]
    empty = _stats(client, pid)
    assert datetime.fromisoformat(empty["as_of"]).utcoffset() is not None
    assert empty["targets_total"] == 1
    assert empty["assets_by_kind"] == {}
    assert empty["coverage_last_run"] is empty["last_run_delta"] is None
    assert empty["stale_assets"] == {"count": 0, "stale_after_days": 30}
    assert empty["findings_open_by_severity"] == dict.fromkeys(
        ("critical", "high", "medium", "low", "info", "unrated"), 0
    )
    assert empty["confirmed_cves"] == empty["corroborated_cves"] == empty["kev_open"] == 0
    assert empty["exposed_services"] == 0

    def start(tag: str) -> str:
        result = client.post(
            f"{support.API}/projects/{pid}/campaigns",
            headers={**support.auth(), "Idempotency-Key": f"stats-{tag}"},
        )
        assert result.status_code == 202, result.text
        return str(result.json()["campaign_id"])

    first = start("first")
    with psycopg.connect(dsn) as conn:
        first_job = _seed_job(conn, first)
        _cover(conn, first_job[0], key)
        old_finding = _seed_finding(conn, "rule.old", first, first_job[0], key)
        _seed_finding_run(conn, old_finding, first_job, seen=True, minute=0)
        _complete(conn, first)
    one = _stats(client, pid)
    assert one["coverage_last_run"] == {"covered_targets": 1, "total_targets": 1}
    assert one["last_run_delta"] is None

    second = start("second")
    with psycopg.connect(dsn) as conn:
        second_job = _seed_job(conn, second)
        _seed_finding_run(conn, old_finding, second_job, seen=False, minute=0, status="FIXED")
        conn.execute(
            "UPDATE aegis.finding SET status = 'FIXED' WHERE finding_id = %s", (old_finding,)
        )
        _seed_finding(
            conn,
            "rule.unrated",
            second,
            second_job[0],
            key,
            vulnerability_ids=(KEV_ADDED_CVE, KEV_ADDED_CVE),
        )
        new = _seed_finding(
            conn,
            "rule.new",
            second,
            second_job[0],
            key,
            vulnerability_ids=(KEV_ADDED_CVE, KEV_ADDED_CVE),
        )
        _seed_finding_run(conn, new, second_job, seen=True, minute=0)
        conn.execute(
            "UPDATE aegis.finding SET severity = 'HIGH', status = 'VERIFIED' WHERE finding_id = %s",
            (new,),
        )
        corroborated = _seed_finding(
            conn,
            "rule.corroborated",
            second,
            second_job[0],
            key,
            vulnerability_ids=(KEV_ADDED_CVE,),
        )
        conn.execute(
            "UPDATE aegis.finding SET severity = 'MEDIUM', status = 'CORROBORATED'"
            " WHERE finding_id = %s",
            (corroborated,),
        )
        service_id = str(uuid7())
        conn.execute(
            "INSERT INTO aegis.asset (asset_id, canonical_key, kind, first_seen, last_seen,"
            " normalization_version) VALUES (%s, 'svc:192.0.2.3:443/tcp', 'service',"
            " now() - interval '31 days', now() - interval '31 days', 'aegis-norm/1')",
            (service_id,),
        )
        conn.execute(
            "INSERT INTO aegis.asset_campaign (asset_id, campaign_id, first_seen)"
            " VALUES (%s, %s, now() - interval '31 days')",
            (service_id, second),
        )
        _cover(conn, second_job[0], "dns:other-coverage.lab.aegis.test")
        revision = conn.execute(
            "INSERT INTO aegis.graph_revision (campaign_id, causal_job_id, envelope_event_id)"
            " VALUES (%s, %s, %s) RETURNING revision",
            (second, second_job[0], second_job[0]),
        ).fetchone()
        assert revision is not None
        conn.execute(
            "INSERT INTO aegis.observation (observation_id, campaign_id, scan_id,"
            " envelope_event_id, revision, subject_asset_id, predicate, value, value_hash,"
            " provider, provider_version, observed_at) VALUES (%s, %s, %s, %s, %s, %s,"
            " 'net.port_state', %s, %s, 'fixture', '1.0.0', now() - interval '31 days')",
            (
                str(uuid7()),
                second,
                second_job[0],
                second_job[0],
                revision[0],
                service_id,
                Jsonb("open"),
                "f" * 64,
            ),
        )
        _complete(conn, second)

    sync_kev_added(dsn)
    cancelled = start("cancelled")
    assert (
        client.post(
            f"{support.API}/campaigns/{cancelled}/cancel",
            json={"reason": "synthetic fixture"},
            headers=support.auth(),
        ).status_code
        == 200
    )
    updated = client.post(
        f"{support.API}/projects/{pid}/targets",
        headers={**support.auth(), "Idempotency-Key": "stats-update-targets"},
        json={
            "targets": {
                "domains": ["stats.lab.aegis.test", "added.lab.aegis.test"],
                "ips": ["192.0.2.1"],
            }
        },
    )
    assert updated.status_code == 200, updated.text
    assert (
        client.post(
            f"{support.API}/projects/{pid}/close",
            headers={**support.auth(), "Idempotency-Key": "stats-close"},
            json={"reason": "synthetic fixture"},
        ).status_code
        == 200
    )

    stats = _stats(client, pid)
    assert stats["targets_total"] == 3
    assert stats["assets_by_kind"] == {"domain": 1, "service": 1}
    assert stats["exposed_services"] == 1
    assert stats["confirmed_cves"] == stats["corroborated_cves"] == 1
    assert stats["kev_open"] == 3
    assert stats["findings_open_by_severity"]["unrated"] == 1
    assert sum(stats["findings_open_by_severity"].values()) == 3
    assert stats["findings_open_by_severity"]["high"] == 1
    assert stats["findings_open_by_severity"]["medium"] == 1
    assert stats["stale_assets"] == {"count": 1, "stale_after_days": 30}
    assert stats["coverage_last_run"] == {"covered_targets": 0, "total_targets": 1}
    assert stats["last_run_delta"] == {
        "new": 1,
        "resolved": 1,
        "returned": 0,
        "base_campaign_id": first,
        "head_campaign_id": second,
    }
    listed = client.get(f"{support.API}/projects?status=CLOSED&limit=50", headers=support.auth())
    assert listed.status_code == 200, listed.text
    item = next(entry for entry in listed.json()["items"] if entry["project_id"] == pid)
    assert item["status"] == "CLOSED"
    stats.pop("as_of")
    item["stats"].pop("as_of")
    assert item["stats"] == stats
    assert (
        client.get(f"{support.API}/projects/{uuid4()}", headers=support.auth()).status_code == 404
    )


@requires_postgres
def test_project_stats_applies_project_floors_with_kev_bypass(dsn: str, client: TestClient) -> None:
    domain = "stats-floor.lab.aegis.test"

    def create_project(tag: str) -> dict[str, Any]:
        created = client.post(
            f"{support.API}/projects",
            json={
                **support.campaign_body(name=f"Stats floor {tag}", targets={"domains": [domain]}),
                "start_now": True,
            },
            headers={**support.auth(), "Idempotency-Key": f"stats-floor-{tag}"},
        )
        assert created.status_code == 201, created.text
        return dict(created.json())

    unfiltered = create_project("unfiltered")
    filtered = create_project("filtered")
    filtered_id = filtered["project_id"]
    filtered_url = f"{support.API}/projects/{filtered_id}"
    campaign_id = unfiltered["open_campaign"]["campaign_id"]
    assert _stats(client, filtered_id).get("confirmed_findings") == {"operator": 0, "ai": 0}

    with psycopg.connect(dsn) as conn:
        job_id, evidence_id = _seed_job(conn, campaign_id)
        ordinary_cve = "CVE-2024-12345"
        fixtures = (
            ("VERIFIED", "HIGH", KEV_ADDED_CVE, ()),
            ("VERIFIED", "LOW", ordinary_cve, ()),
            ("VERIFIED", "LOW", "CVE-2021-41773", ()),
            ("CORROBORATED", "MEDIUM", KEV_ADDED_CVE, ()),
            ("CONFIRMED", "HIGH", KEV_ADDED_CVE, ("ai", "operator")),
            ("CONFIRMED", "MEDIUM", KEV_ADDED_CVE, ("ai",)),
            ("CONFIRMED", "UNRATED", KEV_ADDED_CVE, ("ai",)),
            ("FALSE_POSITIVE", "HIGH", KEV_ADDED_CVE, ("operator",)),
            ("CANDIDATE", "UNRATED", ordinary_cve, ()),
        )
        for number, (status, severity, cve, confirmations) in enumerate(fixtures):
            finding_id = _seed_finding(
                conn,
                f"rule.floor-{number}",
                campaign_id,
                job_id,
                f"dns:{domain}",
                vulnerability_ids=(cve, cve),
            )
            for index, origin in enumerate(confirmations):
                if index:
                    conn.execute(
                        "INSERT INTO aegis.finding_transition"
                        " (finding_id, seq, from_status, to_status, reason, evidence_id, actor,"
                        " cause) VALUES (%s, 2, 'CONFIRMED', 'REGRESSED', 'fixture', %s, %s,"
                        " 'regression_check')",
                        (finding_id, evidence_id, Jsonb({"kind": "system", "id": "fixture"})),
                    )
                conn.execute(
                    "INSERT INTO aegis.finding_transition"
                    " (finding_id, seq, from_status, to_status, reason, evidence_id, actor, cause,"
                    " confirmed_by, evidence_ids)"
                    " VALUES (%s, %s, %s, 'CONFIRMED', 'fixture', %s, %s, %s, %s, %s::uuid[])",
                    (
                        finding_id,
                        index * 2 + 1,
                        "REGRESSED" if index else "CANDIDATE",
                        evidence_id,
                        Jsonb({"kind": "agent" if origin == "ai" else "operator", "id": "fixture"}),
                        "assessment" if origin == "ai" else "operator",
                        origin,
                        [evidence_id],
                    ),
                )
            if status == "FALSE_POSITIVE":
                conn.execute(
                    "INSERT INTO aegis.finding_transition"
                    " (finding_id, seq, from_status, to_status, reason, actor, cause)"
                    " VALUES (%s, 2, 'CONFIRMED', 'FALSE_POSITIVE', 'fixture', %s, 'operator')",
                    (finding_id, Jsonb({"kind": "operator", "id": "fixture"})),
                )
            conn.execute(
                "UPDATE aegis.finding SET status = %s, severity = %s, transition_seq = %s"
                " WHERE finding_id = %s",
                (
                    status,
                    severity,
                    max(0, len(confirmations) * 2 - 1) + (status == "FALSE_POSITIVE"),
                    finding_id,
                ),
            )

    sync_kev_added(dsn)
    all_counts = {
        "findings_open_by_severity": {
            "critical": 0,
            "high": 2,
            "medium": 2,
            "low": 2,
            "info": 0,
            "unrated": 2,
        },
        "confirmed_findings": {"operator": 1, "ai": 2},
        "confirmed_cves": 3,
        "corroborated_cves": 1,
        "kev_open": 6,
    }
    high_counts = {
        "findings_open_by_severity": {
            "critical": 0,
            "high": 2,
            "medium": 2,
            "low": 1,
            "info": 0,
            "unrated": 1,
        },
        "confirmed_findings": {"operator": 1, "ai": 2},
        "confirmed_cves": 2,
        "corroborated_cves": 1,
        "kev_open": 6,
    }

    for floor, expected in (("HIGH", high_counts), ("UNRATED", all_counts), (None, all_counts)):
        patch = client.patch(
            filtered_url, headers=support.auth(), json={"severity_min_report": floor}
        )
        assert patch.status_code == 200, patch.text
        detail_stats = _stats(client, filtered_id)
        listed = client.get(f"{support.API}/projects?limit=50", headers=support.auth())
        assert listed.status_code == 200, listed.text
        items = {item["project_id"]: item["stats"] for item in listed.json()["items"]}
        for key in expected:
            assert detail_stats[key] == items[filtered_id][key] == expected[key]
            assert items[unfiltered["project_id"]][key] == all_counts[key]


@pytest.mark.benchmark
@requires_postgres
def test_project_stats_page_p95(dsn: str, client: TestClient) -> None:
    for i in range(50):
        domain = f"stats-benchmark-{i}.lab.aegis.test"
        created = client.post(
            f"{support.API}/projects",
            json={
                **support.campaign_body(name=f"Benchmark {i}", targets={"domains": [domain]}),
                "start_now": True,
            },
            headers={**support.auth(), "Idempotency-Key": f"stats-bench-{i}"},
        )
        assert created.status_code == 201, created.text
        pid = created.json()["project_id"]
        cid = created.json()["open_campaign"]["campaign_id"]
        for run in range(3):
            with psycopg.connect(dsn) as conn:
                job = _seed_job(conn, cid)
                _cover(conn, job[0], f"dns:{domain}")
                for n in range(4):
                    finding = _seed_finding(conn, f"rule.bench-{n}", cid, job[0], f"dns:{domain}")
                    _seed_finding_run(conn, finding, job, seen=True, minute=n)
                conn.execute(
                    """
                    WITH extra AS (
                        INSERT INTO aegis.asset (
                            asset_id, canonical_key, kind, first_seen, last_seen,
                            normalization_version
                        )
                        SELECT gen_random_uuid(),
                               CASE WHEN n <= 10 THEN 'dns:' || n || '.' || %s || '.' || %s
                                    ELSE 'svc:192.0.2.' || %s || ':' || (%s * 20 + n) || '/tcp'
                                 END,
                               CASE WHEN n <= 10 THEN 'domain' ELSE 'service' END,
                               now(), now(), 'aegis-norm/1'
                          FROM generate_series(1, 20) n
                        RETURNING asset_id, kind
                    ), memberships AS (
                        INSERT INTO aegis.asset_campaign (asset_id, campaign_id, first_seen)
                        SELECT asset_id, %s, now() FROM extra
                    ), revision AS (
                        INSERT INTO aegis.graph_revision (
                            campaign_id, causal_job_id, envelope_event_id
                        ) VALUES (%s, %s, %s) RETURNING revision
                    )
                    INSERT INTO aegis.observation (
                        observation_id, campaign_id, scan_id, envelope_event_id, revision,
                        subject_asset_id, predicate, value, value_hash, provider,
                        provider_version, observed_at
                    )
                    SELECT gen_random_uuid(), %s, %s, %s, r.revision, e.asset_id,
                           'net.port_state', '"open"', repeat('a', 64), 'fixture', '1.0.0', now()
                      FROM extra e CROSS JOIN revision r
                     WHERE e.kind = 'service'
                    """,
                    (run, domain, i + 1, run, cid, cid, job[0], job[0], cid, job[0], job[0]),
                )
                _complete(conn, cid)
            if run < 2:
                started = client.post(
                    f"{support.API}/projects/{pid}/campaigns",
                    headers={**support.auth(), "Idempotency-Key": f"stats-bench-start-{i}-{run}"},
                )
                assert started.status_code == 202, started.text
                cid = started.json()["campaign_id"]

    elapsed: list[float] = []
    with client:
        for _ in range(40):
            started_at = perf_counter()
            response = client.get(f"{support.API}/projects?limit=50", headers=support.auth())
            elapsed.append((perf_counter() - started_at) * 1000)
            assert response.status_code == 200, response.text
            assert len(response.json()["items"]) == 50
            assert all(
                item["stats"]["last_run_delta"] is not None for item in response.json()["items"]
            )
    p95 = sorted(elapsed)[37]
    print(
        f"Project stats page p95={p95:.1f} ms "
        "(50 projects, 150 completed runs, 3050 assets, 1500 open services, 600 findings)"
    )
    assert p95 <= 300


def test_finding_delta_counts_tags_before_diff_truncation() -> None:
    buckets = {
        "new": [{"tag": "first_time"}] * 201,
        "base_uncovered": [{"tag": "first_time"}, {"tag": "returned"}],
        "fixed": [{"finding_id": "fixed"}],
        "regressed": [{"finding_id": "regressed"}],
        "open": [{"finding_id": "still-open"}],
        "unverified": [{"finding_id": "unverified"}],
    }
    assert _finding_delta(buckets) == {"new": 202, "resolved": 1, "returned": 2}
