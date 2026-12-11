"""`Campaign.progress`: the stage each capability declares, and the run read model."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from typing import Any
from uuid import uuid4

import psycopg
import pytest
import yaml
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from aegis import validation
from aegis.common.repo import repository_root
from aegis.m05_registry.manifest import ManifestRejected, admit_manifest
from aegis.m05_registry.mcp import schemas as mcp_schemas
from aegis.m05_registry.stages import ANNOTATION, annotation_problems, capability_stages
from aegis.m26_api.progress import STAGES, _stage
from aegis.m27_ingestion.ids import uuid7
from tests import campaign_support as support

ROOT = repository_root()
DEFINITIONS = sorted((ROOT / "contracts" / "capabilities").glob("*/*.schema.json"))
MANIFESTS = sorted((ROOT / "adapters").glob("**/manifest.yaml"))

requires_postgres = support.requires_postgres()


# --------------------------------------------------------------------------- declarations


def test_every_capability_definition_declares_a_contract_stage() -> None:
    assert DEFINITIONS
    declared = {}
    for path in DEFINITIONS:
        annotation = json.loads(path.read_text(encoding="utf-8")).get(ANNOTATION)
        assert annotation is not None, f"{path} declares no {ANNOTATION}"
        assert annotation["stage"] in STAGES, f"{path}: {annotation['stage']!r} is not a stage"
        declared[annotation["id"]] = annotation["stage"]
    assert len(declared) == len(DEFINITIONS)
    assert capability_stages() == declared


def test_every_adapter_capability_has_a_stage() -> None:
    assert MANIFESTS
    for path in MANIFESTS:
        record = admit_manifest(path.read_bytes())
        assert record.capability in capability_stages()


@pytest.mark.parametrize(
    "annotation",
    [
        None,
        {"id": "dns.resolve"},
        {"id": "dns.resolve", "stage": "scanning"},
        {"id": "dns.resolve", "stage": "recon", "extra": 1},
    ],
)
def test_a_definition_without_a_valid_stage_is_refused(annotation: object) -> None:
    schema = {} if annotation is None else {ANNOTATION: annotation}
    assert annotation_problems("capabilities/dns/resolve.v2.schema.json", schema)


def test_manifest_admission_refuses_a_capability_its_definition_does_not_declare() -> None:
    manifest = yaml.safe_load((ROOT / "adapters/m08/dnsx/manifest.yaml").read_bytes())
    manifest["spec"]["capability"] = "dns.other_lookup"
    with pytest.raises(ManifestRejected, match="does not match"):
        admit_manifest(yaml.safe_dump(manifest).encode())


def test_manifest_admission_refuses_a_definition_without_a_stage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = "capabilities/dns/resolve.v2.schema.json"
    bundle = dict(validation.schemas())
    bundle[path] = {key: value for key, value in bundle[path].items() if key != ANNOTATION}
    monkeypatch.setattr(validation, "schemas", lambda: bundle)
    with pytest.raises(ManifestRejected, match=ANNOTATION):
        admit_manifest((ROOT / "adapters/m08/dnsx/manifest.yaml").read_bytes())


def test_the_published_tool_schema_does_not_carry_the_annotation() -> None:
    published = mcp_schemas.capability_request_schema("capabilities/dns/resolve.v2.schema.json")
    assert ANNOTATION not in json.dumps(published.schema)


# --------------------------------------------------------------------------- stage status


@pytest.mark.parametrize(
    ("by_status", "ended", "expected"),
    [
        ({}, False, "pending"),
        ({}, True, "skipped"),
        ({"QUEUED": 2}, False, "pending"),
        ({"QUEUED": 2}, True, "skipped"),
        ({"RUNNING": 1}, False, "running"),
        ({"QUEUED": 1, "SUCCEEDED": 1}, False, "running"),
        ({"QUEUED": 1, "SUCCEEDED": 1}, True, "done"),
        ({"COLLECTING": 1, "FAILED": 1}, False, "running"),
        ({"RUNNING": 1}, True, "running"),
        ({"SUCCEEDED": 3}, False, "done"),
        ({"SUCCEEDED": 3, "CANCELLED": 1}, True, "done"),
        ({"SUCCEEDED": 3, "FAILED": 1}, False, "failed"),
        ({"FAILED": 1}, True, "failed"),
        ({"CANCELLED": 2}, True, "skipped"),
    ],
)
def test_stage_status(by_status: dict[str, int], ended: bool, expected: str) -> None:
    stage = _stage("recon", by_status, ended)
    assert stage["status"] == expected
    assert stage["jobs_total"] == sum(by_status.values())
    assert stage["jobs_done"] == by_status.get("SUCCEEDED", 0)
    assert stage["jobs_failed"] == by_status.get("FAILED", 0)


def _record(
    matching: str | None = None, findings: str | None = None, candidates: int = 7
) -> dict[str, Any]:
    def outcome(code: str | None) -> dict[str, Any]:
        return {"status": "succeeded"} if code is None else {"status": "failed", "error_code": code}

    return {
        "matching": outcome(matching),
        "findings": outcome(findings),
        "candidates": candidates,
        "retractions": 0,
        "findings_created": 3,
    }


@pytest.mark.parametrize(
    ("by_status", "record", "expected"),
    [
        ({}, None, "skipped"),
        ({}, _record(), "done"),
        ({}, _record(matching="OperationalError"), "failed"),
        ({}, _record(findings="OperationalError"), "failed"),
        ({"SUCCEEDED": 1}, _record(), "done"),
        ({"SUCCEEDED": 1, "FAILED": 1}, _record(), "failed"),
        ({"RUNNING": 1}, _record(), "running"),
    ],
)
def test_vuln_match_stage_uses_the_finalize_record(
    by_status: dict[str, int], record: dict[str, Any] | None, expected: str
) -> None:
    stage = _stage("vuln_match", by_status, True, record)
    assert stage["status"] == expected
    assert stage.get("cve_matching") == record


# --------------------------------------------------------------------------- API


@pytest.fixture(scope="module")
def dsn() -> Iterator[str]:
    if not os.environ.get(support.DSN_ENV):
        pytest.skip(f"set {support.DSN_ENV} to run campaign progress tests")
    with support.database() as value:
        yield value


@pytest.fixture(scope="module")
def client(dsn: str) -> TestClient:
    return support.build_app(dsn)[0]


def _new_project(client: TestClient, key: str) -> tuple[str, str]:
    created = client.post(
        f"{support.API}/projects",
        json={
            **support.campaign_body(name=key, targets={"domains": [f"{key}.lab.aegis.test"]}),
            "start_now": True,
        },
        headers={**support.auth(), "Idempotency-Key": f"progress-{key}"},
    )
    assert created.status_code == 201, created.text
    return created.json()["project_id"], created.json()["open_campaign"]["campaign_id"]


def _progress(client: TestClient, campaign_id: str) -> dict[str, Any]:
    response = client.get(f"{support.API}/campaigns/{campaign_id}", headers=support.auth())
    assert response.status_code == 200, response.text
    body = response.json()
    validation.validate("campaign/campaign.v2.schema.json", body)
    progress: dict[str, Any] = body["progress"]
    assert [stage["stage"] for stage in progress["stages"]] == list(STAGES)
    return progress


def _runs(client: TestClient, project_id: str) -> dict[str, dict[str, Any]]:
    response = client.get(f"{support.API}/projects/{project_id}/campaigns", headers=support.auth())
    assert response.status_code == 200, response.text
    return {
        item["campaign"]["campaign_id"]: item["campaign"]
        for item in response.json()["items"]
        if item["kind"] == "campaign"
    }


def _decision(
    conn: psycopg.Connection[Any], campaign_id: str, capability: str, *, denied: bool = False
) -> str:
    policy_version, scope_id, target_id = conn.execute(
        "SELECT c.current_policy_version, c.scope_id, t.target_id"
        "  FROM aegis.campaign c JOIN aegis.campaign_target t USING (scope_id)"
        " WHERE c.campaign_id = %s",
        (campaign_id,),
    ).fetchone() or (None, None, None)
    decision_id = str(uuid7())
    conn.execute(
        "INSERT INTO aegis.policy_decision (decision_id, campaign_id, capability, provider,"
        " targets, input, decision, rule, error, rationale, requested_by, target_refs,"
        " policy_version, scope_id, idempotency_key, trace_id)"
        " VALUES (%s, %s, %s, 'p', '{}', '{}', %s, %s, %s, 'model text must not leak', %s, %s,"
        " %s, %s, %s, %s)",
        (
            decision_id,
            campaign_id,
            capability,
            "denied" if denied else "approved",
            "capability_denied" if denied else None,
            Jsonb({"code": "POLICY_DENIED"}) if denied else None,
            Jsonb({"kind": "module", "id": "M03"}),
            Jsonb([{"seed_id": str(target_id)}]),
            policy_version,
            scope_id,
            decision_id,
            "c" * 32,
        ),
    )
    return decision_id


def _job(conn: psycopg.Connection[Any], campaign_id: str, capability: str, status: str) -> str:
    decision_id = _decision(conn, campaign_id, capability)
    job_id = str(uuid7())
    conn.execute(
        "INSERT INTO aegis.scan_job (job_id, campaign_id, decision_id, capability, provider,"
        " provider_version, adapter_version, image_digest, manifest_sha256, scan_cycle,"
        " job_fingerprint, policy_version, scope_id, input, targets, target_refs, requested_by,"
        " rationale, trace_id, status, error)"
        " SELECT %s, campaign_id, decision_id, capability, provider, '1.0.0', '1.0.0', %s, %s,"
        " %s, %s, policy_version, scope_id, input, targets, target_refs, requested_by,"
        " rationale, trace_id, %s, %s FROM aegis.policy_decision WHERE decision_id = %s",
        (
            job_id,
            "sha256:" + "a" * 64,
            "b" * 64,
            str(uuid7()),
            uuid4().hex,
            status,
            Jsonb({"code": "EXECUTION_TIMEOUT"}) if status == "FAILED" else None,
            decision_id,
        ),
    )
    return job_id


def _asset(conn: psycopg.Connection[Any], campaign_id: str, key: str, job_id: str | None) -> str:
    asset_id = str(uuid7())
    conn.execute(
        "INSERT INTO aegis.asset (asset_id, canonical_key, kind, first_seen, last_seen,"
        " first_job_id, normalization_version)"
        " VALUES (%s, %s, 'domain', now(), now(), %s, 'aegis-norm/1')",
        (asset_id, key, job_id),
    )
    _member(conn, campaign_id, asset_id, job_id)
    return asset_id


def _member(
    conn: psycopg.Connection[Any], campaign_id: str, asset_id: str, job_id: str | None
) -> None:
    conn.execute(
        "INSERT INTO aegis.asset_campaign (asset_id, campaign_id, first_seen, first_job_id)"
        " VALUES (%s, %s, now(), %s)",
        (asset_id, campaign_id, job_id),
    )


def _finding(conn: psycopg.Connection[Any], campaign_id: str, asset_id: str, job_id: str) -> None:
    conn.execute(
        "INSERT INTO aegis.finding (finding_id, fingerprint, asset_id, rule_id, category, title,"
        " status, first_seen, last_seen, first_job_id, first_campaign_id)"
        " VALUES (%s, %s, %s, 'rule', 'exposure', 'rule', 'CANDIDATE', now(), now(), %s, %s)",
        (str(uuid7()), uuid4().hex * 2, asset_id, job_id, campaign_id),
    )


def _ledger(
    conn: psycopg.Connection[Any],
    campaign_id: str,
    kind: str,
    payload: dict[str, Any],
    *,
    minute: int,
) -> None:
    conn.execute(
        "INSERT INTO aegis.campaign_ledger (campaign_id, seq, kind, payload, created_at)"
        " SELECT %s, coalesce(max(seq), 0) + 1, %s, %s, now() + make_interval(mins => %s)"
        "   FROM aegis.campaign_ledger WHERE campaign_id = %s",
        (campaign_id, kind, Jsonb(payload), minute, campaign_id),
    )


@requires_postgres
def test_an_empty_run_is_all_pending_with_zero_counts(client: TestClient) -> None:
    project_id, campaign_id = _new_project(client, "empty")
    progress = _progress(client, campaign_id)
    assert progress == {
        "stages": [
            {
                "stage": stage,
                "status": "pending",
                "jobs_total": 0,
                "jobs_done": 0,
                "jobs_failed": 0,
            }
            for stage in STAGES
        ],
        "blockers_total": 0,
        "policy_denied": 0,
        "new_assets": 0,
        "new_findings": 0,
    }
    assert _runs(client, project_id)[campaign_id]["progress"] == progress


@requires_postgres
def test_a_run_reports_its_stages_counts_and_latest_activity(dsn: str, client: TestClient) -> None:
    project_id, campaign_id = _new_project(client, "full")
    _, other = _new_project(client, "full-other")
    session_id = str(uuid7())
    with psycopg.connect(dsn) as conn:
        recon = _job(conn, campaign_id, "dns.resolve", "SUCCEEDED")
        _job(conn, campaign_id, "dns.enumerate_subdomains", "SUCCEEDED")
        _job(conn, campaign_id, "network.discover_services", "FAILED")
        _job(conn, campaign_id, "network.discover_services", "SUCCEEDED")
        _job(conn, campaign_id, "web.probe_http", "RUNNING")
        _job(conn, campaign_id, "vuln.scan_artifact", "QUEUED")
        _decision(conn, campaign_id, "verify.check", denied=True)
        found = _asset(conn, campaign_id, "dns:new.full.lab.aegis.test", recon)
        # Known before this run: first seen by another run's job, or only declared as a seed.
        other_job = _job(conn, other, "dns.resolve", "SUCCEEDED")
        known = _asset(conn, other, "dns:known.full.lab.aegis.test", other_job)
        _member(conn, campaign_id, known, recon)
        _asset(conn, campaign_id, "dns:seed.full.lab.aegis.test", None)
        _finding(conn, campaign_id, found, recon)
        _finding(conn, other, known, other_job)
        _ledger(conn, campaign_id, "blocker", {"code": "DEPENDENCY_MISSING"}, minute=1)
        _ledger(
            conn,
            campaign_id,
            "blocker",
            {"code": "STEP_LIMIT_REACHED", "session_id": session_id, "detail": "free text"},
            minute=2,
        )

    progress = _progress(client, campaign_id)
    stages = {
        stage["stage"]: (
            stage["status"],
            stage["jobs_total"],
            stage["jobs_done"],
            stage["jobs_failed"],
        )
        for stage in progress["stages"]
    }
    assert stages == {
        "recon": ("done", 2, 2, 0),
        "port_service": ("failed", 2, 1, 1),
        "fingerprint": ("running", 1, 0, 0),
        "vuln_match": ("pending", 1, 0, 0),
        "verification": ("pending", 0, 0, 0),
        "other": ("pending", 0, 0, 0),
    }
    assert progress["blockers_total"] == 2
    assert progress["policy_denied"] == 1
    assert progress["new_assets"] == 1
    assert progress["new_findings"] == 1
    assert progress["current_activity"]["summary"] == "blocker STEP_LIMIT_REACHED"
    assert progress["current_activity"]["session_id"] == session_id
    assert _runs(client, project_id)[campaign_id]["progress"] == progress


@requires_postgres
@pytest.mark.parametrize(
    ("kind", "payload", "summary"),
    [
        ("idle_cycle", {"cycle": 3, "detail": "free text"}, "idle cycle"),
        ("budget", {"sent_tokens": 1}, "budget snapshot"),
    ],
)
def test_current_activity_is_built_from_structured_fields(
    dsn: str, client: TestClient, kind: str, payload: dict[str, Any], summary: str
) -> None:
    _, campaign_id = _new_project(client, f"activity-{kind.replace('_', '-')}")
    with psycopg.connect(dsn) as conn:
        _ledger(conn, campaign_id, kind, payload, minute=1)
    activity = _progress(client, campaign_id)["current_activity"]
    assert activity["summary"] == summary
    assert "session_id" not in activity


@requires_postgres
def test_current_activity_names_a_decision_without_its_rationale(
    dsn: str, client: TestClient
) -> None:
    _, campaign_id = _new_project(client, "activity-decision")
    with psycopg.connect(dsn) as conn:
        _decision(conn, campaign_id, "verify.check", denied=True)
    activity = _progress(client, campaign_id)["current_activity"]
    assert activity["summary"] == "decision verify.check denied capability_denied"


@requires_postgres
def test_a_cancelled_run_skips_what_never_ran(dsn: str, client: TestClient) -> None:
    project_id, campaign_id = _new_project(client, "cancelled")
    with psycopg.connect(dsn) as conn:
        _job(conn, campaign_id, "dns.resolve", "SUCCEEDED")
        _job(conn, campaign_id, "network.discover_services", "CANCELLED")
    cancelled = client.post(
        f"{support.API}/campaigns/{campaign_id}/cancel",
        json={"reason": "stop"},
        headers=support.auth(),
    )
    assert cancelled.status_code == 200, cancelled.text
    progress = _progress(client, campaign_id)
    assert [stage["status"] for stage in progress["stages"]] == ["done"] + ["skipped"] * 5
    assert _runs(client, project_id)[campaign_id]["progress"] == progress


@requires_postgres
def test_the_run_list_costs_the_same_queries_for_one_run_or_three(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    project_id, campaign_id = _new_project(client, "queries")
    statements: list[object] = []
    execute = psycopg.Connection.execute

    def counting(self: Any, query: Any, *args: Any, **kwargs: Any) -> Any:
        statements.append(query)
        return execute(self, query, *args, **kwargs)

    def cost() -> int:
        with monkeypatch.context() as patch:
            patch.setattr(psycopg.Connection, "execute", counting)
            statements.clear()
            _runs(client, project_id)
        return len(statements)

    one = cost()
    for number in (2, 3):
        cancelled = client.post(
            f"{support.API}/campaigns/{campaign_id}/cancel",
            json={"reason": "next"},
            headers=support.auth(),
        )
        assert cancelled.status_code == 200, cancelled.text
        started = client.post(
            f"{support.API}/projects/{project_id}/campaigns",
            headers={**support.auth(), "Idempotency-Key": f"progress-queries-{number}"},
        )
        assert started.status_code == 202, started.text
        campaign_id = started.json()["campaign_id"]
    assert len(_runs(client, project_id)) == 3
    assert cost() == one > 0


@requires_postgres
def test_cve_matching_without_a_job_is_a_done_stage_with_its_counts(
    dsn: str, client: TestClient
) -> None:
    """Item 343: matching runs at finalize, not as a job; the record decides the stage."""
    project_id, campaign_id = _new_project(client, "cvematch")
    with psycopg.connect(dsn) as conn:
        _job(conn, campaign_id, "dns.resolve", "SUCCEEDED")
        conn.execute(
            "INSERT INTO aegis.campaign_cve_matching (campaign_id, candidates, retractions,"
            " findings_created) VALUES (%s, 7, 0, 3)",
            (campaign_id,),
        )
    cancelled = client.post(
        f"{support.API}/campaigns/{campaign_id}/cancel",
        json={"reason": "stop"},
        headers=support.auth(),
    )
    assert cancelled.status_code == 200, cancelled.text
    progress = _progress(client, campaign_id)
    stage = next(item for item in progress["stages"] if item["stage"] == "vuln_match")
    assert stage["status"] == "done"
    assert stage["jobs_total"] == 0
    assert stage["cve_matching"] == _record()  # the newest row only, no error codes
    assert "cve_matching" not in progress["stages"][0]
    assert _runs(client, project_id)[campaign_id]["progress"] == progress


@requires_postgres
def test_a_failed_matching_record_fails_the_stage_and_a_later_clean_one_replaces_it(
    dsn: str, client: TestClient
) -> None:
    _project_id, campaign_id = _new_project(client, "cvefail")
    with psycopg.connect(dsn) as conn:
        conn.execute(
            "INSERT INTO aegis.campaign_cve_matching (campaign_id, matching_error_code,"
            " candidates, retractions, findings_created) VALUES (%s, 'OperationalError', 0, 0, 0)",
            (campaign_id,),
        )
    stage = next(
        item for item in _progress(client, campaign_id)["stages"] if item["stage"] == "vuln_match"
    )
    assert stage["status"] == "failed"
    assert stage["cve_matching"]["matching"] == {
        "status": "failed",
        "error_code": "OperationalError",
    }
    with psycopg.connect(dsn) as conn:
        conn.execute(
            "INSERT INTO aegis.campaign_cve_matching (campaign_id, candidates, retractions,"
            " findings_created) VALUES (%s, 7, 0, 3)",
            (campaign_id,),
        )
    stage = next(
        item for item in _progress(client, campaign_id)["stages"] if item["stage"] == "vuln_match"
    )
    assert stage["cve_matching"] == _record()
    assert stage["status"] == "done"  # finalize ran, so the stage is settled by its record


@requires_postgres
def test_a_run_with_no_matching_record_says_nothing_about_matching(
    dsn: str, client: TestClient
) -> None:
    _project_id, campaign_id = _new_project(client, "cvenone")
    cancelled = client.post(
        f"{support.API}/campaigns/{campaign_id}/cancel",
        json={"reason": "stop"},
        headers=support.auth(),
    )
    assert cancelled.status_code == 200, cancelled.text
    stage = next(
        item for item in _progress(client, campaign_id)["stages"] if item["stage"] == "vuln_match"
    )
    assert stage["status"] == "skipped"
    assert "cve_matching" not in stage
