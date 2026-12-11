"""M01/M26 Project-over-Campaign API tests (item 297 PR B)."""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from tests import campaign_support as support

requires_postgres = pytest.mark.skipif(
    not os.environ.get(support.DSN_ENV),
    reason=f"set {support.DSN_ENV} to run project API tests",
)


@pytest.fixture(scope="module")
def dsn() -> Iterator[str]:
    if not os.environ.get(support.DSN_ENV):
        pytest.skip(f"set {support.DSN_ENV} to run project API tests")
    with support.database() as value:
        yield value


@pytest.fixture(scope="module")
def client(dsn: str) -> Iterator[TestClient]:
    from aegis.m26_api.activity import register as register_activity
    from aegis.m26_api.app import create_app
    from aegis.m26_api.campaigns import register as register_campaigns
    from aegis.m26_api.jobs import build_job_service, install_job_service
    from aegis.m26_api.jobs import register as register_jobs
    from aegis.m26_api.operator import TokenAuthenticator
    from aegis.m26_api.projects import register as register_projects
    from aegis.m26_api.registry import RouterRegistry

    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("AEGIS_ALLOW_DEV_SIGNING_KEY", "1")
        registry = RouterRegistry()
        register_projects(registry)
        register_campaigns(registry)
        register_jobs(registry)
        register_activity(registry)
        app = create_app(
            registry,
            operator_authenticator=TokenAuthenticator(support.operator_tokens()),
            database_dsn=dsn,
        )
        install_job_service(app, build_job_service(dsn))
        yield TestClient(app)


def _project_body(**overrides: object) -> dict[str, object]:
    body = support.campaign_body(**overrides)
    body.setdefault("start_now", True)
    return body


@requires_postgres
def test_post_campaigns_is_removed(client: TestClient) -> None:
    resp = client.post(
        f"{support.API}/campaigns",
        json=support.campaign_body(),
        headers={**support.auth(), "Idempotency-Key": "cutover-removed-1"},
    )
    assert resp.status_code == 405


@requires_postgres
def test_project_lifecycle_versions_schedule_and_close(client: TestClient) -> None:
    created = client.post(
        f"{support.API}/projects",
        json=_project_body(
            name="Project Alpha",
            schedule={"kind": "daily", "timezone": "UTC", "at": "02:00"},
            on_expiry="skip_new_runs",
            start_now=False,
        ),
        headers={**support.auth(), "Idempotency-Key": "proj-create-1"},
    )
    assert created.status_code == 201, created.text
    proj = created.json()
    pid = proj["project_id"]
    assert proj["status"] == "ACTIVE"
    assert proj["target_version"] == 1
    assert proj["policy_version"] == 1
    assert proj["schedule_version"] == 1
    assert proj["open_campaign"] is None
    assert proj["max_cost_per_day_usd"] is not None

    # Preview returns 5 future fires.
    preview = client.get(f"{support.API}/projects/{pid}/schedule/preview", headers=support.auth())
    assert preview.status_code == 200
    assert len(preview.json()["next_fires"]) == 5

    # List projects.
    listed = client.get(f"{support.API}/projects", headers=support.auth())
    assert listed.status_code == 200
    assert any(item["project_id"] == pid for item in listed.json()["items"])

    # PATCH name and on_expiry.
    patched = client.patch(
        f"{support.API}/projects/{pid}",
        json={"name": "Project Alpha v2", "on_expiry": "cancel_active"},
        headers=support.auth(),
    )
    assert patched.status_code == 200
    assert patched.json()["name"] == "Project Alpha v2"
    assert patched.json()["on_expiry"] == "cancel_active"

    # Update targets -> version 2.
    upd_targets = client.post(
        f"{support.API}/projects/{pid}/targets",
        json={"targets": {"domains": ["beta.lab.aegis.test"]}},
        headers={**support.auth(), "Idempotency-Key": "proj-targets-1"},
    )
    assert upd_targets.status_code == 200
    assert upd_targets.json()["target_version"] == 2

    # Pause refuses startProjectCampaign with project_not_active.
    paused = client.post(
        f"{support.API}/projects/{pid}/pause",
        json={"reason": "maintenance"},
        headers=support.auth(),
    )
    assert paused.status_code == 200
    assert paused.json()["status"] == "PAUSED"

    refused_paused = client.post(
        f"{support.API}/projects/{pid}/campaigns",
        headers={**support.auth(), "Idempotency-Key": "proj-start-paused"},
    )
    assert refused_paused.status_code == 409
    assert refused_paused.json()["rule"] == "project_not_active"

    # Resume -> start campaign -> second start refused with project_run_active.
    resumed = client.post(
        f"{support.API}/projects/{pid}/resume",
        json={"reason": "done"},
        headers=support.auth(),
    )
    assert resumed.status_code == 200
    assert resumed.json()["status"] == "ACTIVE"

    started = client.post(
        f"{support.API}/projects/{pid}/campaigns",
        headers={**support.auth(), "Idempotency-Key": "proj-start-1"},
    )
    assert started.status_code == 202, started.text
    camp = started.json()
    assert camp["project_id"] == pid
    assert camp["project_target_version"] == 2
    assert camp["run_no"] == 1
    assert camp["trigger"] == "manual"

    refused_active = client.post(
        f"{support.API}/projects/{pid}/campaigns",
        headers={**support.auth(), "Idempotency-Key": "proj-start-2"},
    )
    assert refused_active.status_code == 409
    assert refused_active.json()["rule"] == "project_run_active"

    # Update policy with apply_to_open_campaign=True bumps both project and open campaign.
    new_policy = support.campaign_body()["policy"]
    new_policy["max_parallel_jobs"] = 5
    upd_pol = client.post(
        f"{support.API}/projects/{pid}/policy",
        json={"policy": new_policy, "apply_to_open_campaign": True},
        headers={**support.auth(), "Idempotency-Key": "proj-policy-1"},
    )
    assert upd_pol.status_code == 200
    assert upd_pol.json()["policy_version"] == 2

    # List campaigns filtered by project_id, and listProjectCampaigns.
    by_proj = client.get(f"{support.API}/campaigns?project_id={pid}", headers=support.auth())
    assert by_proj.status_code == 200
    assert len(by_proj.json()["items"]) == 1

    runs = client.get(f"{support.API}/projects/{pid}/campaigns", headers=support.auth())
    assert runs.status_code == 200
    assert len(runs.json()["items"]) == 1
    assert runs.json()["items"][0]["kind"] == "campaign"

    # GET /jobs?project_id=... works, and missing/both returns 400.
    jobs_proj = client.get(f"{support.API}/jobs?project_id={pid}", headers=support.auth())
    assert jobs_proj.status_code == 200
    assert client.get(f"{support.API}/jobs", headers=support.auth()).status_code == 400
    assert (
        client.get(
            f"{support.API}/jobs?project_id={pid}&campaign_id={camp['campaign_id']}",
            headers=support.auth(),
        ).status_code
        == 400
    )

    # Invalid close body is rejected with 400.
    bad_close = client.post(
        f"{support.API}/projects/{pid}/close",
        json={"reason": "finished", "extra": 1},
        headers={**support.auth(), "Idempotency-Key": "proj-close-bad"},
    )
    assert bad_close.status_code == 400

    # Close project cancels open campaign with 'project_closed' and keeps user reason on project.
    closed = client.post(
        f"{support.API}/projects/{pid}/close",
        json={"reason": "finished"},
        headers={**support.auth(), "Idempotency-Key": "proj-close-1"},
    )
    assert closed.status_code == 200
    assert closed.json()["status"] == "CLOSED"
    assert closed.json()["status_reason"] == "finished"
    assert closed.json()["closed_at"] is not None

    c_after = client.get(
        f"{support.API}/campaigns/{camp['campaign_id']}", headers=support.auth()
    ).json()
    assert c_after["status"] == "CANCELLED"
    assert c_after["status_reason"] == "project_closed"

    # Repeated close with a new Idempotency-Key returns 200 (idempotent).
    closed_again = client.post(
        f"{support.API}/projects/{pid}/close",
        json={"reason": "finished"},
        headers={**support.auth(), "Idempotency-Key": "proj-close-2"},
    )
    assert closed_again.status_code == 200
    assert closed_again.json()["status"] == "CLOSED"

    after_close = client.patch(
        f"{support.API}/projects/{pid}",
        json={"name": "Nope"},
        headers=support.auth(),
    )
    assert after_close.status_code == 409
    assert after_close.json()["rule"] == "project_closed"


@requires_postgres
def test_expired_internet_authorization_refuses_start(client: TestClient) -> None:
    body = support.campaign_body(
        targets={"domains": ["app.lab.aegis.test"]},
        policy={
            "network_profile": "internet",
            "max_parallel_jobs": 2,
            "max_duration_hours": 4,
            "authorization": {
                "owner": "owner",
                "reference": "item-297",
                "date": "2026-01-01",
                "valid_until": "2026-01-10",
                "authorized_suffixes": ["lab.aegis.test"],
            },
        },
    )
    body["start_now"] = True
    resp = client.post(
        f"{support.API}/projects",
        json=body,
        headers={**support.auth(), "Idempotency-Key": "proj-expired-auth-1"},
    )
    assert resp.status_code == 403, resp.text
    assert resp.json()["code"] == "POLICY_DENIED"
    assert resp.json()["rule"] == "authorization_expired"


@requires_postgres
def test_project_exclusions_are_versioned_and_a_job_refusal_is_visible(
    client: TestClient, dsn: str
) -> None:
    from aegis.m05_registry.registry import PostgresManifestRegistry
    from tests.db_support import connect

    project = client.post(
        f"{support.API}/projects",
        json=_project_body(
            name="Exclusions",
            targets={"domains": ["excluded.example.test"]},
            policy=support.policy(network_profile="lab"),
        ),
        headers={**support.auth(), "Idempotency-Key": "exclusions-create"},
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["project_id"]
    campaign_id = project.json()["open_campaign"]["campaign_id"]
    policy = support.policy(
        network_profile="lab", scope_exclusions={"hosts": ["excluded.example.test"]}
    )
    updated = client.post(
        f"{support.API}/projects/{project_id}/policy",
        json={"policy": policy, "apply_to_open_campaign": True},
        headers={**support.auth(), "Idempotency-Key": "exclusions-policy"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["policy_version"] == 2
    registry = PostgresManifestRegistry(lambda: connect(dsn))
    from aegis.common.repo import repository_root

    registry.register(
        (repository_root() / "contracts/fixtures/valid/manifest.dnsx.yaml").read_bytes(),
        registered_by={"kind": "module", "id": "M05"},
    )
    refused = client.post(
        f"{support.API}/jobs",
        json={
            "campaign_id": campaign_id,
            "capability": "dns.resolve",
            "input": {"targets": ["excluded.example.test"]},
            "rationale": "scope check",
        },
        headers={**support.auth(), "Idempotency-Key": "exclusions-job"},
    )
    assert refused.status_code == 403, refused.text
    assert refused.json()["code"] == "OUT_OF_SCOPE"
    activity = client.get(f"{support.API}/campaigns/{campaign_id}/activity", headers=support.auth())
    assert activity.status_code == 200, activity.text
    decisions = [row for row in activity.json()["items"] if row["kind"] == "decision"]
    assert len(decisions) == 1
    assert decisions[0]["reason"] == {"code": "OUT_OF_SCOPE", "rule": "TARGET_EXCLUDED"}
    with connect(dsn) as connection:
        policies = connection.execute(
            "SELECT policy_version, policy FROM policy_snapshot"
            " WHERE campaign_id = %s ORDER BY created_at",
            (campaign_id,),
        ).fetchall()
        assert len(policies) == 2
        assert "scope_exclusions" not in policies[0][1]
        assert policies[1][1]["scope_exclusions"] == policy["scope_exclusions"]
        assert decisions[0]["policy_version"] == policies[1][0]
        assert (
            connection.execute(
                "SELECT 1 FROM scan_job WHERE campaign_id = %s", (campaign_id,)
            ).fetchone()
            is None
        )


@requires_postgres
def test_legacy_host_field_is_rejected_on_create_and_both_policy_writes(client: TestClient) -> None:
    legacy = support.policy(network_profile="lab", target_denylist=["old.example"])
    auth = support.auth()
    invalid = client.post(
        f"{support.API}/projects",
        json=_project_body(name="Legacy write", policy=legacy),
        headers={**auth, "Idempotency-Key": "legacy-roE-create"},
    )
    assert invalid.status_code == 400, invalid.text
    created = client.post(
        f"{support.API}/projects",
        json=_project_body(name="Writable scope", policy=support.policy(network_profile="lab")),
        headers={**auth, "Idempotency-Key": "scope-roE-create"},
    )
    assert created.status_code == 201, created.text
    project = created.json()
    for resource, entity, body in (
        ("projects", project["project_id"], {"policy": legacy}),
        (
            "campaigns",
            project["open_campaign"]["campaign_id"],
            {"policy": legacy, "reason": "check the retired field"},
        ),
    ):
        result = client.post(
            f"{support.API}/{resource}/{entity}/policy",
            json=body,
            headers={**auth, "Idempotency-Key": f"legacy-roE-{resource}"},
        )
        assert result.status_code == 400, result.text
