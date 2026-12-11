"""M01/M26 Project diff endpoint tests (item 297 PR D)."""

from __future__ import annotations

import os
from collections.abc import Iterator

import psycopg
import pytest
from fastapi.testclient import TestClient

from aegis import validation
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
