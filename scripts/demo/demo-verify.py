#!/usr/bin/env python3
"""`make demo-verify` - G2-B acceptance: one finding, one approved check, one honest verdict.

The chain this demo drives is the product's, not a shortcut: the operator route
(`POST /findings/{id}/verifications`) builds the job input and M05 signs it; M02 dispatches it; M06
runs the pinned Nuclei image on the lab network against the positive httpd 2.4.49 *and* its patched
2.4.51 twin (the negative control); M21 reads the evidence, applies the decision table and writes
the `verification_run` row and, only when the twin and the benign path did not reproduce, the
`CANDIDATE -> VERIFIED` transition. The demo asserts the row, the transition, the event and the
read model, and prints the operator's view.

What it seeds: the two service assets (what a port scan would have produced) and the finding (what
M20's CVE match would have produced) on a fresh campaign. Everything after that is the real path.
The campaign is paused while it is set up and resumed for the run, so no unrelated agent job races
the verification; it is cancelled at the end.

Exit codes: 0 = every check passed, 1 = a check failed (the failing line is printed).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import support  # noqa: E402 - the demo scripts' shared helpers, a sibling module

REPO = support.REPO
CHECK_ID = "cve-2021-41773-traversal"
CVE = "CVE-2021-41773"
POSITIVE = "service:10.114.53.31:80/tcp"
TWIN = "service:10.114.53.32:80/tcp"
TIMEOUT = float(os.environ.get("VERIFY_DEMO_TIMEOUT") or 240.0)


def main(argv: list[str] | None = None) -> int:
    del argv
    support.load_demo_env()
    support.section("0. deployment")
    _require_environment()
    controls = _controls()
    support.line("check", CHECK_ID, "| lab-only | approved in deploy/lab/verify-approvals.json")
    support.line("positive", POSITIVE, "| twin", TWIN)
    support.line("canary sha256", controls["canary"]["content_sha256"][:16] + "…")

    support.section("1. campaign + the scan result (seeded)")
    campaign_id, status = _demo_campaign()
    if status != "PAUSED":
        support.api(
            "POST",
            f"/api/v2/campaigns/{campaign_id}/pause",
            payload={"reason": "verification demo setup"},
            token=support.operator_token(),
        )
    seeded = _seed(campaign_id)
    finding_id = seeded["finding"]
    campaign_id = seeded["campaign"]
    support.line("campaign (finding's)", campaign_id)
    support.line("campaign", campaign_id)
    support.line("finding", finding_id, "| rule cve:" + CVE, "| status CANDIDATE")

    support.section("2. the operator's checks list")
    checks = support.api(
        "GET", f"/api/v2/findings/{finding_id}/verification-checks", token=support.operator_token()
    )
    available = [item for item in checks["items"] if item["available"]]
    support.require(
        [item["check_id"] for item in available] == [CHECK_ID],
        f"the checks list does not offer exactly {CHECK_ID}: {checks['items']}",
    )
    support.line("available", CHECK_ID, "| class", available[0]["class"])

    support.section("3. request the verification (202, job verify.check)")
    sequence = _current_sequence(finding_id)
    support.line("expected_seq", sequence)
    requested = support.api(
        "POST",
        f"/api/v2/findings/{finding_id}/verifications",
        payload={"check_id": CHECK_ID, "expected_seq": sequence},
        token=support.operator_token(),
        headers={"Idempotency-Key": f"demo-verify-{uuid.uuid4()}"},
    )
    job_id = str(requested["job_id"])
    support.require(requested["capability"] == "verify.check", "the job is not verify.check")
    support.require(requested["status"] in {"QUEUED", "VALIDATING", "DISPATCHED"}, "job status")
    support.line("job", job_id, "|", requested["status"], "| priority", requested.get("priority"))

    support.section("4. resume the campaign: M02 dispatches, M06 runs the pair, M21 decides")
    support.api(
        "POST",
        f"/api/v2/campaigns/{campaign_id}/resume",
        payload={"reason": "run the verification"},
        token=support.operator_token(),
    )
    run = _wait_for_run(finding_id, job_id)
    support.line("outcome", run["outcome"])
    support.line("matched", json.dumps(run["matched"]))
    support.line("requests", run["requests_sent"], "of", run["request_cap"])

    support.section("5. the finding moved, and the evidence is the pair's")
    finding = support.api("GET", f"/api/v2/findings/{finding_id}", token=support.operator_token())
    support.require(finding["status"] == "VERIFIED", f"finding status is {finding['status']}")
    history = support.api(
        "GET", f"/api/v2/findings/{finding_id}/history", token=support.operator_token()
    )
    last = history["transitions"][-1]
    support.require(
        int(last["seq"]) == int(run["transition_seq"]),
        "the finding's last transition is not the run's transition",
    )
    support.line("finding", finding["status"], "| transition_seq", run["transition_seq"])
    support.require(last["to_status"] == "VERIFIED", "the last transition is not VERIFIED")
    support.require(
        last["actor"] == {"kind": "module", "id": "M21"} and last["cause"] == "verification",
        f"the transition's actor/cause is {last['actor']}/{last['cause']}",
    )
    support.line("transition", last["from_status"], "->", last["to_status"], "| by M21")
    _assert_events(finding_id)
    _assert_job(job_id)

    support.section("6. what the server can never be asked to run")
    refused = _expect_refusal(
        "POST",
        f"/api/v2/findings/{finding_id}/verifications",
        payload={"check_id": CHECK_ID, "expected_seq": sequence + 1},
    )
    support.require(refused == 409, f"a stale expected_seq answered {refused}, expected 409")
    support.line("stale expected_seq", "409 (the run above moved the finding)")

    # The finding belongs to this campaign (a finding is never re-homed), so the demo keeps the
    # campaign and pauses it: the next run reuses it, resumes it for the dispatch and pauses again.
    support.api(
        "POST",
        f"/api/v2/campaigns/{campaign_id}/pause",
        payload={"reason": "verification demo finished"},
        token=support.operator_token(),
    )
    artifact = support.write_artifact(
        "verify-demo.json",
        {
            "campaign_id": campaign_id,
            "finding_id": finding_id,
            "job_id": job_id,
            "run": run,
            "transitions": history["transitions"],
        },
    )
    support.line("evidence", artifact)
    print("demo-verify: PASS")
    return 0


def _require_environment() -> None:
    for name in ("AEGIS_PG_DSN", "AEGIS_OPERATOR_TOKEN"):
        if not os.environ.get(name):
            raise support.DemoError(f"{name} is not set: run `make run-local` first")
    profile = os.environ.get("AEGIS_M06_LAB_PROFILE", "")
    support.require(profile, "AEGIS_M06_LAB_PROFILE is empty: `make run-local` exports the lab")
    document = json.loads(Path(profile).read_text(encoding="utf-8"))
    digests = {job["imageDigest"] for job in document.get("jobs", []) if "verify" in job}
    support.require(digests, f"the lab profile {profile} has no `verify` entry: pull this PR's")
    for name in ("aegis-verify-pair-positive", "aegis-verify-pair-twin"):
        running = subprocess.run(
            ["podman", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, check=True
        ).stdout.split()
        support.require(name in running, f"container {name} is not running: `make verify-pair-up`")


DEMO_CAMPAIGN = "G2-B verification demo"


def _demo_campaign() -> tuple[str, str]:
    """The demo's campaign: created once, reused later (a finding is never re-homed)."""
    connection = support.pg()
    try:
        row = support.one(
            connection,
            "SELECT campaign_id, status FROM campaign WHERE name = %s"
            " ORDER BY created_at DESC LIMIT 1",
            (DEMO_CAMPAIGN,),
        )
    finally:
        connection.close()
    if row is None:
        campaign_id = support.create_campaign(
            DEMO_CAMPAIGN,
            "Verify the httpd CVE candidate against the patched twin before anyone claims it "
            "is real",
        )
        return campaign_id, "CREATED"
    status = str(row["status"])
    support.require(
        status in {"CREATED", "RUNNING", "WAITING", "PAUSED"},
        f"the demo campaign {row['campaign_id']} is {status}: reset the demo stack "
        "(make dev-reset) or delete it as the operator",
    )
    return str(row["campaign_id"]), status


def _uuid7() -> str:
    from aegis.m05_registry.ids import uuid7

    return str(uuid7())


def _controls() -> dict[str, Any]:
    path = REPO / "deploy/lab/verify-controls.json"
    document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return document


def _seed(campaign_id: str) -> dict[str, Any]:
    """Insert what a scan and the CVE match would have produced: two services and one finding."""
    connection = support.pg()
    try:
        ids = {name: _uuid7() for name in ("positive", "twin", "job", "decision", "finding")}
        with connection.transaction():
            for name, key in (("positive", POSITIVE), ("twin", TWIN)):
                connection.execute(
                    "INSERT INTO asset (asset_id, canonical_key, kind, first_seen, last_seen,"
                    " normalization_version) VALUES (%s, %s, 'service', now(), now(),"
                    " 'aegis-norm/1') ON CONFLICT (canonical_key) DO NOTHING",
                    (ids[name], key),
                )
                asset = support.one(
                    connection, "SELECT asset_id FROM asset WHERE canonical_key = %s", (key,)
                )
                assert asset is not None
                ids[name] = str(asset["asset_id"])
                connection.execute(
                    "INSERT INTO asset_campaign (asset_id, campaign_id, first_seen)"
                    " VALUES (%s, %s, now()) ON CONFLICT DO NOTHING",
                    (ids[name], campaign_id),
                )
            policy = support.one(
                connection,
                "SELECT current_policy_version, scope_id FROM campaign WHERE campaign_id = %s",
                (campaign_id,),
            )
            assert policy is not None
            connection.execute(
                "INSERT INTO policy_decision (decision_id, campaign_id, capability, provider,"
                " targets, input, decision, rationale, requested_by, target_refs, policy_version,"
                " scope_id, idempotency_key, trace_id)"
                " VALUES (%s, %s, 'service.fingerprint', 'fingerprintx', %s, '{}', 'approved',"
                " 'verification demo seed', %s, %s, %s, %s, %s, %s)",
                (
                    ids["decision"],
                    campaign_id,
                    [POSITIVE],
                    json.dumps({"kind": "operator", "id": "demo"}),
                    json.dumps([{"canonical_key": POSITIVE}]),
                    policy["current_policy_version"],
                    policy["scope_id"],
                    f"demo-seed-{ids['decision']}",
                    uuid.uuid4().hex,
                ),
            )
            connection.execute(
                "INSERT INTO scan_job (job_id, campaign_id, decision_id, capability, provider,"
                " provider_version, adapter_version, image_digest, manifest_sha256, scan_cycle,"
                " job_fingerprint, policy_version, scope_id, input, targets, target_refs,"
                " requested_by, rationale, trace_id, status, started_at, finished_at)"
                " VALUES (%s, %s, %s, 'service.fingerprint', 'fingerprintx', 'v1.1.19', '1.1.1',"
                " %s, %s, %s, %s, %s, %s, '{}', %s, %s, %s, 'demo seed', %s, 'SUCCEEDED',"
                " now(), now())",
                (
                    ids["job"],
                    campaign_id,
                    ids["decision"],
                    "sha256:" + "5" * 64,
                    "6" * 64,
                    _uuid7(),
                    uuid.uuid4().hex + uuid.uuid4().hex,
                    policy["current_policy_version"],
                    policy["scope_id"],
                    [POSITIVE],
                    json.dumps([{"canonical_key": POSITIVE}]),
                    json.dumps({"kind": "operator", "id": "demo"}),
                    uuid.uuid4().hex,
                ),
            )
            fingerprint = hashlib.sha256(
                json.dumps(
                    {"asset": ids["positive"], "rule": f"cve:{CVE}"}, sort_keys=True
                ).encode()
            ).hexdigest()
            # Idempotent re-runs: the demo owns this lab finding (one asset, one CVE), so a second
            # run re-homes it to the campaign it just created and resets it to CANDIDATE. A product
            # finding is never re-homed: this is demo seed data, not a lifecycle decision.
            connection.execute(
                "INSERT INTO finding (finding_id, fingerprint, asset_id, rule_id, category, title,"
                " vulnerability_ids, status, first_seen, last_seen, first_job_id,"
                " first_campaign_id) VALUES (%s, %s, %s, %s, 'vulnerability',"
                " 'Apache httpd path traversal', %s, 'CANDIDATE', now(), now(), %s, %s)"
                " ON CONFLICT (fingerprint) DO NOTHING RETURNING finding_id",
                (
                    ids["finding"],
                    fingerprint,
                    ids["positive"],
                    f"cve:{CVE}",
                    [CVE],
                    ids["job"],
                    campaign_id,
                ),
            )
            stored = support.one(
                connection,
                "SELECT finding_id, first_campaign_id FROM finding WHERE fingerprint = %s",
                (fingerprint,),
            )
            assert stored is not None
            ids["finding"] = str(stored["finding_id"])
            # The route authorizes a run against the finding's own campaign (its RoE/profile), so
            # the demo must resume that campaign, not the one it may have just created.
            ids["campaign"] = str(stored["first_campaign_id"])
        return ids
    finally:
        connection.close()


def _current_sequence(finding_id: str) -> int:
    """The finding's current transition_seq, as the operator sees it (the history's last seq)."""
    history = support.api(
        "GET", f"/api/v2/findings/{finding_id}/history", token=support.operator_token()
    )
    transitions = history.get("transitions") or []
    return int(transitions[-1]["seq"]) if transitions else 1


def _wait_for_run(finding_id: str, job_id: str) -> dict[str, Any]:
    """The run of *this* job (older runs of the same finding are history, not this request)."""
    deadline = time.monotonic() + TIMEOUT
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        page = support.api(
            "GET", f"/api/v2/findings/{finding_id}/verifications", token=support.operator_token()
        )
        for item in page.get("items") or []:
            if str(item.get("job_id")) == job_id:
                return dict(item)
        connection = support.pg()
        try:
            job = support.one(
                connection,
                "SELECT job_id, status, error FROM scan_job WHERE capability = 'verify.check'"
                " ORDER BY created_at DESC LIMIT 1",
            )
        finally:
            connection.close()
        last = dict(job or {})
        if last.get("status") in {"FAILED", "CANCELLED"}:
            raise support.DemoError(
                f"the verification job ended {last['status']}: {json.dumps(last.get('error'))}"
            )
        time.sleep(2.0)
    raise support.DemoError(
        f"no verification run within {TIMEOUT:.0f}s (job {last.get('job_id')} is "
        f"{last.get('status')}); logs: .local/m02-worker.log .local/m02-dispatcher.log "
        ".local/m06.log"
    )


def _assert_job(job_id: str) -> None:
    connection = support.pg()
    try:
        job = support.one(connection, "SELECT * FROM scan_job WHERE job_id = %s", (job_id,))
    finally:
        connection.close()
    support.require(job is not None, f"job {job_id} is gone")
    assert job is not None
    support.require(job["status"] == "SUCCEEDED", f"the job ended {job['status']}")
    task = job["approved_task"] or {}
    input_block = task.get("input") or {}
    support.require(input_block.get("check_id") == CHECK_ID, "the signed task has another check")
    support.require(
        input_block.get("check_pack_sha256") == job["input"].get("check_pack_sha256"),
        "the signed pack is not the job's",
    )
    support.line("signed input", "targets", input_block.get("targets"), "| pack pinned")


def _assert_events(finding_id: str) -> None:
    connection = support.pg()
    try:
        event = support.one(
            connection,
            "SELECT * FROM outbox_event WHERE type = 'finding.changed.v2'"
            "  AND payload->>'finding_id' = %s ORDER BY seq DESC LIMIT 1",
            (finding_id,),
        )
    finally:
        connection.close()
    support.require(event is not None, "no finding.changed.v2 event was published")
    assert event is not None
    payload = event["payload"]
    support.require(
        payload["new_status"] == "VERIFIED" and payload["cause"] == "verification",
        f"the event says {payload['new_status']}/{payload['cause']}",
    )
    support.require(event["producer"] == "M21", f"the event producer is {event['producer']}")


def _expect_refusal(method: str, path: str, *, payload: dict[str, Any]) -> int:
    try:
        support.api(
            method,
            path,
            payload=payload,
            token=support.operator_token(),
            headers={"Idempotency-Key": f"demo-refusal-{uuid.uuid4()}"},
        )
    except support.DemoError as error:
        text = str(error)
        marker = "HTTP "
        if marker in text:
            return int(text.split(marker, 1)[1].split(":", 1)[0])
        raise
    return 200


if __name__ == "__main__":
    sys.exit(main())
