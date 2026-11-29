#!/usr/bin/env python3
"""`make demo-verify` - G2-B acceptance: a real finding, one approved check, one honest verdict.

Every row this demo verifies is the product's own, produced by the running chain - there is no
INSERT into any product table anywhere here (owner rule 2026-11-29). The finding comes from the
real path on the lab verification pair:

1. `POST /campaigns` seeds the two pair addresses (10.114.53.31 the vulnerable httpd 2.4.49, and
   10.114.53.32 its patched 2.4.51 twin). The scripted lab policy, reading the objective, runs
   naabu (`network.discover_services`) -> fingerprintx (`service.fingerprint`) -> httpx
   (`web.probe_http`) on those addresses; M27 ingests the service assets and the `service.product`
   observation (Apache httpd 2.4.49 on .31).
2. The campaign is paused while the httpx job is in flight: the dispatched job still finishes and
   M27 still ingests it, but the campaign stays non-terminal so its finding can be verified (a
   verification needs an active campaign to dispatch the job - `m26_api/verifications.py`). No
   state is hand-written to reach this; the campaign really ran the chain.
3. The pinned intel slices are synced (M18) and M20's matcher + finding producer run on the
   campaign's own observations: a `cve:CVE-2021-41773` CANDIDATE on service:10.114.53.31:80/tcp
   with its `finding_run`/`finding_source`/evidence and - unlike a hand-seeded row - a real seq 1
   creation transition (the demo asserts the transition exists).
4. The operator route (`POST /findings/{id}/verifications`) builds the job input and M05 signs it;
   on resume M02 dispatches it; M06 runs the pinned Nuclei image on the lab network against the
   positive *and* the patched twin; M21 reads the evidence, applies the decision table and writes
   the `verification_run` row and, only when the twin and the benign path did not reproduce, the
   `CANDIDATE -> VERIFIED` transition. The demo asserts the row, the transition, the event and the
   read model, then that a stale `expected_seq` is refused with 409.

Exit codes: 0 = every check passed, 1 = a check failed (the failing line is printed), 2 = the stack
or the pair is not ready (the message says which command starts it).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import support  # noqa: E402 - the demo scripts' shared helpers, a sibling module

REPO = support.REPO
CHECK_ID = "cve-2021-41773-traversal"
CVE = "CVE-2021-41773"
RULE_ID = f"cve:{CVE}"
POSITIVE_ADDRESS = "10.114.53.31"
TWIN_ADDRESS = "10.114.53.32"
POSITIVE = f"service:{POSITIVE_ADDRESS}:80/tcp"
TWIN = f"service:{TWIN_ADDRESS}:80/tcp"
DISCOVER = "network.discover_services"
FINGERPRINT = "service.fingerprint"
PROBE_HTTP = "web.probe_http"
INTEL_FIXTURES = REPO / "tests/fixtures/intel"
INTEL_VERSION = "2026-11-24"
#: The objective the scripted lab policy reads: it asks for the services/ports and the product
#: behind them, so the address campaign runs the discover -> fingerprint -> probe chain (the same
#: words `make demo-g16c` uses). An address seed has nothing to enumerate or resolve.
OBJECTIVE = (
    "Discover which ports and services the campaign's authorized addresses expose and which "
    "product and version runs behind each service, so the graph links every address to the "
    "software behind it"
)
CAMPAIGN_TIMEOUT = float(os.environ.get("VERIFY_DEMO_CAMPAIGN_TIMEOUT") or 420.0)
VERIFY_TIMEOUT = float(os.environ.get("VERIFY_DEMO_TIMEOUT") or 240.0)
ACTIVE = {"CREATED", "RUNNING", "WAITING", "PAUSED"}


def main(argv: list[str] | None = None) -> int:
    del argv
    support.load_demo_env()
    support.section("0. deployment")
    _require_environment()
    controls = _controls()
    support.line("check", CHECK_ID, "| lab-only | approved in deploy/lab/verify-approvals.json")
    support.line("positive", POSITIVE, "| twin", TWIN)
    support.line("canary sha256", controls["canary"]["content_sha256"][:16] + "…")

    support.section("1. campaign on the pair: naabu -> fingerprintx -> httpx (real chain)")
    campaign_id = support.create_campaign(
        "G2-B verification demo",
        OBJECTIVE,
        targets={"ips": [POSITIVE_ADDRESS, TWIN_ADDRESS]},
    )
    support.line("campaign", campaign_id, "| seeds", POSITIVE_ADDRESS, TWIN_ADDRESS)
    _run_discovery_then_pause(campaign_id)

    support.section("2. intel sync + M20: the real CANDIDATE finding on the positive")
    _sync_intel()
    finding_id, finding_seq = _produce_finding(campaign_id)
    support.line("finding", finding_id, "| rule", RULE_ID, "| status CANDIDATE | seq", finding_seq)

    support.section("3. the operator's checks list")
    checks = support.api(
        "GET", f"/api/v2/findings/{finding_id}/verification-checks", token=support.operator_token()
    )
    available = [item for item in checks["items"] if item["available"]]
    support.require(
        [item["check_id"] for item in available] == [CHECK_ID],
        f"the checks list does not offer exactly {CHECK_ID}: {checks['items']}",
    )
    support.line("available", CHECK_ID, "| class", available[0]["class"])

    support.section("4. request the verification (202, job verify.check)")
    pre_run_seq = _current_sequence(finding_id)
    support.require(
        pre_run_seq == finding_seq,
        f"the finding's sequence moved before the request: {pre_run_seq} != {finding_seq}",
    )
    support.line("expected_seq", pre_run_seq)
    requested = support.api(
        "POST",
        f"/api/v2/findings/{finding_id}/verifications",
        payload={"check_id": CHECK_ID, "expected_seq": pre_run_seq},
        token=support.operator_token(),
        headers={"Idempotency-Key": f"demo-verify-{uuid.uuid4()}"},
    )
    job_id = str(requested["job_id"])
    support.require(requested["capability"] == "verify.check", "the job is not verify.check")
    support.require(requested["status"] in {"QUEUED", "VALIDATING", "DISPATCHED"}, "job status")
    support.line("job", job_id, "|", requested["status"], "| priority", requested.get("priority"))

    support.section("5. resume the campaign: M02 dispatches, M06 runs the pair, M21 decides")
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

    support.section("6. the finding moved, and the evidence is the pair's")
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

    support.section("7. a stale expected_seq is refused (409)")
    # The run above moved the finding from seq 1 (CANDIDATE) to seq 2 (VERIFIED); `pre_run_seq` is
    # therefore stale now. The request route checks the sequence before the campaign/check gates
    # (`m26_api/verifications.py`), so this is a clean optimistic-lock refusal.
    refused = _expect_refusal(
        "POST",
        f"/api/v2/findings/{finding_id}/verifications",
        payload={"check_id": CHECK_ID, "expected_seq": pre_run_seq},
    )
    support.require(refused == 409, f"a stale expected_seq answered {refused}, expected 409")
    support.line("stale expected_seq", pre_run_seq, "-> 409 (the run moved the finding to seq 2)")

    # The campaign that owns the finding is left as the run left it (it completes once M21 has
    # decided the verify job); a re-run creates a fresh campaign and finding on the same pair.
    artifact = support.write_artifact(
        f"verify-demo-{_stamp()}.json",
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
    for name in ("AEGIS_PG_DSN", "AEGIS_OPERATOR_TOKEN", "AEGIS_API_URL"):
        if not os.environ.get(name):
            raise support.DemoError(f"{name} is not set: run `make run-local` first")
    support.require(
        os.environ.get("AEGIS_S3_ENDPOINT") and os.environ.get("AEGIS_S3_BUCKET"),
        "AEGIS_S3_ENDPOINT/AEGIS_S3_BUCKET are not set: run `make run-local` first",
    )
    for feed in ("nvd-slice.json", "kev-slice.json", "epss-slice.csv"):
        support.require((INTEL_FIXTURES / feed).is_file(), f"the intel fixture {feed} is missing")
    profile = os.environ.get("AEGIS_M06_LAB_PROFILE", "")
    support.require(profile, "AEGIS_M06_LAB_PROFILE is empty: `make run-local` exports the lab")
    document = json.loads(Path(profile).read_text(encoding="utf-8"))
    digests = {job["imageDigest"] for job in document.get("jobs", []) if "verify" in job}
    support.require(digests, f"the lab profile {profile} has no `verify` entry: pull this PR's")
    running = subprocess.run(
        ["podman", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, check=True
    ).stdout.split()
    for name in ("aegis-verify-pair-positive", "aegis-verify-pair-twin"):
        support.require(name in running, f"container {name} is not running: `make verify-pair-up`")


def _controls() -> dict[str, Any]:
    path = REPO / "deploy/lab/verify-controls.json"
    document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return document


def _job(connection: Any, campaign_id: str, capability: str) -> dict[str, Any] | None:
    return support.one(
        connection,
        "SELECT job_id, status FROM scan_job WHERE campaign_id = %s AND capability = %s"
        " ORDER BY created_at DESC LIMIT 1",
        (campaign_id, capability),
    )


def _campaign_status(campaign_id: str) -> str:
    body = support.api("GET", f"/api/v2/campaigns/{campaign_id}", token=support.operator_token())
    return str(body.get("status"))


def _run_discovery_then_pause(campaign_id: str) -> None:
    """Let the chain run, pause while httpx is in flight, then wait for its product observation.

    Pausing a RUNNING campaign stops the agent loop (so the campaign cannot complete and strand the
    verification), but the already-dispatched httpx job finishes and M27 ingests it. The pair's
    product observation is therefore produced by the real job, while the campaign stays PAUSED.
    """
    deadline = time.monotonic() + CAMPAIGN_TIMEOUT
    paused = False
    while time.monotonic() < deadline:
        status = _campaign_status(campaign_id)
        if status not in ACTIVE:
            raise support.DemoError(
                f"the campaign is {status} before the httpx job ran (logs: .local/m02-*.log, "
                ".local/m06.log); it must stay active to carry the verification"
            )
        connection = support.pg()
        try:
            discover = _job(connection, campaign_id, DISCOVER)
            fingerprint = _job(connection, campaign_id, FINGERPRINT)
            probe = _job(connection, campaign_id, PROBE_HTTP)
        finally:
            connection.close()
        if not paused and probe is not None and probe["status"] in {"RUNNING", "SUCCEEDED"}:
            support.api(
                "POST",
                f"/api/v2/campaigns/{campaign_id}/pause",
                payload={"reason": "hold the campaign so its finding can be verified"},
                token=support.operator_token(),
            )
            paused = True
            support.line("paused", "while", PROBE_HTTP, probe["job_id"], "is", probe["status"])
        if paused and probe is not None and probe["status"] == "SUCCEEDED":
            if _product_seen(campaign_id):
                support.line("discover", (discover or {}).get("status"))
                support.line("fingerprint", (fingerprint or {}).get("status"))
                support.line("probe_http", probe["status"], "|", POSITIVE, "product observed")
                if _campaign_status(campaign_id) == "PAUSED":
                    return
                raise support.DemoError(
                    "the campaign left PAUSED before the finding could be produced"
                )
        for job in (discover, fingerprint, probe):
            if job is not None and job["status"] in {"FAILED", "CANCELLED"}:
                raise support.DemoError(
                    f"a discovery job ended {job['status']} ({job['job_id']}); logs: .local/m06.log"
                )
        time.sleep(1.0)
    raise support.DemoError(
        f"the pair's product observation did not appear within {CAMPAIGN_TIMEOUT:.0f}s "
        "(logs: .local/m02-worker.log, .local/m02-dispatcher.log, .local/m06.log, .local/m23.log)"
    )


def _product_seen(campaign_id: str) -> bool:
    """True once M27 has recorded a `service.product` observation for the positive asset."""
    connection = support.pg()
    try:
        row = support.one(
            connection,
            "SELECT o.value FROM observation o JOIN asset a ON a.asset_id = o.subject_asset_id"
            " JOIN asset_campaign ac ON ac.asset_id = a.asset_id AND ac.campaign_id = %s"
            " WHERE a.canonical_key = %s AND o.predicate = 'service.product'"
            "   AND o.polarity = 'present' LIMIT 1",
            (campaign_id, POSITIVE),
        )
    finally:
        connection.close()
    return row is not None


def _sync_intel() -> None:
    """Load the pinned NVD/KEV/EPSS slices through the real M18 sync (as `make demo-g16c` does)."""
    from aegis.m18_intel.sync import FeedSync

    sync = FeedSync.from_env()
    slices = (("nvd", "nvd-slice.json"), ("kev", "kev-slice.json"), ("epss", "epss-slice.csv"))
    for feed, name in slices:
        report = sync.sync(
            feed,
            INTEL_VERSION,
            (INTEL_FIXTURES / name).read_bytes(),
            source_uri=name,
            snapshot_at=datetime(2026, 11, 24, 6, 0, tzinfo=UTC),
        )
        support.line("intel", feed, f"records={report.records}", f"written={report.written}")


def _produce_finding(campaign_id: str) -> tuple[str, int]:
    """Run M20's matcher + finding producer on the campaign's observations; return the .31 finding.

    These are the product's own modules (the same `make demo-g16c` drives), not a copy: the
    matcher turns the `service.product` observation of the positive into a `CVE-2021-41773`
    candidate and the producer raises one CANDIDATE finding with evidence and a seq 1 creation
    transition. Nothing is inserted by hand.

    ITEM 102 - WHY THIS IN-PROCESS CALL STAYS (the only demo that keeps it): the product now raises
    findings itself, but only in `finalize_campaign`, i.e. once the campaign is terminal. A dynamic
    verification needs a *non-terminal* campaign to dispatch its `verify.check` job (the request is
    403 on a finished campaign - `m26_api/verifications.py`, 05 §API). So this demo pauses the
    campaign mid-chain and raises the finding here, against the PAUSED campaign, to exercise the
    verification path. The campaign's own finalize would raise the same finding when it completes;
    this call only moves it earlier so the finding exists while the campaign can still dispatch.
    This is a demo-only sequencing limitation of today's product, not a product finding path - it
    is written up for the owner in the item 102 report (operator reality).
    """
    from aegis.m20_vuln.findings import FindingsEngine
    from aegis.m20_vuln.matching import Matcher

    connection = support.pg()
    try:
        match = Matcher(connection).run(campaign_id=campaign_id)
        support.line("matcher", json.dumps(match.as_dict(), sort_keys=True))
        produced = FindingsEngine(connection).run(campaign_id=campaign_id, assess=False)
        support.line("findings", json.dumps(produced.as_dict(), sort_keys=True))
        finding = support.one(
            connection,
            "SELECT f.finding_id::text AS finding_id, f.status, f.transition_seq,"
            " (SELECT count(*) FROM finding_transition t WHERE t.finding_id = f.finding_id"
            "   AND t.seq = 1 AND t.from_status IS NULL AND t.to_status = 'CANDIDATE') AS creation,"
            " (SELECT count(*) FROM finding_run fr WHERE fr.finding_id = f.finding_id) AS runs,"
            " (SELECT count(*) FROM finding_source fs WHERE fs.finding_id = f.finding_id)"
            "   AS sources,"
            " (SELECT count(*) FROM finding_run fr"
            "   JOIN evidence e ON e.evidence_id = fr.evidence_id"
            "   WHERE fr.finding_id = f.finding_id) AS evidence,"
            " f.first_campaign_id::text AS first_campaign_id"
            " FROM finding f JOIN asset a ON a.asset_id = f.asset_id"
            " WHERE a.canonical_key = %s AND f.rule_id = %s",
            (POSITIVE, RULE_ID),
        )
    finally:
        connection.close()
    support.require(
        finding is not None,
        f"the chain raised no {RULE_ID} finding on {POSITIVE}; the httpx probe must have reported "
        "Apache httpd 2.4.49 (check .local/m06.log and the service.product observation)",
    )
    assert finding is not None
    support.require(finding["status"] == "CANDIDATE", f"the finding is {finding['status']}")
    support.require(
        int(finding["transition_seq"]) == 1, f"the finding's seq is {finding['transition_seq']}"
    )
    # The honesty assertion the old hand-seed failed: a legitimately produced finding has its seq 1
    # creation transition, evidence, a finding_run and a finding_source.
    support.require(
        int(finding["creation"]) == 1,
        "the finding has no seq 1 CANDIDATE creation transition (a hand-seeded row would not)",
    )
    support.require(int(finding["evidence"]) >= 1, "the finding has no evidence")
    support.require(int(finding["runs"]) >= 1, "the finding has no finding_run")
    support.require(int(finding["sources"]) >= 1, "the finding has no finding_source")
    support.require(
        str(finding["first_campaign_id"]) == campaign_id,
        "the finding's first_campaign_id is not this campaign",
    )
    support.line(
        "provenance",
        f"creation_seq1={finding['creation']}",
        f"evidence={finding['evidence']}",
        f"runs={finding['runs']}",
        f"sources={finding['sources']}",
    )
    return str(finding["finding_id"]), int(finding["transition_seq"])


def _current_sequence(finding_id: str) -> int:
    """The finding's current transition_seq, as the operator sees it (the history's last seq)."""
    history = support.api(
        "GET", f"/api/v2/findings/{finding_id}/history", token=support.operator_token()
    )
    transitions = history.get("transitions") or []
    return int(transitions[-1]["seq"]) if transitions else 1


def _wait_for_run(finding_id: str, job_id: str) -> dict[str, Any]:
    """The run of *this* job (older runs of the same finding are history, not this request)."""
    deadline = time.monotonic() + VERIFY_TIMEOUT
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
                "SELECT job_id, status, error FROM scan_job WHERE job_id = %s",
                (job_id,),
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
        f"no verification run within {VERIFY_TIMEOUT:.0f}s (job {last.get('job_id')} is "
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
            "  AND payload->>'finding_id' = %s AND payload->>'new_status' = 'VERIFIED'"
            " ORDER BY seq DESC LIMIT 1",
            (finding_id,),
        )
    finally:
        connection.close()
    support.require(event is not None, "no VERIFIED finding.changed.v2 event was published")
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


def _stamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")


if __name__ == "__main__":
    sys.exit(main())
