"""A broker refusal is not target data (item 137 follow-up).

For a plain-HTTP request the broker's deny is delivered as an HTTP 403, and httpx records it as an
application (its own status/headers) - the tool cannot tell it from an origin answer. The runner
does own the fact: the per-job broker audit says the destination was never reached. These tests pin
that the parsed records for a denied destination are dropped before the envelope and the coverage
names the host.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

from aegis.m06_runner import envelope as envelopes
from aegis.m06_runner.job import (
    JobOutcome,
    JobPlan,
    JobRunner,
    _denied_destinations,
    _drop_broker_refusals,
    _refusal_limitations,
)
from aegis.m06_runner.podman import JobLayout
from aegis.m06_runner.values import text
from tests import m06_support
from tests.fakes.evidence_store import FakeEvidenceStore

NAME = "vl-nginx.salingnh.com"
HELD = f"app:http://{NAME}:80"
REAL = f"app:https://{NAME}:443"
SERVICE = "service:172.67.197.23:443/tcp"


def _audit(*, decision: str, host: str = NAME, port: int = 80) -> dict[str, Any]:
    return {
        "decision": decision,
        "reason": "OK" if decision == "allow" else "PORT_NOT_ALLOWED",
        "host": host,
        "port": port,
        "pinned": host if decision == "allow" else None,
    }


def _parsed() -> dict[str, Any]:
    return {
        "assets": [
            {
                "kind": "application",
                "canonical_key": HELD,
                "discovered_from": [SERVICE],
                "confidence": 1.0,
            },
            {
                "kind": "application",
                "canonical_key": REAL,
                "discovered_from": [SERVICE],
                "confidence": 1.0,
            },
        ],
        "observations": [
            {"subject": HELD, "predicate": "http.status", "value": 403, "confidence": 1.0},
            {"subject": REAL, "predicate": "http.status", "value": 200, "confidence": 1.0},
        ],
        "relationships": [
            {"type": "SERVES", "from": SERVICE, "to": HELD, "confidence": 1.0},
            {"type": "SERVES", "from": SERVICE, "to": REAL, "confidence": 1.0},
        ],
        "findings": [],
        "coverage_subjects": [SERVICE],
    }


def test_a_denied_destination_is_removed_with_its_records() -> None:
    """The audit is the only fact that identifies the broker's 403; nothing is guessed."""
    denied = _denied_destinations([_audit(decision="deny"), _audit(decision="allow", port=443)])
    results, labels = _drop_broker_refusals(_parsed(), denied)
    assert labels == [f"{NAME}:80"]
    assert [asset["canonical_key"] for asset in results["assets"]] == [REAL]
    assert {item["subject"] for item in results["observations"]} == {REAL}
    assert results["relationships"] == [
        {"type": "SERVES", "from": SERVICE, "to": REAL, "confidence": 1.0}
    ]
    # The service was targeted (and refused), so it stays the coverage subject.
    assert results["coverage_subjects"] == [SERVICE]
    limitations = _refusal_limitations(labels)
    assert [item["code"] for item in limitations] == ["EGRESS_DENIED"]
    assert f"{NAME}:80" in limitations[0]["message"]
    assert "not target data" in limitations[0]["message"]


def test_an_allowed_destination_keeps_its_records() -> None:
    denied = _denied_destinations([_audit(decision="allow", port=443)])
    results, labels = _drop_broker_refusals(_parsed(), denied)
    assert labels == []
    assert len(results["assets"]) == 2 and _refusal_limitations(labels) == []


def test_the_envelope_carries_the_refusal_limitation_and_no_false_application(
    tmp_path: Path,
) -> None:
    """End to end through `_build_and_submit`: no false app, and coverage names the host."""
    manifest, raw = m06_support.manifest("manifest.httpx.yaml")
    values = {
        "targets": [SERVICE],
        "ports": [443],
        "concurrency": 4,
        "timeout_seconds": 10,
    }
    task = m06_support.task_for_manifest(
        manifest,
        raw,
        network_profile="internet",
        targets=[{"canonical_key": SERVICE}],
        input=values,
        egress_binding={
            "mode": "broker",
            "target_binding": "required",
            "entries": ["172.67.197.23:443"],
            "target_addresses": ["172.67.197.23"],
            "authorized_private_cidrs": [],
        },
    )
    plan = JobPlan(
        job_id=envelopes.new_id(),
        task=task,
        manifest=manifest,
        input=values,
        manifest_bytes=raw,
        task_body=m06_support.body_of(task),
        authorization=m06_support.AUTHORIZATION,
        per_host_rps=2.0,
        per_host_max_connections=2,
    )

    class AuditedRunner:
        def audit_records(self, job_id: str) -> list[dict[str, Any]]:
            return [_audit(decision="deny"), _audit(decision="allow", port=443)]

        def profile_entry(self, kind: str, image_digest: str) -> None:
            return None

    class Parsed:
        result = _parsed()

    layout = JobLayout(tmp_path / "job").create()
    outcome = JobOutcome(job_id=plan.job_id, status="succeeded", parser=cast(Any, Parsed()))
    pipeline = JobRunner(
        cast(Any, AuditedRunner()), FakeEvidenceStore(), key_ring=m06_support.ANY_RING
    )
    pipeline._build_and_submit(plan, layout, outcome, "2026-12-02T00:00:00Z")

    assert outcome.envelope is not None
    assets = [text(asset.canonical_key) for asset in outcome.envelope.results.assets or []]
    assert assets == [REAL]
    subjects = {text(item.subject) for item in outcome.envelope.results.observations or []}
    assert subjects == {REAL}
    coverage = outcome.envelope.coverage
    assert coverage.complete is False
    messages = [limitation.message or "" for limitation in coverage.limitations or []]
    assert any(f"{NAME}:80" in message and "not target data" in message for message in messages)
