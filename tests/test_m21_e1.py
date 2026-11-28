"""The E1 config-verify oracles replayed over the recorded lab evidence (G2-B, slice S4).

The fixtures under `tests/fixtures/verify/e1/` are the verifier's recorded JSON from the feasibility
lab (expired/self-signed certificates, a TLS 1.0 endpoint with TLS 1.3-only and TLS 1.2-only
controls, a version-disclosing nginx with a `server_tokens off` twin and a different-version
benign, and a directory listing with the canary file name). `build_results.py` turns them into the
provider's raw documents (the sha256 is pinned in `index.json`); this test runs the adapter's
`result_document` and M21's oracles over them.

What it pins: each recorded case verifies only with both controls negative; a control that shows the
same condition makes the run INCONCLUSIVE; a target without the condition is NOT_REPRODUCED (never
a fix); and the same observation on the internet is OBSERVED, never VERIFIED (§8.2 row 5).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from adapters.m21.config_verify.parser import result_document
from aegis.common.verification import load_checks
from aegis.m21_verify import oracle
from aegis.m21_verify.result import load_result

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "verify"
CASES = {
    "certificate-expired": "VERIFIED",
    "certificate-self-signed": "VERIFIED",
    "tls-deprecated": "VERIFIED",
    "version-header": "VERIFIED",
    "directory-listing": "VERIFIED",
}


def _index() -> dict[str, Any]:
    index: dict[str, Any] = json.loads((FIXTURES / "index.json").read_text(encoding="utf-8"))
    return index


def _meta(name: str) -> dict[str, Any]:
    meta: dict[str, Any] = _index()["e1"][f"e1-result/{name}.json"]
    return meta


def _raw(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(
        (FIXTURES / "e1-result" / f"{name}.json").read_text(encoding="utf-8")
    )
    return document


def _task(name: str, raw: dict[str, Any] | None = None) -> dict[str, Any]:
    raw = _raw(name) if raw is None else raw
    controls = [
        {"role": target["role"], "target": f"service:{target['address']}:{target['port']}/tcp"}
        for target in raw["targets"][1:]
    ]
    return {
        "provider": "config-verify",
        "provider_version": "v1.0.0",
        "image_digest": "sha256:" + "5" * 64,
        "input": {
            "check_id": raw["check_id"],
            "check_pack_sha256": "0" * 64,
            "request_cap": 12 if raw["check_id"] == "config.tls.protocol" else 3,
            "expected_seq": 1,
            "targets": [
                f"service:{raw['targets'][0]['address']}:{raw['targets'][0]['port']}/tcp",
                *[control["target"] for control in controls],
            ],
            "ports": [target["port"] for target in raw["targets"]],
            "controls": controls,
        },
    }


def _document(name: str) -> Any:
    raw = (FIXTURES / "e1-result" / f"{name}.json").read_bytes()
    return load_result(json.dumps(result_document(raw, _task(name))).encode())


def _name_sha(name: str) -> str:
    files = _raw(name)["targets"][0]["observed"].get("files") or ["aegis-canary.txt"]
    return hashlib.sha256(files[0].encode()).hexdigest()


def _expectation(name: str, *, profile: str = "lab", **overrides: Any) -> oracle.Expectation:
    raw = _raw(name)
    meta = _meta(name)
    check = load_checks().by_id(raw["check_id"])
    assert check is not None
    roles = [
        oracle.RoleTarget(target["role"], target["address"], target["port"])
        for target in raw["targets"]
    ]
    controls = tuple(role for role in roles if role.role != "positive")
    facts = meta.get("finding") or {}
    return oracle.Expectation(
        check=check,
        network_profile=profile,
        expected_seq=1,
        target=roles[0],
        controls=controls if profile == "lab" else (),
        check_pack_sha256="0" * 64,
        canary_name_sha256=_name_sha(name),
        finding=oracle.FindingFacts(
            status="CANDIDATE",
            transition_seq=1,
            product=facts.get("product"),
            version=facts.get("version"),
        ),
        **overrides,
    )


@pytest.mark.parametrize(("name", "outcome"), sorted(CASES.items()))
def test_the_recorded_e1_cases_verify(name: str, outcome: str) -> None:
    decision = oracle.decide(_document(name), _expectation(name))
    assert decision.outcome == outcome, decision.reason


def test_a_twin_that_shows_the_condition_is_inconclusive() -> None:
    raw = _raw("version-header")
    # The twin answers with the positive's observation (the same disclosed version): the guard
    # must refuse to verify, because the twin is not a control any more.
    raw["targets"][1]["observed"] = dict(raw["targets"][0]["observed"])
    document = load_result(
        json.dumps(result_document(json.dumps(raw).encode(), _task("version-header"))).encode()
    )
    decision = oracle.decide(document, _expectation("version-header"))
    assert decision.outcome == "INCONCLUSIVE"
    assert "twin" in decision.reason


def test_a_benign_certificate_that_is_expired_is_inconclusive() -> None:
    raw = _raw("certificate-expired")
    # The benign endpoint shows the same property (expired): the observation is not specific.
    raw["targets"][2]["observed"] = dict(raw["targets"][0]["observed"])
    document = load_result(
        json.dumps(result_document(json.dumps(raw).encode(), _task("certificate-expired"))).encode()
    )
    decision = oracle.decide(document, _expectation("certificate-expired"))
    assert decision.outcome == "INCONCLUSIVE"
    assert "benign" in decision.reason


def test_a_target_without_the_condition_is_not_reproduced() -> None:
    raw = _raw("version-header")
    # The target answers with a version that is not the finding's: no reproduction, not a fix.
    raw["targets"][0]["observed"] = {
        "status": 200,
        "server": "nginx/1.29.4",
        "product": "nginx",
        "version": "1.29.4",
    }
    document = load_result(
        json.dumps(result_document(json.dumps(raw).encode(), _task("version-header"))).encode()
    )
    decision = oracle.decide(document, _expectation("version-header"))
    assert decision.outcome == "NOT_REPRODUCED"
    assert "not a fix" in decision.reason


def test_the_same_observation_on_the_internet_is_observed_only() -> None:
    raw = _raw("version-header")
    raw["targets"] = [raw["targets"][0]]
    raw["requests_sent"] = 1
    document = load_result(
        json.dumps(result_document(json.dumps(raw).encode(), _task("version-header", raw))).encode()
    )
    expectation = _expectation("version-header", profile="internet")
    decision = oracle.decide(document, expectation)
    assert decision.outcome == "OBSERVED"
    assert decision.matched()["discriminating"] is False


def test_the_fixture_documents_are_pinned() -> None:
    index = _index()
    for relative, digest in index["captures"].items():
        assert hashlib.sha256((FIXTURES / relative).read_bytes()).hexdigest() == digest, relative
    for relative, digest in index["results"].items():
        assert hashlib.sha256((FIXTURES / relative).read_bytes()).hexdigest() == digest, relative
