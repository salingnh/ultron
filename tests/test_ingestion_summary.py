"""Item 128: the per-job result summary is counted from the accepted records only.

The real lab fixtures of the three adapters are the oracle: their expected observations are exactly
what the parser emits and what M27 accepts from a clean envelope, so the shared
`build_result_summary` function is checked against published counts rather than a hand-written
list. The ingestion path calls the same function (`service._submit`).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest

from aegis.m27_ingestion.result_summary import build_result_summary

ROOT = Path(__file__).resolve().parents[1]


def _expected(tool: str) -> dict[str, Any]:
    path = ROOT / "adapters" / tool / "fixtures" / "lab" / "expected.json"
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _summary(tool: str) -> dict[str, Any]:
    expected = _expected(tool)
    facts = [(row["predicate"], row["value"]) for row in expected["observations"]]
    new_kinds = [row["kind"] for row in expected["assets"]]
    return build_result_summary(facts, new_kinds, {"complete": True, "limitations": []}, 0)


def test_httpx_lab_fixture_summary_is_exact() -> None:
    assert _summary("m08/httpx") == {
        "counts": {
            "http.headers": 4,
            "http.status": 4,
            "http.technology": 5,
            "http.title": 1,
            "service.product": 4,
            "tls.certificate": 1,
        },
        "new_assets": {"application": 4},
        "coverage": {"complete": True, "limitations": 0},
        "quarantined": 0,
    }


def test_naabu_lab_fixture_summary_is_exact() -> None:
    assert _summary("m09/naabu") == {
        "counts": {
            "asset.seen": 7,
            "net.port_state": 7,
            "service.protocol": 7,
        },
        "new_assets": {"service": 7},
        "coverage": {"complete": True, "limitations": 0},
        "quarantined": 0,
    }


def test_fingerprintx_lab_fixture_summary_is_exact() -> None:
    # The services already exist (Naabu created them), so a fingerprint pass creates no asset.
    assert _summary("m08/fingerprintx") == {
        "counts": {
            "service.banner": 4,
            "service.product": 4,
            "service.protocol": 6,
        },
        "new_assets": {},
        "coverage": {"complete": True, "limitations": 0},
        "quarantined": 0,
    }


def test_a_string_list_contributes_one_fact_per_element() -> None:
    summary = build_result_summary(
        [
            ("http.technology", ["nginx", "php", "openssl"]),
            ("http.status", 200),
        ],
        [],
        {"complete": True, "limitations": []},
        0,
    )
    assert summary["counts"] == {"http.status": 1, "http.technology": 3}


def test_coverage_and_quarantine_are_carried_not_recomputed() -> None:
    summary = build_result_summary(
        [],
        [],
        {"complete": False, "limitations": [{"code": "EGRESS_PACED"}, {"code": "TIMEOUT"}]},
        3,
    )
    assert summary == {
        "counts": {},
        "new_assets": {},
        "coverage": {"complete": False, "limitations": 2},
        "quarantined": 3,
    }


def test_unknown_predicate_is_still_counted_once_if_it_reaches_the_function() -> None:
    # Ingestion quarantines an unknown predicate before this point; if a future caller passes one,
    # the summary must not silently drop a record that was accepted.
    assert _summary("m09/naabu")["counts"]["net.port_state"] == 7
    assert build_result_summary([("no.such", 1)], [], {"complete": True}, 0)["counts"] == {
        "no.such": 1
    }


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
