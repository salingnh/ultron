"""The per-envelope result summary M27 stores with the accepted receipt (item 128).

The summary answers one question for the flow screen: what did this job actually produce? It is a
projection of the records THIS envelope got accepted, not a second source of truth:

* `counts`  - accepted Observation facts per predicate. A `string_list` value (`http.technology`)
  contributes one per element, every other value one, so "2 công nghệ" is the number of published
  technologies, not the number of applications that publish one. A due fact whose INSERT hit the
  G7 dedup key is not a new fact and is not counted; a record the G1-G7 gates quarantined is
  reported by `quarantined` instead.
* `new_assets` - assets whose row this envelope inserted for the first time (`asset.first_job_id`
  is this job), per kind. A re-scan of an already known asset adds nothing here; the observation
  counts still describe what the run saw.
* `coverage` - the envelope's own coverage verdict, as `_coverage_document` stores it: `complete`
  plus how many limitations the run reported.
* `quarantined` - how many records of this envelope the gates refused (the receipt's list length).

`build_result_summary` is the one definition. The ingestion path collects the accepted records and
calls it; the fixture tests call it with the httpx/naabu/fingerprintx lab expectations, so the
counting rule cannot drift between production and tests.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from aegis.m27_ingestion import predicates

__all__ = ["build_result_summary"]


def _units(predicate: str, value: object) -> int:
    """How many facts one accepted Observation contributes to its predicate counter."""
    rule = predicates.predicate(predicate)
    if rule is not None and rule.value_type == "string_list" and isinstance(value, list):
        return len(value)
    return 1


def build_result_summary(
    facts: Iterable[tuple[str, object]],
    new_asset_kinds: Iterable[str],
    coverage: Mapping[str, Any],
    quarantined: int,
) -> dict[str, Any]:
    """The `result_summary` document of one accepted envelope (no free text, sorted for replay)."""
    counts: Counter[str] = Counter()
    for predicate, value in facts:
        counts[predicate] += _units(predicate, value)
    kinds: Counter[str] = Counter(new_asset_kinds)
    limitations = coverage.get("limitations")
    return {
        "counts": dict(sorted(counts.items())),
        "new_assets": dict(sorted(kinds.items())),
        "coverage": {
            "complete": bool(coverage.get("complete", not limitations)),
            "limitations": len(limitations) if isinstance(limitations, list) else 0,
        },
        "quarantined": int(quarantined),
    }
