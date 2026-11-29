"""Every adapter's argv template must be renderable from its own input schema.

`runtime.argsTemplate` can only render a value (`-t ${input.concurrency}`), while the capability
schema may make that field optional. M05 merges the schema `default`, then the manifest
`inputDefaults`, then the agent's own value (`m05_registry.caps.merged_input`) and M06 renders the
merged input; this suite pins that invariant for every adapter in the repository, so a new adapter
(or a schema edit) cannot ship a template that dies at M06 for an input the contract allows.

Measured on a live-model campaign (item 95): the model sent `dns.resolve` with only `targets`, the
schema allowed it (concurrency is optional), and M06 failed the job with "argsTemplate needs
input.concurrency, which is missing" - after M05 had approved and signed it.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from aegis.m05_registry import caps
from aegis.m05_registry.manifest import ManifestRecord
from aegis.m06_runner.spec import render_args

REPO = Path(__file__).resolve().parents[1]
MANIFESTS = sorted((REPO / "adapters").glob("**/manifest.yaml"))
PLACEHOLDER = re.compile(r"\$\{input\.([A-Za-z_][A-Za-z0-9_]*)\}")


def _record(path: Path) -> ManifestRecord:
    raw = path.read_bytes()
    return ManifestRecord(sha256="", raw=raw, document=yaml.safe_load(raw))


def _template_fields(record: ManifestRecord) -> set[str]:
    template = record.spec["runtime"].get("argsTemplate") or []
    return {match.group(1) for element in template for match in PLACEHOLDER.finditer(element)}


def _required_only(record: ManifestRecord) -> dict[str, object]:
    schema = record.input_schema
    required = schema.get("required") or []
    return {str(name): _example(schema["properties"][name]) for name in required}


def _example(subschema: dict[str, object]) -> object:
    """A value of the declared type; the guard is about presence, not about scope."""
    kind = subschema.get("type")
    enum = subschema.get("enum")
    if isinstance(enum, list):
        return enum[0]
    if kind == "array":
        return []
    if kind == "integer":
        minimum = subschema.get("minimum", 1)
        return minimum if isinstance(minimum, int) and minimum else 1
    if kind == "number":
        return 1.0
    if kind == "boolean":
        return False
    return "example"


# `rate_limit` (Subfinder `-rl`) is governed by the campaign's dynamic
# `rate_limits.requests_per_second_per_host`, not by the fixed manifest budget the other caps use,
# so it has no safe *static* schema/manifest default: a constant would exceed a lower campaign cap.
# M05 is meant to derive an absent value from the signed campaign snapshot (that policy change is a
# separate PR). It is therefore exempt from the static-default requirement here and given a
# representative value so the rest of the argv still renders.
CAP_DERIVED_FIELDS = {"rate_limit"}


@pytest.mark.parametrize("path", MANIFESTS, ids=lambda path: path.parent.name)
def test_a_required_only_input_renders_the_whole_argv(path: Path) -> None:
    record = _record(path)
    fields = _template_fields(record)
    merged = caps.merged_input(record, _required_only(record))
    missing = fields - merged.keys() - CAP_DERIVED_FIELDS
    assert not missing, (
        f"{path}: argsTemplate renders {sorted(missing)}, which is optional in "
        f"{record.input_schema_ref} and has neither a schema default nor a manifest inputDefault"
    )
    for name in fields & CAP_DERIVED_FIELDS:
        merged.setdefault(name, 1)
    schema = record.input_schema
    argv = render_args(record.spec["runtime"]["argsTemplate"], merged, schema)
    if fields:
        assert argv, "a rendered argv is never empty"


def test_the_agent_value_wins_over_the_defaults() -> None:
    record = _record(next(path for path in MANIFESTS if path.parent.name == "dnsx"))

    merged = caps.merged_input(record, {"targets": ["internal.example"], "concurrency": 2})

    assert merged["concurrency"] == 2
    assert merged["targets"] == ["internal.example"]


def test_the_manifest_default_overrides_the_schema_default() -> None:
    # `network.discover_services` declares `packets_per_second: 100` in the manifest and nothing in
    # the schema; `concurrency` comes from the schema default. One precedence order, both sources.
    record = _record(next(path for path in MANIFESTS if path.parent.name == "naabu"))

    merged = caps.merged_input(record, {"targets": ["10.114.53.215"], "ports": [80]})

    assert merged["packets_per_second"] == 100
    assert merged["concurrency"] == 4
    assert merged["version_intensity"] == 0
