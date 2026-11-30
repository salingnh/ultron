"""The model-facing tool schema is derived from the contract and means the same thing (item 105).

`tools/list` publishes the contract schema (self-contained with `$defs`, `$ref`s and `allOf`), and
that stays the validation schema. The copy a model sees is derived mechanically from it, because a
real provider refused to type the nested values of the contract shape: the owner's OpenCode Go route
returned every composite argument JSON-encoded inside a string while `parameters` carried
`$defs`/`$ref`/`allOf`, and filled a plain-typed copy of the same schema correctly.

Three things are proven here:

* the derived schema carries no document plumbing (`$schema`, `$defs`, `$id`, `$ref`, `allOf`);
* it accepts and refuses exactly what the contract does - every committed capability-input fixture
  (valid and invalid) and a mutation matrix for every admitted adapter;
* the derivation is mechanical and fails loudly instead of guessing when two `allOf` branches
  cannot be folded.

Nothing here needs PostgreSQL or a provider: the contract schemas come from `aegis.validation`, the
adapters from `adapters/**/manifest.yaml`.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from aegis import validation
from aegis.m03_agent.model_schema import DOCUMENT_KEYS, UnmergeableSchema, model_parameters
from aegis.m05_registry.manifest import ManifestRecord, admit_manifest, schema_reference_path
from aegis.m05_registry.mcp import schemas
from aegis.m26_api.manifests import adapter_manifests

REPO = Path(__file__).resolve().parents[1]
OBJECTIVE_ID = "01934f6a-0000-7000-8000-0000000000aa"
RATIONALE = "Inventory the authorized lab host for the campaign objective"

#: Every capability-input fixture in the contract, by the capability it belongs to. The two invalid
#: ones are contract fixtures, not invented samples: the test asserts the contract refuses them too,
#: so a derived schema that accepted everything could not pass.
FIXTURES: Mapping[str, Mapping[str, tuple[str, ...]]] = {
    "dns.enumerate_subdomains": {
        "valid": ("valid/capability-input.enumerate-subdomains.json",),
        "invalid": ("invalid/capability-input.enumerate-target-cidr.json",),
    },
    "dns.resolve": {
        "valid": ("valid/capability-input.resolve.json",),
        "invalid": ("invalid/capability-input.resolve-unknown-record.json",),
    },
    "sbom.generate": {"valid": ("valid/capability-input.sbom-generate.json",), "invalid": ()},
    "vuln.scan_artifact": {
        "valid": ("valid/capability-input.scan-artifact.json",),
        "invalid": (),
    },
}


def adapters() -> list[ManifestRecord]:
    records = [admit_manifest(raw) for raw in adapter_manifests()]
    assert records, "no adapter manifest was discovered"
    return records


def by_capability(capability: str) -> ManifestRecord:
    for record in adapters():
        if record.capability == capability:
            return record
    raise AssertionError(f"no adapter manifest declares {capability}")


def contract_schema(capability: str) -> dict[str, Any]:
    """The schema `tools/list` publishes for one capability (the contract, unchanged)."""
    record = by_capability(capability)
    path = schema_reference_path(record.document["spec"]["inputSchemaRef"])
    assert path is not None
    return dict(schemas.capability_request_schema(path).schema)


def validator(schema: Mapping[str, Any]) -> Draft202012Validator:
    return Draft202012Validator(dict(schema), format_checker=validation.format_checker())


def wrapper(payload: Any) -> dict[str, Any]:
    """The arguments a session sends: the capability input inside the request wrapper."""
    return {"input": payload, "rationale": RATIONALE, "objective_id": OBJECTIVE_ID}


def keys_in(node: Any) -> set[str]:
    """Every keyword in a schema tree; `$defs` names are document plumbing, not constraints."""
    found: set[str] = set()
    if isinstance(node, Mapping):
        for key, value in node.items():
            found.add(str(key))
            if key == "$defs":
                continue
            found |= keys_in(value)
    elif isinstance(node, list):
        for value in node:
            found |= keys_in(value)
    return found


def test_every_published_tool_schema_derives_to_a_model_readable_one() -> None:
    for record in adapters():
        path = schema_reference_path(record.document["spec"]["inputSchemaRef"])
        assert path is not None
        contract = dict(schemas.capability_request_schema(path).schema)
        derived = model_parameters(contract)

        present = keys_in(derived)
        plumbing = present & {"$ref", "allOf", "$schema", "$defs", "$id"}
        assert not plumbing, f"{record.capability}: the model copy still carries {sorted(plumbing)}"
        assert derived["type"] == "object"
        # the wrapper's own contract is untouched: the model still sends these three
        assert set(derived["required"]) >= {"input", "rationale", "objective_id"}
        assert derived["additionalProperties"] is False


def test_the_derived_schema_keeps_every_contract_keyword() -> None:
    """Nothing but the plumbing may disappear: a dropped constraint would change what is legal."""
    for record in adapters():
        path = schema_reference_path(record.document["spec"]["inputSchemaRef"])
        assert path is not None
        contract = dict(schemas.capability_request_schema(path).schema)
        derived = model_parameters(contract)
        contract_keys = keys_in(contract) - DOCUMENT_KEYS - {"$ref", "allOf"}
        assert contract_keys <= keys_in(derived), record.capability


@pytest.mark.parametrize(
    ("capability", "kind", "fixture"),
    [
        (capability, kind, name)
        for capability, files in FIXTURES.items()
        for kind, names in files.items()
        for name in names
    ],
)
def test_the_derived_schema_decides_every_contract_fixture_as_the_contract_does(
    capability: str, kind: str, fixture: str
) -> None:
    contract = contract_schema(capability)
    derived = model_parameters(contract)
    payload = json.loads((REPO / "contracts" / "fixtures" / fixture).read_text(encoding="utf-8"))
    instance = wrapper(payload)

    contract_accepts = not schemas.CompiledSchema(
        key="test", schema=contract, validator=validator(contract)
    ).problems(instance)
    derived_accepts = validator(derived).is_valid(instance)

    assert contract_accepts is (kind == "valid")
    assert derived_accepts is contract_accepts


def test_a_json_encoded_input_is_refused_exactly_like_the_contract_refuses_it() -> None:
    """The shape the live provider produced (item 105): the whole `input` as a JSON string."""
    contract = contract_schema("network.discover_services")
    derived = model_parameters(contract)
    payload = {"targets": ["ip:10.114.53.211"], "ports": [80, 443]}
    stringified = wrapper(json.dumps(payload))

    assert validator(contract).is_valid(stringified) is False
    assert validator(derived).is_valid(stringified) is False
    # ... and the same value as an object is still legal, so the refusal is about the shape
    assert validator(derived).is_valid(wrapper(payload)) is True


@pytest.mark.parametrize("capability", sorted({record.capability for record in adapters()}))
def test_the_derived_schema_and_the_contract_agree_under_mutation(capability: str) -> None:
    """A matrix of legal and illegal calls: both schemas must answer the same for every one."""
    contract = contract_schema(capability)
    derived = model_parameters(contract)
    properties = contract["properties"]["input"]["properties"]
    required = list(contract["properties"]["input"]["required"])
    assert required, capability
    sample = {required[0]: _smallest(properties[required[0]], properties[required[0]].get("type"))}

    mutations: list[tuple[str, dict[str, Any]]] = [
        ("the base call", wrapper(sample)),
        ("missing input", {"rationale": RATIONALE, "objective_id": OBJECTIVE_ID}),
        ("input as a JSON string", {**wrapper(sample), "input": json.dumps(sample)}),
        ("empty input", wrapper({})),
        ("extra wrapper property", {**wrapper(sample), "sudo": True}),
        ("objective that is not an id", {**wrapper(sample), "objective_id": "not-a-uuid"}),
        ("rationale below the contract minimum", {**wrapper(sample), "rationale": "short"}),
    ]
    if properties[required[0]].get("type") == "array":
        encoded = {**sample, required[0]: json.dumps(sample[required[0]])}
        mutations.append((f"{required[0]} as a JSON string", wrapper(encoded)))

    for label, instance in mutations:
        contract_ok = not schemas.CompiledSchema(
            key="test", schema=contract, validator=validator(contract)
        ).problems(instance)
        derived_ok = validator(derived).is_valid(instance)
        assert derived_ok is contract_ok, f"{capability}/{label}: derived and contract disagree"


def _smallest(schema: Mapping[str, Any], kind: str | None) -> Any:
    """A legal value for one input property, small enough to keep the test readable."""
    if "enum" in schema:
        return schema["enum"][0]
    if "const" in schema:
        return schema["const"]
    if schema.get("default") is not None:
        return schema["default"]
    if kind == "array":
        item = schema.get("items") or {}
        item_kind = item.get("type")
        minimum = int(schema.get("minItems") or 0)
        return [_smallest(item, item_kind) for _ in range(max(1, minimum))]
    if kind == "integer":
        return int(schema.get("minimum") or 0)
    if kind == "string":
        pattern = str(schema.get("pattern") or "")
        if pattern.startswith("^service:"):
            return "service:10.114.53.211:443/tcp"
        if pattern.startswith("^dns:"):
            return "dns:internal.example"
        if pattern.startswith("^[0-9a-f]{8}-"):
            return OBJECTIVE_ID
        if "sha256:" in pattern:
            return "sha256:" + "a" * 64
        return "lab.aegis.test"
    return None


def test_a_conflict_that_cannot_be_folded_fails_loudly() -> None:
    schema = {
        "type": "object",
        "properties": {"value": {"allOf": [{"type": "string"}, {"type": "integer"}]}},
    }
    with pytest.raises(UnmergeableSchema):
        model_parameters(schema)


def test_an_external_or_cyclic_ref_fails_loudly() -> None:
    with pytest.raises(UnmergeableSchema):
        model_parameters({"type": "object", "properties": {"x": {"$ref": "https://example/x"}}})
    with pytest.raises(UnmergeableSchema):
        model_parameters(
            {
                "type": "object",
                "$defs": {"loop": {"allOf": [{"$ref": "#/$defs/loop"}]}},
                "properties": {"x": {"$ref": "#/$defs/loop"}},
            }
        )


def test_the_derivation_is_deterministic() -> None:
    contract = contract_schema("network.discover_services")
    assert model_parameters(contract) == model_parameters(contract)
