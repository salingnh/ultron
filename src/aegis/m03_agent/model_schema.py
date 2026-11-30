"""The model-facing parameters schema of a published tool (item 105).

`tools/list` publishes the contract schema: `capability-request.v2` with `properties.input`
replaced by the capability input, self-contained through `$defs` and local `$ref`s
(`aegis.m05_registry.mcp.schemas.capability_request_schema`). That document is what M05 validates
against and it stays untouched. It is *not* what a model can always read: the owner's OpenCode Go
route answered with every composite argument JSON-encoded inside a string while `parameters` carried
`$defs`/`$ref`/`allOf`, and filled a plain-typed copy of the same schema correctly (item 105
report). The contract's shape is not negotiable, so the model gets a derived copy.

`model_parameters` derives that copy mechanically from the contract schema:

* every local `$ref` is inlined, so nothing points outside the tool;
* every `allOf` is folded into one node, so no provider has to merge branches;
* `$schema`, `$defs` and `$id` are dropped - they describe the document, not the arguments;
* every constraint keyword (`type`, `properties`, `required`, `additionalProperties`, `items`,
  `pattern`, `enum`, `const`, `oneOf`, `if`/`then`, the numeric/array/string bounds) is kept as it
  is, so the derived schema accepts and refuses exactly the arguments the contract does (the test
  proves it fixture by fixture).

Nothing here validates: M03 validates the contract schema from the catalogue and M05 validates the
same schema again before it signs a job. A merge that cannot preserve the contract's meaning raises
`UnmergeableSchema` instead of guessing - the tool then fails loudly rather than reaching a model
with a schema that means something else.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

__all__ = ["UnmergeableSchema", "model_parameters"]

#: Keys that describe the contract document rather than the arguments it constrains.
DOCUMENT_KEYS = frozenset({"$schema", "$defs", "$id"})

#: Annotations: not constraints, but useful to a model. On a conflict the contract's copy wins.
ANNOTATIONS = frozenset({"title", "description", "default", "examples", "$comment"})


class UnmergeableSchema(RuntimeError):
    """Two schemas constrain the same node and cannot be folded without changing the meaning."""


def model_parameters(schema: Mapping[str, Any]) -> dict[str, Any]:
    """The model-facing copy of one published `inputSchema` (see the module docstring)."""
    if not isinstance(schema, Mapping):
        raise UnmergeableSchema(f"a tool schema must be an object, got {type(schema).__name__}")
    derived = _resolve(schema, root=schema, seen=())
    if not isinstance(derived, dict):  # pragma: no cover - a mapping always resolves to a mapping
        raise UnmergeableSchema("a tool schema must resolve to an object")
    return derived


def _resolve(node: Any, *, root: Mapping[str, Any], seen: tuple[str, ...]) -> Any:
    """`node` with every local `$ref` inlined, every `allOf` folded, document keys dropped."""
    if isinstance(node, Mapping):
        if "$ref" in node:
            return _resolved_ref(node, root=root, seen=seen)
        out: dict[str, Any] = {}
        for key, value in node.items():
            if key in DOCUMENT_KEYS:
                continue
            if key == "properties" and isinstance(value, Mapping):
                # The keys of `properties` are argument names, never schema keywords.
                out[key] = {
                    name: _resolve(item, root=root, seen=seen) for name, item in value.items()
                }
                continue
            if key == "allOf":
                out = _fold_all_of(out, value, root=root, seen=seen)
                continue
            out[key] = _resolve(value, root=root, seen=seen)
        return out
    if isinstance(node, list):
        return [_resolve(item, root=root, seen=seen) for item in node]
    return node


def _resolved_ref(
    node: Mapping[str, Any], *, root: Mapping[str, Any], seen: tuple[str, ...]
) -> Any:
    """One `$ref` node: the target with the node's own sibling keywords applied on top."""
    reference = node["$ref"]
    if not isinstance(reference, str) or not reference.startswith("#"):
        raise UnmergeableSchema(f"tool schema $ref {reference!r} does not point inside the tool")
    if reference in seen:
        raise UnmergeableSchema(f"tool schema $ref {reference!r} is a cycle")
    target = _pointer(root, reference)
    resolved = _resolve(target, root=root, seen=(*seen, reference))
    siblings = {key: value for key, value in node.items() if key != "$ref"}
    if not siblings:
        return resolved
    return _merge(resolved, _resolve(siblings, root=root, seen=seen), where=reference)


def _fold_all_of(
    base: dict[str, Any], branches: Any, *, root: Mapping[str, Any], seen: tuple[str, ...]
) -> dict[str, Any]:
    if not isinstance(branches, list):
        raise UnmergeableSchema(f"allOf must be a list, got {type(branches).__name__}")
    merged = base
    for branch in branches:
        merged = _merge(merged, _resolve(branch, root=root, seen=seen), where="allOf")
    return merged


def _merge(base: dict[str, Any], extra: Any, *, where: str) -> dict[str, Any]:
    """`base` AND `extra` as one node (both apply in `allOf`)."""
    if not isinstance(extra, Mapping):
        raise UnmergeableSchema(f"allOf branch at {where} is not an object schema")
    out = dict(base)
    for key, value in extra.items():
        if key not in out:
            out[key] = value
            continue
        current = out[key]
        if key in ANNOTATIONS:
            continue  # the contract's own annotation wins; neither changes what is accepted
        if current == value:
            continue
        if key == "required":
            out[key] = sorted({*_strings(current, where=key), *_strings(value, where=key)})
            continue
        if key == "properties":
            out[key] = _merge_properties(current, value, where=where)
            continue
        if isinstance(current, Mapping) and isinstance(value, Mapping):
            out[key] = _merge(dict(current), value, where=where)
            continue
        raise UnmergeableSchema(
            f"allOf at {where} constrains {key!r} twice in a way that cannot be folded "
            f"({current!r} vs {value!r})"
        )
    return out


def _merge_properties(current: Any, extra: Any, *, where: str) -> dict[str, Any]:
    if not isinstance(current, Mapping) or not isinstance(extra, Mapping):
        raise UnmergeableSchema(f"allOf at {where} has non-object properties")
    out = dict(current)
    for name, value in extra.items():
        out[name] = _merge(dict(out[name]), value, where=where) if name in out else value
    return out


def _strings(value: Any, *, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise UnmergeableSchema(f"allOf at {where} has a non-string required list")
    return value


def _pointer(root: Mapping[str, Any], reference: str) -> Any:
    """Resolve a local JSON Pointer (`#/$defs/name`) against the published schema."""
    fragment = reference[1:]
    if not fragment.startswith("/"):
        raise UnmergeableSchema(f"tool schema $ref {reference!r} is not a JSON Pointer")
    value: Any = root
    for token in fragment.strip("/").split("/"):
        key = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(value, Mapping) or key not in value:
            raise UnmergeableSchema(f"tool schema $ref {reference!r} does not resolve")
        value = value[key]
    return value
