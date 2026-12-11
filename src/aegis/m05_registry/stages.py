"""The campaign stage each capability declares (`x-aegis-capability` on its input schema).

`contracts/capabilities/<group>/<name>.v2.schema.json` is the one definition a capability has, so
the stage lives there and nowhere else: nothing infers it from the capability id, and two providers
of one capability cannot disagree about it.
"""

from __future__ import annotations

from collections.abc import Mapping
from functools import cache
from typing import Any

from aegis import validation

__all__ = ["ANNOTATION", "annotation_problems", "capability_stages"]

ANNOTATION = "x-aegis-capability"
ANNOTATION_SCHEMA = "capability/capability-annotation.v2.schema.json"
DEFINITIONS = "capabilities/"


def annotation_problems(path: str, schema: Mapping[str, Any]) -> list[str]:
    """Why the capability definition at `path` does not declare its capability and stage."""
    if ANNOTATION not in schema:
        return [f"contracts/{path} does not declare {ANNOTATION}"]
    return [
        f"contracts/{path} {ANNOTATION}: {error}"
        for error in validation.errors(ANNOTATION_SCHEMA, schema[ANNOTATION])
    ]


@cache
def capability_stages() -> Mapping[str, str]:
    """`{capability id: stage}` of every capability definition; a bad definition is an error."""
    stages: dict[str, str] = {}
    for path, schema in sorted(validation.schemas().items()):
        if not path.startswith(DEFINITIONS):
            continue
        problems = annotation_problems(path, schema)
        if problems:
            raise validation.ContractUnavailable("; ".join(problems))
        capability = schema[ANNOTATION]["id"]
        if capability in stages:
            raise validation.ContractUnavailable(
                f"contracts/{path} declares {capability} a second time"
            )
        stages[capability] = schema[ANNOTATION]["stage"]
    return stages
