"""`config-verify` raw observations -> `verification-result.v2`, and the adapter's collect step.

The verifier (inside the pinned image, `config.py`) writes what it saw per role: the probes it sent
and the structured values (certificate fields, accepted TLS versions, Server header, listing names).
It cannot know the pins of the run it is part of - the pack hash, the request cap, its own image
digest - so this module adds them from the **signed task** and validates the result against the
contract. M21 calls the same `result_document` when it reads the stored evidence, so the document it
decides is built by the code that reviewed the provider.

The raw roles are positional: the first target is the finding's target, then its patched twin, then
the benign control (lab). A raw target whose role/address/port is not the one the task signed raises
`ResultBuildError`: a swapped output file is a loud failure, never a shorter document.

`parse` emits no graph record - a configuration observation is evidence for M21, not a new asset -
but its coverage is the signed targets, so a corrupt file is OUTPUT_INVALID instead of an empty
result (the same rule the Nuclei adapter follows).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

__all__ = ["ResultBuildError", "parse", "result_document"]

E1_CHECKS = (
    "config.tls.certificate",
    "config.tls.protocol",
    "config.http.version-header",
    "config.http.directory-listing",
)


class ResultBuildError(ValueError):
    """The tool output cannot be turned into the contract's result document."""


def _address_port(key: Any, where: str) -> tuple[str, int]:
    import ipaddress
    from urllib.parse import urlsplit

    if not isinstance(key, str):
        raise ResultBuildError(f"{where} must be a canonical key")
    if key.startswith("service:"):
        body = key[len("service:") :]
        address, _, port = body.rpartition(":")
        port = port.removesuffix("/tcp")
        try:
            return str(ipaddress.ip_address(address.strip("[]"))), int(port)
        except ValueError as error:
            raise ResultBuildError(f"{where}: {key!r} is not service:<ip>:<port>/tcp") from error
    if key.startswith("app:"):
        parts = urlsplit(key[len("app:") :])
        if not parts.hostname or parts.port is None:
            raise ResultBuildError(f"{where}: {key!r} is not app:<http(s)://host:port>")
        try:
            return str(ipaddress.ip_address(parts.hostname)), int(parts.port)
        except ValueError as error:
            raise ResultBuildError(f"{where}: {key!r} has no IP literal") from error
    raise ResultBuildError(f"{where}: {key!r} is not a service or application key")


def _expected_roles(task: Mapping[str, Any]) -> list[tuple[str, str, int]]:
    input_block = task.get("input")
    if not isinstance(input_block, Mapping):
        raise ResultBuildError("the task has no input block")
    targets = input_block.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ResultBuildError("the task names no target")
    roles: list[tuple[str, str, int]] = [("positive", *_address_port(targets[0], "targets[0]"))]
    for control in input_block.get("controls") or []:
        if not isinstance(control, Mapping):
            raise ResultBuildError("a control entry is not an object")
        role = str(control.get("role"))
        if role not in ("patched_twin", "benign"):
            raise ResultBuildError(f"unknown control role {role!r}")
        roles.append((role, *_address_port(control.get("target"), f"controls[{role}]")))
    if len(roles) == 2:
        # A lab run with only the twin named: the positive host is the benign control.
        roles.append(("benign", roles[0][1], roles[0][2]))
    declared = {str(control.get("target")) for control in input_block.get("controls") or []}
    for key in targets[1:]:
        if str(key) not in declared:
            raise ResultBuildError(f"target {key!r} is not a signed control endpoint")
    return roles


def _requests(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        raise ResultBuildError("a target's requests must be a list")
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping) or not isinstance(item.get("path"), str):
            raise ResultBuildError("a request needs a path")
        request: dict[str, Any] = {"path": str(item["path"]), "tokens": []}
        if isinstance(item.get("status"), int):
            request["status"] = int(item["status"])
        if isinstance(item.get("body_sha256"), str):
            request["body_sha256"] = str(item["body_sha256"])
        out.append(request)
    return out


def result_document(content: bytes, task: Mapping[str, Any]) -> dict[str, Any]:
    """Build the contract document from the raw observation file and the signed task."""
    try:
        raw = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ResultBuildError(f"the tool output is not JSON: {error}") from error
    if not isinstance(raw, Mapping):
        raise ResultBuildError("the tool output is not an object")
    check_id = str(raw.get("check_id"))
    if check_id not in E1_CHECKS:
        raise ResultBuildError(f"unknown E1 check id {check_id!r}")
    input_block = task.get("input")
    if not isinstance(input_block, Mapping):
        raise ResultBuildError("the task has no input block")
    expected_roles = _expected_roles(task)
    raw_targets = raw.get("targets")
    if not isinstance(raw_targets, list) or len(raw_targets) != len(expected_roles):
        raise ResultBuildError(
            f"the output has {len(raw_targets) if isinstance(raw_targets, list) else 0} targets; "
            f"the signed run has {len(expected_roles)}"
        )
    targets: list[dict[str, Any]] = []
    seen = 0
    for index, (role, address, port) in enumerate(expected_roles):
        item = raw_targets[index]
        if not isinstance(item, Mapping):
            raise ResultBuildError("a target entry is not an object")
        if str(item.get("role")) != role:
            raise ResultBuildError(f"target {index} is {item.get('role')!r}, signed {role!r}")
        if str(item.get("address")) != address or int(item.get("port", 0)) != port:
            raise ResultBuildError(
                f"target {role} is {item.get('address')}:{item.get('port')}, signed "
                f"{address}:{port}"
            )
        requests = _requests(item.get("requests"))
        seen += len(requests)
        target: dict[str, Any] = {
            "role": role,
            "address": address,
            "port": port,
            "answered": bool(item.get("answered")),
            "requests": requests,
        }
        observed = item.get("observed")
        if isinstance(observed, Mapping) and observed:
            target["observed"] = dict(observed)
        targets.append(target)
    if seen != raw.get("requests_sent"):
        raise ResultBuildError(
            f"the output claims {raw.get('requests_sent')} requests but records {seen}"
        )
    document = {
        "schema_version": "2.0",
        "check_id": check_id,
        "check_pack_sha256": str(input_block.get("check_pack_sha256")),
        "tool": {
            "name": "config-verify",
            "version": str(task.get("provider_version")),
            "image_digest": str(task.get("image_digest")),
        },
        "targets": targets,
        "requests_sent": seen,
        "request_cap": int(input_block.get("request_cap", 0)),
        "errors": [
            {"code": str(item.get("code")), "message": str(item.get("message"))}
            for item in raw.get("errors") or []
            if isinstance(item, Mapping) and item.get("code") and item.get("message")
        ],
    }
    return document


def parse(output_dir: Path, task: Mapping[str, Any], evidence: Any) -> dict[str, Any]:
    """The adapter's collect step: validate `result.json`, emit no graph records."""
    del evidence
    try:
        content = (Path(output_dir) / "result.json").read_bytes()
    except OSError as error:
        raise ResultBuildError(f"the tool output is unreadable: {error}") from error
    result_document(content, task)
    targets = task.get("input", {}).get("targets") or []
    if not isinstance(targets, list) or not all(isinstance(item, str) for item in targets):
        raise ResultBuildError("the task's targets are not a list of canonical keys")
    return {
        "assets": [],
        "observations": [],
        "relationships": [],
        "findings": [],
        "coverage_subjects": sorted(set(targets)),
    }
