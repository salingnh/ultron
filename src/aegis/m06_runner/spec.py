"""Build the `ContainerSpec` of a job from its approved task and pinned manifest (M06).

Four rules live here, all of them "check before the container exists":

* **argv rendering (OI-12).** A template element is a literal or exactly one
  `${input.<field>}` occupying the whole element. Only integer/number/boolean values, strings with
  a fixed `enum`, and arrays of those may be inserted; arrays become one argv element per item in
  input order. A rendered value can never start with `-`, so a value can never become a flag. A
  template that breaks the rule is `POLICY_DENIED`; the argv is never "fixed up".
* **target binding (P3c).** `input.targets` must resolve onto the task's `targets`; a job that
  widened or dropped targets is refused before a container exists. M06 cannot resolve `seed_id`
  without the campaign tables, so the check is exact on what it can see: the input has one entry
  per ref, no duplicates, every input value that projects to a canonical key is one of the task's
  `{canonical_key}` refs, and everything unmatched is covered by a `{seed_id}` ref.
* **pinned identity (interfaces §2).** capability, provider, provider version, adapter version,
  image digest and - when the manifest bytes are supplied - the manifest SHA-256 must equal the
  task's pins.
* **egress binding (E-1).** M06 recomputes the effective binding from the task's canonical-key
  targets plus the manifest's `egressSources`, drops the platform deny set and refuses a declared
  source that hits it. `ApprovedTask` carries no binding field, so this recomputation is the M06
  side of E-1; seed targets contribute nothing (fail closed) and are called out in the report.
* **tool target format (G1.6b).** `runtime.targetsFormat` decides how `input.targets` becomes the
  tool's own value in `/in/targets.txt`: `canonical` (default) strips the platform prefix and keeps
  the rest, which is what the DNS tools read; `host_port` also drops the `/tcp` transport suffix of
  a `service:` key so a service tool reads `host:port`. A `/udp` target under `host_port` is
  refused before the container exists (the file cannot express the transport, so the tool would
  scan TCP while the job claims UDP); the renderer never guesses per tool.
* **proxy awareness (G1.6b).** A provider whose manifest says `proxyAware: false` dials directly
  and cannot reach anything through the broker; M06 refuses it unless the deployment is running it
  on a direct-egress path (the authorized lab profile), so it fails closed off-lab instead of
  timing out silently inside a broker-only network.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from aegis import validation
from aegis.common.networks import PRIVATE_NETWORKS, is_private, subnet_inside
from aegis.common.ports import ContainerSpec
from aegis.common.repo import repository_root
from aegis.common.scope_exclusions import ScopeExclusions
from aegis.contracts_gen.capability.approved_task_v2_schema import ApprovedTask
from aegis.contracts_gen.capability.provider_manifest_v2_schema import ProviderManifest
from aegis.m05_registry.signing import DEV_KEY_ID, KeyRing, SignatureError
from aegis.m06_runner import denyset, netpolicy
from aegis.m06_runner.authorization import Authorization
from aegis.m06_runner.values import TARGET_PREFIXES, text

MIB = 1048576
DEFAULT_MAX_OUTPUT_MB = 256
PLACEHOLDER = re.compile(r"^\$\{input\.([A-Za-z_][A-Za-z0-9_]*)\}$")
SCHEMA_REF = re.compile(
    r"^schema://(?P<group>[a-z0-9-]+)/(?P<name>[a-z0-9-]+)/v(?P<version>[0-9]+)$"
)
DOMAIN_TARGET = "aegis-domain-target"
CANONICAL_KEY_PREFIXES = ("dns:", "ip:", "service:", "app:", "url:", "oci:", "purl:")
#: A bare OCI digest names an image the same way a bare address names an `ip:` key.
IMAGE_DIGEST = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
#: `runtime.targetsFormat` values: how `input.targets` becomes the tool's own value.
TARGETS_FORMATS = ("canonical", "host_port")
SERVICE_KEY = re.compile(
    r"^service:(?P<host>\[[0-9a-f:.]+\]|[0-9a-f:.]+):(?P<port>[0-9]{1,5})/(?P<transport>tcp|udp)$"
)
#: A service value after the platform prefix is stripped (`10.0.0.5:443/tcp`).
SERVICE_VALUE = re.compile(
    r"^(?P<host>\[[0-9a-f:.]+\]|[^:/\s]+):(?P<port>[0-9]{1,5})/(?P<transport>tcp|udp)$"
)

#: Internet profile: RFC 1918, CGNAT and ULA ranges are denied unless the address is inside a
#: private *seed* CIDR the RoE lists (signed into the task as `authorized_private_cidrs`, R4).
#: The list lives in `aegis.common.networks` because M05 applies the same rule when it signs.
PRIVATE = tuple(ipaddress.ip_network(entry) for entry in PRIVATE_NETWORKS)


class SpecError(RuntimeError):
    """The job cannot be turned into a sandbox spec; `code` is the contract error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def verify_task(task_body: Mapping[str, Any], key_ring: KeyRing) -> str:
    """Verify the M05 HMAC of the exact task body; return the signing key id.

    An `ApprovedTask` is only executable if M05 signed it (OI-7). Verification accepts every key in
    the ring, so rotation keeps old tasks valid, and the key id is part of the signed content, so a
    task cannot be relabelled with another key. Anything else is a `POLICY_DENIED` job: M06 never
    builds a spec, let alone a container, from a task it cannot verify.
    """
    try:
        return key_ring.verify(task_body)
    except SignatureError as error:
        raise SpecError("POLICY_DENIED", f"approved task signature rejected: {error}") from error


# --- input schema ---------------------------------------------------------------------------


def input_schema_path(reference: str) -> Path:
    match = SCHEMA_REF.fullmatch(reference)
    if match is None:
        raise SpecError(
            "DEPENDENCY_MISSING", f"inputSchemaRef is not a schema:// reference: {reference!r}"
        )
    name = f"{match.group('name')}.v{match.group('version')}.schema.json"
    return repository_root() / "contracts" / "capabilities" / match.group("group") / name


def load_input_schema(reference: str) -> dict[str, Any]:
    path = input_schema_path(reference)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SpecError("DEPENDENCY_MISSING", f"cannot read {path}: {error}") from error
    if not isinstance(document, dict):
        raise SpecError("DEPENDENCY_MISSING", f"{path} is not a JSON Schema object")
    return document


def _resolve_local(schema: dict[str, Any], node: Any) -> dict[str, Any]:
    """Follow a local `#/$defs/...` reference; refuse anything else (fail closed)."""
    seen = 0
    while isinstance(node, dict) and "$ref" in node:
        reference = str(node["$ref"])
        if not reference.startswith("#/"):
            raise SpecError(
                "POLICY_DENIED",
                f"argsTemplate value has an unresolvable schema reference {reference!r}",
            )
        target: Any = schema
        for part in reference[2:].split("/"):
            if not isinstance(target, dict) or part not in target:
                raise SpecError(
                    "POLICY_DENIED", f"argsTemplate value reference {reference!r} is missing"
                )
            target = target[part]
        node = target
        seen += 1
        if seen > 16:
            raise SpecError(
                "POLICY_DENIED", f"argsTemplate value reference {reference!r} is cyclic"
            )
    if not isinstance(node, dict):
        raise SpecError("POLICY_DENIED", "argsTemplate value schema is not an object")
    return node


# --- argv rendering (OI-12) -----------------------------------------------------------------


def _scalar_text(value: object, schema: dict[str, Any], field: str) -> str:
    kind = schema.get("type")
    if isinstance(value, bool):
        if kind != "boolean":
            raise SpecError(
                "POLICY_DENIED", f"input.{field}: boolean does not fit schema type {kind}"
            )
        return "true" if value else "false"
    if isinstance(value, int) and kind in {"integer", "number"}:
        return str(value)
    if isinstance(value, float) and kind in {"number", "integer"}:
        if kind == "integer":
            raise SpecError("POLICY_DENIED", f"input.{field}: {value!r} is not an integer")
        return str(int(value)) if value.is_integer() else repr(value)
    if isinstance(value, str) and kind == "string":
        allowed = schema.get("enum")
        if not isinstance(allowed, list) or value not in allowed:
            raise SpecError("POLICY_DENIED", f"input.{field}: free-form strings cannot be rendered")
        return value
    raise SpecError(
        "POLICY_DENIED",
        f"input.{field}: {type(value).__name__} cannot be rendered into argv "
        "(only numbers, booleans, enum strings and arrays of those)",
    )


def _array_texts(value: object, schema: dict[str, Any], field: str) -> list[str]:
    if not isinstance(value, list):
        raise SpecError("POLICY_DENIED", f"input.{field}: expected an array")
    items = schema.get("items")
    if not isinstance(items, dict):
        raise SpecError("POLICY_DENIED", f"input.{field}: array items schema is missing")
    item_schema = _resolve_local_items(items)
    return [_scalar_text(item, item_schema, field) for item in value]


def _resolve_local_items(items: dict[str, Any]) -> dict[str, Any]:
    if "$ref" in items:
        raise SpecError(
            "POLICY_DENIED",
            "array items with a $ref cannot be rendered; use a scalar type or enum items",
        )
    return items


def render_args(
    template: Sequence[str],
    input_values: Mapping[str, Any],
    schema: dict[str, Any],
) -> list[str]:
    """Render `runtime.argsTemplate` into the container argv under the OI-12 rule."""
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        raise SpecError("POLICY_DENIED", "input schema has no properties")
    argv: list[str] = []
    for element in template:
        if "${" not in element:
            argv.append(element)
            continue
        match = PLACEHOLDER.fullmatch(element)
        if match is None:
            raise SpecError(
                "POLICY_DENIED",
                f"argsTemplate element {element!r} is not a literal or exactly one "
                "${input.<field>} placeholder",
            )
        field = match.group(1)
        if field not in properties:
            raise SpecError("POLICY_DENIED", f"argsTemplate names unknown input field {field!r}")
        if field not in input_values:
            raise SpecError("POLICY_DENIED", f"argsTemplate needs input.{field}, which is missing")
        field_schema = _resolve_local(schema, properties[field])
        value = input_values[field]
        rendered = (
            _array_texts(value, field_schema, field)
            if field_schema.get("type") == "array"
            else [_scalar_text(value, field_schema, field)]
        )
        for rendered_element in rendered:
            if rendered_element.startswith("-"):
                raise SpecError(
                    "POLICY_DENIED",
                    f"input.{field} renders to {rendered_element!r}, which would become a flag",
                )
        argv.extend(rendered)
    return argv


# --- target binding (P3c) -------------------------------------------------------------------


def _canonical_refs(task: ApprovedTask) -> tuple[set[str], int]:
    canonical: set[str] = set()
    seeds = 0
    for reference in task.targets:
        branch = reference.root
        canonical_key = getattr(branch, "canonical_key", None)
        if canonical_key is not None:
            canonical.add(text(canonical_key))
        else:
            seeds += 1
    return canonical, seeds


def project_target(value: str) -> str:
    """Canonical key a raw input target projects to, when one is derivable.

    Domain tools take `example.com` / `dns:example.com` -> `dns:example.com`; address tools take a
    canonical key directly (`ip:10.0.0.5`, `service:10.0.0.5:443/tcp`), which is already a key.

    `contracts/validation.py::canonical_key` accepts unknown namespaces on purpose (their schema
    branch checks them), so it cannot tell a key from a name; the namespace prefix is checked here
    first.
    """
    checker = validation.format_checker()
    candidate = value.strip()
    if candidate.lower().startswith(CANONICAL_KEY_PREFIXES):
        if checker.conforms(candidate, "aegis-canonical-key"):
            return candidate.lower() if candidate.lower().startswith("oci:") else candidate
        raise SpecError("POLICY_DENIED", f"target {value!r} is not a valid canonical key")
    if IMAGE_DIGEST.fullmatch(candidate):
        return "oci:" + candidate.lower()
    # A bare address is an address target, not a domain: `aegis-domain-target` accepts
    # `10.1.2.3` (it is a syntactically valid name), so the address check has to come first or a
    # port-scan task would be compared as `dns:10.1.2.3` and never match its `ip:` ref.
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        address = None
    if address is not None:
        return f"ip:{address}"
    if not checker.conforms(candidate, DOMAIN_TARGET):
        raise SpecError(
            "POLICY_DENIED",
            f"input.targets entry {value!r} is neither a domain target nor a canonical key",
        )
    lowered = candidate.lower()
    if lowered.endswith("."):
        lowered = lowered[:-1]
    domain = lowered.removeprefix("dns:")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise SpecError("POLICY_DENIED", f"target {value!r} is not IDNA encodable") from error
    return f"dns:{domain}"


def recheck_targets(task: ApprovedTask, input_values: Mapping[str, Any]) -> None:
    """Refuse a job whose `input.targets` diverges from the task's resolved `targets` (P3c)."""
    raw = input_values.get("targets")
    if raw is None:
        return
    if not isinstance(raw, list) or not raw or not all(isinstance(item, str) for item in raw):
        raise SpecError("POLICY_DENIED", "input.targets must be a non-empty array of strings")
    if len(set(raw)) != len(raw):
        raise SpecError("POLICY_DENIED", "input.targets contains duplicates")
    projections = [project_target(value) for value in raw]
    canonical, seeds = _canonical_refs(task)
    if len(projections) != len(task.targets):
        raise SpecError(
            "POLICY_DENIED",
            f"input has {len(projections)} targets, task has {len(task.targets)} target refs",
        )
    unmatched = [projection for projection in projections if projection not in canonical]
    if len(unmatched) > seeds:
        raise SpecError(
            "POLICY_DENIED",
            "input targets outside the task's canonical refs and not covered by a seed ref: "
            + ", ".join(sorted(unmatched)),
        )


# --- tool target format (G1.6b) --------------------------------------------------------------


def targets_format(manifest: ProviderManifest) -> str:
    """The pinned manifest's `runtime.targetsFormat`, defaulted and validated."""
    runtime = manifest.spec.runtime
    raw = getattr(runtime, "targets_format", None)
    if raw is None:
        raw = getattr(runtime, "targetsFormat", None)
    name = text(raw) if raw is not None else "canonical"
    if name not in TARGETS_FORMATS:
        raise SpecError(
            "DEPENDENCY_MISSING",
            f"pinned manifest runtime.targetsFormat {name!r} is not one of {TARGETS_FORMATS}",
        )
    return name


def check_targets_format(manifest: ProviderManifest, input_values: Mapping[str, Any]) -> str:
    """Refuse a target the manifest's format cannot express, before any container exists.

    `host_port` writes `host:port` and has no way to say which transport the job meant; a `/udp`
    service key would then be scanned as TCP while the task claims UDP, so it is refused here
    instead of being rewritten or silently dropped.
    """
    name = targets_format(manifest)
    if name != "host_port":
        return name
    for value in input_values.get("targets") or []:
        item = text(value)
        if not item.startswith("service:"):
            continue
        match = SERVICE_KEY.match(item.lower())
        if match is not None and match.group("transport") != "tcp":
            raise SpecError(
                "POLICY_DENIED",
                f"targetsFormat=host_port cannot express {item!r}: only /tcp services can be "
                "written as host:port, and the harness never guesses the transport",
            )
    return name


def vhost_value(name: str, port: int) -> str:
    """The tool's own value for a virtual-host target: `<name>:<port>` (No scheme, no prefix).

    `hosts` pairs carry the service (which target refs and ports stay keyed by) and a `dns:` name;
    the tool must dial and send the name, so the file line is the bare name and the service port -
    httpx/tlsx then use it as Host and TLS SNI.
    """
    host = name.strip().lower().rstrip(".")
    if host.startswith("dns:"):
        host = host[4:]
    if not host:
        raise SpecError("POLICY_DENIED", f"virtual-host target {name!r} has no name")
    return f"{host}:{port}"


def check_hosts(
    task: ApprovedTask, input_values: Mapping[str, Any], manifest: ProviderManifest
) -> tuple[tuple[str, str], ...]:
    """Validate `input.hosts` against the signed task before a container exists (item 137).

    The service key stays the job's target (target refs and `input.ports` are unchanged); the name
    only says which virtual host the tool sends. It is refused unless:

    * the manifest formats targets as `host:port` (the only way a `name:port` line can be written);
    * `service` is one of `input.targets`, is a `/tcp` service key, projects to a task target ref,
      and its port is in `input.ports` (the signed egress binding opens address:port from there);
    * `name` is a `dns:` canonical key and, on the internet profile, one M05 signed as a `dns:`
      entry in the egress binding - M06 never widens a name from unsigned input.

    A service may carry several names (one line each); a repeated (service, name) pair is refused.
    """
    raw = input_values.get("hosts")
    if raw is None:
        return ()
    if not isinstance(raw, list) or not raw:
        raise SpecError("POLICY_DENIED", "input.hosts must be a non-empty array when present")
    if targets_format(manifest) != "host_port":
        raise SpecError(
            "POLICY_DENIED",
            "input.hosts needs runtime.targetsFormat=host_port, the pinned manifest writes "
            "targets another way",
        )
    values = input_values.get("targets")
    targets = {str(value) for value in values} if isinstance(values, (list, tuple)) else set()
    ports = {int(port) for port in input_values.get("ports") or []}
    canonical, _seeds = _canonical_refs(task)
    signed_dns = (
        set(_binding_dns_entries(task)) if str(task.network_profile) == "internet" else set()
    )
    rows: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for index, row in enumerate(raw):
        if not isinstance(row, Mapping):
            raise SpecError("POLICY_DENIED", f"input.hosts[{index}] is not an object")
        service = str(row.get("service") or "")
        name = str(row.get("name") or "").strip().lower().rstrip(".")
        if service not in targets:
            raise SpecError(
                "POLICY_DENIED",
                f"input.hosts[{index}].service {service!r} is not one of input.targets",
            )
        match = SERVICE_KEY.match(service.lower())
        if match is None or match.group("transport") != "tcp":
            raise SpecError(
                "POLICY_DENIED",
                f"input.hosts[{index}].service {service!r} is not service:<ip>:<port>/tcp",
            )
        if int(match.group("port")) not in ports:
            raise SpecError(
                "POLICY_DENIED",
                f"input.hosts[{index}].service {service!r} has a port outside input.ports",
            )
        if service not in canonical:
            raise SpecError(
                "POLICY_DENIED",
                f"input.hosts[{index}].service {service!r} is not a target ref of the task",
            )
        if not name.startswith("dns:") or not validation.format_checker().conforms(
            name, "aegis-canonical-key"
        ):
            raise SpecError(
                "POLICY_DENIED", f"input.hosts[{index}].name {name!r} is not a dns: canonical key"
            )
        if (service, name) in seen:
            raise SpecError("POLICY_DENIED", f"input.hosts names ({service}, {name}) twice")
        seen.add((service, name))
        if str(task.network_profile) == "internet" and name[4:] not in signed_dns:
            raise SpecError(
                "POLICY_DENIED",
                f"signed binding has no dns: entry for virtual host {name}; M06 never widens a "
                "hostname from unsigned input",
            )
        rows.append((service, name))
    return tuple(rows)


def tool_target(value: str, name: str) -> str:
    """The tool's own value for one input target: the format rule, applied once.

    `canonical` (today's DNS tools): the platform prefix (`dns:`, `ip:`, `service:`, ...) is
    stripped, everything else is kept. `host_port` (service tools): for a service key the
    `/tcp` transport suffix is dropped too, so `service:10.0.0.5:443/tcp` becomes `10.0.0.5:443`.
    """
    rendered = TARGET_PREFIXES.sub("", str(value), count=1)
    if name != "host_port":
        return rendered
    match = SERVICE_VALUE.match(rendered)
    if match is None:
        return rendered
    if match.group("transport") != "tcp":
        raise SpecError(
            "POLICY_DENIED",
            f"targetsFormat=host_port cannot express {value!r} (only /tcp services)",
        )
    return rendered[: match.start("transport") - 1]


# --- egress binding (E-1) -------------------------------------------------------------------


def _split_entry(entry: str) -> tuple[str, int]:
    """`host:port` or `[v6]:port` from the signed binding into `(host, port)`."""
    authority = entry.strip()
    if authority.startswith("["):
        host, _, rest = authority.partition("]")
        host = host[1:]
        port_text = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port_text = authority.rpartition(":")
    if not host or not port_text.isdigit():
        raise SpecError("POLICY_DENIED", f"signed egress binding entry {entry!r} is malformed")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise SpecError("POLICY_DENIED", f"signed egress binding entry {entry!r} has a bad port")
    return host, port


def _canonical_key(reference: Any) -> str | None:
    branch = reference.root
    value = getattr(branch, "canonical_key", None)
    return None if value is None else text(value)


def _binding_entries(task: ApprovedTask) -> tuple[tuple[str, int], ...]:
    return tuple(
        _split_entry(text(entry))
        for entry in task.egress_binding.entries
        if not text(entry).startswith("dns:")
    )


def _binding_dns_entries(task: ApprovedTask) -> tuple[str, ...]:
    return tuple(
        text(entry)[4:].rstrip(".").lower()
        for entry in task.egress_binding.entries
        if text(entry).startswith("dns:")
    )


def _binding_target_addresses(task: ApprovedTask) -> tuple[Any, ...]:
    addresses: list[Any] = []
    for value in task.egress_binding.target_addresses:
        try:
            address = ipaddress.ip_address(text(value))
        except ValueError as error:
            raise SpecError(
                "POLICY_DENIED", f"signed target address {value!r} is not an address"
            ) from error
        addresses.append(address)
    return tuple(addresses)


def _target_addresses(
    task: ApprovedTask, resolver: netpolicy.Resolver
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for reference in task.targets:
        branch = reference.root
        canonical_key = getattr(branch, "canonical_key", None)
        if canonical_key is None:
            # A seed ref has no address M06 can resolve; the binding stays fail-closed. M05 owns
            # seed resolution (interfaces §2) - see the E-1 proposal in the task report.
            continue
        key = text(canonical_key)
        kind, _, value = key.partition(":")
        if kind == "ip":
            try:
                address = ipaddress.ip_address(value)
            except ValueError as error:
                raise SpecError("POLICY_DENIED", f"target {key!r} is not a valid IP") from error
            denied = denyset.deny_reason(address)
            if denied is not None:
                raise SpecError(
                    "POLICY_DENIED",
                    f"target {key!r} is in the always-deny set ({denied.value})",
                )
            networks.append(ipaddress.ip_network(f"{address}/{address.max_prefixlen}"))
            continue
        if kind == "dns":
            for answer in resolver.resolve(value):
                try:
                    address = ipaddress.ip_address(answer)
                except ValueError:
                    continue
                networks.append(ipaddress.ip_network(f"{address}/{address.max_prefixlen}"))
            continue
        if kind == "service":
            # `service:<host>:<port>/<transport>`: the address part is what the broker pins, so it
            # is checked against the deny set exactly like an `ip:` ref. The port comes from
            # `input.ports` (targetPorts: from_input), never from the key alone.
            match = SERVICE_KEY.match(key.lower())
            if match is None:
                raise SpecError("POLICY_DENIED", f"target {key!r} is not a service key")
            try:
                address = ipaddress.ip_address(match.group("host").strip("[]"))
            except ValueError as error:
                raise SpecError(
                    "POLICY_DENIED", f"target {key!r} has no IP address the broker can pin"
                ) from error
            denied = denyset.deny_reason(address)
            if denied is not None:
                raise SpecError(
                    "POLICY_DENIED",
                    f"target {key!r} is in the always-deny set ({denied.value})",
                )
            networks.append(ipaddress.ip_network(f"{address}/{address.max_prefixlen}"))
            continue
        raise SpecError("POLICY_DENIED", f"target kind {kind!r} has no known resolution")
    return networks


def _port_cap(schema: Mapping[str, Any] | None) -> int | None:
    """`input.ports.maxItems` of the pinned input schema, when it states one.

    The port list of a port scan is capped by the manifest the task was pinned to: the manifest
    pins `inputSchemaRef` and its own bytes, so the schema's `maxItems` is the campaign-accepted
    bound. A job cannot widen the scan by asking for more ports (G1.6 item 3).
    """
    if not isinstance(schema, Mapping):
        return None
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        return None
    ports = properties.get("ports")
    if not isinstance(ports, Mapping):
        return None
    max_items = ports.get("maxItems")
    return None if not isinstance(max_items, int) else int(max_items)


def _target_ports(
    manifest: ProviderManifest,
    input_values: Mapping[str, Any],
    schema: Mapping[str, Any] | None = None,
) -> tuple[int, ...]:
    permissions = manifest.spec.permissions
    if permissions.targetBinding != "required":
        return ()
    ports = input_values.get("ports")
    if not isinstance(ports, list) or not all(isinstance(port, int) for port in ports):
        raise SpecError(
            "POLICY_DENIED",
            "targetBinding=required and targetPorts=from_input need input.ports "
            "as an integer array",
        )
    for port in ports:
        if not 1 <= port <= 65535:
            raise SpecError("POLICY_DENIED", f"target port {port!r} is out of range")
    cap = _port_cap(
        schema if schema is not None else load_input_schema(manifest.spec.inputSchemaRef)
    )
    if cap is not None and len(ports) > cap:
        raise SpecError(
            "POLICY_DENIED",
            f"input.ports has {len(ports)} entries, the pinned input schema caps it at {cap}",
        )
    return tuple(ports)


def _declared_sources(manifest: ProviderManifest) -> tuple[netpolicy.SourceAllow, ...]:
    declared = manifest.spec.permissions.egressSources or []
    sources: list[netpolicy.SourceAllow] = []
    for source in declared:
        for host in source.hosts:
            value = str(host)
            denied = denyset.denied_host(value)
            if denied is not None:
                # Defence in depth: the registry refuses such a manifest, but a stale entry must
                # not become a connectable source.
                raise SpecError(
                    "POLICY_DENIED",
                    f"egress source {source.id!r} declares a denied destination {value!r} "
                    f"({denied.value})",
                )
        sources.append(
            netpolicy.SourceAllow(
                id=source.id,
                hosts=tuple(denyset.host_key(str(host)) for host in source.hosts),
                ports=tuple(int(text(port)) for port in source.ports),
            )
        )
    return tuple(sources)


def _legacy_denylist_networks(denylist: Sequence[str]) -> tuple[Any, ...]:
    networks: list[Any] = []
    for entry in denylist:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            # A denied *name* cannot be turned into a CIDR here; the broker only reaches names
            # that the manifest declared, so the name stays unreachable without a resolution rule.
            continue
    return tuple(networks)


def _signed_private_cidrs(binding: Any) -> tuple[Any, ...]:
    """The RoE-authorized private seed CIDRs the task carries, validated against the private set.

    M05 signs the campaign's private seed CIDRs (R4). M06 refuses one that is not itself inside a
    private range: a forged or buggy signer must not be able to exempt a public range (or
    `0.0.0.0/0`) from the internet private rule with one extra field.
    """
    declared = getattr(binding, "authorized_private_cidrs", None) or []
    networks: list[Any] = []
    for value in declared:
        try:
            network = ipaddress.ip_network(text(value), strict=False)
        except ValueError as error:
            raise SpecError(
                "POLICY_DENIED",
                f"signed authorized_private_cidrs entry {value!r} is not a CIDR: {error}",
            ) from error
        if not subnet_inside(network, PRIVATE):
            raise SpecError(
                "POLICY_DENIED",
                f"signed authorized_private_cidrs entry {network} is not a private range "
                f"({', '.join(PRIVATE_NETWORKS)})",
            )
        networks.append(network)
    return tuple(networks)


def check_proxy_wiring(manifest: ProviderManifest, entry_args: Sequence[str] | None) -> None:
    """Refuse a broker job whose tool needs its own proxy flag and whose profile omits it.

    `permissions.proxyFlag` is the tool's truthful statement that it does not read the proxy
    environment; the deployment profile is the only place the flag can come from (the manifest argv
    is signed and the runner must not invent arguments). A missing flag would let the tool bypass
    the broker silently, so it is a refusal, not a warning.
    """
    flag = manifest.spec.permissions.proxyFlag
    if flag is None:
        return
    if not entry_args or str(flag) not in entry_args:
        raise SpecError(
            "POLICY_DENIED",
            f"the pinned manifest needs its proxy as {flag!r}, but the internet profile entry of "
            "this image does not pass it",
        )


def build_policy(
    task: ApprovedTask,
    manifest: ProviderManifest,
    input_values: Mapping[str, Any],
    *,
    job_id: str,
    task_body: Mapping[str, Any],
    key_ring: KeyRing,
    platform_cidrs: Sequence[str] = (),
    scope_exclusions: ScopeExclusions = ScopeExclusions(),
    legacy_denylist: Sequence[str] = (),
    resolver: netpolicy.Resolver | None = None,
    schema: Mapping[str, Any] | None = None,
    authorization: Authorization | None = None,
    per_host_rps: float | None = None,
    per_host_max_connections: int | None = None,
) -> netpolicy.JobEgressPolicy:
    """The policy document of the job, built from the **signed** binding (E-1).

    `ApprovedTask.egress_binding` is signed by M05 and is the source of truth: it already covers
    resolved seed targets and the manifest's declared sources, minus the platform deny set. M06
    never widens it. It still checks the signed value against what it can see itself (the manifest's
    sources, the pin, the task's `ip:` refs) and applies the deny set again as defence in depth; a
    disagreement is a `POLICY_DENIED` job rather than a silent rebuild.

    `task.network_profile` (also signed) decides the internet rules: private ranges are denied
    unless the address is inside a private seed CIDR the RoE lists for this task, and the RoE safety
    caps are required. Without a rate cap and a per-host concurrency cap an internet job has no
    bound on what it does to a third party, so the job is refused (fail closed) instead of running
    uncapped.
    """
    signing_key = verify_task(task_body, key_ring)
    profile = str(task.network_profile)
    if profile == "internet":
        # The authorization is the owner's statement that the targets are theirs; every internet
        # audit line names it. The caller validates the structured object, and this is the last
        # gate: a rendered " |  |  | " string is not evidence (R6).
        if authorization is None:
            raise SpecError(
                "POLICY_DENIED",
                "an internet job needs a structured authorization in its campaign RoE "
                "(owner, reference, date, authorized_suffixes)",
            )
        # The published development key is for lab work only: an internet task signed with it
        # could be forged by anyone who can write the job row (F7).
        if signing_key == DEV_KEY_ID:
            raise SpecError(
                "POLICY_DENIED",
                "an internet task signed with the published development key is refused; "
                "run-local generates a per-install key for internet work",
            )
        if not platform_cidrs:
            # B1: no dispatch with an empty platform deny set.
            raise SpecError(
                "DEPENDENCY_MISSING",
                "the platform deny set (podman networks, host addresses) is empty; an internet "
                "job must not run without it",
            )
    permissions = manifest.spec.permissions
    binding = task.egress_binding
    declared_egress = permissions.networkAccess == "egress"
    if str(binding.mode) == "none":
        if declared_egress:
            raise SpecError(
                "POLICY_DENIED",
                "the signed binding has no egress but the pinned manifest declares "
                "networkAccess=egress",
            )
        return netpolicy.JobEgressPolicy(
            job_id=job_id,
            mode="none",
            profile=profile,
            campaign_id=text(task.campaign_id),
            authorization="" if authorization is None else authorization.reference_line(),
        )
    if not declared_egress:
        raise SpecError(
            "POLICY_DENIED",
            "the signed binding opens an egress channel but the pinned manifest declares "
            "networkAccess=none",
        )
    if str(binding.mode) != str(permissions.egressMode):
        # The channel is signed: a task approved for the L7 broker must not run as an L3 gateway
        # job (or the other way round), whatever the manifest says now.
        raise SpecError(
            "POLICY_DENIED",
            f"signed egress mode {binding.mode!r} does not match the pinned manifest "
            f"({permissions.egressMode!r})",
        )
    if permissions.targetBinding is None or str(binding.target_binding) != str(
        permissions.targetBinding
    ):
        raise SpecError(
            "POLICY_DENIED",
            f"signed target_binding {binding.target_binding!r} does not match the pinned manifest "
            f"({permissions.targetBinding!r})",
        )
    entries = _binding_entries(task)
    dns_entries = _binding_dns_entries(task)
    if not entries and not dns_entries:
        raise SpecError(
            "POLICY_DENIED", "a broker binding with no destination is not a valid policy"
        )
    declared = permissions.egressSources or []
    dns_only = bool(declared) and all(str(source.protocol) == "dns" for source in declared)
    if profile == "internet" and dns_only and not dns_entries:
        raise SpecError(
            "POLICY_DENIED",
            "a dns-only internet job requires signed dns: entries in egress_binding",
        )
    entry_keys = {f"{denyset.host_key(host)}:{port}" for host, port in entries}
    target_addresses = _binding_target_addresses(task)

    # 1. Defence in depth: the platform deny set wins over the signed binding too.
    for host, port in entries:
        denied = denyset.denied_host(host)
        if denied is not None:
            raise SpecError(
                "POLICY_DENIED",
                f"signed binding entry {host}:{port} is in the always-deny set ({denied.value})",
            )
    for dns_name in dns_entries:
        if scope_exclusions.excludes_host(dns_name):
            raise SpecError(
                "POLICY_DENIED", f"signed DNS target {dns_name} matches a campaign host exclusion"
            )
        denied = denyset.denied_host(dns_name)
        if denied is not None:
            raise SpecError(
                "POLICY_DENIED",
                f"signed binding entry dns:{dns_name} is in the always-deny set ({denied.value})",
            )

    # 1b. The signed *target addresses* get the same checks (R1): a signed target is never a licence
    #     to install a rule for the platform's own networks, the campaign denylist or a private
    #     range the RoE did not list. The broker would re-check them per connection, but the L3
    #     gateway installs one nft rule per signed pair, and its allow set must not contain them.
    platform_networks = tuple(ipaddress.ip_network(entry, strict=False) for entry in platform_cidrs)
    legacy_networks = _legacy_denylist_networks(legacy_denylist)
    denylist_networks = (*scope_exclusions.networks, *legacy_networks)
    authorized_private = _signed_private_cidrs(binding)
    for address in target_addresses:
        parsed, embedded = denyset.checked_address(address)
        if embedded is not None:
            raise SpecError(
                "POLICY_DENIED",
                f"signed target address {address} is refused ({embedded.value})",
            )
        denied = denyset.deny_reason(parsed)
        if denied is not None:
            raise SpecError(
                "POLICY_DENIED",
                f"signed target address {address} is in the always-deny set ({denied.value})",
            )
        if any(parsed.version == net.version and parsed in net for net in platform_networks):
            raise SpecError(
                "POLICY_DENIED",
                f"signed target address {address} is inside the platform deny set",
            )
        if scope_exclusions.excludes_host(str(parsed)) or any(
            parsed.version == net.version and parsed in net for net in legacy_networks
        ):
            raise SpecError(
                "POLICY_DENIED",
                f"signed target address {address} matches a campaign host exclusion",
            )
        if (
            profile == "internet"
            and is_private(parsed)
            and not any(
                parsed.version == net.version and parsed in net for net in authorized_private
            )
        ):
            raise SpecError(
                "POLICY_DENIED",
                f"signed target address {address} is private and the campaign RoE lists no "
                "private seed CIDR covering it",
            )

    # 2. Every destination the pinned manifest declares must be inside the signed set (a manifest
    #    cannot widen it), and nothing else may be. A `protocol: dns` source is a raw tunnel to a
    #    recursive resolver, which would bypass the broker's DNS name binding, so the internet
    #    profile never opens one (F4); its DNS goes through the broker's DNS front end instead.
    dns_source_keys: set[str] = set()
    for source in permissions.egressSources or []:
        if profile == "internet" and str(source.protocol) == "dns":
            for source_host in source.hosts:
                for source_port in source.ports:
                    dns_source_keys.add(
                        f"{denyset.host_key(str(source_host))}:{int(text(source_port))}"
                    )
    declared_sources: dict[str, str] = {}
    for source in permissions.egressSources or []:
        for source_host in source.hosts:
            for source_port in source.ports:
                key = f"{denyset.host_key(str(source_host))}:{int(text(source_port))}"
                if key in dns_source_keys:
                    continue
                denied = denyset.denied_host(str(source_host))
                if denied is not None:
                    raise SpecError(
                        "POLICY_DENIED",
                        f"egress source {source.id!r} declares a denied destination "
                        f"{source_host!r} ({denied.value})",
                    )
                if key not in entry_keys:
                    raise SpecError(
                        "POLICY_DENIED",
                        f"the signed binding does not cover declared source {source.id!r} ({key})",
                    )
                declared_sources[key] = str(source.id)

    # 3. The signed target addresses must agree with the target refs M06 can resolve itself. Exact
    #    for `ip:` refs (no clock, no DNS); for `dns:` refs the signed set is used and only a
    #    disjoint answer is refused (a TTL change between M05 and M06 is not a forgery).
    target_ports = _target_ports(manifest, input_values, schema)
    recomputed = {
        str(network.network_address)
        for network in _target_addresses(task, resolver or netpolicy.Resolver())
    }
    signed_targets = {str(address) for address in target_addresses}
    literal_refs = {key for key in (_canonical_key(reference) for reference in task.targets) if key}
    literal_refs = {key for key in literal_refs if key.startswith("ip:")}
    literal_addresses = {literal.split("ip:", 1)[1] for literal in literal_refs}
    missing = literal_addresses - signed_targets
    if missing:
        raise SpecError(
            "POLICY_DENIED",
            "the signed binding omits task target address(es) " + ", ".join(sorted(missing)),
        )
    if recomputed and signed_targets and not (recomputed & signed_targets):
        raise SpecError(
            "POLICY_DENIED",
            "the signed binding disagrees with the target refs: "
            f"signed {sorted(signed_targets)} vs resolved {sorted(recomputed)}",
        )
    if recomputed and not signed_targets and str(binding.target_binding) == "required":
        raise SpecError(
            "POLICY_DENIED",
            "targetBinding=required but the signed binding pins no target address",
        )
    if str(binding.target_binding) == "required":
        target_ports = _target_ports(manifest, input_values, schema)
        if not target_ports:
            raise SpecError("POLICY_DENIED", "targetBinding=required needs input.ports")
        for address in target_addresses:
            for port in target_ports:
                key = f"{address}:{port}"
                if key not in entry_keys:
                    raise SpecError(
                        "POLICY_DENIED",
                        f"the signed binding does not cover target destination {key}",
                    )

    # 4. One source per signed entry: the broker matches exactly the signed set.
    sources: list[netpolicy.SourceAllow] = []
    target_keys = {str(address) for address in target_addresses}
    for host, port in entries:
        key = f"{denyset.host_key(host)}:{port}"
        if key in dns_source_keys:
            continue
        if key in declared_sources:
            source_id = declared_sources[key]
        elif host in target_keys:
            source_id = "target"
        else:
            raise SpecError(
                "POLICY_DENIED",
                f"signed binding entry {key} is neither a declared source nor a target address",
            )
        sources.append(
            netpolicy.SourceAllow(id=source_id, hosts=(denyset.host_key(host),), ports=(port,))
        )
    if dns_entries:
        literal_dns = {
            key[4:].rstrip(".").lower()
            for key in (_canonical_key(reference) for reference in task.targets)
            if key is not None and key.startswith("dns:")
        }
        missing_dns = literal_dns - set(dns_entries)
        if missing_dns:
            raise SpecError(
                "POLICY_DENIED",
                "the signed binding omits task DNS target(s) " + ", ".join(sorted(missing_dns)),
            )
    dns_names, dns_target_names = _dns_binding(
        task, sources, input_values, signed_dns_names=dns_entries
    )
    if profile == "internet":
        if per_host_rps is None or per_host_max_connections is None:
            raise SpecError(
                "POLICY_DENIED",
                "the internet profile needs rate_limits.requests_per_second_per_host and "
                "rate_limits.max_concurrent_connections_per_host from the campaign RoE",
            )
        private_cidrs = PRIVATE
    else:
        private_cidrs = ()
    return netpolicy.JobEgressPolicy(
        job_id=job_id,
        mode="egress",
        egress_mode=str(permissions.egressMode),
        profile=profile,
        campaign_id=text(task.campaign_id),
        authorization="" if authorization is None else authorization.reference_line(),
        target_ips=tuple(
            ipaddress.ip_network(f"{address}/{address.max_prefixlen}")
            for address in target_addresses
        ),
        target_ports=target_ports,
        sources=tuple(sources),
        platform_cidrs=tuple(ipaddress.ip_network(entry) for entry in platform_cidrs),
        deny_cidrs=denylist_networks,
        private_cidrs=private_cidrs,
        authorized_private_cidrs=authorized_private,
        dns_names=dns_names,
        dns_target_names=dns_target_names,
        per_host_rps=per_host_rps,
        per_host_max_connections=per_host_max_connections,
        resolver=resolver or netpolicy.Resolver(),
    )


def _dns_binding(
    task: ApprovedTask,
    sources: Sequence[netpolicy.SourceAllow],
    input_values: Mapping[str, Any],
    *,
    signed_dns_names: Sequence[str] = (),
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Names the broker may resolve for this job, and which of them are targets.

    When the task carries signed `dns:<name>` entries in `egress_binding`, those are authoritative
    (E-1: M06 never widens from unsigned input). Otherwise fall back to target refs + declared
    source hosts. Anything outside this set is refused by the broker's DNS front end (G1.6 item 4).
    """
    if signed_dns_names:
        targets = {name.rstrip(".").lower() for name in signed_dns_names if name}
    else:
        targets = set()
        for reference in task.targets:
            key = _canonical_key(reference)
            if key is not None and key.startswith("dns:"):
                targets.add(key[4:].rstrip(".").lower())
        raw = input_values.get("targets")
        if isinstance(raw, list):
            for value in raw:
                if not isinstance(value, str):
                    continue
                try:
                    projection = project_target(value)
                except SpecError:
                    continue
                if projection.startswith("dns:"):
                    targets.add(projection[4:].rstrip(".").lower())
    declared: set[str] = set()
    for source in sources:
        for host in source.hosts:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                declared.add(host.rstrip(".").lower())
    return (tuple(sorted(targets | declared)), tuple(sorted(targets)))


# --- spec assembly --------------------------------------------------------------------------


def _check_pins(
    task: ApprovedTask, manifest: ProviderManifest, manifest_bytes: bytes | None
) -> None:
    runtime = manifest.spec.runtime
    checks = {
        "capability": (task.capability, manifest.spec.capability),
        "provider": (task.provider, manifest.metadata.name),
        "provider_version": (task.provider_version, manifest.spec.providerVersion),
        "adapter_version": (task.adapter_version, manifest.metadata.version),
        "image_digest": (task.image_digest, runtime.imageDigest),
    }
    for name, (left, right) in checks.items():
        if right is not None and text(left) != text(right):
            raise SpecError(
                "POLICY_DENIED", f"{name} mismatch: task {left!r} != pinned manifest {right!r}"
            )
    if manifest_bytes is not None:
        digest = hashlib.sha256(manifest_bytes).hexdigest()
        if digest != text(task.manifest_sha256):
            raise SpecError(
                "POLICY_DENIED",
                f"manifest_sha256 mismatch: task {task.manifest_sha256} != bytes {digest}",
            )


def build_spec(
    task: ApprovedTask,
    manifest: ProviderManifest,
    input_values: Mapping[str, Any],
    *,
    job_id: str,
    task_body: Mapping[str, Any],
    key_ring: KeyRing,
    broker_proxy: str | None = None,
    platform_cidrs: Sequence[str] = (),
    scope_exclusions: ScopeExclusions = ScopeExclusions(),
    legacy_denylist: Sequence[str] = (),
    manifest_bytes: bytes | None = None,
    resolver: netpolicy.Resolver | None = None,
    authorization: Authorization | None = None,
    per_host_rps: float | None = None,
    per_host_max_connections: int | None = None,
) -> ContainerSpec:
    """Assemble the sandbox spec of one job, or raise `SpecError` before anything runs.

    The signed `network_profile` decides where the container is attached: `lab` is the G1.5c
    deployment exception (the authorized lab network, internal, no gateway) and needs no broker
    proxy; `internet` gets its own per-job network whose only peer is the broker, so the proxy is
    mandatory. The egress binding is computed and checked (E-1) either way; only where the container
    is attached changes, and only the signed task can ask for it.
    """
    verify_task(task_body, key_ring)
    _check_pins(task, manifest, manifest_bytes)
    runtime = manifest.spec.runtime
    if runtime.imageDigest is None:
        raise SpecError("DEPENDENCY_MISSING", "the pinned manifest declares no imageDigest")
    if runtime.argsTemplate is None:
        raise SpecError("DEPENDENCY_MISSING", "the pinned manifest declares no argsTemplate")
    recheck_targets(task, input_values)
    targets_format(manifest)
    check_targets_format(manifest, input_values)
    check_hosts(task, input_values, manifest)
    schema = load_input_schema(manifest.spec.inputSchemaRef)
    args = render_args(runtime.argsTemplate, input_values, schema)
    budget = manifest.spec.budget
    permissions = manifest.spec.permissions
    egress = permissions.networkAccess == "egress"
    if egress and str(permissions.egressMode) not in {"broker", "l3"}:
        raise SpecError(
            "POLICY_DENIED",
            f"unknown egressMode {permissions.egressMode!r} in the pinned manifest",
        )
    # G1.6b: `proxyAware: false` is a truthful declaration (the tool dials directly). Only a
    # channel that does not need the tool to speak proxy can run it: the signed lab profile
    # (direct egress) or an `egressMode: l3` manifest, whose gateway enforces the signed IP:port
    # set without a proxy. A broker job would silently time out, so it is refused here.
    channel = str(permissions.egressMode) if egress else None
    if (
        egress
        and permissions.proxyAware is not True
        and channel != "l3"
        and str(task.network_profile) != "lab"
    ):
        raise SpecError(
            "POLICY_DENIED",
            "the pinned manifest declares proxyAware=false (the tool dials directly) and this "
            "deployment only offers the L7 broker: run it on the lab profile or an l3 channel, "
            "or refuse the job",
        )
    policy = build_policy(
        task,
        manifest,
        input_values,
        job_id=job_id,
        task_body=task_body,
        key_ring=key_ring,
        platform_cidrs=platform_cidrs,
        scope_exclusions=scope_exclusions,
        legacy_denylist=legacy_denylist,
        resolver=resolver,
        schema=schema,
        authorization=authorization,
        per_host_rps=per_host_rps,
        per_host_max_connections=per_host_max_connections,
    )
    profile = str(task.network_profile)
    if egress and channel == "broker" and broker_proxy is None and profile != "lab":
        raise SpecError("POLICY_DENIED", "a broker job needs the proxy of its job network")
    if permissions.targetBinding == "required" and not policy.target_ips:
        raise SpecError(
            "POLICY_DENIED",
            "targetBinding=required but no task target could be resolved to an address",
        )
    artifact_digest = artifact_target(manifest, input_values)
    return ContainerSpec(
        job_id=job_id,
        image_digest=text(runtime.imageDigest),
        args=args,
        cpu=float(budget.cpu),
        memory_mb=int(budget.memoryMb),
        timeout_seconds=int(budget.timeoutSeconds),
        max_output_bytes=int(budget.maxOutputMb or DEFAULT_MAX_OUTPUT_MB) * MIB,
        network="exec" if egress else "none",
        network_profile="lab" if profile == "lab" else "internet",
        egress_mode=("broker" if channel == "broker" else "l3") if channel else None,
        egress_binding=policy.binding_hosts,
        egress_proxy=(
            broker_proxy if egress and channel == "broker" and profile != "lab" else None
        ),
        raw_socket=bool(permissions.rawSocket),
        artifact_digest=artifact_digest,
        scratch_mb=None if runtime.scratchMb is None else int(runtime.scratchMb),
    )


def artifact_target(manifest: ProviderManifest, input_values: Mapping[str, Any]) -> str | None:
    """The image digest M06 must stage for this job, or None for a non-artifact job.

    `runtime.artifactSource=oci-archive` means the capability analyses *the job's own target*: the
    platform writes exactly that image into `/in/image.tar` before the container starts. The value
    is the single signed input target (already re-checked against the task's refs above), so a job
    can never analyse an image other than the one its campaign seed authorized. Two targets, a
    non-digest value or a job that also opens egress are all refused before a container exists.
    """
    runtime = manifest.spec.runtime
    if runtime.artifactSource is None:
        return None
    if manifest.spec.permissions.networkAccess != "none":
        raise SpecError(
            "POLICY_DENIED",
            "runtime.artifactSource is only valid with permissions.networkAccess=none",
        )
    raw = input_values.get("targets")
    if not isinstance(raw, list) or len(raw) != 1 or not isinstance(raw[0], str):
        raise SpecError(
            "POLICY_DENIED",
            "an artifact job takes exactly one image target; the manifest stages one image",
        )
    projection = project_target(raw[0])
    if not projection.startswith("oci:"):
        raise SpecError("POLICY_DENIED", f"artifact target {raw[0]!r} is not an image digest")
    return projection[4:]
