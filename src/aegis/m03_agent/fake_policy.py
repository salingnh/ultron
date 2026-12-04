"""The G1 stand-in for the model: a scripted lab policy wrapped in M04's budget and usage rules.

Leader decision for G1: the model is fake unless a live provider is configured (G1.2a). This is
that fake for the *session*, and it is a policy, not a model: it has no provider, no prompt
interpretation and **no database access**. It answers with the next contract-valid
`model-response.v2` from the same `ContextBundle` the prompt is rendered from
(`observe_context`, called by `nodes.build_context`).

Why the bundle and not the campaign's tables: the demo must prove the data path
**M06 (Subfinder) → M27 ingestion → `build_context` → context → M03's decision (DNSx)**, not the lab
inventory. A policy that read `scan_job`/`asset` directly would pass even if ingestion and the
context builder were broken; reading the bundle means the DNSx targets can only come from
observations M27 recorded (now from the M27 rows, after G1.4b from M23's projection). Everything the
policy decides from is in the bundle:

* the campaign's seed targets arrive as observations (`summary` = `campaign seed target ...`,
  `ref` = the seed's canonical key, raw value in `untrusted`) - the contract's own place for raw
  target text;
* what was already proposed arrives in `ledger.completed_objectives`, one code-generated line per
  finished job (`<capability> <job_id> <status>`), and in `ledger.pending_job_ids`;
* the names to resolve arrive as observations whose `ref` is their canonical key.

The demo it drives (card G1.2c, G1.5c, G1.6a, G1.6b):

1. seed domain -> `dns.enumerate_subdomains` on the seed observations (Subfinder);
2. after M27 recorded domain observations -> `dns.resolve` on them, with
   `depends_on = [<the enumerate job id>]` (DNSx after Subfinder);
3. an objective that asks for services/ports -> `network.discover_services` on the `ip:` refs the
   resolution recorded, with `depends_on = [<the resolve job id>]` (naabu after DNSx);
4. services the bundle's complete inventory reports as open -> `service.fingerprint` on **every**
   one without a result, with their ports (fingerprintx);
5. G1.6b: every open service without a fingerprint result -> `service.fingerprint`; then every
   http(s) service without a probe result -> `web.probe_http`, with `depends_on = [<a fingerprint
   job id>]` (httpx). Targets come from the bundle's complete `services` inventory, never from the
   observation window (`bundle.observations` is a bounded slice: it is the bug item 96 fixed);
6. MVP plug & play: HTTPS endpoints the bundle reports (`service.protocol` https, or an
   `app:https://…` the HTTP probe recorded with its certificate) -> `tls.fingerprint` on them when
   the objective asks for TLS/certificate data, with `depends_on` = the http probe job (tlsx);
7. enumeration finished with no new names -> `{"decision": "wait"}` (nothing to resolve, and
   nothing is invented); every capability the objective asks for proposed -> `{"decision": "stop"}`.

A campaign may also start from **address** seeds instead of a domain (the vulnlab cases do): there
is nothing to enumerate or resolve, so the same objective that asks for services starts at the port
step on those addresses. Steps 4 and 5 read the bundle's `services` inventory, never a list: a
service is fingerprinted because the campaign's rows say it is open, not because a fixture knows
the lab - and never because it happened to be inside the observation window.

The service step is gated on the *objective text*, the one thing a live model reads that the
generated bundle carries verbatim. `make demo-g1` keeps its two-job chain (its objective names
enumeration and resolution only); `make demo-discovery` states that it wants the services on the
resolved addresses, so the same policy continues one step further.

Every answer goes through `FakeModelClient` (M04), so the budget pre-check, the one-usage-row-
per-attempt rule and the response contract validation are exactly the production ones.
"""

from __future__ import annotations

import ipaddress
import json
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlsplit

from aegis.common.ports import Budget
from aegis.contracts_gen.agent.context_bundle_v2_schema import ContextBundle
from aegis.contracts_gen.agent.model_request_v2_schema import ModelRequest
from aegis.contracts_gen.agent.model_response_v2_schema import FinishReason, ModelResponse
from aegis.m03_agent.prompt import SEED_SUMMARY_PREFIX
from aegis.m03_agent.surface import (
    HTTP_PROTOCOLS,
    services_missing_fingerprint,
    services_missing_probe,
    surface_entries,
)
from aegis.m03_agent.wire import plain
from aegis.m04_model.fake import FakeModelClient
from aegis.m04_model.usage import InMemoryUsageSink, UsageSink

__all__ = [
    "DISCOVER",
    "ENUMERATE",
    "FINGERPRINT",
    "HTTP_PROTOCOLS",
    "PROBE_HTTP",
    "RESOLVE",
    "SEED_SUMMARY_PREFIX",
    "TLS_FINGERPRINT",
    "ContextObserver",
    "ScriptedLabPolicy",
    "job_lines",
]

ENUMERATE = "dns.enumerate_subdomains"
RESOLVE = "dns.resolve"
DISCOVER = "network.discover_services"
FINGERPRINT = "service.fingerprint"
PROBE_HTTP = "web.probe_http"
TLS_FINGERPRINT = "tls.fingerprint"
SCAN_ARTIFACT = "vuln.scan_artifact"
GENERATE_SBOM = "sbom.generate"
ENUMERATE_RATIONALE = (
    "Enumerate the subdomains of the campaign's authorized domain seeds to find more surface "
    "before resolving them"
)
RESOLVE_RATIONALE = (
    "Resolve the domain names the enumeration job discovered, so the campaign learns their "
    "addresses before the next step"
)
DISCOVER_RATIONALE = (
    "Scan the addresses the resolution step found for the ports this campaign is looking for, so "
    "the graph links each address to the services it exposes"
)
#: Objective text that asks for the port/service step. A live model reads the objective; the
#: scripted stand-in matches it, so one policy serves both demos (`make demo-g1` stops after the
#: DNS chain, `make demo-discovery` continues) without a second code path.
SERVICE_OBJECTIVE_HINTS = ("service", "port")
#: Ports the discovery step asks for. A plain lab port list: it is an input, not a tool default,
#: and every one of them has to be inside the signed binding before the container exists.
SERVICE_PORTS = (22, 80, 443, 2222, 6379, 8009, 8080)
ARTIFACT_RATIONALE = (
    "Analyse the operator-supplied image digest (SBOM, packages, CVE candidates) without running "
    "it, so the campaign's findings hang from the package assets inside that exact image"
)
SBOM_RATIONALE = (
    "Lay out the SBOM of the image digest (packages, licenses, paths) as the independent inventory "
    "the vulnerability providers' findings attach to; the image is read, never run"
)
TRIVY_RATIONALE = (
    "Match the image's installed packages against the pinned offline Trivy vulnerability database, "
    "so the graph gains CVE candidates with the tool's own evidence"
)
GRYPE_RATIONALE = (
    "Corroborate the image's CVE candidates with the independent Grype scanner and its pinned "
    "offline database; M20 merges the same package+CVE into one finding with one source per tool"
)
#: The providers this scripted chain names explicitly (the MCP request may select one when several
#: serve the same capability). Deployment registry order is not a contract: name them.
ARTIFACT_PROVIDERS = ("syft", "trivy", "grype")
#: Objective text that asks for the artifact-chain step (G2-D). The live model reads the objective;
#: the scripted stand-in matches the same words, so a campaign that does not ask for it stays a
#: pure discovery campaign.
ARTIFACT_OBJECTIVE_HINTS = ("artifact", "image", "sbom", "package", "container")
FINGERPRINT_RATIONALE = (
    "Identify the protocol, banner and product version of every service the port scan found, so "
    "the graph can link each open port to the software (and CPE) behind it"
)
PROBE_HTTP_RATIONALE = (
    "Probe HTTP on the services fingerprinting identified as http(s), so the graph gains the "
    "application, its technologies and its TLS certificate"
)
#: Protocols `web.probe_http` accepts a service for.
#: `http`/`https` are the protocols `web.probe_http` accepts; the inventory asks for a probe only
#: for those (a non-HTTP service has no probe to make). Imported from `surface` so the map, the
#: prompt and this policy share one definition (item 117).
SERVICE_PACKETS_PER_SECOND = 100
#: Objective text that asks for the TLS-certificate step. A live model reads the tools M05
#: publishes; this scripted stand-in can only read the objective, so the step stays opt-in.
TLS_OBJECTIVE_HINTS = ("tls", "certificate")
TLS_RATIONALE = (
    "Read the certificate and negotiated session of every https service the campaign already "
    "knows, so the graph records who issued it, for which names and until when"
)
#: Per-connection budget of the fingerprint run (fingerprintx `-w`); the job budget is the
#: manifest's `budget.timeoutSeconds`, this only bounds a single connect/banner read.
FINGERPRINT_TIMEOUT_MS = 2000
#: httpx `-timeout`, in seconds.
HTTP_TIMEOUT_SECONDS = 10
#: Provider parameters the pinned argv templates render (`-t`, `-rl`). The contract makes both
#: optional ("absent = the provider's default"), but the template can only render a value, so the
#: policy states them: a job whose input omits them is refused by M06 before a container exists
#: (G1.5c demo evidence; see the report's out-of-scope proposals). 4 is inside Subfinder's and
#: DNSx's pinned `budget.maxConcurrency` (4 and 8).
LAB_CONCURRENCY = 4
LAB_RATE_LIMIT = 5.0
#: Characters per token approximation used for the fake usage numbers (no provider is called).
CHARS_PER_TOKEN = 4
OUTPUT_TOKENS = 96
#: Sessions whose bundle is remembered (a worker may run several activities at once).
MAX_REMEMBERED_BUNDLES = 256


class ContextObserver(Protocol):
    """A model stand-in that needs the session's bundle: the same data the prompt is built from."""

    def observe_context(self, bundle: ContextBundle) -> None: ...


def _rate_limit(bundle: ContextBundle) -> float:
    """The campaign's own request cap, so the proposed `-rl` can never exceed it (M05 checks)."""
    summary = bundle.policy_summary or {}
    limits = summary.get("rate_limits") or {}
    value = limits.get("requests_per_second_per_host") if isinstance(limits, dict) else None
    if value is None:
        return LAB_RATE_LIMIT
    return max(0.001, min(float(value), LAB_RATE_LIMIT))


def job_lines(bundle: ContextBundle) -> list[tuple[str, str, str]]:
    """The `ledger.completed_objectives` lines as `(capability, job_id, status)`.

    `build_context` writes them as `<capability> <job_id> <status>` from the campaign's job rows, so
    a reader (this policy, or a live model reading the prompt) gets the campaign's history from the
    bundle instead of from the database. A line that does not have that shape is ignored, never
    guessed at.
    """
    lines: list[tuple[str, str, str]] = []
    for line in (bundle.ledger.completed_objectives if bundle.ledger is not None else None) or ():
        parts = str(line).split()
        if len(parts) == 3:
            lines.append((parts[0], parts[1], parts[2]))
    return lines


def bundle_observations(bundle: ContextBundle) -> list[tuple[str, str, Any]]:
    """`(predicate, subject key, value)` for the bundle's observations, parsed from its own fields.

    `build_context` writes each observation as `summary = "<predicate> on <subject>"`, `ref` = the
    subject's canonical key and the value into `untrusted` (the prompt wraps it as untrusted text).
    The policy reads exactly those fields - no database, no lab inventory - and treats a value that
    is not JSON as the plain string it is (the graph read model summarises a string value without
    JSON-quoting it).
    """
    parsed: list[tuple[str, str, Any]] = []
    for item in bundle.observations:
        summary = str(plain(item.summary))
        predicate, separator, _ = summary.partition(" on ")
        if not separator:
            continue
        parsed.append((predicate.strip(), str(plain(item.ref)), _observation_value(item)))
    return parsed


def _observation_value(item: Any) -> Any:
    raw = item.untrusted
    if raw is None:
        return None
    try:
        return json.loads(str(raw))
    except ValueError:
        return str(raw)


def bundle_surface(bundle: ContextBundle) -> list[dict[str, Any]]:
    """The host-asset map as `context-bundle.v2.surface` carries it.

    This is the policy's target source for discovery and the input of its stop gate: the
    observation window is a recency digest, so it cannot say whether an address was ever scanned.
    The map is written by code from rows; the policy reads only its typed fields.
    """
    rows: list[dict[str, Any]] = []
    for item in bundle.surface or ():
        row: dict[str, Any] = {
            "key": str(plain(item.key)),
            "kind": str(plain(item.kind)),
            "services": int(plain(item.services)),
            "discovery": str(plain(item.discovery)),
        }
        for name in ("fingerprint", "probe"):
            counts = getattr(item, name)
            row[name] = {
                state: int(plain(getattr(counts, state)))
                for state in ("done", "pending", "none", "failed")
            }
        rows.append(row)
    return rows


def bundle_services(bundle: ContextBundle) -> list[dict[str, Any]]:
    """The campaign's complete open-service inventory, as `context-bundle.v2.services` carries it.

    This is the only target source for `service.fingerprint` and `web.probe_http`: the observation
    window is capped (30) and paginated (20 from the graph), so deriving a work list from it
    silently drops services (the item 96 defect). A service with `fingerprint == "none"` or, for
    http(s), `probe == "none"` has no result and no recorded failure yet.
    """
    return [
        {
            "key": str(item.key),
            "protocol": str(item.protocol),
            "fingerprint": str(item.fingerprint),
            # `Id` is a contract RootModel (`plain`); `str()` would give "root='<uuid>'".
            "fingerprint_job_id": (
                None if item.fingerprint_job_id is None else str(plain(item.fingerprint_job_id))
            ),
            "probe": str(item.probe),
            "probe_job_id": (None if item.probe_job_id is None else str(plain(item.probe_job_id))),
            # Item 171: the newest tls.fingerprint job naming the service, so the TLS step runs
            # only for a probed service that has no TLS result yet.
            "tls": str(getattr(item, "tls", None) or "none"),
            "tls_job_id": (
                None if getattr(item, "tls_job_id", None) is None else str(plain(item.tls_job_id))
            ),
            # Item 137: the names the campaign resolved to the service address, the only source
            # for a virtual-host probe. `plain()` because the contract models are RootModels.
            "names": [str(plain(name)) for name in (item.names or ())],
        }
        for item in (bundle.services or ())
    ]


def https_services(bundle: ContextBundle) -> list[str]:
    """Service keys of the HTTPS endpoints in the bundle, from what the previous step recorded.

    Two sources, both observations in the bundle's own window (never a lab list):

    * `service.protocol = https` - the fingerprinter identified the service as HTTPS;
    * a `tls.certificate` on an `app:https://host:port` - the HTTP probe already saw the scheme and
      the port. The application key names either the service address (an IP probe) or a virtual
      host; a virtual host is mapped back through the inventory's `names` (item 137), never turned
      into a `service:<name>:...` key. This second source exists because the bundle carries only
      the observations of the current cycle's revision window: after the HTTP probe the
      fingerprinter's protocol observation is older than the cursor, so a TLS step that only read
      `service.protocol` would never see an HTTPS service.
    """
    services = bundle_services(bundle)
    keys = {
        subject
        for predicate, subject, value in bundle_observations(bundle)
        if predicate == "service.protocol"
        and subject.startswith("service:")
        and str(value).lower() == "https"
    }
    by_name = {str(name): str(item["key"]) for item in services for name in item.get("names") or ()}
    for predicate, subject, _ in bundle_observations(bundle):
        if predicate == "tls.certificate" and subject.startswith("app:https://"):
            service = service_from_application(subject, by_name)
            if service is not None:
                keys.add(service)
    return sorted(keys)


def service_from_application(key: str, by_name: Mapping[str, str] | None = None) -> str | None:
    """`app:https://host:port` -> the service key it belongs to (None when not attributable).

    For an application on an address, the service key is the same endpoint (`service:<ip>:<port>/
    tcp`). For an application on a campaign name, the mapping comes from the inventory's `names`
    (item 137): the name is not an address and must never be turned into a service key of its own.
    """
    parts = urlsplit(key[len("app:") :])
    port = parts.port
    host = parts.hostname
    if parts.scheme != "https" or not host or port is None:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return (by_name or {}).get(f"dns:{host.lower()}")
    authority = f"[{host}]" if ":" in host else host
    return f"service:{authority}:{port}/tcp"


def _vhost_rows(services: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    """The (service, name) rows a probe can use, one per inventory name, capped by the schema.

    Only names the inventory carries - i.e. the ones the campaign resolved to the service address.
    The probe input schema caps `hosts` at 256; 100 services x their names stays under it in the
    scripted chain, and a name list per service is already capped at 8.
    """
    rows = [
        {"service": str(item["key"]), "name": str(name)}
        for item in services
        for name in item.get("names") or ()
    ]
    return rows[:256]


def service_port(key: str) -> int:
    """The port of a `service:<host>:<port>/<transport>` key (the key is contract-validated)."""
    body = key.split(":", 1)[1]
    return int(body.rsplit(":", 1)[1].split("/", 1)[0])


@dataclass
class ScriptedLabPolicy:
    """The lab demo's decisions, from the session's bundle (never a provider or a database)."""

    provider: str = "openai"
    model: str = "scripted-lab"
    usage: UsageSink = field(default_factory=InMemoryUsageSink)
    calls: list[ModelRequest] = field(default_factory=list, init=False)
    responses: list[ModelResponse] = field(default_factory=list, init=False)
    bundles: dict[str, ContextBundle] = field(default_factory=dict, init=False)

    def observe_context(self, bundle: ContextBundle) -> None:
        """The session's bundle, keyed by session id (one worker may run several sessions)."""
        session_id = str(plain(bundle.session_id))
        self.bundles[session_id] = bundle
        while len(self.bundles) > MAX_REMEMBERED_BUNDLES:
            self.bundles.pop(next(iter(self.bundles)))

    async def complete(self, request: ModelRequest, budget: Budget) -> ModelResponse:
        self.calls.append(request)
        response = self.decide(request)
        self.responses.append(response)
        # The budget pre-check, the usage row and the contract validation are M04's, not a copy.
        return await FakeModelClient(responses=[response], usage=self.usage).complete(
            request, budget
        )

    # --- the script ---------------------------------------------------------------------------
    def decide(self, request: ModelRequest) -> ModelResponse:
        bundle = self.bundles.get(str(plain(request.session_id)))
        if bundle is None:
            raise RuntimeError(
                "ScriptedLabPolicy has no ContextBundle for session "
                f"{plain(request.session_id)}: the session must call observe_context() before the "
                "first plan call"
            )
        jobs = job_lines(bundle)
        enumerated = [job for job in jobs if job[0] == ENUMERATE]
        resolved = [job for job in jobs if job[0] == RESOLVE]
        surface = bundle_surface(bundle)
        pending = [
            str(plain(item))
            for item in (bundle.ledger.pending_job_ids if bundle.ledger is not None else None) or []
        ]
        seeds = _refs(bundle, seed=True)
        # the seed itself may also be recorded as an observation once M27 knows the asset; it is not
        # a name the enumeration discovered
        discovered = [ref for ref in _refs(bundle, seed=False) if ref not in seeds]
        # Addresses the campaign may scan: the IP seeds themselves (a campaign can start from
        # them, as the vulnlab cases do) plus every address a resolution recorded.
        address_seeds = _refs(bundle, seed=True, prefix="ip:")
        discovered_addresses = [
            ref for ref in _refs(bundle, seed=False, prefix="ip:") if ref not in seeds
        ]
        addresses = list(dict.fromkeys(address_seeds + discovered_addresses))
        objective = str(plain(bundle.objective.text)).lower()
        wants_services = any(hint in objective for hint in SERVICE_OBJECTIVE_HINTS)
        wants_tls = any(hint in objective for hint in TLS_OBJECTIVE_HINTS)
        if pending:
            return self._decision(
                request,
                "wait",
                f"{len(pending)} job(s) still in flight; their results arrive in a later session",
            )
        # G2-D: an image seed is read by the artifact tools, never executed. The chain is SBOM
        # (Syft) -> vulnerability match (Trivy) -> independent corroboration (Grype), each one job
        # per image; the two vulnerability providers are named explicitly so both run even though
        # they share a capability. A campaign that does not ask for it keeps its discovery chain.
        image_seeds = _refs(bundle, seed=True, prefix="oci:")
        artifact_jobs = [job for job in jobs if job[0] == SCAN_ARTIFACT]
        sbom_jobs = [job for job in jobs if job[0] == GENERATE_SBOM]
        wants_artifact = any(hint in objective for hint in ARTIFACT_OBJECTIVE_HINTS)
        if image_seeds and wants_artifact and not sbom_jobs:
            return self._tool_call(
                request,
                GENERATE_SBOM,
                ["sbom"],
                {
                    "input": {"targets": image_seeds[:8]},
                    "provider": ARTIFACT_PROVIDERS[0],
                    "rationale": SBOM_RATIONALE,
                    "expected_signal": "packages, licenses and paths of the image SBOM",
                    "priority": 90,
                },
            )
        if image_seeds and wants_artifact and len(artifact_jobs) == 0:
            return self._tool_call(
                request,
                SCAN_ARTIFACT,
                ["artifact-scan"],
                {
                    "input": {"targets": image_seeds[:8]},
                    "provider": "trivy",
                    "rationale": TRIVY_RATIONALE,
                    "expected_signal": "packages and CVE candidates for the image digest",
                    "priority": 88,
                },
            )
        if image_seeds and wants_artifact and len(artifact_jobs) == 1:
            return self._tool_call(
                request,
                SCAN_ARTIFACT,
                ["artifact-corroborate"],
                {
                    "input": {"targets": image_seeds[:8]},
                    "provider": "grype",
                    "rationale": GRYPE_RATIONALE,
                    "expected_signal": (
                        "an independent provider's CVE candidates for the same image"
                    ),
                    "priority": 86,
                },
            )
        if image_seeds and len(artifact_jobs) >= 2:
            return self._decision(
                request,
                "stop",
                "the image SBOM and both vulnerability providers are proposed; the campaign "
                "objective is met",
            )

        domain_campaign = bool(seeds)
        if not domain_campaign and not address_seeds:
            return self._decision(
                request,
                "wait",
                "the context bundle carries no domain or address seed target, so there is nothing "
                "to enumerate or scan",
            )
        if domain_campaign and not enumerated:
            return self._tool_call(
                request,
                ENUMERATE,
                ["subdomain-enum"],
                {
                    "input": {
                        "targets": seeds[:100],
                        "concurrency": LAB_CONCURRENCY,
                        "rate_limit": _rate_limit(bundle),
                    },
                    "rationale": ENUMERATE_RATIONALE,
                    "expected_signal": "new subdomains of the seed domains",
                    "priority": 80,
                },
            )
        if domain_campaign and not resolved:
            if not discovered:
                return self._decision(
                    request,
                    "wait",
                    f"{ENUMERATE} {enumerated[0][1]} produced no new domain name in the context "
                    "bundle, so there is nothing to resolve",
                )
            return self._tool_call(
                request,
                RESOLVE,
                ["dns-resolve"],
                {
                    "input": {"targets": discovered[:100], "concurrency": LAB_CONCURRENCY},
                    "rationale": RESOLVE_RATIONALE,
                    "expected_signal": "A/AAAA/CNAME records for the enumerated names",
                    "depends_on": [enumerated[0][1]],
                    "priority": 70,
                },
            )
        if wants_services:
            # Discovery targets come from the surface map, not from a "has a discover job run"
            # flag: an address resolved after the first scan is still unscanned, and an address
            # whose job failed is not re-proposed (M02's finalize refuses `objective_met` for it).
            unscanned = [
                row["key"]
                for row in surface_entries(surface)
                if row["kind"] == "ip" and row["discovery"] == "none"
            ]
            if unscanned:
                call: dict[str, Any] = {
                    "input": {
                        "targets": unscanned[:100],
                        "ports": list(SERVICE_PORTS),
                        "packets_per_second": SERVICE_PACKETS_PER_SECOND,
                        "concurrency": 1,
                    },
                    "rationale": DISCOVER_RATIONALE,
                    "expected_signal": "open ports on the campaign's addresses (EXPOSES edges)",
                    "priority": 80,
                }
                if resolved:
                    call["depends_on"] = [resolved[0][1]]
                return self._tool_call(request, DISCOVER, ["network-discover-services"], call)
            if not addresses and not bundle_services(bundle):
                # A domain campaign only reaches this with no recorded address (a resolution that
                # found nothing); an address campaign always has its seeds.
                detail = (
                    f"{RESOLVE} {resolved[0][1]} recorded no address in the context bundle"
                    if resolved
                    else "the context bundle carries no address"
                )
                return self._decision(
                    request, "wait", f"{detail}, so there is nothing to scan for services"
                )
        services = bundle_services(bundle)
        # The ledger's `pending_job_ids` already made this session wait when a job is in flight, so
        # "none" here means no job ever named the service: the complete inventory says which ones.
        # The same `service_needs_work` definition the surface map renders (item 117).
        to_fingerprint = services_missing_fingerprint(services)
        if to_fingerprint:
            targets = [item["key"] for item in to_fingerprint][:100]
            return self._tool_call(
                request,
                FINGERPRINT,
                ["service-fingerprint"],
                {
                    "input": {
                        "targets": targets,
                        "ports": sorted({service_port(key) for key in targets}),
                        "timeout_ms": FINGERPRINT_TIMEOUT_MS,
                    },
                    "rationale": FINGERPRINT_RATIONALE,
                    "expected_signal": "protocol, banner and product/version/CPE per open service",
                    "priority": 55,
                },
            )
        to_probe = services_missing_probe(services)
        if to_probe:
            targets = [item["key"] for item in to_probe][:100]
            probe_input: dict[str, Any] = {
                "targets": targets,
                "ports": sorted({service_port(key) for key in targets}),
                "concurrency": LAB_CONCURRENCY,
                "timeout_seconds": HTTP_TIMEOUT_SECONDS,
            }
            # Item 137: probe each service by the names the campaign resolved to its address, so a
            # CDN/reverse proxy sees Host/SNI = name instead of the address. No name is invented:
            # the list comes from the same inventory read M05 checks.
            vhosts = _vhost_rows(to_probe)
            if vhosts:
                probe_input["hosts"] = vhosts
            probe: dict[str, Any] = {
                "input": probe_input,
                "rationale": PROBE_HTTP_RATIONALE,
                "expected_signal": (
                    "application, technologies and TLS certificate per http(s) service"
                ),
                "priority": 50,
            }
            fingerprint_job = next(
                (item["fingerprint_job_id"] for item in services if item["fingerprint_job_id"]),
                None,
            )
            if fingerprint_job:
                probe["depends_on"] = [fingerprint_job]
            return self._tool_call(request, PROBE_HTTP, ["web-probe"], probe)
        # Item 171: the TLS step is for a probed https service with no TLS result, taken from the
        # same inventory the bundle carries (a failed TLS job is shown but not automatically
        # retried, mirroring the fingerprint/probe rule).
        tls_services = {
            str(item["key"]): item
            for item in bundle_services(bundle)
            if str(item.get("tls") or "none") == "none" and str(item.get("probe")) == "done"
        }
        https = [key for key in https_services(bundle) if key in tls_services]
        if wants_tls and https:
            targets = https[:100]
            tls_input: dict[str, Any] = {
                "targets": targets,
                "ports": sorted({service_port(key) for key in targets}),
                "concurrency": LAB_CONCURRENCY,
                "timeout_seconds": HTTP_TIMEOUT_SECONDS,
            }
            # Item 137: SNI must be the campaign name, not the address, for the same reason the
            # HTTP probe sends Host = name. The named endpoint is an application, so tlsx records
            # the certificate on app:https://<name>:<port>.
            selected = [item for item in services if str(item["key"]) in set(targets)]
            tls_hosts = _vhost_rows(selected)
            if tls_hosts:
                tls_input["hosts"] = tls_hosts
            fingerprint_tls: dict[str, Any] = {
                "input": tls_input,
                "rationale": TLS_RATIONALE,
                "expected_signal": (
                    "certificate subject/SANs/issuer/validity and the negotiated TLS session per "
                    "https service"
                ),
                "priority": 45,
            }
            probe_job = next(
                (item["probe_job_id"] for item in services if item["probe_job_id"]),
                None,
            )
            if probe_job:
                fingerprint_tls["depends_on"] = [probe_job]
            return self._tool_call(request, TLS_FINGERPRINT, ["tls-fingerprint"], fingerprint_tls)
        if wants_services:
            remaining = [
                row
                for row in surface_entries(surface)
                if row["kind"] == "ip" and row["discovery"] == "none"
            ]
            if remaining:  # pragma: no cover - the discovery step above proposes every one
                return self._decision(
                    request,
                    "wait",
                    f"{len(remaining)} address(es) still unscanned; the next session proposes them",
                )
        if services:
            return self._decision(
                request,
                "stop",
                "every host asset has a discovery result (or a recorded failure), every open "
                "service has a fingerprint result (or a recorded failure), every http(s) service "
                "has a probe result (or a recorded failure), and every https service has a TLS "
                "fingerprint when the objective asks for it; the campaign objective is met",
            )
        return self._decision(
            request,
            "stop",
            "enumeration, resolution, service discovery, fingerprint, web probe and TLS are "
            "proposed; the campaign objective is met",
        )

    # --- response builders --------------------------------------------------------------------
    def _tool_call(
        self,
        request: ModelRequest,
        tool: str,
        tags: list[str],
        arguments: dict[str, Any],
    ) -> ModelResponse:
        call_id = f"call-{uuid.uuid4().hex[:16]}"
        message = {
            "role": "assistant",
            "content": [
                {"type": "text", "text": f"Next step: {tool} ({', '.join(tags)})."},
                {
                    "type": "tool_call",
                    "call": {
                        "id": call_id,
                        "name": tool,
                        "arguments": dict(arguments),
                        "arguments_raw": json.dumps(dict(arguments), sort_keys=True),
                    },
                },
            ],
        }
        return self._response(request, FinishReason.tool_calls, message=message)

    def _decision(self, request: ModelRequest, decision: str, summary: str) -> ModelResponse:
        parsed = {"decision": decision, "summary": summary}
        return self._response(
            request,
            FinishReason.completed,
            message={"role": "assistant", "content": [{"type": "text", "text": summary}]},
            parsed=parsed,
        )

    def _response(
        self,
        request: ModelRequest,
        finish: FinishReason,
        *,
        message: dict[str, Any] | None = None,
        parsed: dict[str, Any] | None = None,
    ) -> ModelResponse:
        prompt_chars = sum(
            len(str(block.get("text") or ""))
            for item in request.messages
            for block in _blocks(item)
        )
        payload: dict[str, Any] = {
            "provider": self.provider,
            "model": self.model,
            "finish_reason": finish,
            "provider_meta": {
                "provider": self.provider,
                "response_id": f"scripted-{uuid.uuid4().hex[:16]}",
                "model_version": "scripted-lab/1",
                "raw_finish_reason": finish.value,
            },
            "usage": {
                "input_tokens": max(1, prompt_chars // CHARS_PER_TOKEN),
                "output_tokens": OUTPUT_TOKENS,
                "cost_usd": 0.0,
                "latency_ms": 1,
            },
        }
        # `model-response.v2` forbids `parsed`/`error` for a `tool_calls` answer (and requires
        # `parsed` for `completed`): an absent key, never an explicit null.
        if message is not None:
            payload["message"] = dict(message)
        if parsed is not None:
            payload["parsed"] = dict(parsed)
        return ModelResponse.model_validate(payload)


def _blocks(message: Any) -> list[dict[str, Any]]:
    from aegis.m03_agent.wire import blocks

    return blocks(message)


def _refs(bundle: ContextBundle, *, seed: bool, prefix: str = "dns:") -> list[str]:
    """Refs of the bundle's observations with `prefix`, split into seed targets and discovered."""
    refs: list[str] = []
    for observation in bundle.observations:
        ref = str(plain(observation.ref))
        if not ref.startswith(prefix):
            continue
        is_seed = str(plain(observation.summary)).startswith(SEED_SUMMARY_PREFIX)
        if is_seed is seed and ref not in refs:
            refs.append(ref)
    return refs
