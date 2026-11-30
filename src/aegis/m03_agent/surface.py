"""The campaign's surface: every host asset with its coverage, and the one "needs work" rule.

`context-bundle.v2.surface` is the map a session reasons from: one row per host asset the
campaign has touched (`asset_campaign`, kinds `domain`/`ip`), carrying its open-service count,
protocols, fingerprint/probe counts by state, observation count and - the fact the service
inventory cannot express - whether the asset was *scanned* and found nothing open (`discovery:
done, services: 0`) or was never scanned (`discovery: none`).

Why this exists (item 117): the observation window is a recency digest of 30 items. It is not a
completeness carrier, so a campaign whose window is cut must not be refused `objective_met` for
that alone. The map and the complete service inventory are the completeness carriers; a cut map
is what `CONTEXT_TRUNCATED` describes.

Every value here is derived from rows (M27 observations, M05 jobs, M01 targets) - never from model
output. `service_needs_work`/`asset_needs_work` are the single definition shared by the map's
prompt block and the scripted policy's stop gate, so the two cannot drift apart.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

__all__ = [
    "DISCOVERY_CAPABILITIES",
    "HTTP_PROTOCOLS",
    "MAX_SURFACE",
    "asset_needs_work",
    "build_surface",
    "discovery_from_status",
    "discovery_state",
    "service_host",
    "service_needs_work",
    "services_missing_fingerprint",
    "services_missing_probe",
    "surface_entries",
]

#: The capabilities that decide whether a host asset was looked at: a port scan for an address,
#: enumeration/resolution for a name. A job of one of these that names the asset is its discovery
#: fact; its absence is "never scanned", which is different from "scanned, nothing open".
DISCOVERY_CAPABILITIES = (
    "dns.enumerate_subdomains",
    "dns.resolve",
    "network.discover_services",
)
#: A probe only exists for an HTTP(S) service (a non-HTTP service has nothing to probe).
HTTP_PROTOCOLS = frozenset({"http", "https"})
#: `context-bundle.v2.surface` maxItems: the map is complete up to this many host assets.
MAX_SURFACE = 256


def service_host(key: str) -> str | None:
    """The host asset a `service:<address>:<port>/<tcp|udp>` key belongs to, as `ip:<address>`.

    The service key is the contract's own form (`contracts/common/ids.v2.schema.json`); the host
    address it carries is the address the job dialled, so the map's per-host counts never guess a
    relationship the graph does not hold. Any other key shape returns None and is left out of the
    per-host counts (the service inventory still lists it).
    """
    if not key.startswith("service:"):
        return None
    host, separator, tail = key[len("service:") :].rpartition(":")
    if not separator or not host:
        return None
    port, _, protocol = tail.partition("/")
    if not port.isdigit() or protocol not in ("tcp", "udp"):
        return None
    return f"ip:{host}"


def service_needs_work(service: Mapping[str, Any]) -> bool:
    """No fingerprint result yet, or an HTTP(S) service with no probe result yet."""
    if str(service.get("fingerprint")) != "done":
        return True
    return (
        str(service.get("protocol")).lower() in HTTP_PROTOCOLS
        and str(service.get("probe")) != "done"
    )


def services_missing_fingerprint(services: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Services no fingerprint job ever named (a recorded failure is not re-proposed)."""
    return [service for service in services if str(service.get("fingerprint")) == "none"]


def services_missing_probe(services: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """HTTP(S) services no probe job ever named (a recorded failure is not re-proposed)."""
    return [
        service
        for service in services
        if str(service.get("protocol")).lower() in HTTP_PROTOCOLS
        and str(service.get("probe")) == "none"
    ]


def asset_needs_work(asset: Mapping[str, Any]) -> bool:
    """The host still has work: it was never scanned, or one of its services is not finished.

    `done` is the only finished state; `pending` is in flight (the session waits, it does not
    re-propose), `none` is a gap and `failed` is a recorded failure the policy does not retry
    (M02's finalize refuses `objective_met` for the failed job instead).
    """
    if str(asset.get("discovery")) != "done":
        return True
    for field in ("fingerprint", "probe"):
        counts = asset.get(field) or {}
        for state in ("none", "pending", "failed"):
            if int(counts.get(state) or 0):
                return True
    return False


def discovery_from_status(
    status: str | None, error_code: str | None = None
) -> tuple[str, str | None]:
    """`(state, reason)` of a discovery job row: the same mapping as the service inventory."""
    if status is None:
        return "none", None
    if status == "SUCCEEDED":
        return "done", None
    if status in ("FAILED", "CANCELLED"):
        return "failed", str(error_code or status)
    return "pending", None


def discovery_state(
    key: str, jobs: Sequence[Mapping[str, Any]]
) -> tuple[str, str | None, str | None]:
    """`(state, job_id, reason)` of the newest discovery job naming `key` (jobs newest first)."""
    for job in jobs:
        if str(job.get("capability")) not in DISCOVERY_CAPABILITIES:
            continue
        if key not in [str(target) for target in (job.get("targets") or ())]:
            continue
        job_id = str(job["job_id"])
        state, reason = discovery_from_status(
            str(job.get("status")), job.get("error_code") if job.get("error_code") else None
        )
        return state, job_id, reason
    return "none", None, None


def build_surface(
    hosts: Sequence[Mapping[str, Any]], services: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """One `context-bundle.v2.surface` row per host asset, from rows only.

    `hosts` carries the per-asset facts the read model already has (`key`, `kind`, `observations`,
    `last_revision`, `discovery` and the optional discovery job id/reason); this function attaches
    the open services the service inventory found under each host. Service counts are taken from
    the inventory read, which is capped at `MAX_SERVICES`; a campaign over that cap records
    `services_omitted`, so the map is never the only thing hiding a service.
    """
    by_host: dict[str, list[Mapping[str, Any]]] = {}
    for service in services:
        host = service_host(str(service.get("key") or ""))
        if host is not None:
            by_host.setdefault(host, []).append(service)
    rows: list[dict[str, Any]] = []
    for asset in hosts:
        key = str(asset["key"])
        items = by_host.get(key, [])
        row: dict[str, Any] = {
            "key": key,
            "kind": str(asset["kind"]),
            "services": len(items),
            "protocols": sorted({str(item.get("protocol") or "tcp") for item in items})[:16],
            "fingerprint": _counts(items, "fingerprint"),
            "probe": _counts(
                [item for item in items if str(item.get("protocol")).lower() in HTTP_PROTOCOLS],
                "probe",
            ),
            "observations": int(asset.get("observations") or 0),
            "last_revision": int(asset.get("last_revision") or 0),
            "discovery": str(asset.get("discovery") or "none"),
        }
        if asset.get("discovery_job_id") is not None:
            row["discovery_job_id"] = str(asset["discovery_job_id"])
        if asset.get("discovery_reason") is not None:
            row["discovery_reason"] = str(asset["discovery_reason"])[:200]
        rows.append(row)
    return rows


def _counts(items: Iterable[Mapping[str, Any]], field: str) -> dict[str, int]:
    counts = {"done": 0, "pending": 0, "none": 0, "failed": 0}
    for item in items:
        state = str(item.get(field) or "none")
        counts[state if state in counts else "none"] += 1
    return counts


def surface_entries(surface: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The map rows that still need work, in the map's own order."""
    return [row for row in surface if asset_needs_work(row)]
