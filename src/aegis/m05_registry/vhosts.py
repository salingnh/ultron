"""Virtual-host targets of a web/TLS probe (item 137): a campaign-resolved name for a service.

`web.probe_http`/`tls.fingerprint` take `hosts: [{service, name}]`. The service key remains the
job's target (P3c: one TargetRef per target, unchanged); the name is *not* a new target ref. It is
the virtual host the tool sends, and it may only be one the campaign itself resolved:

* it must be a `dns:` key of a domain asset in `asset_campaign`, and
* that name's current `dns.record` A/AAAA answer (`common.service_names`, the same read M03 puts
  in the context bundle) must contain the service address.

No name is derived from a page title, a certificate SAN or a provider guess; a name the campaign
never resolved to this address is `INPUT_INVALID`. On the internet profile M05 then applies the
same authorization a name target gets (suffix, foreign CNAME, wildcard) and signs `dns:<name>`
into the egress binding, so the broker may resolve it - and M06 refuses a signed task whose
`hosts` name is absent from that binding.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

import psycopg

from aegis.common import service_names
from aegis.m05_registry.errors import M05Error

__all__ = ["resolve_vhosts"]


def resolve_vhosts(
    conn: psycopg.Connection[object],
    *,
    campaign_id: str,
    merged_input: Mapping[str, object],
) -> tuple[str, ...]:
    """Validate `input.hosts` against the campaign's own resolution; return the signed names.

    The rows keep the (service, name) pairing the tool needs; the binding only needs the names, so
    a duplicate name under two services is signed once. `targets` is the resolved TargetRefs of
    `input.targets` (the service keys), and every row's `service` must be one of them verbatim:
    a row cannot introduce a service the job did not target.
    """
    raw = merged_input.get("hosts")
    if raw is None:
        return ()
    if not isinstance(raw, list) or not raw:
        raise M05Error.input_invalid(
            "input.hosts must be a non-empty array when present", field="/input/hosts"
        )
    values = merged_input.get("targets")
    services = {str(value) for value in values} if isinstance(values, (list, tuple)) else set()
    names_by_address = service_names.current_names(conn, campaign_id)
    signed: list[str] = []
    seen: set[tuple[str, str]] = set()
    for index, row in enumerate(raw):
        if not isinstance(row, Mapping):
            raise M05Error.input_invalid(
                f"input.hosts[{index}] must be an object", field=f"/input/hosts/{index}"
            )
        service = str(row.get("service") or "")
        name = str(row.get("name") or "").strip().lower().rstrip(".")
        if service not in services:
            raise M05Error.input_invalid(
                f"input.hosts[{index}].service {service!r} is not one of input.targets",
                field=f"/input/hosts/{index}/service",
            )
        if not name.startswith("dns:"):
            raise M05Error.input_invalid(
                f"input.hosts[{index}].name {name!r} is not a dns: canonical key",
                field=f"/input/hosts/{index}/name",
            )
        address = service_names.service_address(service)
        if address is None:
            raise M05Error.input_invalid(
                f"input.hosts[{index}].service {service!r} is not service:<ip>:<port>/tcp",
                field=f"/input/hosts/{index}/service",
            )
        if (service, name) in seen:
            raise M05Error.input_invalid(
                f"input.hosts names ({service}, {name}) twice", field=f"/input/hosts/{index}"
            )
        seen.add((service, name))
        known = service_names.names_for_service(service, names_by_address)
        if name not in known:
            shown = ", ".join(known) if known else "none"
            raise M05Error.input_invalid(
                f"input.hosts[{index}].name {name!r} is not a campaign name resolving to "
                f"{address} (current names for this service: {shown}); a virtual host is only "
                "the name the campaign itself resolved",
                field=f"/input/hosts/{index}/name",
            )
        if name not in signed:
            signed.append(name)
    return tuple(signed)


def vhost_hosts(names: Sequence[str]) -> tuple[str, ...]:
    """The bare names of signed `dns:` keys (the form the authorization rules take)."""
    out: list[str] = []
    for value in names:
        host = value.strip().lower().rstrip(".")
        if host.startswith("dns:"):
            host = host[4:]
        if host and host not in out:
            out.append(host)
    return tuple(out)
