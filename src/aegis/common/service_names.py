"""The campaign's current name -> address answers, and the names a service can be probed by.

One read of M27's newest `dns.record` A/AAAA row per (name, type), restricted to assets the
campaign knows, is the only source of "this campaign resolved this name to this address". The M03
service inventory carries those names to the agent and to the scripted policy, and M05's virtual
host check (item 137) uses the same map, so the agent and the signer cannot disagree about which
names exist, and neither can guess a hostname the campaign never resolved.

A name that is only a CNAME target is not here: `dns.record` A/AAAA is the resolving answer, and
the parser records it on the queried name. A stale record is not a licence either: the broker
re-resolves at connect time and refuses an answer outside the signed target addresses (M06).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from typing import Any

__all__ = [
    "MAX_SERVICE_NAMES",
    "current_names",
    "names_for_service",
    "service_address",
]

#: `context-bundle.v2.services[].names` maxItems: the candidate vhosts a service row carries.
MAX_SERVICE_NAMES = 8

#: Newest A/AAAA record per (asset, record type) for every domain asset of one campaign.
CURRENT_NAMES_SQL = """
WITH latest AS (
    SELECT DISTINCT ON (o.subject_asset_id, o.value->>'type')
           a.canonical_key AS name, o.value->>'value' AS address
      FROM observation o
      JOIN asset a ON a.asset_id = o.subject_asset_id
      JOIN asset_campaign ac ON ac.asset_id = a.asset_id AND ac.campaign_id = %s
     WHERE o.campaign_id = %s
       AND a.kind = 'domain'
       AND o.predicate = 'dns.record'
       AND o.value->>'type' IN ('A', 'AAAA')
     ORDER BY o.subject_asset_id, o.value->>'type',
              o.revision DESC, o.observed_at DESC, o.observation_id DESC
)
SELECT name, address FROM latest
"""


def current_names(connection: Any, campaign_id: str) -> dict[str, tuple[str, ...]]:
    """Address -> `dns:<name>` keys of the campaign that currently resolve to it.

    The connection is any read handle (M03's read-only one, M05's, M02's); the statements are
    read-only and independent of the row factory. Each address carries at most
    `MAX_SERVICE_NAMES` sorted names - the same cap the context bundle publishes, so the inventory
    and the signer agree on what was offered.
    """
    by_address: dict[str, set[str]] = {}
    for row in connection.execute(CURRENT_NAMES_SQL, (campaign_id, campaign_id)).fetchall():
        # Two row factories reach this read: M03's positional connection and M27/M02's `dict_row`.
        name = row["name"] if isinstance(row, Mapping) else row[0]
        address = row["address"] if isinstance(row, Mapping) else row[1]
        key = str(name or "")
        if not key.startswith("dns:"):
            continue
        try:
            parsed = str(ipaddress.ip_address(str(address)))
        except ValueError:
            continue
        by_address.setdefault(parsed, set()).add(key.lower())
    return {
        address: tuple(sorted(names)[:MAX_SERVICE_NAMES])
        for address, names in sorted(by_address.items())
    }


def service_address(key: str) -> str | None:
    """The address part of a `service:<ip>:<port>/<transport>` key, canonical, or None."""
    if not key.startswith("service:"):
        return None
    body = key[len("service:") :]
    host, separator, tail = body.rpartition(":")
    if not separator or not host:
        return None
    port, _, transport = tail.partition("/")
    if not port.isdigit() or transport not in {"tcp", "udp"}:
        return None
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return None


def names_for_service(key: str, by_address: Mapping[str, tuple[str, ...]]) -> tuple[str, ...]:
    """The names the campaign resolved to the address of `key`."""
    address = service_address(key)
    if address is None:
        return ()
    return by_address.get(address, ())
