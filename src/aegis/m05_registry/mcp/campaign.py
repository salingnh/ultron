"""The campaign facts `tools/list` needs: which capabilities this campaign may not run, and the
per-host rate cap its RoE sets.

`contracts/mcp/README.md` requires the published tool list to be filtered by the campaign's
`capability_denylist`; the policy lives in `policy_snapshot` (0001) and the campaign points at its
current version. Reading it per `tools/list` (instead of caching it in the session) means an adopted
policy takes effect on the next list, which is what "the request must fit the campaign snapshot"
means at the point of publication. Item 134 adds the rate cap: the published `rate_limit` maximum
is the campaign's `rate_limits.requests_per_second_per_host`, the same value M05 refuses above.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, Protocol

import psycopg

__all__ = ["InMemoryCampaignPolicies", "PostgresCampaignPolicies", "PolicySource"]


class PolicySource(Protocol):
    def capability_denylist(self, campaign_id: str) -> frozenset[str]:
        """Capability ids the campaign's current policy snapshot forbids."""
        ...

    def rate_cap(self, campaign_id: str) -> float | None:
        """The campaign's `rate_limits.requests_per_second_per_host`, or None when unset."""
        ...

    def connection_cap(self, campaign_id: str) -> int | None:
        """The campaign's `rate_limits.max_concurrent_connections_per_host`, or None."""
        ...

    def packet_cap(self, campaign_id: str) -> float | None:
        """The campaign's `rate_limits.packets_per_second`, or None when unset."""
        ...


class InMemoryCampaignPolicies:
    def __init__(
        self,
        denylists: Mapping[str, frozenset[str]] | None = None,
        rate_caps: Mapping[str, float] | None = None,
        *,
        connection_caps: Mapping[str, int] | None = None,
        packet_caps: Mapping[str, float] | None = None,
    ) -> None:
        self._denylists = dict(denylists or {})
        self._rate_caps = dict(rate_caps or {})
        self._connection_caps = dict(connection_caps or {})
        self._packet_caps = dict(packet_caps or {})

    def capability_denylist(self, campaign_id: str) -> frozenset[str]:
        return self._denylists.get(campaign_id, frozenset())

    def rate_cap(self, campaign_id: str) -> float | None:
        return self._rate_caps.get(campaign_id)

    def connection_cap(self, campaign_id: str) -> int | None:
        return self._connection_caps.get(campaign_id)

    def packet_cap(self, campaign_id: str) -> float | None:
        return self._packet_caps.get(campaign_id)


class PostgresCampaignPolicies:
    def __init__(self, connect: Callable[[], psycopg.Connection[Any]]) -> None:
        self._connect = connect

    def capability_denylist(self, campaign_id: str) -> frozenset[str]:
        denied = (self._policy(campaign_id) or {}).get("capability_denylist") or []
        return frozenset(str(item) for item in denied)

    def rate_cap(self, campaign_id: str) -> float | None:
        return self._rate_limit(campaign_id, "requests_per_second_per_host")

    def connection_cap(self, campaign_id: str) -> int | None:
        value = self._rate_limit(campaign_id, "max_concurrent_connections_per_host")
        return None if value is None else int(value)

    def packet_cap(self, campaign_id: str) -> float | None:
        return self._rate_limit(campaign_id, "packets_per_second")

    def _rate_limit(self, campaign_id: str, key: str) -> float | None:
        rate_limits = (self._policy(campaign_id) or {}).get("rate_limits")
        if not isinstance(rate_limits, Mapping):
            return None
        value = rate_limits.get(key)
        return float(value) if isinstance(value, (int, float)) else None

    def _policy(self, campaign_id: str) -> Mapping[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT p.policy FROM campaign c JOIN policy_snapshot p "
                "ON p.policy_version = c.current_policy_version WHERE c.campaign_id = %s",
                (campaign_id,),
            ).fetchone()
        if row is None or not isinstance(row[0], Mapping):
            return None
        return row[0]
