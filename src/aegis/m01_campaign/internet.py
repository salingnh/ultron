"""Authorize an internet campaign's seed targets before the campaign exists (item 130).

M05 refuses to sign a job whose target the RoE does not authorize (`target_passive_only`, a CNAME
that leaves `authorized_suffixes`, a wildcard zone). Until this module existed only M05 enforced
that rule, so `POST /campaigns` accepted a campaign whose jobs could never run actively: the
campaign started, its target stayed passive-only, and it ended without coverage. M01 now applies
the *same* functions (`aegis.common.target_authorization`) to the seeds at create and at every RoE
adopt, before any row is written. M05 keeps its check as defence in depth: the DNS the rule reads
can change between the create and the job.

The rule deliberately starts DNS at create time for an internet campaign: an unresolvable name, an
escaping CNAME or a wildcard zone is refused exactly as M05 would refuse it at signing (unknown is
not clean, R5), so a campaign that would silently stay passive never exists. `network_profile`
`lab` is untouched.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping, Sequence
from typing import Any

from aegis.common.target_authorization import (
    ActiveProvenance,
    SystemTargetBinder,
    TargetBinder,
    TargetNotAuthorized,
    address_literal,
    authorized_suffixes,
    check_address_authorization,
    check_domain_authorization,
    has_authorization,
    seed_networks,
)

from .errors import CampaignPolicyDenied
from .targets import SeedTarget

__all__ = ["check_internet_targets"]


def check_internet_targets(
    *,
    seeds: Sequence[SeedTarget],
    policy: Mapping[str, Any],
    binder: TargetBinder | None = None,
    field: str = "/targets",
) -> None:
    """Refuse an internet campaign whose seeds the RoE does not authorize.

    Raises `CampaignPolicyDenied` with the M05 rule and a message naming the target and the
    authorized suffixes; the caller has not written anything yet, so a refusal leaves no campaign
    behind. `binder=None` uses the system resolver; tests inject a deterministic one.
    """
    profile = str(policy.get("network_profile") or "internet")
    if profile != "internet":
        return
    if not has_authorization(policy):
        raise CampaignPolicyDenied(
            "authorization_missing",
            "an internet campaign needs a structured authorization in its RoE "
            "(owner, reference, date, authorized_suffixes)",
            field="/policy/authorization",
        )
    suffixes = authorized_suffixes(policy)
    active_binder = binder or SystemTargetBinder()
    wildcard_zones: dict[str, tuple[str, str] | None] = {}
    # A seed's own IP/CIDR seeds are the scope it is authorized to reach, exactly the set M05
    # loads from `campaign_target`; a name seed gets no address shortcut.
    provenance = ActiveProvenance(
        seed_networks=seed_networks([(seed.kind, seed.raw_value) for seed in seeds])
    )
    for seed in seeds:
        try:
            if seed.kind == "domain":
                host = seed.raw_value.strip().lower().rstrip(".").removeprefix("dns:")
                check_domain_authorization(
                    host,
                    target=seed.raw_value,
                    authorized_suffixes=suffixes,
                    binder=active_binder,
                    wildcard_zones=wildcard_zones,
                )
            elif seed.kind == "ip":
                try:
                    address = ipaddress.ip_address(address_literal(seed.raw_value, prefix="ip:"))
                except ValueError:
                    # Not an address at all: M05 refuses it as not bindable when it is targeted,
                    # and it authorizes no network, so there is nothing to authorize here.
                    continue
                check_address_authorization(
                    raw=seed.raw_value,
                    address=str(address),
                    authorized_suffixes=suffixes,
                    binder=active_binder,
                    provenance=provenance,
                    wildcard_zones=wildcard_zones,
                )
        except TargetNotAuthorized as error:
            raise CampaignPolicyDenied(error.rule, error.message, field=field) from error
