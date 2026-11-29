"""InputDefaults merge + validation, and the campaign-cap checks a submission must pass.

Two different refusals, kept apart on purpose:

* the merged input must satisfy the pinned capability schema (`INPUT_INVALID`, 400). `inputDefaults`
  is merged first, exactly like the conformance reference does (`{**defaults, **input}`), and the
  *merged* value is what M05 stores in the decision and the job - 0014 compares those two rows, and
  the
  runner executes that value (contracts/README.md:89).
* the request must fit the campaign snapshot and the pinned manifest (`POLICY_DENIED` or
  `RATE_LIMITED`,
  403/429): capability denylist, target denylist, `budget.max_jobs`, `rate_limits.jobs_per_minute`,
  and the two ceilings the contract states for input - `concurrency` vs the pinned
  `budget.maxConcurrency`, `rate_limit` vs `rate_limits.requests_per_second_per_host`. The scheduler
  owns windows/parallelism/budget at dispatch time (G1.1d); M05 refuses what the campaign
  configuration
  already forbids at acceptance time.
"""

from __future__ import annotations

import copy
import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import psycopg

from aegis import validation
from aegis.m05_registry.errors import M05Error
from aegis.m05_registry.manifest import ManifestRecord

__all__ = [
    "CampaignPolicy",
    "MAX_CAMPAIGN_TARGET_ADDRESSES",
    "MAX_CAMPAIGN_TARGET_PREFIXES",
    "apply_rate_limit_from_cap",
    "check_campaign_address_budget",
    "check_campaign_caps",
    "merge_input",
    "merged_input",
    "network_profile",
]

#: F3 guardrail 3: a campaign may not fan out to more than this many distinct target addresses,
#: nor to more than this many distinct prefixes (/24 for IPv4, /48 for IPv6). Exceeding either
#: pauses the campaign for the operator instead of continuing to scan a third-party surface.
MAX_CAMPAIGN_TARGET_ADDRESSES = 64
MAX_CAMPAIGN_TARGET_PREFIXES = 16

#: The profile a campaign with no `network_profile` in its RoE runs on: the operator default is
#: the internet profile; demo/CI set `lab` explicitly (G1.6).
DEFAULT_NETWORK_PROFILE = "internet"
PROFILES = frozenset({"lab", "internet"})


def network_profile(policy: Mapping[str, Any]) -> str:
    """The campaign's network profile, signed into every task it produces."""
    value = policy.get("network_profile")
    profile = DEFAULT_NETWORK_PROFILE if value is None else str(value)
    if profile not in PROFILES:
        # The schema and the DDL already close the enum; this is the fail-closed read in M05.
        raise M05Error.policy_denied(
            "network_profile_unknown",
            f"campaign RoE names an unknown network_profile {profile!r}",
            field="/policy/network_profile",
        )
    return profile


def merged_input(record: ManifestRecord, submitted: Mapping[str, Any]) -> dict[str, Any]:
    """The input M05 signs: schema `default`s, then the manifest's `inputDefaults`, then the call.

    A JSON-Schema `default` is what "the field is absent" means, and the pinned `argsTemplate` can
    only render a value (`-t ${input.concurrency}`): without this merge an input the schema allows
    is either refused by M06 (no value to render) or silently executed with a value M05 never
    validated. The manifest's `inputDefaults` overrides the schema default; the agent's own value
    always wins. One order, one function - the MCP layer merges the same way before it answers.
    """
    defaults = record.spec.get("inputDefaults") or {}
    if not isinstance(defaults, Mapping):
        raise validation.ContractUnavailable(
            f"{record.provider}: manifest inputDefaults is not an object"
        )
    merged: dict[str, Any] = {}
    properties = validation.document(_schema_path(record.input_schema_ref)).get("properties")
    if isinstance(properties, Mapping):
        for name, subschema in properties.items():
            if isinstance(subschema, Mapping) and "default" in subschema:
                merged[str(name)] = copy.deepcopy(subschema["default"])
    for key, value in defaults.items():
        merged[str(key)] = value
    for key, value in submitted.items():
        merged[str(key)] = value
    return merged


def merge_input(record: ManifestRecord, submitted: Mapping[str, Any]) -> dict[str, Any]:
    """Merge the defaults under the submitted input and validate the result against the pin."""
    defaults = record.spec.get("inputDefaults") or {}
    merged = merged_input(record, submitted)
    # One validator for structure and for the aegis-* semantic formats: the shared hook.
    found = validation.problems(_schema_path(record.input_schema_ref), merged)
    if found:
        pointer, message = found[0]
        raise M05Error.input_invalid(
            f"input does not satisfy the pinned schema {record.input_schema_ref}: {message}",
            field=f"/input{pointer}" if pointer else "/input",
        )
    for field_name in defaults:
        if field_name not in merged:  # pragma: no cover - merged always contains its own defaults
            raise M05Error.policy_denied(
                "input_defaults",
                f"inputDefaults field {field_name!r} is missing from the merged input",
                field=f"/input/{field_name}",
            )
    return merged


def apply_rate_limit_from_cap(
    record: ManifestRecord, merged: Mapping[str, Any], *, policy: CampaignPolicy
) -> dict[str, Any]:
    """Fill an omitted `rate_limit` from the campaign's per-host rate cap.

    `rate_limit` (Subfinder `-rl`) is the one input whose ceiling is the campaign snapshot
    (`rate_limits.requests_per_second_per_host`), not a fixed manifest value, so it has no safe
    static default: a constant would exceed a lower campaign cap. The scripted policy derives it
    client-side today (`m03_agent.fake_policy._rate_limit`); a live model simply omits it. This
    moves the derivation into M05 so the *signed* input the runner renders is bounded by the RoE for
    every caller, and a retry reuses it (the cap comes from the immutable policy_version snapshot).

    Only a capability whose pinned input schema declares `rate_limit` is touched. The derived value
    is the cap itself, so it never exceeds it; an explicit caller value is left for
    `check_campaign_caps`, which refuses one above the cap and never auto-lowers it. A campaign with
    no cap cannot rate-limit the tool, so the request is refused here with the field named - the
    same fail-closed rule the contract already applies to an explicit `rate_limit` without a cap.
    """
    schema = validation.document(_schema_path(record.input_schema_ref))
    properties = schema.get("properties")
    result = dict(merged)
    if not isinstance(properties, Mapping) or "rate_limit" not in properties:
        return result
    if result.get("rate_limit") is not None:
        return result
    rate_limits = policy.policy.get("rate_limits") or {}
    cap = (
        rate_limits.get("requests_per_second_per_host")
        if isinstance(rate_limits, Mapping)
        else None
    )
    if cap is None:
        raise M05Error.policy_denied(
            "rate_limit_unbounded",
            f"policy {policy.policy_version} declares no requests_per_second_per_host cap, so "
            f"capability {record.capability} cannot be rate-limited; set it in the campaign RoE",
            field="/policy/rate_limits/requests_per_second_per_host",
        )
    result["rate_limit"] = cap
    found = validation.problems(_schema_path(record.input_schema_ref), result)
    if found:
        pointer, message = found[0]
        raise M05Error.input_invalid(
            "the rate_limit derived from the campaign cap does not satisfy the pinned schema "
            f"{record.input_schema_ref}: {message}",
            field=f"/input{pointer}" if pointer else "/input/rate_limit",
        )
    return result


def _schema_path(reference: str) -> str:
    from aegis.m05_registry.manifest import schema_reference_path

    path = schema_reference_path(reference)
    if path is None:
        raise validation.ContractUnavailable(f"unresolvable input schema reference {reference!r}")
    return path


@dataclass(frozen=True, slots=True)
class CampaignPolicy:
    """The immutable policy snapshot a decision is made against, plus campaign identity."""

    campaign_id: str
    policy_version: str
    scope_id: str
    policy: Mapping[str, Any]


def _denied_target(value: str, deny_list: list[str]) -> bool:
    candidate = value.strip().lower().rstrip(".")
    if candidate.startswith("dns:"):
        candidate = candidate[4:]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        address = None
    for entry in deny_list:
        item = str(entry).strip().lower().rstrip(".")
        if not item:
            continue
        if "/" in item:
            try:
                network = ipaddress.ip_network(item, strict=False)
            except ValueError:
                continue
            if address is not None and address.version == network.version and address in network:
                return True
            continue
        if candidate == item or candidate.endswith("." + item):
            return True
    return False


def check_campaign_caps(
    conn: psycopg.Connection[Any],
    *,
    policy: CampaignPolicy,
    record: ManifestRecord,
    merged_input: Mapping[str, Any],
    raw_targets: list[str],
) -> None:
    """Refuse a request the campaign snapshot or the pinned manifest already forbids."""
    document = policy.policy
    capability = record.capability

    denylist = document.get("capability_denylist") or []
    if capability in denylist:
        raise M05Error.policy_denied(
            "capability_denied",
            f"capability {capability} is denied by policy {policy.policy_version}",
        )

    target_denylist = [str(entry) for entry in document.get("target_denylist") or []]
    for index, value in enumerate(raw_targets):
        if _denied_target(value, target_denylist):
            raise M05Error.out_of_scope(
                "target_denied",
                f"target {value!r} is on the campaign target_denylist",
                field=f"/input/targets/{index}",
            )

    budget = document.get("budget") or {}
    max_jobs = budget.get("max_jobs")
    if isinstance(max_jobs, int):
        accepted = conn.execute(
            "SELECT count(*) FROM scan_job WHERE campaign_id = %s AND status <> 'CANCELLED'",
            (policy.campaign_id,),
        ).fetchone()
        if accepted is not None and int(accepted[0]) >= max_jobs:
            raise M05Error.policy_denied(
                "budget_max_jobs",
                f"campaign {policy.campaign_id} already accepted {int(accepted[0])} job(s); "
                f"policy {policy.policy_version} allows {max_jobs}",
            )

    rate_limits = document.get("rate_limits") or {}
    jobs_per_minute = rate_limits.get("jobs_per_minute")
    if isinstance(jobs_per_minute, int):
        recent = conn.execute(
            "SELECT count(*), ceil(extract(epoch FROM "
            "(now() - (min(created_at) + interval '1 minute')))) "
            "FROM scan_job WHERE campaign_id = %s AND created_at > now() - interval '1 minute'",
            (policy.campaign_id,),
        ).fetchone()
        if recent is not None and int(recent[0]) >= jobs_per_minute:
            wait = int(recent[1]) if recent[1] is not None else 60
            raise M05Error.rate_limited(
                "rate_jobs_per_minute",
                f"campaign {policy.campaign_id} accepted {int(recent[0])} job(s) in the last "
                f"minute; "
                f"policy {policy.policy_version} allows {jobs_per_minute} per minute",
                retry_after_seconds=max(1, min(60, wait)),
            )

    budget_caps = record.spec.get("budget") or {}
    concurrency = merged_input.get("concurrency")
    max_concurrency = budget_caps.get("maxConcurrency")
    if (
        concurrency is not None
        and isinstance(max_concurrency, int)
        and concurrency > max_concurrency
    ):
        raise M05Error.policy_denied(
            "concurrency_cap",
            f"concurrency {concurrency} exceeds the pinned manifest cap {max_concurrency}",
            field="/input/concurrency",
        )

    rate_limit = merged_input.get("rate_limit")
    if rate_limit is not None:
        campaign_rate = rate_limits.get("requests_per_second_per_host")
        if campaign_rate is None:
            raise M05Error.policy_denied(
                "rate_limit_unbounded",
                f"policy {policy.policy_version} declares no requests_per_second_per_host cap, "
                f"so a "
                "rate_limit cannot be enforced",
                field="/input/rate_limit",
            )
        if rate_limit > campaign_rate:
            raise M05Error.policy_denied(
                "rate_limit_cap",
                f"rate_limit {rate_limit} exceeds the campaign cap {campaign_rate}",
                field="/input/rate_limit",
            )


def _prefixes(addresses: set[str]) -> set[str]:
    prefixes: set[str] = set()
    for value in addresses:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        width = 24 if address.version == 4 else 48
        prefixes.add(str(ipaddress.ip_network(f"{address}/{width}", strict=False)))
    return prefixes


def check_campaign_address_budget(
    connection: psycopg.Connection[Any],
    *,
    campaign_id: str,
    addresses: list[str] | tuple[str, ...],
    actor: Mapping[str, Any],
    trace_id: str,
) -> None:
    """Refuse the binding and pause the campaign when its target surface exceeds the budget.

    The count is over every signed `egress_binding.target_addresses` of the campaign plus the new
    binding, so the ceiling holds across jobs and across the scheduler's parallelism. Pausing is
    the operator-visible outcome: the scheduler then blocks the campaign's queued jobs with
    `CAMPAIGN_PAUSED` instead of carrying on.
    """
    if not addresses:
        return
    rows = connection.execute(
        """
        SELECT DISTINCT value
          FROM aegis.scan_job,
               jsonb_array_elements_text(approved_task -> 'egress_binding' -> 'target_addresses')
               AS value
         WHERE campaign_id = %s
           AND approved_task ? 'egress_binding'
        """,
        (campaign_id,),
    ).fetchall()
    known = {str(row[0]) for row in rows if row[0]}
    combined = known | {str(value) for value in addresses}
    prefixes = _prefixes(combined)
    if (
        len(combined) <= MAX_CAMPAIGN_TARGET_ADDRESSES
        and len(prefixes) <= MAX_CAMPAIGN_TARGET_PREFIXES
    ):
        return
    from aegis.m01_campaign.status import change_status

    change_status(
        connection,
        campaign_id=campaign_id,
        action="pause",
        reason=(
            f"campaign target budget exceeded: {len(combined)} addresses, "
            f"{len(prefixes)} prefixes (max {MAX_CAMPAIGN_TARGET_ADDRESSES}/"
            f"{MAX_CAMPAIGN_TARGET_PREFIXES})"
        ),
        actor=actor,
        trace_id=trace_id,
    )
    raise M05Error.policy_denied(
        "campaign_address_budget",
        f"the campaign would reach {len(combined)} distinct addresses and {len(prefixes)} "
        f"prefixes (max {MAX_CAMPAIGN_TARGET_ADDRESSES}/{MAX_CAMPAIGN_TARGET_PREFIXES}); the "
        "campaign was paused for the operator",
    )
