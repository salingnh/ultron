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
    "MANIFEST_INPUT_CAPS",
    "CAMPAIGN_INPUT_CAPS",
    "MAX_CAMPAIGN_TARGET_ADDRESSES",
    "MAX_CAMPAIGN_TARGET_PREFIXES",
    "IPV4_PREFIX_LENGTH",
    "IPV6_PREFIX_LENGTH",
    "apply_campaign_cap_from_roe",
    "apply_rate_limit_from_cap",
    "campaign_input_maximums",
    "check_campaign_address_budget",
    "check_campaign_caps",
    "manifest_input_maximums",
    "merge_input",
    "merged_input",
    "network_profile",
    "tighten_input_maximums",
]

#: F3 guardrail 3: a campaign may not fan out to more than this many distinct target addresses,
#: nor to more than this many distinct prefixes (/24 for IPv4, /48 for IPv6). Exceeding either
#: pauses the campaign for the operator instead of continuing to scan a third-party surface.
MAX_CAMPAIGN_TARGET_ADDRESSES = 64
MAX_CAMPAIGN_TARGET_PREFIXES = 16
IPV4_PREFIX_LENGTH = 24
IPV6_PREFIX_LENGTH = 48

#: The profile a campaign with no `network_profile` in its RoE runs on: the operator default is
#: the internet profile; demo/CI set `lab` explicitly (G1.6).
DEFAULT_NETWORK_PROFILE = "internet"
PROFILES = frozenset({"lab", "internet"})

#: Capability inputs whose allowed maximum is the *pinned manifest's* budget, never the contract's
#: looser one (item 134): `input field -> manifest budget key`. One definition feeds both the
#: acceptance check below and the `tools/list` schema a model reads, so a model cannot be shown a
#: bound M05 would refuse and the two cannot drift. A manifest without the key leaves the input
#: unconstrained beyond its contract schema.
MANIFEST_INPUT_CAPS: Mapping[str, str] = {"concurrency": "maxConcurrency"}

#: Capability inputs whose allowed maximum is the *campaign RoE's* rate limits (item 169), per
#: capability: `capability -> {input field -> rate_limits key}`. Only a capability whose
#: `concurrency` is a count of **connections to the target** is bounded by the per-host connection
#: cap the broker enforces; a resolver/enumeration tool's `concurrency` is query parallelism and
#: does not open target connections. `rate_limit` is handled by `apply_rate_limit_from_cap` / its
#: own check because an omitted value is *derived* from the cap, not only refused above it.
CAMPAIGN_INPUT_CAPS: Mapping[str, Mapping[str, str]] = {
    "network.discover_services": {
        "concurrency": "max_concurrent_connections_per_host",
        "packets_per_second": "packets_per_second",
    },
    "service.fingerprint": {"concurrency": "max_concurrent_connections_per_host"},
    "web.probe_http": {"concurrency": "max_concurrent_connections_per_host"},
    "tls.fingerprint": {"concurrency": "max_concurrent_connections_per_host"},
}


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


def manifest_input_maximums(record: ManifestRecord) -> dict[str, int]:
    """The maximum of each capped input the pinned manifest allows (item 134).

    Read from the same `ManifestRecord` M05 signs a job against, so the value a model sees cannot
    be looser than the one `check_campaign_caps` enforces.
    """
    budget = record.spec.get("budget")
    if not isinstance(budget, Mapping):
        return {}
    maximums: dict[str, int] = {}
    for field_name, key in MANIFEST_INPUT_CAPS.items():
        value = budget.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            maximums[field_name] = value
    return maximums


def campaign_input_maximums(
    policy: Mapping[str, Any], capability: str | None = None
) -> dict[str, float]:
    """The maximum of each campaign-capped input for `capability`, from the RoE snapshot.

    Without a capability (a whole-policy question) the fields of every target-connecting
    capability are merged with the tightest cap, which is what a generic caller can use.
    """
    rate_limits = policy.get("rate_limits")
    if not isinstance(rate_limits, Mapping):
        return {}
    if capability is not None:
        fields = CAMPAIGN_INPUT_CAPS.get(capability, {})
    else:
        fields = {
            field_name: key
            for per_capability in CAMPAIGN_INPUT_CAPS.values()
            for field_name, key in per_capability.items()
        }
    maximums: dict[str, float] = {}
    for field_name, key in fields.items():
        value = rate_limits.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            maximums[field_name] = float(value)
    return maximums


def apply_campaign_cap_from_roe(
    record: ManifestRecord,
    merged: Mapping[str, Any],
    *,
    submitted: Mapping[str, Any],
    policy: CampaignPolicy,
) -> dict[str, Any]:
    """Lower an *omitted* capped input to the campaign cap; an explicit value is left to refuse.

    The merged input carries schema/manifest defaults, not the caller's choice. A default above the
    campaign cap (naabu's `concurrency: 4` against a 2-connection RoE) is the platform's own value,
    so it is derived from the cap the same way `apply_rate_limit_from_cap` derives `rate_limit`; an
    explicit caller value above the cap stays and `check_campaign_caps` refuses it, naming the
    maximum. This never raises and never touches a field the caller submitted.
    """
    maximums = campaign_input_maximums(policy.policy, record.capability)
    result = dict(merged)
    for field_name, maximum in maximums.items():
        if field_name in submitted:
            continue
        value = result.get(field_name)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value > maximum:
            result[field_name] = int(maximum)
    return result


def tighten_input_maximums(
    schema: Mapping[str, Any], maximums: Mapping[str, float]
) -> dict[str, Any]:
    """A copy of a wrapped `capability-request.v2` with each capped input clamped to `maximums`.

    Used for `tools/list` (and therefore for the model-facing copy M03 derives from it): every
    capped input's `maximum` becomes `min(contract maximum, cap)` - it only ever tightens, never
    loosens, and an input the contract does not bound gains the cap. The contract document itself
    is cached and shared, so it is copied, never mutated; M05 still validates the full contract
    schema (`schemas.capability_request_schema`) and its acceptance check stays authoritative.
    """
    bounded = copy.deepcopy(dict(schema))
    properties = bounded.get("properties", {}).get("input", {}).get("properties")
    if not isinstance(properties, dict):
        return bounded
    for name, allowed in maximums.items():
        node = properties.get(name)
        if not isinstance(node, dict):
            continue
        current = node.get("maximum")
        node["maximum"] = (
            allowed if not isinstance(current, (int, float)) else min(current, allowed)
        )
    return bounded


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

    # One bound per manifest-constrained input (`MANIFEST_INPUT_CAPS`), the same value the published
    # `tools/list` schema carries (item 134). The refusal names the allowed maximum so the model can
    # correct the request in one step.
    for field_name, maximum in manifest_input_maximums(record).items():
        input_value = merged_input.get(field_name)
        if (
            isinstance(input_value, (int, float))
            and not isinstance(input_value, bool)
            and input_value > maximum
        ):
            raise M05Error.policy_denied(
                f"{field_name}_cap",
                f"{field_name} {input_value} exceeds the pinned manifest cap; the allowed maximum "
                f"is {maximum}",
                field=f"/input/{field_name}",
            )

    # Item 169: the tool's own parallelism may not exceed the RoE's per-host connection cap (and
    # its packet rate may not exceed the RoE's packet budget). The broker would otherwise refuse
    # instead of pacing - a denied CONNECT the scanner reads as "closed". The refusal names the
    # allowed maximum, and `tools/list` publishes the same tightened bound.
    for field_name, campaign_maximum in campaign_input_maximums(document, capability).items():
        input_value = merged_input.get(field_name)
        if (
            isinstance(input_value, (int, float))
            and not isinstance(input_value, bool)
            and input_value > campaign_maximum
        ):
            raise M05Error.policy_denied(
                f"{field_name}_cap",
                f"{field_name} {input_value} exceeds the campaign RoE cap; the allowed maximum "
                f"is {campaign_maximum:g}",
                field=f"/input/{field_name}",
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
                f"rate_limit {rate_limit} exceeds the campaign cap; the allowed maximum is "
                f"{campaign_rate}",
                field="/input/rate_limit",
            )


def _prefixes(addresses: set[str]) -> set[str]:
    prefixes: set[str] = set()
    for value in addresses:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        width = IPV4_PREFIX_LENGTH if address.version == 4 else IPV6_PREFIX_LENGTH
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
        limit={
            "code": "CAMPAIGN_ADDRESS_BUDGET",
            "addresses": len(combined),
            "max_addresses": MAX_CAMPAIGN_TARGET_ADDRESSES,
            "prefixes": len(prefixes),
            "max_prefixes": MAX_CAMPAIGN_TARGET_PREFIXES,
        },
        actor=actor,
        trace_id=trace_id,
    )
    raise M05Error.policy_denied(
        "campaign_address_budget",
        f"the campaign would reach {len(combined)} distinct addresses and {len(prefixes)} "
        f"prefixes (max {MAX_CAMPAIGN_TARGET_ADDRESSES}/{MAX_CAMPAIGN_TARGET_PREFIXES}); the "
        "campaign was paused for the operator",
    )
