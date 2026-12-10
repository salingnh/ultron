"""The one rule that decides whether an internet target may be actively contacted (F3, item 130).

M05 applies it when it signs a job's allow-set; M01 applies the same functions when it accepts a
campaign or a new RoE, so a campaign whose seeds the RoE does not authorize is refused before it
exists instead of running to a coverage gap. Keeping the rule here, called by both, is what stops
the two decisions from drifting.

Three guardrails, in the order a target meets them:

1. a name must sit under one of the RoE's `authorized_suffixes`;
2. its CNAME chain must not leave those suffixes (a CDN, a SaaS endpoint or a re-registered dangling
   name turns an owner name into a third-party address);
3. the zones above it must not answer a random label (a wildcard makes one name unbounded).

An `ip:`/`service:` target has no name, so it is active-eligible only inside a seed IP/CIDR of the
campaign or through database resolution provenance that passes guardrails 1-3. Unknown DNS state is
a refusal, never a pass: only `NOERROR` with no CNAME, or `NXDOMAIN` for the name itself, mean "no
foreign hop"; only a missing wildcard probe name means "no wildcard".

`TargetNotAuthorized` carries the refusal *rule* (the string M05 records on `policy.denied.v2`);
each caller maps it onto its own error type, so M01 never imports M05 and M05 keeps its `M05Error`.
"""

from __future__ import annotations

import ipaddress
import secrets
import socket
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from aegis.common import dns_cname

__all__ = [
    "AUTHORIZATION_RULES",
    "ActiveProvenance",
    "DomainProvenance",
    "Network",
    "SystemTargetBinder",
    "TargetBinder",
    "TargetNotAuthorized",
    "address_literal",
    "authorized_suffixes",
    "check_address_authorization",
    "check_domain_authorization",
    "has_authorization",
    "seed_networks",
    "under_suffix",
]

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


#: Every authorization rule and where it is enforced: `create` (M01, campaign create and RoE
#: adopt) and/or `job` (M05, signing). Published by `GET /limits`. A seed name is not resolved at
#: create, so an unresolvable one is accepted there and refused when a job is signed.
AUTHORIZATION_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("authorization_missing", ("create", "job")),
    ("target_passive_only", ("create", "job")),
    ("target_cname_outside_authorization", ("create", "job")),
    ("target_cname_lookup_failed", ("create", "job")),
    ("wildcard_dns", ("create", "job")),
    ("target_wildcard_unknown", ("create", "job")),
    ("target_unresolvable", ("job",)),
    ("target_lookup_failed", ("job",)),
)


class TargetNotAuthorized(Exception):
    """An internet target the RoE does not authorize; `rule` is the M05 refusal rule."""

    def __init__(self, rule: str, message: str) -> None:
        self.rule = rule
        self.message = message
        super().__init__(f"{rule}: {message}")


@runtime_checkable
class TargetBinder(Protocol):
    """Resolve a target name to the addresses M05 pins into the signed task.

    A failure must say which failure it is, because the wildcard probe (F3 guardrail 4) may only
    read "no such name" as "no wildcard": raise with rule `target_unresolvable` when the name does
    not exist (NXDOMAIN / no address), and any other rule - `target_lookup_failed` is the
    conventional one - when the resolver could not be asked. A binder that collapses the two into
    `target_unresolvable` makes an outage look like an empty zone (item 61 follow-up).
    """

    def addresses(self, value: str) -> tuple[str, ...]: ...


@dataclass(frozen=True, slots=True)
class DomainProvenance:
    """One domain that resolved to an `ip` asset in a campaign, with its recorded CNAME chain."""

    name: str
    cname_targets: tuple[str, ...] = ()
    wildcard_observed: bool = False


@dataclass(frozen=True, slots=True)
class ActiveProvenance:
    """Seed IP/CIDR networks and DB DNS provenance used to gate active targets on internet."""

    seed_networks: tuple[Network, ...] = ()
    by_address: Mapping[str, tuple[DomainProvenance, ...]] = field(default_factory=dict)


#: `getaddrinfo` errors that mean "this name does not exist" (an NXDOMAIN answer), as opposed to a
#: resolver that could not be asked. The wildcard probe treats only the former as "no wildcard".
MISSING_NAME_ERRORS = frozenset(
    getattr(socket, name) for name in ("EAI_NONAME", "EAI_NODATA") if hasattr(socket, name)
)


class SystemTargetBinder:
    """The production binder: system resolver, A/AAAA, sorted and de-duplicated.

    The two failure modes are distinct, because the wildcard guardrail (F3 guardrail 4) may only
    read "this name does not exist" as "no wildcard record": `target_unresolvable` is an NXDOMAIN
    answer, `target_lookup_failed` is a resolver that could not be asked (timeout, SERVFAIL, no
    resolver configured). A caller that must fail closed refuses on the latter (item 61 follow-up).
    """

    def __init__(self, resolver: Any = None) -> None:
        self._resolver = resolver or socket.getaddrinfo

    def addresses(self, value: str) -> tuple[str, ...]:
        try:
            infos = self._resolver(value, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except socket.gaierror as error:
            if error.errno in MISSING_NAME_ERRORS:
                raise TargetNotAuthorized(
                    "target_unresolvable", f"target {value!r} does not exist ({error})"
                ) from error
            raise TargetNotAuthorized(
                "target_lookup_failed",
                f"the resolver could not be asked about {value!r}: {error}",
            ) from error
        except OSError as error:
            raise TargetNotAuthorized(
                "target_lookup_failed",
                f"the resolver could not be asked about {value!r}: {error}",
            ) from error
        addresses: set[str] = set()
        for info in infos:
            try:
                addresses.add(str(ipaddress.ip_address(str(info[4][0]))))
            except ValueError:
                continue
        if not addresses:
            raise TargetNotAuthorized(
                "target_unresolvable", f"target {value!r} resolved to no address"
            )
        return tuple(sorted(addresses))


def address_literal(raw: str, *, prefix: str = "ip:") -> str:
    """The address a target names, without the canonical-key prefix and IPv6 brackets."""
    value = raw.strip()
    if value.lower().startswith(prefix):
        value = value[len(prefix) :]
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    return value


def is_address(value: str) -> bool:
    """True when `value` is an IP literal (brackets around an IPv6 form allowed)."""
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def has_authorization(policy: Mapping[str, Any]) -> bool:
    """True when the RoE carries the structured authorization an internet campaign needs."""
    authorization = policy.get("authorization")
    return isinstance(authorization, Mapping) and bool(authorization)


def authorized_suffixes(policy: Mapping[str, Any]) -> tuple[str, ...]:
    """The RoE's authorized suffixes, normalized the way the guardrails compare them."""
    authorization = policy.get("authorization")
    if not isinstance(authorization, Mapping):
        return ()
    suffixes = authorization.get("authorized_suffixes")
    if not isinstance(suffixes, list):
        return ()
    return tuple(str(value).strip(".").lower() for value in suffixes)


def seed_networks(seeds: Sequence[tuple[str, str]]) -> tuple[Network, ...]:
    """The networks the campaign's `ip`/`cidr` seeds authorize (an `ip` seed authorizes itself).

    One definition for M05's database loader and M01's campaign-create/adopt check: a value that
    does not parse authorizes nothing (the job-time input check refuses it when it is targeted).
    """
    networks: list[Network] = []
    for kind, raw_value in seeds:
        text = str(raw_value or "").strip()
        if not text:
            continue
        try:
            if str(kind) == "ip":
                address = ipaddress.ip_address(address_literal(text, prefix="ip:"))
                networks.append(
                    ipaddress.ip_network(f"{address}/{address.max_prefixlen}", strict=False)
                )
            elif str(kind) == "cidr":
                networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return tuple(networks)


def under_suffix(name: str, suffixes: Sequence[str]) -> bool:
    """True when `name` is a suffix itself or a subdomain of one (case and trailing dot blind)."""
    host = name.strip(".").lower()
    return any(host == zone or host.endswith("." + zone) for zone in suffixes if zone)


def check_domain_authorization(
    host: str,
    *,
    authorized_suffixes: Sequence[str],
    binder: TargetBinder,
    wildcard_zones: dict[str, tuple[str, str] | None],
    target: str | None = None,
) -> None:
    """Guardrails 1-3 for a name target; `target` is how the refusal names it (default `host`)."""
    if not authorized_suffixes:
        # The caller refuses an internet request without authorization before this; an empty set
        # here would make every name pass, which is exactly the gap this module closes.
        return
    label = target if target is not None else host
    if not under_suffix(host, authorized_suffixes):
        raise TargetNotAuthorized(
            "target_passive_only",
            f"target {label!r} is outside the authorized suffixes "
            f"{sorted(authorized_suffixes)}; it stays passive-only",
        )
    refuse_a_foreign_cname(host, authorized_suffixes=authorized_suffixes)
    refuse_a_wildcard(
        host,
        authorized_suffixes=authorized_suffixes,
        binder=binder,
        wildcard_zones=wildcard_zones,
    )


def check_address_authorization(
    *,
    raw: str,
    address: str,
    authorized_suffixes: Sequence[str],
    binder: TargetBinder,
    provenance: ActiveProvenance,
    wildcard_zones: dict[str, tuple[str, str] | None],
) -> None:
    """Guardrail 3 for an `ip`/`service` target on the internet profile.

    An address is active-eligible only if (a) it sits inside a seed IP/CIDR of the campaign's
    authorized scope, or (b) DB resolution provenance shows at least one domain under
    `authorized_suffixes` that resolved to it with no CNAME hop outside `authorized_suffixes` and
    not via a wildcard zone. Otherwise the target stays passive-only and is refused.
    """
    parsed = ipaddress.ip_address(address)
    if any(parsed.version == net.version and parsed in net for net in provenance.seed_networks):
        return
    domains = provenance.by_address.get(address, ())
    if not domains:
        raise TargetNotAuthorized(
            "target_passive_only",
            f"target {raw!r} ({address}) is not inside a seed IP/CIDR and has no authorized DNS "
            "resolution provenance; it stays passive-only",
        )
    cname_failure: tuple[str, str] | None = None
    wildcard_failure: str | None = None
    for domain in domains:
        if not authorized_suffixes or not under_suffix(domain.name, authorized_suffixes):
            continue
        foreign = [
            hop for hop in domain.cname_targets if not under_suffix(hop, authorized_suffixes)
        ]
        if foreign:
            if cname_failure is None:
                cname_failure = (domain.name, foreign[0])
            continue
        if domain.wildcard_observed or (
            wildcard_hit(
                domain.name,
                authorized_suffixes=authorized_suffixes,
                binder=binder,
                wildcard_zones=wildcard_zones,
            )
            is not None
        ):
            if wildcard_failure is None:
                wildcard_failure = domain.name
            continue
        return  # At least one clean authorized non-CNAME-escaping non-wildcard name resolved to it.
    if cname_failure is not None:
        source_name, hop = cname_failure
        raise TargetNotAuthorized(
            "target_cname_outside_authorization",
            f"target {raw!r} ({address}) only resolved through {source_name} -> {hop}, outside "
            f"the authorized suffixes {sorted(authorized_suffixes)}; the target stays passive-only",
        )
    if wildcard_failure is not None:
        raise TargetNotAuthorized(
            "wildcard_dns",
            f"target {raw!r} ({address}) only resolved through wildcard-matching name "
            f"{wildcard_failure}; active scanning of a wildcard zone is refused (passive-only)",
        )
    raise TargetNotAuthorized(
        "target_passive_only",
        f"target {raw!r} ({address}) has no provenance under the authorized suffixes "
        f"{sorted(authorized_suffixes)}; it stays passive-only",
    )


def refuse_a_foreign_cname(host: str, *, authorized_suffixes: Sequence[str]) -> None:
    """F3 guardrail 2: a name that CNAMEs out of the authorized suffixes stays passive-only.

    The chain is what turns an owner name into a third-party address (a CDN, a SaaS endpoint, a
    re-registered dangling target). An unknown chain is a refusal too (R5): a resolver failure used
    to sign the name, so an attacker who can make the lookup fail got the guardrail skipped. The
    caller states its refusal reason instead ("the chain cannot be checked"), which is honest and
    stable, instead of pretending the name has no foreign hop.
    """
    if not authorized_suffixes:
        return
    try:
        chain = dns_cname.cname_chain(host)
    except (OSError, ValueError) as error:
        raise TargetNotAuthorized(
            "target_cname_lookup_failed",
            f"the CNAME chain of {host} cannot be checked ({error}); the target stays passive-only",
        ) from error
    foreign = [name for name in chain if not under_suffix(name, authorized_suffixes)]
    if foreign:
        raise TargetNotAuthorized(
            "target_cname_outside_authorization",
            f"{host} resolves through {foreign[0]}, outside the authorized suffixes "
            f"{sorted(authorized_suffixes)}; the target stays passive-only",
        )


def wildcard_parents(host: str, suffixes: Sequence[str]) -> list[str]:
    """The zones a wildcard record for this name could live at, limited to authorized suffixes."""
    labels = [label for label in host.strip(".").lower().split(".") if label]
    parents: set[str] = set()
    for suffix in suffixes:
        zone = suffix.strip(".").lower()
        if host == zone or host.endswith("." + zone):
            parents.add(zone)
    for index in range(1, len(labels) - 1):
        candidate = ".".join(labels[index:])
        if any(candidate == zone or candidate.endswith("." + zone) for zone in parents):
            parents.add(candidate)
    # The deepest parent says nothing extra about a wildcard at a shallower zone, and every probe
    # is a real DNS query: keep the authorized zone and the immediate parent.
    immediate = ".".join(labels[1:])
    keep = {zone for zone in parents if zone == immediate or zone in suffixes}
    return sorted(keep)


def _refusal_rule(error: BaseException) -> str:
    """The rule a binder's refusal names (`refusal.rule` on M05's error, `rule` on ours)."""
    refusal = getattr(error, "refusal", None)
    return str(getattr(refusal, "rule", "") or getattr(error, "rule", ""))


def wildcard_hit(
    host: str,
    *,
    authorized_suffixes: Sequence[str],
    binder: TargetBinder,
    wildcard_zones: dict[str, tuple[str, str] | None],
) -> tuple[str, str, str] | None:
    """Return `(parent, probe, answer)` if any parent zone of `host` answers a random label.

    Only a *missing* probe name is evidence that the zone has no wildcard: a resolver error is
    unknown, and unknown must refuse rather than sign (item 61 follow-up: the same fail-open as
    R5 - a failing lookup could skip the wildcard guardrail). A random label normally answers
    NXDOMAIN, which the binder reports as `target_unresolvable`; a timeout, a SERVFAIL or no
    resolver at all is `target_lookup_failed` (or a raw `OSError`) and refuses with
    `target_wildcard_unknown`.
    """
    for parent in wildcard_parents(host, authorized_suffixes)[:2]:
        if parent in wildcard_zones:
            cached = wildcard_zones[parent]
            if cached is not None:
                return parent, cached[0], cached[1]
            continue
        probe = f"aegis-wildcard-{secrets.token_hex(4)}.{parent}"
        try:
            answers = binder.addresses(probe)
        except Exception as error:
            rule = _refusal_rule(error)
            if rule == "target_unresolvable":
                # The name does not exist: the expected answer for a random label, so no wildcard.
                wildcard_zones[parent] = None
                continue
            if rule or isinstance(error, OSError):
                raise TargetNotAuthorized(
                    "target_wildcard_unknown",
                    f"the wildcard probe of {parent} ({probe}) cannot be checked ({error}); "
                    "active signing stays refused until the resolver answers",
                ) from error
            # Not a resolver answer at all (a binder bug): do not turn it into a DNS "unknown".
            raise
        if answers:
            first = sorted(answers)[0]
            wildcard_zones[parent] = (probe, first)
            return parent, probe, first
        wildcard_zones[parent] = None
    return None


def refuse_a_wildcard(
    host: str,
    *,
    authorized_suffixes: Sequence[str],
    binder: TargetBinder,
    wildcard_zones: dict[str, tuple[str, str] | None],
) -> None:
    """F3 guardrail 4: a wildcard under the target's zone makes every label resolve.

    A wildcard turns a single discovered name into an unbounded address set, so active signing is
    refused and the campaign stays passive; the operator can narrow the target. A probe the
    resolver could not answer is a refusal too (`target_wildcard_unknown`): unknown is not clean.
    """
    hit = wildcard_hit(
        host,
        authorized_suffixes=authorized_suffixes,
        binder=binder,
        wildcard_zones=wildcard_zones,
    )
    if hit is not None:
        parent, probe, answer = hit
        raise TargetNotAuthorized(
            "wildcard_dns",
            f"{parent} answers a random label ({probe} -> {answer}); active "
            "scanning of a wildcard zone is refused",
        )
