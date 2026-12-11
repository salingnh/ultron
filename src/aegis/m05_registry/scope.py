"""Refuse exclusions before a signed task exists."""

from __future__ import annotations

from collections.abc import Sequence

from aegis.common.scope_exclusions import TARGET_EXCLUDED, ScopeExclusions
from aegis.m05_registry.errors import M05Error
from aegis.m05_registry.manifest import ManifestRecord
from aegis.m05_registry.targets import ResolvedTargets

# These specific provider manifests do DNS, passive enumeration, TLS handshakes or port discovery.
# An updated or unclassified network provider needs a fresh review before bypassing the path guard.
_PATH_INDEPENDENT_MANIFESTS = frozenset(
    {
        "2f6d0a4b0cb32b9fbcd110e5d92b635583a93bbf39a074132d1b727147abc16a",  # dnsx
        "28ae97dfd3dc22c59771899064bd4ac8c57504827685c4781d2a6a9d7a5a4376",  # subfinder
        "86e55d89df6da2845a6ff064dc5f27b2e394205b7c774d895f8bc64a2c981358",  # tlsx
        "1d1673adf040647f6dfb18525778a43b52fed26ce6ed03e5ef88f6f2a8108ee9",  # naabu
    }
)


def check_scope(
    exclusions: ScopeExclusions, record: ManifestRecord, targets: ResolvedTargets
) -> None:
    for ref, raw, kind in zip(targets.refs, targets.raw, targets.kinds, strict=True):
        if exclusions.excludes(ref.get("canonical_key", raw), kind=kind):
            raise M05Error.out_of_scope(
                TARGET_EXCLUDED,
                "a requested target matches a campaign scope exclusion",
                field="/input/targets",
            )
    if (
        exclusions.paths
        and record.permissions.get("networkAccess") != "none"
        and record.sha256 not in _PATH_INDEPENDENT_MANIFESTS
    ):
        raise M05Error.out_of_scope(
            TARGET_EXCLUDED,
            f"capability {record.capability} cannot enforce the campaign URL path exclusions",
            field="/policy/scope_exclusions/url_paths",
        )


def check_scope_destinations(
    exclusions: ScopeExclusions, values: Sequence[str], *, field: str
) -> None:
    if any(exclusions.excludes_host(value.removeprefix("dns:")) for value in values):
        raise M05Error.out_of_scope(
            TARGET_EXCLUDED, "a network destination matches a campaign host exclusion", field=field
        )
