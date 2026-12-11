from __future__ import annotations

from pathlib import Path
from unittest.mock import Mock

import pytest

from aegis import validation
from aegis.common.scope_exclusions import TARGET_EXCLUDED, ScopeExclusions
from aegis.m05_registry.errors import M05Error
from aegis.m05_registry.manifest import admit_manifest
from aegis.m05_registry.scope import check_scope, check_scope_destinations
from aegis.m05_registry.targets import ResolvedTargets, resolve_targets

FIXTURES = Path(__file__).resolve().parents[1] / "contracts/fixtures/valid"


@pytest.mark.parametrize(
    ("rule", "target", "expected"),
    [
        ("EXAMPLE.test.", "dns:example.test", True),
        ("example.test", "dns:sub.example.test", False),
        ("*.example.test", "dns:a.b.example.test", True),
        ("*.example.test", "dns:example.test", False),
        ("*.example.test", "dns:notexample.test", False),
        ("bücher.test", "dns:xn--bcher-kva.test", True),
        ("192.0.2.13", "ip:::ffff:c000:20d", True),
        ("192.0.2.13", "service:192.0.2.13:443/tcp", True),
        ("192.0.2.0/24", "192.0.0.0/16", True),
        ("192.0.2.0/24", "192.0.3.1", False),
        ("2001:db8::/32", "url:https://[2001:db8::1]:443/", True),
    ],
)
def test_host_exclusions(rule: str, target: str, expected: bool) -> None:
    exclusions = ScopeExclusions.from_policy({"scope_exclusions": {"hosts": [rule]}})
    assert exclusions.excludes(target) is expected
    _assert_gate(exclusions, target, expected)


@pytest.mark.parametrize(
    ("rule", "target", "expected"),
    [
        ({"prefix": "/private"}, "https://a.test/private/settings?q=x", True),
        ({"prefix": "/private"}, "url:https://a.test:443/other?next=/private", False),
        ({"prefix": "/private"}, "https://a.test/public/../%70rivate", True),
        ({"prefix": "/Private"}, "https://a.test/private", False),
        ({"prefix": "/private", "host": "A.test."}, "https://a.test/private", True),
        ({"prefix": "/private", "host": "a.test"}, "https://sub.a.test/private", False),
        ({"prefix": "/"}, "app:https://a.test:443", True),
    ],
)
def test_url_path_exclusions(rule: dict[str, str], target: str, expected: bool) -> None:
    exclusions = ScopeExclusions.from_policy({"scope_exclusions": {"url_paths": [rule]}})
    assert exclusions.excludes(target) is expected
    _assert_gate(exclusions, target, expected)


@pytest.mark.parametrize(
    "document",
    [
        {"hosts": ["https://example.test"]},
        {"hosts": ["192.0.2.0/36"]},
        {"hosts": ["*.192.0.2.1"]},
        {"url_paths": [{"prefix": "missing-slash"}]},
        {"url_paths": [{"prefix": "/private?key=value"}]},
        {"url_paths": [{"prefix": "/private%invalid"}]},
        {"url_paths": [{"prefix": "/", "host": "*.example.test"}]},
    ],
)
def test_invalid_rules_rejected_at_policy_boundary(document: dict[str, object]) -> None:
    with pytest.raises(validation.ContractViolation):
        validation.validate(
            "campaign/roe-policy.v2.schema.json",
            {
                "network_profile": "lab",
                "max_parallel_jobs": 2,
                "max_duration_hours": 1,
                "scope_exclusions": document,
            },
        )


def _assert_gate(exclusions: ScopeExclusions, target: str, denied: bool) -> None:
    record = admit_manifest((FIXTURES / "manifest.dnsx.yaml").read_bytes())
    targets = ResolvedTargets(
        refs=({"seed_id": "seed"},),
        kinds=("cidr" if target[0].isdigit() else "domain",),
        raw=(target,),
    )
    if denied:
        with pytest.raises(M05Error) as failure:
            check_scope(exclusions, record, targets)
        assert failure.value.refusal.rule == TARGET_EXCLUDED
    else:
        check_scope(exclusions, record, targets)


def test_http_expansion_fails_closed_while_path_exclusions_exist() -> None:
    record = admit_manifest((FIXTURES / "manifest.httpx.yaml").read_bytes())
    target = "service:192.0.2.13:443/tcp"
    targets = ResolvedTargets(refs=({"canonical_key": target},), kinds=("service",), raw=(target,))
    check_scope(ScopeExclusions(), record, targets)

    exclusions = ScopeExclusions.from_policy(
        {"scope_exclusions": {"url_paths": [{"prefix": "/private", "host": "a.test"}]}}
    )
    with pytest.raises(M05Error) as failure:
        check_scope(exclusions, record, targets)
    assert failure.value.refusal.rule == TARGET_EXCLUDED
    assert failure.value.refusal.field == "/policy/scope_exclusions/url_paths"


def test_resolving_a_url_seed_preserves_the_case_sensitive_path() -> None:
    connection = Mock()
    connection.execute.return_value.fetchall.return_value = [
        ("upper", "url", "https://a.test/Private", "url:https://a.test:443/Private"),
        ("lower", "url", "https://a.test/private", "url:https://a.test:443/private"),
    ]
    target = resolve_targets(
        connection,
        campaign_id="campaign",
        scope_id="scope",
        values=["url:https://a.test:443/Private"],
    )
    assert target.refs == ({"seed_id": "upper"},)
    assert target.raw == ("https://a.test/Private",)


def test_repository_name_is_not_a_host_or_ip_address() -> None:
    exclusions = ScopeExclusions.from_policy(
        {"scope_exclusions": {"hosts": ["*.example.test", "192.0.2.0/24"]}}
    )
    assert not exclusions.excludes("repo:git.example.org/team/tools.example.test")


def test_bound_ipv6_address_uses_the_host_exclusions() -> None:
    exclusions = ScopeExclusions.from_policy({"scope_exclusions": {"hosts": ["2001:db8::/32"]}})
    with pytest.raises(M05Error) as failure:
        check_scope_destinations(exclusions, ("2001:db8::1",), field="/input/targets")
    assert failure.value.refusal.rule == TARGET_EXCLUDED
