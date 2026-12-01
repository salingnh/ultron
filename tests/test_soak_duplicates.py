"""C1's duplicate rule: same work twice, not "the same tool twice" (item 120).

The 2026-12-01 C1 violation on the 7-day soak (`g24-7d`) was a false positive: the live model ran
`network.discover_services`, `service.fingerprint` and `web.probe_http` twice in campaign
`01a23242`, each pair on **disjoint** target sets (an incremental scan). The old rule counted any
second job of a capability in a campaign. A duplicate is two non-failed jobs, same campaign,
capability and provider, whose signed target lists intersect; a retry after FAILED, and two
providers of one capability, are not duplicates.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SOAK = REPO / "scripts" / "soak"


def load(name: str) -> Any:
    path = SOAK / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"soak_{name}_dups_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


checks = load("checks")
JobRow = checks.JobRow

CAMPAIGN = "01a23242-cf3b-75c3-83e0-309a60906c85"


def job(
    job_id: str,
    capability: str,
    targets: list[str],
    *,
    provider: str = "one",
    status: str = "SUCCEEDED",
    campaign: str = CAMPAIGN,
) -> Any:
    return JobRow(job_id, campaign, capability, provider, status, tuple(targets))


def test_disjoint_targets_are_not_duplicates() -> None:
    rows = [
        job("a", "network.discover_services", ["ip:10.114.53.211", "ip:10.114.53.212"]),
        job(
            "b",
            "network.discover_services",
            ["ip:10.114.53.213", "ip:10.114.53.214", "ip:203.0.113.10"],
        ),
    ]
    assert checks.overlapping_job_pairs(rows) == []


def test_one_shared_target_is_a_duplicate() -> None:
    rows = [
        job("a", "network.discover_services", ["ip:10.114.53.211", "ip:10.114.53.212"]),
        job("b", "network.discover_services", ["ip:10.114.53.212", "ip:10.114.53.213"]),
    ]
    assert checks.overlapping_job_pairs(rows) == [("a", "b")]


def test_a_retry_after_failure_is_not_a_duplicate() -> None:
    rows = [
        job("a", "network.discover_services", ["ip:10.114.53.211"], status="FAILED"),
        job("b", "network.discover_services", ["ip:10.114.53.211"], status="SUCCEEDED"),
        job("c", "network.discover_services", ["ip:10.114.53.211"], status="CANCELLED"),
    ]
    assert checks.overlapping_job_pairs(rows) == []


def test_two_providers_of_one_capability_are_not_duplicates() -> None:
    rows = [
        job("trivy", "vuln.scan_artifact", ["oci:sha256:" + "0" * 64], provider="trivy"),
        job("grype", "vuln.scan_artifact", ["oci:sha256:" + "0" * 64], provider="grype"),
    ]
    assert checks.overlapping_job_pairs(rows) == []


def test_the_live_campaign_that_triggered_the_fix_is_clean() -> None:
    # Campaign 01a23242 (live model, 7-day soak): each capability ran twice on disjoint targets.
    rows = [
        job("subfinder", "dns.enumerate_subdomains", []),
        job(
            "dnsx",
            "dns.resolve",
            [
                f"dns:{name}.lab.aegis.test"
                for name in ("api", "app", "cache", "httpd", "ssh", "vpn", "web", "www")
            ],
        ),
        job("naabu-1", "network.discover_services", ["ip:10.114.53.211", "ip:10.114.53.212"]),
        job(
            "naabu-2",
            "network.discover_services",
            [
                "ip:10.114.53.213",
                "ip:10.114.53.214",
                "ip:10.114.53.215",
                "ip:2001:db8::10",
                "ip:203.0.113.10",
                "ip:203.0.113.30",
            ],
        ),
        job(
            "fp-1",
            "service.fingerprint",
            [
                "service:10.114.53.211:443/tcp",
                "service:10.114.53.211:80/tcp",
                "service:10.114.53.212:8080/tcp",
            ],
        ),
        job(
            "fp-2",
            "service.fingerprint",
            ["service:10.114.53.214:6379/tcp", "service:10.114.53.215:80/tcp"],
        ),
        job(
            "http-1",
            "web.probe_http",
            [
                "service:10.114.53.211:443/tcp",
                "service:10.114.53.211:80/tcp",
                "service:10.114.53.212:8080/tcp",
            ],
        ),
        job("http-2", "web.probe_http", ["service:10.114.53.215:80/tcp"]),
    ]
    assert checks.overlapping_job_pairs(rows) == []


def test_two_live_jobs_naming_one_target_are_a_duplicate() -> None:
    rows = [
        job("a", "web.probe_http", ["service:10.114.53.215:80/tcp"], status="RUNNING"),
        job("b", "web.probe_http", ["service:10.114.53.215:80/tcp"], status="QUEUED"),
    ]
    assert checks.overlapping_job_pairs(rows) == [("a", "b")]


def test_a_campaign_with_an_empty_target_list_never_overlaps_by_accident() -> None:
    rows = [
        job("a", "sbom.generate", []),
        job("b", "sbom.generate", []),
    ]
    assert checks.overlapping_job_pairs(rows) == []
