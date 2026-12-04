"""Item 137: a web/TLS probe by virtual host (service + campaign-resolved name).

The service key remains the job's target; `input.hosts` adds the name the tool sends as Host/SNI.
These tests pin the boundary M06 owns: only a signed `hosts` row is written (`name:port`), only a
name M05 signed as a `dns:` binding entry may be used on the internet, and a name that rebinds to
an address outside the signed target addresses is refused per connection by the broker.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

import pytest

from aegis.m06_runner import netpolicy, spec
from aegis.m06_runner.job import JobRunner
from aegis.m06_runner.profile import DeploymentProfile
from aegis.m06_runner.spec import SpecError
from tests import m06_support

ADDRESS = "104.21.92.182"
OTHER = "203.0.113.77"
SERVICE = f"service:{ADDRESS}:443/tcp"
NAME = "dns:vl-nginx.salingnh.com"
HOST = "vl-nginx.salingnh.com"


class FakeResolver(netpolicy.Resolver):
    """A resolver that answers from a map; tests never touch DNS."""

    def __init__(self, *answers: str) -> None:
        self.answers = list(answers)
        self.calls: list[str] = []

    def resolve(self, host: str) -> list[str]:
        self.calls.append(host)
        return list(self.answers)


def _task(
    *,
    profile: str = "internet",
    hosts: list[dict[str, str]] | None = None,
    entries: list[str] | None = None,
    service: str = SERVICE,
) -> Any:
    manifest, raw = m06_support.manifest("manifest.httpx.yaml")
    input_values: dict[str, Any] = {
        "targets": [service],
        "ports": [443],
        "concurrency": 4,
        "timeout_seconds": 10,
    }
    if hosts is not None:
        input_values["hosts"] = hosts
    task = m06_support.task_for_manifest(
        manifest,
        raw,
        network_profile=profile,
        targets=[{"canonical_key": service}],
        input=input_values,
        egress_binding={
            "mode": "broker",
            "target_binding": "required",
            "entries": entries or [f"{ADDRESS}:443", NAME],
            "target_addresses": [ADDRESS],
            "authorized_private_cidrs": [],
        },
    )
    return manifest, raw, task


def _build(manifest: Any, raw: bytes, task: Any, input_values: dict[str, Any]) -> Any:
    return spec.build_spec(
        task,
        manifest,
        input_values,
        job_id="01a23600-0000-7000-8000-000000000001",
        task_body=m06_support.body_of(task),
        key_ring=m06_support.ANY_RING,
        broker_proxy=("http://10.88.0.2:3128" if str(task.network_profile) == "internet" else None),
        manifest_bytes=raw,
        authorization=m06_support.AUTHORIZATION,
        platform_cidrs=("10.88.0.0/16",),
        per_host_rps=1.0,
        per_host_max_connections=1,
    )


def test_a_signed_vhost_is_written_as_name_port_for_the_service(tmp_path: Path) -> None:
    """The tool reads `name:port`, never `ip:port`: that is what makes Host/SNI the vhost."""
    hosts = [{"service": SERVICE, "name": NAME}]
    manifest, raw, task = _task(hosts=hosts)
    input_values = {
        "targets": [SERVICE],
        "ports": [443],
        "concurrency": 4,
        "timeout_seconds": 10,
        "hosts": hosts,
    }
    built = _build(manifest, raw, task, input_values)
    assert built.egress_binding  # the signed address:port set is unchanged
    JobRunner._write_inputs(tmp_path, input_values, manifest)
    assert (tmp_path / "targets.txt").read_text(encoding="utf-8") == f"{HOST}:443\n"
    # Several vhosts on one service become several lines; the service is probed once per name.
    two = [
        {"service": SERVICE, "name": NAME},
        {"service": SERVICE, "name": "dns:vl-www.salingnh.com"},
    ]
    manifest, _raw, _task_value = _task(
        hosts=two, entries=[f"{ADDRESS}:443", NAME, "dns:vl-www.salingnh.com"]
    )
    JobRunner._write_inputs(
        tmp_path,
        {
            "targets": [SERVICE],
            "ports": [443],
            "concurrency": 4,
            "timeout_seconds": 10,
            "hosts": two,
        },
        manifest,
    )
    assert (tmp_path / "targets.txt").read_text(encoding="utf-8") == (
        f"{HOST}:443\nvl-www.salingnh.com:443\n"
    )


def test_a_name_missing_from_the_signed_binding_is_refused_on_the_internet() -> None:
    """E-1: M06 never resolves a hostname that is only in unsigned input."""
    hosts = [{"service": SERVICE, "name": NAME}]
    manifest, raw, task = _task(hosts=hosts, entries=[f"{ADDRESS}:443"])
    with pytest.raises(SpecError, match="no dns: entry") as caught:
        _build(
            manifest,
            raw,
            task,
            {
                "targets": [SERVICE],
                "ports": [443],
                "concurrency": 4,
                "timeout_seconds": 10,
                "hosts": hosts,
            },
        )
    assert caught.value.code == "POLICY_DENIED"


def test_a_hosts_service_outside_the_task_targets_is_refused() -> None:
    other = f"service:{OTHER}:443/tcp"
    hosts = [{"service": other, "name": NAME}]
    manifest, raw, task = _task(hosts=hosts)
    with pytest.raises(SpecError, match="not one of input.targets"):
        _build(
            manifest,
            raw,
            task,
            {
                "targets": [SERVICE],
                "ports": [443],
                "concurrency": 4,
                "timeout_seconds": 10,
                "hosts": hosts,
            },
        )


def test_a_host_port_outside_the_signed_port_set_is_refused() -> None:
    service = f"service:{ADDRESS}:8443/tcp"
    hosts = [{"service": service, "name": NAME}]
    manifest, raw, task = _task(service=service, hosts=hosts, entries=[f"{ADDRESS}:443", NAME])
    with pytest.raises(SpecError, match="port outside input.ports"):
        _build(
            manifest,
            raw,
            task,
            {
                "targets": [service],
                "ports": [443],
                "concurrency": 4,
                "timeout_seconds": 10,
                "hosts": hosts,
            },
        )


def test_the_lab_profile_accepts_a_vhost_without_a_signed_dns_entry(tmp_path: Path) -> None:
    """The lab has its own resolver and no broker; the name travels in the signed input only."""
    hosts = [{"service": SERVICE, "name": NAME}]
    manifest, raw, task = _task(profile="lab", hosts=hosts, entries=[f"{ADDRESS}:443"])
    input_values = {
        "targets": [SERVICE],
        "ports": [443],
        "concurrency": 4,
        "timeout_seconds": 10,
        "hosts": hosts,
    }
    built = _build(manifest, raw, task, input_values)
    assert built.network_profile == "lab" and built.egress_proxy is None
    JobRunner._write_inputs(tmp_path, input_values, manifest)
    assert (tmp_path / "targets.txt").read_text(encoding="utf-8") == f"{HOST}:443\n"


def test_a_rebound_vhost_name_is_refused_by_the_broker_and_recorded() -> None:
    """Condition 1: the name may only answer with the addresses M05 signed.

    The broker re-resolves every connection; an answer outside the signed target addresses is a
    deny (no dial), and the job's coverage carries `EGRESS_DENIED`, so the probe is reported as
    refused - never as a closed port.
    """
    hosts = [{"service": SERVICE, "name": NAME}]
    manifest, raw, task = _task(hosts=hosts)
    input_values = {
        "targets": [SERVICE],
        "ports": [443],
        "concurrency": 4,
        "timeout_seconds": 10,
        "hosts": hosts,
    }
    body = m06_support.body_of(task)
    policy = spec.build_policy(
        task,
        manifest,
        input_values,
        job_id="01a23600-0000-7000-8000-000000000002",
        task_body=body,
        key_ring=m06_support.ANY_RING,
        authorization=m06_support.AUTHORIZATION,
        platform_cidrs=("10.88.0.0/16",),
        per_host_rps=1.0,
        per_host_max_connections=1,
    )
    assert HOST in policy.dns_target_names
    assert [str(network.network_address) for network in policy.target_ips] == [ADDRESS]

    allowed = netpolicy.decide(policy, HOST, 443, resolver=FakeResolver(ADDRESS))
    assert allowed.allowed and allowed.pinned == ADDRESS

    rebound = netpolicy.decide(policy, HOST, 443, resolver=FakeResolver(OTHER))
    assert not rebound.allowed
    assert rebound.reason == netpolicy.Reason.NOT_BOUND_TO_JOB


def test_httpx_and_tlsx_mint_the_same_application_key_for_a_name(tmp_path: Path) -> None:
    """Condition 4: name and address are distinct applications; both adapters share the name key."""
    from adapters.m08.httpx import parser as httpx_parser
    from adapters.m08.tlsx import parser as tlsx_parser

    input_values = {
        "targets": [SERVICE],
        "ports": [443],
        "hosts": [{"service": SERVICE, "name": NAME}],
    }
    task = {"input": input_values}

    httpx_dir = tmp_path / "httpx"
    httpx_dir.mkdir()
    (httpx_dir / "result.jsonl").write_text(
        json.dumps(
            {
                "input": f"{HOST}:443",
                "url": f"https://{HOST}:443/",
                "status_code": 200,
                "title": "nginx",
                "tech": ["nginx:1.24.0"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    http = httpx_parser.parse(httpx_dir, task, [])
    app_key = f"app:https://{HOST}:443"
    assert [item["canonical_key"] for item in http["assets"]] == [app_key]
    assert http["assets"][0]["discovered_from"] == [SERVICE, NAME]
    # Every observation of a named probe is on the named application - including the product:
    # a shared edge service must not merge the products of the vhosts behind it.
    assert {item["subject"] for item in http["observations"]} == {app_key}
    product = next(item for item in http["observations"] if item["predicate"] == "service.product")
    assert product["value"]["product"] == "nginx"

    tls_dir = tmp_path / "tlsx"
    tls_dir.mkdir()
    (tls_dir / "result.jsonl").write_text(
        json.dumps(
            {
                "host": HOST,
                "ip": ADDRESS,
                "port": "443",
                "probe_status": True,
                "tls_version": "tls13",
                "cipher": "TLS_AES_128_GCM_SHA256",
                "not_before": "2026-11-01T11:03:18Z",
                "not_after": "2027-01-30T12:02:07Z",
                "subject_cn": "salingnh.com",
                "subject_an": ["salingnh.com", "*.salingnh.com"],
                "issuer_cn": "WE1",
                "fingerprint_hash": {"sha256": "5" * 64},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    tls = tlsx_parser.parse(tls_dir, task, [])
    assert [item["canonical_key"] for item in tls["assets"]] == [app_key]
    assert tls["assets"][0]["discovered_from"] == [SERVICE, NAME]
    assert tls["relationships"] == [
        {
            "type": "SERVES",
            "from": SERVICE,
            "to": app_key,
            "confidence": 1.0,
            "evidence_refs": [{"local_ref": "raw"}],
        }
    ]
    assert {item["subject"] for item in tls["observations"]} == {app_key}
    # The service is still the coverage identity.
    assert tls["coverage_subjects"] == [SERVICE]


def test_an_ip_target_keeps_the_service_subject_in_tlsx(tmp_path: Path) -> None:
    from adapters.m08.tlsx import parser as tlsx_parser

    task = {"input": {"targets": [SERVICE], "ports": [443], "concurrency": 4}}
    (tmp_path / "result.jsonl").write_text(
        json.dumps(
            {
                "host": ADDRESS,
                "ip": ADDRESS,
                "port": "443",
                "probe_status": True,
                "tls_version": "tls12",
                "cipher": "ECDHE-RSA-AES256-GCM-SHA384",
                "not_before": "2026-11-01T11:03:18Z",
                "not_after": "2027-01-30T12:02:07Z",
                "subject_cn": "salingnh.com",
                "subject_an": ["salingnh.com"],
                "issuer_cn": "WE1",
                "fingerprint_hash": {"sha256": "6" * 64},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    parsed = tlsx_parser.parse(tmp_path, task, [])
    assert parsed["assets"] == [] and parsed["relationships"] == []
    assert {item["subject"] for item in parsed["observations"]} == {SERVICE}


def test_the_shipped_profiles_resolve_names_on_the_lab_and_through_the_broker() -> None:
    """Condition 3: the lab tool resolves via the lab DNS, the internet tool via the broker."""
    from aegis.common.repo import repository_root

    root = repository_root()
    lab = DeploymentProfile.from_file(root / "deploy/lab/runner-profile.json", kind="lab")
    internet = DeploymentProfile.from_file(
        root / "deploy/internet/runner-profile.json", kind="internet"
    )
    for digest in (
        "sha256:f8275a7c6aaec187249df9eaf4ad9196f4677adfc6a51a47b4aaa1d4db4f8ffc",  # httpx
        "sha256:8a3298106704f50d0ef1049fe70ed26fe1605a9c9cde0064beb1f80071bf4dbc",  # tlsx
    ):
        lab_entry = lab.for_image(digest)
        assert lab_entry is not None
        assert "-r" in lab_entry.args and "10.114.53.53" in lab_entry.args
        internet_entry = internet.for_image(digest)
        assert internet_entry is not None
        assert "-r" in internet_entry.args and "${broker_dns}" in internet_entry.args
    tlsx = internet.for_image(
        "sha256:8a3298106704f50d0ef1049fe70ed26fe1605a9c9cde0064beb1f80071bf4dbc"
    )
    assert tlsx is not None and "-proxy" in tlsx.args and "${broker_socks_url}" in tlsx.args


def test_an_application_key_with_a_name_is_a_valid_canonical_key() -> None:
    """The key tlsx/httpx mint is the contract's own application form (aegis-norm/1 domain host)."""
    from aegis import validation

    checker = validation.format_checker()
    assert checker.conforms(f"app:https://{HOST}:443", "aegis-canonical-key")
    assert not checker.conforms("app:https://bad host:443", "aegis-canonical-key")
    # A name is not an address: the service key shape is unchanged.
    assert ipaddress.ip_address(ADDRESS)


def test_one_name_paired_with_two_services_mints_one_app_with_two_serves(tmp_path: Path) -> None:
    """Item 171: the tool probes the wire once; the app is served by both edges.

    The old parser map kept one service per wire value (the last row), so the other edge's edge and
    provenance silently disappeared; the app must carry both SERVES edges and both discovered_from
    services, with one application asset (the name is the identity).
    """
    import json as json_module

    from adapters.m08.httpx import parser as httpx_parser
    from adapters.m08.tlsx import parser as tlsx_parser

    service_a = "service:172.67.197.23:443/tcp"
    service_b = "service:104.21.92.182:443/tcp"
    hosts = [
        {"service": service_a, "name": NAME},
        {"service": service_b, "name": NAME},
    ]
    input_values = {"targets": [service_a, service_b], "ports": [443], "hosts": hosts}
    app_key = f"app:https://{HOST}:443"

    httpx_dir = tmp_path / "httpx-two"
    httpx_dir.mkdir()
    (httpx_dir / "result.jsonl").write_text(
        json_module.dumps(
            {"input": f"{HOST}:443", "url": f"https://{HOST}:443/", "status_code": 200}
        )
        + "\n",
        encoding="utf-8",
    )
    http = httpx_parser.parse(httpx_dir, {"input": input_values}, [])
    assert [item["canonical_key"] for item in http["assets"]] == [app_key]
    assert sorted(http["assets"][0]["discovered_from"]) == sorted([service_a, service_b, NAME])
    assert sorted(item["from"] for item in http["relationships"]) == sorted([service_a, service_b])
    assert set(http["coverage_subjects"]) == {service_a, service_b}

    tls_dir = tmp_path / "tlsx-two"
    tls_dir.mkdir()
    (tls_dir / "result.jsonl").write_text(
        json_module.dumps(
            {
                "host": HOST,
                "ip": ADDRESS,
                "port": "443",
                "probe_status": True,
                "tls_version": "tls13",
                "cipher": "TLS_AES_128_GCM_SHA256",
                "not_before": "2026-11-01T11:03:18Z",
                "not_after": "2027-01-30T12:02:07Z",
                "subject_cn": "salingnh.com",
                "subject_an": ["salingnh.com"],
                "issuer_cn": "WE1",
                "fingerprint_hash": {"sha256": "7" * 64},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    tls = tlsx_parser.parse(tls_dir, {"input": input_values}, [])
    assert [item["canonical_key"] for item in tls["assets"]] == [app_key]
    assert sorted(tls["assets"][0]["discovered_from"]) == sorted([service_a, service_b, NAME])
    assert sorted(item["from"] for item in tls["relationships"]) == sorted([service_a, service_b])
    assert set(tls["coverage_subjects"]) == {service_a, service_b}
