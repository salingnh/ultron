"""Coverage limitations from the broker audit: a paced connection is unknown, never closed.

G1.6 Decision A says a scan that could not conclude a port must report incomplete coverage. The
broker's caps pace connections instead of refusing them (a refusal reads as "closed"), so the
failure mode the item 83 trial found is *silent*: the broker allows every CONNECT, the tool gives up
while it waits for a RoE slot, and nothing in the output or the audit says so. These tests pin the
two halves that close that gap:

* the audit carries `waited_ms`, the delay the connection paid for its slot;
* a wait longer than the job's declared `connectTimeoutMs` becomes one `EGRESS_PACED` limitation per
  address, naming the unprobed ports and the `ip:` subject, and makes `coverage.complete` false.
"""

from __future__ import annotations

from typing import Any, cast

from aegis import validation
from aegis.m06_runner.job import MAX_DESTINATION_PORTS, REASON_CODE, _egress_limitations


def _allow(host: str = "171.244.52.17", port: int = 22, waited_ms: int = 1200) -> dict[str, Any]:
    return {
        "decision": "allow",
        "reason": "OK",
        "host": host,
        "port": port,
        "pinned": host,
        "waited_ms": waited_ms,
        "dial_ms": 3,
        "upstream": "open",
    }


def test_a_wait_inside_the_tool_budget_is_not_a_limitation() -> None:
    assert _egress_limitations([_allow(waited_ms=400)], 1000) == []


def test_a_paced_probe_past_the_budget_names_the_port_and_the_address() -> None:
    limitations = _egress_limitations(
        [
            _allow(port=22, waited_ms=1500),
            _allow(port=80, waited_ms=2100),
            _allow(port=443, waited_ms=100),  # admitted inside the budget: no claim about it
            _allow(host="171.244.52.15", port=80, waited_ms=1300),
        ],
        1000,
    )
    assert [item["code"] for item in limitations] == ["EGRESS_PACED", "EGRESS_PACED"]
    first = next(item for item in limitations if "171.244.52.17" in item["message"])
    assert "22" in first["message"] and "80" in first["message"]
    assert "443" not in first["message"]
    assert "unprobed, not closed" in first["message"]
    assert first["subjects"] == ["ip:171.244.52.17"]
    assert limitations[0]["subjects"] != limitations[1]["subjects"]


def test_without_a_declared_budget_the_broker_cannot_judge_the_wait() -> None:
    """A tool whose timeout the profile does not state gets no claim, not a guessed one."""
    assert _egress_limitations([_allow(waited_ms=9000)], None) == []


def test_a_paced_name_target_still_reports_but_invents_no_asset() -> None:
    record = {
        "decision": "allow",
        "reason": "OK",
        "host": "www.example.test",
        "port": 443,
        "pinned": "93.184.216.34",
        "waited_ms": 5000,
        "dial_ms": 2,
        "upstream": "open",
    }
    limitations = _egress_limitations([record], 1000)
    assert len(limitations) == 1
    # The dialled address is the limit's subject; the name stays in the message.
    assert limitations[0]["subjects"] == ["ip:93.184.216.34"]
    assert "www.example.test" in limitations[0]["message"]


def test_a_denied_and_a_paced_run_report_both_causes() -> None:
    denied = {
        "decision": "deny",
        "reason": "DENY_LOOPBACK",
        "host": "127.0.0.1",
        "port": 22,
        "waited_ms": 0,
    }
    limitations = _egress_limitations([denied, _allow(waited_ms=1800)], 1000)
    assert [item["code"] for item in limitations] == ["EGRESS_DENIED", "EGRESS_PACED"]


def test_many_paced_ports_are_listed_briefly() -> None:
    records = [_allow(port=port, waited_ms=2000) for port in range(1, 41)]
    limitations = _egress_limitations(records, 1000)
    assert len(limitations) == 1
    message = limitations[0]["message"]
    assert len(message) <= 1000
    assert "and 20 more" in message


def test_a_paced_job_envelope_reports_incomplete_coverage(tmp_path: Any) -> None:
    """The whole M06 side: a profile budget plus a paced audit record becomes `complete = false`.

    This is the wiring the item 83 trial was missing: `_build_and_submit` reads the job's declared
    connect budget, compares it with the audit's `waited_ms`, and the envelope's own coverage says
    the run was incomplete - which is what M02 reads before it may claim `objective_met`.
    """
    from pathlib import Path

    from aegis.m06_runner import envelope as envelopes
    from aegis.m06_runner.job import JobOutcome, JobPlan, JobRunner
    from aegis.m06_runner.podman import JobLayout
    from tests import m06_support
    from tests.fakes.evidence_store import FakeEvidenceStore

    image = "sha256:" + "ab" * 32
    manifest, raw = m06_support.probe_manifest(image, egress=True)
    binding = {
        "mode": "broker",
        "target_binding": "none",
        "entries": ["93.184.216.34:443"],
        "target_addresses": [],
    }
    values = {"targets": ["internal.example"], "max_results": 1}
    task = m06_support.task_for_manifest(
        manifest,
        raw,
        targets=[{"canonical_key": "dns:internal.example"}],
        input=values,
        egress_binding=binding,
        network_profile="internet",
    )
    plan = JobPlan(
        job_id=envelopes.new_id(),
        task=task,
        manifest=manifest,
        input=values,
        manifest_bytes=raw,
        task_body=m06_support.body_of(task),
        authorization=m06_support.AUTHORIZATION,
        per_host_rps=5.0,
        per_host_max_connections=2,
    )

    class AuditedRunner:
        connect_timeout_ms = 1000

        def profile_entry(self, kind: str, image_digest: str) -> Any:
            from aegis.m06_runner.profile import JobProfile

            assert kind == "internet" and image_digest == image
            return JobProfile(image_digest=image_digest, connect_timeout_ms=self.connect_timeout_ms)

        def audit_records(self, job_id: str) -> list[dict[str, Any]]:
            return [_allow(waited_ms=1800)]

    layout = JobLayout(Path(tmp_path) / "job").create()
    outcome = JobOutcome(
        job_id=plan.job_id,
        status="succeeded",
        parser=type(
            "Run",
            (),
            {
                "result": {
                    "assets": [],
                    "observations": [],
                    "relationships": [],
                    "findings": [],
                    "coverage_subjects": ["dns:internal.example"],
                }
            },
        )(),
    )
    runner = AuditedRunner()
    job_runner = JobRunner(cast(Any, runner), FakeEvidenceStore(), key_ring=m06_support.ANY_RING)
    job_runner._build_and_submit(plan, layout, outcome, "2026-11-28T00:00:00Z")

    assert outcome.envelope is not None
    coverage = outcome.envelope.coverage
    assert coverage.complete is False
    limitations = coverage.limitations or []
    assert [limitation.code for limitation in limitations] == ["EGRESS_PACED"]
    assert "unprobed, not closed" in (limitations[0].message or "")
    # The envelope snapshot on disk is what a later reader (or an evidence audit) sees.
    assert '"complete":false' in (layout.root / "envelope.json").read_text().replace(" ", "")


def _deny(host: str, port: int, reason: str = "CONCURRENCY_LIMITED") -> dict[str, Any]:
    return {
        "decision": "deny",
        "reason": reason,
        "host": host,
        "port": port,
        "pinned": None,
        "waited_ms": 10000,
    }


def _policy(hosts: tuple[str, ...], ports: tuple[int, ...]) -> Any:
    import ipaddress

    from aegis.m06_runner.netpolicy import JobEgressPolicy

    return JobEgressPolicy(
        job_id="job-169",
        target_ips=tuple(ipaddress.ip_network(host, strict=False) for host in hosts),
        target_ports=ports,
    )


def test_a_denied_probe_is_named_and_never_reads_as_closed() -> None:
    """Item 169: a refused CONNECT is a coverage limitation naming host and port.

    The recorded demo audit had three CONCURRENCY_LIMITED denials and nothing else for IPv4; the
    old aggregate said "the affected ports/hosts are unknown", which a reader takes as scanned.
    """
    records = [
        _deny("104.21.92.182", 5000),
        _deny("104.21.92.182", 8081),
        _deny("172.67.197.23", 443),
    ]
    limitations = _egress_limitations(records, 1000)
    denied = [item for item in limitations if item["code"] == "EGRESS_CAPPED"]
    assert len(denied) == 2
    text = " ".join(item["message"] for item in denied)
    assert "104.21.92.182" in text and "5000, 8081" in text
    assert "172.67.197.23" in text and "443" in text
    assert "unprobed, not closed" in text


def test_every_signed_target_port_pair_is_an_outcome() -> None:
    """2 hosts x 12 ports: every pair is a decision in the audit or a named limitation."""
    hosts = ("104.21.92.182", "172.67.197.23")
    ports = tuple(range(1000, 1012))
    policy = _policy(hosts, ports)
    records = [
        _deny("104.21.92.182", 5000),
        _deny("104.21.92.182", 8081),
        _deny("172.67.197.23", 443),
        # One port really attempted and answered; it needs no unprobed limitation.
        _allow(host="104.21.92.182", port=1000, waited_ms=0),
    ]
    limitations = _egress_limitations(records, 1000, policy=policy)
    by_code: dict[str, list[dict[str, Any]]] = {}
    for item in limitations:
        by_code.setdefault(item["code"], []).append(item)
    # The denied pairs are named under EGRESS_CAPPED (no rate reason here, but the demo's were).
    capped = " ".join(item["message"] for item in by_code.get("EGRESS_CAPPED", []))
    assert "5000, 8081" in capped and "443" in capped
    # Every other pair is named as unprobed; none of the 24 is silent.
    unprobed = " ".join(item["message"] for item in by_code.get("EGRESS_UNPROBED", []))
    seen = 0
    for host in hosts:
        for port in ports:
            attempted = (host, port) == ("104.21.92.182", 1000)
            denied = (host, port) in {
                ("104.21.92.182", 5000),
                ("104.21.92.182", 8081),
                ("172.67.197.23", 443),
            }
            if attempted:
                continue
            if denied:
                assert str(port) in capped
            else:
                assert str(port) in unprobed
            seen += 1
    assert seen == 23  # 24 pairs minus the one attempted and allowed


def test_ipv6_is_reported_unavailable_instead_of_attempted() -> None:
    """No IPv6 route: the pairs are named as unavailable, never as scanned or paced."""
    policy = _policy(("2606:4700:3030::ac43:c517",), (80, 443))
    limitations = _egress_limitations([], None, policy=policy, ipv6_ok=False)
    assert [item["code"] for item in limitations] == ["IPV6_UNAVAILABLE"]
    assert "2606:4700:3030::ac43:c517" in limitations[0]["message"]
    assert "80, 443" in limitations[0]["message"]
    # With a route (or a deployment that declares one) the same pairs are merely unprobed.
    limitations = _egress_limitations([], None, policy=policy, ipv6_ok=True)
    assert [item["code"] for item in limitations] == ["EGRESS_UNPROBED"]


def test_each_limitation_names_its_destination_in_fields() -> None:
    """Item 265: host, address, ports and broker reason come from the audit, not the message."""
    denied = _egress_limitations([_deny("203.0.113.10", 22), _deny("203.0.113.10", 80)])
    assert [item["destination"] for item in denied] == [
        {
            "host": "203.0.113.10",
            "address": "203.0.113.10",
            "ports": [22, 80],
            "ports_total": 2,
            "reason": "CONCURRENCY_LIMITED",
        }
    ]

    paced = _egress_limitations([_allow(port=443, waited_ms=9000)], 5000)
    assert paced[0]["destination"] == {
        "host": "171.244.52.17",
        "address": "171.244.52.17",
        "ports": [443],
        "ports_total": 1,
    }


def test_a_long_port_list_is_cut_and_says_so() -> None:
    limitation = _egress_limitations([_deny("203.0.113.10", port) for port in range(1, 151)])[0]
    assert limitation["destination"]["ports"] == list(range(1, 101))
    assert limitation["destination"]["ports_total"] == 150
    validation.validate("ingestion/result-envelope.v2.schema.json#/$defs/Limitation", limitation)


def test_the_destination_bounds_are_the_contract_bounds() -> None:
    schema = validation.document("ingestion/result-envelope.v2.schema.json")
    destination = schema["$defs"]["LimitationDestination"]["properties"]
    assert MAX_DESTINATION_PORTS == destination["ports"]["maxItems"]
    # The code uses `fullmatch`, the schema anchors the same expression.
    assert f"^{REASON_CODE.pattern}$" == destination["reason"]["pattern"]
