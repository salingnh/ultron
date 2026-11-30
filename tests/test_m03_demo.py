"""The scripted lab demo the card asks for: seed domain -> Subfinder -> M27 -> context -> DNSx.

`ScriptedLabPolicy` is the G1 stand-in for the model (leader decision: the model is fake in G1). It
has no provider and **no database access**: it decides from the `ContextBundle` the session builds
and hands it (`observe_context`), so this suite proves the data path the demo exists for - a
capability's targets can only come from what the context carries:

* the seed targets arrive as bundle observations (`campaign seed target ...`, raw value in
  `untrusted`), which is where the contract puts campaign target text;
* the names DNSx resolves arrive as observations M27 recorded (here: the fixture stands in for
  M27; with the projection wired it is M23's `get_recent_observations` output);
* what was already proposed arrives in `ledger.completed_objectives` / `pending_job_ids`.

The chain is three campaign cycles, which is how it will run for real: a session proposes one job
and ends with `wait`; M02 waits for `job_completed`; M27 records the discovered names; the next
session's bundle contains them and the policy proposes DNSx with `depends_on`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from aegis.m02_orchestrator.finalize import CONTEXT_TRUNCATED
from aegis.m03_agent.config import SessionConfig
from aegis.m03_agent.fake_policy import (
    DISCOVER,
    ENUMERATE,
    FINGERPRINT,
    GENERATE_SBOM,
    PROBE_HTTP,
    RESOLVE,
    SCAN_ARTIFACT,
    ScriptedLabPolicy,
    job_lines,
)
from aegis.m03_agent.session import run_session
from aegis.m04_model.usage import InMemoryUsageSink
from aegis.m05_registry.mcp.graph import UnavailableGraphQueries
from tests.m03_support import (
    InMemoryLedger,
    InMemoryStore,
    deps_for,
    run,
    service,
    session_request,
)

SEED = "internal.example"


def _default_seed_targets() -> list[Mapping[str, Any]]:
    return [
        {
            "target_id": "01934f6a-0000-7000-8000-0000000000e1",
            "kind": "domain",
            "raw_value": SEED,
            "canonical_key": f"dns:{SEED}",
        }
    ]


@dataclass
class Demo:
    """The demo's stand-ins for M06/M27: the jobs M05 accepted and the observations M27 recorded."""

    policy: ScriptedLabPolicy = field(
        default_factory=lambda: ScriptedLabPolicy(usage=InMemoryUsageSink())
    )
    ledger: InMemoryLedger = field(default_factory=InMemoryLedger)
    store: InMemoryStore = field(init=False)
    #: The M23 projection is not wired yet (G1.4b), so `build_context` reads the M27 rows - the
    #: production path today. The fixture's `observations` stand in for what M27 ingested.
    job_service: Any = field(default_factory=lambda: service(graph=UnavailableGraphQueries()))
    observations: list[Mapping[str, Any]] = field(default_factory=list)
    #: The objective text the bundle carries; the policy reads it to decide how far to go.
    objective: str = "Discover the lab domain's subdomains and resolve them"
    #: The campaign's seed targets as `build_context` turns them into seed observations; the
    #: default is the one domain seed. `build_context` caps seeds + observations at 30, so a
    #: campaign with many seeds is where the observation window overflows (item 96).
    seed_targets: Sequence[Mapping[str, Any]] = ()
    bundles: list[Any] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        self.store = InMemoryStore(self.ledger)

    def context(self) -> Any:
        """What `build_context` reads: the campaign's jobs (M05), the M27 rows and the inventory."""
        from aegis.m03_agent.surface import build_surface, discovery_state
        from tests.m03_support import FakeContext, service_inventory_from_jobs

        jobs = [
            {
                "job_id": row["job_id"],
                "capability": row["capability"],
                "status": row["status"],
                "targets": row.get("targets") or (),
                "error_code": row.get("error_code"),
            }
            for row in _job_rows(self.job_service)
        ]
        targets = self.seed_targets or _default_seed_targets()
        # The host-asset map: one row per seed and per host asset M27 recorded (a resolved address
        # or a discovered name), with its discovery fact from the jobs - the same production
        # `build_surface` the read model uses.
        hosts: list[dict[str, Any]] = []
        seen: set[str] = set()

        def _add_host(key: str, kind: str) -> None:
            if key in seen or kind not in ("domain", "ip"):
                return
            seen.add(key)
            state, job_id, reason = discovery_state(key, jobs)
            revisions = [
                int(item.get("revision") or 0)
                for item in self.observations
                if str(item.get("subject")) == key
            ]
            host: dict[str, Any] = {
                "key": key,
                "kind": kind,
                "observations": len(revisions),
                "last_revision": max(revisions, default=0),
                "discovery": state,
            }
            if job_id is not None:
                host["discovery_job_id"] = job_id
            if reason is not None:
                host["discovery_reason"] = reason
            hosts.append(host)

        for target in targets:
            key = target.get("canonical_key")
            if key is not None:
                _add_host(str(key), str(target["kind"]))
        for item in self.observations:
            subject = str(item.get("subject") or "")
            if subject.startswith("ip:"):
                _add_host(subject, "ip")
            elif subject.startswith("dns:"):
                _add_host(subject, "domain")
        services = service_inventory_from_jobs(self._open_service_rows(), jobs)
        return FakeContext(
            observations=self.observations,
            jobs=jobs,
            services=services,
            surface=build_surface(hosts, services),
            surface_total=len(hosts),
            targets=targets,
            graph_revision=len(self.observations),
            objective_text=self.objective,
        )

    def session(self, cycle: int) -> Any:
        deps = deps_for(
            model=self.policy,
            tool_service=self.job_service,
            store=self.store,
            ledger=self.ledger,
            context=self.context(),
            config=_config(),
        )
        return run(run_session(session_request(session_id=_label(cycle), cycle=cycle), deps.deps))

    def record_job(
        self, capability: str, *, targets: Sequence[str] = (), status: str = "SUCCEEDED"
    ) -> str:
        """A job a previous cycle proposed and M06 finished (the read model sees it as a result)."""
        job_id = f"01934f6a-0000-7000-8000-{len(self.job_service.jobs.jobs) + 500:012d}"
        self.job_service.jobs.jobs[job_id] = {
            "job_id": job_id,
            "campaign_id": "01934f6a-0000-7000-8000-000000000001",
            "capability": capability,
            "provider": "fixture",
            "status": status,
            "targets": list(targets),
            "depends_on": [],
        }
        return job_id

    def record_open(self, *keys: str) -> None:
        for index, key in enumerate(keys):
            self.observations.append(
                {
                    "observation_id": f"01934f6a-0000-7000-8000-0000000001{index:02d}",
                    "subject": key,
                    "predicate": "net.port_state",
                    "value": "open",
                    "revision": len(self.observations) + 1,
                    "confidence": 1.0,
                }
            )

    def record_protocol(self, key: str, protocol: str) -> None:
        self.observations.append(
            {
                "observation_id": f"01934f6a-0000-7000-8000-0000000002{len(self.observations):02d}",
                "subject": key,
                "predicate": "service.protocol",
                "value": protocol,
                "revision": len(self.observations) + 1,
                "confidence": 1.0,
            }
        )

    def _open_service_rows(self) -> list[dict[str, Any]]:
        """The read model's service rows, from the observations the fixture recorded (newest wins).

        The production query is `context.py`'s SQL; this is the test's stand-in for its two
        `DISTINCT ON` reads - an open service and its newest non-transport protocol.
        """
        newest: dict[str, dict[str, Any]] = {}
        for observation in self.observations:
            subject = str(observation["subject"])
            predicate = str(observation["predicate"])
            if not subject.startswith("service:") or predicate not in (
                "net.port_state",
                "service.protocol",
            ):
                continue
            entry = newest.setdefault(subject, {"key": subject, "open": False, "protocol": "tcp"})
            value = str(observation["value"]).lower()
            if predicate == "net.port_state" and value == "open":
                entry["open"] = True
            elif predicate == "service.protocol" and value != "tcp":
                entry["protocol"] = value
        return [
            {"key": entry["key"], "protocol": entry["protocol"]}
            for entry in newest.values()
            if entry["open"]
        ]

    def record_address(self, *keys: str) -> None:
        """An address the resolution step recorded (the M27 row the port scan reads)."""
        for key in keys:
            self.observations.append(
                {
                    "observation_id": (
                        f"01934f6a-0000-7000-8000-0000000004{len(self.observations):02d}"
                    ),
                    "subject": key,
                    "predicate": "asset.seen",
                    "value": True,
                    "revision": len(self.observations) + 1,
                    "confidence": 1.0,
                }
            )

    def record_tls_certificate(self, app_key: str) -> None:
        self.observations.append(
            {
                "observation_id": f"01934f6a-0000-7000-8000-0000000003{len(self.observations):02d}",
                "subject": app_key,
                "predicate": "tls.certificate",
                "value": {
                    "subject_cn": "www.internal.example",
                    "sans": ["www.internal.example"],
                    "issuer": "fixture CA",
                    "not_before": "2026-11-01T00:00:00Z",
                    "not_after": "2027-11-01T00:00:00Z",
                    "sha256": "5" * 64,
                },
                "revision": len(self.observations) + 1,
                "confidence": 1.0,
            }
        )

    def record_discovered(self, *names: str) -> None:
        for index, name in enumerate(names):
            self.observations.append(
                {
                    "observation_id": f"01934f6a-0000-7000-8000-0000000000f{index}",
                    "subject": f"dns:{name}",
                    "predicate": "dns.record",
                    "value": {"type": "A", "value": f"10.114.53.{10 + index}"},
                    "revision": len(self.observations) + 1,
                    "confidence": 0.9,
                }
            )


def _job_rows(job_service: Any) -> list[dict[str, Any]]:
    return list(job_service.jobs.jobs.values())


def _config() -> SessionConfig:
    return SessionConfig(model="scripted-lab", max_steps=4, in_session_idle_rounds=2)


def _label(cycle: int) -> str:
    return f"01934f6a-0000-7000-8000-000000000001:cycle-{cycle}"


def test_the_lab_demo_chain_proposes_subfinder_then_dnsx_from_the_context() -> None:
    demo = Demo()

    # cycle 1: the seed target is in the bundle, so the policy enumerates it (Subfinder)
    first = demo.session(0)
    assert len(first.outcome.job_ids) == 1
    enumerate_job = first.outcome.job_ids[0]
    assert _call(demo.policy.responses[-1])["name"] == ENUMERATE
    assert _call(demo.policy.responses[-1])["arguments"]["input"]["targets"] == [f"dns:{SEED}"]

    # M06 runs Subfinder and M27 records the names it found; the bundle of the next cycle carries
    # them as observations (the fixture stands in for M27's rows)
    _complete(demo, enumerate_job, "SUCCEEDED")
    demo.record_discovered("www.internal.example", "mail.internal.example")

    # cycle 2: DNSx resolves exactly the names the context carries, depending on the enumeration job
    second = demo.session(1)
    assert len(second.outcome.job_ids) == 1
    resolve_job = second.outcome.job_ids[0]
    resolve_call = _call(demo.policy.responses[-1])
    assert resolve_call["name"] == RESOLVE
    assert resolve_call["arguments"]["input"]["targets"] == [
        "dns:www.internal.example",
        "dns:mail.internal.example",
    ]
    assert resolve_call["arguments"]["depends_on"] == [enumerate_job]

    # cycle 3: both capabilities are proposed, so the planner reports the objective met
    _complete(demo, resolve_job, "SUCCEEDED")
    third = demo.session(2)
    assert third.outcome.stop_reason == "objective_met"
    assert third.outcome.job_ids == ()
    assert third.result is not None
    assert third.result["decision"] == "stop"

    # every answer the policy produced is a valid model-response.v2 (FakeModelClient validated it)
    assert len(demo.policy.calls) == 3
    assert [job["capability"] for job in _job_rows(demo.job_service)] == [ENUMERATE, RESOLVE]
    assert all(job["proposed_by"]["kind"] == "agent" for job in _job_rows(demo.job_service))


def test_with_no_discovered_names_the_policy_proposes_no_dnsx_job() -> None:
    """Ingestion returned nothing: the policy must not invent a DNSx call (or a target)."""
    demo = Demo()
    first = demo.session(0)
    enumerate_job = first.outcome.job_ids[0]
    _complete(demo, enumerate_job, "SUCCEEDED")

    second = demo.session(1)

    assert second.outcome.job_ids == ()  # no DNSx job
    assert len(_job_rows(demo.job_service)) == 1  # only the Subfinder job
    assert second.result is not None
    assert second.result["decision"] == "wait"
    assert second.outcome.stop_reason is None
    assert second.outcome.idle is True  # M02's idle counter is what pauses the campaign
    response = demo.policy.responses[-1]
    assert response.finish_reason.value == "completed"
    assert (response.parsed or {})["decision"] == "wait"
    assert "no new domain name" in (response.parsed or {})["summary"]


def test_after_ports_the_policy_fingerprints_every_open_service_then_probes_http() -> None:
    """G1.6b: the two new steps are proposed from open-service observations, never from a list."""
    demo = Demo()
    first = demo.session(0)
    _complete(demo, first.outcome.job_ids[0], "SUCCEEDED")
    demo.record_discovered("www.internal.example")
    second = demo.session(1)
    _complete(demo, second.outcome.job_ids[0], "SUCCEEDED")
    # the port scan (slice A) recorded two open services
    demo.record_open("service:10.114.53.21:8080/tcp", "service:10.114.53.22:8443/tcp")

    third = demo.session(2)
    assert len(third.outcome.job_ids) == 1
    fingerprint_call = _call(demo.policy.responses[-1])
    assert fingerprint_call["name"] == FINGERPRINT
    assert fingerprint_call["arguments"]["input"] == {
        "targets": ["service:10.114.53.21:8080/tcp", "service:10.114.53.22:8443/tcp"],
        "ports": [8080, 8443],
        "timeout_ms": 2000,
    }
    fingerprint_job = third.outcome.job_ids[0]

    # fingerprintx recorded the protocols; only http(s) services are probed
    _complete(demo, fingerprint_job, "SUCCEEDED")
    demo.record_protocol("service:10.114.53.21:8080/tcp", "http")
    demo.record_protocol("service:10.114.53.22:8443/tcp", "https")
    demo.record_protocol("service:10.114.53.53:53/tcp", "dns")

    fourth = demo.session(3)
    assert len(fourth.outcome.job_ids) == 1
    probe_call = _call(demo.policy.responses[-1])
    assert probe_call["name"] == PROBE_HTTP
    assert probe_call["arguments"]["input"] == {
        "targets": ["service:10.114.53.21:8080/tcp", "service:10.114.53.22:8443/tcp"],
        "ports": [8080, 8443],
        "concurrency": 4,
        "timeout_seconds": 10,
    }
    assert probe_call["arguments"]["depends_on"] == [fingerprint_job]

    _complete(demo, fourth.outcome.job_ids[0], "SUCCEEDED")
    fifth = demo.session(4)
    assert fifth.outcome.job_ids == ()
    assert (fifth.result or {})["decision"] == "stop"


def _service_keys(count: int) -> list[str]:
    return [f"service:10.114.53.{10 + index}:80/tcp" for index in range(count)]


def _ip_seed_targets(count: int) -> list[dict[str, Any]]:
    return [
        {
            "target_id": f"01934f6a-0000-7000-8000-{index + 1:012d}",
            "kind": "ip",
            "raw_value": f"10.1.0.{index + 1}",
            "canonical_key": f"ip:10.1.0.{index + 1}",
        }
        for index in range(count)
    ]


def _services_objective() -> str:
    return (
        "Discover which ports and services the campaign's addresses expose, fingerprint every "
        "open service and probe HTTP for the technology behind it"
    )


def test_every_open_service_is_targeted_when_the_observation_window_overflows() -> None:
    """Item 96/117: targets come from the complete inventory, never from the observation window.

    The campaign carries 12 seed targets and 30 observations; `build_context` keeps only 30
    observations (the seeds take 12 of the slots). The old policy read open services from that
    window and could only see a fraction of them; the inventory is a separate, complete read, so
    the fingerprint call names all 15. Item 117: a cut *window* is not a cut decision context -
    the surface map and the inventory are complete - so no `CONTEXT_TRUNCATED` is recorded and
    M02's finalize is not forced to `coverage_incomplete`.
    """
    keys = [f"service:10.1.0.{index % 12 + 1}:{80 + index}/tcp" for index in range(15)]
    seeds = _ip_seed_targets(12)
    demo = Demo(objective=_services_objective(), seed_targets=seeds)
    demo.record_job(
        DISCOVER, targets=[str(target["canonical_key"]) for target in seeds]
    )  # the port step already ran; the inventory is what matters here
    demo.record_open(*keys)
    for key in keys:
        demo.record_protocol(key, "http")

    session = demo.session(0)

    call = _call(demo.policy.responses[-1])
    assert call["name"] == FINGERPRINT
    assert call["arguments"]["input"]["targets"] == keys
    assert len(session.outcome.job_ids) == 1

    bundle = demo.policy.bundles[str(session.ref.session_id)]
    assert len(bundle.observations) == 30  # the window overflowed: 12 seeds + 30 observations
    surface = bundle.surface or []
    assert len(surface) == 12  # the map carries every seed, whatever the window holds
    assert {row.discovery for row in surface} == {"done"}
    assert sum(row.services for row in surface) == 15
    limitations = [
        entry
        for entry in demo.ledger.entries_by_campaign[session.ref.campaign_id]
        if entry["kind"] == "blocker" and entry["payload"].get("code") == CONTEXT_TRUNCATED
    ]
    assert limitations == []


def test_the_surface_map_and_the_stop_gate_agree_on_the_twelve_seed_fixture() -> None:
    """Item 117 condition 2: one `needs work` definition drives the map and the policy's stop.

    The fixture is the 12-seed campaign: 12 addresses, 15 open services, all fingerprinted and
    probed. The policy stops exactly when the map has no host asset needing work, and every
    service has a fingerprint (and, for http(s), a probe) result - the same predicates the
    prompt renders.
    """
    from aegis.m03_agent.surface import service_needs_work, surface_entries

    keys = _service_keys(15)
    seeds = _ip_seed_targets(12)
    demo = Demo(objective=_services_objective(), seed_targets=seeds)
    demo.record_job(DISCOVER, targets=[str(target["canonical_key"]) for target in seeds])
    demo.record_open(*keys)
    for key in keys:
        demo.record_protocol(key, "http")
    demo.record_job(FINGERPRINT, targets=keys)
    demo.record_job(PROBE_HTTP, targets=keys)

    finished = demo.session(0)

    bundle = demo.policy.bundles[str(finished.ref.session_id)]
    assert surface_entries([row.model_dump() for row in bundle.surface or []]) == []
    assert [item for item in bundle.services or [] if service_needs_work(item.model_dump())] == []
    assert finished.outcome.job_ids == ()
    assert finished.outcome.stop_reason == "objective_met"


def test_a_partial_fingerprint_result_does_not_count_as_full_coverage() -> None:
    """A partial job is not coverage: the policy targets exactly the services it missed."""
    keys = _service_keys(6)
    seeds = _ip_seed_targets(1)
    demo = Demo(objective=_services_objective(), seed_targets=seeds)
    demo.record_job(DISCOVER, targets=[str(target["canonical_key"]) for target in seeds])
    demo.record_open(*keys)
    for key in keys:
        demo.record_protocol(key, "http")
    demo.record_job(FINGERPRINT, targets=keys[:2])  # a previous partial fingerprint job

    demo.session(0)

    call = _call(demo.policy.responses[-1])
    assert call["name"] == FINGERPRINT
    assert call["arguments"]["input"]["targets"] == keys[2:]
    assert call["arguments"]["input"]["ports"] == [80]


def test_the_policy_stops_only_when_every_service_has_a_fingerprint_and_probe_result() -> None:
    keys = _service_keys(3)
    seeds = _ip_seed_targets(1)
    demo = Demo(objective=_services_objective(), seed_targets=seeds)
    demo.record_job(DISCOVER, targets=[str(target["canonical_key"]) for target in seeds])
    demo.record_open(*keys)
    for key in keys:
        demo.record_protocol(key, "http")
    demo.record_job(FINGERPRINT, targets=keys)

    probe_session = demo.session(0)

    probe_call = _call(demo.policy.responses[-1])
    assert probe_call["name"] == PROBE_HTTP
    assert probe_call["arguments"]["input"]["targets"] == keys

    # the probe result arrives; only now is the objective claimed
    _complete(demo, probe_session.outcome.job_ids[0], "SUCCEEDED")
    finished = demo.session(1)

    assert finished.outcome.job_ids == ()
    assert finished.outcome.stop_reason == "objective_met"


def test_service_coverage_comes_from_the_newest_job_that_named_the_service() -> None:
    """`done` / `pending` / `failed` are read from job targets, so an empty result still counts."""
    from tests.m03_support import service_inventory_from_jobs

    key = "service:10.114.53.21:8080/tcp"
    jobs = [
        {
            "job_id": "01934f6a-0000-7000-8000-000000000201",
            "capability": "service.fingerprint",
            "status": "SUCCEEDED",
            "targets": [key],
        },
        {
            "job_id": "01934f6a-0000-7000-8000-000000000202",
            "capability": "service.fingerprint",
            "status": "FAILED",
            "targets": [key],
            "error_code": "TOOL_ERROR",
        },
        {
            "job_id": "01934f6a-0000-7000-8000-000000000203",
            "capability": "web.probe_http",
            "status": "FAILED",
            "targets": [key],
            "error_code": "EXECUTION_TIMEOUT",
        },
        {
            "job_id": "01934f6a-0000-7000-8000-000000000204",
            "capability": "web.probe_http",
            "status": "RUNNING",
            "targets": ["service:10.114.53.22:80/tcp"],
        },
    ]

    [item] = service_inventory_from_jobs([{"key": key, "protocol": "http"}], jobs)

    assert item["fingerprint"] == "done"  # the newest job naming it succeeded
    assert item["fingerprint_job_id"] == "01934f6a-0000-7000-8000-000000000201"
    assert item["probe"] == "failed"  # the probe job naming it failed
    assert item["probe_reason"] == "EXECUTION_TIMEOUT"
    assert "probe_job_id" in item

    [pending] = service_inventory_from_jobs(
        [{"key": "service:10.114.53.22:80/tcp", "protocol": "http"}], jobs
    )
    assert pending["probe"] == "pending"


def test_a_tls_objective_continues_to_the_certificate_after_the_http_probe() -> None:
    """MVP plug & play: the tlsx step is proposed from the HTTP probe's own observation.

    The bundle carries the observations of the current revision window, so after `web.probe_http`
    the fingerprinter's `service.protocol` is older than the cursor; the policy derives the service
    key from the `app:https://host:port` the probe recorded with its certificate (same endpoint,
    contract form) instead of re-reading a list. The step stays opt-in: an objective that does not
    ask for TLS stops where the G1.6b chain stops.
    """
    from aegis.m03_agent.fake_policy import DISCOVER, TLS_FINGERPRINT

    demo = Demo(
        objective=(
            "Enumerate the lab zone, resolve the names it found, discover which ports and services "
            "those addresses expose, probe HTTP and read the TLS certificate of every https service"
        )
    )
    first = demo.session(0)
    _complete(demo, first.outcome.job_ids[0], "SUCCEEDED")
    demo.record_discovered("www.internal.example")
    second = demo.session(1)
    assert _call(demo.policy.responses[-1])["name"] == RESOLVE
    _complete(demo, second.outcome.job_ids[0], "SUCCEEDED")
    demo.record_address("ip:10.114.53.21")
    demo.record_open("service:10.114.53.21:443/tcp")

    third = demo.session(2)
    assert _call(demo.policy.responses[-1])["name"] == DISCOVER
    _complete(demo, third.outcome.job_ids[0], "SUCCEEDED")
    demo.record_protocol("service:10.114.53.21:443/tcp", "https")
    fourth = demo.session(3)
    assert _call(demo.policy.responses[-1])["name"] == FINGERPRINT
    _complete(demo, fourth.outcome.job_ids[0], "SUCCEEDED")

    fifth = demo.session(4)
    assert _call(demo.policy.responses[-1])["name"] == PROBE_HTTP
    probe_job = fifth.outcome.job_ids[0]
    _complete(demo, probe_job, "SUCCEEDED")
    # httpx recorded the certificate on the application it found (the window's new observation)
    demo.record_tls_certificate("app:https://10.114.53.21:443")

    sixth = demo.session(5)
    tls_call = _call(demo.policy.responses[-1])
    assert tls_call["name"] == TLS_FINGERPRINT
    assert tls_call["arguments"]["input"] == {
        "targets": ["service:10.114.53.21:443/tcp"],
        "ports": [443],
        "concurrency": 4,
        "timeout_seconds": 10,
    }
    assert tls_call["arguments"]["depends_on"] == [probe_job]
    _complete(demo, sixth.outcome.job_ids[0], "SUCCEEDED")

    seventh = demo.session(6)
    assert seventh.outcome.job_ids == ()
    assert (seventh.result or {})["decision"] == "stop"


def test_no_open_service_means_no_fingerprint_job() -> None:
    """Without a port observation the policy stops: it never invents a service to scan."""
    demo = Demo()
    first = demo.session(0)
    _complete(demo, first.outcome.job_ids[0], "SUCCEEDED")
    demo.record_discovered("www.internal.example")
    second = demo.session(1)
    _complete(demo, second.outcome.job_ids[0], "SUCCEEDED")

    third = demo.session(2)

    assert third.outcome.job_ids == ()
    assert (third.result or {})["decision"] == "stop"


def test_the_policy_waits_while_a_job_is_still_in_flight() -> None:
    demo = Demo()

    session = demo.session(0)

    # nothing proposed yet, so the first cycle enumerates; a second cycle with the job still QUEUED
    # does not propose it again - the bundle's pending ids say it is in flight
    assert session.outcome.job_ids
    assert demo.policy.bundles  # the session handed the policy its bundle
    _set_status(demo, session.outcome.job_ids[0], "QUEUED")

    second = demo.session(1)

    assert second.outcome.job_ids == ()
    assert (demo.policy.responses[-1].parsed or {})["decision"] == "wait"
    assert "in flight" in (demo.policy.responses[-1].parsed or {})["summary"]


def test_the_policy_refuses_to_decide_without_a_bundle() -> None:
    import pytest

    policy = ScriptedLabPolicy()
    deps = deps_for(model=policy, config=_config())
    # the session always hands the bundle over; a policy used outside a session must fail loudly
    from aegis.m03_agent.fake_policy import job_lines

    assert job_lines(_empty_bundle()) == []
    with pytest.raises(RuntimeError, match="no ContextBundle"):
        policy.decide(_first_request(deps))


def test_the_bundle_history_is_the_code_generated_job_lines() -> None:
    demo = Demo()
    first = demo.session(0)
    bundle = demo.policy.bundles[str(first.ref.session_id)]

    assert bundle.ledger is not None
    assert bundle.ledger.completed_objectives == []
    lines = job_lines(bundle)
    assert lines == []
    # a seed observation is marked by its summary prefix, and its raw value is untrusted text
    assert any(
        observation.summary.startswith("campaign seed target")
        for observation in bundle.observations
    )


def _complete(demo: Demo, job_id: str, status: str) -> None:
    _set_status(demo, job_id, status)


def _set_status(demo: Demo, job_id: str, status: str) -> None:
    job = demo.job_service.jobs.jobs[job_id]
    job["status"] = status


def _call(response: Any) -> dict[str, Any]:
    from aegis.m03_agent.wire import blocks

    return next(block["call"] for block in blocks(response.message) if block["type"] == "tool_call")


def _empty_bundle() -> Any:
    from aegis.contracts_gen.agent.context_bundle_v2_schema import ContextBundle

    return ContextBundle.model_validate(
        {
            "campaign_id": "01934f6a-0000-7000-8000-000000000001",
            "session_id": "01934f6a-0000-7000-8000-0000000000aa",
            "objective": {
                "objective_id": "01934f6a-0000-7000-8000-000000000005",
                "text": "demo",
            },
            "policy_version": "roe-10",
            "graph_revision": 0,
            "observations": [],
            "capabilities": [],
            "budget": {"max_steps": 4},
        }
    )


def _first_request(deps: Any) -> Any:
    """A `model-request.v2` naming a session the policy never saw."""
    from aegis.contracts_gen.agent.model_request_v2_schema import ModelRequest

    return ModelRequest.model_validate(
        {
            "provider": "openai",
            "model": "scripted-lab",
            "messages": [{"role": "user", "content": [{"type": "text", "text": "plan"}]}],
            "campaign_id": "01934f6a-0000-7000-8000-000000000001",
            "session_id": "01934f6a-0000-7000-8000-0000000000aa",
            "trace_id": "0123456789abcdef0123456789abcdef",
            "max_output_tokens": 256,
        }
    )


def test_a_services_objective_continues_to_the_port_scan_after_dnsx() -> None:
    """G1.6a: the policy reads the objective, then scans the addresses the resolution recorded.

    `make demo-discovery` states that it wants the services on the resolved addresses, so the same
    scripted policy adds one step after DNSx. The targets can only come from the bundle's `ip:`
    observations (M27's rows), never from the lab inventory - that is what the demo proves.
    """
    from aegis.m03_agent.fake_policy import DISCOVER, SERVICE_PORTS

    demo = Demo(
        objective=(
            "Enumerate the lab zone, resolve the names it found, then discover which ports and "
            "services those addresses expose"
        )
    )
    first = demo.session(0)
    assert _call(demo.policy.responses[-1])["name"] == ENUMERATE
    _complete(demo, first.outcome.job_ids[0], "SUCCEEDED")
    demo.record_discovered("www.internal.example")

    second = demo.session(1)
    resolve_call = _call(demo.policy.responses[-1])
    assert resolve_call["name"] == RESOLVE
    resolve_job = second.outcome.job_ids[0]
    _complete(demo, resolve_job, "SUCCEEDED")

    # M27 records the addresses the resolution found; the bundle carries them as `asset.seen` refs.
    for index, address in enumerate(("10.114.53.211", "10.114.53.212")):
        demo.observations.append(
            {
                "observation_id": f"01934f6a-0000-7000-8000-0000000000a{index}",
                "subject": f"ip:{address}",
                "predicate": "asset.seen",
                "value": True,
                "revision": len(demo.observations) + 1,
                "confidence": 1.0,
            }
        )

    third = demo.session(2)
    discover_call = _call(demo.policy.responses[-1])
    assert discover_call["name"] == DISCOVER
    assert discover_call["arguments"]["input"]["targets"] == [
        "ip:10.114.53.211",
        "ip:10.114.53.212",
    ]
    assert discover_call["arguments"]["input"]["ports"] == list(SERVICE_PORTS)
    assert discover_call["arguments"]["depends_on"] == [resolve_job]

    _complete(demo, third.outcome.job_ids[0], "SUCCEEDED")
    fourth = demo.session(3)
    assert fourth.outcome.stop_reason == "objective_met"
    assert "service discovery" in str(fourth.result["summary"])
    assert [job["capability"] for job in _job_rows(demo.job_service)] == [
        ENUMERATE,
        RESOLVE,
        DISCOVER,
    ]


def test_a_dns_only_objective_stops_before_the_port_scan() -> None:
    """`make demo-g1` keeps its two-job chain: its objective never asks for services or ports."""
    from aegis.m03_agent.fake_policy import DISCOVER

    demo = Demo()
    first = demo.session(0)
    _complete(demo, first.outcome.job_ids[0], "SUCCEEDED")
    demo.record_discovered("www.internal.example")
    second = demo.session(1)
    _complete(demo, second.outcome.job_ids[0], "SUCCEEDED")
    for index, address in enumerate(("10.114.53.211",)):
        demo.observations.append(
            {
                "observation_id": f"01934f6a-0000-7000-8000-0000000000b{index}",
                "subject": f"ip:{address}",
                "predicate": "asset.seen",
                "value": True,
                "revision": len(demo.observations) + 1,
                "confidence": 1.0,
            }
        )
    third = demo.session(2)
    assert third.outcome.stop_reason == "objective_met"
    assert DISCOVER not in [job["capability"] for job in _job_rows(demo.job_service)]


@dataclass
class ArtifactDemo(Demo):
    """G2-D: the same policy on an image seed, whose only step is the artifact scanner."""

    digest: str = "sha256:" + "9a" * 32
    objective: str = "Analyse the container image artifact: SBOM, packages and CVE candidates"

    def context(self) -> Any:
        context = super().context()
        context.targets = (
            {
                "target_id": "01934f6a-0000-7000-8000-0000000000e2",
                "kind": "oci_image",
                "raw_value": self.digest,
                "canonical_key": "oci:" + self.digest,
            },
        )
        return context


def test_an_image_campaign_proposes_sbom_then_both_vulnerability_providers() -> None:
    """G2-D: SBOM (Syft) -> vulnerability match (Trivy) -> corroboration (Grype), then stop.

    The two vulnerability providers share one capability, so the policy names each provider
    explicitly; the registry's default order is not a contract.
    """
    demo = ArtifactDemo()

    first = demo.session(0)
    assert len(first.outcome.job_ids) == 1
    call = _call(demo.policy.responses[-1])
    assert call["name"] == GENERATE_SBOM
    assert call["arguments"]["provider"] == "syft"
    assert call["arguments"]["input"]["targets"] == ["oci:" + demo.digest]
    _complete(demo, first.outcome.job_ids[0], "SUCCEEDED")

    second = demo.session(1)
    assert len(second.outcome.job_ids) == 1
    call = _call(demo.policy.responses[-1])
    assert call["name"] == SCAN_ARTIFACT
    assert call["arguments"]["provider"] == "trivy"
    _complete(demo, second.outcome.job_ids[0], "SUCCEEDED")

    third = demo.session(2)
    assert len(third.outcome.job_ids) == 1
    call = _call(demo.policy.responses[-1])
    assert call["name"] == SCAN_ARTIFACT
    assert call["arguments"]["provider"] == "grype"
    _complete(demo, third.outcome.job_ids[0], "SUCCEEDED")

    assert [job["capability"] for job in _job_rows(demo.job_service)] == [
        GENERATE_SBOM,
        SCAN_ARTIFACT,
        SCAN_ARTIFACT,
    ]
    assert [job["provider"] for job in _job_rows(demo.job_service)] == ["syft", "trivy", "grype"]

    fourth = demo.session(3)
    assert fourth.outcome.job_ids == ()
    assert fourth.outcome.stop_reason == "objective_met"
    assert fourth.result is not None and fourth.result["decision"] == "stop"


def test_an_image_campaign_without_an_artifact_objective_runs_nothing() -> None:
    """The artifact step is gated on the objective, like the port scan: no invented scope."""
    demo = ArtifactDemo(objective="Discover the lab domain's subdomains and resolve them")
    result = demo.session(0)
    assert result.outcome.job_ids == ()
    assert result.result is not None and result.result["decision"] == "wait"
