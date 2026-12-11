"""M06 job flow: prepare, run, contain, collect, store, parse, envelope, submit.

The order is the contract's (interfaces/README.md §3):

1. **Prepare before any container exists.** The spec is built from the approved task and the
   pinned manifest (`spec.build_spec`): argv rendering, target re-check (P3c), pin check, egress
   binding minus the deny set (E-1). A denied job has started nothing.
2. **Broker, then job.** An egress job gets its own internal network and the broker as the only
   peer; `HTTP(S)_PROXY`/`ALL_PROXY` point at it.
3. **Run and supervise.** The wall clock, cancel and OOM are decided here: on timeout or cancel the
   container is stopped, its remaining output is still collected, then it is removed. Output and
   evidence are never deleted.
4. **Collect, upload, verify.** Only regular files inside the caps; each file is uploaded to the
   evidence store and read back (`verify`) before the envelope claims it.
5. **Parse in isolation, then assemble and submit.** `dedup_key = job:<id>:envelope`; the envelope
   snapshot is written before the first POST, so a retry sends the same content again.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from aegis.common.ports import ContainerSpec, EvidenceObject, EvidenceStore, RunState
from aegis.common.scope_exclusions import ScopeExclusions
from aegis.contracts_gen.capability.approved_task_v2_schema import ApprovedTask
from aegis.contracts_gen.capability.provider_manifest_v2_schema import ProviderManifest
from aegis.contracts_gen.common.ids_v2_schema import Classification
from aegis.contracts_gen.ingestion.ingest_receipt_v2_schema import IngestReceipt
from aegis.contracts_gen.ingestion.result_envelope_v2_schema import ResultEnvelope
from aegis.m05_registry.signing import KeyRing
from aegis.m06_runner import collector, denyset, parser_host, verification
from aegis.m06_runner import envelope as envelopes
from aegis.m06_runner import profile as profiles
from aegis.m06_runner import spec as specs
from aegis.m06_runner.authorization import Authorization
from aegis.m06_runner.collector import CollectionError, CollectionResult
from aegis.m06_runner.lifecycle import (
    TERMINAL_DB_STATUSES,
    JobClaim,
    JobLifecycle,
    LifecycleError,
)
from aegis.m06_runner.podman import JobLayout, PodmanRunner, RunnerError, WaitResult
from aegis.m06_runner.values import text
from aegis.m28_evidence.catalog import CatalogError, EvidenceCatalog

EnvelopeStatus = Literal["succeeded", "partial", "failed", "cancelled"]
OutcomeStatus = Literal["succeeded", "partial", "failed", "cancelled", "skipped"]
DB_STATUS = {
    "succeeded": "SUCCEEDED",
    "partial": "SUCCEEDED",  # partial is a final result with incomplete coverage (C06)
    "failed": "FAILED",
    "cancelled": "CANCELLED",
}
TERMINAL_FAILURES = {"oom": "RESOURCE_LIMIT", "timeout": "EXECUTION_TIMEOUT"}
logger = logging.getLogger("aegis.m06.job")

#: Item 98: the input file httpx reads with `-path`; a manifest that references it opts into the
#: error-page probe. The marker is the served container path, matched literally in `argsTemplate`.
PROBE_PATHS_FILE = "/in/paths.txt"
#: The base request every application already gets, kept first so the normal page is still probed.
PROBE_BASE_PATH = "/"
#: Prefix of the deliberately missing path; the random token is appended per job.
PROBE_MISSING_PREFIX = "/aegis-nonexistent-"


def _wants_probe_paths(manifest: ProviderManifest) -> bool:
    """True when the pinned manifest's argv reads `/in/paths.txt` (opts into the item-98 probe)."""
    runtime = manifest.spec.runtime
    template = runtime.argsTemplate or []
    return PROBE_PATHS_FILE in [str(element) for element in template]


def _probe_paths() -> list[str]:
    """`/` plus one fresh random missing path, minted in the trusted runner (never from a caller).

    The token is `secrets.token_hex`, so the second path cannot exist or act and differs per job;
    because it is generated at run time it never enters `input` and so never shifts the X-1 job
    fingerprint.
    """
    return [PROBE_BASE_PATH, f"{PROBE_MISSING_PREFIX}{secrets.token_hex(8)}"]


class JobError(RuntimeError):
    """The flow itself is misconfigured (missing store/client); not a job-level failure."""


@dataclass(frozen=True)
class JobPlan:
    """Everything M06 needs about one job; M02/M05 own the source of these values."""

    job_id: str
    task: ApprovedTask
    manifest: ProviderManifest
    input: Mapping[str, Any]
    manifest_bytes: bytes | None = None
    task_body: Mapping[str, Any] | None = None
    scope_exclusions: ScopeExclusions = ScopeExclusions()
    legacy_denylist: tuple[str, ...] = ()
    platform_cidrs: tuple[str, ...] = ()
    #: The campaign's RoE safety caps, read from the snapshot the task was signed against. The
    #: internet profile refuses a job without both (see `specs.build_policy`); a lab job ignores
    #: them because it never uses the broker.
    per_host_rps: float | None = None
    per_host_max_connections: int | None = None
    #: The campaign's structured authorization (`owner`, `reference`, `date`, suffixes) from the
    #: signed RoE; `plan_for` validates it and renders its audit line (R6).
    authorization: Authorization | None = None
    classification: Classification = Classification.INTERNAL


@dataclass
class JobOutcome:
    """What happened to one job; `error` is set whenever `status` is not succeeded/partial."""

    job_id: str
    status: OutcomeStatus
    wait: WaitResult | None = None
    run: RunState | None = None
    collected: CollectionResult | None = None
    evidence: list[EvidenceObject] = field(default_factory=list)
    references: list[envelopes.EnvelopeEvidence] = field(default_factory=list)
    parser: parser_host.ParserRun | None = None
    envelope: ResultEnvelope | None = None
    receipt: IngestReceipt | None = None
    errors: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    #: The policy `prepare` built for this attempt (target pairs, ports), used to report every
    #: signed destination that was never attempted; None when the job was refused before a plan.
    policy: Any | None = None

    @property
    def submitted(self) -> bool:
        return self.receipt is not None


class JobRunner:
    """Runs one job end to end on one host (the M06 invocation contract)."""

    def __init__(
        self,
        runner: PodmanRunner,
        store: EvidenceStore,
        *,
        key_ring: KeyRing,
        ingestion: envelopes.IngestionClient | None = None,
        parser_limits: parser_host.ParserLimits | None = None,
        extra_parser_prefixes: Sequence[str] = (),
        extra_parser_python_path: Sequence[str] = (),
        use_parser_netns: bool = True,
        lifecycle: JobLifecycle | None = None,
        catalog: EvidenceCatalog | None = None,
        cancel_poll_seconds: float = 2.0,
    ) -> None:
        self.runner = runner
        self.store = store
        self.key_ring = key_ring
        self.ingestion = ingestion
        self.parser_limits = parser_limits
        self.extra_parser_prefixes = tuple(extra_parser_prefixes)
        self.extra_parser_python_path = tuple(extra_parser_python_path)
        self.use_parser_netns = use_parser_netns
        self.lifecycle = lifecycle
        self.catalog = catalog
        self.cancel_poll_seconds = cancel_poll_seconds

    # -- public -----------------------------------------------------------------------------

    def prepare(self, plan: JobPlan) -> tuple[Any, Any]:
        """The spec and egress policy of the job, before any container exists.

        The signed `network_profile` decides the network: `lab` attaches the container to the
        authorized lab network (the deployment must have an entry for the pinned image, else the job
        is refused - it never falls back to the internet), `internet` gives it its own per-job
        network whose only peer is the broker and needs a configured broker image plus an uplink.
        The egress policy is built and checked (E-1) either way.
        """
        body = _task_body(plan)
        profile = str(plan.task.network_profile)
        lab = profile == "lab"
        deployment = self.runner.profiles.get(profile)
        entry = self.runner.profile_entry(profile, text(plan.task.image_digest))
        if text(plan.task.capability) == "verify.check":
            # The verification gate runs before anything else: no policy, no network, no container.
            # A profile without the pack, a pack whose bytes moved, or a lab-only check on the
            # internet is refused here (D29 layer 2).
            if deployment is None:
                raise specs.SpecError(
                    "DEPENDENCY_MISSING",
                    f"a verify.check job needs the {profile} deployment profile",
                )
            verification.check_verification(
                capability=text(plan.task.capability),
                network_profile=profile,
                image_digest=text(plan.task.image_digest),
                provider=text(plan.task.provider),
                input_values=plan.input,
                manifest=plan.manifest,
                profile=deployment,
                entry=entry,
            )
        # A provider without networkAccess has no network at all; its deployment profile still
        # supplies local, read-only inputs (G2-D: the offline vulnerability DB at /cache/db).
        egress = plan.manifest.spec.permissions.networkAccess == "egress"
        if egress and not lab and not plan.platform_cidrs:
            # The platform's own networks must be in every internet policy; without the set the
            # job is refused rather than dispatched with an incomplete deny list (B1).
            raise specs.SpecError(
                "DEPENDENCY_MISSING",
                "the platform deny set is not loaded (podman networks/host addresses); refusing "
                "an internet job without it",
            )
        if egress and lab and entry is None:
            raise specs.SpecError(
                "POLICY_DENIED",
                f"campaign profile lab, but this runner has no lab profile entry for "
                f"{text(plan.task.image_digest)}",
            )
        if not egress:
            artifact = plan.manifest.spec.runtime.artifactSource is not None
            pinned_rule_set = plan.manifest.spec.runtime.ruleSet == "pinned"
            if entry is None and artifact:
                raise specs.SpecError(
                    "DEPENDENCY_MISSING",
                    f"an artifact job needs a deployment profile entry for "
                    f"{text(plan.task.image_digest)} (the offline rule set it scans with)",
                )
            if (
                pinned_rule_set
                and entry is not None
                and not any(item.rule_set for item in entry.pinned_inputs)
            ):
                # A scan whose rule set nobody pinned cannot say which advisories its verdicts came
                # from, and a re-downloaded DB would silently change every finding. Refuse before
                # the container exists (the deployment runs scripts/artifact/trivy-db.sh once).
                raise specs.SpecError(
                    "DEPENDENCY_MISSING",
                    "an artifact job needs a pinned rule set (profile pinnedInputs with ruleSet); "
                    "no vulnerability DB identity is claimed without one",
                )
            if entry is not None:
                try:
                    profiles.verify_pinned_inputs(entry)
                except profiles.ProfileError as error:
                    raise specs.SpecError("DEPENDENCY_MISSING", str(error)) from error
        if egress and not lab:
            self.runner.ensure_network(plan.job_id)
        try:
            policy = specs.build_policy(
                plan.task,
                plan.manifest,
                plan.input,
                job_id=plan.job_id,
                task_body=body,
                key_ring=self.key_ring,
                platform_cidrs=plan.platform_cidrs,
                scope_exclusions=plan.scope_exclusions,
                legacy_denylist=plan.legacy_denylist,
                authorization=plan.authorization,
                per_host_rps=plan.per_host_rps,
                per_host_max_connections=plan.per_host_max_connections,
            )
            if policy.mode == "egress" and not lab:
                if not self.runner.broker_image:
                    raise specs.SpecError(
                        "DEPENDENCY_MISSING",
                        "an internet job needs the pinned broker image "
                        "(AEGIS_M06_BROKER_IMAGE) on this runner",
                    )
                if not self.runner.uplink_network:
                    raise specs.SpecError(
                        "DEPENDENCY_MISSING",
                        "an internet job needs the broker's uplink network "
                        "(the internet profile's `network`)",
                    )
            if egress and not lab and policy.mode == "egress" and policy.egress_mode == "broker":
                specs.check_proxy_wiring(plan.manifest, None if entry is None else list(entry.args))
            proxy = (
                self.runner.broker_proxy(plan.job_id)
                if policy.mode == "egress" and policy.egress_mode == "broker" and not lab
                else None
            )
            spec = specs.build_spec(
                plan.task,
                plan.manifest,
                plan.input,
                job_id=plan.job_id,
                task_body=body,
                key_ring=self.key_ring,
                broker_proxy=proxy,
                platform_cidrs=plan.platform_cidrs,
                scope_exclusions=plan.scope_exclusions,
                legacy_denylist=plan.legacy_denylist,
                manifest_bytes=plan.manifest_bytes,
                authorization=plan.authorization,
                per_host_rps=plan.per_host_rps,
                per_host_max_connections=plan.per_host_max_connections,
            )
        except Exception:
            self.runner.discard(plan.job_id)
            raise
        return spec, policy

    def reject(self, job_id: str, code: str, detail: str) -> JobOutcome:
        """Terminalize a job M06 refuses before a plan exists, with the contract's error code.

        A job whose row cannot be planned (it never came through M05, its pinned manifest is not
        registered, its signed policy snapshot is gone) is a definite refusal: claiming it and
        recording the terminal result is the only honest outcome. Leaving it `VALIDATING` would
        retry the same impossible plan on every tick (G1.6 review, proposal 5).
        """
        outcome = JobOutcome(
            job_id=job_id,
            status="failed",
            errors=[
                envelopes.error_object(
                    code,
                    detail,
                    next_action="CHECK_PROVIDER" if code == "DEPENDENCY_MISSING" else "FIX_INPUT",
                )
            ],
            error=f"{code}: {detail}",
        )
        if self.lifecycle is None:
            return JobOutcome(
                job_id=job_id,
                status="skipped",
                error=f"{code}: {detail} (no lifecycle attached; nothing recorded)",
            )
        claim = self.lifecycle.claim(job_id)
        if claim is None:
            return JobOutcome(
                job_id=job_id,
                status="skipped",
                error=f"{code}: the job is no longer M06's to reject",
            )
        self._terminalize(claim, outcome)
        return outcome

    def execute(self, plan: JobPlan, *, cancel: Callable[[], bool] | None = None) -> JobOutcome:
        body = _task_body(plan)
        try:
            specs.verify_task(body, self.key_ring)
        except specs.SpecError as error:
            # A task M06 cannot verify is never executed; the job is terminalized FAILED so the
            # refusal is auditable on the row, and logged for the operator.
            logger.warning(
                "approved task refused before claim",
                extra={"job_id": plan.job_id, "capability": text(plan.task.capability)},
            )
            job_outcome = JobOutcome(
                job_id=plan.job_id,
                status="failed",
                errors=[
                    envelopes.error_object(
                        "POLICY_DENIED",
                        "the approved task signature could not be verified",
                        technical_cause=str(error)[:4000],
                        next_action="ESCALATE",
                    )
                ],
                error=str(error),
            )
            if self.lifecycle is not None:
                refused = self.lifecycle.claim(plan.job_id)
                if refused is not None:
                    self._terminalize(refused, job_outcome)
            return job_outcome
        claim: JobClaim | None = None
        if self.lifecycle is not None:
            claim = self.lifecycle.claim(plan.job_id)
            if claim is None:
                # Not VALIDATING any more (already dispatched by another worker, or cancelled).
                return JobOutcome(job_id=plan.job_id, status="skipped", error="NOT_VALIDATING")
            if self.lifecycle.cancel_requested(plan.job_id):
                # A cancel intent recorded before the container started wins: never run it.
                self.lifecycle.finish(claim, "CANCELLED")
                return JobOutcome(
                    job_id=plan.job_id,
                    status="cancelled",
                    error="CANCELLED",
                    errors=[
                        envelopes.error_object(
                            "CANCELLED",
                            "the job was cancelled before its sandbox started",
                            next_action="NONE",
                        )
                    ],
                )
        return self._run_claimed(plan, claim, cancel, adopted=False)

    def resume(
        self, plan: JobPlan, claim: JobClaim, *, cancel: Callable[[], bool] | None = None
    ) -> JobOutcome:
        """Continue a job this runner already claimed (a restarted runner, G1.5c).

        The container is adopted by name in `PodmanRunner.run` (idempotent by job id), so a job
        interrupted by a dead process reaches exactly one terminal row and one envelope: the tool
        keeps running in its container, and what it wrote is collected once. The generation and
        attempt come from the row, so the terminal callback is still the contract's compare-and-set.
        """
        return self._run_claimed(plan, claim, cancel, adopted=True)

    def _run_claimed(
        self,
        plan: JobPlan,
        claim: JobClaim | None,
        cancel: Callable[[], bool] | None,
        *,
        adopted: bool,
    ) -> JobOutcome:
        """Run or adopt one claimed job: prepare, run, collect, parse, submit, terminalize."""
        move_to_running = claim is not None and self.lifecycle is not None
        if adopted and claim is not None and self.lifecycle is not None:
            # A resumed job is normally already RUNNING; only a runner that died between claiming
            # and starting the container still has its row in DISPATCHED. Either way the row says
            # whether a container may exist for this attempt, and it is read once, before anything
            # starts.
            current = self.lifecycle.status(plan.job_id)
            if current in TERMINAL_DB_STATUSES:
                return JobOutcome(job_id=plan.job_id, status="skipped", error=f"JOB_{current}")
            move_to_running = current == "DISPATCHED"
        signal = _CancelSignal(
            cancel, self.lifecycle, plan.job_id, interval_seconds=self.cancel_poll_seconds
        )
        outcome = JobOutcome(job_id=plan.job_id, status="failed")
        try:
            try:
                spec, policy = self.prepare(plan)
                outcome.policy = policy
            except (specs.SpecError, RunnerError) as error:
                code = getattr(error, "code", "INTERNAL_ERROR")
                outcome.errors.append(
                    envelopes.error_object(code, str(error), next_action="FIX_INPUT")
                )
                outcome.error = str(error)
                return outcome
            layout = self.runner.layout(plan.job_id).create()
            self._write_inputs(layout.input, plan.input, plan.manifest)
            try:
                if policy.mode == "egress" and spec.network_profile == "internet":
                    self.runner.start_broker(plan.job_id, policy)
                started_at = envelopes.now_timestamp()
                handle = self.runner.run(spec)
            except RunnerError as error:
                # Nothing of this job may stay on the host (network, broker, half-started job).
                self.runner.discard(plan.job_id)
                code = getattr(error, "code", "INTERNAL_ERROR")
                details: dict[str, Any] = {"technical_cause": str(error)[:4000]}
                if code == "DEPENDENCY_MISSING":
                    details["next_action"] = "CHECK_PROVIDER"
                outcome.errors.append(
                    envelopes.error_object(code, "the sandbox could not start the job", **details)
                )
                outcome.error = str(error)
                return outcome
            try:
                if move_to_running and self.lifecycle is not None and claim is not None:
                    if not self.lifecycle.running(claim):
                        self.runner.stop(handle)
                        outcome.status = "skipped"
                        outcome.error = "JOB_NOT_CLAIMABLE"
                        return outcome
                wait = self.runner.wait(
                    handle,
                    spec.timeout_seconds,
                    cancel=signal,
                    max_output_bytes=spec.max_output_bytes,
                )
                outcome.wait = wait
                outcome.run = wait.state
                if wait.cancelled:
                    # The contract does not build an envelope from a cancelled job's partial
                    # evidence; what the tool wrote is still collected below and kept.
                    outcome.status = "cancelled"
                    outcome.error = "CANCELLED"
                    outcome.errors.append(
                        envelopes.error_object(
                            "CANCELLED",
                            "job cancelled by the coordinator; the envelope is not built",
                            next_action="NONE",
                        )
                    )
                if wait.capped:
                    # The runner stopped the tool because its output passed the manifest cap: the
                    # job is rejected (no envelope from output we refuse to keep), the evidence of
                    # what it wrote stays in the job directory for the record.
                    outcome.status = "failed"
                    outcome.error = "OUTPUT_BYTES_EXCEEDED: the sandbox stopped the tool at the cap"
                    outcome.errors.append(
                        envelopes.error_object(
                            "OUTPUT_INVALID",
                            "the job wrote more output than maxOutputMb allows",
                            technical_cause=(
                                f"max_output_bytes={spec.max_output_bytes}; the container was "
                                "stopped by the runner"
                            ),
                            next_action="FIX_INPUT",
                        )
                    )
                    return outcome
                if claim is not None and self.lifecycle is not None:
                    self.lifecycle.collecting(claim)
                self._collect(plan, spec, layout, outcome)
                if wait.cancelled:
                    return outcome
                run_failure = self._run_failure(outcome.run)
                if run_failure is None or (
                    outcome.collected is not None and outcome.collected.files
                ):
                    self._parse(plan, layout, outcome)
                status, errors = self._status_of(outcome)
                outcome.status = status
                if run_failure is not None:
                    # Tool/sandbox exit status wins over any parse error on missing/partial output.
                    outcome.errors = errors + outcome.errors
                    if outcome.error is None:
                        outcome.error = run_failure[0]
                else:
                    outcome.errors.extend(errors)
                if outcome.collected is not None and outcome.parser is not None:
                    self._build_and_submit(plan, layout, outcome, started_at)
                return outcome
            finally:
                self.runner.remove(handle)
        finally:
            self._terminalize(claim, outcome)

    def _terminalize(self, claim: JobClaim | None, outcome: JobOutcome) -> None:
        """Record the terminal result; M06 is the only writer of these states (C06)."""
        if claim is None or self.lifecycle is None:
            return
        if outcome.status == "skipped":
            return
        status = DB_STATUS[outcome.status]
        error: dict[str, Any] | None = None
        if status == "FAILED":
            error = (
                outcome.errors[0]
                if outcome.errors
                else envelopes.error_object(
                    "INTERNAL_ERROR",
                    outcome.error or "the job failed without a recorded cause",
                )
            )
        event_id = None
        if outcome.receipt is not None:
            event_id = text(outcome.receipt.event_id)
        try:
            self.lifecycle.finish(
                claim,
                status,
                envelope_event_id=event_id,
                error=error,
                evidence_refs=[
                    {"evidence_id": stored.evidence_id, "sha256": stored.sha256, "uri": stored.uri}
                    for stored in outcome.evidence
                ],
            )
        except LifecycleError as failure:
            # The sandbox result is already recorded in the outcome; a rejected callback (for
            # example a stale attempt) is quarantined by the database, so surface it, never mask it.
            outcome.errors.append(
                envelopes.error_object(
                    "INTERNAL_ERROR",
                    "the terminal job callback was not recorded",
                    technical_cause=str(failure)[:4000],
                )
            )
            outcome.error = outcome.error or str(failure)

    def resubmit(self, plan: JobPlan) -> IngestReceipt | None:
        """Send the frozen envelope snapshot of a previous attempt again (dedup by content)."""
        if self.ingestion is None:
            raise JobError("an ingestion client is required to submit an envelope")
        path = self.runner.layout(plan.job_id).root / "envelope.json"
        if not path.exists():
            return None
        return envelopes.submit(self.ingestion, envelopes.read_envelope(path))

    # -- steps ------------------------------------------------------------------------------

    @staticmethod
    def _write_inputs(
        input_dir: Path, input_values: Mapping[str, Any], manifest: ProviderManifest
    ) -> None:
        """Write the tool's input files; a target is written as the tool's value, not as a key.

        `input.targets` carries the contract's `DomainTarget`/`CanonicalKey` form, where the
        `dns:`/`ip:`/`service:`/... prefix is optional platform notation. A tool reading
        `/in/targets.txt` understands its own values, never our prefixes: writing
        `dns:lab.aegis.test` into the file makes Subfinder enumerate nothing at all, silently.

        The pinned manifest says how its tool reads a target (`runtime.targetsFormat`, G1.6b):
        `canonical` strips the prefix and keeps the rest (Subfinder/DNSx/naabu); `host_port` also
        drops the `/tcp` suffix of a service key so fingerprintx/httpx read `host:port`. The rule
        lives in `spec.tool_target` and `build_spec` already refused a `/udp` target for that
        format, so this method cannot widen what the job may scan.

        An integer-array `ports` input is staged the same way, as `/in/ports.txt` one port per
        line. The OI-12 rendering rule forbids joining a list into one argv element (an array
        becomes one argv element per item), and a port scanner has to receive the whole set in
        one argument (`-ports-file /in/ports.txt`); the file is the same kind of tool input as
        `targets.txt`, and nothing about the port set comes from the tool's output or from a
        manifest constant.

        `/in/paths.txt` (item 98) is a platform-generated input file, not an operator/agent one:
        a manifest whose `argsTemplate` reads it (httpx `-path /in/paths.txt`) asks every
        application to be probed on `/` and on one deliberately missing path. The missing path is a
        fresh random token per job (`/aegis-nonexistent-<token>`), minted here in the trusted
        runner so it never reaches the agent, never appears in the job input and so cannot change
        the job fingerprint (X-1) or dedup. Randomness is what keeps the path missing and inert (a
        GET to a resource that cannot exist or act); no free-form path is ever accepted from a
        caller.
        """
        if _wants_probe_paths(manifest):
            paths_path = input_dir / "paths.txt"
            paths_path.write_text("\n".join(_probe_paths()) + "\n", encoding="utf-8")
            paths_path.chmod(0o644)
        targets = input_values.get("targets")
        if isinstance(targets, list) and all(isinstance(item, str) for item in targets):
            name = specs.targets_format(manifest)
            # Item 169: on a host without an IPv6 route, attempting IPv6 spends the tool's budget on
            # dials that can never open. Omit them from the tool's file; the coverage reports them
            # as IPV6_UNAVAILABLE (the signed task itself is unchanged).
            ipv6_ok = ipv6_available()
            if not ipv6_ok:
                targets = [item for item in targets if not _ipv6_target(item)]
            # Item 137: a virtual-host pair (service, name) is written as name:port instead of the
            # service's ip:port, so the tool sends Host/SNI = name. `build_spec` already refused a
            # hosts entry outside the signed task, the signed dns binding, the target refs or the
            # signed port set; the service key still carries the job's coverage identity.
            hosts_by_service: dict[str, list[str]] = {}
            for row in input_values.get("hosts") or []:
                if not isinstance(row, dict):
                    continue
                service = str(row.get("service") or "")
                virtual_host = str(row.get("name") or "")
                hosts_by_service.setdefault(service, []).append(virtual_host)
            values: list[str] = []
            seen_values: set[str] = set()
            for item in targets:
                if not ipv6_ok and _ipv6_target(item):
                    continue
                virtual_hosts = hosts_by_service.get(item)
                if virtual_hosts:
                    match = specs.SERVICE_KEY.match(item.lower())
                    if match is None:
                        raise specs.SpecError(
                            "POLICY_DENIED",
                            f"virtual-host target {item!r} is not a service key",
                        )
                    port = int(match.group("port"))
                    # Item 171: one name may be paired with several services (edges); the tool
                    # probes each wire value once, so write it once.
                    for vhost in virtual_hosts:
                        wire = specs.vhost_value(vhost, port)
                        if wire not in seen_values:
                            values.append(wire)
                            seen_values.add(wire)
                    continue
                wire = specs.tool_target(item, name)
                if wire not in seen_values:
                    values.append(wire)
                    seen_values.add(wire)
            targets_path = input_dir / "targets.txt"
            targets_path.write_text("\n".join(values) + "\n", encoding="utf-8")
            targets_path.chmod(0o644)
        ports = input_values.get("ports")
        if (
            isinstance(ports, list)
            and ports
            and all(isinstance(port, int) and not isinstance(port, bool) for port in ports)
        ):
            ports_path = input_dir / "ports.txt"
            ports_path.write_text("\n".join(str(port) for port in ports) + "\n", encoding="utf-8")
            ports_path.chmod(0o644)

    def _collect(
        self, plan: JobPlan, spec: ContainerSpec, layout: JobLayout, outcome: JobOutcome
    ) -> None:
        try:
            outcome.collected = collector.collect(
                layout.output,
                max_bytes=spec.max_output_bytes,
                max_files=spec.max_output_files,
                max_uncompressed_bytes=spec.max_output_bytes,
            )
        except CollectionError as error:
            outcome.collected = None
            outcome.error = str(error)
            outcome.errors.append(
                envelopes.error_object(
                    "OUTPUT_INVALID",
                    f"job output rejected: {error.code}",
                    technical_cause=error.detail,
                    next_action="FIX_INPUT",
                )
            )
            return
        for item in outcome.collected.files:
            path = layout.output / item.relative_path
            try:
                stored = self.store.put(
                    text(plan.task.campaign_id),
                    plan.job_id,
                    path,
                    item.media_type,
                    plan.classification,
                )
            except Exception as error:  # noqa: BLE001 - any store failure means evidence is incomplete
                outcome.error = (
                    f"EVIDENCE_INCOMPLETE: upload of {item.relative_path} failed: {error}"
                )
                outcome.errors.append(
                    envelopes.error_object(
                        "EVIDENCE_INCOMPLETE",
                        f"evidence upload of {item.local_ref} failed",
                        technical_cause=str(error)[:4000],
                    )
                )
                return
            outcome.evidence.append(stored)
            outcome.references.append(
                envelopes.evidence_reference(
                    item, uri=stored.uri, classification=str(plan.classification)
                )
            )
            verified = self.store.verify(stored.evidence_id)
            if self.catalog is not None:
                try:
                    evidence_id = self.catalog.record(
                        stored,
                        size_bytes=item.size_bytes,
                        source_tool=str(plan.task.provider),
                        verified=verified,
                    )
                    self.catalog.check(
                        evidence_id, verified, None if verified else "sha256 mismatch"
                    )
                except CatalogError as error:
                    outcome.error = f"EVIDENCE_INCOMPLETE: {error}"
                    outcome.errors.append(
                        envelopes.error_object(
                            "EVIDENCE_INCOMPLETE",
                            "the evidence metadata row was not recorded",
                            technical_cause=str(error)[:4000],
                        )
                    )
                    return
            if not verified:
                outcome.error = f"EVIDENCE_INCOMPLETE: {item.sha256} did not verify"
                outcome.errors.append(
                    envelopes.error_object(
                        "EVIDENCE_INCOMPLETE",
                        "stored evidence did not read back with the same SHA-256",
                        technical_cause=item.sha256,
                    )
                )
                return

    def _parse(self, plan: JobPlan, layout: JobLayout, outcome: JobOutcome) -> None:
        if outcome.error is not None:
            return
        stored_by_sha = {stored.sha256: stored for stored in outcome.evidence}
        evidence = [
            {
                "local_ref": reference.local_ref,
                "evidence_id": stored.evidence_id,
                "campaign_id": stored.campaign_id,
                "job_id": stored.job_id,
                "sha256": stored.sha256,
                "uri": stored.uri,
                "size_bytes": reference.size_bytes,
                "media_type": stored.media_type,
                "classification": str(stored.classification),
            }
            for reference in outcome.references
            for stored in (stored_by_sha[reference.sha256],)
        ]
        outcome.parser = parser_host.run_parser(
            plan.manifest.spec.parser.entrypoint,
            layout.output,
            plan.task.model_dump(mode="json"),
            evidence,
            limits=self.parser_limits,
            use_netns=self.use_parser_netns,
            extra_prefixes=self.extra_parser_prefixes,
            extra_python_path=self.extra_parser_python_path,
        )
        if not outcome.parser.ok:
            outcome.error = f"OUTPUT_INVALID: {outcome.parser.error}"
            outcome.errors.append(
                envelopes.error_object(
                    "OUTPUT_INVALID",
                    "the adapter parser could not read the job output",
                    technical_cause=outcome.parser.error or "unknown parser failure",
                    next_action="FIX_INPUT",
                )
            )
            return
        problem = self._resolve_raw_refs(outcome, [ref.local_ref for ref in outcome.references])
        if problem is not None:
            outcome.error = problem
            outcome.errors.append(
                envelopes.error_object(
                    "OUTPUT_INVALID",
                    "the adapter parser referenced evidence the job does not have",
                    technical_cause=problem[:4000],
                    next_action="FIX_INPUT",
                )
            )

    @staticmethod
    def _resolve_raw_refs(outcome: JobOutcome, refs: list[str]) -> str | None:
        """Make a parser's contract `raw` evidence ref name a file the envelope actually carries.

        `interfaces/README.md` §1 and `contracts/tests/conformance/harness.py` hand a parser one
        evidence entry called `raw` (the tool's output), and both adapters emit
        `evidence_refs: [{local_ref: raw}]` because that is what they were given. The collector
        names its files after their path (`result-jsonl`), which is what the envelope publishes, so
        a `raw` ref has to be resolved once, here: to the job's single top-level output file (the
        tool writes into the manifest's `outputPath`). More than one candidate is a contract
        ambiguity that must fail loudly, not pick one.
        """
        if outcome.parser is None or not isinstance(outcome.parser.result, dict):
            return None
        raw_candidates = [ref for ref in refs if "/" not in ref]
        known = set(refs)
        for collection in ("observations", "relationships", "findings"):
            items = outcome.parser.result.get(collection) or []
            for item in items:
                for reference in item.get("evidence_refs") or []:
                    local_ref = reference.get("local_ref")
                    if local_ref not in (None, "raw") or local_ref in known:
                        continue
                    if len(raw_candidates) != 1:
                        return (
                            "OUTPUT_INVALID: the parser referenced 'raw' but the job wrote "
                            f"{len(raw_candidates)} top-level output files, so 'raw' is ambiguous"
                        )
                    reference["local_ref"] = raw_candidates[0]
        return None

    @staticmethod
    def _run_failure(run: RunState | None) -> tuple[str, dict[str, Any]] | None:
        if run is None:
            return None
        if run.status in TERMINAL_FAILURES:
            code = TERMINAL_FAILURES[run.status]
            return (
                f"{code}: exit_code={run.exit_code}",
                envelopes.error_object(
                    code,
                    f"the sandbox ended the job with state {run.status}",
                    technical_cause=f"exit_code={run.exit_code}",
                ),
            )
        if run.status == "missing":
            return (
                "INTERNAL_ERROR: container missing",
                envelopes.error_object(
                    "INTERNAL_ERROR",
                    "the job container disappeared before the runner could inspect it",
                ),
            )
        if run.exit_code not in (0, None):
            return (
                f"TOOL_UNAVAILABLE: exit_code={run.exit_code}",
                envelopes.error_object(
                    "TOOL_UNAVAILABLE",
                    "the tool exited non-zero",
                    technical_cause=f"exit_code={run.exit_code}",
                ),
            )
        return None

    @staticmethod
    def _status_of(outcome: JobOutcome) -> tuple[EnvelopeStatus, list[dict[str, Any]]]:
        run_failure = JobRunner._run_failure(outcome.run)
        if run_failure is not None:
            return "failed", [run_failure[1]]
        if outcome.error is not None or outcome.run is None:
            return "failed", []
        skipped = outcome.collected.skipped if outcome.collected is not None else []
        if skipped:
            # A skipped hostile entry does not fail a job that produced usable output, but the
            # envelope must not claim a complete run.
            return "partial", []
        return "succeeded", []

    def _rule_set(self, plan: JobPlan) -> str | None:
        """The verified rule set of the job's pinned inputs (the offline DB), if it pins one."""
        entry = self.runner.profile_entry(
            str(plan.task.network_profile), text(plan.task.image_digest)
        )
        if entry is None or not entry.pinned_inputs:
            return None
        try:
            return profiles.verify_pinned_inputs(entry)
        except profiles.ProfileError:
            # `prepare` refuses an unreadable/drifted pin before the container exists; a job that
            # still reaches here gets no claimed rule set rather than an unchecked one.
            return None

    def _connect_budget_ms(self, plan: JobPlan) -> int | None:
        """The tool's own connect timeout from this deployment's profile entry, if it declares one.

        Deployment data, like the argv that sets the tool's timeout; a job whose profile says
        nothing gets no paced check (a broker refusal after its bounded wait is still reported).
        """
        if plan.manifest.spec.permissions.networkAccess != "egress":
            return None
        entry = self.runner.profile_entry(
            str(plan.task.network_profile), text(plan.task.image_digest)
        )
        return None if entry is None else entry.connect_timeout_ms

    def _build_and_submit(
        self, plan: JobPlan, layout: JobLayout, outcome: JobOutcome, started_at: str
    ) -> None:
        if outcome.parser is None or outcome.parser.result is None:
            return
        results = dict(outcome.parser.result)
        records = self.runner.audit_records(plan.job_id)
        # Item 137 follow-up: a broker refusal for a plain-HTTP request is an HTTP response the
        # tool (and so the parser) cannot distinguish from an origin answer. The audit is the
        # runner-owned fact that says the destination was never reached, so anything parsed for it
        # is dropped before the envelope and the denial is reported with its host.
        results, refused = _drop_broker_refusals(results, _denied_destinations(records))
        subjects = results.get("coverage_subjects")
        if isinstance(subjects, list) and outcome.status != "succeeded":
            # A partial run still names what it checked, but must not claim a complete coverage.
            results["coverage"] = {"subjects": subjects, "complete": False}
        try:
            envelope = envelopes.build_envelope(
                task=plan.task,
                manifest=plan.manifest,
                job_id=plan.job_id,
                input_values=plan.input,
                results=results,
                evidence=outcome.references,
                status=outcome.status,
                started_at=started_at,
                finished_at=envelopes.now_timestamp(),
                exit_code=outcome.run.exit_code if outcome.run is not None else None,
                errors=outcome.errors,
                limitations=[
                    *_egress_limitations(
                        records,
                        self._connect_budget_ms(plan),
                        policy=(
                            outcome.policy
                            if str(plan.task.network_profile) == "internet"
                            and str(getattr(outcome.policy, "egress_mode", "")) == "broker"
                            else None
                        ),
                        ipv6_ok=ipv6_available(),
                    ),
                    *_refusal_limitations(refused),
                ],
                rule_set=self._rule_set(plan),
            )
        except (envelopes.EnvelopeError, ValueError) as error:
            outcome.status = "failed"
            outcome.error = str(error)
            outcome.errors.append(
                envelopes.error_object(
                    "OUTPUT_INVALID",
                    "the collector could not build a valid envelope",
                    technical_cause=str(error)[:4000],
                )
            )
            return
        outcome.envelope = envelope
        snapshot = layout.root / "envelope.json"
        snapshot.write_text(
            json.dumps(envelopes.envelope_document(envelope), indent=1, sort_keys=True),
            encoding="utf-8",
        )
        if self.ingestion is None:
            return
        try:
            outcome.receipt = envelopes.submit(self.ingestion, envelope)
        except envelopes.EnvelopeError as error:
            outcome.error = str(error)
            outcome.errors.append(
                envelopes.error_object(
                    "INTERNAL_ERROR",
                    "the envelope could not be delivered",
                    technical_cause=str(error),
                )
            )


class _CancelSignal:
    """M06's cancel check: the caller's callback plus a throttled cancel-intent read (C06).

    The database is asked at most every `interval_seconds`, not on every 0.2 s poll: a cancel
    intent is a human action and the scheduler also terminalizes a job cancelled before dispatch.
    """

    def __init__(
        self,
        caller: Callable[[], bool] | None,
        lifecycle: JobLifecycle | None,
        job_id: str,
        *,
        interval_seconds: float = 2.0,
    ) -> None:
        self._caller = caller
        self._lifecycle = lifecycle
        self._job_id = job_id
        self._interval = max(interval_seconds, 0.1)
        self._checked_at: float | None = None
        self._requested = False

    def __call__(self) -> bool:
        if self._caller is not None and self._caller():
            return True
        if self._lifecycle is None:
            return False
        now = time.monotonic()
        if self._checked_at is None or now - self._checked_at >= self._interval:
            self._checked_at = now
            self._requested = self._lifecycle.cancel_requested(self._job_id)
        return self._requested


#: Reasons the broker refuses after the bounded wait: a scan must report those as incomplete
#: coverage, never as a closed port.
CAPPED_REASONS = frozenset({"RATE_LIMITED", "CONCURRENCY_LIMITED"})
#: result-envelope.v2 `LimitationDestination.ports` maxItems and `reason` pattern.
MAX_DESTINATION_PORTS = 100
REASON_CODE = re.compile(r"[A-Z][A-Z0-9_]{1,63}")


#: Does this host have an IPv6 route the sandbox could use? `auto` asks the kernel (a UDP connect
#: is a routing lookup, no packet is sent); a deployment declares it with `AEGIS_M06_IPV6`.
ENV_IPV6 = "AEGIS_M06_IPV6"
_IPV6_PROBE = ("2606:4700:4700::1111", 443)


def ipv6_available() -> bool:
    """Whether jobs may attempt IPv6 destinations on this deployment (item 169, condition 4)."""
    configured = os.environ.get(ENV_IPV6, "auto").strip().lower()
    if configured in {"1", "on", "yes", "true"}:
        return True
    if configured in {"0", "off", "no", "false"}:
        return False
    # An unknown value is treated like `auto`: the kernel is the authority, and a probe that says
    # "no route" fails closed (IPv6 is never attempted, the coverage says so).
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.connect(_IPV6_PROBE)
        return True
    except OSError:
        return False


def _ipv6_target(value: str) -> bool:
    """Whether an input target names an IPv6 address (`ip:` or `service:` form)."""
    text = value.strip().lower()
    if text.startswith("ip:"):
        host = text[len("ip:") :]
    elif text.startswith("service:"):
        body = text[len("service:") :]
        host = body.rsplit(":", 1)[0] if ":" in body else body
    else:
        host = text
    host = host.strip("[]")
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address)
    except ValueError:
        return False


def _denied_destinations(records: Sequence[Mapping[str, Any]]) -> dict[tuple[str, int], str]:
    """`(host_key, port)` -> label for every destination the broker refused, from the audit."""
    denied: dict[tuple[str, int], str] = {}
    for record in records:
        if record.get("decision") != "deny":
            continue
        host = record.get("host")
        port = record.get("port")
        if not isinstance(host, str) or not host:
            continue
        if not isinstance(port, int) or isinstance(port, bool):
            continue
        denied[(denyset.host_key(host), port)] = f"{host}:{port}"
    return denied


def _drop_broker_refusals(
    results: Mapping[str, Any], denied: Mapping[tuple[str, int], str]
) -> tuple[dict[str, Any], list[str]]:
    """Drop parsed applications (and their records) whose destination the broker refused.

    A refusal for `GET http://name:80/` is delivered as a 403, and httpx records it as an
    application with its own status/headers. The application key carries the authority the tool
    was refused (`app:http://name:80`); matching it against the audit removes the false asset and
    every observation/relationship about it. Findings that name a dropped subject are dropped too.
    The services the job targeted stay in `coverage_subjects` - they were targeted, just refused.
    """
    if not denied:
        return dict(results), []
    dropped_keys: set[str] = set()
    dropped_labels: list[str] = []
    assets = []
    for asset in results.get("assets") or []:
        key = str(asset.get("canonical_key") or "")
        if key.startswith("app:"):
            parts = urlsplit(key[len("app:") :])
            host = parts.hostname
            port = parts.port
            if host and port is not None:
                label = denied.get((denyset.host_key(host), port))
                if label is not None:
                    dropped_keys.add(key)
                    if label not in dropped_labels:
                        dropped_labels.append(label)
                    continue
        assets.append(asset)
    observations = [
        item
        for item in results.get("observations") or []
        if str(item.get("subject") or "") not in dropped_keys
    ]
    relationships = [
        item
        for item in results.get("relationships") or []
        if str(item.get("from") or "") not in dropped_keys
        and str(item.get("to") or "") not in dropped_keys
    ]
    findings = [
        item
        for item in results.get("findings") or []
        if not (
            {str(item.get(field) or "") for field in ("subject", "asset", "canonical_key")}
            & dropped_keys
        )
    ]
    filtered = dict(results)
    filtered["assets"] = assets
    filtered["observations"] = observations
    filtered["relationships"] = relationships
    filtered["findings"] = findings
    return filtered, dropped_labels


def _refusal_limitations(labels: Sequence[str]) -> list[dict[str, Any]]:
    """One coverage limitation naming the destinations whose broker refusal was not ingested."""
    if not labels:
        return []
    shown = ", ".join(labels[:20])
    more = "" if len(labels) <= 20 else f" and {len(labels) - 20} more"
    return [
        {
            "code": "EGRESS_DENIED",
            "message": (
                f"the broker refused {shown}{more} (see the job audit); the response the tool "
                "saw there was the broker's refusal, so it was discarded and is not target data"
            )[:1000],
        }
    ]


def _egress_limitations(
    records: Sequence[Mapping[str, Any]],
    connect_budget_ms: int | None = None,
    *,
    policy: Any | None = None,
    ipv6_ok: bool = True,
) -> list[dict[str, Any]]:
    """Coverage limitations from the broker audit: every unreached signed destination is named.

    Three silent false negatives exist, and all are reported here with the host and port:

    * a refusal (policy or a cap timeout) means the destination was never reached; a scanner reads
      a refused CONNECT as "closed", so it must be a coverage limitation naming it (item 169);
    * a *paced* connection (G1.6 Decision A, item 83 trial) is one the broker admitted only after
      queuing it for the RoE caps. The broker allowed it, so no deny exists, but a tool whose own
      connect timeout is shorter than that wait had already given up: the port is unprobed, not
      closed. The wait comes from the audit (`waited_ms`) and the budget from the job's deployment
      profile (`connectTimeoutMs`);
    * a signed destination the tool never attempted at all (the tool gave up on the host after a
      proxy timeout, or the deployment cannot dial it - e.g. no IPv6 route). The expected set is
      the signed target addresses x the signed ports, so `2 hosts x 12 ports` always has 24
      outcomes: a decision in the audit, or a limitation naming it.

    A targeted job with no policy (a lab job, or no target binding) reports only what the audit
    shows.
    """
    limitations: list[dict[str, Any]] = []
    limitations.extend(_denied_limitations(records))
    limitations.extend(_paced_limitations(records, connect_budget_ms))
    if policy is not None:
        limitations.extend(_unprobed_limitations(records, policy, ipv6_ok=ipv6_ok))
    return limitations


def _audit_destination(record: Mapping[str, Any]) -> tuple[str, int] | None:
    """The (dialled address, port) of a decision line; DNS/L3 lines and malformed rows are not."""
    if record.get("kind") is not None:
        return None
    host = record.get("pinned") or record.get("host")
    port = record.get("port")
    if not isinstance(host, str) or not host:
        return None
    if not isinstance(port, int) or isinstance(port, bool):
        return None
    return denyset.host_key(host), port


def _denied_limitations(records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """One EGRESS_CAPPED/EGRESS_DENIED limitation per refused host, naming its ports."""
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for record in records:
        if record.get("decision") != "deny":
            continue
        destination = _audit_destination(record)
        if destination is None:
            continue
        address, port = destination
        reason = str(record.get("reason") or "DENY")
        code = "EGRESS_CAPPED" if reason in CAPPED_REASONS else "EGRESS_DENIED"
        requested = str(record.get("host") or address)
        subject = _address_subject(address)
        entry = grouped.setdefault(
            (code, requested),
            {"ports": set(), "subject": subject, "reason": reason, "address": address},
        )
        entry["ports"].add(port)
    limitations: list[dict[str, Any]] = []
    for code, host in sorted(grouped):
        entry = grouped[(code, host)]
        ports = sorted(entry["ports"])
        shown = ", ".join(str(port) for port in ports[:20])
        more = "" if len(ports) <= 20 else f" and {len(ports) - 20} more"
        limitation: dict[str, Any] = {
            "code": code,
            "message": (
                f"the broker refused {host} on port(s) {shown}{more} ({entry['reason']}); those "
                "probes are unprobed, not closed"
            )[:1000],
            "destination": _destination(host, entry["address"], ports, entry["reason"]),
        }
        if entry["subject"]:
            limitation["subjects"] = [entry["subject"]]
        limitations.append(limitation)
    return limitations


def _unprobed_limitations(
    records: Sequence[Mapping[str, Any]], policy: Any, *, ipv6_ok: bool
) -> list[dict[str, Any]]:
    """Limitations for signed address:port pairs the tool never attempted (or could not dial)."""
    # A target-bound policy is the one with both signed target addresses and target ports; a
    # source-only job (a passive enumerator) has no expected destination pairs.
    if not getattr(policy, "target_ips", ()) or not getattr(policy, "target_ports", ()):
        return []
    expected: set[tuple[str, int]] = set()
    for network in getattr(policy, "target_ips", ()) or ():
        for port in getattr(policy, "target_ports", ()) or ():
            expected.add((str(network.network_address), int(port)))
    if not expected:
        return []
    attempted = {
        destination
        for record in records
        if record.get("decision") in {"allow", "deny"}
        for destination in (_audit_destination(record),)
        if destination is not None
    }
    missing = sorted(expected - attempted)
    if not missing:
        return []
    no_route = "IPV6_UNAVAILABLE"
    grouped: dict[tuple[str, str], set[int]] = {}
    for address, port in missing:
        parsed = ipaddress.ip_address(address)
        code = (
            no_route
            if isinstance(parsed, ipaddress.IPv6Address) and not ipv6_ok
            else "EGRESS_UNPROBED"
        )
        grouped.setdefault((code, address), set()).add(port)
    limitations: list[dict[str, Any]] = []
    for code, address in sorted(grouped):
        ports = sorted(grouped[(code, address)])
        shown = ", ".join(str(port) for port in ports[:20])
        more = "" if len(ports) <= 20 else f" and {len(ports) - 20} more"
        if code == no_route:
            message = (
                f"{address} port(s) {shown}{more}: this deployment has no IPv6 route "
                f"({ENV_IPV6}=auto|on|off), so they were not attempted; unprobed, not closed"
            )
        else:
            message = (
                f"{address} port(s) {shown}{more} were not attempted by the tool (the broker "
                "audit has no decision for them); unprobed, not closed"
            )
        limitation: dict[str, Any] = {
            "code": code,
            "message": message[:1000],
            "destination": _destination(address, address, ports),
        }
        subject = _address_subject(address)
        if subject:
            limitation["subjects"] = [subject]
        limitations.append(limitation)
    return limitations


def _paced_limitations(
    records: Sequence[Mapping[str, Any]], connect_budget_ms: int | None
) -> list[dict[str, Any]]:
    """One `EGRESS_PACED` limitation per address whose probes waited past the tool's budget."""
    if not connect_budget_ms:
        return []
    paced: dict[str, dict[str, Any]] = {}
    for record in records:
        if record.get("decision") != "allow":
            continue
        waited = record.get("waited_ms")
        if not isinstance(waited, int) or waited <= connect_budget_ms:
            continue
        port = record.get("port")
        if not isinstance(port, int):
            continue
        host = str(record.get("pinned") or record.get("host") or "")
        requested = str(record.get("host") or host)
        subject = _address_subject(host)
        label = host if requested == host else f"{requested} ({host})"
        key = subject or host
        entry = paced.setdefault(
            key,
            {
                "ports": set(),
                "subject": subject,
                "label": label,
                "requested": requested,
                "address": host,
            },
        )
        entry["ports"].add(port)
    limitations: list[dict[str, Any]] = []
    for key in sorted(paced):
        entry = paced[key]
        ports = sorted(entry["ports"])
        shown = ", ".join(str(port) for port in ports[:20])
        more = "" if len(ports) <= 20 else f" and {len(ports) - 20} more"
        limitation: dict[str, Any] = {
            "code": "EGRESS_PACED",
            "message": (
                f"{len(ports)} port probe(s) on {entry['label']} waited longer than the tool's "
                f"{connect_budget_ms} ms connect budget for an RoE slot and the tool had already "
                f"given up; they are unprobed, not closed (ports {shown}{more})"
            )[:1000],
            "destination": _destination(entry["requested"], entry["address"], ports),
        }
        if entry["subject"]:
            limitation["subjects"] = [entry["subject"]]
        limitations.append(limitation)
    return limitations


def _destination(
    host: str, address: str, ports: Sequence[int], reason: str | None = None
) -> dict[str, Any]:
    """The structured destination of a limitation (result-envelope.v2 `LimitationDestination`).

    Built from the same audit/task values as the message, so no reader has to parse the text.
    `address` is sent only when it is an IP literal (a name that never resolved has none), and
    `ports_total` says when `ports` was cut.
    """
    destination: dict[str, Any] = {
        "host": host[:253],
        "ports": list(ports[:MAX_DESTINATION_PORTS]),
        "ports_total": len(ports),
    }
    if _address_subject(address):
        destination["address"] = str(ipaddress.ip_address(address))
    if reason and REASON_CODE.fullmatch(reason):
        destination["reason"] = reason
    return destination


def _address_subject(value: str) -> str | None:
    """The `ip:` canonical key of a literal address, or None for a name (no asset invented)."""
    try:
        return f"ip:{ipaddress.ip_address(value)}"
    except ValueError:
        return None


def _task_body(plan: JobPlan) -> Mapping[str, Any]:
    """The exact dict M05 signed: the caller's copy when it has one, else the DTO's wire form."""
    return plan.task_body if plan.task_body is not None else plan.task.model_dump(mode="json")
