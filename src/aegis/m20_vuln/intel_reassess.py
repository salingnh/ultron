"""M20 intel-driven matching and re-assessment (G2 slice C V4/V5, item 118 for matching).

A feed revision can change what an asset matches or what a finding means, without changing anything
the scanner saw:

* a **new or re-ranged CVE** for a product an asset already reported becomes a new candidate and a
  new CANDIDATE finding (item 118) - no scan job, no new campaign;
* a **withdrawn CVE** or one that stopped naming the observed product retracts the candidate;
* KEV, EPSS, CVSS or distro fix data change the **meaning** of an existing finding, which is the
  assessment half (G2-C).

This consumer therefore has two stages, in this order, and one checkpoint:

1. **match** - for an `intel.revision.v2` event of a feed that can move the catalogue (NVD's
   affected ranges, the distro fix data) and a `change_kinds` that can change a decision
   (`new_vuln`, `affected_range_changed`, `withdrawn`), run `aegis.m20_vuln.matching.Matcher` over
   the event's CVEs only, narrowed to the assets that observed one of the products those revisions
   name, then raise/refresh those findings (`FindingsEngine`, creation `cause = intel_revision`,
   no assessment). This is the C07 "intel change is matched selectively against stored assets"
   path: a newly published CVE for a product already seen becomes a finding without waiting for a
   scan;
2. **assess** - the existing queue: for every `intel.revision.v2` event take the payload's
   `impacted_ids` and ask the severity queue for the open findings whose CVEs intersect them.
   `input_revision` is content-addressed (finding row, evidence runs, intel revisions, match
   decision), so exactly those findings get a new revision; findings of other CVEs keep the stored
   record and cost nothing. A finding raised by stage 1 is assessed here, paid by its first
   campaign (owner decision 2026-11-30).

Plumbing (unchanged): it is its own outbox consumer (`m20-severity#g1`, kept so a deployment does
not replay its whole event history) and dispatcher (`m20-severity`), takes the dispatcher lease
first (a second live instance gets `leased = False`), refreshes the publication watermark in its
own short transaction and reads `aegis.outbox_batch` - published events only, never past the
watermark, gaps legal. It checkpoints with `aegis.consumer_advance(consumer, seq, dispatcher,
fence)` only after the batch applied. A crash before the checkpoint replays the batch; the unique
`(finding_id, input_revision)` of 0012 returns the stored rows and 0004's unique
`(asset, vuln, revision, method)` plus the finding fingerprint return the stored candidate and
finding, so a replay adds no row and calls no model. That is the at-least-once contract, made
harmless by the dedup. Stage 1 makes a pass longer than the lease TTL, so the lease is renewed
per event and the checkpoint uses the newest fence.

**No scan job is created.** The consumer reads the outbox, `vulnerability_*`, `observation` and
`finding`/`vulnerability_current` rows and writes only `package_vuln_match` + its
`vulnerability.matched.v2` event (stage 1) and `severity_assessment`, `agent_session` (the
provenance of a model call) and `finding.severity/current_assessment` (stage 2); a test asserts
`scan_job` is untouched.

A withdrawal never closes a finding: `contracts/finding/transitions.v2.yaml` allows FIXED only with
remediation evidence, so stage 1 retracts the candidate (`matched = false`, `retraction_reason`)
and the finding keeps its status - the same behaviour the delta matcher run documents.

The model is the deployment's: `None` means a scripted deployment (every assessment is UNRATED with
the reason), a configured client makes one call per finding whose revision changed. Nothing here
talks to Telegram - delivery is V5's `M24`, not this slice.
"""

from __future__ import annotations

import os
import socket
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import psycopg

from aegis.common.ports import ModelClient
from aegis.m18_intel import feeds as intel_feeds
from aegis.m20_vuln import matching, severity
from aegis.m20_vuln.findings import FindingsEngine

__all__ = [
    "CONSUMER",
    "DISPATCHER",
    "MATCHING_FEEDS",
    "MATCHING_KINDS",
    "ReassessReport",
    "IntelReassessor",
    "run_once",
]

CONSUMER = "m20-severity#g1"
DISPATCHER = "m20-severity"
EVENT_TYPE = "intel.revision.v2"
#: Feeds whose revisions can move the candidate catalogue: NVD decides a CPE match, the distro fix
#: data suppresses (or stops suppressing) it. KEV/EPSS/CVSS never change *whether* a CVE matches.
MATCHING_FEEDS = frozenset({intel_feeds.NVD, intel_feeds.DISTRO})
#: Change kinds that can change a decision; `cvss_changed`/`epss_changed`/`kev_*` only re-assess.
MATCHING_KINDS = frozenset({"new_vuln", "affected_range_changed", "withdrawn"})
#: Creation cause of a finding stage 1 raises (contract enum `finding.changed.v2`).
INTEL_CAUSE = "intel_revision"
DEFAULT_BATCH = 200
LEASE_TTL_SECONDS = 60


@dataclass(frozen=True, slots=True)
class ReassessReport:
    """One consumer pass: what it matched, what it assessed and where it checkpointed."""

    leased: bool = False
    fence: int | None = None
    watermark: int = 0
    events: int = 0
    intel_events: int = 0
    match_passes: int = 0
    matched: int = 0
    retracted: int = 0
    findings_created: int = 0
    impacted_cves: int = 0
    candidates: int = 0
    assessed: int = 0
    created: int = 0
    unrated: int = 0
    model_calls: int = 0
    checkpoint: int | None = None
    error: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {field: getattr(self, field) for field in self.__slots__}


class IntelReassessor:
    """One outbox consumer: it matches the CVEs a feed revision names, then assesses findings."""

    def __init__(
        self,
        connection: psycopg.Connection[Any],
        *,
        consumer: str = CONSUMER,
        dispatcher: str = DISPATCHER,
        holder: str | None = None,
        batch: int = DEFAULT_BATCH,
        lease_ttl_seconds: int = LEASE_TTL_SECONDS,
        model: ModelClient | None = None,
        provider: str | None = None,
        model_name: str | None = None,
        prompt_version: str = severity.PROMPT_VERSION,
    ) -> None:
        self._conn = connection
        self._consumer = consumer
        self._dispatcher = dispatcher
        self._holder = holder or f"{socket.gethostname()}:{os.getpid()}"
        self._batch = batch
        self._lease_ttl = lease_ttl_seconds
        self._model = model
        self._provider = provider
        self._model_name = model_name
        self._prompt_version = prompt_version
        #: The live fence of this pass; stage 1 renews the lease, so the checkpoint and the
        #: release must use the newest one, not the one the pass started with.
        self._fence: int | None = None

    def run_once(self) -> ReassessReport:
        """Lease, read one published batch, apply it, checkpoint. Never raises for a busy lease."""
        fence = self._take_lease()
        if fence is None:
            return ReassessReport(leased=False)
        self._fence = fence
        try:
            return self._consume(fence)
        finally:
            # A one-shot CLI must not leave a live lease that blocks the next pass for a minute;
            # the fence makes this a no-op if another holder superseded us meanwhile.
            self._release_lease(fence if self._fence is None else self._fence)
            self._fence = None

    def _consume(self, fence: int) -> ReassessReport:
        with self._conn.transaction():
            watermark = self._refresh_watermark(fence)
        events = self._read_batch()
        checkpoint: int | None = None
        intel_events = 0
        unseen: set[str] = set()
        match_passes = matched = retracted = findings_created = 0
        candidates = assessed = created = unrated = model_calls = 0
        for event in events:
            if str(event["type"]) == EVENT_TYPE:
                intel_events += 1
                payload = event["payload"]
                # Stage 1 (item 118): intel can create or retract a candidate, so match before
                # assessing - a new CVE has to become a finding before the queue can rate it.
                if _needs_matching(payload):
                    passes, new_matches, taken_back, raised = self._match(payload)
                    match_passes += passes
                    matched += new_matches
                    retracted += taken_back
                    findings_created += raised
                # Stage 2: one event names exactly the revisions it wrote, so assess its CVEs, not
                # every CVE of the batch; a big sync does not re-open unrelated findings.
                impacted = _impacted_ids(payload)
                unseen.update(impacted)
                outcome = severity.assess_pending(
                    self._conn,
                    only_vulnerabilities=impacted,
                    trigger="intel_revision",
                    model=self._model,
                    provider=self._provider,
                    model_name=self._model_name,
                    prompt_version=self._prompt_version,
                )
                candidates += outcome.candidates
                assessed += outcome.assessed
                created += outcome.created
                unrated += outcome.unrated
                model_calls += outcome.model_calls
            checkpoint = int(event["seq"])
            fence = self._renew_lease(fence)
        if checkpoint is not None:
            with self._conn.transaction():
                self._conn.execute(
                    "SELECT aegis.consumer_advance(%s, %s, %s, %s)",
                    (self._consumer, checkpoint, self._dispatcher, fence),
                )
        return ReassessReport(
            leased=True,
            fence=fence,
            watermark=watermark,
            events=len(events),
            intel_events=intel_events,
            match_passes=match_passes,
            matched=matched,
            retracted=retracted,
            findings_created=findings_created,
            impacted_cves=len(unseen),
            candidates=candidates,
            assessed=assessed,
            created=created,
            unrated=unrated,
            model_calls=model_calls,
            checkpoint=checkpoint,
        )

    def _match(self, payload: object) -> tuple[int, int, int, int]:
        """Match this revision's CVEs against the stored assets, then raise their findings.

        `(passes, new candidates, retracted candidates, findings created)`; a failure raises, so
        the batch keeps its old checkpoint and the next pass retries instead of skipping a feed
        revision silently (the same policy the assessment stage already had).
        """
        impacted = _impacted_ids(payload)
        if not impacted:
            return 0, 0, 0, 0
        feed, version = _origin(payload)
        # Selective scope: the catalogue is narrowed to these CVEs in SQL, and `product_keys`
        # narrows the targets to the assets that named a product of their revisions (`None` when
        # the database has no GIN helper: every target is visited, slower but never wrong).
        products = matching.revision_products(self._conn, impacted)
        report = matching.Matcher(self._conn).run(
            only_vulnerabilities=set(impacted), product_keys=products
        )
        findings = FindingsEngine(self._conn).run(
            only_vulnerabilities=sorted(impacted),
            assess=False,
            cause=INTEL_CAUSE,
            origin=f"{feed}@{version}",
        )
        return 1, report.new_matches, report.retracted, findings.findings_created

    # --- outbox plumbing (C04/D25, the same calls M02's dispatcher makes) ---------------------

    def _take_lease(self) -> int | None:
        with self._conn.transaction():
            row = self._conn.execute(
                "SELECT aegis.outbox_dispatch_lease(%s, %s, %s) AS fence",
                (self._dispatcher, self._holder, self._lease_ttl),
            ).fetchone()
        assert row is not None
        return None if row["fence"] is None else int(row["fence"])

    def _release_lease(self, fence: int) -> None:
        with self._conn.transaction():
            self._conn.execute(
                "UPDATE aegis.outbox_dispatcher SET holder = NULL, leased_until = NULL,"
                " updated_at = now() WHERE name = %s AND holder = %s AND fence = %s",
                (self._dispatcher, self._holder, fence),
            )

    def _renew_lease(self, fence: int) -> int:
        """Extend this holder's live lease; returns the new fence the checkpoint must use.

        Stage 1 can run longer than the lease TTL on a large store. Without a renewal the fence
        check in `consumer_advance` would fail after the writes committed, and the batch would
        replay even though nothing was lost (idempotent, but loud for no reason). Renewing per
        event keeps the lease owned by this pass and the fence it returns valid.
        """
        with self._conn.transaction():
            row = self._conn.execute(
                "SELECT aegis.outbox_dispatch_lease(%s, %s, %s) AS fence",
                (self._dispatcher, self._holder, self._lease_ttl),
            ).fetchone()
        assert row is not None
        if row["fence"] is None:  # pragma: no cover - the same holder always renews
            raise RuntimeError("the dispatcher lease was lost during a pass")
        renewed = int(row["fence"])
        self._fence = renewed
        return renewed

    def _refresh_watermark(self, fence: int) -> int:
        row = self._conn.execute(
            "SELECT aegis.outbox_watermark_refresh(%s, %s) AS watermark",
            (self._dispatcher, fence),
        ).fetchone()
        if row is None:  # pragma: no cover - the function always returns a row
            raise RuntimeError("aegis.outbox_watermark_refresh returned no row")
        return int(row["watermark"])

    def _read_batch(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT seq, event_id, type, payload FROM aegis.outbox_batch(%s, %s)",
            (self._consumer, self._batch),
        ).fetchall()
        return [dict(row) for row in rows]


def _impacted_ids(payload: object) -> set[str]:
    """The `impacted_ids` of an `intel.revision.v2` payload (empty when malformed)."""
    if not isinstance(payload, Mapping):
        return set()
    ids = payload.get("impacted_ids")
    if not isinstance(ids, Sequence) or isinstance(ids, (str, bytes)):
        return set()
    return {str(value) for value in ids if isinstance(value, str)}


def _needs_matching(payload: object) -> bool:
    """True when this revision can add or take back a candidate (item 118).

    Only NVD and the distro fix data move the decision. KEV/EPSS/CVSS events name CVEs whose
    *meaning* changed, which is the assessment stage; matching them would re-decide the same
    candidates for nothing. `change_kinds` is absent only on events written before M18 classified
    them, and an unknown delta is matched rather than risk skipping a new CVE.
    """
    if not isinstance(payload, Mapping):
        return False
    if payload.get("feed") not in MATCHING_FEEDS:
        return False
    kinds = payload.get("change_kinds")
    if not isinstance(kinds, Sequence) or isinstance(kinds, (str, bytes)):
        return True
    return bool({str(kind) for kind in kinds} & MATCHING_KINDS)


def _origin(payload: object) -> tuple[str, str]:
    """`(feed, version)` of the event, for the transition reason ("unknown" when malformed)."""
    if not isinstance(payload, Mapping):
        return "unknown", "unknown"
    feed = payload.get("feed")
    version = payload.get("version")
    return (
        feed if isinstance(feed, str) and feed else "unknown",
        version if isinstance(version, str) and version else "unknown",
    )


def run_once(
    connection: psycopg.Connection[Any],
    *,
    model: ModelClient | None = None,
    provider: str | None = None,
    model_name: str | None = None,
    consumer: str = CONSUMER,
    batch: int = DEFAULT_BATCH,
) -> ReassessReport:
    """The CLI entry point: one pass, default consumer generation."""
    return IntelReassessor(
        connection,
        consumer=consumer,
        batch=batch,
        model=model,
        provider=provider,
        model_name=model_name,
    ).run_once()
