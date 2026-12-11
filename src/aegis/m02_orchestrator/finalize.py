"""Finishing a campaign: match, raise the findings, then decide whether the objective is claimed.

Four questions are answered here, all about the campaign as a whole and none about the model:

1. **Did the matcher run, and were its findings raised?** A campaign that found a versioned
   service must produce candidates *and* the finding rows the operator sees, without anyone
   remembering `python -m aegis.m20_vuln run`. The matcher is the last step of the discovery chain,
   so it runs once, here, on the campaign's own targets (`Matcher.run` with `campaign_id` narrows
   to the assets the campaign holds); `run_findings` then turns the current candidates into finding
   rows (item 102). Before that fix the producer lived only in demo scripts and the CLI, so a real
   campaign showed dozens of candidates and zero rows in /findings. A finding-producer failure is
   `findings_failed`, never a silent `objective_met` over missing findings.
2. **Was the surface actually covered?** `result-envelope.v2` makes a job report
   `coverage.complete = false` when it could not conclude what it was asked to check - a paced
   connection the tool gave up on (`EGRESS_PACED`), an egress refusal, a partial collection. A
   campaign that stops while one of its current results says that has not scanned its surface, so
   it may not end `objective_met`: it ends `coverage_incomplete` with the jobs and codes named.

The verdict is computed from the database, not from the model's own summary: the session's stop
reason is the proposal, `FinalCampaign.reason` is the verified outcome, and M02 records the latter
on the campaign row (`status_reason`) through `finish_campaign`.

Item 96 adds a third question, about the *decision* rather than a result: did every session see a
complete context? M03 records a `CONTEXT_TRUNCATED` blocker when its observation window or the
complete service inventory was cut. That is a coverage limitation of the campaign too, so a
campaign that saw a truncated context ends `coverage_incomplete` even if every job it proposed
succeeded - the agent could not see the whole surface to decide about it.

Item 101 adds a fourth question, the floor under all the others: was *anything* actually done?
A live model can answer `stop / objective_met` on its first step with an empty job list and a
fabricated summary, so the proposal alone is worthless. `objective_met` is kept only when the
campaign has real evidence - at least one `SUCCEEDED` scan job or at least one recorded
observation. A campaign that dispatched no successful job and produced no observation covered no
surface, so it cannot claim the objective: it ends `no_evidence`. This is distinct from
`coverage_incomplete` (something ran but left a hole) and from `matching_failed` (the matcher
itself broke): here nothing ran at all. The check is a query, not a reading of the model's words.

Item 122 adds the fifth question, about the surface the agent never targeted: did every open
service get a fingerprint result, and every http(s) service a probe result? The check is the same
`surface.services_missing_fingerprint`/`services_missing_probe` definition the prompt and the
scripted policy use, over the same `context.read_service_inventory` read, so the verdict cannot
disagree with the map the model saw. A service whose job FAILED/CANCELLED is not a surface gap -
that is the existing incomplete-coverage path - and the model's own text is never a recorded
reason (only platform job outcomes are).

Item 133 adds the unfinished-job floor: a job that is not terminal at all (`QUEUED`, `VALIDATING`,
`DISPATCHED`, `RUNNING`, `COLLECTING`) covered nothing, so it is a hole exactly like a failed one.
The workflow drains a session stop first (no further planning, the approved jobs still run), so at
finalize this usually means work that could never start - a job queued behind a failed or
cancelled predecessor - or a direct caller that reached `finalize` without the workflow.

**Verdict precedence** (only an `objective_met` proposal is ever downgraded; any other proposed
stop keeps its own name and carries the notes). When notes were raised the first that applies wins:
`coverage_incomplete` (a failed/cancelled/unfinished job, an incomplete result, a truncated
context, or an open service never fingerprinted/probed) →
`matching_failed` (the matcher raised) → `findings_failed` (the finding producer raised). When no
note was raised, `no_evidence` is the floor: an `objective_met` with no `SUCCEEDED` job and no
observation is downgraded even though the matcher and finding producer ran cleanly - they simply
ran on nothing (no candidates, no error, no finding), so the only honest verdict is that nothing
was done. Everything else keeps `objective_met`. Surface gaps sit with the other
`coverage_incomplete` holes: they are checked before `no_evidence`, so a campaign that observed
services but never fingerprinted them ends `coverage_incomplete`, not `no_evidence`.
"""

from __future__ import annotations

from typing import Any

import psycopg

from aegis.common.ports import ModelClient
from aegis.m02_orchestrator.types import FinalCampaign, IncrementalFindings
from aegis.m03_agent.context import read_service_inventory
from aegis.m03_agent.surface import services_missing_fingerprint, services_missing_probe

__all__ = [
    "CONTEXT_LIMITATION_SQL",
    "CONTEXT_TRUNCATED",
    "COVERAGE_INCOMPLETE",
    "EVIDENCE_SQL",
    "FINDINGS_FAILED",
    "INCOMPLETE_COVERAGE_SQL",
    "MATCHING_FAILED",
    "NO_EVIDENCE",
    "OBJECTIVE_MET",
    "context_limitations",
    "finalize",
    "has_evidence",
    "run_findings",
    "run_incremental",
]

OBJECTIVE_MET = "objective_met"
COVERAGE_INCOMPLETE = "coverage_incomplete"
MATCHING_FAILED = "matching_failed"
#: A finding-producer failure (item 102). The matcher runs first and its own failure is
#: `matching_failed`; this is the distinct reason for the step after it, so a campaign never ends
#: `objective_met` with candidates present but no finding rows written.
FINDINGS_FAILED = "findings_failed"
#: Item 101: the campaign dispatched no successful scan job and recorded no observation, so there
#: is no covered surface the objective could be claimed from. A model proposal of `objective_met`
#: is downgraded to this when the database holds no evidence at all.
NO_EVIDENCE = "no_evidence"
#: The one session blocker code that describes the *decision*, not a tool result: a session whose
#: observation window or service inventory was cut. Item 96: such a campaign must not claim
#: `objective_met` either, because its agent never saw the whole surface even when every job it
#: could see completed.
CONTEXT_TRUNCATED = "CONTEXT_TRUNCATED"

#: The campaign's jobs that leave a hole in its surface, by *current* state.
#:
#: Three kinds of hole, one query, because the verdict is about the campaign and not about why a
#: job is missing:
#:
#:   * a current result that reports incomplete coverage (`complete = false`) - the paced/denied
#:     scan, a partial collection;
#:   * a scan job whose current state is `FAILED` or `CANCELLED` - it produced no result at all
#:     (timeout, resource limit, policy refusal, operator cancel). Before this, the campaign could
#:     claim `objective_met` while its only port scan had failed: review round 1, item 83;
#:   * a job that is not terminal at all (`QUEUED`, `VALIDATING`, `DISPATCHED`, `RUNNING`,
#:     `COLLECTING`) - item 133: a stop used to complete the campaign while the jobs its own
#:     session had just proposed were still QUEUED, and those jobs never ran and never appeared in
#:     the verdict. The workflow now drains them first; this read is the floor under it (a job
#:     blocked behind a failed predecessor can never run, and a direct `finalize` call must still
#:     report it).
#:
#: "Current" is what makes a re-run count: a job is reopened as generation+1 in the *same* row and
#: its result columns are cleared, so a job that failed and then succeeded is `SUCCEEDED` with its
#: new envelope and drops out of every half. `scan_job_campaign_status` (0001) drives the read and
#: the envelope join is by primary key (one row per result).
INCOMPLETE_COVERAGE_SQL = """
SELECT j.job_id, j.capability, j.status, j.error->>'code' AS error_code, i.coverage
  FROM scan_job j
  LEFT JOIN ingestion_inbox i ON i.event_id = j.envelope_event_id
 WHERE j.campaign_id = %s
   AND (
        j.status <> 'SUCCEEDED'
        OR (
            j.status = 'SUCCEEDED'
            AND i.coverage IS NOT NULL
            AND i.coverage->>'complete' = 'false'
        )
   )
 ORDER BY j.finished_at DESC NULLS LAST, j.job_id
"""

#: Item 101: does the campaign hold any evidence at all? Two independent existence checks, because
#: either one is enough to say the campaign covered some surface:
#:
#:   * a scan job whose *current* state is `SUCCEEDED` - a tool ran and concluded, even if it
#:     observed nothing (a port scan that found every port closed is a real, complete result);
#:   * any `observation` row for the campaign - M27 recorded something a scan saw.
#:
#: Neither depends on the model's summary. When both are empty the campaign dispatched nothing that
#: succeeded and saw nothing, so `objective_met` is vacuous and refused (`NO_EVIDENCE`).
EVIDENCE_SQL = """
SELECT
    EXISTS (
        SELECT 1 FROM scan_job WHERE campaign_id = %(campaign_id)s AND status = 'SUCCEEDED'
    ) AS has_succeeded_job,
    EXISTS (
        SELECT 1 FROM observation WHERE campaign_id = %(campaign_id)s
    ) AS has_observation
"""

#: `error` fields are capped in the status reason; a frame dump is not a reason.
MAX_ERROR_CHARS = 300

#: Session cycles whose decision context was cut (`CONTEXT_TRUNCATED`). The ledger is append-only
#: and `blocker` is the existing kind M03 writes for such events; the payload carries the counts so
#: the reason can say what was missing. A later complete cycle cannot erase an earlier cut one.
CONTEXT_LIMITATION_SQL = """
SELECT seq, payload
  FROM campaign_ledger
 WHERE campaign_id = %s
   AND kind = 'blocker'
   AND payload->>'code' = %s
 ORDER BY seq
"""


def incomplete_jobs(connection: psycopg.Connection[Any], campaign_id: str) -> list[dict[str, Any]]:
    """The campaign's jobs that leave a hole in its surface, newest first.

    The connection is M20's (`dict_row`, autocommit, `search_path = aegis, public`): the same one
    the matcher runs on, so the two reads of one activity see one snapshot of the campaign.
    `error_code` is the `error.v2` code of a failed job (`EXECUTION_TIMEOUT`, `RESOURCE_LIMIT`,
    `POLICY_DENIED`, ...), the status text for a cancelled or unfinished one.
    """
    rows = connection.execute(INCOMPLETE_COVERAGE_SQL, (campaign_id,)).fetchall()
    return [
        {
            "job_id": str(row["job_id"]),
            "capability": str(row["capability"]),
            "status": str(row["status"]),
            "error_code": str(row["error_code"] or row["status"]),
            "coverage": row["coverage"],
        }
        for row in rows
    ]


def context_limitations(
    connection: psycopg.Connection[Any], campaign_id: str
) -> list[dict[str, Any]]:
    """The campaign's recorded `CONTEXT_TRUNCATED` decision limitations, oldest first.

    M03 writes one per session whose bundle dropped observations or services. The rows are read
    here, not inferred: a database cannot reconstruct what a session actually saw.
    """
    rows = connection.execute(CONTEXT_LIMITATION_SQL, (campaign_id, CONTEXT_TRUNCATED)).fetchall()
    return [{"seq": int(row["seq"]), "payload": dict(row["payload"] or {})} for row in rows]


def surface_gaps(connection: psycopg.Connection[Any], campaign_id: str) -> list[str]:
    """Open services with no fingerprint result, and http(s) services with no probe result.

    The definition is imported from `surface.py` (`services_missing_fingerprint` /
    `services_missing_probe`) and the inventory is the same `context.read_service_inventory` read
    M03 builds the bundle from, so finalize cannot disagree with the map the model saw. A service
    whose job failed, is still running, or is queued is NOT listed: the existing
    `INCOMPLETE_COVERAGE_SQL` path already reports that job, and a service with a pending job is
    not a "never targeted" gap.
    """
    services, _total = read_service_inventory(connection, campaign_id)
    keys = {str(service["key"]) for service in services_missing_fingerprint(services)}
    keys.update(str(service["key"]) for service in services_missing_probe(services))
    return sorted(keys)


def has_evidence(connection: psycopg.Connection[Any], campaign_id: str) -> bool:
    """True when the campaign has a `SUCCEEDED` scan job or any recorded observation.

    The one fact that makes `objective_met` non-vacuous: the campaign actually ran something that
    concluded, or saw something. Read from the database, never from the session's own summary, so a
    model that invents findings cannot manufacture evidence (item 101).
    """
    row = connection.execute(EVIDENCE_SQL, {"campaign_id": campaign_id}).fetchone()
    if row is None:  # pragma: no cover - EXISTS always returns exactly one row
        return False
    return bool(row["has_succeeded_job"]) or bool(row["has_observation"])


def _failed_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [row for row in rows if row["status"] in ("FAILED", "CANCELLED")]


def _unfinished_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Jobs that were still not terminal when the campaign finalized (item 133)."""
    return [row for row in rows if row["status"] not in ("SUCCEEDED", "FAILED", "CANCELLED")]


def _coverage_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [row for row in rows if row["status"] == "SUCCEEDED"]


def _failure_groups(rows: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """`(capability, error code)` pairs of the jobs that produced no result, sorted and unique."""
    return sorted({(row["capability"], row["error_code"]) for row in rows})


def _limitation_codes(rows: list[dict[str, Any]], truncated: list[dict[str, Any]]) -> list[str]:
    codes: set[str] = set()
    for row in rows:
        coverage = row.get("coverage")
        limitations = coverage.get("limitations") if isinstance(coverage, dict) else None
        for item in limitations or []:
            if isinstance(item, dict) and item.get("code"):
                codes.add(str(item["code"]))
    if truncated:
        codes.add(CONTEXT_TRUNCATED)
    return sorted(codes)


def run_matcher(
    connection: psycopg.Connection[Any], campaign_id: str
) -> tuple[int, int, str | None]:
    """Match this campaign's observed products; `(candidates, retractions, error)`.

    A failure is not swallowed into a success: the caller turns it into a `matching_failed` reason
    so the campaign never reports `objective_met` with no candidates and no signal.
    """
    from aegis.m20_vuln.matching import Matcher

    try:
        report = Matcher(connection).run(campaign_id=campaign_id)
    except Exception as error:  # noqa: BLE001 - the campaign must still finish, honestly
        return 0, 0, f"{type(error).__name__}: {error}"[:MAX_ERROR_CHARS]
    return len(report.matches), int(report.retracted), None


def run_findings(
    connection: psycopg.Connection[Any],
    campaign_id: str,
    *,
    assess: bool = True,
    model: ModelClient | None = None,
    provider: str | None = None,
    model_name: str | None = None,
) -> tuple[int, str | None]:
    """Raise/refresh the campaign's findings from the current candidates; `(created, error)`.

    This is the step after the matcher (item 102): the matcher writes `package_vuln_match`
    candidates, and the two finding producers turn the current candidates into the product's
    finding rows - `FindingsEngine` for CPE/version candidates and `CandidateFindingsEngine` for the
    scanner candidates M27 stored (the artifact chain, G2-D). Both run on the matcher's own
    connection with the same per-finding transaction discipline, and both are idempotent (unique
    fingerprint, keyed runs/sources, dedup events), so a retried or Continue-As-New finalize adds
    nothing.

    `assess` controls severity. At finalize it is `True`: each finding is assessed as the engine
    raises it (C07/G2-C), with the deployment's model when one is configured else UNRATED. The
    incremental pass (item 87) sets it `False`: the findings appear while the campaign is RUNNING
    with their evidence/source/seq-1 transition and `finding.changed` event, but no model is called
    mid-campaign - severity stays the single bounded pass at finalize, which spends only the
    campaign's existing M04 LLM budget (`severity.assess_pending` keys on the finding's input
    revision, so a finding left unassessed by an incremental pass is assessed exactly once there,
    and never twice).

    Like `run_matcher`, a failure is returned rather than raised, so the campaign still finishes -
    the caller turns it into `findings_failed`, never a silent `objective_met` with no finding rows.
    The CPE pass runs first; if it fails the scanner pass is skipped (one error is the reason).
    """
    from aegis.m20_vuln.candidates import CandidateFindingsEngine
    from aegis.m20_vuln.findings import FindingsEngine

    created = 0
    try:
        cpe = FindingsEngine(connection).run(
            campaign_id=campaign_id,
            assess=assess,
            model=model,
            provider=provider,
            model_name=model_name,
        )
        created += cpe.findings_created
        scanner = CandidateFindingsEngine(connection).run(
            campaign_id=campaign_id,
            assess=assess,
            model=model,
            provider=provider,
            model_name=model_name,
        )
        created += scanner.findings_created
    except Exception as error:  # noqa: BLE001 - the campaign must still finish, honestly
        return created, f"{type(error).__name__}: {error}"[:MAX_ERROR_CHARS]
    return created, None


def _error_code(error: str | None) -> str | None:
    """The exception class name of a `run_matcher`/`run_findings` error (`Type: message`)."""
    return None if error is None else error.split(":", 1)[0].strip()[:80] or "Error"


def record_cve_matching(
    connection: psycopg.Connection[Any],
    campaign_id: str,
    *,
    candidates: int,
    retractions: int,
    findings_created: int,
    matching_error: str | None,
    findings_error: str | None,
) -> None:
    """Record what the finalize matcher and finding engines did (item 343).

    This step is not a capability job, so `Campaign.progress` cannot see it in `scan_job`. The row
    is skipped when the campaign already holds a record with neither engine failed: both engines
    are idempotent, so a retried or Continue-As-New finalize reports zero new candidates and must
    not replace the counts of the pass that did the work. Only the exception class name is stored;
    the message stays in the campaign's status reason.
    """
    connection.execute(
        "INSERT INTO campaign_cve_matching ("
        "  campaign_id, matching_error_code, findings_error_code,"
        "  candidates, retractions, findings_created)"
        " SELECT %s::uuid, %s, %s, %s, %s, %s"
        "  WHERE NOT EXISTS ("
        "    SELECT 1 FROM campaign_cve_matching"
        "     WHERE campaign_id = %s::uuid"
        "       AND matching_error_code IS NULL AND findings_error_code IS NULL)",
        (
            campaign_id,
            _error_code(matching_error),
            _error_code(findings_error),
            candidates,
            retractions,
            findings_created,
            campaign_id,
        ),
    )


def run_incremental(connection: psycopg.Connection[Any], campaign_id: str) -> IncrementalFindings:
    """Match and raise the campaign's findings mid-campaign, without assessing or finalising.

    Item 87: run after M27 has ingested a SUCCEEDED job so the findings exist while the campaign is
    still RUNNING and an operator can request a dynamic verification. It is `finalize` without the
    verdict: the matcher turns the new observations into candidates and both producers raise the
    finding rows (`assess=False`, so no model call mid-campaign). Both steps are idempotent, so a
    duplicate SUCCEEDED signal or a retried activity creates nothing new, and `finalize` remains the
    catch-up pass if the signal is ever lost.

    A matcher failure skips the producer (there are no fresh candidates to turn into findings); a
    producer failure keeps the matcher's candidates. Either failure is carried in `error`, never
    raised, so the campaign's scheduling loop keeps running (the caller records the note).
    """
    matches, _retractions, error = run_matcher(connection, campaign_id)
    if error is not None:
        return IncrementalFindings(matches=matches, findings=0, error=error)
    created, findings_error = run_findings(connection, campaign_id, assess=False)
    return IncrementalFindings(matches=matches, findings=created, error=findings_error)


def _notes(
    incomplete: list[dict[str, Any]],
    codes: list[str],
    error: str | None,
    truncated: list[dict[str, Any]] | None = None,
    findings_error: str | None = None,
    gaps: list[str] | None = None,
) -> list[str]:
    """The human half of the reason: what left a hole, and whether matching/findings failed."""
    notes: list[str] = []
    if truncated:
        payloads = [row["payload"] for row in truncated if isinstance(row.get("payload"), dict)]
        # One limitation per cut cycle: report the largest cut, not a sum of the same rows.
        omitted = max(
            (int(payload.get("observations_omitted") or 0) for payload in payloads), default=0
        )
        services = max(
            (int(payload.get("services_omitted") or 0) for payload in payloads), default=0
        )
        detail: list[str] = []
        if omitted:
            detail.append(f"up to {omitted} observation(s)")
        if services:
            detail.append(f"up to {services} service(s)")
        what = " and ".join(detail) or "observations"
        notes.append(
            f"{len(truncated)} session cycle(s) saw a truncated decision context ({what} "
            "omitted each); targets came from the complete inventory, but the decision never "
            "saw the whole surface"
        )
    covered = _coverage_rows(incomplete)
    if covered:
        named = ", ".join(sorted({row["capability"] for row in covered})[:5])
        codes_text = ", ".join(codes) if codes else "no limitation code"
        notes.append(
            f"{len(covered)} job(s) report incomplete scan coverage ({named}; {codes_text})"
        )
    failed = _failed_rows(incomplete)
    if failed:
        groups = _failure_groups(failed)
        shown = ", ".join(f"{capability} {code}" for capability, code in groups[:5])
        more = "" if len(groups) <= 5 else f" and {len(groups) - 5} more"
        notes.append(f"{len(failed)} job(s) did not complete ({shown}{more})")
    unfinished = _unfinished_rows(incomplete)
    if unfinished:
        shown = ", ".join(
            sorted({f"{row['capability']} {row['status']}" for row in unfinished})[:5]
        )
        notes.append(
            f"{len(unfinished)} job(s) were still not finished when the campaign stopped ({shown})"
        )
    if gaps:
        shown = ", ".join(gaps[:5])
        more = "" if len(gaps) <= 5 else f" and {len(gaps) - 5} more"
        notes.append(
            f"{len(gaps)} open service(s) never got a fingerprint or probe result ({shown}{more})"
        )
    if error:
        notes.append(f"candidate matching failed ({error})")
    if findings_error:
        notes.append(f"finding production failed ({findings_error})")
    return notes


def finalize(
    connection: psycopg.Connection[Any],
    campaign_id: str,
    proposed: str,
    *,
    assess: bool = True,
    model: ModelClient | None = None,
    provider: str | None = None,
    model_name: str | None = None,
) -> FinalCampaign:
    """Run the matcher, raise the findings, and turn the campaign's verified state into its reason.

    `objective_met` is only kept when every current result reported complete coverage, every scan
    job of the campaign is terminal and SUCCEEDED, the matcher ran, and the finding producer ran.
    Any other proposed reason (budget/step/cycle stop) keeps its own name and carries the notes,
    because it already says why the campaign stopped - including the jobs that were still unfinished
    or failed (item 133). The `model` triple is the deployment's severity model; it is `None` for a
    scripted deployment, where every assessment is UNRATED with a reason.

    `assess=False` is item 151: the verdict and finding production are bounded and stay in this
    activity, while severity is drained afterwards in bounded `assess_severity_batch` activities.
    The default keeps direct callers (the M20 CLI and the tests) assessing in one pass.
    """
    incomplete = incomplete_jobs(connection, campaign_id)
    truncated = context_limitations(connection, campaign_id)
    gaps = surface_gaps(connection, campaign_id)
    codes = _limitation_codes(incomplete, truncated)
    matches, retractions, error = run_matcher(connection, campaign_id)
    findings, findings_error = run_findings(
        connection,
        campaign_id,
        assess=assess,
        model=model,
        provider=provider,
        model_name=model_name,
    )
    record_cve_matching(
        connection,
        campaign_id,
        candidates=matches,
        retractions=retractions,
        findings_created=findings,
        matching_error=error,
        findings_error=findings_error,
    )
    notes = _notes(incomplete, codes, error, truncated, findings_error, gaps)
    reason = proposed
    if notes:
        if proposed == OBJECTIVE_MET:
            if incomplete or truncated or gaps:
                code = COVERAGE_INCOMPLETE
            elif error:
                code = MATCHING_FAILED
            else:
                code = FINDINGS_FAILED
            reason = f"{code}: " + "; ".join(notes)
            reason += "; the objective is not claimed"
        else:
            reason = f"{proposed} (" + "; ".join(notes) + ")"
    elif proposed == OBJECTIVE_MET and not has_evidence(connection, campaign_id):
        # Nothing failed and nothing was incomplete only because nothing ran: no successful job
        # and no observation. The objective cannot be met by an empty campaign (item 101).
        reason = (
            f"{NO_EVIDENCE}: the campaign dispatched no successful scan job and recorded no "
            "observation, so no surface was covered; the objective is not claimed"
        )
    return FinalCampaign(
        reason=reason[:2000],
        context_truncated=bool(truncated),
        incomplete_jobs=tuple(row["job_id"] for row in incomplete),
        limitation_codes=tuple(codes),
        surface_gaps=tuple(gaps),
        failure_codes=tuple(sorted({row["error_code"] for row in _failed_rows(incomplete)})),
        matches=matches,
        retractions=retractions,
        matching_error=error,
        findings=findings,
        findings_error=findings_error,
    )
