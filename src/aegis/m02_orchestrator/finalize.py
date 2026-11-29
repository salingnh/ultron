"""Finishing a campaign: run the CVE matcher, then decide whether the objective may be claimed.

Two questions are answered here, both about the campaign as a whole and neither about the model:

1. **Did the matcher run?** A campaign that found a versioned service must produce candidates
   without an operator remembering `python -m aegis.m20_vuln run`. The matcher is the last step of
   the discovery chain, so it runs once, here, on the campaign's own targets (`Matcher.run` with
   `campaign_id` narrows to the assets the campaign holds).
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
"""

from __future__ import annotations

from typing import Any

import psycopg

from aegis.m02_orchestrator.types import FinalCampaign

__all__ = [
    "CONTEXT_LIMITATION_SQL",
    "CONTEXT_TRUNCATED",
    "COVERAGE_INCOMPLETE",
    "EVIDENCE_SQL",
    "INCOMPLETE_COVERAGE_SQL",
    "MATCHING_FAILED",
    "NO_EVIDENCE",
    "OBJECTIVE_MET",
    "context_limitations",
    "finalize",
    "has_evidence",
]

OBJECTIVE_MET = "objective_met"
COVERAGE_INCOMPLETE = "coverage_incomplete"
MATCHING_FAILED = "matching_failed"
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
#: Two kinds of hole, one query, because the verdict is about the campaign and not about why a job
#: is missing:
#:
#:   * a current result that reports incomplete coverage (`complete = false`) - the paced/denied
#:     scan, a partial collection;
#:   * a scan job whose current state is `FAILED` or `CANCELLED` - it produced no result at all
#:     (timeout, resource limit, policy refusal, operator cancel). Before this, the campaign could
#:     claim `objective_met` while its only port scan had failed: review round 1, item 83.
#:
#: "Current" is what makes a re-run count: a job is reopened as generation+1 in the *same* row and
#: its result columns are cleared, so a job that failed and then succeeded is `SUCCEEDED` with its
#: new envelope and drops out of both halves. `scan_job_campaign_status` (0001) drives the read and
#: the envelope join is by primary key (one row per result).
INCOMPLETE_COVERAGE_SQL = """
SELECT j.job_id, j.capability, j.status, j.error->>'code' AS error_code, i.coverage
  FROM scan_job j
  LEFT JOIN ingestion_inbox i ON i.event_id = j.envelope_event_id
 WHERE j.campaign_id = %s
   AND (
        j.status IN ('FAILED', 'CANCELLED')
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
    `POLICY_DENIED`, ...), the status text for a cancelled one.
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


def _notes(
    incomplete: list[dict[str, Any]],
    codes: list[str],
    error: str | None,
    truncated: list[dict[str, Any]] | None = None,
) -> list[str]:
    """The human half of the reason: what left a hole, and whether matching failed."""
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
    if error:
        notes.append(f"candidate matching failed ({error})")
    return notes


def finalize(connection: psycopg.Connection[Any], campaign_id: str, proposed: str) -> FinalCampaign:
    """Run the matcher and turn the verified state of the campaign into its final reason.

    `objective_met` is only kept when every current result reported complete coverage, no scan job
    of the campaign is failed or cancelled, and the matcher ran. Any other proposed reason
    (budget/step/cycle stop) keeps its own name and carries the notes, because it already says why
    the campaign stopped.
    """
    incomplete = incomplete_jobs(connection, campaign_id)
    truncated = context_limitations(connection, campaign_id)
    codes = _limitation_codes(incomplete, truncated)
    matches, retractions, error = run_matcher(connection, campaign_id)
    notes = _notes(incomplete, codes, error, truncated)
    reason = proposed
    if notes:
        if proposed == OBJECTIVE_MET:
            code = COVERAGE_INCOMPLETE if (incomplete or truncated) else MATCHING_FAILED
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
        failure_codes=tuple(sorted({row["error_code"] for row in _failed_rows(incomplete)})),
        matches=matches,
        retractions=retractions,
        matching_error=error,
    )
