"""CampaignWorkflow — the durable M02 orchestration loop (interfaces/README.md §7).

Shape locked by the G0.1 decision (02-nen-tang §Phiên agent):

* the agent session runs **inside** the `run_agent_session` activity (M03, G1.2c), not as a child
  workflow: Temporal history keeps ids and cursor, not graph state;
* the activity is scheduled with a finite `heartbeat_timeout` and
  `WAIT_CANCELLATION_COMPLETED`, and a `cancel` signal cancels the in-flight task, so the session's
  checkpoint cleanup and stop reason actually run;
* the campaign loop waits on signals or a timer, never busy-polls;
* Continue-As-New carries the cursor, cycle counter and revision across runs.

The loop never starts a container itself: every tick asks the `dispatch_ready` activity, which
commits the dispatch decision (QUEUED -> VALIDATING) and the wait reasons. Job completion comes
back as the `job_completed` signal, sent by the outbox dispatcher when it sees `job.completed.v2`.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Any

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError, ApplicationError, is_cancelled_exception

with workflow.unsafe.imports_passed_through():
    from aegis.m02_orchestrator.activities import (
        SEVERITY_BATCH_SIZE,
        assess_severity_batch,
        cancel_jobs,
        dispatch_ready,
        finalize_campaign,
        finish_campaign,
        load_campaign,
        produce_findings,
    )
    from aegis.m02_orchestrator.types import (
        AGENT_QUEUE,
        REFUSAL_BUDGET_EXHAUSTED,
        REFUSAL_NOT_RUNNING,
        SESSION_REFUSED_ERROR,
        CampaignOutcome,
        CampaignRunInput,
        CampaignSnapshot,
        CampaignStatusView,
        CancelOutcome,
        DispatchPlan,
        FinalCampaign,
        SessionOutcome,
        SessionRequest,
    )

__all__ = ["CampaignWorkflow", "SessionRefusal", "session_refusal"]

ACTIVITY_TIMEOUT = timedelta(seconds=30)
SESSION_TIMEOUT = timedelta(minutes=30)
#: The matcher reads the campaign's CVEs and writes candidates: minutes, not seconds, on a large
#: catalogue; it is idempotent, so a retry after a worker crash is safe.
FINALIZE_TIMEOUT = timedelta(minutes=10)
HEARTBEAT_TIMEOUT = timedelta(seconds=3)
RETRY = RetryPolicy(maximum_attempts=5)
TERMINAL_STATUSES = frozenset({"COMPLETED", "FAILED", "CANCELLED"})
SESSION_ACTIVITY = "run_agent_session"
#: Item 87: the patch marker that gates the mid-campaign finding pass. Histories recorded before
#: this change carry no marker, so `workflow.patched` returns False on their replay and the new
#: `produce_findings` command is skipped - the committed replay fixture stays deterministic without
#: being regenerated. New runs record the marker and run the pass.
INCREMENTAL_FINDINGS_PATCH = "item87-incremental-findings"
#: Item 133: the patch marker that gates draining a session stop. Before this change a session's
#: stop reason completed the campaign immediately, abandoning the jobs that same session proposed;
#: a pre-change history replays through the old immediate-complete path (no marker, no new
#: commands), a new run records the marker and drains.
DRAIN_AFTER_STOP_PATCH = "item133-drain-after-stop"
#: Item 151: the patch marker that gates severity assessment outside the verdict activity. Before
#: this change `finalize_campaign` assessed every pending finding sequentially inside one 10-minute
#: activity, so a large queue timed out and its retry overlapped the first attempt (the worker
#: thread of `asyncio.to_thread` keeps running after Temporal cancels the activity). A pre-change
#: history carries no marker: replay takes the old single-activity path and the committed fixtures
#: stay byte-identical. A new run records the marker, finalizes the verdict with `assess=False` and
#: drains the queue through bounded `assess_severity_batch` activities.
SEVERITY_BATCHES_PATCH = "item151-severity-batches"
#: Item 151: one bounded assessment activity. `SEVERITY_BATCH_SIZE` findings at the measured p95
#: (62 s) is ~3 minutes; the start-to-close is generous enough for the worst case, and the heartbeat
#: detects a dead worker between calls (the per-call provider timeout is 120 s, so it must exceed
#: that or a slow answer would look like a dead worker).
SEVERITY_BATCH_TIMEOUT = timedelta(minutes=8)
SEVERITY_BATCH_HEARTBEAT = timedelta(minutes=3)


@dataclass(frozen=True, slots=True)
class SessionRefusal:
    """The business reason a `run_agent_session` activity was refused (M03 -> M02 seam)."""

    code: str
    message: str


def session_refusal(error: BaseException) -> SessionRefusal | None:
    """The refusal an activity failure carries, or None for any other failure.

    M03 raises it as a **non-retryable** `ApplicationError` of type `SessionRefused` whose
    `details[0].code` names the reason. Temporal surfaces it to the workflow as an
    `ActivityError` whose cause is that `ApplicationError`; a refusal is a campaign decision, so
    the workflow must see it instead of Temporal retrying the activity (the 926-retry storm of
    D4, item 61 trial). Any other failure keeps the existing behaviour.
    """
    if not isinstance(error, ActivityError):
        return None
    cause = error.cause
    if not isinstance(cause, ApplicationError) or cause.type != SESSION_REFUSED_ERROR:
        return None
    details = cause.details
    code = details[0].get("code") if details and isinstance(details[0], dict) else None
    if not isinstance(code, str) or not code:
        return None
    return SessionRefusal(code=code, message=cause.message)


@workflow.defn(name="CampaignWorkflow")
class CampaignWorkflow:
    """One campaign, one workflow (`campaign-<campaign_id>`), signals per the interface."""

    def __init__(self) -> None:
        self._paused = False
        self._cancel_requested = False
        self._cancel_reason: str | None = None
        self._state = "RUNNING"
        self._cycle = 0
        #: Cycle the current run started from (a Continue-As-New run must not continue again
        #: before it has done any work, or `cycle % N == 0` would loop forever).
        self._start_cycle = 0
        self._cursor = 0
        self._idle_cycles = 0
        self._last_revision = 0
        self._objective = ""
        self._queued = 0
        self._in_flight = 0
        self._pending: set[str] = set()
        #: Bumped by every signal that should wake the loop (job_completed, knowledge_delta).
        self._wake = 0
        self._session_task: asyncio.Task[Any] | None = None
        self._stop_reason: str | None = None
        #: Item 133: a session stopped planning while its queued jobs still drain. Set once; the
        #: loop dispatches until no non-terminal job is left, then finalizes with this reason.
        self._proposed_stop: str | None = None
        #: Item 87: a SUCCEEDED job completed and its finding pass has not run yet. Set by the
        #: `job_completed` signal, cleared once `produce_findings` runs; carried across
        #: Continue-As-New so a pending pass survives a run rollover.
        self._findings_dirty = False

    # --- signals -------------------------------------------------------------------------
    @workflow.signal
    def pause(self, reason: str | None = None) -> None:
        self._paused = True
        self._state = "PAUSED"
        del reason  # the history row keeps the operator's reason (M01); the workflow only stops

    @workflow.signal
    def resume(self) -> None:
        self._paused = False
        self._state = "RUNNING"
        self._wake += 1

    @workflow.signal
    def cancel(self, reason: str | None = None) -> None:
        self._cancel_requested = True
        self._cancel_reason = reason
        self._state = "CANCELING"
        if self._session_task is not None:
            # Cancel propagation: the activity cleans up its checkpoint and records the stop
            # reason before returning; the workflow waits for that (WAIT_CANCELLATION_COMPLETED).
            self._session_task.cancel()

    @workflow.signal
    def job_completed(self, job_id: str, status: str) -> None:
        # The dispatcher delivers job.completed.v2 as a signal; a duplicate is harmless.
        self._pending.discard(job_id)
        # Item 87: a SUCCEEDED job may have produced new observations M27 has already ingested
        # (ingestion runs before M06 publishes job.completed.v2), so its findings can be raised
        # while the campaign is still RUNNING. The flag coalesces many completions into one pass
        # per tick; a failed/cancelled job leaves nothing new to match and does not set it.
        if status == "SUCCEEDED":
            self._findings_dirty = True
        self._wake += 1

    @workflow.signal
    def knowledge_delta(self, revision: int) -> None:
        if revision > self._last_revision:
            self._last_revision = revision
        self._wake += 1

    # --- query ---------------------------------------------------------------------------
    @workflow.query
    def status(self) -> CampaignStatusView:
        return CampaignStatusView(
            state=self._state,
            cycle=self._cycle,
            cursor=self._cursor,
            pending_jobs=tuple(sorted(self._pending)),
            queued_jobs=self._queued,
            in_flight_jobs=self._in_flight,
            last_revision=self._last_revision,
            idle_cycles=self._idle_cycles,
            paused=self._paused,
            cancel_requested=self._cancel_requested,
            stop_reason=self._stop_reason,
        )

    # --- run -----------------------------------------------------------------------------
    @workflow.run
    async def run(self, inp: CampaignRunInput) -> CampaignOutcome:
        self._cycle = inp.cycle
        self._start_cycle = inp.cycle
        self._cursor = inp.cursor
        self._idle_cycles = inp.idle_cycles
        self._last_revision = inp.last_revision
        self._findings_dirty = inp.findings_dirty
        self._proposed_stop = inp.proposed_stop

        snapshot: CampaignSnapshot = await workflow.execute_activity(
            load_campaign,
            inp.campaign_id,
            start_to_close_timeout=ACTIVITY_TIMEOUT,
            retry_policy=RETRY,
        )
        self._objective = snapshot.objective
        self._pending = set(snapshot.pending_job_ids)
        if snapshot.status in TERMINAL_STATUSES:
            self._state = snapshot.status
            self._stop_reason = f"campaign_{snapshot.status.lower()}"
            return self._outcome(
                inp.campaign_id, snapshot.status, self._stop_reason or "campaign_terminal"
            )
        if snapshot.status == "PAUSED":
            self._paused = True
            self._state = "PAUSED"
        if snapshot.status == "CREATED":
            await self._finish(inp.campaign_id, "start", "campaign workflow started")

        while True:
            if self._cancel_requested:
                return await self._cancel(inp)
            if self._paused:
                await workflow.wait_condition(lambda: not self._paused or self._cancel_requested)
                continue

            self._continue_as_new_if_needed(inp)

            plan: DispatchPlan = await workflow.execute_activity(
                dispatch_ready,
                inp.campaign_id,
                start_to_close_timeout=ACTIVITY_TIMEOUT,
                retry_policy=RETRY,
            )
            self._queued = plan.queued
            self._in_flight = plan.in_flight
            # The committed rows are the truth about what is still running: a `job_completed`
            # signal that arrived between two ticks cannot leave the loop waiting for it.
            self._pending = set(plan.pending)
            if plan.stop is not None:
                return await self._stop(inp, plan)

            await self._produce_findings_if_dirty(inp)

            if self._proposed_stop is not None:
                # Item 133: planning ended, execution did not. The approved jobs the stopping
                # session queued still dispatch under the normal gates; finalize runs only when no
                # job can still make progress (jobs blocked behind a failed predecessor can never
                # start, so they are finalize's incomplete set, not something to wait for).
                if self._drained(plan):
                    return await self._complete(inp, self._proposed_stop)
                await self._wait_for_change(inp.tick_seconds)
                continue

            if plan.claimed:
                await self._wait_for_change(inp.tick_seconds)
                continue
            if self._pending or plan.queued:
                # Jobs are running, or blocked by a gate the timer re-evaluates (window, rate).
                await self._wait_for_change(inp.tick_seconds)
                continue

            outcome = await self._run_session(inp)
            if outcome is None:  # cancelled mid-session; the loop top handles the cancel
                continue
            if outcome.stop_reason is not None:
                if not self._stop_after_drain():
                    return await self._complete(inp, outcome.stop_reason)
                self._stop_reason = outcome.stop_reason
                self._proposed_stop = outcome.stop_reason
                continue
            self._cursor = outcome.cursor
            self._cycle += 1
            self._idle_cycles = self._idle_cycles + 1 if outcome.idle else 0
            threshold = snapshot.idle_cycles_before_pause
            if self._idle_cycles >= threshold:
                reason = f"no progress for {self._idle_cycles} session(s)"
                await self._finish(inp.campaign_id, "pause", reason)
                self._paused = True
                self._state = "PAUSED"
                continue
            if self._cycle >= inp.max_cycles:
                if not self._stop_after_drain():
                    return await self._complete(inp, "max_cycles")
                self._stop_reason = "max_cycles"
                self._proposed_stop = "max_cycles"
                continue

    # --- steps ---------------------------------------------------------------------------
    async def _run_session(self, inp: CampaignRunInput) -> SessionOutcome | None:
        request = SessionRequest(
            campaign_id=inp.campaign_id,
            session_id=f"{inp.campaign_id}:cycle-{self._cycle}",
            cycle=self._cycle,
            cursor=self._cursor,
            objective=self._objective,
        )
        self._session_task = asyncio.create_task(
            workflow.execute_activity(
                SESSION_ACTIVITY,
                request,
                result_type=SessionOutcome,
                task_queue=AGENT_QUEUE,
                start_to_close_timeout=SESSION_TIMEOUT,
                heartbeat_timeout=HEARTBEAT_TIMEOUT,
                retry_policy=RETRY,
                cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
            )
        )
        try:
            result: SessionOutcome = await self._session_task
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # A cancelled activity surfaces as ActivityError whose cause is a cancelled failure,
            # not as asyncio.CancelledError (G0.1 memo). Only the campaign cancel may swallow it.
            if self._cancel_requested and is_cancelled_exception(exc):
                return None
            refusal = session_refusal(exc)
            if refusal is None:
                raise
            return await self._refused(inp, refusal)
        finally:
            self._session_task = None
        return result

    async def _refused(
        self, inp: CampaignRunInput, refusal: SessionRefusal
    ) -> SessionOutcome | None:
        """Turn a business refusal into a campaign decision instead of an endless activity retry.

        `budget.max_agent_sessions` is a hard cap of the signed policy snapshot: once it is spent
        no later session can start and resuming cannot help, so the campaign ends
        `COMPLETED`/`budget_exhausted` (the same state/reason M03 already reports when the token
        or step budget runs out). A campaign that is no longer RUNNING is not an error at all:
        the workflow adopts the committed row (a terminal campaign stops on the next tick, a
        paused one waits for its resume signal). Every other refusal is a producer bug and fails
        the workflow loudly, so the campaign watcher re-reads the campaign row instead of the
        same activity being retried.
        """
        if refusal.code == REFUSAL_BUDGET_EXHAUSTED:
            return SessionOutcome(
                cursor=self._cursor,
                cycle=self._cycle,
                stop_reason="budget_exhausted",
                detail=refusal.message,
            )
        if refusal.code == REFUSAL_NOT_RUNNING:
            snapshot: CampaignSnapshot = await workflow.execute_activity(
                load_campaign,
                inp.campaign_id,
                start_to_close_timeout=ACTIVITY_TIMEOUT,
                retry_policy=RETRY,
            )
            if snapshot.status in TERMINAL_STATUSES:
                self._state = snapshot.status
                self._stop_reason = f"campaign_{snapshot.status.lower()}"
            elif snapshot.status == "PAUSED":
                self._paused = True
                self._state = "PAUSED"
            return None  # the loop re-reads the campaign through `dispatch_ready`
        raise ApplicationError(
            f"session refused for a reason M02 cannot act on: {refusal.code}: {refusal.message}",
            type=SESSION_REFUSED_ERROR,
            non_retryable=True,
        )

    async def _cancel(self, inp: CampaignRunInput) -> CampaignOutcome:
        outcome: CancelOutcome = await workflow.execute_activity(
            cancel_jobs,
            args=[inp.campaign_id, self._cancel_reason],
            start_to_close_timeout=ACTIVITY_TIMEOUT,
            retry_policy=RETRY,
        )
        reason = self._cancel_reason or "cancel signal"
        await self._finish(inp.campaign_id, "cancel", reason)
        self._state = "CANCELLED"
        self._stop_reason = reason
        return CampaignOutcome(
            campaign_id=inp.campaign_id,
            status="CANCELLED",
            stop_reason=reason,
            cycle=self._cycle,
            cursor=self._cursor,
            canceled_job_ids=outcome.canceled_job_ids,
        )

    async def _stop(self, inp: CampaignRunInput, plan: DispatchPlan) -> CampaignOutcome:
        if plan.stop == "duration_budget_exhausted":
            await self._finish(inp.campaign_id, "fail", plan.stop)
            self._state = "FAILED"
            self._stop_reason = plan.stop
            return self._outcome(inp.campaign_id, "FAILED", plan.stop)
        # campaign_completed / campaign_failed / campaign_cancelled: already terminal in the DB.
        self._state = plan.status
        self._stop_reason = plan.stop or f"campaign_{plan.status.lower()}"
        return self._outcome(inp.campaign_id, plan.status, self._stop_reason)

    async def _complete(self, inp: CampaignRunInput, proposed: str) -> CampaignOutcome:
        """End a campaign that the campaign itself decided to stop.

        `proposed` is the stop the session (or the cycle cap) already recorded; item 133 means it
        arrives only after the jobs that stop left behind have finished or can never run. The
        discovery chain's last step runs here: `finalize_campaign` matches the campaign's observed
        products against the current intel and verifies the coverage of its current job results.
        Its reason is what the campaign records, so a scan that could not conclude its surface -
        named unfinished work included - ends `coverage_incomplete`, never `objective_met`, and a
        matcher failure ends `matching_failed` instead of leaving a silent empty candidate list.

        Item 151 splits severity out of the verdict: `finalize_campaign` is bounded (matcher +
        finding production), then `_assess_severity` drains the queue in bounded batches while the
        campaign is still RUNNING. The verdict is applied only after the drain, so a campaign never
        shows COMPLETED with assessments still in flight. A history recorded before item 151 has no
        marker and replays the old single-activity command unchanged.
        """
        if workflow.patched(SEVERITY_BATCHES_PATCH):
            final: FinalCampaign = await workflow.execute_activity(
                finalize_campaign,
                args=[inp.campaign_id, proposed, False],
                start_to_close_timeout=FINALIZE_TIMEOUT,
                retry_policy=RETRY,
            )
            await self._assess_severity(inp.campaign_id)
        else:
            final = await workflow.execute_activity(
                finalize_campaign,
                args=[inp.campaign_id, proposed],
                start_to_close_timeout=FINALIZE_TIMEOUT,
                retry_policy=RETRY,
            )
        self._stop_reason = final.reason
        await self._finish(inp.campaign_id, "complete", final.reason)
        self._state = "COMPLETED"
        return self._outcome(inp.campaign_id, "COMPLETED", final.reason)

    async def _assess_severity(self, campaign_id: str) -> None:
        """Drain the finalize severity queue in bounded, resumable activities (item 151).

        Each activity assesses at most `SEVERITY_BATCH_SIZE` findings on its own event loop and
        commits one record per finding, so the next batch's `pending_findings` read is the progress
        cursor: a stored revision (rated or refused for budget) leaves the queue, and a retried
        batch skips what a crashed attempt already stored. The loop stops when the queue is empty
        or a batch made no net progress, so a concurrent intel change that re-queues findings can
        never spin the workflow forever.
        """
        previous: int | None = None
        while True:
            batch = await workflow.execute_activity(
                assess_severity_batch,
                args=[campaign_id, SEVERITY_BATCH_SIZE],
                start_to_close_timeout=SEVERITY_BATCH_TIMEOUT,
                heartbeat_timeout=SEVERITY_BATCH_HEARTBEAT,
                retry_policy=RETRY,
            )
            if batch.remaining <= 0 or batch.assessed <= 0:
                return
            if previous is not None and batch.remaining >= previous:
                # No net progress: a finding was re-queued at a new revision while this batch ran.
                # The verdict is not worth an unbounded loop; the remaining findings are left for
                # the next pass (an intel re-assessment queues them again on its own).
                return
            previous = batch.remaining

    async def _finish(self, campaign_id: str, action: str, reason: str) -> None:
        await workflow.execute_activity(
            finish_campaign,
            args=[campaign_id, action, reason],
            start_to_close_timeout=ACTIVITY_TIMEOUT,
            retry_policy=RETRY,
        )

    async def _produce_findings_if_dirty(self, inp: CampaignRunInput) -> None:
        """Raise the campaign's findings when a SUCCEEDED job completed since the last pass.

        Item 87: the operator must see findings - and be able to request a dynamic verification -
        while the campaign is still RUNNING, not only after it finalises. The pass is coalesced to
        at most one run per tick (the dirty flag), idempotent (so a retry or Continue-As-New adds
        nothing), and never raises - a producer failure is carried back and recorded as a visible
        ledger note by the activity, and finalize stays the catch-up pass.

        `workflow.patched` gates the new command so histories recorded before this change still
        replay deterministically: their replay sees no marker, returns False and skips the call.
        The flag is cleared before the activity so a failing pass is not retried every tick; the
        next SUCCEEDED job (or finalize) covers anything it missed.
        """
        if not workflow.patched(INCREMENTAL_FINDINGS_PATCH):
            return
        if not self._findings_dirty:
            return
        self._findings_dirty = False
        await workflow.execute_activity(
            produce_findings,
            inp.campaign_id,
            start_to_close_timeout=FINALIZE_TIMEOUT,
            retry_policy=RETRY,
        )

    async def _wait_for_change(self, seconds: float) -> None:
        before = self._wake
        try:
            await workflow.wait_condition(
                lambda: self._wake != before or self._cancel_requested or self._paused,
                timeout=timedelta(seconds=max(0.01, seconds)),
            )
        except TimeoutError:
            # The tick elapsed with no signal: the caller re-reads the gates. This is normal
            # control flow, not an error - `TimeoutError` is a workflow failure exception in the
            # Temporal SDK, so letting it escape failed the campaign on its first idle tick
            # (`_wait_for_change` is the only place a workflow timer is armed; the live tests that
            # acted on a signal within the tick never exposed it). Item 133 depends on it: the
            # drain after a stop is a series of ticks while the approved jobs finish.
            pass

    def _stop_after_drain(self) -> bool:
        """Item 133: does this run drain a session stop instead of completing at once?

        The patch gate keeps a pre-change history replayable: it carries no marker, so replay takes
        the old immediate-complete path and issues no command the recorded history does not have.
        """
        return workflow.patched(DRAIN_AFTER_STOP_PATCH)

    @staticmethod
    def _drained(plan: DispatchPlan) -> bool:
        """True when no remaining job can still run (item 133).

        `pending` is every non-terminal job; a job blocked behind a failed/cancelled predecessor is
        marked `blocked_forever` by the scheduler and can never dispatch, so it is part of
        finalize's incomplete set rather than something the drain waits for.
        """
        return not (set(plan.pending) - set(plan.blocked_forever))

    def _continue_as_new_if_needed(self, inp: CampaignRunInput) -> None:
        advanced = self._cycle > self._start_cycle
        cycles_due = bool(
            advanced and inp.continue_after_cycles and self._cycle % inp.continue_after_cycles == 0
        )
        history_due = (
            inp.continue_after_history_events > 0
            and workflow.info().get_current_history_length() >= inp.continue_after_history_events
        )
        if not (cycles_due or history_due):
            return
        workflow.continue_as_new(
            replace(
                inp,
                cycle=self._cycle,
                cursor=self._cursor,
                idle_cycles=self._idle_cycles,
                last_revision=self._last_revision,
                findings_dirty=self._findings_dirty,
                proposed_stop=self._proposed_stop,
            )
        )

    def _outcome(self, campaign_id: str, status: str, stop_reason: str) -> CampaignOutcome:
        return CampaignOutcome(
            campaign_id=campaign_id,
            status=status,
            stop_reason=stop_reason,
            cycle=self._cycle,
            cursor=self._cursor,
        )
