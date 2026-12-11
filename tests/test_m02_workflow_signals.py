"""Deterministic unit tests for CampaignWorkflow signal state (no Temporal server).

The signal handlers only mutate instance state, so they can be exercised directly. The loop's use
of that state and Continue-As-New are proven on a real server (`tests/live/test_m02_workflow_live`).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest

from aegis.m02_orchestrator.types import CampaignRunInput
from aegis.m02_orchestrator.workflow import CampaignWorkflow


def test_a_succeeded_job_completion_marks_findings_dirty() -> None:
    """Item 87: a SUCCEEDED job queues the mid-campaign finding pass and clears it from pending."""
    wf = CampaignWorkflow()
    wf._pending = {"job-1"}
    wf.job_completed("job-1", "SUCCEEDED")
    assert wf._findings_dirty is True
    assert "job-1" not in wf._pending


def test_a_failed_job_completion_does_not_mark_findings_dirty() -> None:
    """A failed/cancelled job left nothing new to match, so it must not trigger a finding pass."""
    wf = CampaignWorkflow()
    wf._pending = {"job-2"}
    wf.job_completed("job-2", "FAILED")
    assert wf._findings_dirty is False
    assert "job-2" not in wf._pending


def test_the_dirty_flag_is_seeded_from_the_run_input() -> None:
    """Condition 5: a Continue-As-New run that carried a pending pass starts dirty."""
    assert CampaignRunInput("c").findings_dirty is False
    assert CampaignRunInput("c", findings_dirty=True).findings_dirty is True


def test_consecutive_idle_sessions_complete_campaign_without_pause(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    from types import SimpleNamespace

    from temporalio import workflow as temporal_workflow

    from aegis.m02_orchestrator.activities import (
        assess_severity_batch,
        dispatch_ready,
        finalize_campaign,
        finish_campaign,
        load_campaign,
    )
    from aegis.m02_orchestrator.types import (
        CampaignSnapshot,
        DispatchPlan,
        FinalCampaign,
    )
    from aegis.m02_orchestrator.workflow import SESSION_ACTIVITY
    from aegis.m03_agent.session import run_session
    from tests.m03_support import FakeContext, decision_response, deps_for

    transitions: list[tuple[str, str]] = []
    idle_count = 0

    async def fake_execute_activity(activity: Any, *args: Any, **kwargs: Any) -> Any:
        nonlocal idle_count
        act_args: Sequence[Any] = kwargs.get("args") or ()
        if activity is load_campaign:
            cid = act_args[0] if act_args else args[0]
            return CampaignSnapshot(
                campaign_id=cid,
                status="RUNNING",
                objective="Test idle completion",
                max_parallel_jobs=1,
                idle_cycles_before_pause=3,
            )
        if activity is finish_campaign:
            _cid, intent, reason = act_args
            transitions.append((intent, reason))
            return None
        if activity is dispatch_ready:
            cid = act_args[0] if act_args else args[0]
            return DispatchPlan(
                campaign_id=cid,
                status="RUNNING",
                claimed=(),
                queued=0,
                in_flight=0,
                pending=(),
                stop=None,
            )
        if activity == SESSION_ACTIVITY:
            req = act_args[0] if act_args else args[0]
            deps = deps_for(
                responses=[decision_response("wait", "nothing new")],
                context=FakeContext(
                    policy={"budget": {"idle_cycles_before_pause": 3}},
                    idle_cycles=idle_count,
                ),
            )
            session = await run_session(req, deps.deps)
            if session.outcome.idle:
                idle_count += 1
            return session.outcome
        if activity is finalize_campaign:
            _cid, proposed, _had_incomplete = act_args
            return FinalCampaign(reason=proposed)
        if activity is assess_severity_batch:
            return SimpleNamespace(remaining=0, assessed=0)
        raise AssertionError(f"unexpected activity: {activity}")

    monkeypatch.setattr(temporal_workflow, "execute_activity", fake_execute_activity)
    monkeypatch.setattr(
        temporal_workflow,
        "info",
        lambda: SimpleNamespace(
            get_current_history_length=lambda: 0,
            is_continue_as_new_suggested=lambda: False,
        ),
    )
    monkeypatch.setattr(temporal_workflow, "patched", lambda _patch_id: True)

    wf = CampaignWorkflow()
    outcome = asyncio.run(
        wf.run(CampaignRunInput(campaign_id="01900000-0000-7000-8000-0000000000c1"))
    )

    assert outcome.status == "COMPLETED"
    assert outcome.stop_reason == "no_new_evidence"
    assert idle_count == 3
    assert transitions == [("complete", "no_new_evidence")]
    assert all(intent != "pause" for intent, _ in transitions)
