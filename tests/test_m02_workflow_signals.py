"""Deterministic unit tests for CampaignWorkflow signal state (no Temporal server).

The signal handlers only mutate instance state, so they can be exercised directly. The loop's use
of that state and Continue-As-New are proven on a real server (`tests/live/test_m02_workflow_live`).
"""

from __future__ import annotations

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
