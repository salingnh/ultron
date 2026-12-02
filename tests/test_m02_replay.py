"""Replay gate: both committed CampaignWorkflow histories must replay deterministically.

`campaign_workflow_history.json` is the history recorded **before** item 133 and is replayed as the
pre-patch case: it carries no `item133-drain-after-stop` marker, so `workflow.patched` takes the old
immediate-complete path during replay - exactly the compatibility the patch marker exists for. The
`.post-patch.json` history is produced by `tests/live/test_m02_workflow_live.py` on a throwaway
Temporal server (`scripts/temporal/run-live.sh`) after item 133 and exercises the drain path.

Both fixtures are committed, so this check runs in CI without a server. The negative control proves
the gate can fail.
"""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

import pytest
from temporalio.client import WorkflowHistory
from temporalio.worker import Replayer

from aegis.m02_orchestrator.workflow import CampaignWorkflow
from tests.m02_changed_workflow import ChangedCampaignWorkflow

FIXTURES = Path(__file__).resolve().parent / "fixtures/temporal"
PRE_PATCH = FIXTURES / "campaign_workflow_history.json"
POST_PATCH = FIXTURES / "campaign_workflow_history.post-patch.json"
DRAIN_PATCH = "item133-drain-after-stop"


def _history(path: Path) -> WorkflowHistory:
    document = json.loads(path.read_text(encoding="utf-8"))
    return WorkflowHistory.from_json(str(document["workflow_id"]), document["history"])


def _events_file(path: Path) -> Path:
    return path.with_name(f"{path.stem}.events.json")


def _patch_ids(path: Path) -> set[str]:
    """The `workflow.patched` ids recorded in the history's `core_patch` markers."""
    document = json.loads(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for event in document["history"]["events"]:
        attributes: Any = event.get("markerRecordedEventAttributes")
        if not isinstance(attributes, dict) or attributes.get("markerName") != "core_patch":
            continue
        payloads = ((attributes.get("details") or {}).get("patch-data") or {}).get("payloads") or []
        for payload in payloads:
            data = payload.get("data")
            if isinstance(data, str):
                decoded = json.loads(base64.b64decode(data))
                if isinstance(decoded, dict) and decoded.get("id"):
                    found.add(str(decoded["id"]))
    return found


@pytest.mark.parametrize("path", [PRE_PATCH, POST_PATCH], ids=["pre-patch", "post-patch"])
def test_the_committed_history_replays_without_a_nondeterminism_error(path: Path) -> None:
    history = _history(path)
    replayed = asyncio.run(Replayer(workflows=[CampaignWorkflow]).replay_workflow(history))
    assert replayed.replay_failure is None
    events = json.loads(_events_file(path).read_text(encoding="utf-8"))
    assert len(events) == len(history.events)
    assert "EVENT_TYPE_ACTIVITY_TASK_COMPLETED" in events
    assert "EVENT_TYPE_WORKFLOW_EXECUTION_COMPLETED" in events


@pytest.mark.parametrize("path", [PRE_PATCH, POST_PATCH], ids=["pre-patch", "post-patch"])
def test_a_changed_command_sequence_is_rejected(path: Path) -> None:
    """If this stops failing, the replay gate is not checking anything."""
    with pytest.raises(Exception) as caught:
        asyncio.run(Replayer(workflows=[ChangedCampaignWorkflow]).replay_workflow(_history(path)))
    message = str(caught.value).lower()
    assert "nondeterministic" in message or "does not match" in message, message


def test_the_pre_patch_fixture_really_predates_the_drain_patch() -> None:
    """The two fixtures must cover different paths, not be two copies of the same history."""
    assert DRAIN_PATCH not in _patch_ids(PRE_PATCH)
    assert DRAIN_PATCH in _patch_ids(POST_PATCH)
