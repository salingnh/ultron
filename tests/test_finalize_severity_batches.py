"""Item 151: severity assessment is bounded, cancellable and resumable, not one long thread.

The live defect: `finalize_campaign` ran the matcher, the finding producers and the whole severity
queue inside one 10-minute activity, and that work ran in `asyncio.to_thread`. A Temporal timeout
cancels the *coroutine*, but a thread cannot be cancelled, so the first attempt kept calling the
model beside its retry while the campaign's budget was checked by both. The demo campaign
`01a237e9-686e` spent 74.7 minutes of model time in 115 sequential calls (avg 37 s, p95 62 s) and
timed out five times.

These tests pin both halves of the fix:

* the old shape really does survive cancellation - the thread finishes after the activity task was
  cancelled (this is the defect, not a theory);
* the new batch runs on the activity's event loop: a cancellation between/inside findings closes
  the committed `agent_session` row FAILED, stores no assessment, and a retry resumes the queue.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator
from typing import Any
from unittest import mock

import pytest

from aegis.m04_model.fake import FakeModelClient
from aegis.m20_vuln import severity
from aegis.m20_vuln.findings import FindingsEngine
from aegis.m20_vuln.matching import Matcher
from tests import g16c_support as fixtures
from tests import severity_support as support
from tests.db_support import requires_postgres
from tests.m23_support import CAMPAIGN_ID, connect, ingest, pipeline_database

PROVIDER = "openai"
MODEL = "severity-batch-test-model"
CVE = "CVE-2021-41773"


def test_a_cancelled_finalize_activity_keeps_its_thread_running() -> None:
    """The defect item 151 removes: `asyncio.to_thread` is not cancellable.

    Temporal cancels the activity task; the awaiting coroutine raises CancelledError, but the
    function running in the worker thread keeps going - and would keep assessing findings beside
    the retry. This is the reason the timeout was not just raised.
    """
    ran: list[str] = []
    started = threading.Event()
    release = threading.Event()

    def blocking_finalize(*_args: Any, **_kwargs: Any) -> str:
        started.set()
        assert release.wait(10), "the test did not release the worker thread"
        ran.append("finalize finished")
        return "result"

    class Dummy:
        def close(self) -> None:
            pass

    async def scenario() -> None:
        from aegis.m02_orchestrator import activities

        with (
            mock.patch.object(activities, "finalize", blocking_finalize),
            mock.patch.object(activities, "decide_verifications", lambda _campaign: None),
            mock.patch.object(activities, "_dsn_or_env", lambda: "postgresql://unused/db"),
            mock.patch("aegis.m20_vuln.matching.connect", lambda _dsn: Dummy()),
            mock.patch("aegis.m20_vuln.severity.model_from_env", lambda _dsn: None),
        ):
            task = asyncio.create_task(activities.finalize_campaign("campaign", "objective_met"))
            while not started.is_set():
                await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert ran == [], "the thread must still be running after the activity was cancelled"
            release.set()
            for _ in range(200):
                if ran:
                    break
                await asyncio.sleep(0.01)

    asyncio.run(scenario())
    assert ran == ["finalize finished"], "the cancelled activity's thread ran to completion"


@requires_postgres
def test_a_cancelled_batch_closes_its_session_and_the_retry_resumes(database: str) -> None:
    """A cancelled batch leaves no RUNNING orphan and no stored answer; a retry assesses once."""

    class BlockingClient:
        """A model client that starts one call and never answers (until cancelled)."""

        def __init__(self) -> None:
            self.started = asyncio.Event()
            self.calls = 0

        async def complete(self, _request: Any, _budget: Any) -> Any:
            self.calls += 1
            self.started.set()
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

    async def cancelled() -> None:
        client = BlockingClient()
        with connect(database) as connection:
            task = asyncio.create_task(
                severity.assess_pending_batch(
                    connection,
                    campaign_id=CAMPAIGN_ID,
                    limit=1,
                    model=client,
                    provider=PROVIDER,
                    model_name=MODEL,
                )
            )
            await asyncio.wait_for(client.started.wait(), timeout=10)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert client.calls == 1

    asyncio.run(cancelled())

    with connect(database) as connection:
        sessions = [
            dict(row)
            for row in connection.execute(
                "SELECT status, stop_reason FROM agent_session ORDER BY started_at"
            ).fetchall()
        ]
        stored = connection.execute("SELECT count(*) AS count FROM severity_assessment").fetchone()
        assert stored is not None and stored["count"] == 0
        assert len(sessions) == 1
        assert sessions[0]["status"] == "FAILED", "a cancelled call must not leave a RUNNING row"
        assert sessions[0]["stop_reason"] == "blocked"
        finding = support.findings_by_cve(connection)[CVE]
        evidence = support.evidence_of(connection, str(finding["finding_id"]))

    client = FakeModelClient(responses=[support.completed_response(evidence)])
    with connect(database) as connection:
        report = asyncio.run(
            severity.assess_pending_batch(
                connection,
                campaign_id=CAMPAIGN_ID,
                limit=1,
                model=client,
                provider=PROVIDER,
                model_name=MODEL,
            )
        )
    assert report.candidates == 1
    assert report.assessed == 1 and report.created == 1 and report.model_calls == 1
    with connect(database) as connection:
        rows = [
            dict(row)
            for row in connection.execute(
                "SELECT severity FROM severity_assessment ORDER BY created_at"
            ).fetchall()
        ]
        assert [row["severity"] for row in rows] == ["MEDIUM"]


@pytest.fixture()
def database() -> Iterator[str]:
    with pipeline_database(jobs=2) as (dsn, jobs):
        receipt = ingest(
            dsn,
            jobs[0],
            assets=fixtures.service_assets(),
            observations=list(fixtures.service_observations()),
            coverage=fixtures.coverage(),
        )
        assert receipt.accepted and not receipt.quarantined, receipt
        with connect(dsn) as connection:
            fixtures.seed_intel(dsn)
            Matcher(connection).run()
            FindingsEngine(connection).run(campaign_id=CAMPAIGN_ID, assess=False)
        yield dsn
