"""A severity assessment's model call is recorded on the database that references it (item 106).

The live defect this module pins: `assess_pending` holds the caller's connection in a transaction
(and a `FOR UPDATE` on the finding) for the whole model call. The assessment's `agent_session` row
used to be inserted on that same connection, so M04's usage sink - which writes `model_usage` from
its **own** connection - could not see it, and `model_usage_session_id_fkey` refused the row. Every
live assessment ended `UNRATED` with `INTERNAL_ERROR`, and the provider calls were spent without a
usage row.

The tests use the production sink (`PostgresUsageSink`, a second connection), not the in-memory
fake, so the FK is real. Three rules are proven:

* a live assessment succeeds, stores an agent severity, writes exactly one usage row for its own
  session and charges that cost to the campaign's budget;
* the `agent_session` row is committed before the provider is called (the sink's own FK is the
  proof: it can only pass on a committed row);
* a failing sink leaves no orphan (the session is FAILED, never RUNNING) and no silent spend (the
  attempt is reported, the assessment names the failure and no budget is charged).
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import pytest

from aegis.m04_model.fake import FakeModelClient
from aegis.m04_model.usage import ModelUsage, PostgresUsageSink
from aegis.m20_vuln import severity
from aegis.m20_vuln.findings import FindingsEngine
from aegis.m20_vuln.matching import Matcher
from aegis.m27_ingestion.ids import uuid7
from tests import g16c_support as fixtures
from tests import severity_support as support
from tests.db_support import requires_postgres
from tests.m23_support import CAMPAIGN_ID, connect, ingest, pipeline_database

pytestmark = requires_postgres

MODEL = "severity-test-model"
CVE = "CVE-2021-41773"
PROVIDER = "openai"
BASE_COST_LIMIT = 5.0
CALL_COST = 0.00105  # `contracts/fixtures/valid/model-response.completed.anthropic.json`


def test_a_failed_session_stop_reason_is_the_contract_vocabulary() -> None:
    """Item 139: the writer maps every failure to the enum, never the raw code.

    `agent_session.stop_reason` is validated by the activity read model against session-result.v2;
    the precise code (`OUTPUT_INVALID`, `INTERNAL_ERROR`, a provider code) stays in the assessment's
    `failure` record of the same session.
    """
    from aegis.contracts_gen.agent.session_result_v2_schema import StopReason

    vocabulary = {reason.value for reason in StopReason}
    assert severity.session_stop_reason("POLICY_DENIED") == "budget_exhausted"
    for code in ("OUTPUT_INVALID", "INTERNAL_ERROR", "RATE_LIMITED", "DEPENDENCY_MISSING"):
        assert severity.session_stop_reason(code) == "blocked"
        assert severity.session_stop_reason(code) in vocabulary
    assert severity.session_stop_reason("POLICY_DENIED") in vocabulary


@dataclass
class CountingSink:
    """A sink that counts attempts (and can fail), for the paths that must not reach it."""

    fail: bool = False
    rows: list[ModelUsage] = field(default_factory=list)

    async def record(self, row: ModelUsage) -> None:
        self.rows.append(row)
        if self.fail:
            raise RuntimeError("the usage sink is unavailable")


def _seed(dsn: str, jobs: list[str]) -> None:
    """One ingested SUCCEEDED job, the matcher and the findings a campaign would have."""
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


@pytest.fixture()
def database() -> Iterator[str]:
    with pipeline_database(jobs=2) as (dsn, jobs):
        _seed(dsn, jobs)
        yield dsn


def live_client(dsn: str, sink: Any) -> FakeModelClient:
    """A client with scripted answers whose usage goes to a real sink on its own connection."""
    with connect(dsn) as connection:
        finding_id = str(support.findings_by_cve(connection)[CVE]["finding_id"])
        evidence_id = support.evidence_of(connection, finding_id)
    return FakeModelClient(responses=[support.completed_response(evidence_id)], usage=sink)


def assess(dsn: str, client: FakeModelClient) -> severity.QueueReport:
    """One queue pass over the CVE this module seeds (one finding, one call)."""
    with connect(dsn) as connection:
        return severity.assess_pending(
            connection,
            campaign_id=CAMPAIGN_ID,
            only_vulnerabilities=[CVE],
            model=client,
            provider=PROVIDER,
            model_name=MODEL,
        )


def assess_queue(dsn: str, client: FakeModelClient) -> severity.QueueReport:
    """One queue pass over every pending finding of the campaign."""
    with connect(dsn) as connection:
        return severity.assess_pending(
            connection,
            campaign_id=CAMPAIGN_ID,
            model=client,
            provider=PROVIDER,
            model_name=MODEL,
        )


def usage_rows(connection: Any) -> list[dict[str, Any]]:
    return [
        dict(row)
        for row in connection.execute(
            "SELECT usage_id, campaign_id, session_id, provider, model, input_tokens,"
            "       output_tokens, cost_usd, status"
            "  FROM model_usage ORDER BY created_at"
        ).fetchall()
    ]


def session_rows(connection: Any) -> list[dict[str, Any]]:
    return [
        dict(row)
        for row in connection.execute(
            "SELECT session_id, status, decision, stop_reason, steps_used FROM agent_session"
            "  ORDER BY started_at"
        ).fetchall()
    ]


def remaining_cost(dsn: str) -> float:
    """The campaign budget the next assessment would see (the same read the assessor makes)."""
    with connect(dsn) as connection:
        finding_id = str(support.findings_by_cve(connection)[CVE]["finding_id"])
        return (
            severity.SeverityAssessor(connection)
            .context(finding_id, trigger="scan")
            .budget.remaining_cost_usd
        )


def test_the_default_output_budget_leaves_room_for_a_reasoning_answer() -> None:
    """Item 106's live run: 1 024 tokens were consumed entirely by reasoning, with no content."""
    assert severity.DEFAULT_MAX_OUTPUT_TOKENS >= 4096


def test_a_live_assessment_records_its_usage_and_charges_the_campaign_budget(database: str) -> None:
    before = remaining_cost(database)
    client = live_client(database, PostgresUsageSink(database))

    report = assess(database, client)

    assert report.candidates == 1 and report.assessed == 1
    assert report.unrated == 0, report.findings
    assert report.model_calls == 1
    with connect(database) as connection:
        assessments = support.assessment_rows(connection)
        [row] = [item for item in assessments if item["kind"] == "agent"]
        assert row["severity"] == "MEDIUM"
        assert row["assessment"]["assessed_by"]["model"] == MODEL
        assert row["assessment"]["assessed_by"]["session_id"] == client.calls[0].session_id.root

        rows = usage_rows(connection)
        assert len(rows) == 1, rows
        assert str(rows[0]["session_id"]) == row["assessment"]["assessed_by"]["session_id"]
        assert rows[0]["status"] == "ok"
        assert rows[0]["model"], "the usage row names the model that answered"
        assert float(rows[0]["cost_usd"]) == pytest.approx(CALL_COST)

        [session] = session_rows(connection)
        assert str(session["session_id"]) == str(rows[0]["session_id"])
        assert session["status"] == "SUCCEEDED"
        assert session["steps_used"] == 1

    assert remaining_cost(database) == pytest.approx(before - CALL_COST)


def test_a_failing_sink_leaves_no_orphan_and_no_silent_spend(database: str) -> None:
    before = remaining_cost(database)
    sink = CountingSink(fail=True)
    client = live_client(database, sink)

    report = assess(database, client)

    assert len(sink.rows) == 1, "the assessment must have tried to record exactly one call"
    assert report.unrated == 1
    assert report.model_calls == 1, "a provider call was attempted and must be reported"
    with connect(database) as connection:
        [row] = support.assessment_rows(connection)
        failure = row["assessment"]["failure"]
        assert row["severity"] == "UNRATED"
        assert failure["code"] == "INTERNAL_ERROR"
        assert "model call failed" in failure["message"]
        assert "not in model_usage" in failure["message"]
        # no orphan: the row exists and is closed, not RUNNING
        [session] = session_rows(connection)
        assert str(session["session_id"]) == failure["session_id"]
        assert session["status"] == "FAILED"
        # Item 139: the session holds the contract vocabulary value; the raw code stays in the
        # assessment record asserted above.
        assert session["stop_reason"] == "blocked"
        # no silent spend: nothing was charged (the sink failed, so nothing could be)
        assert usage_rows(connection) == []
    assert remaining_cost(database) == pytest.approx(before)


def test_no_provider_call_is_made_when_the_session_row_is_not_visible(
    database: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pre-flight: a call whose usage could not be written is not made at all."""
    sink = CountingSink()
    client = live_client(database, sink)
    monkeypatch.setattr(severity.SeverityAssessor, "_session_visible", lambda self, _sid: False)

    report = assess(database, client)

    assert sink.rows == [], "no provider call may happen when the row is not visible"
    assert client.calls == [], "the provider must not be reached"
    assert report.unrated == 1
    assert report.model_calls == 0
    with connect(database) as connection:
        [row] = support.assessment_rows(connection)
        assert row["assessment"]["failure"]["code"] == "INTERNAL_ERROR"
        assert "no provider call was made" in row["assessment"]["failure"]["message"]
        [session] = session_rows(connection)
        assert session["status"] == "FAILED", "the row must not be left RUNNING"


@contextmanager
def capped_database(cost_usd: float) -> Iterator[tuple[str, list[str]]]:
    """The pipeline database with a campaign whose LLM budget is bounded (the RoE is a fixture)."""
    policy = json.dumps(
        {
            "network_profile": "lab",
            "max_parallel_jobs": 10,
            "max_duration_hours": 168,
            "budget": {"max_llm_tokens": 100_000, "max_llm_cost_usd": cost_usd},
        }
    )
    with pipeline_database(jobs=2, policy=policy) as (dsn, jobs):
        yield dsn, jobs


def test_an_exhausted_budget_stops_calling_and_leaves_the_finding_unrated() -> None:
    """No call after the ceiling: UNRATED with the reason and nothing charged."""
    with capped_database(0.0) as (dsn, jobs):
        _seed(dsn, jobs)
        client = live_client(dsn, CountingSink())
        assess_queue(dsn, client)
        assert client.calls == [], "no provider call may happen with no budget left"
        with connect(dsn) as connection:
            rows = support.assessment_rows(connection)
            assert rows, "every pending finding still gets its honest record"
            for row in rows:
                assert row["severity"] == "UNRATED"
                assert row["assessment"]["failure"]["code"] == "POLICY_DENIED"
                assert "budget is exhausted" in row["assessment"]["failure"]["message"]
            assert usage_rows(connection) == []


def test_a_budget_that_runs_out_mid_pass_rates_what_fits_and_refuses_the_rest() -> None:
    """Mid-pass exhaustion: the queue stops calling, the rest is UNRATED and nothing overspends.

    The pre-check asks "is any budget left", not "does this call fit", so the ceiling can be
    passed by at most one call - the one already allowed when the check ran. That bound is what
    this test pins; the campaign's remaining budget is the policy's cap minus the recorded rows.
    """
    with capped_database(CALL_COST * 1.5) as (dsn, jobs):
        _seed(dsn, jobs)
        with connect(dsn) as connection:
            evidence = support.evidence_of(
                connection, str(support.findings_by_cve(connection)[CVE]["finding_id"])
            )
        client = FakeModelClient(
            responses=[
                support.completed_response(evidence),
                support.completed_response(evidence),
                support.completed_response(evidence),
            ],
            usage=PostgresUsageSink(dsn),
        )
        report = assess_queue(dsn, client)
        with connect(dsn) as connection:
            rows = support.assessment_rows(connection)
            spend_row = connection.execute(
                "SELECT coalesce(sum(cost_usd), 0) AS cost FROM model_usage WHERE campaign_id = %s",
                (CAMPAIGN_ID,),
            ).fetchone()
            assert spend_row is not None
            charged = float(spend_row["cost"])
        rated = [row for row in rows if row["kind"] == "agent"]
        refused = [row for row in rows if row["kind"] == "rule"]
        assert report.candidates == 3
        assert len(rated) == 2, "two calls fit the check before the ceiling is crossed"
        assert len(refused) == 1
        failure = (refused[0]["assessment"] or {}).get("failure") or {}
        assert failure["code"] == "POLICY_DENIED"
        assert charged == pytest.approx(2 * CALL_COST)
        assert charged <= CALL_COST * 1.5 + CALL_COST, "never more than one call past the ceiling"
        assert len(client.calls) == 2, "the refused finding made no provider call"


def test_every_citable_ref_the_prompt_offers_resolves(database: str) -> None:
    """The prompt lists the exact refs the validator accepts - no format a model has to guess."""
    with connect(database) as connection:
        finding = support.findings_by_cve(connection)[CVE]
        finding_id = str(finding["finding_id"])
        assessor = severity.SeverityAssessor(connection)
        context = assessor.context(finding_id, trigger="scan")
        kinds = {entry["kind"] for entry in context.citable}
        assert {"evidence", "intel", "finding_run"} <= kinds, kinds
        assert any(entry["ref"].startswith(f"{finding_id}/") for entry in context.citable)
        assert any(entry["ref"].startswith("nvd:") for entry in context.citable)
        for entry in context.citable:
            assert assessor._unresolved_citations(finding_id, {"source_refs": [entry]}) == [], entry
        prompt = severity._prompt_inputs(context)
    assert '"citable_refs": [' in prompt
    assert "Cite only entries of `citable_refs`" in prompt


def test_a_distro_revision_is_never_offered_as_a_citable_ref(database: str) -> None:
    """Item 152: the prompt and the validator share one intel-source definition.

    `vulnerability_current` carries distro rows as well, and they used to be listed in
    `citable_refs` (alphabetically first), so the model copied `distro:CVE-…` exactly as the prompt
    instructed and `_unresolved_citations` - which resolves only `CITABLE_INTEL_SOURCES` - refused
    the whole answer. On the demo's full intel corpus every one of the 78 OUTPUT_INVALID answers
    named `intel:distro:CVE-…`. The validator is not widened: the ref is no longer offered, and a
    distro ref the prompt never offers still does not resolve.
    """
    with connect(database) as connection:
        finding = support.findings_by_cve(connection)[CVE]
        finding_id = str(finding["finding_id"])
        snapshot_id = str(uuid7())
        connection.execute(
            "INSERT INTO intel_snapshot (snapshot_id, feed, version, snapshot_at, record_count,"
            " source_uri, content_sha256) VALUES (%s, 'distro', 'ubuntu-jammy-test', now(), 1,"
            " 'fixture', %s)",
            (snapshot_id, "e" * 64),
        )
        connection.execute(
            "INSERT INTO vulnerability_revision (vuln_rev_id, vulnerability_id, source,"
            " snapshot_id, affected, withdrawn, content_hash)"
            " VALUES (%s, %s, 'distro', %s, %s, false, %s)",
            (
                str(uuid7()),
                CVE,
                snapshot_id,
                json.dumps(
                    {
                        "distro": {"id": "ubuntu", "release": "jammy", "codename": "22.04"},
                        "packages": {"apache2": {"fixed": "2.4.41-4ubuntu3.15"}},
                    }
                ),
                "f" * 64,
            ),
        )
        assessor = severity.SeverityAssessor(connection)
        context = assessor.context(finding_id, trigger="scan")
        refs = {(entry["kind"], entry["ref"]) for entry in context.citable}
        assert ("intel", f"distro:{CVE}") not in refs
        assert any(kind == "intel" and ref.startswith("nvd:") for kind, ref in refs)
        for entry in context.citable:
            assert assessor._unresolved_citations(finding_id, {"source_refs": [entry]}) == [], entry
        assert assessor._unresolved_citations(
            finding_id, {"source_refs": [{"kind": "intel", "ref": f"distro:{CVE}"}]}
        ) == [f"intel:distro:{CVE}"], "the validator must never accept a ref it cannot resolve"
