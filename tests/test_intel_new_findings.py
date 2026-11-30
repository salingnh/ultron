"""Item 118: an intel revision raises findings on the assets already stored (M20, no scan).

The trigger is the production one. A **simulated** NVD / distro export (a real document in the
feed's shape, held in the fixtures) goes through M18's real sync: bytes -> S3 stand-in ->
`vulnerability_revision` + `intel.revision.v2`. One `m20_vuln.intel_reassess` pass then matches the
CVEs the event names against the rows M27 stored earlier and raises the finding. No scan job, no
campaign and no model call is needed to create it; the severity record is still the owner's rule
(paid by the finding's first campaign, UNRATED when no model is configured).

What these tests pin:

* a newly published CVE for a product already observed becomes a CANDIDATE finding with a seq-1
  transition whose `cause` is `intel_revision` and whose reason names the revision and the feed
  snapshot, one `finding.changed.v2`, and the first campaign/job of the deciding observation - not
  a new campaign (the API shows it through `GET /api/v2/findings`);
* a replay of the same event (the crash-before-checkpoint case) adds no candidate, no finding and
  no row, and calls no model;
* a withdrawn revision retracts the **candidate** and writes no finding transition:
  `contracts/finding/transitions.v2.yaml` has no row M20 may use to close a finding on a feed
  change (FIXED requires remediation evidence), so the status and its one creation transition stay;
* `kev_added` does not run matching (a KEV revision cannot move the CPE catalogue), while a later
  NVD revision of the same CVE does - and re-assesses the intel-raised finding once with the model;
* a distro revision can create a true new match: the observed jammy package was suppressed as
  already fixed, and a corrected fix line makes the NVD candidate stand;
* the pass never touches `scan_job` or `campaign`.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from aegis.m04_model.fake import FakeModelClient
from aegis.m18_intel import distro as distro_feed
from aegis.m18_intel.sync import FeedSync
from aegis.m20_vuln import intel_reassess
from aegis.m20_vuln.findings import FindingsEngine
from aegis.m20_vuln.matching import WITHDRAWN_CODE, Matcher
from aegis.m26_api import findings as findings_api
from aegis.m26_api.app import API_PREFIX, create_app
from aegis.m26_api.operator import TokenAuthenticator
from aegis.m26_api.registry import RouterRegistry
from tests import campaign_support as campaign
from tests import g16c_support as fixtures
from tests import severity_support as severity
from tests.db_support import requires_postgres
from tests.m23_support import CAMPAIGN_ID, connect, ingest, pipeline_database
from tests.support_ingestion import asset, observation

pytestmark = requires_postgres

NEW_CVE = fixtures.NEW_NGINX_CVE
NVD_VERSION = "2026-11-30"
NVD_AT = datetime(2026, 11, 30, 6, 0, tzinfo=UTC)
SECOND_VERSION = "2026-12-01"
SECOND_AT = datetime(2026, 12, 1, 6, 0, tzinfo=UTC)

DISTRO_FIXTURES = Path(__file__).resolve().parent / "fixtures/intel/distro"
JAMMY = DISTRO_FIXTURES / "ubuntu-jammy-slice.oval.xml"
DISTRO_SOURCES = DISTRO_FIXTURES / "sources.json"
NVD_OPENSSH = fixtures.FIXTURES / "nvd-openssh-slice.json"
OPENSSH_CVE = "CVE-2024-6387"
OPENSSH = "service:203.0.113.10:22/tcp"
#: The fixture's fixed line is `1:8.9p1-3ubuntu0.10`; the observed package is `...0.18`.
JAMMY_FIXED = "8.9p1-3ubuntu0.10"
JAMMY_CORRECTED = "8.9p1-3ubuntu0.20"


@pytest.fixture()
def database() -> Iterator[tuple[str, list[str]]]:
    """The G1.6 fixtures through the real chain, the initial intel events already drained."""
    with pipeline_database(jobs=1) as (dsn, jobs):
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
            # The initial snapshot events describe the feed the findings were raised from.
            intel_reassess.run_once(connection)
        yield dsn, jobs


def _sync_nvd(dsn: str, data: bytes, version: str, moment: datetime) -> Any:
    return FeedSync(fixtures.connector(dsn), fixtures.MemoryStore()).sync(
        "nvd",
        version,
        data,
        source_uri="simulated-nvd-revision.json",
        snapshot_at=moment,
    )


def _sync_distro(dsn: str, data: bytes, version: str, moment: datetime) -> Any:
    source = distro_feed.load_distro_sources(DISTRO_SOURCES).sources[0]
    records = distro_feed.parse_ubuntu_oval(data, source)
    return FeedSync(fixtures.connector(dsn), fixtures.MemoryStore()).sync_records(
        distro_feed.FEED,
        version,
        data,
        records,
        source_uri="simulated-jammy.oval.xml",
        snapshot_at=moment,
    )


def _counts(connection: Any) -> dict[str, int]:
    def count(sql: str, *parameters: object) -> int:
        row = connection.execute(sql, parameters).fetchone()
        return int(row["n"])

    return {
        "scan_jobs": count("SELECT count(*) AS n FROM scan_job"),
        "campaigns": count("SELECT count(*) AS n FROM campaign"),
        "findings": count("SELECT count(*) AS n FROM finding"),
        "transitions": count("SELECT count(*) AS n FROM finding_transition"),
        "findings_changed": count(
            "SELECT count(*) AS n FROM outbox_event WHERE type = 'finding.changed.v2'"
        ),
        "severity": count("SELECT count(*) AS n FROM severity_assessment"),
    }


def _finding(connection: Any, vulnerability_id: str) -> dict[str, Any] | None:
    row = connection.execute(
        "SELECT * FROM finding WHERE %s = ANY(vulnerability_ids)", (vulnerability_id,)
    ).fetchone()
    return None if row is None else dict(row)


def _transitions(connection: Any, finding_id: str) -> list[dict[str, Any]]:
    return [
        dict(row)
        for row in connection.execute(
            "SELECT seq, from_status, to_status, reason, evidence_id, cause"
            "  FROM finding_transition WHERE finding_id = %s ORDER BY seq",
            (finding_id,),
        ).fetchall()
    ]


def _changed_events(connection: Any, finding_id: str) -> list[dict[str, Any]]:
    return [
        dict(row)
        for row in connection.execute(
            "SELECT dedup_key, campaign_id, payload FROM outbox_event"
            " WHERE type = 'finding.changed.v2' AND payload->>'finding_id' = %s"
            " ORDER BY seq",
            (finding_id,),
        ).fetchall()
    ]


def _newest_match(connection: Any, asset_id: str, vulnerability_id: str) -> dict[str, Any]:
    row = connection.execute(
        "SELECT matched, match_method, retraction_reason, vuln_rev_id, campaign_id"
        "  FROM package_vuln_match"
        " WHERE package_asset_id = %s AND vulnerability_id = %s"
        " ORDER BY created_at DESC, match_id DESC LIMIT 1",
        (asset_id, vulnerability_id),
    ).fetchone()
    assert row is not None
    return dict(row)


def _current_revision(connection: Any, vulnerability_id: str) -> str:
    row = connection.execute(
        "SELECT vuln_rev_id FROM vulnerability_current"
        " WHERE vulnerability_id = %s AND source = 'nvd'",
        (vulnerability_id,),
    ).fetchone()
    assert row is not None
    return str(row["vuln_rev_id"])


def _nginx_asset(connection: Any) -> str:
    row = connection.execute(
        "SELECT asset_id FROM asset WHERE canonical_key = %s", (fixtures.NGINX_SERVICE_KEY,)
    ).fetchone()
    assert row is not None
    return str(row["asset_id"])


def _client(dsn: str) -> TestClient:
    registry = RouterRegistry()
    findings_api.register(registry)
    return TestClient(
        create_app(
            registry,
            operator_authenticator=TokenAuthenticator(campaign.operator_tokens()),
            database_dsn=dsn,
        )
    )


def test_a_new_cve_raises_a_candidate_on_an_asset_already_stored(
    database: tuple[str, list[str]],
) -> None:
    dsn, jobs = database
    with connect(dsn) as connection:
        before = _counts(connection)
        assert _finding(connection, NEW_CVE) is None
    report = _sync_nvd(dsn, fixtures.nvd_with_new_nginx_cve(), NVD_VERSION, NVD_AT)
    assert report.written == 1 and report.event_published
    assert report.change_kinds == ("new_vuln",)
    with connect(dsn) as connection:
        pass_report = intel_reassess.run_once(connection)
        finding = _finding(connection, NEW_CVE)
        assert finding is not None
        finding_id = str(finding["finding_id"])
        transitions = _transitions(connection, finding_id)
        events = _changed_events(connection, finding_id)
        revision = _current_revision(connection, NEW_CVE)
        match = _newest_match(connection, _nginx_asset(connection), NEW_CVE)
        after = _counts(connection)
    assert pass_report.leased is True and pass_report.intel_events == 1
    assert pass_report.match_passes == 1
    assert pass_report.matched == 1 and pass_report.retracted == 0
    assert pass_report.findings_created == 1
    # The assessment is the existing queue: one UNRATED record, no model configured.
    assert pass_report.assessed == 1 and pass_report.created == 1
    assert pass_report.model_calls == 0
    assert str(finding["status"]) == "CANDIDATE"
    assert int(finding["transition_seq"]) == 1
    assert str(finding["rule_id"]) == f"cve:{NEW_CVE}"
    # Provenance: the campaign and job of the deciding observation, never a new campaign.
    assert str(finding["first_campaign_id"]) == CAMPAIGN_ID
    assert str(finding["first_job_id"]) == jobs[0]
    assert str(finding["severity"]) == "UNRATED"
    assert match["matched"] is True and str(match["campaign_id"]) == CAMPAIGN_ID
    assert str(match["vuln_rev_id"]) == revision
    assert len(transitions) == 1
    created = transitions[0]
    assert created["seq"] == 1 and created["from_status"] is None
    assert created["to_status"] == "CANDIDATE" and created["cause"] == "intel_revision"
    assert revision in str(created["reason"])
    assert f"nvd@{NVD_VERSION}" in str(created["reason"])
    assert created["evidence_id"] is not None
    assert len(events) == 1
    assert str(events[0]["dedup_key"]) == f"{finding_id}:1"
    assert str(events[0]["campaign_id"]) == CAMPAIGN_ID
    assert int(events[0]["payload"]["transition_seq"]) == 1
    assert events[0]["payload"]["cause"] == "intel_revision"
    assert after["scan_jobs"] == before["scan_jobs"], "an intel change must not create a scan job"
    assert after["campaigns"] == before["campaigns"]
    assert after["findings"] == before["findings"] + 1


def test_the_intel_raised_finding_is_visible_through_the_findings_api(
    database: tuple[str, list[str]],
) -> None:
    dsn, _ = database
    _sync_nvd(dsn, fixtures.nvd_with_new_nginx_cve(), NVD_VERSION, NVD_AT)
    with connect(dsn) as connection:
        intel_reassess.run_once(connection)
    client = _client(dsn)
    page = client.get(
        f"{API_PREFIX}/findings",
        params={"vulnerability_id": NEW_CVE},
        headers=campaign.auth(),
    )
    assert page.status_code == 200, page.text
    items = page.json()["items"]
    assert [item["rule_id"] for item in items] == [f"cve:{NEW_CVE}"]
    assert items[0]["status"] == "CANDIDATE"
    assert items[0]["vulnerability_ids"] == [NEW_CVE]
    # `finding.v2` carries no campaign field (a finding belongs to the asset); the campaign is on
    # the transition event and the filter, which is where the operator see it.
    assert "campaign_id" not in items[0]
    detail = client.get(f"{API_PREFIX}/findings/{items[0]['finding_id']}", headers=campaign.auth())
    assert detail.status_code == 200, detail.text
    history = client.get(
        f"{API_PREFIX}/findings/{items[0]['finding_id']}/history", headers=campaign.auth()
    )
    assert history.status_code == 200, history.text
    transitions = history.json()["transitions"]
    assert [item["seq"] for item in transitions] == [1]
    assert transitions[0]["cause"] == "intel_revision"


def test_a_replayed_intel_event_adds_nothing_and_calls_no_model(
    database: tuple[str, list[str]],
) -> None:
    dsn, _ = database
    _sync_nvd(dsn, fixtures.nvd_with_new_nginx_cve(), NVD_VERSION, NVD_AT)
    with connect(dsn) as connection:
        first = intel_reassess.run_once(connection)
        assert first.findings_created == 1
        after_first = _counts(connection)
        finding = _finding(connection, NEW_CVE)
        assert finding is not None
        finding_id = str(finding["finding_id"])
        evidence = severity.evidence_of(connection, finding_id)
        checkpoint = int(first.checkpoint or 0)
        assert checkpoint > 0
        # A crash after the writes but before the checkpoint: the same event is replayed.
        connection.execute(
            "UPDATE consumer_cursor SET last_seq = %s WHERE consumer = %s",
            (checkpoint - 1, intel_reassess.CONSUMER),
        )
        fake = FakeModelClient([severity.completed_response(evidence, severity="HIGH")])
        replay = intel_reassess.run_once(
            connection, model=fake, provider="anthropic", model_name="configured-model"
        )
        after_replay = _counts(connection)
        severity_now = connection.execute(
            "SELECT severity FROM finding WHERE finding_id = %s", (finding_id,)
        ).fetchone()
    assert replay.leased is True and replay.intel_events == 1
    assert replay.matched == 0 and replay.retracted == 0
    assert replay.findings_created == 0
    assert replay.assessed == 0 and replay.model_calls == 0
    assert fake.calls == []
    assert after_replay == after_first, "a replay must not write a row"
    assert severity_now is not None and str(severity_now["severity"]) == "UNRATED"


def test_a_withdrawal_retracts_the_candidate_and_writes_no_finding_transition(
    database: tuple[str, list[str]],
) -> None:
    """`transitions.v2.yaml` has no row M20 may use to close a finding on a feed withdrawal.

    FIXED requires `evidence`, and a withdrawn advisory is not remediation evidence; every other
    row needs a scan, a verification or an operator. So the pass writes NO transition at all (the
    same reason `FindingsEngine._retract` documents) and the withdrawal stays where the contract
    puts it: the newest `package_vuln_match` decision `matched = false` with its reason, plus that
    decision's `vulnerability.matched.v2` event.
    """
    dsn, _ = database
    with connect(dsn) as connection:
        before = _counts(connection)
        finding = _finding(connection, "CVE-2021-41773")
        assert finding is not None
        finding_id = str(finding["finding_id"])
        baseline_transitions = _transitions(connection, finding_id)
        baseline_events = _changed_events(connection, finding_id)
    assert len(baseline_transitions) == 1 and baseline_transitions[0]["cause"] == "scan"
    report = _sync_nvd(dsn, fixtures.nvd_with_rejected_cve(), "2026-11-27", SECOND_AT)
    assert report.change_kinds == ("withdrawn",)
    with connect(dsn) as connection:
        pass_report = intel_reassess.run_once(connection)
        after = _counts(connection)
        finding_now = _finding(connection, "CVE-2021-41773")
        assert finding_now is not None
        asset_row = connection.execute(
            "SELECT asset_id FROM asset WHERE canonical_key = %s", (fixtures.SERVICE_KEY,)
        ).fetchone()
        assert asset_row is not None
        match = _newest_match(connection, str(asset_row["asset_id"]), "CVE-2021-41773")
        transitions = _transitions(connection, finding_id)
        events = _changed_events(connection, finding_id)
    assert pass_report.match_passes == 1 and pass_report.retracted == 1
    assert pass_report.findings_created == 0
    assert match["matched"] is False and match["retraction_reason"] == WITHDRAWN_CODE
    assert str(finding_now["status"]) == str(finding["status"]) == "CANDIDATE"
    assert int(finding_now["transition_seq"]) == 1
    assert transitions == baseline_transitions, "a withdrawal writes no finding transition"
    assert events == baseline_events, "a withdrawal writes no finding.changed.v2"
    assert after["transitions"] == before["transitions"]
    assert after["findings_changed"] == before["findings_changed"]
    assert after["findings"] == before["findings"]


def test_a_kev_revision_does_not_run_matching(database: tuple[str, list[str]]) -> None:
    """KEV/EPSS/CVSS change what a finding means, never whether a CVE matches."""
    dsn, _ = database
    severity.sync_kev_added(dsn)
    with connect(dsn) as connection:
        report = intel_reassess.run_once(connection)
    assert report.intel_events == 1
    assert report.match_passes == 0 and report.matched == 0
    assert report.findings_created == 0


def test_a_later_nvd_revision_reassesses_the_intel_raised_finding_once(
    database: tuple[str, list[str]],
) -> None:
    dsn, _ = database
    _sync_nvd(dsn, fixtures.nvd_with_new_nginx_cve(), NVD_VERSION, NVD_AT)
    with connect(dsn) as connection:
        assert intel_reassess.run_once(connection).findings_created == 1
        finding = _finding(connection, NEW_CVE)
        assert finding is not None
        finding_id = str(finding["finding_id"])
        evidence = severity.evidence_of(connection, finding_id)
    # A re-analysis widens the same CVE's range: no new candidate, but the finding's input changed.
    report = _sync_nvd(
        dsn,
        fixtures.nvd_with_new_nginx_cve(version_end_excluding="1.18.2"),
        SECOND_VERSION,
        SECOND_AT,
    )
    assert report.change_kinds == ("affected_range_changed",)
    with connect(dsn) as connection:
        fake = FakeModelClient([severity.completed_response(evidence, severity="HIGH")])
        pass_report = intel_reassess.run_once(
            connection, model=fake, provider="anthropic", model_name="configured-model"
        )
        records = connection.execute(
            "SELECT trigger, severity FROM severity_assessment WHERE finding_id = %s"
            " ORDER BY created_at, assessment_id",
            (finding_id,),
        ).fetchall()
        current = connection.execute(
            "SELECT severity FROM finding WHERE finding_id = %s", (finding_id,)
        ).fetchone()
    assert pass_report.match_passes == 1
    # A re-analysis is a new intel revision, so the matcher stores a new decision for the pair (the
    # 0004 key includes the revision); the finding is the same row, so no new finding is raised.
    assert pass_report.matched == 1 and pass_report.findings_created == 0
    assert pass_report.assessed == 1 and pass_report.model_calls == 1
    assert len(fake.calls) == 1
    assert [str(row["trigger"]) for row in records] == ["intel_revision", "intel_revision"]
    assert current is not None and str(current["severity"]) == "HIGH"


@pytest.fixture()
def distro_database() -> Iterator[tuple[str, list[str]]]:
    """One OpenSSH 8.9p1 asset, the NVD slice for it, and jammy saying the fix is installed."""
    with pipeline_database(jobs=1) as (dsn, jobs):
        receipt = ingest(
            dsn,
            jobs[0],
            assets=[asset(OPENSSH, "service")],
            observations=[
                observation(
                    OPENSSH,
                    "service.product",
                    {
                        "product": "openssh",
                        "version": "8.9p1",
                        "cpe": "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*",
                        "distro": {
                            "id": "ubuntu",
                            "release": None,
                            "package": "openssh",
                            "version": "8.9p1-3ubuntu0.18",
                        },
                    },
                    evidence_refs=[{"local_ref": "raw"}],
                )
            ],
            coverage=[OPENSSH],
        )
        assert receipt.accepted and not receipt.quarantined, receipt
        FeedSync(fixtures.connector(dsn), fixtures.MemoryStore()).sync(
            "nvd",
            fixtures.VERSION,
            NVD_OPENSSH.read_bytes(),
            source_uri=NVD_OPENSSH.name,
            snapshot_at=fixtures.SNAPSHOT_AT,
        )
        _sync_distro(dsn, JAMMY.read_bytes(), "jammy-1", fixtures.SNAPSHOT_AT)
        with connect(dsn) as connection:
            report = Matcher(connection).run()
            assert report.distro_fixed == 1
            intel_reassess.run_once(connection)
        yield dsn, jobs


def test_a_distro_revision_can_create_a_true_new_match(
    distro_database: tuple[str, list[str]],
) -> None:
    """The observed jammy build looked patched; a corrected fix line makes the NVD candidate stand.

    A distro export is not a CPE catalogue - it cannot decide a range - but it *suppresses* a match
    (`DistroFixes.decide` -> FIXED is not stored). A later revision that moves the fix above the
    observed package turns that suppression off, and re-deciding the CVE is the only way the
    candidate can appear. That is why the distro feed is in the matching trigger, not only in the
    assessment one.
    """
    dsn, jobs = distro_database
    with connect(dsn) as connection:
        asset_row = connection.execute(
            "SELECT asset_id FROM asset WHERE canonical_key = %s", (OPENSSH,)
        ).fetchone()
        assert asset_row is not None
        asset_id = str(asset_row["asset_id"])
        assert _finding(connection, OPENSSH_CVE) is None
        rows = connection.execute(
            "SELECT count(*) AS n FROM package_vuln_match"
            " WHERE package_asset_id = %s AND vulnerability_id = %s",
            (asset_id, OPENSSH_CVE),
        ).fetchone()
        assert rows is not None and int(rows["n"]) == 0, "the fixed build was suppressed"
        before = _counts(connection)
    corrected = JAMMY.read_text(encoding="utf-8").replace(JAMMY_FIXED, JAMMY_CORRECTED)
    assert JAMMY_CORRECTED in corrected
    report = _sync_distro(dsn, corrected.encode("utf-8"), "jammy-2", SECOND_AT)
    assert report.written == 1 and report.change_kinds == ("affected_range_changed",)
    with connect(dsn) as connection:
        pass_report = intel_reassess.run_once(connection)
        finding = _finding(connection, OPENSSH_CVE)
        assert finding is not None
        transitions = _transitions(connection, str(finding["finding_id"]))
        after = _counts(connection)
    assert pass_report.match_passes == 1
    assert pass_report.matched == 1 and pass_report.findings_created == 1
    assert str(finding["status"]) == "CANDIDATE"
    assert str(finding["first_campaign_id"]) == CAMPAIGN_ID
    assert str(finding["first_job_id"]) == jobs[0]
    assert len(transitions) == 1
    assert transitions[0]["cause"] == "intel_revision"
    assert "distro@jammy-2" in str(transitions[0]["reason"])
    assert after["scan_jobs"] == before["scan_jobs"]
    assert after["campaigns"] == before["campaigns"]
