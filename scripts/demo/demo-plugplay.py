#!/usr/bin/env python3
"""`make demo-plugplay` — MVP plug & play: tlsx adds `tls.fingerprint` without a core change.

The point of the demo is not tlsx: it is that a new provider was added through the extension
surface only (`adapters/m08/tlsx/` + a capability schema + its predicates + a lab profile entry +
fixtures) and the running platform picked it up. This script proves the live path, on the
authorized lab, with the real services:

1. `GET /capabilities` publishes `tls.fingerprint` from the registry's start-up scan of
   `adapters/**/manifest.yaml` - no source file names tlsx.
2. A campaign seeded with the lab service's address (the lab DNS/passive stub belongs to another
   checkout on this host, so the demo does not depend on it), whose objective asks for the
   services, the product behind them and their TLS certificate, runs the chain: Naabu ->
   fingerprintx -> httpx -> tlsx. Every job is proposed by the agent session over MCP
   (`tools/call`), accepted by M05 (a signed `ApprovedTask`) and executed by M06 in a pinned
   container.
3. The evidence the new provider produced: the `tls.fingerprint` job and its dependency edge, the
   `tls.certificate`/`tls.server` rows in PostgreSQL with their raw evidence, the same
   `:Observation` nodes in Neo4j, and what the API the UI reads returns for that asset
   (`GET /assets/{id}/history`, `GET /assets/{id}/graph`).

Exit codes: 0 = every check passed, 1 = a check failed (the failing line is printed), 3 = the stack
is not ready or the capability is not published (the message says which command starts it).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import support  # noqa: E402 - the demo scripts' shared helpers, a sibling module

TLS_FINGERPRINT = "tls.fingerprint"
PROBE_HTTP = "web.probe_http"
FINGERPRINT = "service.fingerprint"
DISCOVER = "network.discover_services"
#: The certificate the lab declares for its TLS endpoint (deploy/lab/fixtures/tlsx.expected.json).
EXPECTED_CN = "web.lab.aegis.test"
EXPECTED_ISSUER = "AEGIS lab CA (G0.4c, throwaway)"
EXPECTED_SERVICE = "service:10.114.53.211:443/tcp"
#: The lab's TLS endpoint (nginx 1.18.0, certificate from the throwaway lab CA).
SEED_ADDRESS = "10.114.53.211"
OBJECTIVE = (
    "Discover which ports and services the campaign's addresses expose, identify the product and "
    "version behind every open port, probe HTTP where it answers, and read the TLS certificate of "
    "every https service"
)
DEMO_TIMEOUT_ENV = "DEMO_TIMEOUT_SECONDS"
DEFAULT_TIMEOUT = 900.0


def main(argv: list[str] | None = None) -> int:
    support.load_demo_env()
    timeout = float(os.environ.get(DEMO_TIMEOUT_ENV) or DEFAULT_TIMEOUT)
    support.section("0. stack and the published capability")
    _stack_check()
    capabilities = _capabilities()
    support.line("capabilities", ", ".join(sorted(capabilities)))
    if TLS_FINGERPRINT not in capabilities:
        support.section("result")
        support.line(
            "NOT READY: the API does not publish tls.fingerprint. The registry scan of "
            "adapters/**/manifest.yaml did not find adapters/m08/tlsx/manifest.yaml - run the "
            "stack from this checkout (AEGIS_ADAPTER_MANIFESTS)."
        )
        return 3
    support.line("published", TLS_FINGERPRINT, "(from adapters/m08/tlsx/manifest.yaml)")

    support.section("1. campaign (POST /campaigns, lab address seed, RoE lab only)")
    body = support.campaign_body("MVP plug & play: tlsx", OBJECTIVE)
    body["targets"] = {"ips": [SEED_ADDRESS]}
    created = support.api(
        "POST",
        "/api/v2/projects",
        payload={**body, "start_now": True},
        token=support.operator_token(),
        headers={"Idempotency-Key": f"demo-plugplay:{support.now()}"},
    )
    campaign_id = str(created["open_campaign"]["campaign_id"])
    support.line("campaign_id", campaign_id)
    support.line("seeds", SEED_ADDRESS)

    support.section("2. the chain runs through agent/MCP: discover -> fingerprint -> http -> tls")
    ticks = 0

    def progress(document: dict[str, Any]) -> None:
        nonlocal ticks
        ticks += 1
        if ticks % 5 == 0:
            support.line(
                "status", document.get("status"), "|", (document.get("status_reason") or "-")
            )

    try:
        finished = support.wait_campaign(campaign_id, timeout_seconds=timeout, on_tick=progress)
    except support.DemoError as error:
        support.section("result")
        support.line(f"FAILED: {error}")
        return 1
    status = str(finished.get("status"))
    support.line("status", status, "|", finished.get("status_reason") or "-")
    connection = support.pg()
    try:
        evidence = _collect(connection, campaign_id)
    finally:
        connection.close()
    evidence["campaign"] = {
        "campaign_id": campaign_id,
        "status": status,
        "status_reason": finished.get("status_reason"),
        "objective": OBJECTIVE,
    }
    evidence["finished_at"] = support.now()
    _check(evidence, status)
    artifact = support.write_artifact(f"plugplay-{_stamp()}.json", evidence)
    support.section("evidence file")
    support.line(str(artifact))
    support.section("result")
    support.line("PASS - tlsx was added through the extension surface and ran the live chain")
    return 0


def _stack_check() -> None:
    stack = [item for item in support.processes() if item.alive]
    for name in ("api", "mcp", "m06", "m23"):
        support.require(
            any(item.name == name for item in stack),
            f"{name} is not running: run `make run-local` (workers and projector included) first",
        )
    if os.environ.get("AEGIS_WORKERS") == "0":
        support.fail("run-local was started with WORKERS=0, so no job can run")


def _capabilities() -> set[str]:
    document = support.api("GET", "/api/v2/capabilities", token=support.operator_token())
    items = document.get("items") if isinstance(document, dict) else document
    names: set[str] = set()
    for item in items or []:
        name = item.get("capability") if isinstance(item, dict) else None
        if name:
            names.add(str(name))
    return names


def _collect(connection: Any, campaign_id: str) -> dict[str, Any]:
    document: dict[str, Any] = {}

    support.section("3. job chain and the MCP decision behind each job (PostgreSQL)")
    document["jobs"] = support.rows(
        connection,
        """
        SELECT j.job_id, j.capability, j.provider, j.provider_version, j.status, j.created_at,
               (SELECT array_agg(d.depends_on_job_id::text) FROM job_dependency d
                 WHERE d.job_id = j.job_id) AS depends_on,
               pd.session_id, pd.proposed_by, pd.decision AS decision,
               pd.idempotency_key
          FROM scan_job j LEFT JOIN policy_decision pd ON pd.decision_id = j.decision_id
         WHERE j.campaign_id = %s ORDER BY j.created_at
        """,
        (campaign_id,),
    )
    for job in document["jobs"]:
        support.line(
            "job",
            job["capability"],
            job["provider"],
            job["provider_version"],
            job["status"],
            "depends_on=" + (",".join(str(item) for item in job["depends_on"] or []) or "-"),
            "session=" + (str(job["session_id"]) if job["session_id"] else "-"),
        )

    support.section("4. the TLS observations the new provider wrote (PostgreSQL)")
    document["tls"] = support.rows(
        connection,
        """
        SELECT a.asset_id, a.canonical_key, o.observation_id, o.predicate, o.value,
               o.observed_at, o.scan_id, j.provider, j.capability, en.evidence_id, en.sha256,
               en.size_bytes
          FROM observation o
          JOIN asset a ON a.asset_id = o.subject_asset_id
          JOIN scan_job j ON j.job_id = o.scan_id
          LEFT JOIN evidence en ON en.evidence_id = o.evidence_ids[1]
         WHERE o.campaign_id = %s AND o.predicate IN ('tls.certificate', 'tls.server')
         ORDER BY a.canonical_key, o.predicate
        """,
        (campaign_id,),
    )
    for row in document["tls"]:
        support.line(
            "observation",
            row["predicate"],
            "on",
            row["canonical_key"],
            "by",
            row["provider"],
            json.dumps(row["value"], sort_keys=True),
        )
        support.line(
            "evidence",
            str(row["evidence_id"]),
            "sha256=" + str(row["sha256"]),
            f"{row['size_bytes']} bytes",
        )

    support.section("5. the same observations in Neo4j (M23 projection)")
    subjects = sorted({str(row["canonical_key"]) for row in document["tls"]})
    document["neo4j"] = _neo4j(subjects)
    for row in document["neo4j"]:
        support.line(
            "neo4j observation", row["predicate"], "on", row["subject"], "|", row["summary"]
        )

    support.section("6. the API the UI reads (GET /assets/{id}/history, /graph)")
    # The UI's asset page: the service the new provider recorded on, not the application.
    tls_row = next((row for row in document["tls"] if row["provider"] == "tlsx"), None)
    asset_id = str(tls_row["asset_id"]) if tls_row else ""
    document["api"] = {"asset_id": asset_id}
    if asset_id:
        history = support.api(
            "GET", f"/api/v2/assets/{asset_id}/history", token=support.operator_token()
        )
        # The asset timeline is per asset, not per campaign (a shared lab asset appears in earlier
        # campaigns too), so the evidence for this run is the page filtered to this campaign's jobs.
        campaign_jobs = {str(job["job_id"]) for job in document["jobs"]}
        document["api"]["history"] = [
            {
                "predicate": item.get("predicate"),
                "value": item.get("value"),
                "capability": item.get("capability"),
                "provider": item.get("provider"),
                "scan_id": item.get("scan_id"),
            }
            for item in history.get("items") or []
            if item.get("predicate") in {"tls.certificate", "tls.server"}
            and str(item.get("scan_id")) in campaign_jobs
        ]
        for item in document["api"]["history"]:
            support.line(
                "api history",
                item["predicate"],
                "by",
                str(item["provider"]),
                json.dumps(item["value"], sort_keys=True),
            )
        graph = support.api(
            "GET",
            f"/api/v2/assets/{asset_id}/graph?campaign_id={campaign_id}",
            token=support.operator_token(),
        )
        document["api"]["graph"] = {
            "nodes": len(graph.get("nodes") or []),
            "edges": len(graph.get("edges") or []),
            "truncated": graph.get("truncated"),
        }
        support.line("api graph", json.dumps(document["api"]["graph"], sort_keys=True))
    return document


def _neo4j(subjects: list[str]) -> list[dict[str, Any]]:
    """`tls.*` `:Observation` nodes for the campaign's TLS services, read one column at a time.

    `cypher-shell --format plain` joins columns with `|`, so every attribute is its own query and
    the lists are zipped (they share their ORDER BY) - the same rule the other demos follow.
    """
    scope = (
        "MATCH (o:Observation) WHERE o.subject IN $subjects"
        " AND o.predicate IN ['tls.certificate', 'tls.server']"
        " RETURN {field} AS entry ORDER BY o.subject, o.predicate"
    )

    def column(expression: str) -> list[str]:
        return [
            str(row["entry"])
            for row in support.neo4j_query(scope.format(field=expression), subjects=subjects)
        ]

    predicates = column("o.predicate")
    found = column("o.subject")
    summaries = column("coalesce(o.value_summary, '')")
    return [
        {"predicate": predicate, "subject": subject, "summary": summary}
        for predicate, subject, summary in zip(predicates, found, summaries, strict=True)
    ]


def _check(evidence: dict[str, Any], status: str) -> None:
    support.section("checks")
    support.require(
        status == "COMPLETED",
        f"the campaign ended {status}, not COMPLETED (logs in .local/m02-*.log)",
    )
    statuses = {(str(job["capability"]), str(job["status"])) for job in evidence["jobs"]}
    capabilities = {capability for capability, _ in statuses}
    for capability in (DISCOVER, FINGERPRINT, PROBE_HTTP, TLS_FINGERPRINT):
        support.require(capability in capabilities, f"no {capability} job ran in the campaign")
        support.require(
            (capability, "SUCCEEDED") in statuses,
            f"{capability} did not succeed: {sorted(statuses)}",
        )
    tls_job = next((job for job in evidence["jobs"] if job["capability"] == TLS_FINGERPRINT), None)
    support.require(tls_job is not None, "the tls.fingerprint job is missing")
    tls_job = tls_job or {}
    support.require(tls_job.get("provider") == "tlsx", f"provider is {tls_job.get('provider')!r}")
    support.require(
        tls_job.get("provider_version") == "v1.2.2",
        f"provider version is {tls_job.get('provider_version')!r}",
    )
    # The plugin contract: every job came from an MCP `tools/call` an agent session proposed, and
    # M05 accepted it. A job without a decision did not go through the agent path.
    support.require(
        tls_job.get("decision") == "approved" and tls_job.get("session_id"),
        "the tls.fingerprint job has no approved M05 decision from an agent session",
    )
    support.require(
        tls_job.get("depends_on"),
        "the tls.fingerprint job has no dependency edge (it must follow the http probe)",
    )

    tls = evidence["tls"]
    # Two producers answer: the HTTP probe records the certificate on the application it found
    # (`tls.certificate` on app:https://…), and the new provider records it on the service plus the
    # negotiated session. The checks below are about the new provider's rows; the HTTP probe's row
    # is corroboration (same certificate, an independent tool and evidence file).
    certificates = [
        row for row in tls if row["predicate"] == "tls.certificate" and row["provider"] == "tlsx"
    ]
    sessions = [
        row for row in tls if row["predicate"] == "tls.server" and row["provider"] == "tlsx"
    ]
    support.require(certificates, "tlsx recorded no tls.certificate observation")
    support.require(sessions, "tlsx recorded no tls.server observation")
    support.require(
        {str(row["canonical_key"]) for row in certificates} == {EXPECTED_SERVICE},
        f"tlsx TLS observations are about "
        f"{sorted({str(row['canonical_key']) for row in certificates})}",
    )
    app_certificates = [
        row
        for row in tls
        if row["predicate"] == "tls.certificate"
        and row["provider"] == "httpx"
        and str(row["canonical_key"]).startswith("app:https://")
    ]
    support.require(
        app_certificates,
        "the HTTP probe recorded no application-level tls.certificate for the same endpoint",
    )
    certificate = certificates[0]["value"]
    support.require(
        certificate.get("subject_cn") == EXPECTED_CN,
        f"certificate subject_cn is {certificate.get('subject_cn')!r}, expected {EXPECTED_CN!r}",
    )
    support.require(
        certificate.get("sans") == [EXPECTED_CN],
        f"certificate SANs are {certificate.get('sans')!r}",
    )
    support.require(
        certificate.get("issuer") == EXPECTED_ISSUER,
        f"certificate issuer is {certificate.get('issuer')!r}, expected {EXPECTED_ISSUER!r}",
    )
    support.require(
        len(str(certificate.get("sha256") or "")) == 64,
        f"certificate sha256 is {certificate.get('sha256')!r}",
    )
    support.require(
        certificates[0]["sha256"] and certificates[0]["size_bytes"],
        "the tls.certificate observation carries no stored raw evidence",
    )
    support.require(
        (sessions[0]["value"] or {}).get("tls_version")
        in {"ssl30", "tls10", "tls11", "tls12", "tls13"},
        f"tls.server version is {(sessions[0]['value'] or {}).get('tls_version')!r}",
    )
    support.require(
        (app_certificates[0]["value"] or {}).get("sha256") == certificate.get("sha256"),
        "the HTTP probe and the new provider recorded different certificate fingerprints",
    )
    support.require(
        app_certificates[0]["sha256"] != certificates[0]["sha256"],
        "the two producers stored the same raw evidence file; they must be independent runs",
    )
    # `tls.certificate` is `graph: true` in the predicate registry, so it must appear in Neo4j;
    # `tls.server` is not projected on purpose (it is a session detail, read from PostgreSQL).
    neo4j = {(row["predicate"], row["subject"]) for row in evidence["neo4j"]}
    expected = {
        (row["predicate"], str(row["canonical_key"]))
        for row in tls
        if row["predicate"] == "tls.certificate"
    }
    support.require(
        neo4j == expected,
        f"Neo4j :Observation nodes differ from PostgreSQL: pg-only={sorted(expected - neo4j)} "
        f"neo4j-only={sorted(neo4j - expected)}",
    )
    api_history = {
        (item["predicate"], item["provider"]) for item in evidence["api"].get("history") or []
    }
    support.require(
        {("tls.certificate", "tlsx"), ("tls.server", "tlsx")} <= api_history,
        f"GET /assets/{{id}}/history does not return the new provider's observations: "
        f"{sorted(api_history)}",
    )
    support.require(
        (evidence["api"].get("graph") or {}).get("nodes"),
        "GET /assets/{id}/graph returned no nodes for the TLS service",
    )


def _stamp() -> str:
    return support.now().replace(":", "").replace("-", "").split(".")[0]


if __name__ == "__main__":
    sys.exit(main())
