"""The frozen G2.4 soak workload: every campaign body, the honesty canaries and the cadence math.

`scripts/soak/g24.py` is the only writer; this module is pure (no I/O) so a test can hash it and
prove the pilot and the 7-day run used the same bodies. Change anything here and the workload
fingerprint changes - which is exactly what "freezing the workload" means (item 120 §5).

Two lanes plus the pilot's live window:

* `bulk` - the full lab discovery chain on the authorized zone. The scripted policy
  (`aegis.m03_agent.fake_policy`) turns this objective into one job per capability and one stop
  decision: 6 jobs / 7 steps per campaign (enumerate, resolve, discover, fingerprint, probe, tls).
* `honesty` - one campaign in `HONESTY_EVERY` cycles three deterministic canaries whose *expected*
  outcome is a truthful non-success: an empty address, an image digest the local store cannot have,
  and a target the campaign's own policy denies. They make "the UI shows errors and empty results
  honestly" measurable instead of assumed.
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any

#: Bumped when the workload's meaning changes (not for comments or formatting).
RUN_VERSION = "g24-v1"

ZONE = "lab.aegis.test"
#: In the lab subnet (10.114.53.0/24) with no container behind it: a scan that finds nothing.
EMPTY_ADDRESS = "10.114.53.250"
#: A real lab service address; the denied-target canary puts it on the campaign's own denylist.
DENIED_ADDRESS = "10.114.53.211"
#: A syntactically valid digest no local image store holds (`podman save` cannot find it).
MISSING_IMAGE = "sha256:" + "0" * 64

#: The full chain: the scripted policy reads these words (`fake_policy.SERVICE_OBJECTIVE_HINTS`,
#: `TLS_OBJECTIVE_HINTS`), a live model reads the same objective verbatim.
FULL_OBJECTIVE = (
    "Enumerate the subdomains of the authorized lab zone, resolve the names the enumeration found, "
    "then discover which ports and services those addresses expose, fingerprint every open service, "
    "probe the HTTP services and read the TLS certificate of every https service, so each address "
    "is linked to the services and certificates behind it"
)
SERVICES_OBJECTIVE = (
    "Discover which ports and services the authorized lab addresses expose, so every address is "
    "linked to the services behind it"
)
ARTIFACT_OBJECTIVE = (
    "Analyse the operator-supplied image digest: read its SBOM and match the installed packages "
    "against the offline vulnerability databases, without running the image"
)

#: `max_agent_sessions` is unset by default and the chain needs 7 planning sessions (item 111 made
#: the cap count planning sessions only). No token/cost ceiling: an unset ceiling is unbounded for
#: the scripted client, and the bulk stack runs with `AEGIS_SESSION_LIVE_MODEL=0`, so severity
#: assessments take the honest UNRATED/`DEPENDENCY_MISSING` path and spend nothing.
POLICY: dict[str, Any] = {
    "network_profile": "lab",
    "max_parallel_jobs": 2,
    "max_duration_hours": 1,
    "rate_limits": {"requests_per_second_per_host": 5},
    "budget": {"max_jobs": 20, "max_agent_sessions": 20, "idle_cycles_before_pause": 3},
}
#: The live window's campaigns: the same body with a per-campaign ceiling, so spend is bounded
#: regardless of how many findings appear (planning and severity draw on the same budget).
#: One planning call sends the whole ~23k-token context and a live lab campaign needs 7 of them, so
#: a 30k ceiling exhausted the budget after two sessions in the first probe. 250k leaves room for
#: the seven decisions plus a few severity assessments; the USD ceiling is the real bound.
LIVE_POLICY: dict[str, Any] = {
    **POLICY,
    "budget": {
        **POLICY["budget"],
        "max_llm_tokens": 250_000,
        "max_llm_cost_usd": 0.05,
    },
}

#: The gate is 10,000 steps over 7x24 h; the driver aims slightly past it so rounding cannot miss.
GATE_STEPS = 10_000
TARGET_STEPS = 10_800
HARD_STOP_STEPS = 10_500
#: What one campaign costs in steps today (`6 jobs + 1 stop`); only the starting value - the driver
#: re-measures it from the database and the control loop self-corrects.
STEPS_PER_CAMPAIGN_INITIAL = 7
INTERVAL_MIN_SECONDS = 240.0
INTERVAL_MAX_SECONDS = 900.0
MAX_ACTIVE_CAMPAIGNS = 2
#: Every Nth campaign is a canary; the three kinds cycle in this order.
HONESTY_EVERY = 40
CANARY_KINDS = ("empty", "missing-input", "denied-target")
#: A campaign still open after this long is cancelled through the operator API and recorded as a
#: run failure (the gate is "no stuck states", not "the driver cleans up").
CAMPAIGN_TIMEOUT_SECONDS = 1_200.0
#: The live window: a bounded number of live-model campaigns at the start of the pilot, and the
#: measured spend at which it stops even if the budgeted campaigns are not finished.
LIVE_CAMPAIGNS = 6
LIVE_SPEND_CAP_USD = 0.30
#: The plan horizon (the 7-day gate) is what paces campaigns, even when a pilot stops after 24 h.
PACE_HORIZON_SECONDS = 7 * 24 * 3600.0
DRAIN_SECONDS = 6 * 3600.0
PILOT_DRAIN_SECONDS = 2 * 3600.0


def canary_kind(index: int) -> str | None:
    """The canary kind for a bulk index, or None when this index is an ordinary campaign."""
    if index <= 0 or index % HONESTY_EVERY != 0:
        return None
    round_number = index // HONESTY_EVERY
    return CANARY_KINDS[(round_number - 1) % len(CANARY_KINDS)]


def campaign_for(
    index: int,
    *,
    run_id: str,
    live: bool = False,
) -> dict[str, Any]:
    """The campaign body for one index: deterministic in (run_id, index), never in the clock.

    An `Idempotency-Key` derived from the same pair means a driver restart re-POSTs the identical
    request and gets the API's replay instead of a second campaign.
    """
    canary = None if live else canary_kind(index)
    lane = "live" if live else ("honesty" if canary else "bulk")
    # Contract: label values are strings (`campaign-create.v2` labels), so the index is carried as
    # text and compared as text in the checks.
    labels: dict[str, Any] = {"soak_run": run_id, "index": str(index), "lane": lane}
    if canary:
        labels["canary"] = canary
    body: dict[str, Any] = {
        "name": f"g24 {run_id} #{index} {lane}",
        "labels": labels,
    }
    if canary == "empty":
        body["targets"] = {"ips": [EMPTY_ADDRESS]}
        body["objective"] = SERVICES_OBJECTIVE
        body["policy"] = dict(POLICY)
    elif canary == "missing-input":
        body["targets"] = {"images": [MISSING_IMAGE]}
        body["objective"] = ARTIFACT_OBJECTIVE
        body["policy"] = dict(POLICY)
    elif canary == "denied-target":
        body["targets"] = {"ips": [DENIED_ADDRESS]}
        body["objective"] = SERVICES_OBJECTIVE
        body["policy"] = {
            **POLICY,
            # Both spellings: the cap check compares raw target strings, which may carry the
            # `ip:` canonical prefix or not (`m05_registry.caps._denied_target`).
            "target_denylist": [DENIED_ADDRESS, f"ip:{DENIED_ADDRESS}"],
        }
    else:
        body["targets"] = {"domains": [ZONE]}
        body["objective"] = FULL_OBJECTIVE
        body["policy"] = dict(LIVE_POLICY) if live else dict(POLICY)
    return body


def idempotency_key(run_id: str, index: int) -> str:
    """The run id already carries the `g24-` prefix (e.g. `g24-pilot`)."""
    return f"{run_id}-{index}"


def frozen_document() -> dict[str, Any]:
    """The part of this module the run is bound to; its hash goes in the manifest."""
    return {
        "run_version": RUN_VERSION,
        "zone": ZONE,
        "empty_address": EMPTY_ADDRESS,
        "denied_address": DENIED_ADDRESS,
        "missing_image": MISSING_IMAGE,
        "objectives": {
            "full": FULL_OBJECTIVE,
            "services": SERVICES_OBJECTIVE,
            "artifact": ARTIFACT_OBJECTIVE,
        },
        "policy": POLICY,
        "live_policy": LIVE_POLICY,
        "gate_steps": GATE_STEPS,
        "target_steps": TARGET_STEPS,
        "hard_stop_steps": HARD_STOP_STEPS,
        "honesty_every": HONESTY_EVERY,
        "canary_kinds": list(CANARY_KINDS),
        "max_active": MAX_ACTIVE_CAMPAIGNS,
        "interval_seconds": [INTERVAL_MIN_SECONDS, INTERVAL_MAX_SECONDS],
        "campaign_timeout_seconds": CAMPAIGN_TIMEOUT_SECONDS,
        "live_campaigns": LIVE_CAMPAIGNS,
        "live_spend_cap_usd": LIVE_SPEND_CAP_USD,
        "pace_horizon_seconds": PACE_HORIZON_SECONDS,
    }


def fingerprint() -> str:
    document = json.dumps(frozen_document(), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(document.encode("utf-8")).hexdigest()


def interval_seconds(
    *,
    steps_done: int,
    steps_per_campaign: float,
    pace_deadline: float,
    drain_seconds: float,
    now: float,
) -> float:
    """Seconds to wait between campaign creations so the horizon lands on `TARGET_STEPS`.

    The rate is derived from what is left, never from a constant: a chain that turns out to take 5
    steps per campaign gets a shorter interval, one that takes 9 a longer one. Creation stops
    `drain_seconds` before the horizon so the queue empties inside the window.
    """
    remaining = max(0.0, TARGET_STEPS - steps_done)
    campaigns_left = max(1.0, math.ceil(remaining / max(1.0, steps_per_campaign)))
    window = max(1.0, pace_deadline - drain_seconds - now)
    interval = window / campaigns_left
    return min(INTERVAL_MAX_SECONDS, max(INTERVAL_MIN_SECONDS, interval))
