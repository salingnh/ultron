"""The G2.4 soak workload is frozen, deterministic and dangerous only on the lab (item 120).

The driver's promise to the gate is that the pilot and the 7-day run measured the *same* workload
and that a restart cannot create a second campaign. Both are properties of pure functions here, so
they are testable without a stack.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SOAK = REPO / "scripts" / "soak"


def load(name: str) -> Any:
    path = SOAK / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"soak_{name}_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


workload = load("workload")


def test_every_seed_target_is_the_authorized_lab() -> None:
    addresses = {workload.EMPTY_ADDRESS, workload.DENIED_ADDRESS}
    assert all(address.startswith("10.114.53.") for address in addresses)
    assert workload.ZONE == "lab.aegis.test"
    # The image canary is a digest the local store cannot hold, never a registry reference.
    assert workload.MISSING_IMAGE.startswith("sha256:")
    assert len(workload.MISSING_IMAGE) == len("sha256:") + 64


def test_campaign_bodies_are_deterministic_and_labelled() -> None:
    first = workload.campaign_for(3, run_id="g24-x")
    again = workload.campaign_for(3, run_id="g24-x")
    other_run = workload.campaign_for(3, run_id="g24-y")
    assert first == again
    assert first != other_run
    assert first["labels"]["soak_run"] == "g24-x"
    assert first["labels"]["lane"] == "bulk"
    # `campaign-create.v2` labels are strings; the index is carried as text on purpose.
    assert all(isinstance(value, str) for value in first["labels"].values())
    assert first["targets"] == {"domains": [workload.ZONE]}
    assert first["policy"]["network_profile"] == "lab"
    # The chain needs 7 planning sessions; the cap must not refuse it (item 111).
    assert first["policy"]["budget"]["max_agent_sessions"] >= 7


def test_live_campaigns_are_capped_and_canary_free() -> None:
    live = workload.campaign_for(-1, run_id="g24-x", live=True)
    assert live["labels"]["lane"] == "live"
    assert "canary" not in live["labels"]
    assert live["policy"]["budget"]["max_llm_cost_usd"] > 0
    assert live["policy"]["budget"]["max_llm_tokens"] > 0


def test_canaries_cycle_and_are_the_only_non_bulk_lane() -> None:
    kinds = [workload.canary_kind(index) for index in range(1, workload.HONESTY_EVERY * 4)]
    assert kinds.count(None) == len(kinds) - 3
    assert [kind for kind in kinds if kind] == list(workload.CANARY_KINDS)
    for index, kind in enumerate(kinds, start=1):
        if kind is None:
            continue
        body = workload.campaign_for(index, run_id="g24-x")
        assert body["labels"]["canary"] == kind
        assert body["labels"]["lane"] == "honesty"
    blocked = workload.campaign_for(workload.HONESTY_EVERY * 3, run_id="g24-x")
    assert blocked["policy"]["scope_exclusions"]["hosts"]


def test_idempotency_key_is_stable_per_run_and_index() -> None:
    assert workload.idempotency_key("g24-pilot", 17) == "g24-pilot-17"
    assert workload.idempotency_key("g24-pilot", 17) == workload.idempotency_key("g24-pilot", 17)
    assert workload.idempotency_key("g24-pilot", 17) != workload.idempotency_key("g24-pilot", 18)


def test_fingerprint_covers_the_frozen_document() -> None:
    document = workload.frozen_document()
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
    assert workload.fingerprint() == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert workload.fingerprint() == workload.fingerprint()
    # The gate and the target are part of what was frozen; a silent edit here is a different run.
    assert document["gate_steps"] == 10_000
    assert document["target_steps"] > document["gate_steps"]


def test_interval_lands_the_horizon_on_the_target() -> None:
    now = 1_000.0
    horizon = now + workload.PACE_HORIZON_SECONDS
    interval = workload.interval_seconds(
        steps_done=0,
        steps_per_campaign=float(workload.STEPS_PER_CAMPAIGN_INITIAL),
        pace_deadline=horizon,
        drain_seconds=workload.DRAIN_SECONDS,
        now=now,
    )
    campaigns = (horizon - workload.DRAIN_SECONDS - now) / interval
    steps = campaigns * workload.STEPS_PER_CAMPAIGN_INITIAL
    assert 0.95 * workload.TARGET_STEPS <= steps <= 1.05 * workload.TARGET_STEPS
    # Clamped at both ends: a slow chain must not starve the lab, a fast one must not flood it.
    assert workload.INTERVAL_MIN_SECONDS <= interval <= workload.INTERVAL_MAX_SECONDS
    tiny = workload.interval_seconds(
        steps_done=0, steps_per_campaign=1.0, pace_deadline=now + 60, drain_seconds=0, now=now
    )
    assert tiny == workload.INTERVAL_MIN_SECONDS
    huge = workload.interval_seconds(
        steps_done=0,
        steps_per_campaign=500.0,
        pace_deadline=now + 10**9,
        drain_seconds=0,
        now=now,
    )
    assert huge == workload.INTERVAL_MAX_SECONDS
