"""One definition of "a planning session" - what `budget.max_agent_sessions` counts (item 111).

`agent_session` holds two kinds of row:

* an **M03 planning session**: the agent's plan/act cycle, which always carries the `objective_id`
  it plans for (`m03_agent.store` derives it from the campaign objective);
* an **M20 severity-assessment session**: the provenance row of one model call that rated (or
  refused to rate) one finding. It is created by `m20_vuln.severity._open_session`, has no objective
  and is bounded by the campaign's token/cost budget, not by the planning-session cap.

The RoE says `max_agent_sessions` limits planning sessions (`roe-policy.v2`, owner wording
2026-11-30: "giới hạn số phiên lập kế hoạch của agent; phiên chấm mức nghiêm trọng không tính, chúng
bị giới hạn bởi ngân sách token/chi phí"). Two places count them - M03's enforcement
(`m03_agent.store.PostgresAgentSessionStore.open`) and M01's read model (`m01_campaign.campaigns`) -
and both must count the same rows, so the predicate lives here and nowhere else. A test asserts both
query builders still embed it: a copy pasted into either place fails that test.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import psycopg

__all__ = ["PLANNING_SESSION", "count_planning_sessions", "planning_sessions"]

#: The single definition: a row of `agent_session` that counts against `max_agent_sessions`.
PLANNING_SESSION = "objective_id IS NOT NULL"


def planning_sessions(alias: str = "") -> str:
    """The predicate for a query, with an optional table alias (`"s."`).

    Interpolated into SQL text, never a parameter: it is a constant of this module, not user data.
    """
    return f"{alias}{PLANNING_SESSION}"


def count_planning_sessions(connection: psycopg.Connection[Any], campaign_id: str) -> int:
    """How many planning sessions the campaign has used (the number the cap is compared with)."""
    row = connection.execute(
        f"SELECT count(*) AS n FROM agent_session WHERE campaign_id = %s AND {planning_sessions()}",
        (campaign_id,),
    ).fetchone()
    if row is None:
        return 0
    return int(row["n"] if isinstance(row, Mapping) else row[0])
