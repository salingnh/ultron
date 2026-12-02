"""M01 policy snapshots: adopting a new RoE never edits the previous row.

`POST /campaigns/{id}/policy` appends one `policy_snapshot` row with a fresh
`roe-<n>` version (allocated by the database) and then promotes it as the
campaign's `current_policy_version`. The old snapshot stays byte-identical: 0009
forbids rewriting history and the adopt is the *only* way `current_policy_version`
moves. The reason for the change has no column of its own by contract, so it is
recorded in the audit row of the same transaction.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from aegis.common.target_authorization import TargetBinder

from .audit import record_audit
from .errors import CampaignNotFound, CampaignStateConflict
from .internet import check_internet_targets
from .targets import SeedTarget

__all__ = ["TERMINAL_STATUSES", "adopt_policy"]

#: A campaign whose work has ended cannot change its execution configuration.
TERMINAL_STATUSES = frozenset({"COMPLETED", "FAILED", "CANCELLED"})


def adopt_policy(
    connection: psycopg.Connection[Any],
    *,
    campaign_id: str,
    policy: Mapping[str, Any],
    reason: str,
    actor: Mapping[str, Any],
    trace_id: str,
    binder: TargetBinder | None = None,
) -> str:
    """Append a policy snapshot and adopt it; returns the new `roe-<n>` version.

    The new RoE must authorize the campaign's existing seeds before it is written: adopting an
    internet policy whose `authorized_suffixes` exclude a seed (or adding the internet profile to a
    lab campaign) raises `CampaignPolicyDenied` and leaves the current snapshot untouched, so a
    campaign can never silently lose the authorization its running jobs are signed under.
    """
    # A FOR UPDATE lock on the campaign row is the serialisation point of concurrent
    # adoptions and of pause/resume/cancel: the version read below cannot go stale.
    row = connection.execute(
        """
        SELECT current_policy_version, status, scope_id
          FROM aegis.campaign
         WHERE campaign_id = %s
           FOR UPDATE
        """,
        (campaign_id,),
    ).fetchone()
    if row is None:
        raise CampaignNotFound(campaign_id)
    previous = str(row["current_policy_version"])
    status = str(row["status"])
    if status in TERMINAL_STATUSES:
        raise CampaignStateConflict(
            campaign_id,
            "adopt a policy",
            status,
            "an ended campaign keeps its last policy snapshot",
        )

    check_internet_targets(
        seeds=_campaign_seeds(connection, str(row["scope_id"])),
        policy=policy,
        binder=binder,
        field="/policy",
    )

    next_version = connection.execute(
        "SELECT aegis.next_policy_version() AS policy_version"
    ).fetchone()
    if next_version is None:  # pragma: no cover - the SQL function always returns a row
        raise RuntimeError("aegis.next_policy_version() returned no row")
    version = str(next_version["policy_version"])
    connection.execute(
        """
        INSERT INTO aegis.policy_snapshot
          (policy_version, campaign_id, policy, policy_hash, created_by)
        VALUES (%s, %s, %s, aegis.policy_hash(%s), %s)
        """,
        (version, campaign_id, Jsonb(dict(policy)), Jsonb(dict(policy)), Jsonb(dict(actor))),
    )
    connection.execute(
        "UPDATE aegis.campaign SET current_policy_version = %s WHERE campaign_id = %s",
        (version, campaign_id),
    )
    record_audit(
        connection,
        actor=actor,
        action="campaign.policy_adopt",
        trace_id=trace_id,
        campaign_id=campaign_id,
        policy_version=version,
        details={
            "previous_policy_version": previous,
            "policy_version": version,
            "reason": reason,
        },
    )
    return version


def _campaign_seeds(connection: psycopg.Connection[Any], scope_id: str) -> list[SeedTarget]:
    """The campaign's seeds as the authorization check reads them (kind + raw value)."""
    rows = connection.execute(
        """
        SELECT kind, raw_value
          FROM aegis.campaign_target
         WHERE scope_id = %s
         ORDER BY created_at, target_id
        """,
        (scope_id,),
    ).fetchall()
    # The M26 request connection is `dict_row`; address the columns by name, never by unpacking.
    return [SeedTarget(str(row["kind"]), str(row["raw_value"]), None) for row in rows]
