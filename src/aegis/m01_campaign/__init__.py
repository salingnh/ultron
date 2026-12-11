"""M01: campaign, its seed targets and its RoE snapshots (C02/G5, C06 actions).

The API layer (`aegis.m26_api.campaigns`) owns HTTP, identity and idempotency; this
package owns the rows. Nothing here imports FastAPI, so the module can be driven by
a worker, a CLI or a test without an app.
"""

from __future__ import annotations

from .audit import record_audit
from .campaigns import CreatedCampaign, create_campaign, get_campaign, list_campaigns, timestamp
from .errors import (
    CampaignNotFound,
    CampaignPolicyDenied,
    CampaignStateConflict,
    CampaignStoreError,
    ProjectNotFound,
    ProjectRuleConflict,
)
from .ids import new_id, uuid7
from .policy import adopt_policy
from .project_diff import diff_project_campaigns
from .projects import (
    close_project,
    create_project,
    get_project,
    list_project_campaigns,
    list_projects,
    pause_project,
    preview_project_schedule,
    resume_project,
    schedule_next_fires,
    start_project_campaign,
    update_project,
    update_project_policy,
    update_project_schedule,
    update_project_targets,
)
from .status import ACTIONS, change_status
from .targets import (
    NORM_VERSION,
    SEED_ARRAY_KINDS,
    SeedIdentityError,
    SeedTarget,
    insert_seeds,
    seed_canonical_key,
    seed_targets,
)

__all__ = [
    "ACTIONS",
    "CampaignNotFound",
    "CampaignPolicyDenied",
    "CampaignStateConflict",
    "CampaignStoreError",
    "CreatedCampaign",
    "NORM_VERSION",
    "ProjectNotFound",
    "ProjectRuleConflict",
    "SEED_ARRAY_KINDS",
    "SeedIdentityError",
    "SeedTarget",
    "adopt_policy",
    "change_status",
    "close_project",
    "create_campaign",
    "create_project",
    "diff_project_campaigns",
    "get_campaign",
    "get_project",
    "insert_seeds",
    "list_campaigns",
    "list_project_campaigns",
    "list_projects",
    "new_id",
    "pause_project",
    "preview_project_schedule",
    "record_audit",
    "resume_project",
    "schedule_next_fires",
    "seed_canonical_key",
    "seed_targets",
    "start_project_campaign",
    "timestamp",
    "update_project",
    "update_project_policy",
    "update_project_schedule",
    "update_project_targets",
    "uuid7",
]
