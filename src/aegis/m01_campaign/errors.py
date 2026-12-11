"""Typed M01 failures; the M26 router maps them onto `error.v2` (no FastAPI import here)."""

from __future__ import annotations

__all__ = [
    "CampaignNotFound",
    "CampaignPolicyDenied",
    "CampaignStateConflict",
    "CampaignStoreError",
    "ProjectNotFound",
    "ProjectRuleConflict",
]


class CampaignStoreError(RuntimeError):
    """Base class for M01 domain failures that are not "not found"."""


class CampaignNotFound(LookupError):
    """The campaign id does not exist (404)."""


class ProjectNotFound(LookupError):
    """The project id does not exist (404)."""


class ProjectRuleConflict(CampaignStoreError):
    """Project state prevents the requested mutation (409 INPUT_INVALID with `rule`)."""

    def __init__(
        self, project_id: str, rule: str, detail: str, *, field: str | None = None
    ) -> None:
        self.project_id = project_id
        self.rule = rule
        self.detail = detail
        self.field = field
        super().__init__(f"project {project_id} refused ({rule}): {detail}")


class CampaignPolicyDenied(CampaignStoreError):
    """The campaign (or the RoE change) is refused before any row is written (403).

    `rule` is the shared target-authorization rule (`aegis.common.target_authorization`), the same
    string M05 records on a `policy.denied.v2`; M26 answers it as `error.v2` `POLICY_DENIED`.
    """

    def __init__(self, rule: str, message: str, *, field: str | None = None) -> None:
        self.rule = rule
        self.message = message
        self.field = field
        super().__init__(message)


class CampaignStateConflict(CampaignStoreError):
    """The action is not allowed in the campaign's current state (409)."""

    def __init__(self, campaign_id: str, action: str, status: str, detail: str) -> None:
        self.campaign_id = campaign_id
        self.action = action
        self.status = status
        self.detail = detail
        super().__init__(f"campaign {campaign_id} cannot {action} while {status}: {detail}")
