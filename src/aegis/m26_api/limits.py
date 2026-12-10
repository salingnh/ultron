"""`GET /api/v2/limits` - the fixed caps the backend enforces, for the operator to see.

Every value is read from the constant the enforcing module uses, so the UI hard-codes nothing and
this read model cannot drift from the behaviour. Per-campaign caps (RoE, budget) are on the
campaign; the values signed for one job are `effective_limits` on the job.

Contract: `contracts/api/openapi.v2.yaml` -> `getPlatformLimits`.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response

from aegis import validation
from aegis.common.service_names import MAX_SERVICE_NAMES
from aegis.common.target_authorization import AUTHORIZATION_RULES
from aegis.m03_agent.config import MAX_STEPS
from aegis.m03_agent.context import MAX_OBSERVATIONS, MAX_SERVICES
from aegis.m03_agent.surface import MAX_SURFACE
from aegis.m05_registry import caps
from aegis.m05_registry.service import MAX_JOB_LIMITATIONS
from aegis.m06_runner.authorization import MAX_SUFFIXES
from aegis.m26_api.errors import ApiError
from aegis.m26_api.operator import Principal, require_principal
from aegis.m26_api.registry import RouterRegistry
from aegis.m26_api.tracing import TRACEPARENT_HEADER, current_trace_id, traceparent

__all__ = ["LIMITS_OPERATIONS", "platform_limits", "register", "router"]

#: Operations this router implements; the conformance test compares it with the contract.
LIMITS_OPERATIONS = ("getPlatformLimits",)

API_PREFIX = "/api/v2"
LIMITS_SCHEMA = "campaign/platform-limits.v2.schema.json"
ERROR_401 = {"description": "Lỗi chuẩn (error.v2): thiếu hoặc sai operator token"}

router = APIRouter(tags=["campaigns"])


def platform_limits() -> dict[str, Any]:
    """The `platform-limits.v2` document."""
    return {
        "campaign_target_budget": {
            "max_addresses": caps.MAX_CAMPAIGN_TARGET_ADDRESSES,
            "max_prefixes": caps.MAX_CAMPAIGN_TARGET_PREFIXES,
            "ipv4_prefix_length": caps.IPV4_PREFIX_LENGTH,
            "ipv6_prefix_length": caps.IPV6_PREFIX_LENGTH,
        },
        "agent_session": {"max_steps": MAX_STEPS},
        "decision_context": {
            "max_observations": MAX_OBSERVATIONS,
            "max_services": MAX_SERVICES,
            "max_surface_assets": MAX_SURFACE,
            "max_service_names": MAX_SERVICE_NAMES,
        },
        "target_authorization": {
            "max_authorized_suffixes": MAX_SUFFIXES,
            "rules": [
                {"rule": rule, "enforced_at": list(stages)} for rule, stages in AUTHORIZATION_RULES
            ],
        },
        "coverage": {"max_limitations_per_job": MAX_JOB_LIMITATIONS},
    }


@router.get(
    "/limits",
    operation_id="getPlatformLimits",
    summary="Trần cố định backend đang cưỡng chế và luật ủy quyền mục tiêu",
    responses={401: ERROR_401},
)
def get_platform_limits(
    request: Request,
    response: Response,
    principal: Annotated[Principal, Depends(require_principal)],
) -> dict[str, Any]:
    """Fixed platform caps and the target authorization rules."""
    response.headers[TRACEPARENT_HEADER] = traceparent(current_trace_id(request))
    document = platform_limits()
    try:
        validation.validate(LIMITS_SCHEMA, document)
    except validation.ContractViolation as error:
        raise ApiError(
            500, "INTERNAL_ERROR", f"platform limits violate contract: {error}"
        ) from error
    return document


def register(registry: RouterRegistry, *, prefix: str = "") -> Any:
    """Mount the limits router on the app registry (called by `main.build_registry`)."""
    return registry.register("limits", router, prefix=prefix or API_PREFIX)
