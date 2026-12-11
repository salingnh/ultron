"""M26 project REST (item 297 PR B): long-lived projects, versioned config, and runs."""

from __future__ import annotations

import base64
import binascii
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, Header, Query, Request, Response
from fastapi import status as http_status

from aegis import validation
from aegis.common.target_authorization import TargetBinder
from aegis.contracts_gen.project import project_v2_schema
from aegis.m01_campaign import (
    CampaignPolicyDenied,
    ProjectNotFound,
    ProjectRuleConflict,
    close_project,
    create_project,
    diff_project_campaigns,
    get_project,
    list_project_campaigns,
    list_projects,
    pause_project,
    preview_project_schedule,
    resume_project,
    start_project_campaign,
    timestamp,
    update_project,
    update_project_policy,
    update_project_schedule,
    update_project_targets,
)
from aegis.m01_campaign.project_stats import project_stats
from aegis.m26_api.db import ConnectionDep
from aegis.m26_api.errors import INPUT_INVALID, ApiError
from aegis.m26_api.idempotency import IdempotencyConflict, lock_key, replay, request_hash, store
from aegis.m26_api.operator import Principal, require_principal
from aegis.m26_api.progress import campaign_progress
from aegis.m26_api.registry import RouterEntry, RouterRegistry
from aegis.m26_api.tracing import TRACEPARENT_HEADER, current_trace_id, traceparent

__all__ = ["PROJECT_OPERATIONS", "register", "router"]

PROJECT_CREATE = "project/project-create.v2.schema.json"
PROJECT_UPDATE = "project/project-update.v2.schema.json"
PROJECT_READ = "project/project.v2.schema.json"
PROJECT_SCHEDULE = "project/project-schedule.v2.schema.json"
PROJECT_DIFF = "project/project-diff.v2.schema.json"
CAMPAIGN_READ = "campaign/campaign.v2.schema.json"
ROE_POLICY = "campaign/roe-policy.v2.schema.json"
TARGETS_REF = "campaign/campaign-create.v2.schema.json#/$defs/Targets"
ID_REFERENCE = "common/ids.v2.schema.json#/$defs/Id"

IDEMPOTENT_REPLAYED = "Idempotent-Replayed"
API_PREFIX = "/api/v2"

PROJECT_OPERATIONS = (
    "createProject",
    "listProjects",
    "getProject",
    "updateProject",
    "updateProjectTargets",
    "updateProjectPolicy",
    "updateProjectSchedule",
    "previewProjectSchedule",
    "pauseProject",
    "resumeProject",
    "closeProject",
    "startProjectCampaign",
    "listProjectCampaigns",
    "diffProjectCampaigns",
)

_ERROR_400 = {"description": "Lỗi chuẩn (error.v2): body/header sai"}
_ERROR_401 = {"description": "Lỗi chuẩn (error.v2): thiếu hoặc sai operator token"}
_ERROR_403 = {"description": "Lỗi chuẩn (error.v2): vi phạm chính sách ủy quyền"}
_ERROR_404 = {"description": "Lỗi chuẩn (error.v2): project không tồn tại"}
_ERROR_409 = {"description": "Lỗi chuẩn (error.v2): xung đột trạng thái/khóa"}

IDEMPOTENCY_HEADER = Header(
    ...,
    alias="Idempotency-Key",
    min_length=8,
    max_length=256,
    description="Idempotency-Key của contract: cùng khóa cùng body trả lại kết quả cũ.",
)

router = APIRouter(tags=["projects"])


def _is_id(value: str) -> bool:
    return not validation.errors(ID_REFERENCE, value)


def _actor(principal: Principal) -> dict[str, str]:
    return {"kind": principal.kind, "id": principal.id}


def _trace(request: Request, response: Response) -> str:
    trace_id = current_trace_id(request)
    response.headers[TRACEPARENT_HEADER] = traceparent(trace_id)
    return trace_id


def _contract_body(reference: str, body: Any) -> None:
    try:
        validation.validate(reference, body)
    except validation.ContractViolation as error:
        first = error.errors[0] if error.errors else ""
        pointer, _, message = first.partition(": ")
        raise ApiError(
            http_status.HTTP_400_BAD_REQUEST,
            INPUT_INVALID,
            f"request body does not satisfy {reference}: {len(error.errors)} violation(s); "
            f"first: {message or first}",
            next_action="FIX_INPUT",
            field=pointer or None,
        ) from error


def _contract_response(project: dict[str, Any]) -> dict[str, Any]:
    try:
        validation.validate(PROJECT_READ, project)
    except validation.ContractViolation as error:
        raise ApiError(
            http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            f"project read model violates {PROJECT_READ}: {error}",
        ) from error
    return project


def _contract_campaign(campaign: dict[str, Any]) -> dict[str, Any]:
    try:
        validation.validate(CAMPAIGN_READ, campaign)
    except validation.ContractViolation as error:
        raise ApiError(
            http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            f"campaign read model violates {CAMPAIGN_READ}: {error}",
        ) from error
    return campaign


def _not_found(project_id: str) -> ApiError:
    return ApiError(
        http_status.HTTP_404_NOT_FOUND,
        INPUT_INVALID,
        f"project {project_id} does not exist",
        next_action="FIX_INPUT",
    )


def _rule_conflict(error: ProjectRuleConflict) -> ApiError:
    return ApiError(
        http_status.HTTP_409_CONFLICT,
        INPUT_INVALID,
        error.detail,
        next_action="NONE",
        field=error.field,
        rule=error.rule,
    )


def _policy_denied(error: CampaignPolicyDenied) -> ApiError:
    return ApiError(
        http_status.HTTP_403_FORBIDDEN,
        "POLICY_DENIED",
        error.message,
        next_action="FIX_INPUT",
        field=error.field,
        rule=error.rule,
    )


def _idempotency_conflict(error: IdempotencyConflict) -> ApiError:
    return ApiError(
        http_status.HTTP_409_CONFLICT,
        "IDEMPOTENCY_CONFLICT",
        f"Idempotency-Key was already used with a different body ({error.scope})",
        next_action="NONE",
    )


def _binder(request: Request) -> TargetBinder | None:
    return getattr(request.app.state, "campaign_target_binder", None)


def _encode_cursor(sort_at: datetime, sort_id: str) -> str:
    raw = f"{timestamp(sort_at)}|{sort_id}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str, *, require_uuid: bool = True) -> tuple[datetime, str]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        ts_text, sep, item_id = raw.partition("|")
        if not sep:
            raise ValueError("missing separator")
        dt = datetime.fromisoformat(ts_text)
        if dt.tzinfo is None:
            raise ValueError("missing tz")
        if require_uuid and not _is_id(item_id):
            raise ValueError("invalid id")
        return dt, item_id
    except (ValueError, UnicodeError, binascii.Error) as error:
        raise ApiError(
            http_status.HTTP_400_BAD_REQUEST,
            INPUT_INVALID,
            "cursor is not one this endpoint issued",
            next_action="FIX_INPUT",
            field="/cursor",
        ) from error


def _require_project_id(project_id: str) -> None:
    if not _is_id(project_id):
        raise _not_found(project_id)


# --------------------------------------------------------------------------- routes


@router.post(
    "/projects",
    status_code=http_status.HTTP_201_CREATED,
    operation_id="createProject",
    summary="Tạo dự án dài hạn kèm mục tiêu, RoE và lịch tùy chọn",
    responses={400: _ERROR_400, 401: _ERROR_401, 403: _ERROR_403, 409: _ERROR_409},
)
def create_project_route(
    request: Request,
    response: Response,
    body: Annotated[dict[str, Any], Body(...)],
    idempotency_key: Annotated[str, IDEMPOTENCY_HEADER],
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
) -> dict[str, Any]:
    trace_id = _trace(request, response)
    _contract_body(PROJECT_CREATE, body)
    digest = request_hash(body)
    scope = "POST /projects"
    lock_key(db, scope=scope, key=idempotency_key)
    try:
        previous = replay(db, scope=scope, key=idempotency_key, digest=digest)
    except IdempotencyConflict as error:
        raise _idempotency_conflict(error) from error
    if previous is not None:
        response.headers[IDEMPOTENT_REPLAYED] = "true"
        return previous

    try:
        project = create_project(
            db,
            body=body,
            actor=_actor(principal),
            trace_id=trace_id,
            binder=_binder(request),
        )
    except CampaignPolicyDenied as error:
        raise _policy_denied(error) from error

    payload = _contract_response(project)
    store(
        db,
        scope=scope,
        key=idempotency_key,
        digest=digest,
        status_code=http_status.HTTP_201_CREATED,
        response=payload,
    )
    return payload


@router.get(
    "/projects",
    operation_id="listProjects",
    summary="Danh sách dự án",
    responses={400: _ERROR_400, 401: _ERROR_401},
)
def list_projects_route(
    request: Request,
    response: Response,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    status_filter: Annotated[project_v2_schema.ProjectStatus | None, Query(alias="status")] = None,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> dict[str, Any]:
    _trace(request, response)
    after = _decode_cursor(cursor) if cursor else None
    items, next_after = list_projects(
        db,
        status=status_filter.value if status_filter is not None else None,
        limit=limit,
        after=after,
    )
    stats = project_stats(db, {item["project_id"]: item["target_version"] for item in items})
    page: dict[str, Any] = {
        "items": [{**item, "stats": stats[item["project_id"]]} for item in items]
    }
    if next_after is not None:
        page["next_cursor"] = _encode_cursor(*next_after)
    problem = next(validation.openapi_response_validator("/projects").iter_errors(page), None)
    if problem is not None:
        raise ApiError(
            http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            f"project list violates OpenAPI at {problem.json_path}: {problem.message}",
        )
    return page


@router.get(
    "/projects/{project_id}",
    operation_id="getProject",
    summary="Chi tiết dự án",
    responses={401: _ERROR_401, 404: _ERROR_404},
)
def get_project_route(
    request: Request,
    response: Response,
    project_id: str,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
) -> dict[str, Any]:
    _trace(request, response)
    _require_project_id(project_id)
    project = get_project(db, project_id)
    if project is None:
        raise _not_found(project_id)
    stats = project_stats(db, {project_id: project["target_version"]})
    return _contract_response({**project, "stats": stats[project_id]})


@router.patch(
    "/projects/{project_id}",
    operation_id="updateProject",
    summary="Cập nhật thông tin và ngưỡng phân loại finding của dự án",
    responses={400: _ERROR_400, 401: _ERROR_401, 404: _ERROR_404, 409: _ERROR_409},
)
def update_project_route(
    request: Request,
    response: Response,
    project_id: str,
    body: Annotated[dict[str, Any], Body(...)],
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
) -> dict[str, Any]:
    trace_id = _trace(request, response)
    _require_project_id(project_id)
    _contract_body(PROJECT_UPDATE, body)
    try:
        project = update_project(
            db, project_id=project_id, body=body, actor=_actor(principal), trace_id=trace_id
        )
    except ProjectNotFound as error:
        raise _not_found(project_id) from error
    except ProjectRuleConflict as error:
        raise _rule_conflict(error) from error
    return _contract_response(project)


@router.post(
    "/projects/{project_id}/targets",
    operation_id="updateProjectTargets",
    summary="Lưu phiên bản mục tiêu mới cho dự án",
    responses={400: _ERROR_400, 401: _ERROR_401, 403: _ERROR_403, 404: _ERROR_404, 409: _ERROR_409},
)
def update_project_targets_route(
    request: Request,
    response: Response,
    project_id: str,
    body: Annotated[dict[str, Any], Body(...)],
    idempotency_key: Annotated[str, IDEMPOTENCY_HEADER],
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
) -> dict[str, Any]:
    trace_id = _trace(request, response)
    _require_project_id(project_id)
    if not isinstance(body, dict) or set(body.keys()) != {"targets"}:
        raise ApiError(
            http_status.HTTP_400_BAD_REQUEST,
            INPUT_INVALID,
            "request body must contain only 'targets'",
            next_action="FIX_INPUT",
            field="/targets",
        )
    _contract_body(TARGETS_REF, body["targets"])
    digest = request_hash(body)
    scope = f"POST /projects/{project_id}/targets"
    lock_key(db, scope=scope, key=idempotency_key)
    try:
        previous = replay(db, scope=scope, key=idempotency_key, digest=digest)
    except IdempotencyConflict as error:
        raise _idempotency_conflict(error) from error
    if previous is not None:
        response.headers[IDEMPOTENT_REPLAYED] = "true"
        return previous

    try:
        project = update_project_targets(
            db,
            project_id=project_id,
            targets=body["targets"],
            actor=_actor(principal),
            trace_id=trace_id,
            binder=_binder(request),
        )
    except ProjectNotFound as error:
        raise _not_found(project_id) from error
    except ProjectRuleConflict as error:
        raise _rule_conflict(error) from error
    except CampaignPolicyDenied as error:
        raise _policy_denied(error) from error

    payload = _contract_response(project)
    store(
        db,
        scope=scope,
        key=idempotency_key,
        digest=digest,
        status_code=http_status.HTTP_200_OK,
        response=payload,
    )
    return payload


@router.post(
    "/projects/{project_id}/policy",
    operation_id="updateProjectPolicy",
    summary="Lưu phiên bản RoE mới cho dự án và tùy chọn áp dụng cho lần chạy đang mở",
    responses={400: _ERROR_400, 401: _ERROR_401, 403: _ERROR_403, 404: _ERROR_404, 409: _ERROR_409},
)
def update_project_policy_route(
    request: Request,
    response: Response,
    project_id: str,
    body: Annotated[dict[str, Any], Body(...)],
    idempotency_key: Annotated[str, IDEMPOTENCY_HEADER],
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
) -> dict[str, Any]:
    trace_id = _trace(request, response)
    _require_project_id(project_id)
    if (
        not isinstance(body, dict)
        or "policy" not in body
        or not set(body.keys())
        <= {
            "policy",
            "apply_to_open_campaign",
        }
    ):
        raise ApiError(
            http_status.HTTP_400_BAD_REQUEST,
            INPUT_INVALID,
            "request body must contain 'policy' and optional 'apply_to_open_campaign'",
            next_action="FIX_INPUT",
            field="/policy",
        )
    _contract_body(ROE_POLICY, body["policy"])
    apply_open = body.get("apply_to_open_campaign", True)
    if not isinstance(apply_open, bool):
        raise ApiError(
            http_status.HTTP_400_BAD_REQUEST,
            INPUT_INVALID,
            "apply_to_open_campaign must be boolean",
            next_action="FIX_INPUT",
            field="/apply_to_open_campaign",
        )
    digest = request_hash(body)
    scope = f"POST /projects/{project_id}/policy"
    lock_key(db, scope=scope, key=idempotency_key)
    try:
        previous = replay(db, scope=scope, key=idempotency_key, digest=digest)
    except IdempotencyConflict as error:
        raise _idempotency_conflict(error) from error
    if previous is not None:
        response.headers[IDEMPOTENT_REPLAYED] = "true"
        return previous

    try:
        project = update_project_policy(
            db,
            project_id=project_id,
            policy=body["policy"],
            apply_to_open_campaign=apply_open,
            actor=_actor(principal),
            trace_id=trace_id,
            binder=_binder(request),
        )
    except ProjectNotFound as error:
        raise _not_found(project_id) from error
    except ProjectRuleConflict as error:
        raise _rule_conflict(error) from error
    except CampaignPolicyDenied as error:
        raise _policy_denied(error) from error

    payload = _contract_response(project)
    store(
        db,
        scope=scope,
        key=idempotency_key,
        digest=digest,
        status_code=http_status.HTTP_200_OK,
        response=payload,
    )
    return payload


@router.post(
    "/projects/{project_id}/schedule",
    operation_id="updateProjectSchedule",
    summary="Lưu hoặc tắt (spec=null) lịch chạy định kỳ của dự án",
    responses={400: _ERROR_400, 401: _ERROR_401, 404: _ERROR_404, 409: _ERROR_409},
)
def update_project_schedule_route(
    request: Request,
    response: Response,
    project_id: str,
    body: Annotated[dict[str, Any], Body(...)],
    idempotency_key: Annotated[str, IDEMPOTENCY_HEADER],
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
) -> dict[str, Any]:
    trace_id = _trace(request, response)
    _require_project_id(project_id)
    if not isinstance(body, dict) or set(body.keys()) != {"spec"}:
        raise ApiError(
            http_status.HTTP_400_BAD_REQUEST,
            INPUT_INVALID,
            "request body must contain only 'spec'",
            next_action="FIX_INPUT",
            field="/spec",
        )
    if body["spec"] is not None:
        _contract_body(PROJECT_SCHEDULE, body["spec"])
    digest = request_hash(body)
    scope = f"POST /projects/{project_id}/schedule"
    lock_key(db, scope=scope, key=idempotency_key)
    try:
        previous = replay(db, scope=scope, key=idempotency_key, digest=digest)
    except IdempotencyConflict as error:
        raise _idempotency_conflict(error) from error
    if previous is not None:
        response.headers[IDEMPOTENT_REPLAYED] = "true"
        return previous

    try:
        project = update_project_schedule(
            db,
            project_id=project_id,
            spec=body["spec"],
            actor=_actor(principal),
            trace_id=trace_id,
        )
    except ProjectNotFound as error:
        raise _not_found(project_id) from error
    except ProjectRuleConflict as error:
        raise _rule_conflict(error) from error

    payload = _contract_response(project)
    store(
        db,
        scope=scope,
        key=idempotency_key,
        digest=digest,
        status_code=http_status.HTTP_200_OK,
        response=payload,
    )
    return payload


@router.get(
    "/projects/{project_id}/schedule/preview",
    operation_id="previewProjectSchedule",
    summary="Xem trước 5 thời điểm kích hoạt kế tiếp của lịch hiện hành",
    responses={401: _ERROR_401, 404: _ERROR_404},
)
def preview_project_schedule_route(
    request: Request,
    response: Response,
    project_id: str,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
) -> dict[str, Any]:
    _trace(request, response)
    _require_project_id(project_id)
    try:
        return preview_project_schedule(db, project_id)
    except ProjectNotFound as error:
        raise _not_found(project_id) from error


@router.post(
    "/projects/{project_id}/pause",
    operation_id="pauseProject",
    summary="Tạm dừng lịch dự án",
    responses={401: _ERROR_401, 404: _ERROR_404, 409: _ERROR_409},
)
def pause_project_route(
    request: Request,
    response: Response,
    project_id: str,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    body: Annotated[dict[str, Any] | None, Body()] = None,
) -> dict[str, Any]:
    trace_id = _trace(request, response)
    _require_project_id(project_id)
    reason = str(body.get("reason") or "") if isinstance(body, dict) else None
    try:
        project = pause_project(
            db, project_id=project_id, reason=reason, actor=_actor(principal), trace_id=trace_id
        )
    except ProjectNotFound as error:
        raise _not_found(project_id) from error
    except ProjectRuleConflict as error:
        raise _rule_conflict(error) from error
    return _contract_response(project)


@router.post(
    "/projects/{project_id}/resume",
    operation_id="resumeProject",
    summary="Tiếp tục lịch dự án",
    responses={401: _ERROR_401, 404: _ERROR_404, 409: _ERROR_409},
)
def resume_project_route(
    request: Request,
    response: Response,
    project_id: str,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    body: Annotated[dict[str, Any] | None, Body()] = None,
) -> dict[str, Any]:
    trace_id = _trace(request, response)
    _require_project_id(project_id)
    reason = str(body.get("reason") or "") if isinstance(body, dict) else None
    try:
        project = resume_project(
            db, project_id=project_id, reason=reason, actor=_actor(principal), trace_id=trace_id
        )
    except ProjectNotFound as error:
        raise _not_found(project_id) from error
    except ProjectRuleConflict as error:
        raise _rule_conflict(error) from error
    return _contract_response(project)


@router.post(
    "/projects/{project_id}/close",
    operation_id="closeProject",
    summary="Đóng vĩnh viễn dự án và hủy lần chạy đang mở",
    responses={401: _ERROR_401, 404: _ERROR_404, 409: _ERROR_409},
)
def close_project_route(
    request: Request,
    response: Response,
    project_id: str,
    idempotency_key: Annotated[str, IDEMPOTENCY_HEADER],
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    body: Annotated[dict[str, Any], Body()],
) -> dict[str, Any]:
    trace_id = _trace(request, response)
    _require_project_id(project_id)
    if not isinstance(body, dict):
        raise ApiError(
            http_status.HTTP_400_BAD_REQUEST,
            INPUT_INVALID,
            "body must be a JSON object",
            next_action="FIX_INPUT",
        )
    extra_keys = set(body.keys()) - {"reason"}
    if extra_keys:
        raise ApiError(
            http_status.HTTP_400_BAD_REQUEST,
            INPUT_INVALID,
            f"unknown fields: {', '.join(sorted(extra_keys))}",
            next_action="FIX_INPUT",
        )
    raw_reason = body.get("reason")
    if not isinstance(raw_reason, str) or len(raw_reason) > 2000:
        raise ApiError(
            http_status.HTTP_400_BAD_REQUEST,
            INPUT_INVALID,
            "reason must be a string up to 2000 characters",
            next_action="FIX_INPUT",
            field="/reason",
        )
    reason = raw_reason
    digest = request_hash(body)
    scope = f"POST /projects/{project_id}/close"
    lock_key(db, scope=scope, key=idempotency_key)
    try:
        previous = replay(db, scope=scope, key=idempotency_key, digest=digest)
    except IdempotencyConflict as error:
        raise _idempotency_conflict(error) from error
    if previous is not None:
        response.headers[IDEMPOTENT_REPLAYED] = "true"
        return previous

    try:
        project = close_project(
            db, project_id=project_id, reason=reason, actor=_actor(principal), trace_id=trace_id
        )
    except ProjectNotFound as error:
        raise _not_found(project_id) from error
    except ProjectRuleConflict as error:
        raise _rule_conflict(error) from error

    payload = _contract_response(project)
    store(
        db,
        scope=scope,
        key=idempotency_key,
        digest=digest,
        status_code=http_status.HTTP_200_OK,
        response=payload,
    )
    return payload


@router.post(
    "/projects/{project_id}/campaigns",
    status_code=http_status.HTTP_202_ACCEPTED,
    operation_id="startProjectCampaign",
    summary="Chạy ngay một chiến dịch (lần chạy mới) thuộc dự án",
    responses={401: _ERROR_401, 403: _ERROR_403, 404: _ERROR_404, 409: _ERROR_409},
)
def start_project_campaign_route(
    request: Request,
    response: Response,
    project_id: str,
    idempotency_key: Annotated[str, IDEMPOTENCY_HEADER],
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
) -> dict[str, Any]:
    trace_id = _trace(request, response)
    _require_project_id(project_id)
    digest = request_hash({"project_id": project_id})
    scope = f"POST /projects/{project_id}/campaigns"
    lock_key(db, scope=scope, key=idempotency_key)
    try:
        previous = replay(db, scope=scope, key=idempotency_key, digest=digest)
    except IdempotencyConflict as error:
        raise _idempotency_conflict(error) from error
    if previous is not None:
        response.headers[IDEMPOTENT_REPLAYED] = "true"
        return previous

    try:
        campaign = start_project_campaign(
            db,
            project_id=project_id,
            actor=_actor(principal),
            trace_id=trace_id,
            binder=_binder(request),
        )
    except ProjectNotFound as error:
        raise _not_found(project_id) from error
    except ProjectRuleConflict as error:
        raise _rule_conflict(error) from error
    except CampaignPolicyDenied as error:
        raise _policy_denied(error) from error

    payload = _contract_campaign(campaign)
    store(
        db,
        scope=scope,
        key=idempotency_key,
        digest=digest,
        status_code=http_status.HTTP_202_ACCEPTED,
        response=payload,
    )
    return payload


@router.get(
    "/projects/{project_id}/campaigns",
    operation_id="listProjectCampaigns",
    summary="Lịch sử các lần chạy và các lần kích hoạt bị bỏ qua của dự án",
    responses={401: _ERROR_401, 404: _ERROR_404},
)
def list_project_campaigns_route(
    request: Request,
    response: Response,
    project_id: str,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> dict[str, Any]:
    _trace(request, response)
    _require_project_id(project_id)
    after = _decode_cursor(cursor, require_uuid=False) if cursor else None
    try:
        items, next_after = list_project_campaigns(
            db, project_id=project_id, limit=limit, after=after
        )
    except ProjectNotFound as error:
        raise _not_found(project_id) from error
    runs = [item["campaign"] for item in items if "campaign" in item]
    progress = campaign_progress(db, {run["campaign_id"]: run["status"] for run in runs})
    for run in runs:
        run["progress"] = progress[run["campaign_id"]]
    page: dict[str, Any] = {"items": items}
    if next_after is not None:
        page["next_cursor"] = _encode_cursor(*next_after)
    return page


@router.get(
    "/projects/{project_id}/diff",
    operation_id="diffProjectCampaigns",
    summary="So sánh thay đổi giữa hai lần chạy của dự án",
    responses={400: _ERROR_400, 401: _ERROR_401, 404: _ERROR_404},
)
def diff_project_campaigns_route(
    request: Request,
    response: Response,
    project_id: str,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
    campaign_id: Annotated[str | None, Query()] = None,
    base_campaign_id: Annotated[str | None, Query()] = None,
) -> dict[str, Any]:
    _trace(request, response)
    _require_project_id(project_id)
    for param_name, param_val in (
        ("campaign_id", campaign_id),
        ("base_campaign_id", base_campaign_id),
    ):
        if param_val is not None and not _is_id(param_val):
            raise ApiError(
                http_status.HTTP_400_BAD_REQUEST,
                INPUT_INVALID,
                f"{param_name} must be a valid UUIDv7",
                next_action="FIX_INPUT",
                field=f"/{param_name}",
            )
    try:
        diff = diff_project_campaigns(
            db,
            project_id=project_id,
            campaign_id=campaign_id,
            base_campaign_id=base_campaign_id,
        )
    except ProjectNotFound as error:
        raise _not_found(str(error)) from error
    except ProjectRuleConflict as error:
        raise _rule_conflict(error) from error
    try:
        validation.validate(PROJECT_DIFF, diff)
    except validation.ContractViolation as error:
        raise ApiError(
            http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            f"project diff violates {PROJECT_DIFF}: {error}",
        ) from error
    return diff


def register(registry: RouterRegistry, *, prefix: str = "") -> RouterEntry:
    """Mount the projects router on the app registry."""
    return registry.register("projects", router, prefix=prefix or API_PREFIX)
