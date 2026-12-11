"""`/api/v2/campaigns/{campaign_id}/chat` - ask about a campaign's recorded data (read-only).

The assistant (`aegis.m26_api.chat_assistant`) is a separate model call: it never sends anything
into the running agent, has no tools and creates no job or transition. The only rows a question
writes are its own transcript row and its idempotency record.

Cost is bounded per project and per UTC day by `project.chat_max_cost_usd_per_day` (0 = off). It is
stored in `campaign_chat`, not in `model_usage`, so asking never spends the run's budget. One
question per project is answered at a time, which keeps the check and the spend in step; the call
that crosses the cap is paid for, the next one is refused.

No database transaction is open while the provider is being called.
"""

from __future__ import annotations

from http import HTTPStatus
from typing import Annotated, Any

import psycopg
from fastapi import APIRouter, Body, Depends, Header, Request, Response
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from aegis import validation
from aegis.common.ports import Budget
from aegis.m01_campaign.campaigns import timestamp
from aegis.m05_registry.ids import uuid7
from aegis.m26_api import chat_assistant
from aegis.m26_api.db import SEARCH_PATH, ConnectionDep, database_dsn_of
from aegis.m26_api.errors import INPUT_INVALID, ApiError
from aegis.m26_api.idempotency import IdempotencyConflict, replay, request_hash, store
from aegis.m26_api.operator import Principal, require_principal
from aegis.m26_api.registry import RouterRegistry
from aegis.m26_api.tracing import TRACEPARENT_HEADER, current_trace_id, traceparent

__all__ = ["CHAT_OPERATIONS", "FAILED_ANSWER", "NO_DATA_ANSWER", "register", "router"]

#: Operations this router implements; the conformance test compares it with the contract.
CHAT_OPERATIONS = ("getCampaignChat", "askCampaignChat")

API_PREFIX = "/api/v2"
PATH = "/campaigns/{campaign_id}/chat"
QUESTION_SCHEMA = "agent/campaign-chat.v2.schema.json#/$defs/Question"
ID_REFERENCE = "common/ids.v2.schema.json#/$defs/Id"
TRANSCRIPT_LIMIT = 200
#: The cost cap is the bound; tokens have none of their own.
UNBOUNDED_TOKENS = 2**62

NO_DATA_ANSWER = "Dữ liệu đã ghi của chiến dịch không trả lời được câu hỏi này."
FAILED_ANSWER = "Model không trả được câu trả lời hợp lệ. Hãy thử hỏi lại."

_ERROR = {"description": "Lỗi chuẩn (error.v2)"}

router = APIRouter(tags=["campaigns"])

CAMPAIGN_QUERY = """
    SELECT c.project_id, p.chat_max_cost_usd_per_day AS cap
      FROM aegis.campaign c
      JOIN aegis.project p ON p.project_id = c.project_id
     WHERE c.campaign_id = %s
"""

SPENT_QUERY = """
    SELECT coalesce(sum(h.cost_usd), 0) AS spent
      FROM aegis.campaign_chat h
      JOIN aegis.campaign c ON c.campaign_id = h.campaign_id
     WHERE c.project_id = %s AND h.created_at >= date_trunc('day', now(), 'UTC')
"""

COLUMNS = (
    "chat_id, status, question, answer, citations, model, served_model, input_tokens,"
    " output_tokens, cost_usd, actor, created_at"
)


def _trace(request: Request, response: Response) -> str:
    trace_id = current_trace_id(request)
    response.headers[TRACEPARENT_HEADER] = traceparent(trace_id)
    return trace_id


def _not_found(campaign_id: str) -> ApiError:
    return ApiError(
        HTTPStatus.NOT_FOUND,
        INPUT_INVALID,
        f"campaign {campaign_id} does not exist",
        next_action="FIX_INPUT",
    )


def _campaign(connection: psycopg.Connection[Any], campaign_id: str) -> dict[str, Any]:
    row = None
    if not validation.errors(ID_REFERENCE, campaign_id):
        row = connection.execute(CAMPAIGN_QUERY, (campaign_id,)).fetchone()
    if row is None:
        raise _not_found(campaign_id)
    return dict(row)


def _budget(connection: psycopg.Connection[Any], campaign: dict[str, Any]) -> dict[str, float]:
    row = connection.execute(SPENT_QUERY, (campaign["project_id"],)).fetchone()
    assert row is not None
    return {
        "max_cost_usd_per_day": float(campaign["cap"]),
        "spent_today_usd": float(row["spent"]),
    }


def _entry(row: dict[str, Any]) -> dict[str, Any]:
    entry = {
        "chat_id": str(row["chat_id"]),
        "status": row["status"],
        "question": row["question"],
        "answer": row["answer"],
        "citations": row["citations"],
        "model": row["model"],
        "input_tokens": int(row["input_tokens"]),
        "output_tokens": int(row["output_tokens"]),
        "cost_usd": float(row["cost_usd"]),
        "actor": row["actor"],
        "created_at": timestamp(row["created_at"]),
    }
    if row["served_model"] is not None:
        entry["served_model"] = row["served_model"]
    return entry


def _validated(document: dict[str, Any], schema: str) -> dict[str, Any]:
    """A document that does not satisfy the contract is a bug, not a 200."""
    problems = validation.problems(f"agent/campaign-chat.v2.schema.json{schema}", document)
    if problems:
        pointer, message = problems[0]
        raise ApiError(
            HTTPStatus.INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            f"campaign chat violates its contract at {pointer}: {message[:300]}",
        )
    return document


@router.get(
    PATH,
    operation_id="getCampaignChat",
    summary="Transcript hỏi đáp về chiến dịch (cũ trước), kèm trần và chi phí chat hôm nay",
    responses={401: _ERROR, 404: _ERROR},
)
def get_campaign_chat(
    request: Request,
    response: Response,
    campaign_id: str,
    principal: Annotated[Principal, Depends(require_principal)],
    db: ConnectionDep,
) -> dict[str, Any]:
    _trace(request, response)
    campaign = _campaign(db, campaign_id)
    rows = db.execute(
        f"SELECT {COLUMNS} FROM aegis.campaign_chat WHERE campaign_id = %s"
        " ORDER BY created_at DESC, chat_id DESC LIMIT %s",
        (campaign_id, TRANSCRIPT_LIMIT + 1),
    ).fetchall()
    return _validated(
        {
            "items": [_entry(row) for row in reversed(rows[:TRANSCRIPT_LIMIT])],
            "truncated": len(rows) > TRANSCRIPT_LIMIT,
            "budget": _budget(db, campaign),
        },
        "#/$defs/Transcript",
    )


@router.post(
    PATH,
    operation_id="askCampaignChat",
    summary="Hỏi một câu về dữ liệu đã ghi của chiến dịch (chỉ đọc)",
    responses={400: _ERROR, 401: _ERROR, 404: _ERROR, 409: _ERROR, 429: _ERROR, 503: _ERROR},
)
def ask_campaign_chat(
    request: Request,
    response: Response,
    campaign_id: str,
    body: Annotated[dict[str, Any], Body(...)],
    principal: Annotated[Principal, Depends(require_principal)],
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=8, max_length=256)],
) -> dict[str, Any]:
    trace_id = _trace(request, response)
    problems = validation.problems(QUESTION_SCHEMA, body)
    if problems:
        pointer, message = problems[0]
        raise ApiError(
            HTTPStatus.BAD_REQUEST,
            INPUT_INVALID,
            message,
            next_action="FIX_INPUT",
            field=pointer,
        )
    question = str(body["question"]).strip()
    dsn = database_dsn_of(request)
    scope = f"campaign.chat:{campaign_id}"
    digest = request_hash(body)

    # Autocommit: the project lock lives as long as this connection, no transaction does.
    with psycopg.connect(dsn, row_factory=dict_row, autocommit=True) as db:
        db.execute(SEARCH_PATH)
        campaign = _campaign(db, campaign_id)
        lock = db.execute(
            "SELECT pg_try_advisory_lock(hashtextextended(%s, 0)) AS held",
            (f"campaign.chat|{campaign['project_id']}",),
        ).fetchone()
        assert lock is not None
        if not lock["held"]:
            raise ApiError(
                HTTPStatus.TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                "Dự án đang trả lời một câu hỏi khác. Hãy thử lại sau ít giây.",
                next_action="RETRY_LATER",
                retry_after_seconds=5,
            )
        try:
            stored = replay(db, scope=scope, key=idempotency_key, digest=digest)
        except IdempotencyConflict as error:
            raise ApiError(
                HTTPStatus.CONFLICT,
                "IDEMPOTENCY_CONFLICT",
                "Idempotency-Key was already used with a different question",
            ) from error
        if stored is not None:
            response.headers["Idempotent-Replayed"] = "true"
            return stored

        # Re-read under the lock: the cap may have changed and another answer may have been paid.
        campaign = _campaign(db, campaign_id)
        budget = _budget(db, campaign)
        cap, spent = budget["max_cost_usd_per_day"], budget["spent_today_usd"]
        if cap <= 0:
            raise ApiError(
                HTTPStatus.CONFLICT,
                "POLICY_DENIED",
                "Chat đang tắt cho dự án này (trần chi phí chat mỗi ngày bằng 0). "
                "Đổi trong cài đặt dự án.",
                rule="chat_disabled",
            )
        if spent >= cap:
            raise ApiError(
                HTTPStatus.CONFLICT,
                "POLICY_DENIED",
                f"Đã hết trần chi phí chat hôm nay của dự án: đã dùng {spent:g} / {cap:g} USD. "
                "Tăng trần trong cài đặt dự án hoặc chờ sang ngày mới (UTC).",
                next_action="WAIT_WINDOW",
                rule="chat_daily_cap",
            )
        chat_model: chat_assistant.ChatModel | None = request.app.state.chat_model
        if chat_model is None:
            raise ApiError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "DEPENDENCY_MISSING",
                "Triển khai này chưa cấu hình model (AEGIS_SESSION_LIVE_MODEL đang tắt).",
                next_action="CHECK_PROVIDER",
            )

        with psycopg.connect(dsn, row_factory=dict_row) as reader:
            reader.read_only = True
            reader.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
            data, refs = chat_assistant.collect(reader, campaign_id)

        chat_id = str(uuid7())
        result = chat_assistant.ask(
            chat_model,
            question=question,
            data=data,
            campaign_id=campaign_id,
            chat_id=chat_id,
            trace_id=trace_id,
            budget=Budget(remaining_tokens=UNBOUNDED_TOKENS, remaining_cost_usd=cap - spent),
        )
        citations: list[dict[str, str]] = []
        if result.claims is None:
            status, answer = "failed", FAILED_ANSWER
        else:
            answer, citations = chat_assistant.render(result.claims, refs)
            status = "answered" if citations else "no_data"
            answer = answer or NO_DATA_ANSWER

        served = next((row.served_model for row in result.usage if row.served_model), None)
        with db.transaction():
            row = db.execute(
                "INSERT INTO aegis.campaign_chat (chat_id, campaign_id, status, question,"
                " answer, citations, model, served_model, input_tokens, output_tokens, cost_usd,"
                " actor, trace_id) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
                f" RETURNING {COLUMNS}",
                (
                    chat_id,
                    campaign_id,
                    status,
                    question,
                    answer,
                    Jsonb(citations),
                    chat_model.model,
                    served,
                    sum(item.input_tokens for item in result.usage),
                    sum(item.output_tokens for item in result.usage),
                    sum(item.cost_usd for item in result.usage),
                    Jsonb({"kind": principal.kind, "id": principal.id}),
                    trace_id,
                ),
            ).fetchone()
            assert row is not None
            document = _validated(
                {
                    "answer": answer,
                    "citations": citations,
                    "entry": _entry(row),
                    "budget": _budget(db, campaign),
                },
                "",
            )
            store(
                db,
                scope=scope,
                key=idempotency_key,
                digest=digest,
                status_code=HTTPStatus.OK,
                response=document,
            )
        return document


def register(registry: RouterRegistry, *, prefix: str = "") -> Any:
    """Mount the chat router on the app registry (called by `main.build_registry`)."""
    return registry.register("campaign-chat", router, prefix=prefix or API_PREFIX)
