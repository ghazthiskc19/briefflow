"""HTTP adapter for coordinator-only delivery monitoring and replay."""

import re
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from briefflow.errors import Problem
from briefflow.identity import TokenVerifier
from briefflow.requests.brief import MAX_BIGINT, body_schema, canonical_bytes
from briefflow.requests.transport import (
    mutation_headers,
    parse_json,
    query_parameters,
    verify_identity,
)

from .admin import DeliveryAdmin

_Status = Literal["pending", "in_flight", "retry", "succeeded", "dead_letter"]
_ErrorCode = Literal[
    "timeout", "network_error", "http_retryable", "http_permanent", "lease_expired"
]
_OutcomeCode = Literal[
    "succeeded", "timeout", "network_error", "http_retryable", "http_permanent", "lease_expired"
]
_Time = Annotated[str, Field(json_schema_extra={"format": "date-time"})]
_Cursor = Annotated[str, Field(max_length=1024)]
_LIMIT = re.compile(r"[0-9]+\Z", re.ASCII)
_STATUSES = ("pending", "in_flight", "retry", "succeeded", "dead_letter")


class _View(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DeliveryMetadata(_View):
    id: UUID
    event_id: UUID
    request_id: UUID
    destination_id: Literal["local-receiver"]
    generation: Annotated[int, Field(ge=0, le=2147483647)]
    status: _Status
    attempt_count: Annotated[int, Field(ge=0, le=6)]
    available_at: _Time
    lease_until: _Time | None
    last_error_code: _ErrorCode | None
    last_http_status: Annotated[int, Field(ge=100, le=599)] | None
    version: Annotated[int, Field(ge=1, le=MAX_BIGINT)]
    created_at: _Time
    updated_at: _Time


class DeliveryAttemptEvent(_View):
    id: UUID
    attempt_number: Annotated[int, Field(ge=1, le=6)]
    kind: Literal["claim", "outcome"]
    outcome_code: _OutcomeCode | None
    http_status: Annotated[int, Field(ge=100, le=599)] | None
    created_at: _Time


class DeliveryAttemptPage(_View):
    items: list[DeliveryAttemptEvent]
    next_cursor: _Cursor | None


class DeliveryDetail(DeliveryMetadata):
    attempt_events: DeliveryAttemptPage


class DeliveryPage(_View):
    items: list[DeliveryMetadata]
    next_cursor: _Cursor | None


class _ErrorDetail(_View):
    field: str
    code: str


class _Error(_View):
    code: str
    message: str
    details: list[_ErrorDetail]


class DeliveryProblem(_View):
    error: _Error
    request_id: str


_COMMON_ERRORS = {
    400: "Malformed transport, headers, or cursor.",
    401: "Missing or invalid bearer access token.",
    403: "Unavailable account or current role is not coordinator.",
    404: "Delivery absent or malformed canonical ID.",
    422: "Invalid fields, unknown or repeated query parameters, or invalid query values.",
    503: "Database or OIDC verification temporarily unavailable.",
    500: "Sanitized internal error.",
}
_MUTATION_ERRORS = {
    409: "Idempotency conflict, source not dead letter, or source not latest generation.",
    412: "Expected source delivery version does not match.",
    413: "Raw body exceeds 65536 bytes.",
    415: "Unsupported content type or content encoding.",
    428: "If-Match is required.",
}


def _error_responses(errors: dict[int, str]) -> dict[int | str, dict[str, Any]]:
    return {
        status: {"description": description, "model": DeliveryProblem}
        for status, description in errors.items()
    }


def _target(request: Request) -> UUID:
    value = request.path_params["delivery_id"]
    try:
        target = UUID(value)
    except ValueError:
        raise Problem(404, "not_found") from None
    if str(target) != value:
        raise Problem(404, "not_found")
    return target


def _pagination(request: Request, *, attempts: bool) -> tuple[str | None, str | None, int]:
    after_name, limit_name = ("attempt_after", "attempt_limit") if attempts else ("after", "limit")
    allowed = (
        frozenset({after_name, limit_name})
        if attempts
        else frozenset({"status", after_name, limit_name})
    )
    values = query_parameters(request, allowed=allowed)
    status = values.get("status")
    if status is not None and status not in _STATUSES:
        raise Problem(422, "validation_error", [{"field": "status", "code": "literal_error"}])
    after = values.get(after_name)
    if after is not None and len(after) > 1024:
        raise Problem(400, "invalid_cursor")
    raw_limit = values.get(limit_name, "20")
    try:
        if _LIMIT.fullmatch(raw_limit) is None:
            raise ValueError
        limit = int(raw_limit)
        if not 1 <= limit <= 100:
            raise ValueError
    except ValueError:
        raise Problem(
            422, "validation_error", [{"field": limit_name, "code": "out_of_range"}]
        ) from None
    return status, after, limit


def _documentation(mode: Literal["list", "detail", "replay"]) -> dict[str, Any]:
    parameters: list[dict[str, Any]] = []
    if mode != "list":
        parameters.append(
            {
                "name": "delivery_id",
                "in": "path",
                "required": True,
                "schema": {"type": "string", "format": "uuid"},
                "description": "Canonical lowercase UUID.",
            }
        )
    if mode != "replay":
        attempts = mode == "detail"
        parameters.extend(
            [
                {
                    "name": "attempt_after" if attempts else "after",
                    "in": "query",
                    "required": False,
                    "schema": {"type": "string", "maxLength": 1024},
                    "description": (
                        "Opaque cursor bound to this delivery."
                        if attempts
                        else "Opaque cursor bound to the selected status filter."
                    ),
                },
                {
                    "name": "attempt_limit" if attempts else "limit",
                    "in": "query",
                    "required": False,
                    "schema": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                },
            ]
        )
        if mode == "list":
            parameters.append(
                {
                    "name": "status",
                    "in": "query",
                    "required": False,
                    "schema": {"type": "string", "enum": list(_STATUSES)},
                }
            )
    else:
        parameters.extend(
            [
                {
                    "name": "Idempotency-Key",
                    "in": "header",
                    "required": True,
                    "schema": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "pattern": "^[A-Za-z0-9._:-]+$",
                    },
                    "description": "Case-sensitive key. Repeated headers are rejected.",
                },
                {
                    "name": "If-Match",
                    "in": "header",
                    "required": True,
                    "schema": {"type": "string", "pattern": '^"[1-9][0-9]{0,18}"$'},
                    "description": "One strong positive signed-bigint ETag of the source delivery.",
                },
            ]
        )
    success: dict[str, Any] = {
        "description": (
            "Metadata only; no claim token, event body, signing secret, or destination URL. "
            "Pages use created_at DESC, id DESC. Unknown or repeated query parameters are rejected."
        ),
    }
    if mode != "list":
        success["headers"] = {
            "ETag": {"schema": {"type": "string"}, "description": "Represented delivery version."}
        }
    if mode == "replay":
        success["description"] = (
            "New pending generation, version 1 and empty attempt page. "
            "An authorized idempotent retry returns the original successful bytes and headers."
        )
        success["headers"]["Location"] = {
            "schema": {"type": "string"},
            "description": "Relative URL of the new delivery.",
        }
    operation: dict[str, Any] = {
        "security": [{"BearerAuth": []}],
        "parameters": parameters,
        "responses": {"201" if mode == "replay" else "200": success},
    }
    if mode == "replay":
        schema = body_schema("cancel")
        schema["title"] = "DeliveryReplayBody"
        schema["description"] = (
            "Strict reason-only object. Text is trimmed with CRLF/CR normalized to LF; "
            "one to 2000 Unicode code points after normalization. No client-controlled destination."
        )
        operation["requestBody"] = {
            "required": True,
            "content": {"application/json": {"schema": schema}},
            "description": (
                "UTF-8 application/json only, no content encoding; raw body at most 65536 bytes. "
                "Duplicate keys, nonstandard numbers, and JSON nesting above eight are rejected."
            ),
        }
    return operation


def build_router(admin: DeliveryAdmin, verifier: TokenVerifier) -> APIRouter:
    """Require the app's bounded raw-body and request-ID middleware scope keys."""
    router = APIRouter(
        prefix="/v1/notification-deliveries", responses=_error_responses(_COMMON_ERRORS)
    )

    @router.get("", response_model=DeliveryPage, openapi_extra=_documentation("list"))
    def list_deliveries(request: Request) -> Response:
        identity = verify_identity(request, verifier)
        status, after, limit = _pagination(request, attempts=False)
        payload = admin.list_deliveries(identity, status=status, after=after, limit=limit)
        return Response(content=canonical_bytes(payload), media_type="application/json")

    @router.get(
        "/{delivery_id}", response_model=DeliveryDetail, openapi_extra=_documentation("detail")
    )
    def detail(request: Request) -> Response:
        identity = verify_identity(request, verifier)
        target = _target(request)
        _, after, limit = _pagination(request, attempts=True)
        payload = admin.detail(identity, target, attempt_after=after, attempt_limit=limit)
        return Response(
            content=canonical_bytes(payload),
            media_type="application/json",
            headers={"ETag": f'"{payload["version"]}"'},
        )

    @router.post(
        "/{delivery_id}/replay",
        status_code=201,
        response_model=DeliveryDetail,
        responses=_error_responses(_MUTATION_ERRORS),
        openapi_extra=_documentation("replay"),
    )
    def replay(request: Request) -> Response:
        identity = verify_identity(request, verifier)
        target = _target(request)
        query_parameters(request)
        key, expected_version = mutation_headers(request, create=False)
        body = parse_json(request.scope["briefflow.body"])
        result = admin.replay(
            identity=identity,
            target=target,
            body=body,
            key=key,
            expected_version=expected_version,
            request_id=request.scope["briefflow.request_id"],
        )
        return Response(content=result.body, status_code=result.status, headers=result.headers)

    return router
