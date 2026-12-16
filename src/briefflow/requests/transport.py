"""Sync HTTP adapter; the app middleware owns body collection and size/media limits."""

import json
import math
import re
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from briefflow.errors import Problem
from briefflow.identity import TokenVerifier, VerifiedIdentity

from .brief import MAX_BIGINT, body_schema, canonical_bytes
from .lifecycle import Lifecycle, MutationResult
from .queries import RequestQueries

_KEY = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_ETAG = re.compile(r'"([1-9][0-9]{0,18})"\Z')
_BEARER = re.compile(r"Bearer ([^\s]+)\Z", re.IGNORECASE)
_LIMIT = re.compile(r"[0-9]+\Z")
MAX_JSON_DEPTH = 8

_State = Literal[
    "draft",
    "submitted",
    "assigned",
    "in_progress",
    "in_review",
    "revision_requested",
    "completed",
    "cancelled",
]
_STATES = (
    "draft",
    "submitted",
    "assigned",
    "in_progress",
    "in_review",
    "revision_requested",
    "completed",
    "cancelled",
)
_Command = Literal[
    "create",
    "edit",
    "submit",
    "assign",
    "reassign",
    "start",
    "deliver",
    "request_revision",
    "approve",
    "cancel",
]
_Version = Annotated[int, Field(ge=1, le=MAX_BIGINT)]
_Time = Annotated[str, Field(json_schema_extra={"format": "date-time"})]
_Text = Annotated[str, Field(min_length=1, max_length=2000)]
_Url = Annotated[
    str,
    Field(
        min_length=1,
        max_length=2048,
        json_schema_extra={
            "format": "uri",
            "description": "Absolute HTTPS URL without userinfo, fragment, or control characters.",
        },
    ),
]


class _View(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _DesignVersion(_View):
    id: UUID
    number: Annotated[int, Field(ge=1)]
    designer_id: UUID
    result_urls: Annotated[list[_Url], Field(min_length=1, max_length=10)]
    notes: _Text
    created_at: _Time


class _RequestFields(_View):
    id: UUID
    owner_id: UUID
    assignee_id: UUID | None
    state: _State
    version: _Version
    created_at: _Time
    updated_at: _Time
    submitted_at: _Time | None


class _RequestView(_RequestFields):
    brief: Annotated[
        dict[str, Any], Field(json_schema_extra=body_schema("create")["properties"]["brief"])
    ]
    latest_design_version: _DesignVersion | None


class _RequestSummary(_RequestFields):
    title: Annotated[str, Field(min_length=1, max_length=160)] | None


class _HistoryItem(_View):
    id: UUID
    request_id: UUID
    actor_id: UUID
    command: _Command
    from_state: _State | None
    to_state: _State
    aggregate_version: _Version
    request_correlation_id: Annotated[str, Field(min_length=1, max_length=128)]
    reason: _Text | None
    notes: _Text | None
    from_assignee_id: UUID | None
    to_assignee_id: UUID | None
    design_version: _DesignVersion | None
    created_at: _Time


class _RequestPage(_View):
    items: list[_RequestSummary]
    next_cursor: Annotated[str, Field(max_length=1024)] | None


class _HistoryPage(_View):
    items: list[_HistoryItem]
    next_cursor: Annotated[str, Field(max_length=1024)] | None


class _ErrorDetail(_View):
    field: str
    code: str


class _Error(_View):
    code: str
    message: str
    details: list[_ErrorDetail]


class _ProblemView(_View):
    error: _Error
    request_id: str


_COMMON_ERRORS = {
    400: "Malformed transport, headers, or cursor.",
    401: "Missing or invalid bearer access token.",
    403: "Unavailable account or forbidden command.",
    404: "Request absent, malformed ID, or not currently visible.",
    422: "Invalid fields, duplicate or unknown query parameters, or invalid query values.",
    503: "Database or OIDC verification temporarily unavailable.",
    500: "Sanitized internal error.",
}
_MUTATION_ERRORS = {
    409: "Idempotency conflict, invalid assignment, or invalid lifecycle transition.",
    412: "Expected version does not match.",
    413: "Raw body exceeds 65536 bytes.",
    415: "Unsupported content type or content encoding.",
    428: "If-Match is required.",
}


def _error_responses(errors: dict[int, str]) -> dict[int | str, dict[str, Any]]:
    return {
        status: {"description": description, "model": _ProblemView}
        for status, description in errors.items()
    }


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        key.encode("utf-8")
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _constant(value: str) -> Any:
    raise ValueError("nonstandard JSON number")


def _float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("nonfinite JSON number")
    return number


def _depth(value: Any, level: int = 0) -> None:
    if isinstance(value, (dict, list)):
        level += 1
        if level > MAX_JSON_DEPTH:
            raise ValueError("JSON nesting limit")
        for child in value.values() if isinstance(value, dict) else value:
            _depth(child, level)
    elif isinstance(value, str):
        value.encode("utf-8")


def parse_json(raw: bytes) -> Any:
    """Parse standard UTF-8 JSON with bounded nesting and unique object keys."""
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_constant=_constant,
            parse_float=_float,
        )
        _depth(value)
        return value
    except (ValueError, RecursionError):
        raise Problem(400, "invalid_json") from None


def verify_identity(request: Request, verifier: TokenVerifier) -> VerifiedIdentity:
    values = request.headers.getlist("authorization")
    if len(values) != 1:
        raise Problem(401, "unauthenticated")
    match = _BEARER.fullmatch(values[0])
    if match is None:
        raise Problem(401, "unauthenticated")
    return verifier.verify(match.group(1))


def _target(request: Request) -> UUID:
    text = request.path_params["request_id"]
    try:
        target = UUID(text)
    except ValueError:
        raise Problem(404, "not_found") from None
    if str(target) != text:
        raise Problem(404, "not_found")
    return target


def query_parameters(request: Request, *, allowed: frozenset[str] = frozenset()) -> dict[str, str]:
    values: dict[str, str] = {}
    for name, value in request.query_params.multi_items():
        if name not in allowed:
            raise Problem(422, "validation_error", [{"field": "query", "code": "extra_forbidden"}])
        if name in values:
            raise Problem(422, "validation_error", [{"field": name, "code": "duplicate_parameter"}])
        values[name] = value
    return values


def _pagination(request: Request, *, history: bool) -> tuple[str | None, str | None, int]:
    allowed = frozenset({"after", "limit"} if history else {"state", "after", "limit"})
    values = query_parameters(request, allowed=allowed)
    state = values.get("state")
    if state is not None and state not in _STATES:
        raise Problem(422, "validation_error", [{"field": "state", "code": "literal_error"}])
    after = values.get("after")
    if after is not None and len(after) > 1024:
        raise Problem(400, "invalid_cursor")
    raw_limit = values.get("limit", "20")
    try:
        if _LIMIT.fullmatch(raw_limit) is None:
            raise ValueError
        limit = int(raw_limit)
        if not 1 <= limit <= 100:
            raise ValueError
    except ValueError:
        raise Problem(
            422, "validation_error", [{"field": "limit", "code": "out_of_range"}]
        ) from None
    return state, after, limit


def mutation_headers(request: Request, *, create: bool) -> tuple[str, int | None]:
    keys = request.headers.getlist("idempotency-key")
    if not keys:
        raise Problem(400, "missing_idempotency_key")
    if len(keys) != 1 or _KEY.fullmatch(keys[0]) is None:
        raise Problem(400, "invalid_header")
    tags = request.headers.getlist("if-match")
    if create:
        if tags:
            raise Problem(400, "unexpected_precondition")
        return keys[0], None
    if not tags:
        raise Problem(428, "precondition_required")
    if len(tags) != 1:
        raise Problem(400, "invalid_header")
    match = _ETAG.fullmatch(tags[0])
    if match is None:
        raise Problem(400, "invalid_header")
    version = int(match.group(1))
    if version > MAX_BIGINT:
        raise Problem(400, "invalid_header")
    return keys[0], version


def _response(result: MutationResult) -> Response:
    return Response(content=result.body, status_code=result.status, headers=result.headers)


def _documentation(command: str | None = None, *, page: str | None = None) -> dict[str, Any]:
    mutation = command is not None
    create = command == "create"
    parameters: list[dict[str, Any]] = []
    if not create and page != "list":
        parameters.append(
            {
                "name": "request_id",
                "in": "path",
                "required": True,
                "schema": {"type": "string", "format": "uuid"},
                "description": "Canonical lowercase UUID.",
            }
        )
    if page is not None:
        parameters.extend(
            [
                {
                    "name": "after",
                    "in": "query",
                    "required": False,
                    "schema": {"type": "string", "maxLength": 1024},
                    "description": "Opaque cursor bound to the filter/request; not a credential.",
                },
                {
                    "name": "limit",
                    "in": "query",
                    "required": False,
                    "schema": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                },
            ]
        )
        if page == "list":
            parameters.append(
                {
                    "name": "state",
                    "in": "query",
                    "required": False,
                    "schema": {"type": "string", "enum": list(_STATES)},
                }
            )
    if mutation:
        parameters.append(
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
            }
        )
        if not create:
            parameters.append(
                {
                    "name": "If-Match",
                    "in": "header",
                    "required": True,
                    "schema": {"type": "string", "pattern": '^"[1-9][0-9]{0,18}"$'},
                    "description": 'One strong positive signed-bigint ETag, for example "1".',
                }
            )
    success: dict[str, Any] = {
        "description": (
            "Bounded page ordered by created_at DESC, id DESC; current visibility is reapplied. "
            "Unknown or repeated query parameters are rejected."
            if page
            else "Request snapshot; mutation retries return the original successful snapshot."
        ),
    }
    if page is None:
        success["headers"] = {
            "ETag": {"schema": {"type": "string"}, "description": "Strong version ETag."}
        }
    if create:
        success["headers"]["Location"] = {
            "schema": {"type": "string"},
            "description": "Relative URL of the created request.",
        }
    operation: dict[str, Any] = {
        "security": [{"BearerAuth": []}],
        "parameters": parameters,
        "responses": {"201" if create else "200": success},
    }
    if command is not None:
        operation["requestBody"] = {
            "required": True,
            "content": {"application/json": {"schema": body_schema(command)}},
            "description": (
                (
                    "Create a partial draft; If-Match must not be supplied."
                    if create
                    else "Replace the entire draft brief."
                    if command == "edit"
                    else "Execute the command with its exact JSON object body."
                )
                + " UTF-8 application/json only, no content encoding; raw body at most 65536 bytes. "
                "Duplicate keys, nonstandard numbers, and JSON nesting above eight are rejected."
            ),
        }
    return operation


def build_router(
    lifecycle: Lifecycle,
    verifier: TokenVerifier,
    queries: RequestQueries,
) -> APIRouter:
    """Build request routes; require raw-body and request-ID middleware scope keys."""
    router = APIRouter(prefix="/v1/requests", responses=_error_responses(_COMMON_ERRORS))
    mutation_errors = _error_responses(_MUTATION_ERRORS)
    create_errors = _error_responses(
        {
            status: description
            for status, description in _MUTATION_ERRORS.items()
            if status not in {412, 428}
        }
    )

    def mutation(request: Request, command: str) -> Response:
        identity = verify_identity(request, verifier)
        target = None if command == "create" else _target(request)
        query_parameters(request)
        key, expected_version = mutation_headers(request, create=command == "create")
        body = parse_json(request.scope["briefflow.body"])
        return _response(
            lifecycle.execute(
                identity=identity,
                command=command,
                body=body,
                key=key,
                expected_version=expected_version,
                request_id=request.scope["briefflow.request_id"],
                target=target,
            )
        )

    @router.post(
        "",
        status_code=201,
        response_model=_RequestView,
        responses=create_errors,
        openapi_extra=_documentation("create"),
    )
    def create(request: Request) -> Response:
        return mutation(request, "create")

    @router.patch(
        "/{request_id}/brief",
        response_model=_RequestView,
        responses=mutation_errors,
        openapi_extra=_documentation("edit"),
    )
    def edit(request: Request) -> Response:
        return mutation(request, "edit")

    @router.post(
        "/{request_id}/submit",
        response_model=_RequestView,
        responses=mutation_errors,
        openapi_extra=_documentation("submit"),
    )
    def submit(request: Request) -> Response:
        return mutation(request, "submit")

    @router.post(
        "/{request_id}/assign",
        response_model=_RequestView,
        responses=mutation_errors,
        openapi_extra=_documentation("assign"),
    )
    def assign(request: Request) -> Response:
        return mutation(request, "assign")

    @router.post(
        "/{request_id}/reassign",
        response_model=_RequestView,
        responses=mutation_errors,
        openapi_extra=_documentation("reassign"),
    )
    def reassign(request: Request) -> Response:
        return mutation(request, "reassign")

    @router.post(
        "/{request_id}/start",
        response_model=_RequestView,
        responses=mutation_errors,
        openapi_extra=_documentation("start"),
    )
    def start(request: Request) -> Response:
        return mutation(request, "start")

    @router.post(
        "/{request_id}/deliveries",
        response_model=_RequestView,
        responses=mutation_errors,
        openapi_extra=_documentation("deliver"),
    )
    def deliver(request: Request) -> Response:
        return mutation(request, "deliver")

    @router.post(
        "/{request_id}/revisions",
        response_model=_RequestView,
        responses=mutation_errors,
        openapi_extra=_documentation("request_revision"),
    )
    def request_revision(request: Request) -> Response:
        return mutation(request, "request_revision")

    @router.post(
        "/{request_id}/approve",
        response_model=_RequestView,
        responses=mutation_errors,
        openapi_extra=_documentation("approve"),
    )
    def approve(request: Request) -> Response:
        return mutation(request, "approve")

    @router.post(
        "/{request_id}/cancel",
        response_model=_RequestView,
        responses=mutation_errors,
        openapi_extra=_documentation("cancel"),
    )
    def cancel(request: Request) -> Response:
        return mutation(request, "cancel")

    @router.get("", response_model=_RequestPage, openapi_extra=_documentation(page="list"))
    def list_requests(request: Request) -> Response:
        identity = verify_identity(request, verifier)
        state, after, limit = _pagination(request, history=False)
        body = queries.list_requests(identity, state=state, after=after, limit=limit)
        return Response(content=canonical_bytes(body), media_type="application/json")

    @router.get(
        "/{request_id}/history",
        response_model=_HistoryPage,
        openapi_extra=_documentation(page="history"),
    )
    def history(request: Request) -> Response:
        identity = verify_identity(request, verifier)
        target = _target(request)
        _, after, limit = _pagination(request, history=True)
        body = queries.history(identity, target, after=after, limit=limit)
        return Response(content=canonical_bytes(body), media_type="application/json")

    @router.get("/{request_id}", response_model=_RequestView, openapi_extra=_documentation())
    def detail(request: Request) -> Response:
        identity = verify_identity(request, verifier)
        target = _target(request)
        query_parameters(request)
        body = lifecycle.read(identity, target)
        return Response(
            content=canonical_bytes(body),
            status_code=200,
            headers={"Content-Type": "application/json", "ETag": f'"{body["version"]}"'},
        )

    return router
