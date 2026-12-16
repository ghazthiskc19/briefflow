"""HMAC-authenticated receiver with transactional PostgreSQL deduplication."""

import hashlib
import hmac
import logging
import re
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError, OperationalError, SQLAlchemyError
from sqlalchemy.exc import TimeoutError as PoolTimeout
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from briefflow.config import Settings
from briefflow.db import make_engine, make_session_factory
from briefflow.delivery.signing import secret_bytes, verify_signature
from briefflow.errors import Problem
from briefflow.requests.transport import parse_json
from briefflow.schema import receiver_counters, receiver_receipts

_LOG = logging.getLogger("briefflow.receiver")
_MAX_BODY_BYTES = 4096
_CONSUMER_ID = "briefflow"
_EVENT_FIELDS = frozenset(
    {
        "event_id",
        "request_id",
        "event_type",
        "aggregate_version",
        "state",
        "occurred_at",
        "request_correlation_id",
    }
)
_EVENT_TYPES = frozenset(
    {
        "submit",
        "assign",
        "reassign",
        "start",
        "deliver",
        "request_revision",
        "approve",
        "cancel",
    }
)
_STATES = frozenset(
    {
        "draft",
        "submitted",
        "assigned",
        "in_progress",
        "in_review",
        "revision_requested",
        "completed",
        "cancelled",
    }
)
_CORRELATION_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z", re.ASCII)
_TIMESTAMP = re.compile(r"(?:0|[1-9][0-9]{0,18})\Z", re.ASCII)
_SIGNATURE = re.compile(r"v1=[0-9a-f]{64}\Z", re.ASCII)
_DATETIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-5][0-9]"
    r"(?:\.[0-9]{1,6})?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})\Z",
    re.ASCII,
)


def _problem_response(problem: Problem, request_id: str) -> JSONResponse:
    return JSONResponse(
        {
            "error": {"code": problem.code, "message": problem.code, "details": problem.details},
            "request_id": request_id,
        },
        status_code=problem.status,
    )


class _ReceiverEnvelope:
    """Collect bounded raw bytes asynchronously; keep blocking work in sync routes."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = str(uuid4())
        scope["briefflow.receiver.request_id"] = request_id
        started = False

        async def traced_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                message.setdefault("headers", []).append((b"x-request-id", request_id.encode()))
            await send(message)

        try:
            if scope["method"] == "POST" and scope["path"] == "/webhooks/briefflow":
                headers = scope.get("headers", [])
                media = [value for key, value in headers if key == b"content-type"]
                if (
                    len(media) != 1
                    or media[0].split(b";", 1)[0].strip().lower() != b"application/json"
                    or any(key == b"content-encoding" for key, _ in headers)
                ):
                    raise Problem(415, "unsupported_media_type")
                body = bytearray()
                while True:
                    chunk = await receive()
                    if chunk["type"] == "http.disconnect":
                        return
                    if chunk["type"] != "http.request":
                        continue
                    data = chunk.get("body", b"")
                    if len(body) + len(data) > _MAX_BODY_BYTES:
                        raise Problem(413, "body_too_large")
                    body.extend(data)
                    if not chunk.get("more_body", False):
                        break
                scope["briefflow.receiver.body"] = bytes(body)
            await self.app(scope, receive, traced_send)
        except Problem as exc:
            if not started:
                await _problem_response(exc, request_id)(scope, receive, traced_send)
        except Exception as exc:
            # Exception messages/tracebacks can contain SQL values or signed bodies.
            _LOG.error("receiver_error error_type=%s", type(exc).__name__)
            temporary = isinstance(exc, (PoolTimeout, OperationalError)) or (
                isinstance(exc, DBAPIError) and exc.connection_invalidated
            )
            problem = Problem(
                503 if temporary else 500,
                "temporarily_unavailable" if temporary else "internal_error",
            )
            if not started:
                await _problem_response(problem, request_id)(scope, receive, traced_send)


def _canonical_uuid(value: Any) -> UUID | None:
    if not isinstance(value, str):
        return None
    try:
        result = UUID(value)
    except ValueError:
        return None
    return result if str(result) == value else None


def _invalid_payload(field: str) -> Problem:
    return Problem(422, "validation_error", [{"field": field, "code": "invalid"}])


def _payload_event_id(raw: bytes) -> UUID:
    payload = parse_json(raw)
    if not isinstance(payload, dict) or payload.keys() != _EVENT_FIELDS:
        raise _invalid_payload("body")
    event_id = _canonical_uuid(payload["event_id"])
    if event_id is None:
        raise _invalid_payload("event_id")
    if _canonical_uuid(payload["request_id"]) is None:
        raise _invalid_payload("request_id")
    version = payload["aggregate_version"]
    if type(version) is not int or not 1 <= version <= 9223372036854775807:
        raise _invalid_payload("aggregate_version")
    for field, allowed in (("event_type", _EVENT_TYPES), ("state", _STATES)):
        if not isinstance(payload[field], str) or payload[field] not in allowed:
            raise _invalid_payload(field)
    correlation = payload["request_correlation_id"]
    if not isinstance(correlation, str) or not _CORRELATION_ID.fullmatch(correlation):
        raise _invalid_payload("request_correlation_id")
    occurred_at = payload["occurred_at"]
    if not isinstance(occurred_at, str) or not _DATETIME.fullmatch(occurred_at):
        raise _invalid_payload("occurred_at")
    if occurred_at[-1].upper() != "Z" and (
        int(occurred_at[-5:-3]) > 23 or int(occurred_at[-2:]) > 59
    ):
        raise _invalid_payload("occurred_at")
    try:
        datetime.fromisoformat(occurred_at.upper().replace("Z", "+00:00")).astimezone(UTC)
    except (ValueError, OverflowError):
        raise _invalid_payload("occurred_at") from None
    return event_id


def _authenticated_event(request: Request, raw: bytes, secret: bytes, freshness: int) -> UUID:
    values: list[str] = []
    for name in ("x-briefflow-event-id", "x-briefflow-timestamp", "x-briefflow-signature"):
        headers = request.headers.getlist(name)
        if len(headers) != 1:
            raise Problem(401, "unauthenticated")
        values.append(headers[0])
    event_id, timestamp, signature = values
    if (
        _canonical_uuid(event_id) is None
        or not _TIMESTAMP.fullmatch(timestamp)
        or not _SIGNATURE.fullmatch(signature)
        or not verify_signature(
            secret,
            raw,
            event_id=event_id,
            timestamp=timestamp,
            signature=signature,
            freshness_seconds=freshness,
        )
    ):
        raise Problem(401, "unauthenticated")
    payload_id = _payload_event_id(raw)
    if str(payload_id) != event_id:
        raise Problem(400, "invalid_header")
    return payload_id


def create_receiver_app(
    settings: Settings,
    *,
    before_commit: Callable[[Session], None] | None = None,
) -> FastAPI:
    """Create the receiver using its own role; the private hook runs before commit."""
    if not settings.receiver_database_url:
        raise ValueError("receiver_database_url is required")
    secret = secret_bytes(settings)
    engine = make_engine(
        settings.model_copy(
            update={
                "database_url": settings.receiver_database_url,
                "database_pool_size": 2,
            }
        )
    )
    factory = make_session_factory(engine)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await run_in_threadpool(engine.dispose)

    app = FastAPI(title="BriefFlow receiver", version="0.1.0", lifespan=lifespan)
    app.add_middleware(_ReceiverEnvelope)

    @app.exception_handler(Problem)
    async def handle_problem(request: Request, exc: Problem) -> JSONResponse:
        return _problem_response(exc, request.scope["briefflow.receiver.request_id"])

    @app.post("/webhooks/briefflow")
    def receive_event(request: Request) -> dict[str, str]:
        raw: bytes = request.scope["briefflow.receiver.body"]
        event_id = _authenticated_event(request, raw, secret, settings.receiver_freshness_seconds)
        payload_hash = hashlib.sha256(raw).digest()
        with factory() as session, session.begin():
            inserted = session.execute(
                insert(receiver_receipts)
                .values(event_id=event_id, payload_hash=payload_hash)
                .on_conflict_do_nothing(index_elements=[receiver_receipts.c.event_id])
                .returning(receiver_receipts.c.event_id)
            ).scalar_one_or_none()
            if inserted is not None:
                counter = session.execute(
                    update(receiver_counters)
                    .where(receiver_counters.c.consumer_id == _CONSUMER_ID)
                    .values(effects_count=receiver_counters.c.effects_count + 1)
                    .returning(receiver_counters.c.effects_count)
                ).scalar_one_or_none()
                if counter is None:
                    raise Problem(503, "temporarily_unavailable")
                status = "accepted"
            else:
                stored_hash: bytes = session.execute(
                    select(receiver_receipts.c.payload_hash).where(
                        receiver_receipts.c.event_id == event_id
                    )
                ).scalar_one()
                if not hmac.compare_digest(stored_hash, payload_hash):
                    raise Problem(409, "payload_conflict")
                status = "duplicate"
            if before_commit is not None:
                before_commit(session)
        # Session.begin has committed before any success response is constructed.
        return {"status": status}

    @app.get("/health/live")
    def live() -> dict[str, str]:
        return {"status": "live"}

    @app.get("/health/ready")
    def ready() -> dict[str, str]:
        try:
            with factory() as session, session.begin():
                session.execute(select(receiver_receipts).limit(0))
                counter = session.execute(
                    select(receiver_counters.c.consumer_id).where(
                        receiver_counters.c.consumer_id == _CONSUMER_ID
                    )
                ).scalar_one_or_none()
                if counter is None:
                    raise Problem(503, "temporarily_unavailable")
        except SQLAlchemyError:
            raise Problem(503, "temporarily_unavailable") from None
        return {"status": "ready"}

    return app
