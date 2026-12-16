"""API composition and bounded, sanitized HTTP transport boundary."""

import json
import logging
import re
import traceback
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, OperationalError, SQLAlchemyError
from sqlalchemy.exc import TimeoutError as PoolTimeout
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from briefflow.config import Settings
from briefflow.db import SCHEMA_REVISION, make_engine, make_session_factory
from briefflow.delivery.admin import DeliveryAdmin
from briefflow.delivery.transport import build_router as build_delivery_router
from briefflow.errors import Problem
from briefflow.identity import TokenVerifier
from briefflow.requests import Lifecycle, build_router
from briefflow.requests.queries import RequestQueries

_LOG = logging.getLogger("briefflow.http")
_REQUEST_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z", re.ASCII)


def problem_response(problem: Problem, request_id: str) -> JSONResponse:
    headers = {"WWW-Authenticate": "Bearer"} if problem.status == 401 else {}
    return JSONResponse(
        {
            "error": {"code": problem.code, "message": problem.code, "details": problem.details},
            "request_id": request_id,
        },
        status_code=problem.status,
        headers=headers,
    )


class RequestEnvelopeMiddleware:
    """Bound actual body bytes before parsing and never log user input."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = scope.get("headers", [])
        supplied = next((v.decode("latin-1") for k, v in headers if k == b"x-request-id"), "")
        request_id = supplied if _REQUEST_ID.fullmatch(supplied) else str(uuid4())
        scope["briefflow.request_id"] = request_id
        started = False
        status = 500

        async def traced_send(message: Message) -> None:
            nonlocal started, status
            if message["type"] == "http.response.start":
                started = True
                status = message["status"]
                message.setdefault("headers", []).append((b"x-request-id", request_id.encode()))
            await send(message)

        try:
            body = bytearray()
            if scope["method"] in {"POST", "PATCH", "PUT"}:
                media = [v.decode("latin-1") for k, v in headers if k == b"content-type"]
                encoding = [v for k, v in headers if k == b"content-encoding"]
                if (
                    len(media) != 1
                    or media[0].split(";", 1)[0].strip().lower() != "application/json"
                    or encoding
                ):
                    raise Problem(415, "unsupported_media_type")
                while True:
                    chunk = await receive()
                    if chunk["type"] == "http.disconnect":
                        return
                    if chunk["type"] != "http.request":
                        continue
                    data = chunk.get("body", b"")
                    if len(body) + len(data) > 65536:
                        raise Problem(413, "body_too_large")
                    body.extend(data)
                    if not chunk.get("more_body", False):
                        break
            scope["briefflow.body"] = bytes(body)
            await self.app(scope, receive, traced_send)
        except Problem as exc:
            if not started:
                await problem_response(exc, request_id)(scope, receive, traced_send)
        except PoolTimeout:
            if not started:
                await problem_response(Problem(503, "temporarily_unavailable"), request_id)(
                    scope, receive, traced_send
                )
        except DBAPIError as exc:
            temporary = isinstance(exc, OperationalError) or exc.connection_invalidated
            problem = (
                Problem(503, "temporarily_unavailable")
                if temporary
                else Problem(500, "internal_error")
            )
            if not started:
                await problem_response(problem, request_id)(scope, receive, traced_send)
        except Exception as exc:
            # Log frame locations, never exception messages/locals containing payloads or SQL.
            _LOG.error(
                json.dumps(
                    {
                        "request_id": request_id,
                        "error_code": "internal_error",
                        "error_type": type(exc).__name__,
                        "frames": [
                            {
                                "file": Path(frame.filename).name,
                                "line": frame.lineno,
                                "function": frame.name,
                            }
                            for frame in traceback.extract_tb(exc.__traceback__)
                        ],
                    },
                    separators=(",", ":"),
                )
            )
            if not started:
                await problem_response(Problem(500, "internal_error"), request_id)(
                    scope, receive, traced_send
                )
        finally:
            route = scope.get("route")
            _LOG.info(
                json.dumps(
                    {
                        "request_id": request_id,
                        "route": getattr(route, "path", "unmatched"),
                        "status": status,
                    },
                    separators=(",", ":"),
                )
            )


class _BriefFlowAPI(FastAPI):
    def openapi(self) -> dict[str, Any]:
        if self.openapi_schema is None:
            schema = get_openapi(title=self.title, version=self.version, routes=self.routes)
            schema.setdefault("components", {}).setdefault("securitySchemes", {})["BearerAuth"] = {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "JWT",
            }
            self.openapi_schema = schema
        return self.openapi_schema


def create_app(
    settings: Settings | None = None,
    *,
    before_commit: Callable[[Session], None] | None = None,
) -> FastAPI:
    settings = settings or Settings()
    engine = make_engine(settings)
    factory = make_session_factory(engine)
    verifier = TokenVerifier(settings)
    lifecycle = Lifecycle(factory, settings, before_commit=before_commit)
    queries = RequestQueries(factory)
    deliveries = DeliveryAdmin(factory, settings, before_commit=before_commit)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            await run_in_threadpool(verifier.warmup)
            yield
        finally:
            await run_in_threadpool(verifier.close)
            await run_in_threadpool(engine.dispose)

    app = _BriefFlowAPI(title="BriefFlow", version="0.1.0", lifespan=lifespan)
    app.add_middleware(RequestEnvelopeMiddleware)
    app.include_router(build_router(lifecycle, verifier, queries))
    app.include_router(build_delivery_router(deliveries, verifier))

    @app.exception_handler(Problem)
    async def handle_problem(request: Request, exc: Problem) -> JSONResponse:
        return problem_response(exc, request.scope["briefflow.request_id"])

    @app.get("/health/live")
    def live() -> dict[str, str]:
        return {"status": "live"}

    @app.get("/health/ready")
    def ready() -> dict[str, str]:
        verifier.warmup()
        try:
            with engine.connect() as connection:
                revision: str = connection.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one()
                if revision != SCHEMA_REVISION:
                    raise Problem(503, "temporarily_unavailable")
        except SQLAlchemyError:
            raise Problem(503, "temporarily_unavailable") from None
        return {"status": "ready"}

    # Private injection is only accepted by Python callers; no HTTP/config failpoint exists.
    app.state.lifecycle = lifecycle
    return app
