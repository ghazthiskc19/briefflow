"""Isolated real PostgreSQL + TCP receiver harness for Gate 3 acceptance."""

import asyncio
import json
import os
import re
import socket
import subprocess
import sys
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from briefflow.app import create_app
from briefflow.config import Settings
from briefflow.db import make_engine, make_session_factory
from briefflow.delivery.worker import Worker
from briefflow.identity import TokenVerifier
from briefflow.receiver import create_receiver_app
from briefflow.requests import Lifecycle
from briefflow.schema import accounts

ROOT = Path(__file__).resolve().parents[2]


class RealHTTPReceiver:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.statuses: list[int] = []
        self.retry_after: str | None = None
        self.redirect_location: str | None = None
        self.hold_first = False
        self.entered = threading.Event()
        self.release = threading.Event()
        self.ready = threading.Event()
        self.calls: list[tuple[bytes, list[tuple[bytes, bytes]]]] = []
        self._lock = threading.Lock()
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(128)
        self.url = f"http://127.0.0.1:{self.socket.getsockname()[1]}/webhooks/briefflow"
        self.server = uvicorn.Server(
            uvicorn.Config(
                self,
                log_level="error",
                access_log=False,
                lifespan="on",
                timeout_graceful_shutdown=2,
            )
        )
        self.thread = threading.Thread(
            target=self.server.run, kwargs={"sockets": [self.socket]}, daemon=True
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":

            async def startup(message: Message) -> None:
                if message["type"] == "lifespan.startup.complete":
                    self.ready.set()
                await send(message)

            await self.app(scope, receive, startup)
            return
        if scope["type"] != "http" or scope["path"] != "/webhooks/briefflow":
            await self.app(scope, receive, send)
            return
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body.extend(message.get("body", b""))
            if not message.get("more_body", False):
                break
        with self._lock:
            self.calls.append((bytes(body), list(scope["headers"])))
            first = len(self.calls) == 1
            status = self.statuses.pop(0) if self.statuses else 200
        if self.hold_first and first:
            self.entered.set()
            await asyncio.to_thread(self.release.wait, 5)
        if status != 200:
            headers = {}
            if self.retry_after is not None:
                headers["Retry-After"] = self.retry_after
            if self.redirect_location is not None:
                headers["Location"] = self.redirect_location
            await Response(status_code=status, headers=headers)(scope, receive, send)
            return
        received = False

        async def replay_body() -> Message:
            nonlocal received
            if not received:
                received = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, replay_body, send)

    def start(self) -> None:
        self.thread.start()
        if not self.ready.wait(5):
            self.close()
            raise RuntimeError("Real receiver startup did not complete")

    def close(self) -> None:
        self.release.set()
        self.server.should_exit = True
        if self.thread.is_alive():
            self.thread.join(timeout=5)
        self.socket.close()
        if self.thread.is_alive():
            raise RuntimeError("Real receiver thread did not stop")


class Gate3Environment:
    def __init__(
        self,
        settings: Settings,
        token: Callable[..., str],
        verifier: TokenVerifier,
        admin_engine: Engine,
    ) -> None:
        self.settings = settings
        self._issue_token = token
        self._tokens: dict[str, str] = {}
        self.verifier = verifier
        self.admin = admin_engine
        self.api_engine = make_engine(settings)
        self.lifecycle = Lifecycle(make_session_factory(self.api_engine), settings)
        self.worker_engine = make_engine(
            settings.model_copy(
                update={
                    "database_url": settings.worker_database_url,
                    "database_pool_size": 2,
                }
            )
        )
        self.worker_sessions = make_session_factory(self.worker_engine)
        self.receiver = RealHTTPReceiver(create_receiver_app(settings))
        self.settings = settings.model_copy(update={"webhook_url": self.receiver.url})
        self.workers: list[Worker] = []
        self._client: TestClient | None = None
        self.private_files: list[Path] = []
        self.receiver.start()

    def __repr__(self) -> str:
        return "<isolated real Gate 3 environment; credentials redacted>"

    @property
    def client(self) -> TestClient:
        if self._client is None:
            self._client = TestClient(create_app(self.settings), raise_server_exceptions=False)
            self._client.__enter__()
        return self._client

    def token(self, actor: str) -> str:
        # Real issuer tokens, reused only within this bounded test case.
        # Account state and role are still resolved from PostgreSQL per request.
        if actor not in self._tokens:
            self._tokens[actor] = self._issue_token(actor)
        return self._tokens[actor]

    def headers(self, actor: str = "coordinator") -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token(actor)}"}

    def new_job(self) -> UUID:
        identity = self.verifier.verify(self.token("requester-a"))
        now = datetime.now(UTC)
        brief = {
            "title": "Gate 3 isolated request",
            "activity_name": "ICN event",
            "objective": "Announce registration",
            "target_audience": "Students",
            "publication_channel": "instagram",
            "design_format": "story",
            "dimensions_px": {"width": 1080, "height": 1920},
            "output_count": 1,
            "final_copy": "Registration is open",
            "call_to_action": "Register",
            "publication_at": (now + timedelta(days=3)).isoformat(),
            "design_deadline_at": (now + timedelta(days=2)).isoformat(),
        }
        created = self.lifecycle.execute(
            identity, "create", {"brief": brief}, str(uuid4()), None, str(uuid4())
        )
        row = json.loads(created.body)
        self.lifecycle.execute(
            identity, "submit", {}, str(uuid4()), 1, str(uuid4()), UUID(row["id"])
        )
        with self.admin.connect() as con:
            result: UUID = con.execute(
                text(
                    "SELECT d.id FROM notification_deliveries d JOIN outbox_events e ON e.id=d.event_id WHERE e.request_id=:id"
                ),
                {"id": UUID(row["id"])},
            ).scalar_one()
        return result

    def worker(self, **kwargs: Any) -> Worker:
        worker = Worker(self.worker_sessions, self.settings, **kwargs)
        self.workers.append(worker)
        return worker

    def job(self, delivery_id: UUID) -> dict[str, Any]:
        with self.admin.connect() as con:
            return dict(
                con.execute(
                    text("SELECT * FROM notification_deliveries WHERE id=:id"), {"id": delivery_id}
                )
                .mappings()
                .one()
            )

    def attempts(self, delivery_id: UUID) -> list[dict[str, Any]]:
        with self.admin.connect() as con:
            return [
                dict(row)
                for row in con.execute(
                    text(
                        "SELECT * FROM delivery_attempt_events WHERE delivery_id=:id ORDER BY attempt_number, kind"
                    ),
                    {"id": delivery_id},
                ).mappings()
            ]

    def expire(self, delivery_id: UUID) -> None:
        with self.admin.begin() as con:
            con.execute(
                text(
                    "UPDATE notification_deliveries SET lease_until=clock_timestamp()-interval '1 second' WHERE id=:id AND status='in_flight'"
                ),
                {"id": delivery_id},
            )

    def due(self, delivery_id: UUID) -> None:
        with self.admin.begin() as con:
            con.execute(
                text(
                    "UPDATE notification_deliveries SET available_at=clock_timestamp()-interval '1 day' WHERE id=:id"
                ),
                {"id": delivery_id},
            )

    def effects(self) -> tuple[int, int]:
        with self.admin.connect() as con:
            return (
                con.execute(text("SELECT count(*) FROM receiver.receiver_receipts")).scalar_one(),
                con.execute(
                    text(
                        "SELECT effects_count FROM receiver.receiver_counters WHERE consumer_id='briefflow'"
                    )
                ).scalar_one(),
            )

    def replay(
        self,
        delivery_id: UUID,
        *,
        actor: str = "coordinator",
        key: str | None = None,
        version: int | None = None,
        reason: str = "Retry after receiver recovery",
    ) -> httpx.Response:
        job = self.job(delivery_id)
        return self.client.post(
            f"/v1/notification-deliveries/{delivery_id}/replay",
            json={"reason": reason},
            headers={
                **self.headers(actor),
                "Idempotency-Key": key or str(uuid4()),
                "If-Match": f'"{job["version"] if version is None else version}"',
            },
        )

    def worker_config(self) -> Path:
        values = self.settings.model_dump()
        environment = {}
        for key, value in values.items():
            if value is None:
                continue
            if isinstance(value, SecretStr):
                value = value.get_secret_value()
            elif isinstance(value, list):
                value = json.dumps(value)
            environment[f"BF_{key.upper()}"] = str(value)
        path = ROOT / ".local" / f"gate3-test-worker-{uuid4().hex}.json"
        path.write_text(json.dumps({"environment": environment}), encoding="utf-8")
        path.chmod(0o600)
        self.private_files.append(path)
        return path

    def once_process(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "briefflow.bootstrap",
                "worker",
                "--once",
                "--config",
                str(self.worker_config()),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=8,
        )

    def close(self) -> None:
        self.receiver.close()
        if self._client is not None:
            self._client.__exit__(None, None, None)
        for worker in self.workers:
            worker.close()
        self.api_engine.dispose()
        self.worker_engine.dispose()
        for path in self.private_files:
            path.unlink(missing_ok=True)


class Gate3Database:
    def __init__(self, runtime: dict[str, Any]) -> None:
        self.runtime = runtime
        admin_url = make_url(runtime["admin_database_url"])
        if (
            admin_url.drivername != "postgresql+psycopg"
            or admin_url.host != "127.0.0.1"
            or admin_url.port != runtime["profile"]["postgres_port"]
            or admin_url.database != "briefflow"
            or admin_url.username != "briefflow_admin"
            or not admin_url.password
            or admin_url.query
        ):
            raise RuntimeError("Gate 3 tests require the dedicated local PostgreSQL cluster")
        self.admin_url = admin_url
        self.maintenance = create_engine(
            admin_url.set(database="postgres"), isolation_level="AUTOCOMMIT", hide_parameters=True
        )
        self.owned: set[str] = set()
        self.name = self.create()
        environment = os.environ.copy()
        environment["BF_MIGRATION_DATABASE_URL"] = (
            make_url(runtime["migration_database_url"])
            .set(database=self.name)
            .render_as_string(hide_password=False)
        )
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", "head"],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if result.returncode:
            self.close()
            raise RuntimeError("Gate 3 isolated database migration failed")

    def reset(self) -> None:
        # This database was created by this fixture, never selected from config.
        # Close every per-test app/worker before the next reset.
        if self.name not in self.owned:
            raise RuntimeError("Refusing to reset an unowned test database")
        engine = create_engine(self.admin_url.set(database=self.name), hide_parameters=True)
        try:
            with engine.begin() as con:
                con.execute(text("SET LOCAL lock_timeout='2s'"))
                con.execute(
                    text(
                        "TRUNCATE public.accounts,public.requests,public.request_audit,"
                        "public.idempotency_records,public.outbox_events,public.notification_deliveries,"
                        "public.design_versions,public.delivery_attempt_events,public.delivery_replays,"
                        "receiver.receiver_receipts CASCADE"
                    )
                )
                con.execute(
                    text(
                        "UPDATE receiver.receiver_counters SET effects_count=0 WHERE consumer_id='briefflow'"
                    )
                )
                for name, item in self.runtime["clients"].items():
                    if name in {"unmapped", "wrong-issuer"}:
                        continue
                    con.execute(
                        accounts.insert().values(
                            id=UUID(item["account_id"]),
                            issuer=item["issuer"],
                            subject=item["subject"],
                            role=item["role"],
                            is_active=item["is_active"],
                        )
                    )
        finally:
            engine.dispose()

    def __repr__(self) -> str:
        return "<owned local PostgreSQL test database; credentials redacted>"

    def create(self) -> str:
        name = "briefflow_test_" + uuid4().hex
        if not re.fullmatch(r"briefflow_test_[a-f0-9]{32}", name):
            raise RuntimeError("Invalid owned test database name")
        with self.maintenance.connect() as con:
            con.execute(
                text(f'CREATE DATABASE "{name}" OWNER briefflow_migrator TEMPLATE template0')
            )
            self.owned.add(name)
            con.execute(text(f'REVOKE ALL ON DATABASE "{name}" FROM PUBLIC'))
            con.execute(
                text(
                    f'GRANT CONNECT ON DATABASE "{name}" TO briefflow_migrator, briefflow_api, briefflow_worker, briefflow_receiver'
                )
            )
        return name

    def drop(self, name: str) -> None:
        if name not in self.owned:
            raise RuntimeError("Refusing to remove an unowned test database")
        with self.maintenance.connect() as con:
            con.execute(text(f'DROP DATABASE "{name}"'))
        self.owned.remove(name)

    def close(self) -> None:
        for name in tuple(self.owned):
            self.drop(name)
        self.maintenance.dispose()


@pytest.fixture(scope="session")
def gate3_database(runtime: dict[str, Any]) -> Any:
    database = Gate3Database(runtime)
    try:
        yield database
    finally:
        database.close()


@pytest.fixture(scope="session")
def gate3_verifier(settings: Settings) -> Any:
    verifier = TokenVerifier(settings)
    verifier.warmup()
    try:
        yield verifier
    finally:
        verifier.close()


@pytest.fixture
def gate3(
    gate3_database: Gate3Database,
    settings: Settings,
    token: Callable[..., str],
    gate3_verifier: TokenVerifier,
) -> Any:
    gate3_database.reset()
    name = gate3_database.name
    runtime = gate3_database.runtime

    def url(key: str) -> str:
        return make_url(runtime[key]).set(database=name).render_as_string(hide_password=False)

    local_settings = settings.model_copy(
        update={
            "database_url": make_url(runtime["environment"]["BF_DATABASE_URL"])
            .set(database=name)
            .render_as_string(hide_password=False),
            "worker_database_url": url("worker_database_url"),
            "receiver_database_url": url("receiver_database_url"),
            "delivery_http_timeout_seconds": 0.3,
            "delivery_lease_seconds": 2.0,
            "delivery_max_attempts": 2,
            "delivery_backoff_base_seconds": 0.0,
            "delivery_backoff_cap_seconds": 0.0,
        }
    )
    admin_engine = create_engine(gate3_database.admin_url.set(database=name), hide_parameters=True)
    environment: Gate3Environment | None = None
    try:
        environment = Gate3Environment(local_settings, token, gate3_verifier, admin_engine)
        yield environment
    finally:
        if environment is not None:
            environment.close()
        admin_engine.dispose()
