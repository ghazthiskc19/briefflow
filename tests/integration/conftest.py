"""Real HTTP workflow setup shared by Gate 2 acceptance tests."""

from collections.abc import Callable
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from gate3_support import gate3 as gate3
from gate3_support import gate3_database as gate3_database
from gate3_support import gate3_verifier as gate3_verifier
from sqlalchemy import text
from sqlalchemy.engine import Engine


class WorkflowClient:
    def __init__(
        self,
        client: TestClient,
        token: Callable[..., str],
        runtime: dict[str, Any],
        complete_brief: dict[str, Any],
    ) -> None:
        self.client = client
        self.token = token
        self.runtime = runtime
        self.brief = complete_brief

    def __repr__(self) -> str:
        return "<real HTTP workflow fixture; credentials redacted>"

    def headers(self, actor: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token(actor)}"}

    def create(
        self, actor: str = "requester-a", brief: dict[str, Any] | None = None
    ) -> httpx.Response:
        return self.client.post(
            "/v1/requests",
            json={"brief": self.brief if brief is None else brief},
            headers={**self.headers(actor), "Idempotency-Key": str(uuid4())},
        )

    def send(
        self,
        snapshot: dict[str, Any],
        command: str,
        actor: str,
        body: dict[str, Any] | None = None,
        *,
        key: str | None = None,
        version: int | None = None,
    ) -> httpx.Response:
        suffix = {"deliver": "deliveries", "request_revision": "revisions"}.get(command, command)
        return self.client.post(
            f"/v1/requests/{snapshot['id']}/{suffix}",
            json={} if body is None else body,
            headers={
                **self.headers(actor),
                "Idempotency-Key": key or str(uuid4()),
                "If-Match": f'"{snapshot["version"] if version is None else version}"',
            },
        )

    @staticmethod
    def accepted(response: httpx.Response) -> dict[str, Any]:
        assert response.status_code in (200, 201), response.text
        return response.json()

    def submitted(self, owner: str = "requester-a") -> dict[str, Any]:
        draft = self.accepted(self.create(owner))
        return self.accepted(self.send(draft, "submit", owner))

    def assigned(self, owner: str = "requester-a", designer: str = "designer-a") -> dict[str, Any]:
        submitted = self.submitted(owner)
        return self.accepted(
            self.send(
                submitted,
                "assign",
                "coordinator",
                {
                    "designer_id": self.runtime["clients"][designer]["account_id"],
                },
            )
        )

    def in_review(self, owner: str = "requester-a", designer: str = "designer-a") -> dict[str, Any]:
        assigned = self.assigned(owner, designer)
        started = self.accepted(self.send(assigned, "start", designer))
        return self.accepted(
            self.send(
                started,
                "deliver",
                designer,
                {
                    "result_urls": ["https://design.example.test/version-one.png"],
                    "notes": "First version",
                },
            )
        )


@pytest.fixture
def flow(
    client: TestClient,
    token: Callable[..., str],
    runtime: dict[str, Any],
    complete_brief: dict[str, Any],
) -> WorkflowClient:
    return WorkflowClient(client, token, runtime, complete_brief)


@pytest.fixture
def counts(admin_engine: Engine) -> Callable[[str], tuple[int, int, int, int]]:
    def snapshot(request_id: str) -> tuple[int, int, int, int]:
        with admin_engine.connect() as connection:
            parameters = {"id": UUID(request_id)}
            return tuple(
                connection.execute(text(statement), parameters).scalar_one()
                for statement in (
                    "SELECT count(*) FROM request_audit WHERE request_id=:id",
                    "SELECT count(*) FROM outbox_events WHERE request_id=:id",
                    "SELECT count(*) FROM notification_deliveries d JOIN outbox_events e ON e.id=d.event_id WHERE e.request_id=:id",
                    "SELECT count(*) FROM design_versions WHERE request_id=:id",
                )
            )

    return snapshot
