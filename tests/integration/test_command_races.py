"""Concurrent commands have one committed outcome, not two accepted transitions."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from briefflow.app import create_app
from briefflow.config import Settings

pytestmark = pytest.mark.integration


def race(*commands: Callable[[], httpx.Response]) -> list[httpx.Response]:
    barrier = Barrier(len(commands))

    def invoke(command: Callable[[], httpx.Response]) -> httpx.Response:
        barrier.wait(timeout=3)
        return command()

    with ThreadPoolExecutor(max_workers=len(commands)) as pool:
        return list(pool.map(invoke, commands))


def current(flow: Any, row: dict[str, Any]) -> dict[str, Any]:
    response = flow.client.get(f"/v1/requests/{row['id']}", headers=flow.headers("coordinator"))
    assert response.status_code == 200, response.text
    return response.json()


def test_parallel_assign_to_different_designers_has_one_winner(
    flow: Any, counts: Callable[..., Any]
) -> None:
    row = flow.submitted()
    first, second = race(
        *(
            lambda name=name: flow.send(
                row,
                "assign",
                "coordinator",
                {
                    "designer_id": flow.runtime["clients"][name]["account_id"],
                },
            )
            for name in ("designer-a", "designer-b")
        )
    )
    assert sorted([first.status_code, second.status_code]) == [200, 412]
    winner = first if first.status_code == 200 else second
    assert current(flow, row) == winner.json()
    assert counts(row["id"]) == (3, 2, 2, 0)


def test_reassign_start_race_rechecks_current_assignment_before_version(
    flow: Any,
    counts: Callable[..., Any],
) -> None:
    row = flow.assigned()
    flow.token("designer-a")
    reassigned, started = race(
        lambda: flow.send(
            row,
            "reassign",
            "coordinator",
            {
                "designer_id": flow.runtime["clients"]["designer-b"]["account_id"],
                "reason": "Redistribute",
            },
        ),
        lambda: flow.send(row, "start", "designer-a"),
    )
    final = current(flow, row)
    if reassigned.status_code == 200:
        assert started.status_code == 404
        assert final["state"] == "assigned"
        assert final["assignee_id"] == flow.runtime["clients"]["designer-b"]["account_id"]
    else:
        assert started.status_code == 200, started.text
        assert reassigned.status_code == 412, reassigned.text
        assert final["state"] == "in_progress"
        assert final["assignee_id"] == flow.runtime["clients"]["designer-a"]["account_id"]
    assert final["version"] == row["version"] + 1
    assert counts(row["id"]) == (4, 3, 3, 0)


def test_cancel_deliver_race_keeps_result_and_state_consistent(
    flow: Any, counts: Callable[..., Any]
) -> None:
    row = flow.assigned()
    row = flow.accepted(flow.send(row, "start", "designer-a"))
    cancelled, delivered = race(
        lambda: flow.send(row, "cancel", "coordinator", {"reason": "Cancel event"}),
        lambda: flow.send(
            row,
            "deliver",
            "designer-a",
            {
                "result_urls": ["https://design.example.test/race.png"],
                "notes": "Result",
            },
        ),
    )
    assert sorted([cancelled.status_code, delivered.status_code]) == [200, 412]
    final = current(flow, row)
    if cancelled.status_code == 200:
        assert final["state"] == "cancelled"
        assert final["latest_design_version"] is None
        assert counts(row["id"]) == (5, 4, 4, 0)
    else:
        assert final["state"] == "in_review"
        assert final["latest_design_version"]["number"] == 1
        assert counts(row["id"]) == (5, 4, 4, 1)


def test_approve_cancel_race_has_one_terminal_outcome(
    flow: Any, counts: Callable[..., Any]
) -> None:
    row = flow.in_review()
    approved, cancelled = race(
        lambda: flow.send(row, "approve", "requester-a"),
        lambda: flow.send(row, "cancel", "coordinator", {"reason": "Withdraw"}),
    )
    assert sorted([approved.status_code, cancelled.status_code]) == [200, 412]
    final = current(flow, row)
    assert final["state"] == ("completed" if approved.status_code == 200 else "cancelled")
    assert final["latest_design_version"] == row["latest_design_version"]
    assert counts(row["id"]) == (6, 5, 5, 1)


@pytest.mark.parametrize("same_key", [True, False])
def test_parallel_delivery_does_not_duplicate_immutable_versions(
    flow: Any,
    counts: Callable[..., Any],
    same_key: bool,
) -> None:
    row = flow.assigned()
    row = flow.accepted(flow.send(row, "start", "designer-a"))
    key = str(uuid4())
    body = {"result_urls": ["https://design.example.test/same-result.png"], "notes": "Ready"}
    responses = race(
        *(
            lambda: flow.send(
                row, "deliver", "designer-a", body, key=key if same_key else str(uuid4())
            )
            for _ in range(2)
        )
    )
    assert sorted(r.status_code for r in responses) == ([200, 200] if same_key else [200, 412])
    if same_key:
        assert responses[0].content == responses[1].content
        assert responses[0].headers["etag"] == responses[1].headers["etag"]
    assert current(flow, row)["latest_design_version"]["number"] == 1
    assert counts(row["id"]) == (5, 4, 4, 1)


class DropCommittedResponse:
    """Test-only network seam: discard the first successful delivery response."""

    def __init__(self, app: ASGIApp, path: str) -> None:
        self.app = app
        self.path = path
        self.dropped = False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def drop(message: Message) -> None:
            if (
                scope["type"] == "http"
                and scope["path"] == self.path
                and not self.dropped
                and message["type"] == "http.response.start"
                and message["status"] == 200
            ):
                self.dropped = True
                raise ConnectionResetError("test-only response loss after commit")
            await send(message)

        await self.app(scope, receive, drop)


def test_retry_after_lost_delivery_response_returns_committed_result_once(
    flow: Any,
    settings: Settings,
    counts: Callable[..., Any],
) -> None:
    row = flow.assigned()
    row = flow.accepted(flow.send(row, "start", "designer-a"))
    key = str(uuid4())
    body = {
        "result_urls": ["https://design.example.test/response-lost.png"],
        "notes": "Result saved",
    }
    wrapped = DropCommittedResponse(create_app(settings), f"/v1/requests/{row['id']}/deliveries")
    with TestClient(wrapped, raise_server_exceptions=False) as interrupted:
        response = interrupted.post(
            wrapped.path,
            json=body,
            headers={
                **flow.headers("designer-a"),
                "Idempotency-Key": key,
                "If-Match": f'"{row["version"]}"',
            },
        )
        assert wrapped.dropped
        assert response.status_code != 200
    committed = current(flow, row)
    assert committed["state"] == "in_review"
    assert committed["latest_design_version"]["number"] == 1
    retried = flow.send(row, "deliver", "designer-a", body, key=key)
    assert retried.status_code == 200, retried.text
    assert retried.json() == committed
    assert counts(row["id"]) == (5, 4, 4, 1)
