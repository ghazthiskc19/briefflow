"""Full workflow, authorization, immutable versions, and transactional failure paths."""

from collections.abc import Callable
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from briefflow.app import create_app
from briefflow.config import Settings
from briefflow.requests.access import account_lock_key

pytestmark = pytest.mark.integration


def state_fixture(flow: Any, state: str) -> dict[str, Any]:
    row = flow.accepted(flow.create())
    if state == "draft":
        return row
    row = flow.accepted(flow.send(row, "submit", "requester-a"))
    if state == "submitted":
        return row
    row = flow.accepted(
        flow.send(
            row,
            "assign",
            "coordinator",
            {
                "designer_id": flow.runtime["clients"]["designer-a"]["account_id"],
            },
        )
    )
    if state == "assigned":
        return row
    row = flow.accepted(flow.send(row, "start", "designer-a"))
    if state == "in_progress":
        return row
    row = flow.accepted(
        flow.send(
            row,
            "deliver",
            "designer-a",
            {
                "result_urls": ["https://design.example.test/initial.png"],
                "notes": "Initial design",
            },
        )
    )
    if state == "in_review":
        return row
    assert state == "revision_requested"
    return flow.accepted(flow.send(row, "request_revision", "requester-a", {"notes": "Change CTA"}))


def test_complete_revision_approval_preserves_both_design_versions(
    flow: Any,
    counts: Callable[..., Any],
    admin_engine: Engine,
) -> None:
    first = flow.in_review()
    old_version = first["latest_design_version"]
    assert old_version["number"] == 1
    revision_key = str(uuid4())
    revision_response = flow.send(
        first, "request_revision", "requester-a", {"notes": "Make CTA readable"}, key=revision_key
    )
    revision = flow.accepted(revision_response)
    mismatch = flow.send(
        first,
        "request_revision",
        "requester-a",
        {"notes": "Different requirement"},
        key=revision_key,
    )
    assert mismatch.status_code == 409
    assert mismatch.json()["error"]["code"] == "idempotency_conflict"
    started = flow.accepted(flow.send(revision, "start", "designer-a"))
    second = flow.accepted(
        flow.send(
            started,
            "deliver",
            "designer-a",
            {
                "result_urls": ["https://design.example.test/version-two.png"],
                "notes": "Improved CTA",
            },
        )
    )
    assert second["latest_design_version"]["number"] == 2
    assert second["latest_design_version"]["id"] != old_version["id"]
    approval_key = str(uuid4())
    approval_response = flow.send(second, "approve", "requester-a", key=approval_key)
    approved = flow.accepted(approval_response)
    approval_retry = flow.send(second, "approve", "requester-a", key=approval_key)
    assert approval_retry.content == approval_response.content
    revision_retry = flow.send(
        first, "request_revision", "requester-a", {"notes": "Make CTA readable"}, key=revision_key
    )
    assert revision_retry.content == revision_response.content
    assert approved["state"] == "completed"
    assert approved["version"] == 9
    assert approved["latest_design_version"] == second["latest_design_version"]
    assert counts(approved["id"]) == (9, 8, 8, 2)
    detail = flow.client.get(f"/v1/requests/{approved['id']}", headers=flow.headers("requester-a"))
    assert detail.json() == approved
    history = flow.client.get(
        f"/v1/requests/{approved['id']}/history", headers=flow.headers("requester-a")
    )
    assert history.status_code == 200, history.text
    by_version = {row["aggregate_version"]: row for row in history.json()["items"]}
    assert [by_version[v]["command"] for v in range(1, 10)] == [
        "create",
        "submit",
        "assign",
        "start",
        "deliver",
        "request_revision",
        "start",
        "deliver",
        "approve",
    ]
    assert by_version[5]["design_version"] == old_version
    assert by_version[6]["design_version"] == old_version
    assert by_version[8]["design_version"] == second["latest_design_version"]
    assert by_version[9]["design_version"] == second["latest_design_version"]
    with admin_engine.connect() as con:
        persisted = con.execute(
            text(
                "SELECT number, result_urls FROM design_versions WHERE request_id=:id ORDER BY number"
            ),
            {"id": UUID(approved["id"])},
        ).all()
    assert persisted == [
        (1, old_version["result_urls"]),
        (2, second["latest_design_version"]["result_urls"]),
    ]


def test_reassignment_revokes_old_designer_but_coordinator_can_retry_original_assign(
    flow: Any,
    counts: Callable[..., Any],
) -> None:
    submitted = flow.submitted()
    assign_body = {"designer_id": flow.runtime["clients"]["designer-a"]["account_id"]}
    assign_key = str(uuid4())
    original = flow.send(submitted, "assign", "coordinator", assign_body, key=assign_key)
    assigned = flow.accepted(original)
    changed = flow.accepted(
        flow.send(
            assigned,
            "reassign",
            "coordinator",
            {
                "designer_id": flow.runtime["clients"]["designer-b"]["account_id"],
                "reason": "Balance workload",
            },
        )
    )
    assert changed["assignee_id"] == flow.runtime["clients"]["designer-b"]["account_id"]
    for path in (f"/v1/requests/{changed['id']}", f"/v1/requests/{changed['id']}/history"):
        assert flow.client.get(path, headers=flow.headers("designer-a")).status_code == 404
    assert flow.send(assigned, "start", "designer-a").status_code == 404
    retried = flow.send(submitted, "assign", "coordinator", assign_body, key=assign_key)
    assert retried.status_code == 200
    assert retried.content == original.content
    assert retried.headers["etag"] == original.headers["etag"]
    assert counts(changed["id"]) == (4, 3, 3, 0)
    current = flow.client.get(
        f"/v1/requests/{changed['id']}", headers=flow.headers("coordinator")
    ).json()
    assert current == changed
    started = flow.accepted(flow.send(changed, "start", "designer-b"))
    assert started["state"] == "in_progress"
    assert (
        flow.send(
            started,
            "reassign",
            "coordinator",
            {
                "designer_id": flow.runtime["clients"]["designer-a"]["account_id"],
                "reason": "Too late",
            },
        ).status_code
        == 409
    )


@pytest.mark.parametrize(
    "command,actor,body,status",
    [
        ("approve", "coordinator", {}, 403),
        ("edit", "coordinator", {"brief": {}}, 403),
        (
            "deliver",
            "coordinator",
            {"result_urls": ["https://design.example.test/a"], "notes": "No proxy"},
            403,
        ),
        ("request_revision", "coordinator", {"notes": "No proxy"}, 403),
        ("start", "requester-a", {}, 403),
        ("assign", "requester-a", {"designer_id": "00000000-0000-0000-0000-000000000001"}, 403),
        ("approve", "designer-a", {}, 403),
        ("request_revision", "designer-a", {"notes": "No self review"}, 403),
        ("cancel", "designer-a", {"reason": "No cancellation permission"}, 403),
        (
            "deliver",
            "designer-b",
            {"result_urls": ["https://design.example.test/a"], "notes": "Not assigned"},
            404,
        ),
        ("approve", "requester-b", {}, 404),
        ("cancel", "requester-b", {"reason": "Not owner"}, 404),
    ],
)
def test_wrong_actor_cannot_change_visible_or_invisible_request(
    flow: Any,
    counts: Callable[..., Any],
    command: str,
    actor: str,
    body: dict[str, Any],
    status: int,
) -> None:
    reviewed = flow.in_review()
    before = counts(reviewed["id"])
    if command == "edit":
        denied = flow.client.patch(
            f"/v1/requests/{reviewed['id']}/brief",
            json=body,
            headers={
                **flow.headers(actor),
                "Idempotency-Key": str(uuid4()),
                "If-Match": f'"{reviewed["version"]}"',
            },
        )
    else:
        denied = flow.send(reviewed, command, actor, body)
    assert denied.status_code == status, denied.text
    assert counts(reviewed["id"]) == before
    assert (
        flow.client.get(
            f"/v1/requests/{reviewed['id']}", headers=flow.headers("requester-a")
        ).json()
        == reviewed
    )


@pytest.mark.parametrize(
    "state", ["draft", "submitted", "assigned", "in_progress", "in_review", "revision_requested"]
)
@pytest.mark.parametrize("actor", ["requester-a", "coordinator"])
def test_cancellation_policy_and_draft_cancellation_event(
    flow: Any,
    counts: Callable[..., Any],
    state: str,
    actor: str,
) -> None:
    row = state_fixture(flow, state)
    before = counts(row["id"])
    result = flow.send(row, "cancel", actor, {"reason": "Event cancelled"})
    if actor == "requester-a" and state not in {"draft", "submitted"}:
        assert result.status_code == 409, result.text
        assert counts(row["id"]) == before
        return
    cancelled = flow.accepted(result)
    assert cancelled["state"] == "cancelled"
    assert cancelled["submitted_at"] == row["submitted_at"]
    assert cancelled["assignee_id"] == row["assignee_id"]
    assert counts(row["id"]) == (before[0] + 1, before[1] + 1, before[2] + 1, before[3])
    assert flow.send(cancelled, "cancel", actor, {"reason": "Again"}).status_code == 409


@pytest.mark.parametrize("terminal", ["completed", "cancelled"])
def test_terminal_states_are_immutable(
    flow: Any, counts: Callable[..., Any], terminal: str
) -> None:
    reviewed = flow.in_review()
    if terminal == "completed":
        row = flow.accepted(flow.send(reviewed, "approve", "requester-a"))
    else:
        row = flow.accepted(flow.send(reviewed, "cancel", "coordinator", {"reason": "Withdraw"}))
    before = counts(row["id"])
    for command, actor, body in [
        ("approve", "requester-a", {}),
        ("request_revision", "requester-a", {"notes": "Reopen"}),
        ("start", "designer-a", {}),
        (
            "deliver",
            "designer-a",
            {"result_urls": ["https://design.example.test/new"], "notes": "Late"},
        ),
        ("cancel", "coordinator", {"reason": "Again"}),
        (
            "reassign",
            "coordinator",
            {
                "designer_id": flow.runtime["clients"]["designer-b"]["account_id"],
                "reason": "Reopen",
            },
        ),
    ]:
        assert flow.send(row, command, actor, body).status_code == 409
    edit = flow.client.patch(
        f"/v1/requests/{row['id']}/brief",
        json={"brief": {}},
        headers={
            **flow.headers("requester-a"),
            "Idempotency-Key": str(uuid4()),
            "If-Match": f'"{row["version"]}"',
        },
    )
    assert edit.status_code == 409
    assert counts(row["id"]) == before
    assert (
        flow.client.get(f"/v1/requests/{row['id']}", headers=flow.headers("requester-a")).json()
        == row
    )


@pytest.mark.parametrize("target", ["missing", "requester-a", "coordinator", "inactive"])
def test_assignment_target_must_be_an_active_designer(
    flow: Any, counts: Callable[..., Any], target: str
) -> None:
    submitted = flow.submitted()
    designer_id = (
        str(uuid4()) if target == "missing" else flow.runtime["clients"][target]["account_id"]
    )
    result = flow.send(submitted, "assign", "coordinator", {"designer_id": designer_id})
    assert result.status_code == 409
    assert result.json()["error"]["code"] == "invalid_assignment"
    assert counts(submitted["id"]) == (2, 1, 1, 0)


def test_reassignment_requires_a_different_designer(flow: Any, counts: Callable[..., Any]) -> None:
    assigned = flow.assigned()
    response = flow.send(
        assigned,
        "reassign",
        "coordinator",
        {
            "designer_id": assigned["assignee_id"],
            "reason": "Same designer",
        },
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "invalid_assignment"
    assert counts(assigned["id"]) == (3, 2, 2, 0)


def test_inactive_designer_denied_for_new_assign_but_cached_assign_remains_authorized(
    flow: Any,
    admin_engine: Engine,
    counts: Callable[..., Any],
) -> None:
    submitted = flow.submitted()
    designer = UUID(flow.runtime["clients"]["designer-b"]["account_id"])
    body = {"designer_id": str(designer)}
    original_key = str(uuid4())
    original = flow.send(submitted, "assign", "coordinator", body, key=original_key)
    assigned = flow.accepted(original)
    another = flow.submitted()
    try:
        with admin_engine.begin() as con:
            con.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": account_lock_key(designer)}
            )
            con.execute(text("UPDATE accounts SET is_active=false WHERE id=:id"), {"id": designer})
        rejected = flow.send(another, "assign", "coordinator", body)
        assert rejected.status_code == 409
        cached = flow.send(submitted, "assign", "coordinator", body, key=original_key)
        assert cached.status_code == 200
        assert cached.content == original.content
        assert counts(assigned["id"]) == (3, 2, 2, 0)
    finally:
        with admin_engine.begin() as con:
            con.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": account_lock_key(designer)}
            )
            con.execute(text("UPDATE accounts SET is_active=true WHERE id=:id"), {"id": designer})


def test_delivery_failure_rolls_back_version_result_audit_event_and_key(
    flow: Any,
    settings: Settings,
    counts: Callable[..., Any],
) -> None:
    assigned = flow.assigned()
    started = flow.accepted(flow.send(assigned, "start", "designer-a"))
    before = counts(started["id"])

    def fail(_: Session) -> None:
        raise RuntimeError("private delivery rollback proof")

    body = {"result_urls": ["https://design.example.test/result.png"], "notes": "Delivery"}
    key = str(uuid4())
    with TestClient(
        create_app(settings, before_commit=fail), raise_server_exceptions=False
    ) as broken:
        rejected = broken.post(
            f"/v1/requests/{started['id']}/deliveries",
            json=body,
            headers={
                **flow.headers("designer-a"),
                "Idempotency-Key": key,
                "If-Match": f'"{started["version"]}"',
            },
        )
        assert rejected.status_code == 500
    assert counts(started["id"]) == before
    assert (
        flow.client.get(f"/v1/requests/{started['id']}", headers=flow.headers("requester-a")).json()
        == started
    )
    retried = flow.accepted(flow.send(started, "deliver", "designer-a", body, key=key))
    assert retried["latest_design_version"]["number"] == 1
    assert counts(started["id"]) == (before[0] + 1, before[1] + 1, before[2] + 1, 1)
