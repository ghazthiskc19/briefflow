"""An observable lifecycle demonstration through the configured live HTTP API."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from threading import Barrier
from typing import Any
from uuid import UUID, uuid4

import httpx
from demo_support import DemoContext, build_brief, require
from sqlalchemy import text

_SNAPSHOT_KEYS = frozenset(
    {
        "id",
        "owner_id",
        "assignee_id",
        "state",
        "version",
        "brief",
        "created_at",
        "updated_at",
        "submitted_at",
        "latest_design_version",
    }
)


def _snapshot(
    context: DemoContext,
    response: httpx.Response,
    *,
    status: int,
    state: str,
    version: int,
    request_id: str | None = None,
    assignee_id: str | None = None,
) -> dict[str, Any]:
    value = context.expect(response, status, "workflow_response_invalid")
    require(set(value) == _SNAPSHOT_KEYS, "workflow_snapshot_invalid")
    require(
        value["state"] == state
        and type(value["version"]) is int
        and value["version"] == version
        and value["owner_id"] == context.runtime["clients"]["requester-a"]["account_id"]
        and value["assignee_id"] == assignee_id
        and isinstance(value["brief"], dict)
        and response.headers.get("etag") == f'"{version}"',
        "workflow_snapshot_invalid",
    )
    require(str(UUID(value["id"])) == value["id"], "workflow_snapshot_invalid")
    if request_id is not None:
        require(value["id"] == request_id, "workflow_snapshot_invalid")
    for field in ("created_at", "updated_at"):
        require(
            isinstance(value[field], str)
            and datetime.fromisoformat(value[field].replace("Z", "+00:00")).tzinfo is not None,
            "workflow_timestamp_invalid",
        )
    require(
        (value["submitted_at"] is None) == (state == "draft"),
        "workflow_snapshot_invalid",
    )
    if status == 201:
        require(
            response.headers.get("location") == f"/v1/requests/{value['id']}",
            "workflow_location_invalid",
        )
    return value


def _cached(first: httpx.Response, retry: httpx.Response) -> None:
    require(
        retry.status_code == first.status_code
        and retry.content == first.content
        and all(
            retry.headers.get(header) == first.headers.get(header)
            for header in ("content-type", "etag", "location")
        ),
        "cached_response_changed",
    )


def _denied(context: DemoContext, response: httpx.Response, status: int, error_code: str) -> None:
    value = context.expect(response, status, "access_denial_failed")
    require(
        set(value) == {"error", "request_id"}
        and isinstance(value["error"], dict)
        and value["error"].get("code") == error_code,
        "access_denial_failed",
    )


def _facts(context: DemoContext, request_id: str) -> dict[str, Any]:
    # This connection cannot mutate business rows, even if a future edit adds SQL here.
    with context.engine.connect() as connection, connection.begin():
        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        parameters = {"request_id": UUID(request_id)}
        audit = (
            connection.execute(
                text(
                    "SELECT command, aggregate_version FROM public.request_audit "
                    "WHERE request_id=:request_id ORDER BY aggregate_version"
                ),
                parameters,
            )
            .mappings()
            .all()
        )
        events = (
            connection.execute(
                text(
                    "SELECT e.id, e.event_type, e.aggregate_version, "
                    "(SELECT count(*) FROM public.notification_deliveries d WHERE d.event_id=e.id) "
                    "AS delivery_count FROM public.outbox_events e "
                    "WHERE e.request_id=:request_id ORDER BY e.aggregate_version"
                ),
                parameters,
            )
            .mappings()
            .all()
        )
        design_count = connection.execute(
            text("SELECT count(*) FROM public.design_versions WHERE request_id=:request_id"),
            parameters,
        ).scalar_one()
    return {"audit": audit, "events": events, "design_count": design_count}


def _race(context: DemoContext, api: str) -> dict[str, Any]:
    brief = build_brief()
    response = context.client.post(
        api + "/v1/requests",
        headers=context.headers("requester-a", key=str(uuid4())),
        json={"brief": brief},
    )
    draft = _snapshot(context, response, status=201, state="draft", version=1)
    target = api + f"/v1/requests/{draft['id']}"
    bodies = [
        {"brief": {**draft["brief"], "objective": "Race candidate A"}},
        {"brief": {**draft["brief"], "objective": "Race candidate B"}},
    ]
    headers = [context.headers("requester-a", key=str(uuid4()), version=1) for _ in bodies]
    barrier = Barrier(2)

    def edit(index: int) -> httpx.Response:
        barrier.wait(timeout=5)
        return context.client.patch(target + "/brief", headers=headers[index], json=bodies[index])

    # Each contender crosses real TCP independently, using a new key and the same old ETag.
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(edit, index) for index in range(2)]
        responses = [future.result() for future in futures]
    require(sorted(item.status_code for item in responses) == [200, 412], "race_result_invalid")
    winner = next(index for index, item in enumerate(responses) if item.status_code == 200)
    loser = 1 - winner
    accepted = _snapshot(
        context, responses[winner], status=200, state="draft", version=2, request_id=draft["id"]
    )
    require(accepted["brief"] == bodies[winner]["brief"], "race_result_invalid")
    _denied(context, responses[loser], 412, "version_conflict")
    _denied(
        context,
        context.client.patch(target + "/brief", headers=headers[loser], json=bodies[loser]),
        412,
        "version_conflict",
    )
    current = _snapshot(
        context,
        context.client.get(target, headers=context.headers("requester-a")),
        status=200,
        state="draft",
        version=2,
        request_id=draft["id"],
    )
    require(current == accepted, "race_winner_not_persisted")
    facts = _facts(context, draft["id"])
    require(
        [(row["command"], row["aggregate_version"]) for row in facts["audit"]]
        == [("create", 1), ("edit", 2)]
        and not facts["events"]
        and facts["design_count"] == 0,
        "race_side_effects_invalid",
    )
    result = {
        "request_id": draft["id"],
        "accepted_count": 1,
        "conflict_count": 1,
        "conflict_status": 412,
        "version": 2,
        "audit_count": 2,
        "outbox_count": 0,
    }
    context.emit("optimistic_concurrency_race", **result)
    return result


def run_workflow(context: DemoContext) -> dict[str, Any]:
    api = context.runtime["api_url"]
    context.expect(context.client.get(api + "/health/ready"), 200, "api_not_ready")
    brief = build_brief()
    create_headers = context.headers("requester-a", key=str(uuid4()))
    created = context.client.post(
        api + "/v1/requests", headers=create_headers, json={"brief": brief}
    )
    current = _snapshot(context, created, status=201, state="draft", version=1)
    request_id = current["id"]
    target = api + f"/v1/requests/{request_id}"
    require(current["brief"]["title"] == brief["title"], "workflow_brief_invalid")
    context.emit("draft_created", request_id=request_id, state="draft", version=1)

    def command(
        actor: str,
        route: str,
        body: dict[str, Any],
        state: str,
        *,
        assignee_id: str | None = None,
        design_number: int | None = None,
    ) -> tuple[httpx.Response, dict[str, str]]:
        nonlocal current
        version = current["version"] + 1
        headers = context.headers(actor, key=str(uuid4()), version=current["version"])
        response = context.client.post(target + "/" + route, headers=headers, json=body)
        current = _snapshot(
            context,
            response,
            status=200,
            state=state,
            version=version,
            request_id=request_id,
            assignee_id=assignee_id,
        )
        if design_number is not None:
            design = current["latest_design_version"]
            require(
                isinstance(design, dict)
                and design["number"] == design_number
                and design["designer_id"] == assignee_id,
                "design_version_invalid",
            )
            if route == "deliveries":
                require(
                    design["result_urls"] == body["result_urls"]
                    and design["notes"] == body["notes"],
                    "design_version_invalid",
                )
        context.emit(
            {"deliveries": "design_delivered", "revisions": "revision_requested"}.get(route, route),
            request_id=request_id,
            state=state,
            version=version,
            **({"design_number": design_number} if design_number is not None else {}),
        )
        return response, headers

    submitted, submit_headers = command("requester-a", "submit", {}, "submitted")
    assigned_id = context.runtime["clients"]["designer-a"]["account_id"]
    assignee_id = context.runtime["clients"]["designer-b"]["account_id"]
    command(
        "coordinator", "assign", {"designer_id": assigned_id}, "assigned", assignee_id=assigned_id
    )
    # A cached successful command returns its original snapshot after the aggregate advances.
    retry = context.client.post(target + "/submit", headers=submit_headers, json={})
    context.expect(retry, 200, "cached_submit_failed")
    _cached(submitted, retry)
    early_facts = _facts(context, request_id)
    require(
        [(row["event_type"], row["aggregate_version"]) for row in early_facts["events"]]
        == [("submit", 2), ("assign", 3)]
        and all(row["delivery_count"] == 1 for row in early_facts["events"])
        and len(early_facts["audit"]) == 3,
        "cached_submit_duplicated_effects",
    )
    context.emit("cached_submit_retry", request_id=request_id, original_version=2, outbox_count=2)
    command(
        "coordinator",
        "reassign",
        {"designer_id": assignee_id, "reason": "Route the campaign to the available designer"},
        "assigned",
        assignee_id=assignee_id,
    )
    _denied(
        context, context.client.get(target, headers=context.headers("designer-a")), 404, "not_found"
    )
    _denied(
        context,
        context.client.get(target + "/history", headers=context.headers("designer-a")),
        404,
        "not_found",
    )
    _denied(
        context,
        context.client.post(
            target + "/start",
            headers=context.headers("designer-a", key=str(uuid4()), version=current["version"]),
            json={},
        ),
        404,
        "not_found",
    )
    _denied(
        context,
        context.client.get(target, headers=context.headers("requester-b")),
        404,
        "not_found",
    )
    context.emit(
        "current_visibility_enforced", request_id=request_id, denied_count=4, http_status=404
    )
    command("designer-b", "start", {}, "in_progress", assignee_id=assignee_id)
    command(
        "designer-b",
        "deliveries",
        {
            "result_urls": ["https://example.test/gate5/design-v1"],
            "notes": "First design for review",
        },
        "in_review",
        assignee_id=assignee_id,
        design_number=1,
    )
    command(
        "requester-a",
        "revisions",
        {"notes": "Improve the call to action contrast"},
        "revision_requested",
        assignee_id=assignee_id,
        design_number=1,
    )
    command("designer-b", "start", {}, "in_progress", assignee_id=assignee_id, design_number=1)
    command(
        "designer-b",
        "deliveries",
        {
            "result_urls": ["https://example.test/gate5/design-v2"],
            "notes": "Revised contrast ready",
        },
        "in_review",
        assignee_id=assignee_id,
        design_number=2,
    )
    _denied(
        context,
        context.client.post(
            target + "/approve",
            headers=context.headers("coordinator", key=str(uuid4()), version=current["version"]),
            json={},
        ),
        403,
        "forbidden",
    )
    context.emit("requester_approval_required", request_id=request_id, http_status=403)
    command("requester-a", "approve", {}, "completed", assignee_id=assignee_id, design_number=2)
    # Create retries also keep original status, bytes, ETag, and Location at the end of the workflow.
    retried_create = context.client.post(
        api + "/v1/requests", headers=create_headers, json={"brief": brief}
    )
    context.expect(retried_create, 201, "cached_create_failed")
    _cached(created, retried_create)
    context.emit("cached_create_retry", request_id=request_id, original_version=1, http_status=201)
    _denied(
        context,
        context.client.post(
            api + "/v1/requests",
            headers=create_headers,
            json={"brief": {**brief, "title": brief["title"] + " changed"}},
        ),
        409,
        "idempotency_conflict",
    )
    context.emit("changed_input_key_conflict", request_id=request_id, http_status=409)

    expected = [
        "create",
        "submit",
        "assign",
        "reassign",
        "start",
        "deliver",
        "request_revision",
        "start",
        "deliver",
        "approve",
    ]
    history = context.expect(
        context.client.get(target + "/history?limit=100", headers=context.headers("requester-a")),
        200,
        "workflow_history_invalid",
    )
    require(
        history.get("next_cursor") is None
        and isinstance(history.get("items"), list)
        and [item["command"] for item in reversed(history["items"])] == expected
        and [item["aggregate_version"] for item in reversed(history["items"])]
        == list(range(1, 11)),
        "workflow_history_invalid",
    )
    facts = _facts(context, request_id)
    require(
        [row["command"] for row in facts["audit"]] == expected
        and [row["aggregate_version"] for row in facts["audit"]] == list(range(1, 11))
        and [row["event_type"] for row in facts["events"]] == expected[1:]
        and [row["aggregate_version"] for row in facts["events"]] == list(range(2, 11))
        and all(row["delivery_count"] == 1 for row in facts["events"])
        and facts["design_count"] == 2,
        "workflow_atomic_effects_invalid",
    )
    final = _snapshot(
        context,
        context.client.get(target, headers=context.headers("requester-a")),
        status=200,
        state="completed",
        version=10,
        request_id=request_id,
        assignee_id=assignee_id,
    )
    require(final == current, "workflow_final_snapshot_invalid")
    result = {
        "request_id": request_id,
        "state": "completed",
        "version": 10,
        "audit_count": len(facts["audit"]),
        "outbox_count": len(facts["events"]),
        "design_count": facts["design_count"],
        "cached_retry_count": 2,
        "idempotency_conflict_count": 1,
        "access_denial_count": 5,
    }
    context.emit("workflow_completed", **result)
    result["race"] = _race(context, api)
    return result
