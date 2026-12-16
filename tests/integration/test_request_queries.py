"""Gate 2 query acceptance using the real issuer and PostgreSQL fixtures."""

import base64
import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.engine import Engine

from briefflow.db import make_session_factory
from briefflow.errors import Problem
from briefflow.identity import VerifiedIdentity
from briefflow.requests.queries import RequestQueries
from briefflow.schema import accounts, requests

pytestmark = pytest.mark.integration

_SUMMARY_KEYS = {
    "id",
    "owner_id",
    "assignee_id",
    "title",
    "state",
    "version",
    "created_at",
    "updated_at",
    "submitted_at",
}
_DESIGN_KEYS = {"id", "number", "designer_id", "result_urls", "notes", "created_at"}
_AUDIT_KEYS = {
    "id",
    "request_id",
    "actor_id",
    "command",
    "from_state",
    "to_state",
    "aggregate_version",
    "request_correlation_id",
    "reason",
    "notes",
    "from_assignee_id",
    "to_assignee_id",
    "design_version",
    "created_at",
}


def _pin_requests(engine: Engine, snapshots: list[dict[str, Any]]) -> None:
    # Only this test's rows are adjusted. Future timestamps put them ahead of
    # retained Gate 1/other-test data without deleting or counting shared rows.
    timestamp = datetime.now(UTC) + timedelta(days=36500)
    with engine.begin() as connection:
        connection.execute(
            update(requests)
            .where(
                requests.c.id.in_([UUID(item["id"]) for item in snapshots]),
            )
            .values(created_at=timestamp, updated_at=timestamp)
        )


def _accepted(response: Any) -> dict[str, Any]:
    assert response.status_code == 200
    result: dict[str, Any] = response.json()
    return result


def _page(
    client: TestClient,
    flow: Any,
    actor: str,
    *,
    state: str | None = None,
    after: str | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    params: dict[str, Any] = {"limit": limit}
    if state is not None:
        params["state"] = state
    if after is not None:
        params["after"] = after
    return _accepted(client.get("/v1/requests", params=params, headers=flow.headers(actor)))


def _encoded(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _decoded(cursor: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads(
        base64.urlsafe_b64decode(
            cursor + "=" * (-len(cursor) % 4),
        )
    )
    return result


def test_lists_reapply_role_visibility_and_state_filters(
    client: TestClient,
    flow: Any,
    admin_engine: Engine,
) -> None:
    draft_a = flow.create(actor="requester-a", brief={}).json()
    draft_b = flow.create(actor="requester-b", brief={}).json()
    submitted_a = flow.submitted()
    assigned_a = flow.assigned(designer="designer-a")
    assigned_b = flow.assigned(owner="requester-b", designer="designer-b")
    snapshots = [draft_a, draft_b, submitted_a, assigned_a, assigned_b]
    _pin_requests(admin_engine, snapshots)
    for actor, visible in (
        ("requester-a", [draft_a, submitted_a, assigned_a]),
        ("requester-b", [draft_b, assigned_b]),
        ("designer-a", [assigned_a]),
        ("designer-b", [assigned_b]),
        ("coordinator", snapshots),
    ):
        for state in (None, "draft", "submitted", "assigned"):
            expected = {item["id"] for item in visible if state is None or item["state"] == state}
            page = _page(client, flow, actor, state=state, limit=100)
            own_items = [
                item
                for item in page["items"]
                if item["id"] in {snapshot["id"] for snapshot in snapshots}
            ]
            assert {item["id"] for item in own_items} == expected
            for item in page["items"]:
                assert set(item) == _SUMMARY_KEYS
                if state is not None:
                    assert item["state"] == state
                if actor.startswith("requester"):
                    assert item["owner_id"] == flow.runtime["clients"][actor]["account_id"]
                elif actor.startswith("designer"):
                    assert item["assignee_id"] == flow.runtime["clients"][actor]["account_id"]
            if actor == "requester-a" and state == "draft":
                assert (
                    next(item for item in own_items if item["id"] == draft_a["id"])["title"] is None
                )


def test_list_cursor_ties_change_page_size_without_duplicates(
    client: TestClient,
    flow: Any,
    admin_engine: Engine,
) -> None:
    snapshots = [flow.create().json() for _ in range(3)]
    hidden = flow.create(actor="requester-b").json()
    _pin_requests(admin_engine, [*snapshots, hidden])
    first = _page(client, flow, "requester-a", state="draft", limit=2)
    assert first["next_cursor"] is not None
    second = _page(client, flow, "requester-a", state="draft", after=first["next_cursor"], limit=1)
    ids = [item["id"] for item in [*first["items"], *second["items"]]]
    assert ids == sorted((item["id"] for item in snapshots), reverse=True)
    assert len(set(ids)) == 3
    assert len({item["created_at"] for item in [*first["items"], *second["items"]]}) == 1
    mismatched = client.get(
        "/v1/requests",
        params={
            "state": "submitted",
            "after": first["next_cursor"],
        },
        headers=flow.headers("requester-a"),
    )
    assert mismatched.status_code == 400
    assert mismatched.json()["error"]["code"] == "invalid_cursor"


def test_history_preserves_reviewed_versions_and_latest_detail(
    client: TestClient,
    flow: Any,
) -> None:
    first_review = flow.in_review()
    first_design = first_review["latest_design_version"]
    revision = _accepted(
        flow.send(
            first_review,
            "request_revision",
            "requester-a",
            body={
                "notes": "Keep the first version and change the heading",
            },
        )
    )
    started = _accepted(flow.send(revision, "start", "designer-a"))
    second_review = _accepted(
        flow.send(
            started,
            "deliver",
            "designer-a",
            body={
                "result_urls": ["https://design.example.test/results/second?download=1"],
                "notes": "Second design result",
            },
        )
    )
    second_design = second_review["latest_design_version"]
    completed = _accepted(flow.send(second_review, "approve", "requester-a"))
    assert first_design["id"] != second_design["id"]
    assert (first_design["number"], second_design["number"]) == (1, 2)
    assert set(first_design) == set(second_design) == _DESIGN_KEYS
    for actor in ("requester-a", "designer-a", "coordinator"):
        detail_response = client.get(f"/v1/requests/{completed['id']}", headers=flow.headers(actor))
        detail = _accepted(detail_response)
        assert detail["latest_design_version"] == second_design
        assert detail_response.headers["etag"] == f'"{completed["version"]}"'
        page = _accepted(
            client.get(
                f"/v1/requests/{completed['id']}/history",
                headers=flow.headers(actor),
            )
        )
        assert page["next_cursor"] is None
        history = page["items"]
        assert [item["aggregate_version"] for item in history] == list(
            range(
                completed["version"],
                0,
                -1,
            )
        )
        deliveries = [item for item in reversed(history) if item["command"] == "deliver"]
        assert [item["design_version"] for item in deliveries] == [first_design, second_design]
        reviewed = next(item for item in history if item["command"] == "request_revision")
        approved = next(item for item in history if item["command"] == "approve")
        assert reviewed["design_version"] == first_design
        assert reviewed["notes"] == "Keep the first version and change the heading"
        assert approved["design_version"] == second_design
        for item in history:
            assert set(item) == _AUDIT_KEYS
            assert item["request_id"] == completed["id"]
            assert item["created_at"].endswith("Z")
            assert len(item["created_at"].rsplit(".", 1)[1]) == 7
            if item["command"] not in {"deliver", "request_revision", "approve"}:
                assert item["design_version"] is None
    for actor in ("requester-b", "designer-b"):
        for suffix in ("", "/history"):
            response = client.get(
                f"/v1/requests/{completed['id']}{suffix}", headers=flow.headers(actor)
            )
            assert response.status_code == 404


def test_history_paginates_audits_and_binds_cursor_to_request(
    client: TestClient,
    flow: Any,
) -> None:
    snapshot = flow.in_review()
    path = f"/v1/requests/{snapshot['id']}/history"
    first = _accepted(client.get(path, params={"limit": 2}, headers=flow.headers("requester-a")))
    assert first["next_cursor"] is not None
    second = _accepted(
        client.get(
            path,
            params={
                "limit": 100,
                "after": first["next_cursor"],
            },
            headers=flow.headers("requester-a"),
        )
    )
    audits = [*first["items"], *second["items"]]
    assert len({item["id"] for item in audits}) == snapshot["version"]
    assert [(item["created_at"], item["id"]) for item in audits] == sorted(
        ((item["created_at"], item["id"]) for item in audits),
        reverse=True,
    )
    assert second["next_cursor"] is None
    other = flow.submitted()
    for other_path in (f"/v1/requests/{other['id']}/history", "/v1/requests"):
        response = client.get(
            other_path, params={"after": first["next_cursor"]}, headers=flow.headers("requester-a")
        )
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_cursor"
    list_cursor = _page(client, flow, "requester-a", limit=1)["next_cursor"]
    assert list_cursor is not None
    wrong_kind = client.get(
        path, params={"after": list_cursor}, headers=flow.headers("requester-a")
    )
    assert wrong_kind.status_code == 400


def test_cached_cursors_do_not_preserve_revoked_designer_access(
    client: TestClient,
    flow: Any,
    admin_engine: Engine,
) -> None:
    assigned = [flow.assigned() for _ in range(2)]
    _pin_requests(admin_engine, assigned)
    list_cursor = _page(client, flow, "designer-a", state="assigned", limit=1)["next_cursor"]
    assert list_cursor is not None
    path = f"/v1/requests/{assigned[0]['id']}/history"
    history_cursor = _accepted(
        client.get(path, params={"limit": 1}, headers=flow.headers("designer-a"))
    )["next_cursor"]
    assert history_cursor is not None
    for snapshot in assigned:
        _accepted(
            flow.send(
                snapshot,
                "reassign",
                "coordinator",
                body={
                    "designer_id": flow.runtime["clients"]["designer-b"]["account_id"],
                    "reason": "Reassign before work starts",
                },
            )
        )
    for suffix, params in (("", {}), ("/history", {}), ("/history", {"after": history_cursor})):
        response = client.get(
            f"/v1/requests/{assigned[0]['id']}{suffix}",
            params=params,
            headers=flow.headers("designer-a"),
        )
        assert response.status_code == 404
    after_revocation = _page(client, flow, "designer-a", state="assigned", after=list_cursor)
    assert not {item["id"] for item in after_revocation["items"]} & {
        item["id"] for item in assigned
    }
    # Cursors bind a resource/filter, not an actor: a currently authorized actor
    # may use the same history cursor, but the former designer may not.
    assert (
        client.get(
            path, params={"after": history_cursor}, headers=flow.headers("designer-b")
        ).status_code
        == 200
    )


@pytest.mark.parametrize("suffix", ["", "/00000000-0000-0000-0000-000000000001/history"])
def test_queries_require_real_authentication(client: TestClient, suffix: str) -> None:
    response = client.get(f"/v1/requests{suffix}", params={"limit": "not-an-integer"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


@pytest.mark.parametrize(
    "query",
    [
        [("unknown", "sensitive-query-value")],
        [("limit", "0")],
        [("limit", "101")],
        [("limit", "1.0")],
        [("limit", "true")],
        [("limit", "")],
        [("limit", "1"), ("limit", "2")],
        [("after", "a"), ("after", "b")],
    ],
)
@pytest.mark.parametrize("history", [False, True])
def test_query_parameters_are_strict_and_sanitized(
    client: TestClient,
    flow: Any,
    query: list[tuple[str, str]],
    history: bool,
) -> None:
    path = "/v1/requests"
    if history:
        path += f"/{flow.submitted()['id']}/history"
    response = client.get(path, params=query, headers=flow.headers("requester-a"))
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert "sensitive-query-value" not in response.text
    assert all(set(item) == {"field", "code"} for item in response.json()["error"]["details"])


@pytest.mark.parametrize(
    "query",
    [
        [("state", "not-a-state")],
        [("state", "draft"), ("state", "draft")],
    ],
)
def test_state_filter_is_strict(
    client: TestClient,
    flow: Any,
    query: list[tuple[str, str]],
) -> None:
    response = client.get("/v1/requests", params=query, headers=flow.headers("requester-a"))
    assert response.status_code == 422


def test_history_rejects_list_only_filter(client: TestClient, flow: Any) -> None:
    snapshot = flow.submitted()
    response = client.get(
        f"/v1/requests/{snapshot['id']}/history",
        params={"state": "submitted"},
        headers=flow.headers("requester-a"),
    )
    assert response.status_code == 422


@pytest.mark.parametrize(
    "mutation",
    [
        "empty",
        "padding",
        "invalid_alphabet",
        "oversized",
        "array",
        "extra",
        "missing",
        "bool_version",
        "future_version",
        "wrong_kind",
        "wrong_time_type",
        "noncanonical_time",
        "wrong_id_type",
        "noncanonical_uuid",
        "wrong_binding",
        "duplicate_field",
        "noncanonical_bits",
    ],
)
def test_cursor_decoder_rejects_malformed_metadata_without_echo(
    client: TestClient,
    flow: Any,
    mutation: str,
) -> None:
    for _ in range(2):
        flow.create()
    cursor = _page(client, flow, "requester-a", limit=1)["next_cursor"]
    assert cursor is not None
    payload = _decoded(cursor)
    if mutation == "empty":
        malformed = ""
    elif mutation == "padding":
        malformed = cursor + "="
    elif mutation == "invalid_alphabet":
        malformed = "sensitive-cursor-value!"
    elif mutation == "oversized":
        malformed = "a" * 1025
    elif mutation == "array":
        malformed = _encoded([])
    elif mutation == "duplicate_field":
        raw = json.dumps(payload, separators=(",", ":"))[:-1] + ',"v":1}'
        malformed = base64.urlsafe_b64encode(raw.encode()).rstrip(b"=").decode()
    elif mutation == "noncanonical_bits":
        # Make a valid, metadata-equivalent encoding whose unused final bits
        # are nonzero. Ensure the decoded length actually requires padding.
        payload["created_at"] = "2099-01-01T00:00:00.000000Z"
        canonical = _encoded(payload)
        raw = base64.urlsafe_b64decode(canonical + "=" * (-len(canonical) % 4))
        while len(raw) % 3 == 0:
            raw += b" "
        canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        malformed = canonical[:-1] + alphabet[alphabet.index(canonical[-1]) + 1]
    else:
        changes: dict[str, tuple[str, Any]] = {
            "extra": ("sensitive-cursor-value", "not-for-response"),
            "bool_version": ("v", True),
            "future_version": ("v", 2),
            "wrong_kind": ("kind", "history"),
            "wrong_time_type": ("created_at", 7),
            "noncanonical_time": ("created_at", "2099-01-01T00:00:00Z"),
            "wrong_id_type": ("id", []),
            "noncanonical_uuid": ("id", "{" + payload["id"] + "}"),
            "wrong_binding": ("state", "submitted"),
        }
        if mutation == "missing":
            del payload["id"]
        else:
            key, value = changes[mutation]
            payload[key] = value
        malformed = _encoded(payload)
    response = client.get(
        "/v1/requests", params={"after": malformed}, headers=flow.headers("requester-a")
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_cursor"
    assert "sensitive-cursor-value" not in response.text


@pytest.mark.parametrize(
    "method,kwargs",
    [
        ("list", {"limit": True}),
        ("list", {"limit": "1"}),
        ("list", {"limit": 0}),
        ("list", {"limit": 101}),
        ("list", {"state": ["draft"]}),
        ("list", {"after": 1}),
        ("history", {"limit": False}),
        ("history", {"after": []}),
        ("invalid_target", {}),
    ],
)
def test_non_http_query_callers_get_the_same_typed_validation(
    admin_engine: Engine,
    flow: Any,
    method: str,
    kwargs: dict[str, Any],
) -> None:
    account_id = UUID(flow.runtime["clients"]["requester-a"]["account_id"])
    with admin_engine.connect() as connection:
        actor = connection.execute(
            select(accounts.c.issuer, accounts.c.subject).where(
                accounts.c.id == account_id,
            )
        ).one()
    identity = VerifiedIdentity(actor.issuer, actor.subject)
    queries = RequestQueries(make_session_factory(admin_engine))
    with pytest.raises(Problem) as caught:
        if method == "list":
            queries.list_requests(identity, **kwargs)
        elif method == "invalid_target":
            queries.history(identity, "not-a-uuid")
        else:
            queries.history(identity, uuid4(), **kwargs)
    assert (caught.value.status, caught.value.code) == (422, "validation_error")
