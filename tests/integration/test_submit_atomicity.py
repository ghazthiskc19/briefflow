"""Gate 1 acceptance through HTTP and the committed persistence contract."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import Engine

from briefflow.app import create_app
from briefflow.config import Settings

pytestmark = pytest.mark.integration


def row_counts(engine: Engine, request_id: str) -> tuple[int, int, int]:
    with engine.connect() as conn:
        return tuple(
            conn.execute(text(sql), {"id": UUID(request_id)}).scalar_one()
            for sql in (
                "SELECT count(*) FROM request_audit WHERE request_id=:id",
                "SELECT count(*) FROM outbox_events WHERE request_id=:id",
                "SELECT count(*) FROM notification_deliveries d JOIN outbox_events e ON e.id=d.event_id WHERE e.request_id=:id",
            )
        )


def test_draft_edit_submit_and_original_cached_responses(
    client: TestClient,
    headers: dict[str, str],
    complete_brief: dict[str, Any],
    admin_engine: Engine,
) -> None:
    first = client.post("/v1/requests", json={"brief": {}}, headers=headers)
    assert first.status_code == 201, first.text
    rid = first.json()["id"]
    assert first.headers["etag"] == '"1"'
    assert first.headers["location"] == f"/v1/requests/{rid}"
    assert row_counts(admin_engine, rid) == (1, 0, 0)
    edited_headers = {**headers, "Idempotency-Key": str(uuid4()), "If-Match": '"1"'}
    edited = client.patch(
        f"/v1/requests/{rid}/brief", json={"brief": complete_brief}, headers=edited_headers
    )
    assert edited.status_code == 200, edited.text
    assert edited.headers["etag"] == '"2"'
    assert row_counts(admin_engine, rid) == (2, 0, 0)
    submit_headers = {**headers, "Idempotency-Key": str(uuid4()), "If-Match": '"2"'}
    submitted = client.post(f"/v1/requests/{rid}/submit", json={}, headers=submit_headers)
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["state"] == "submitted"
    assert submitted.headers["etag"] == '"3"'
    assert submitted.json()["submitted_at"].endswith("Z")
    assert row_counts(admin_engine, rid) == (3, 1, 1)
    for response in (
        client.post("/v1/requests", json={"brief": {}}, headers=headers),
        client.patch(
            f"/v1/requests/{rid}/brief", json={"brief": complete_brief}, headers=edited_headers
        ),
        client.post(f"/v1/requests/{rid}/submit", json={}, headers=submit_headers),
    ):
        original = {201: first}.get(response.status_code)
        if original is None:
            original = edited if response.headers.get("etag") == '"2"' else submitted
        assert response.status_code == original.status_code
        assert response.content == original.content
        assert response.headers["etag"] == original.headers["etag"]
    current = client.get(f"/v1/requests/{rid}", headers=headers)
    assert current.json()["version"] == 3
    assert row_counts(admin_engine, rid) == (3, 1, 1)
    with admin_engine.connect() as conn:
        event = conn.execute(
            text("SELECT payload_bytes FROM outbox_events WHERE request_id=:id"), {"id": UUID(rid)}
        ).scalar_one()
        assert b'"state":"submitted"' in bytes(event)
        assert complete_brief["final_copy"].encode() not in bytes(event)
        status = conn.execute(
            text(
                "SELECT d.status FROM notification_deliveries d JOIN outbox_events e ON e.id=d.event_id WHERE e.request_id=:id"
            ),
            {"id": UUID(rid)},
        ).scalar_one()
        assert status == "pending"


def test_failure_before_commit_rolls_back_every_write_and_key_can_retry(
    settings: Settings,
    headers: dict[str, str],
    complete_brief: dict[str, Any],
    admin_engine: Engine,
) -> None:
    fail = [False]

    def before_commit(_: Any) -> None:
        if fail[0]:
            raise RuntimeError("private test failure")

    with TestClient(
        create_app(settings, before_commit=before_commit), raise_server_exceptions=False
    ) as client:
        created = client.post("/v1/requests", json={"brief": complete_brief}, headers=headers)
        assert created.status_code == 201, created.text
        rid = created.json()["id"]
        submit_headers = {**headers, "Idempotency-Key": str(uuid4()), "If-Match": '"1"'}
        fail[0] = True
        failed = client.post(f"/v1/requests/{rid}/submit", json={}, headers=submit_headers)
        assert failed.status_code == 500
        assert "private test failure" not in failed.text
        assert row_counts(admin_engine, rid) == (1, 0, 0)
        assert client.get(f"/v1/requests/{rid}", headers=headers).json()["state"] == "draft"
        with admin_engine.connect() as conn:
            assert (
                conn.execute(
                    text("SELECT count(*) FROM idempotency_records WHERE key=:key"),
                    {"key": submit_headers["Idempotency-Key"]},
                ).scalar_one()
                == 0
            )
        fail[0] = False
        retried = client.post(f"/v1/requests/{rid}/submit", json={}, headers=submit_headers)
        assert retried.status_code == 200, retried.text
        assert row_counts(admin_engine, rid) == (2, 1, 1)


def test_invalid_submit_does_not_consume_key(
    client: TestClient,
    headers: dict[str, str],
    complete_brief: dict[str, Any],
    admin_engine: Engine,
) -> None:
    created = client.post("/v1/requests", json={"brief": {}}, headers=headers)
    assert created.status_code == 201, created.text
    rid = created.json()["id"]
    submit = {**headers, "Idempotency-Key": str(uuid4()), "If-Match": '"1"'}
    invalid = client.post(f"/v1/requests/{rid}/submit", json={}, headers=submit)
    assert invalid.status_code == 422
    assert row_counts(admin_engine, rid) == (1, 0, 0)
    edit = client.patch(
        f"/v1/requests/{rid}/brief",
        json={"brief": complete_brief},
        headers={**headers, "Idempotency-Key": str(uuid4()), "If-Match": '"1"'},
    )
    assert edit.status_code == 200
    result = client.post(
        f"/v1/requests/{rid}/submit", json={}, headers={**submit, "If-Match": '"2"'}
    )
    assert result.status_code == 200, result.text
    assert row_counts(admin_engine, rid) == (3, 1, 1)


@pytest.mark.parametrize("same_key", [True, False])
def test_parallel_submit_has_one_committed_effect(
    client: TestClient,
    headers: dict[str, str],
    complete_brief: dict[str, Any],
    admin_engine: Engine,
    same_key: bool,
) -> None:
    created = client.post("/v1/requests", json={"brief": complete_brief}, headers=headers)
    assert created.status_code == 201, created.text
    rid = created.json()["id"]
    barrier = Barrier(2)
    shared_key = str(uuid4())

    def submit(_: int) -> Any:
        local = {
            **headers,
            "Idempotency-Key": shared_key if same_key else str(uuid4()),
            "If-Match": '"1"',
        }
        barrier.wait(timeout=3)
        return client.post(f"/v1/requests/{rid}/submit", json={}, headers=local)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, range(2)))
    assert sorted(r.status_code for r in results) == ([200, 200] if same_key else [200, 412])
    if same_key:
        assert results[0].content == results[1].content
    assert row_counts(admin_engine, rid) == (2, 1, 1)


def test_key_payload_conflict_is_not_a_second_create(
    client: TestClient,
    headers: dict[str, str],
    admin_engine: Engine,
) -> None:
    first = client.post("/v1/requests", json={"brief": {}}, headers=headers)
    assert first.status_code == 201, first.text
    mismatch = client.post("/v1/requests", json={"brief": {"title": "different"}}, headers=headers)
    assert mismatch.status_code == 409
    assert mismatch.json()["error"]["code"] == "idempotency_conflict"
    assert row_counts(admin_engine, first.json()["id"]) == (1, 0, 0)
