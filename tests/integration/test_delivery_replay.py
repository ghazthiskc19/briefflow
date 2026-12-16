"""Coordinator-only monitoring and audited, idempotent replay over the real API."""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from briefflow.app import create_app
from briefflow.requests.access import account_lock_key

pytestmark = pytest.mark.integration


def dead_letter(gate3: Any) -> UUID:
    job_id = gate3.new_job()
    gate3.receiver.statuses = [400]
    assert gate3.worker().run_once()
    assert gate3.job(job_id)["status"] == "dead_letter"
    return job_id


def test_replay_creates_one_audited_generation_and_cached_snapshot(gate3: Any) -> None:
    source_id = dead_letter(gate3)
    source = gate3.job(source_id)
    key = str(uuid4())
    original = gate3.replay(source_id, key=key, version=source["version"])
    assert original.status_code == 201, original.text
    replay = original.json()
    new_id = UUID(replay["id"])
    assert replay["event_id"] == str(source["event_id"])
    assert replay["generation"] == 1 and replay["attempt_count"] == 0
    assert replay["status"] == "pending"
    assert original.headers["location"] == f"/v1/notification-deliveries/{new_id}"
    assert original.headers["etag"] == '"1"'
    assert gate3.job(source_id)["version"] == source["version"] + 1
    assert gate3.job(source_id)["status"] == "dead_letter"
    assert gate3.worker().run_once()
    assert gate3.job(new_id)["status"] == "succeeded"
    retried = gate3.replay(source_id, key=key, version=source["version"])
    assert retried.status_code == 201
    assert retried.content == original.content
    assert retried.headers["location"] == original.headers["location"]
    assert retried.headers["etag"] == original.headers["etag"]
    changed = gate3.replay(source_id, key=key, version=source["version"], reason="Different reason")
    assert changed.status_code == 409
    assert changed.json()["error"]["code"] == "idempotency_conflict"
    with gate3.admin.connect() as con:
        audit = con.execute(
            text("SELECT source_delivery_id,new_delivery_id,reason FROM delivery_replays")
        ).one()
        assert audit == (source_id, new_id, "Retry after receiver recovery")
        assert con.execute(text("SELECT count(*) FROM notification_deliveries")).scalar_one() == 2
        assert con.execute(text("SELECT count(*) FROM outbox_events")).scalar_one() == 1
    assert gate3.effects() == (1, 1)


def test_only_latest_dead_letter_generation_can_be_replayed(gate3: Any) -> None:
    source_id = dead_letter(gate3)
    first = gate3.replay(source_id)
    assert first.status_code == 201
    next_id = UUID(first.json()["id"])
    gate3.receiver.statuses = [400]
    assert gate3.worker().run_once()
    assert gate3.job(next_id)["status"] == "dead_letter"
    old = gate3.replay(source_id)
    assert old.status_code == 409
    assert old.json()["error"]["code"] == "not_latest_generation"
    latest = gate3.replay(next_id)
    assert latest.status_code == 201
    assert latest.json()["generation"] == 2
    assert latest.json()["event_id"] == first.json()["event_id"]
    assert gate3.worker().run_once()
    assert gate3.effects() == (1, 1)


@pytest.mark.parametrize("same_key", [True, False])
def test_parallel_replay_creates_one_generation(gate3: Any, same_key: bool) -> None:
    source_id = dead_letter(gate3)
    version = gate3.job(source_id)["version"]
    gate3.client.get("/health/ready")
    gate3.token("coordinator")
    barrier = Barrier(2)
    key = str(uuid4())

    def replay(_: int) -> Any:
        barrier.wait(timeout=3)
        return gate3.replay(source_id, key=key if same_key else str(uuid4()), version=version)

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(replay, range(2)))
    assert sorted(r.status_code for r in responses) == ([201, 201] if same_key else [201, 412])
    if same_key:
        assert responses[0].content == responses[1].content
    with gate3.admin.connect() as con:
        assert con.execute(text("SELECT count(*) FROM delivery_replays")).scalar_one() == 1
        assert con.execute(text("SELECT count(*) FROM notification_deliveries")).scalar_one() == 2
    assert gate3.job(source_id)["version"] == version + 1


def test_noncoordinators_cannot_list_read_or_replay_even_with_cached_key(gate3: Any) -> None:
    source_id = dead_letter(gate3)
    source = gate3.job(source_id)
    key = str(uuid4())
    assert gate3.replay(source_id, key=key, version=source["version"]).status_code == 201
    for actor in ("requester-a", "designer-a", "inactive", "unmapped"):
        assert (
            gate3.client.get(
                "/v1/notification-deliveries", headers=gate3.headers(actor)
            ).status_code
            == 403
        )
        assert (
            gate3.client.get(
                f"/v1/notification-deliveries/{source_id}", headers=gate3.headers(actor)
            ).status_code
            == 403
        )
        assert (
            gate3.replay(source_id, actor=actor, key=key, version=source["version"]).status_code
            == 403
        )
    assert gate3.client.get("/v1/notification-deliveries").status_code == 401
    with gate3.admin.connect() as con:
        coordinator = con.execute(
            text("SELECT id FROM accounts WHERE role='coordinator'")
        ).scalar_one()
    try:
        with gate3.admin.begin() as con:
            con.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": account_lock_key(coordinator)}
            )
            con.execute(
                text("UPDATE accounts SET is_active=false WHERE id=:id"), {"id": coordinator}
            )
        assert gate3.replay(source_id, key=key, version=source["version"]).status_code == 403
    finally:
        with gate3.admin.begin() as con:
            con.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": account_lock_key(coordinator)}
            )
            con.execute(
                text("UPDATE accounts SET is_active=true WHERE id=:id"), {"id": coordinator}
            )


def test_pending_replay_stale_version_and_missing_precondition_do_not_mutate(gate3: Any) -> None:
    source = dead_letter(gate3)
    row = gate3.job(source)
    job_id = gate3.new_job()
    assert gate3.replay(job_id).status_code == 409
    stale = gate3.replay(source, version=row["version"] - 1)
    assert stale.status_code == 412
    missing = gate3.client.post(
        f"/v1/notification-deliveries/{source}/replay",
        json={"reason": "Retry"},
        headers={
            **gate3.headers(),
            "Idempotency-Key": str(uuid4()),
        },
    )
    assert missing.status_code == 428
    assert gate3.job(source)["version"] == row["version"]


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"reason": " "},
        {"reason": "x" * 2001},
        {"reason": 1},
        {"reason": "Retry", "destination_url": "https://untrusted.invalid"},
    ],
)
def test_replay_reason_is_strict_and_destination_is_not_client_controlled(
    gate3: Any, body: dict[str, Any]
) -> None:
    # Transport validation precedes target lookup: a real dead-letter delivery
    # is unnecessary and would conceal a wrong validation-versus-404 order.
    source = uuid4()
    key = str(uuid4())
    result = gate3.client.post(
        f"/v1/notification-deliveries/{source}/replay",
        json=body,
        headers={
            **gate3.headers(),
            "Idempotency-Key": key,
            "If-Match": '"1"',
        },
    )
    assert result.status_code == 422
    with gate3.admin.connect() as con:
        assert con.execute(text("SELECT count(*) FROM notification_deliveries")).scalar_one() == 0
        assert (
            con.execute(
                text("SELECT count(*) FROM idempotency_records WHERE key=:key"), {"key": key}
            ).scalar_one()
            == 0
        )


def test_monitoring_pages_are_bounded_and_hide_payloads_tokens_and_secrets(gate3: Any) -> None:
    first, second, third = gate3.new_job(), gate3.new_job(), gate3.new_job()
    response = gate3.client.get(
        "/v1/notification-deliveries",
        params={"limit": 2, "status": "pending"},
        headers=gate3.headers(),
    )
    assert response.status_code == 200
    page = response.json()
    assert len(page["items"]) == 2 and page["next_cursor"] is not None
    following = gate3.client.get(
        "/v1/notification-deliveries",
        params={"limit": 2, "status": "pending", "after": page["next_cursor"]},
        headers=gate3.headers(),
    )
    assert following.status_code == 200
    items = page["items"] + following.json()["items"]
    assert {item["id"] for item in items} == {str(first), str(second), str(third)}
    wrong_filter = gate3.client.get(
        "/v1/notification-deliveries",
        params={"status": "retry", "after": page["next_cursor"]},
        headers=gate3.headers(),
    )
    assert wrong_filter.status_code == 400
    gate3.receiver.statuses = [500]
    worker = gate3.worker()
    claim = worker.claim_next()
    assert claim is not None
    assert worker.acknowledge(claim, worker.send_claim(claim))
    gate3.due(claim.delivery_id)
    retry = worker.claim_next()
    assert retry is not None
    assert worker.acknowledge(retry, worker.send_claim(retry))
    detail = gate3.client.get(
        f"/v1/notification-deliveries/{claim.delivery_id}",
        params={"attempt_limit": 1},
        headers=gate3.headers(),
    )
    assert detail.status_code == 200
    attempt_page = detail.json()["attempt_events"]
    assert len(attempt_page["items"]) == 1 and attempt_page["next_cursor"] is not None
    rest = gate3.client.get(
        f"/v1/notification-deliveries/{claim.delivery_id}",
        params={"attempt_after": attempt_page["next_cursor"], "attempt_limit": 100},
        headers=gate3.headers(),
    )
    assert rest.status_code == 200
    attempts = attempt_page["items"] + rest.json()["attempt_events"]["items"]
    assert len({item["id"] for item in attempts}) == 4
    wire = json.dumps([items, detail.json(), rest.json()])
    assert (
        "claim_token" not in wire
        and "payload_bytes" not in wire
        and "Registration is open" not in wire
    )
    assert gate3.settings.webhook_secret.get_secret_value() not in wire


@pytest.mark.parametrize(
    "query",
    [
        {"limit": 0},
        {"limit": 101},
        {"unknown": "private_query_value"},
        {"status": "invalid"},
        {"after": "!"},
        {"after": "a" * 1025},
    ],
)
def test_monitoring_query_validation(gate3: Any, query: dict[str, Any]) -> None:
    response = gate3.client.get(
        "/v1/notification-deliveries", params=query, headers=gate3.headers()
    )
    assert response.status_code == (400 if "after" in query else 422)
    assert "private_query_value" not in response.text


def test_replay_failure_rolls_back_source_generation_audit_and_idempotency(gate3: Any) -> None:
    source = dead_letter(gate3)
    before = gate3.job(source)
    key = str(uuid4())

    def fail(_: Session) -> None:
        raise RuntimeError("private replay rollback proof")

    with TestClient(
        create_app(gate3.settings, before_commit=fail), raise_server_exceptions=False
    ) as broken:
        failed = broken.post(
            f"/v1/notification-deliveries/{source}/replay",
            json={"reason": "Rollback"},
            headers={
                **gate3.headers(),
                "Idempotency-Key": key,
                "If-Match": f'"{before["version"]}"',
            },
        )
        assert failed.status_code == 500
    assert gate3.job(source) == before
    with gate3.admin.connect() as con:
        assert con.execute(text("SELECT count(*) FROM delivery_replays")).scalar_one() == 0
        assert con.execute(text("SELECT count(*) FROM notification_deliveries")).scalar_one() == 1
        assert (
            con.execute(
                text("SELECT count(*) FROM idempotency_records WHERE key=:key"), {"key": key}
            ).scalar_one()
            == 0
        )
    recovered = gate3.replay(source, key=key, version=before["version"], reason="Rollback")
    assert recovered.status_code == 201
