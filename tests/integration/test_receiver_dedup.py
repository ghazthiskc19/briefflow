"""Real HTTP receiver signatures, transactional deduplication, and rollback."""

import json
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from uuid import uuid4

import httpx
import pytest
from gate3_support import RealHTTPReceiver
from sqlalchemy import text
from sqlalchemy.orm import Session

from briefflow.delivery.signing import sign_headers
from briefflow.receiver import create_receiver_app

pytestmark = pytest.mark.integration


def event(gate3: Any) -> tuple[bytes, str]:
    job_id = gate3.new_job()
    job = gate3.job(job_id)
    with gate3.admin.connect() as con:
        payload = bytes(
            con.execute(
                text("SELECT payload_bytes FROM outbox_events WHERE id=:id"),
                {"id": job["event_id"]},
            ).scalar_one()
        )
    return payload, str(job["event_id"])


def signed(
    gate3: Any, body: bytes, event_id: str, *, timestamp: int | None = None
) -> dict[str, str]:
    headers = sign_headers(
        gate3.settings.webhook_secret.get_secret_value().encode(),
        body,
        event_id=event_id,
        timestamp=timestamp,
    )
    return {**headers, "Content-Type": "application/json"}


def test_duplicate_parallel_http_requests_apply_one_effect(gate3: Any) -> None:
    body, event_id = event(gate3)
    headers = signed(gate3, body, event_id)

    def post(_: int) -> httpx.Response:
        return httpx.post(
            gate3.receiver.url, content=body, headers=headers, timeout=3, trust_env=False
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(post, range(2)))
    assert [r.status_code for r in responses] == [200, 200]
    assert sorted(r.json()["status"] for r in responses) == ["accepted", "duplicate"]
    assert gate3.effects() == (1, 1)


@pytest.mark.parametrize("mode", ["wrong_digest", "stale", "future", "tampered_body"])
def test_invalid_or_stale_signature_has_no_effect(gate3: Any, mode: str) -> None:
    body, event_id = event(gate3)
    timestamp = int(time.time()) + (3600 if mode == "future" else -3600 if mode == "stale" else 0)
    headers = signed(gate3, body, event_id, timestamp=timestamp)
    if mode == "wrong_digest":
        headers["X-BriefFlow-Signature"] = "v1=" + "0" * 64
    if mode == "tampered_body":
        body += b" "
    response = httpx.post(
        gate3.receiver.url, content=body, headers=headers, timeout=3, trust_env=False
    )
    assert response.status_code == 401
    assert gate3.effects() == (0, 0)


def test_authenticated_changed_payload_cannot_reuse_an_event_id(gate3: Any) -> None:
    body, event_id = event(gate3)
    with httpx.Client(timeout=3, trust_env=False) as http:
        original = http.post(
            gate3.receiver.url, content=body, headers=signed(gate3, body, event_id)
        )
        assert original.status_code == 200
        changed = json.loads(body)
        changed["request_correlation_id"] = str(uuid4())
        modified = json.dumps(changed, separators=(",", ":")).encode()
        conflict = http.post(
            gate3.receiver.url, content=modified, headers=signed(gate3, modified, event_id)
        )
    assert conflict.status_code == 409
    assert gate3.effects() == (1, 1)


def test_header_event_id_must_match_authenticated_payload(gate3: Any) -> None:
    body, _ = event(gate3)
    response = httpx.post(
        gate3.receiver.url,
        content=body,
        headers=signed(gate3, body, str(uuid4())),
        timeout=3,
        trust_env=False,
    )
    assert response.status_code == 400
    assert gate3.effects() == (0, 0)


@pytest.mark.parametrize("mode", ["unknown", "wrong_type", "duplicate_key", "invalid_json"])
def test_signed_invalid_payload_is_rejected_without_echo(gate3: Any, mode: str) -> None:
    body, event_id = event(gate3)
    payload = json.loads(body)
    if mode == "unknown":
        payload["private_input_marker"] = "must-not-be-returned"
        body = json.dumps(payload).encode()
    elif mode == "wrong_type":
        payload["aggregate_version"] = True
        body = json.dumps(payload).encode()
    elif mode == "duplicate_key":
        body = ('{"event_id":"' + event_id + '",' + body.decode()[1:]).encode()
    else:
        body = b"not json"
    response = httpx.post(
        gate3.receiver.url,
        content=body,
        headers=signed(gate3, body, event_id),
        timeout=3,
        trust_env=False,
    )
    assert response.status_code == (400 if mode in {"duplicate_key", "invalid_json"} else 422)
    assert "must-not-be-returned" not in response.text
    assert gate3.effects() == (0, 0)


def test_receiver_bounds_chunked_body_before_parsing(gate3: Any) -> None:
    response = httpx.post(
        gate3.receiver.url,
        content=(b" " * 1024 for _ in range(5)),
        headers={"Content-Type": "application/json"},
        timeout=3,
        trust_env=False,
    )
    assert response.status_code == 413
    assert gate3.effects() == (0, 0)


def test_receiver_failure_rolls_back_receipt_and_counter(gate3: Any) -> None:
    body, event_id = event(gate3)

    def fail(_: Session) -> None:
        raise RuntimeError("private receiver rollback proof")

    broken = RealHTTPReceiver(create_receiver_app(gate3.settings, before_commit=fail))
    broken.start()
    try:
        failed = httpx.post(
            broken.url,
            content=body,
            headers=signed(gate3, body, event_id),
            timeout=3,
            trust_env=False,
        )
        assert failed.status_code == 500
        assert "private receiver rollback proof" not in failed.text
        assert gate3.effects() == (0, 0)
    finally:
        broken.close()
    recovered = httpx.post(
        gate3.receiver.url,
        content=body,
        headers=signed(gate3, body, event_id),
        timeout=3,
        trust_env=False,
    )
    assert recovered.status_code == 200
    assert recovered.json()["status"] == "accepted"
    assert gate3.effects() == (1, 1)
