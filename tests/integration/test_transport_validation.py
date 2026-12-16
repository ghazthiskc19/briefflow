"""Gate 1 transport failures must not mutate a request or echo input."""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

pytestmark = pytest.mark.integration


@pytest.mark.parametrize(
    "tag", ["1", 'W/"1"', "*", '"0"', '"01"', '"1", "2"', '"9223372036854775808"']
)
def test_malformed_preconditions_are_rejected(
    client: TestClient, headers: dict[str, str], tag: str
) -> None:
    created = client.post("/v1/requests", json={"brief": {}}, headers=headers)
    assert created.status_code == 201, created.text
    rid = created.json()["id"]
    bad = client.post(
        f"/v1/requests/{rid}/submit",
        json={},
        headers={**headers, "Idempotency-Key": str(uuid4()), "If-Match": tag},
    )
    assert bad.status_code == 400
    assert bad.json()["error"]["code"] == "invalid_header"
    assert client.get(f"/v1/requests/{rid}", headers=headers).json()["version"] == 1


def test_missing_headers_and_create_precondition(
    client: TestClient, headers: dict[str, str]
) -> None:
    missing = client.post(
        "/v1/requests", json={"brief": {}}, headers={"Authorization": headers["Authorization"]}
    )
    assert missing.status_code == 400
    unexpected = client.post(
        "/v1/requests", json={"brief": {}}, headers={**headers, "If-Match": '"1"'}
    )
    assert unexpected.status_code == 400
    created = client.post("/v1/requests", json={"brief": {}}, headers=headers)
    assert created.status_code == 201
    response = client.post(
        f"/v1/requests/{created.json()['id']}/submit",
        json={},
        headers={**headers, "Idempotency-Key": str(uuid4())},
    )
    assert response.status_code == 428


@pytest.mark.parametrize(
    "body", [b'{"brief":{},"brief":{}}', b'{"brief":{"output_count":NaN}}', b"{broken", b"\xff"]
)
def test_nonstandard_json_is_rejected(
    client: TestClient, headers: dict[str, str], body: bytes
) -> None:
    response = client.post(
        "/v1/requests", content=body, headers={**headers, "Content-Type": "application/json"}
    )
    assert response.status_code == 400


def test_body_limit_including_chunked_stream(client: TestClient, headers: dict[str, str]) -> None:
    def chunks() -> Any:
        for _ in range(17):
            yield b" " * 4096

    response = client.post(
        "/v1/requests", content=chunks(), headers={**headers, "Content-Type": "application/json"}
    )
    assert response.status_code == 413


@pytest.mark.parametrize(
    "field,value",
    [
        ("output_count", True),
        ("output_count", "1"),
        ("output_count", 0),
        ("title", "x" * 161),
        ("reference_urls", None),
        ("reference_urls", ["http://example.com"]),
        ("reference_urls", ["https://user:pass@example.com"]),
        ("unknown", "secret-input-value"),
        ("publication_at", "2027-01-01"),
        ("publication_at", "2027-01-01T12:00:00"),
        ("publication_at", "2027-01-01T12:00:00.1234567Z"),
    ],
)
def test_invalid_brief_does_not_echo_values(
    client: TestClient, headers: dict[str, str], field: str, value: Any
) -> None:
    response = client.post("/v1/requests", json={"brief": {field: value}}, headers=headers)
    assert response.status_code == 422, response.text
    assert "secret-input-value" not in response.text
    assert '"input"' not in response.text


@pytest.mark.parametrize("late", [False, True])
def test_submit_rejects_past_deadline_or_deadline_after_publication(
    client: TestClient,
    headers: dict[str, str],
    complete_brief: dict[str, Any],
    late: bool,
) -> None:
    brief = dict(complete_brief)
    brief["design_deadline_at"] = (
        (datetime.now(UTC) + timedelta(days=5))
        if late
        else (datetime.now(UTC) - timedelta(seconds=1))
    ).isoformat()
    created = client.post("/v1/requests", json={"brief": brief}, headers=headers)
    assert created.status_code == 201, created.text
    rid = created.json()["id"]
    result = client.post(
        f"/v1/requests/{rid}/submit",
        json={},
        headers={**headers, "Idempotency-Key": str(uuid4()), "If-Match": '"1"'},
    )
    assert result.status_code == 422, result.text
    current = client.get(f"/v1/requests/{rid}", headers=headers).json()
    assert current["state"] == "draft"
    assert current["version"] == 1
