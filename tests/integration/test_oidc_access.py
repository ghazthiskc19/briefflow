"""No test signing key: every accepted token comes from local Keycloak."""

import time
from collections.abc import Callable
from typing import Any
from uuid import UUID, uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import Engine

from briefflow.config import Settings

pytestmark = pytest.mark.integration


def test_missing_and_tampered_token_do_not_create(
    client: TestClient,
    token: Callable[..., str],
    admin_engine: Engine,
) -> None:
    real = token()
    head, payload, signature = real.split(".")
    tampered = f"{head}.{payload}.{'A' if signature[0] != 'A' else 'B'}{signature[1:]}"
    for authorization in (None, "Bearer nonsense", f"Bearer {tampered}"):
        key = str(uuid4())
        headers = {"Idempotency-Key": key}
        if authorization:
            headers["Authorization"] = authorization
        response = client.post("/v1/requests", json={"brief": {}}, headers=headers)
        assert response.status_code == 401, response.text
        assert response.headers["www-authenticate"] == "Bearer"
        assert real not in response.text
        with admin_engine.connect() as conn:
            assert (
                conn.execute(
                    text("SELECT count(*) FROM idempotency_records WHERE key=:key"), {"key": key}
                ).scalar_one()
                == 0
            )


@pytest.mark.parametrize(
    "actor,status",
    [
        ("inactive", 403),
        ("unmapped", 403),
        ("designer-a", 403),
        ("coordinator", 403),
        ("wrong-audience", 401),
        ("wrong-client", 401),
    ],
)
def test_real_token_with_wrong_identity_or_claims_is_denied(
    client: TestClient,
    token: Callable[..., str],
    admin_engine: Engine,
    actor: str,
    status: int,
) -> None:
    key = str(uuid4())
    response = client.post(
        "/v1/requests",
        json={"brief": {}},
        headers={"Authorization": f"Bearer {token(actor)}", "Idempotency-Key": key},
    )
    assert response.status_code == status, response.text
    with admin_engine.connect() as conn:
        assert (
            conn.execute(
                text("SELECT count(*) FROM idempotency_records WHERE key=:key"), {"key": key}
            ).scalar_one()
            == 0
        )


def test_expired_real_token_is_denied(
    client: TestClient,
    token: Callable[..., str],
    settings: Settings,
) -> None:
    actual = token("short-lived")
    claims = jwt.decode(actual, options={"verify_signature": False})
    delay = claims["exp"] + settings.oidc_clock_leeway_seconds - time.time() + 0.2
    assert delay < 12, "Fixture must issue a short-lived real token"
    if delay > 0:
        time.sleep(delay)
    response = client.post(
        "/v1/requests",
        json={"brief": {}},
        headers={"Authorization": f"Bearer {actual}", "Idempotency-Key": str(uuid4())},
    )
    assert response.status_code == 401, response.text


def test_other_real_issuer_is_denied(
    client: TestClient,
    token: Callable[..., str],
    runtime: dict[str, Any],
) -> None:
    actual = token("wrong-issuer", issuer=runtime["other_issuer"])
    response = client.post(
        "/v1/requests",
        json={"brief": {}},
        headers={"Authorization": f"Bearer {actual}", "Idempotency-Key": str(uuid4())},
    )
    assert response.status_code == 401, response.text


def test_other_requester_cannot_read_edit_or_submit(
    client: TestClient,
    headers: dict[str, str],
    token: Callable[..., str],
) -> None:
    created = client.post("/v1/requests", json={"brief": {}}, headers=headers)
    assert created.status_code == 201, created.text
    rid = created.json()["id"]
    outsider = {
        "Authorization": f"Bearer {token('requester-b')}",
        "Idempotency-Key": str(uuid4()),
        "If-Match": '"1"',
    }
    assert client.get(f"/v1/requests/{rid}", headers=outsider).status_code == 404
    assert (
        client.patch(f"/v1/requests/{rid}/brief", json={"brief": {}}, headers=outsider).status_code
        == 404
    )
    assert client.post(f"/v1/requests/{rid}/submit", json={}, headers=outsider).status_code == 404
    current = client.get(f"/v1/requests/{rid}", headers=headers)
    assert current.json()["version"] == 1


def test_cached_success_does_not_bypass_account_deactivation(
    client: TestClient,
    headers: dict[str, str],
    runtime: dict[str, Any],
    admin_engine: Engine,
) -> None:
    created = client.post("/v1/requests", json={"brief": {}}, headers=headers)
    assert created.status_code == 201, created.text
    actor_id = UUID(runtime["clients"]["requester-a"]["account_id"])
    try:
        with admin_engine.begin() as conn:
            conn.execute(text("UPDATE accounts SET is_active=false WHERE id=:id"), {"id": actor_id})
        cached = client.post("/v1/requests", json={"brief": {}}, headers=headers)
        assert cached.status_code == 403, cached.text
    finally:
        with admin_engine.begin() as conn:
            conn.execute(text("UPDATE accounts SET is_active=true WHERE id=:id"), {"id": actor_id})
