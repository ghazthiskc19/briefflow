"""Integration fixtures target only the generated, dedicated local environment."""

import json
import re
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine, make_url

from briefflow.app import create_app
from briefflow.config import Settings

ROOT = Path(__file__).resolve().parents[1]


class PrivateRuntime(dict[str, Any]):
    def __repr__(self) -> str:
        return "<local runtime: credentials redacted>"


class PrivateHeaders(dict[str, str]):
    def __repr__(self) -> str:
        return "<HTTP headers: bearer token redacted>"


@pytest.fixture(scope="session")
def runtime() -> dict[str, Any]:
    path = ROOT / ".local" / "runtime.json"
    if not path.exists():
        pytest.fail("Run uv run python scripts/dev.py setup before integration tests")
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    state = json.loads((ROOT / ".local" / "state.json").read_text(encoding="utf-8"))
    profile = data.get("profile")
    fields = {"project", "postgres_port", "keycloak_port", "api_port", "receiver_port"}
    if (
        not isinstance(profile, dict)
        or set(profile) != fields
        or not isinstance(profile.get("project"), str)
        or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", profile["project"])
        or state.get("version") != 1
        or state.get("project") != profile["project"]
        or state.get("profile") != profile
    ):
        pytest.fail("Generated local environment has no matching persisted project profile")
    ports = [profile[key] for key in sorted(fields - {"project"})]
    if any(type(port) is not int or not 1024 <= port <= 65535 for port in ports) or len(
        set(ports)
    ) != len(ports):
        pytest.fail("Generated local environment has an invalid port profile")
    database_urls = {
        "briefflow_admin": data["admin_database_url"],
        "briefflow_migrator": data["migration_database_url"],
        "briefflow_worker": data["worker_database_url"],
        "briefflow_receiver": data["receiver_database_url"],
        "briefflow_api": data["environment"]["BF_DATABASE_URL"],
    }
    for role, raw_url in database_urls.items():
        url = make_url(raw_url)
        if (
            url.drivername != "postgresql+psycopg"
            or url.host != "127.0.0.1"
            or url.port != profile["postgres_port"]
            or url.database != "briefflow"
            or url.username != role
            or not url.password
            or url.query
        ):
            pytest.fail("Refusing integration tests against an unrecognized local database")
    expected_issuer = f"http://localhost:{profile['keycloak_port']}/realms/briefflow"
    if data["environment"]["BF_OIDC_ISSUER"] != expected_issuer:
        pytest.fail("Generated issuer does not match the persisted local project profile")
    return PrivateRuntime(data)


@pytest.fixture(scope="session")
def settings(runtime: dict[str, Any]) -> Settings:
    env = runtime["environment"]
    values = {key.removeprefix("BF_").lower(): value for key, value in env.items()}
    values["oidc_allowed_clients"] = json.loads(env["BF_OIDC_ALLOWED_CLIENTS"])
    return Settings(**values)


@pytest.fixture(scope="session")
def admin_engine(runtime: dict[str, Any]) -> Iterator[Engine]:
    engine = create_engine(runtime["admin_database_url"], echo=False, hide_parameters=True)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings), raise_server_exceptions=False) as client:
        yield client


@pytest.fixture(scope="session")
def token(runtime: dict[str, Any], settings: Settings) -> Iterator[Callable[..., str]]:
    cache: dict[tuple[str, str], tuple[str, float]] = {}
    with httpx.Client(timeout=5, trust_env=False) as issuer_client:

        def issue(name: str = "requester-a", *, issuer: str | None = None) -> str:
            item = runtime["clients"][name]
            base = issuer or item.get("issuer", settings.oidc_issuer)
            key = (name, base)
            if name != "short-lived" and key in cache:
                cached, expiry = cache[key]
                if time.time() + 15 < expiry:
                    return cached
            response = issuer_client.post(
                f"{base}/protocol/openid-connect/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": name,
                    "client_secret": item["secret"],
                },
            )
            if response.status_code != 200:
                pytest.fail(
                    f"Real issuer refused fixture client {name}: HTTP {response.status_code}"
                )
            result: str = response.json()["access_token"]
            # Expiry is used only for fixture reuse, never to authenticate API requests.
            expiry = float(jwt.decode(result, options={"verify_signature": False})["exp"])
            cache[key] = (result, expiry)
            return result

        yield issue


@pytest.fixture
def headers(token: Callable[..., str]) -> dict[str, str]:
    return PrivateHeaders({"Authorization": f"Bearer {token()}", "Idempotency-Key": str(uuid4())})


@pytest.fixture
def complete_brief() -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "title": f"ICN workshop {uuid4()}",
        "activity_name": "Networking workshop",
        "objective": "Announce registration",
        "target_audience": "FILKOM students",
        "publication_channel": "instagram",
        "design_format": "story",
        "dimensions_px": {"width": 1080, "height": 1920},
        "output_count": 1,
        "final_copy": "Register for the workshop",
        "call_to_action": "Register now",
        "publication_at": (now + timedelta(days=3)).isoformat(),
        "design_deadline_at": (now + timedelta(days=2)).isoformat(),
    }
