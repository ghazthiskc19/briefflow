"""Real PostgreSQL/issuer readiness and process-startup failure acceptance."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from gate3_support import Gate3Database
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from briefflow.app import create_app
from briefflow.config import Settings
from briefflow.healthcheck import check_worker
from briefflow.receiver import create_receiver_app

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def wrong_revision_database(
    runtime: dict[str, Any],
    gate3_database: Gate3Database,
) -> Iterator[str]:
    """A separate owned database, never a version edit in the shared normal database."""
    name = gate3_database.create()
    migrator_url = make_url(runtime["migration_database_url"]).set(database=name)
    engine = create_engine(migrator_url, hide_parameters=True)
    try:
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE alembic_version (version_num varchar(32))"))
            connection.execute(
                text("INSERT INTO alembic_version(version_num) VALUES ('gate4_not_head')")
            )
            connection.execute(
                text("GRANT SELECT ON alembic_version TO briefflow_api,briefflow_worker")
            )
        yield name
    finally:
        engine.dispose()
        gate3_database.drop(name)


def database_settings(settings: Settings, runtime: dict[str, Any], name: str) -> Settings:
    def url(raw: str) -> str:
        return make_url(raw).set(database=name).render_as_string(hide_password=False)

    return settings.model_copy(
        update={
            "database_url": url(runtime["environment"]["BF_DATABASE_URL"]),
            "worker_database_url": url(runtime["worker_database_url"]),
            "receiver_database_url": url(runtime["receiver_database_url"]),
        }
    )


def private_environment(runtime: dict[str, Any]) -> dict[str, str]:
    environment = {key: value for key, value in os.environ.items() if not key.startswith("BF_")}
    environment.update({key: str(value) for key, value in runtime["environment"].items()})
    return environment


def run_worker(environment: dict[str, str], tmp_path: Path) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "briefflow.bootstrap",
                "worker",
                "--once",
                "--config",
                str(tmp_path / "not-generated.json"),
            ],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired):
        pytest.fail(
            "Worker startup did not terminate within its bounded startup window", pytrace=False
        )


def require_redacted(output: str, private_values: list[str]) -> None:
    if any(value and value in output for value in private_values):
        pytest.fail("Runtime startup exposed private input", pytrace=False)
    if "Traceback (most recent call last)" in output:
        pytest.fail("Runtime startup emitted an unsanitized traceback", pytrace=False)


def test_api_ready_fails_closed_on_owned_wrong_schema_revision(
    settings: Settings,
    runtime: dict[str, Any],
    wrong_revision_database: str,
) -> None:
    isolated = database_settings(settings, runtime, wrong_revision_database)
    with TestClient(create_app(isolated), raise_server_exceptions=False) as client:
        assert client.get("/health/live").status_code == 200
        response = client.get("/health/ready")
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "temporarily_unavailable"


@pytest.mark.parametrize("age", [0, 60])
def test_worker_ready_requires_live_head_in_its_real_database(
    settings: Settings,
    runtime: dict[str, Any],
    wrong_revision_database: str,
    tmp_path: Path,
    age: int,
) -> None:
    heartbeat = tmp_path / "ready.json"
    now = time.monotonic()
    heartbeat.write_text(json.dumps({"pid": os.getpid(), "updated_at": now - age}))
    assert check_worker(settings, heartbeat, now=now)
    isolated = database_settings(settings, runtime, wrong_revision_database)
    assert not check_worker(isolated, heartbeat, now=now)


def test_worker_process_refuses_wrong_schema_without_processing(
    runtime: dict[str, Any],
    wrong_revision_database: str,
    tmp_path: Path,
) -> None:
    environment = private_environment(runtime)
    worker_url = make_url(runtime["worker_database_url"]).set(database=wrong_revision_database)
    environment["BF_DATABASE_URL"] = worker_url.render_as_string(hide_password=False)
    environment["BF_WORKER_DATABASE_URL"] = environment["BF_DATABASE_URL"]
    result = run_worker(environment, tmp_path)
    if result.returncode == 0:
        pytest.fail("Invalid worker startup unexpectedly succeeded", pytrace=False)
    require_redacted(result.stdout + result.stderr, [worker_url.password or ""])
    if '"event":"worker_ready"' in (result.stdout + result.stderr).replace(" ", ""):
        pytest.fail("Wrong-revision worker reported readiness", pytrace=False)


def test_receiver_ready_requires_its_owned_schema(
    settings: Settings,
    runtime: dict[str, Any],
    wrong_revision_database: str,
) -> None:
    isolated = database_settings(settings, runtime, wrong_revision_database)
    with TestClient(create_receiver_app(isolated), raise_server_exceptions=False) as client:
        assert client.get("/health/live").status_code == 200
        response = client.get("/health/ready")
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "temporarily_unavailable"


def test_receiver_ready_requires_its_seed_counter(gate3: Any) -> None:
    with gate3.admin.begin() as connection:
        connection.execute(
            text("DELETE FROM receiver.receiver_counters WHERE consumer_id='briefflow'")
        )
    try:
        # This is the real isolated Gate 3 receiver process over TCP.
        with httpx.Client(timeout=2, trust_env=False) as client:
            response = client.get(
                gate3.receiver.url.removesuffix("/webhooks/briefflow") + "/health/ready"
            )
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "temporarily_unavailable"
    finally:
        with gate3.admin.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO receiver.receiver_counters(consumer_id,effects_count) "
                    "VALUES ('briefflow',0)"
                )
            )


def test_worker_invalid_settings_exit_redacts_private_input(
    runtime: dict[str, Any],
    tmp_path: Path,
) -> None:
    marker = "gate4-private-setting-" + uuid4().hex
    environment = private_environment(runtime)
    environment["BF_DATABASE_POOL_SIZE"] = marker
    result = run_worker(environment, tmp_path)
    if result.returncode == 0:
        pytest.fail("Invalid worker startup unexpectedly succeeded", pytrace=False)
    require_redacted(result.stdout + result.stderr, [marker])


def test_worker_bad_credentials_exit_redacts_private_input(
    runtime: dict[str, Any],
    tmp_path: Path,
) -> None:
    marker = "gate4-private-password-" + uuid4().hex
    environment = private_environment(runtime)
    worker_url = make_url(runtime["worker_database_url"]).set(password=marker)
    environment["BF_DATABASE_URL"] = worker_url.render_as_string(hide_password=False)
    environment["BF_WORKER_DATABASE_URL"] = environment["BF_DATABASE_URL"]
    result = run_worker(environment, tmp_path)
    if result.returncode == 0:
        pytest.fail("Invalid worker startup unexpectedly succeeded", pytrace=False)
    require_redacted(result.stdout + result.stderr, [marker])
