"""Repeated local provisioning must recognize its database and retain requests."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

pytestmark = pytest.mark.integration


def test_repeated_setup_keeps_existing_request(
    client: TestClient,
    headers: dict[str, str],
    runtime: dict[str, Any],
) -> None:
    created = client.post(
        "/v1/requests", json={"brief": {"title": "Retain this draft"}}, headers=headers
    )
    assert created.status_code == 201, created.text
    request_id = created.json()["id"]
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [sys.executable, "scripts/dev.py", "setup"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, "Repeated local setup refused its existing database"
    # No profile flags: setup must retain this checkout's generated project and ports.
    persisted = json.loads((root / ".local" / "runtime.json").read_text(encoding="utf-8"))
    assert persisted["profile"] == runtime["profile"]
    retained = client.get(f"/v1/requests/{request_id}", headers=headers)
    assert retained.status_code == 200
    assert retained.json() == created.json()
    assert retained.headers["etag"] == created.headers["etag"]
