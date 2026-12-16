"""Consumer-visible health decisions over real local HTTP and bounded heartbeats."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from briefflow.config import Settings
from briefflow.healthcheck import check_http, check_worker, clear_worker_ready, mark_worker_ready


@pytest.fixture
def health_server() -> Iterator[tuple[str, list[str]]]:
    visited: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            visited.append(self.path)
            payloads = {
                "/ready": (200, b'{"status":"ready"}'),
                "/live": (200, b'{"status":"live"}'),
                "/unavailable": (503, b'{"status":"ready"}'),
                "/invalid": (200, b"not-json"),
                "/oversized": (200, b'{"status":"ready","padding":"' + b"x" * 4096 + b'"}'),
                "/redirect": (302, b""),
            }
            status, body = payloads[self.path]
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if self.path == "/redirect":
                self.send_header("Location", "/ready")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", visited
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=1)


def test_http_health_accepts_real_ready_response(health_server: tuple[str, list[str]]) -> None:
    url, _ = health_server
    assert check_http(url + "/ready")


@pytest.mark.parametrize("path", ["/live", "/unavailable", "/invalid", "/oversized"])
def test_http_health_rejects_nonready_or_unbounded_response(
    health_server: tuple[str, list[str]],
    path: str,
) -> None:
    url, _ = health_server
    assert not check_http(url + path)


def test_http_health_does_not_follow_redirects(health_server: tuple[str, list[str]]) -> None:
    url, visited = health_server
    assert not check_http(url + "/redirect")
    assert visited == ["/redirect"]


@pytest.mark.parametrize(
    "heartbeat",
    [
        None,
        "not-json",
        json.dumps({"pid": os.getpid(), "updated_at": 39.999}),
        json.dumps({"pid": os.getpid(), "updated_at": 100.001}),
        json.dumps({"pid": 0, "updated_at": 100}),
        json.dumps({"pid": True, "updated_at": 100}),
        json.dumps({"pid": os.getpid(), "updated_at": float("nan")}),
        json.dumps({"pid": os.getpid(), "updated_at": 100}) + " " * 1025,
    ],
)
def test_worker_rejects_untrusted_heartbeat_before_opening_database(
    tmp_path: Path,
    heartbeat: str | None,
) -> None:
    ready_file = tmp_path / "ready.json"
    if heartbeat is not None:
        ready_file.write_text(heartbeat, encoding="utf-8")
    # Any attempted DB access would raise, not yield the expected False.
    settings = Settings(
        database_url="not-a-database-url",
        worker_database_url="not-a-database-url",
        oidc_issuer="http://localhost/realms/briefflow",
    )
    assert not check_worker(settings, ready_file, now=100)


def test_cleared_worker_heartbeat_is_not_ready(tmp_path: Path) -> None:
    ready_file = tmp_path / "ready.json"
    mark_worker_ready(ready_file)
    clear_worker_ready(ready_file)
    settings = Settings(
        database_url="not-a-database-url",
        worker_database_url="not-a-database-url",
        oidc_issuer="http://localhost/realms/briefflow",
    )
    assert not check_worker(settings, ready_file)
