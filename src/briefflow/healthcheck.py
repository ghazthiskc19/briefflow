"""Bounded container readiness probes without exposing configuration or responses."""

import argparse
import http.client
import json
import math
import os
import ssl
import time
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from briefflow.config import Settings
from briefflow.db import SCHEMA_REVISION, make_engine

HEARTBEAT_MAX_AGE_SECONDS = 60
_MAX_BYTES = 4096


def mark_worker_ready(path: Path) -> None:
    """Atomically publish an observation, never credentials or delivery contents."""
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps({"pid": os.getpid(), "updated_at": time.monotonic()}), encoding="utf-8"
    )
    temporary.replace(path)


def clear_worker_ready(path: Path) -> None:
    path.unlink(missing_ok=True)


def check_http(url: str, *, ca_file: str | Path | None = None, timeout: float = 2) -> bool:
    """Require the actual readiness response; never follow a redirect or a proxy."""
    connection: http.client.HTTPConnection | None = None
    try:
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"http", "https"}
            or parsed.hostname is None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            return False
        if parsed.scheme == "https":
            context = ssl.create_default_context(cafile=ca_file)
            connection = http.client.HTTPSConnection(
                parsed.hostname, parsed.port, timeout=timeout, context=context
            )
        else:
            connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=timeout)
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        connection.request("GET", target)
        response = connection.getresponse()
        if response.status != 200:
            return False
        body = response.read(_MAX_BYTES + 1)
        if len(body) > _MAX_BYTES:
            return False
        payload = json.loads(body)
        return isinstance(payload, dict) and payload.get("status") == "ready"
    except (OSError, ValueError, http.client.HTTPException):
        return False
    finally:
        if connection is not None:
            connection.close()


def check_worker(settings: Settings, ready_file: Path, *, now: float | None = None) -> bool:
    """A recent worker observation and its own schema must both be ready.

    Docker owns process liveness. A heartbeat is a bounded failure detector, not
    an OS process manager; no cross-platform signal-zero liveness check is used.
    """
    try:
        with ready_file.open("rb") as handle:
            raw = handle.read(1025)
        if len(raw) > 1024:
            return False
        payload = json.loads(raw)
    except (OSError, ValueError):
        return False
    if not isinstance(payload, dict) or set(payload) != {"pid", "updated_at"}:
        return False
    if type(payload["pid"]) is not int or payload["pid"] < 1:
        return False
    updated_at = payload["updated_at"]
    if type(updated_at) not in {int, float}:
        return False
    try:
        if not math.isfinite(updated_at):
            return False
        age = (time.monotonic() if now is None else now) - updated_at
    except OverflowError:
        return False
    if not 0 <= age <= HEARTBEAT_MAX_AGE_SECONDS:
        return False
    if settings.worker_database_url is None:
        return False
    worker_settings = settings.model_copy(
        update={"database_url": settings.worker_database_url, "database_pool_size": 2}
    )
    engine = make_engine(worker_settings)
    try:
        with engine.connect() as connection:
            revision: str = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            return bool(revision == SCHEMA_REVISION)
    finally:
        engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="BriefFlow container readiness")
    parser.add_argument("component", choices=["api", "receiver", "worker"])
    parser.add_argument("--url")
    parser.add_argument("--ca-file", type=Path)
    parser.add_argument("--ready-file", type=Path)
    args = parser.parse_args()
    if args.component == "worker" and args.ready_file is None:
        parser.error("Worker readiness requires --ready-file")
    if args.component != "worker" and args.url is None:
        parser.error("HTTP readiness requires --url")
    try:
        ready = (
            check_worker(Settings(), args.ready_file)
            if args.component == "worker"
            else check_http(args.url, ca_file=args.ca_file)
        )
    except (OSError, ValueError, SQLAlchemyError):
        ready = False
    print(json.dumps({"component": args.component, "status": "ready" if ready else "unready"}))
    raise SystemExit(0 if ready else 1)


if __name__ == "__main__":
    main()
