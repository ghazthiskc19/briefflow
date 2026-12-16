"""Run one application process with explicit configuration and bounded shutdown."""

import argparse
import json
import logging
import os
import signal
import sys
import threading
from pathlib import Path
from types import FrameType

import uvicorn
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from briefflow.app import create_app
from briefflow.config import Settings
from briefflow.db import SCHEMA_REVISION, make_engine, make_session_factory
from briefflow.delivery.worker import Worker
from briefflow.healthcheck import clear_worker_ready, mark_worker_ready
from briefflow.receiver import create_receiver_app


def _worker(settings: Settings, *, once: bool, ready_file: Path | None = None) -> None:
    if settings.worker_database_url is None:
        raise ValueError("Worker database credential is required")
    worker_settings = settings.model_copy(
        update={"database_url": settings.worker_database_url, "database_pool_size": 2}
    )
    engine = make_engine(worker_settings)
    worker: Worker | None = None
    stop = threading.Event()

    def stopping(_: int, __: FrameType | None) -> None:
        stop.set()

    signal.signal(signal.SIGINT, stopping)
    signal.signal(signal.SIGTERM, stopping)
    logger = logging.getLogger("briefflow.delivery")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        worker = Worker(make_session_factory(engine), worker_settings)
        with engine.connect() as connection:
            revision: str = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            if revision != SCHEMA_REVISION:
                raise ValueError("Worker schema revision is not ready")
        if ready_file is not None:
            mark_worker_ready(ready_file)
        print(json.dumps({"event": "worker_ready"}), flush=True)
        if once:
            print(json.dumps({"processed": worker.run_once()}), flush=True)
            return
        while not stop.is_set():
            processed = worker.run_once()
            if ready_file is not None:
                mark_worker_ready(ready_file)
            if not processed:
                stop.wait(settings.delivery_poll_interval_seconds)
    finally:
        if worker is not None:
            worker.close()
        engine.dispose()
        if ready_file is not None:
            clear_worker_ready(ready_file)
        logger.removeHandler(handler)
        handler.close()


def _load_configuration(path: Path) -> None:
    # Container processes get only their role-specific environment, not this
    # host file containing provisioning and other roles' credentials.
    if not path.exists():
        return
    runtime = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(runtime, dict) or not isinstance(runtime.get("environment"), dict):
        raise ValueError("Invalid runtime configuration")
    for key, value in runtime["environment"].items():
        if not isinstance(key, str) or not key.startswith("BF_") or not isinstance(value, str):
            raise ValueError("Invalid runtime environment")
        os.environ.setdefault(key, value)


def main() -> None:
    parser = argparse.ArgumentParser(description="BriefFlow API, worker, and signed receiver")
    parser.add_argument("command", choices=["api", "worker", "receiver"])
    parser.add_argument("--config", type=Path, default=Path(".local/runtime.json"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int)
    parser.add_argument("--once", action="store_true", help="Run one worker iteration and exit")
    parser.add_argument("--ready-file", type=Path)
    parser.add_argument("--ssl-certfile", type=Path)
    parser.add_argument("--ssl-keyfile", type=Path)
    args = parser.parse_args()
    if args.once and args.command != "worker":
        parser.error("--once is available only for the worker")
    if args.ready_file is not None and args.command != "worker":
        parser.error("--ready-file is available only for the worker")
    if (args.ssl_certfile is None) != (args.ssl_keyfile is None):
        parser.error("TLS certificate and key must be provided together")
    if args.command == "worker" and args.ssl_certfile is not None:
        parser.error("Worker outbound TLS is configured through settings")
    try:
        if args.command == "worker" and args.ready_file is not None:
            clear_worker_ready(args.ready_file)
        _load_configuration(args.config)
        settings = Settings()
        if args.command == "worker":
            _worker(settings, once=args.once, ready_file=args.ready_file)
            return
        app = create_app(settings) if args.command == "api" else create_receiver_app(settings)
        port = args.port if args.port is not None else (18000 if args.command == "api" else 18090)
        uvicorn.run(
            app,
            host=args.host,
            port=port,
            access_log=False,
            log_level="warning",
            limit_concurrency=40,
            timeout_graceful_shutdown=35,
            ssl_certfile=str(args.ssl_certfile) if args.ssl_certfile is not None else None,
            ssl_keyfile=str(args.ssl_keyfile) if args.ssl_keyfile is not None else None,
        )
    except (OSError, ValueError, SQLAlchemyError) as error:
        # Pydantic and database exceptions can contain input values or DSNs.
        # Preserve failure status without placing those values in process logs.
        code = "configuration_error" if isinstance(error, ValueError) else "dependency_unavailable"
        print(
            json.dumps({"event": "startup_failed", "component": args.command, "error_code": code}),
            file=sys.stderr,
            flush=True,
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
