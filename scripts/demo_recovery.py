"""Real OIDC/TCP/TLS recovery proof, confined to a disposable owned database.

The live Compose worker and queue are never stopped or modified. The only fault
seams are this harness's local 500 response and a private child after-send hook.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
from demo_servers import LocalServer, ReceiverProbe
from demo_support import DemoContext, DemoError, build_brief
from sqlalchemy import create_engine, insert, text
from sqlalchemy.engine import URL, Engine, make_url
from sqlalchemy.pool import NullPool

from briefflow.app import create_app
from briefflow.config import Settings
from briefflow.db import make_engine, make_session_factory
from briefflow.delivery.worker import Claim, Worker
from briefflow.receiver import create_receiver_app
from briefflow.schema import accounts

ROOT = Path(__file__).resolve().parents[1]
_LEGACY_PORTS = frozenset({15432, 18080, 18000, 18090})
_OWNED_NAME = re.compile(r"briefflow_demo_[0-9a-f]{32}\Z", re.ASCII)
_ROLES = {
    "admin": "admin_database_url",
    "migrator": "migration_database_url",
    "api": "BF_DATABASE_URL",
    "worker": "worker_database_url",
    "receiver": "receiver_database_url",
}
_CRASH_EXIT = 73


class _RecoveryFailure(Exception):
    """Private fixed assertion detail, translated before returning to the caller."""


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise _RecoveryFailure(code)


def _profile(runtime: dict[str, Any]) -> dict[str, Any]:
    profile = runtime.get("profile")
    _require(isinstance(profile, dict), "recovery_profile_invalid")
    expected = {"project", "postgres_port", "keycloak_port", "api_port", "receiver_port"}
    _require(set(profile) == expected, "recovery_profile_invalid")
    project = profile["project"]
    _require(
        isinstance(project, str)
        and re.fullmatch(r"briefflow-gate(?:4|5)-[a-z0-9][a-z0-9_-]*", project) is not None,
        "recovery_profile_unsafe",
    )
    ports = [profile[name] for name in expected if name != "project"]
    _require(
        all(type(port) is int and 1024 <= port <= 65535 for port in ports),
        "recovery_profile_invalid",
    )
    _require(
        len(set(ports)) == 4 and not _LEGACY_PORTS.intersection(ports),
        "recovery_profile_unsafe",
    )
    return profile


def _source_urls(runtime: dict[str, Any]) -> dict[str, URL]:
    profile = _profile(runtime)
    environment = runtime.get("environment")
    _require(isinstance(environment, dict), "recovery_configuration_invalid")
    urls: dict[str, URL] = {}
    for role, key in _ROLES.items():
        raw = environment.get(key) if key.startswith("BF_") else runtime.get(key)
        _require(isinstance(raw, str), "recovery_database_unsafe")
        try:
            url = make_url(raw)
        except Exception:
            raise _RecoveryFailure("recovery_database_unsafe") from None
        _require(
            url.drivername == "postgresql+psycopg"
            and url.host == "127.0.0.1"
            and url.port == profile["postgres_port"]
            and url.database == "briefflow"
            and url.username == "briefflow_" + role
            and bool(url.password)
            and not url.query,
            "recovery_database_unsafe",
        )
        if role in {"worker", "receiver"}:
            _require(
                environment.get(f"BF_{role.upper()}_DATABASE_URL") == raw,
                "recovery_database_unsafe",
            )
        urls[role] = url
    _require(
        environment.get("BF_OIDC_ISSUER")
        == f"http://localhost:{profile['keycloak_port']}/realms/briefflow",
        "recovery_issuer_unsafe",
    )
    return urls


def _render(url: URL) -> str:
    return url.render_as_string(hide_password=False)


def _settings(runtime: dict[str, Any], urls: dict[str, URL], certificates: Path) -> Settings:
    # Supply every default explicitly: inherited BF_* variables must not redirect
    # this harness to another database, issuer, destination, or certificate.
    values = {
        name: field.get_default(call_default_factory=True)
        for name, field in Settings.model_fields.items()
        if not field.is_required()
    }
    environment = runtime["environment"]
    for name in Settings.model_fields:
        key = "BF_" + name.upper()
        if key in environment:
            values[name] = (
                json.loads(environment[key]) if name == "oidc_allowed_clients" else environment[key]
            )
    values.update(
        database_url=_render(urls["api"]),
        worker_database_url=_render(urls["worker"]),
        receiver_database_url=_render(urls["receiver"]),
        oidc_backchannel_issuer=None,
        webhook_ca_file=str(certificates / "ca.pem"),
        database_pool_size=2,
        delivery_http_timeout_seconds=2,
        delivery_lease_seconds=10,
        delivery_max_attempts=2,
        delivery_backoff_base_seconds=0,
        delivery_backoff_cap_seconds=0,
    )
    return Settings(**values)


def _admin_engine(url: URL) -> Engine:
    return create_engine(
        url,
        poolclass=NullPool,
        hide_parameters=True,
        connect_args={
            "connect_timeout": 3,
            "options": "-c statement_timeout=5000ms -c lock_timeout=1000ms -c timezone=UTC",
        },
    )


class _OwnedDatabase:
    def __init__(self, context: DemoContext) -> None:
        self.context = context
        self.urls = _source_urls(context.runtime)
        self.name = "briefflow_demo_" + uuid4().hex
        self.urls = {role: url.set(database=self.name) for role, url in self.urls.items()}
        self.control = _admin_engine(self.urls["admin"].set(database="postgres"))
        self.engine: Engine | None = None
        self.created = False

    def __enter__(self) -> _OwnedDatabase:
        try:
            with self.control.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                # The identifier is generated here, never taken from an operator argument.
                conn.execute(text(f'CREATE DATABASE "{self.name}" OWNER briefflow_migrator'))
                self.created = True
                conn.execute(text(f'REVOKE ALL ON DATABASE "{self.name}" FROM PUBLIC'))
                conn.execute(
                    text(
                        f'GRANT CONNECT ON DATABASE "{self.name}" TO '
                        "briefflow_migrator, briefflow_api, briefflow_worker, briefflow_receiver"
                    )
                )
            self.engine = _admin_engine(self.urls["admin"])
            with self.engine.begin() as conn:
                _require(
                    conn.execute(text("SELECT current_database()")).scalar_one() == self.name,
                    "recovery_database_unsafe",
                )
                conn.execute(text("ALTER SCHEMA public OWNER TO briefflow_migrator"))
                conn.execute(text("REVOKE ALL ON SCHEMA public FROM PUBLIC"))
            environment = _child_environment()
            environment["BF_MIGRATION_DATABASE_URL"] = _render(self.urls["migrator"])
            migrated = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "alembic",
                    "-c",
                    str(ROOT / "alembic.ini"),
                    "upgrade",
                    "head",
                ],
                cwd=ROOT,
                env=environment,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=8,
                check=False,
            )
            _require(migrated.returncode == 0, "recovery_migration_failed")
            with self.engine.begin() as conn:
                for name in ("requester-a", "coordinator"):
                    actor = self.context.runtime["clients"][name]
                    conn.execute(
                        insert(accounts).values(
                            id=UUID(actor["account_id"]),
                            issuer=actor["issuer"],
                            subject=actor["subject"],
                            role=actor["role"],
                            is_active=actor["is_active"],
                        )
                    )
            return self
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        if self.engine is not None:
            self.engine.dispose()
        try:
            if self.created:
                _require(_OWNED_NAME.fullmatch(self.name) is not None, "recovery_database_unsafe")
                with self.control.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                    # Never FORCE: an outstanding harness connection is a cleanup failure.
                    conn.execute(text(f'DROP DATABASE "{self.name}"'))
                self.created = False
        except Exception:
            raise DemoError("recovery_cleanup_failed") from None
        finally:
            self.control.dispose()

    def __exit__(self, *_: Any) -> None:
        self.close()

    def row(self, sql: str, **parameters: Any) -> dict[str, Any]:
        _require(self.created and self.engine is not None, "recovery_database_unsafe")
        with self.engine.connect() as conn:
            return dict(conn.execute(text(sql), parameters).mappings().one())

    def counts(self) -> dict[str, int]:
        return self.row(
            "SELECT (SELECT count(*) FROM outbox_events) AS outbox_events, "
            "(SELECT count(*) FROM notification_deliveries) AS delivery_jobs, "
            "(SELECT count(*) FROM receiver.receiver_receipts) AS receipts, "
            "(SELECT effects_count FROM receiver.receiver_counters "
            "WHERE consumer_id = 'briefflow') AS effects"
        )

    def expire(self, delivery_id: str) -> None:
        _require(self.created and self.engine is not None, "recovery_database_unsafe")
        with self.engine.begin() as conn:
            # Controlled operator time advancement affects only this owned DB and
            # this exact in-flight claim; production queues are never touched.
            result = conn.execute(
                text(
                    "UPDATE notification_deliveries SET "
                    "lease_until = clock_timestamp() - interval '1 second' "
                    "WHERE id = :id AND status = 'in_flight'"
                ),
                {"id": UUID(delivery_id)},
            )
            _require(result.rowcount == 1, "recovery_claim_not_in_flight")


def _child_environment() -> dict[str, str]:
    return {key: value for key, value in os.environ.items() if not key.startswith("BF_")}


def _crash_after_send(_: Claim) -> None:
    # Actual process death, not an exception that might run cleanup/acknowledgement.
    os._exit(_CRASH_EXIT)


def _owned_worker(path: Path) -> int:
    """Private executable entry; never exposed as a production crash setting."""
    try:
        _require(
            path.name == "worker.json"
            and re.fullmatch(r"gate5-demo-owned-[a-z0-9_]+", path.parent.name) is not None
            and path.parent.parent.name == ".local",
            "recovery_child_configuration_invalid",
        )
        config = json.loads(path.read_text(encoding="utf-8"))
        profile = _profile(config)
        settings = Settings(**config["settings"])
        url = make_url(settings.database_url)
        _require(
            url.drivername == "postgresql+psycopg"
            and url.host == "127.0.0.1"
            and url.port == profile["postgres_port"]
            and _OWNED_NAME.fullmatch(url.database or "") is not None
            and url.username == "briefflow_worker"
            and bool(url.password)
            and not url.query,
            "recovery_child_database_unsafe",
        )
        # Only worker credentials are in this private file, not issuer client or
        # administrator credentials. A leaked inherited BF_* variable is ignored.
        engine = make_engine(settings)
        worker = Worker(make_session_factory(engine), settings, after_send=_crash_after_send)
        try:
            worker.run_once()
        finally:
            worker.close()
            engine.dispose()
        return 1  # No crash means the claimed proof did not happen.
    except Exception:
        return 1


def _crash_child(settings: Settings, directory: Path, profile: dict[str, Any]) -> int:
    path = directory / "worker.json"
    values = settings.model_dump(mode="json")
    values["database_url"] = settings.worker_database_url
    values["worker_database_url"] = None
    values["receiver_database_url"] = None
    _require(settings.webhook_secret is not None, "recovery_signing_secret_missing")
    values["webhook_secret"] = settings.webhook_secret.get_secret_value()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump({"profile": profile, "settings": values}, stream)
    try:
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--owned-worker", str(path)],
            cwd=ROOT,
            env=_child_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=6,
            check=False,
        )
        _require(result.returncode == _CRASH_EXIT, "recovery_child_did_not_crash_after_send")
        return result.returncode
    finally:
        path.unlink(missing_ok=True)


def _detail(context: DemoContext, client: httpx.Client, delivery_id: str) -> dict[str, Any]:
    return context.expect(
        client.get(
            f"/v1/notification-deliveries/{delivery_id}", headers=context.headers("coordinator")
        ),
        200,
        "recovery_delivery_detail_failed",
    )


def _publish(
    context: DemoContext, client: httpx.Client, owned: _OwnedDatabase
) -> tuple[str, str, bytes]:
    created = context.expect(
        client.post(
            "/v1/requests",
            headers=context.headers("requester-a", key=str(uuid4())),
            json={"brief": build_brief()},
        ),
        201,
        "recovery_request_create_failed",
    )
    submitted = context.expect(
        client.post(
            f"/v1/requests/{created['id']}/submit",
            headers=context.headers("requester-a", key=str(uuid4()), version=created["version"]),
            json={},
        ),
        200,
        "recovery_request_submit_failed",
    )
    _require(submitted["state"] == "submitted", "recovery_request_state_invalid")
    event = owned.row(
        "SELECT o.id AS event_id, o.payload_bytes, d.id AS delivery_id "
        "FROM outbox_events o JOIN notification_deliveries d ON d.event_id = o.id "
        "WHERE o.request_id = :id",
        id=UUID(created["id"]),
    )
    return str(event["event_id"]), str(event["delivery_id"]), bytes(event["payload_bytes"])


def _run_owned(context: DemoContext, owned: _OwnedDatabase, certificates: Path) -> dict[str, Any]:
    settings = _settings(context.runtime, owned.urls, certificates)
    probe = ReceiverProbe(create_receiver_app(settings))
    with ExitStack() as stack:
        receiver = stack.enter_context(LocalServer(probe, certificates=certificates))
        settings = settings.model_copy(
            update={"webhook_url": f"https://127.0.0.1:{receiver.port}/webhooks/briefflow"}
        )
        api = stack.enter_context(LocalServer(create_app(settings)))
        client = stack.enter_context(
            httpx.Client(
                base_url=f"http://127.0.0.1:{api.port}",
                trust_env=False,
                follow_redirects=False,
                timeout=3,
            )
        )
        worker_settings = settings.model_copy(update={"database_url": settings.worker_database_url})
        engine = make_engine(worker_settings)
        stack.callback(engine.dispose)
        worker = Worker(make_session_factory(engine), worker_settings)
        stack.callback(worker.close)
        directory = Path(
            stack.enter_context(
                tempfile.TemporaryDirectory(
                    prefix="gate5-demo-owned-", dir=context.config_path.parent
                )
            )
        )
        context.expect(client.get("/health/ready"), 200, "recovery_api_not_ready")
        event_id, delivery_id, original = _publish(context, client, owned)
        exits: list[int] = []
        for number in (1, 2):
            exits.append(_crash_child(settings, directory, context.runtime["profile"]))
            detail = _detail(context, client, delivery_id)
            counts = owned.counts()
            _require(
                detail["status"] == "in_flight"
                and detail["attempt_count"] == number
                and counts == {"outbox_events": 1, "delivery_jobs": 1, "receipts": 1, "effects": 1}
                and probe.responses == ["accepted"] + ["duplicate"] * (number - 1),
                "recovery_committed_crash_proof_failed",
            )
            context.emit(
                "recovery_hard_crash",
                event_id=event_id,
                attempt=number,
                exit_code=exits[-1],
                delivery_status=detail["status"],
                receipts=counts["receipts"],
                effects=counts["effects"],
            )
            owned.expire(delivery_id)
            _require(worker.recover_expired() == 1, "recovery_lease_not_recovered")
            detail = _detail(context, client, delivery_id)
            expected = "retry" if number == 1 else "dead_letter"
            outcomes = [
                item for item in detail["attempt_events"]["items"] if item["kind"] == "outcome"
            ]
            _require(
                detail["status"] == expected
                and detail["attempt_count"] == number
                and len(outcomes) == number
                and all(item["outcome_code"] == "lease_expired" for item in outcomes),
                "recovery_lease_budget_proof_failed",
            )
        context.emit(
            "recovery_dead_letter", event_id=event_id, delivery_status=detail["status"], attempts=2
        )
        replay = context.expect(
            client.post(
                f"/v1/notification-deliveries/{delivery_id}/replay",
                headers=context.headers("coordinator", key=str(uuid4()), version=detail["version"]),
                json={"reason": "Gate5 isolated recovery demonstration"},
            ),
            201,
            "recovery_coordinator_replay_failed",
        )
        _require(
            replay["event_id"] == event_id
            and replay["id"] != delivery_id
            and replay["generation"] == 1
            and replay["status"] == "pending"
            and replay["attempt_count"] == 0
            and replay["version"] == 1,
            "recovery_fresh_generation_invalid",
        )
        audit = owned.row(
            "SELECT count(*) AS records FROM delivery_replays "
            "WHERE source_delivery_id = :source AND new_delivery_id = :new "
            "AND actor_id = :actor AND reason = :reason",
            source=UUID(delivery_id),
            new=UUID(replay["id"]),
            actor=UUID(context.runtime["clients"]["coordinator"]["account_id"]),
            reason="Gate5 isolated recovery demonstration",
        )
        _require(audit["records"] == 1, "recovery_replay_audit_missing")
        _require(worker.run_once(), "recovery_replay_not_processed")
        replay_done = _detail(context, client, replay["id"])
        source_done = _detail(context, client, delivery_id)
        stored = owned.row(
            "SELECT o.payload_bytes, r.payload_hash FROM outbox_events o "
            "JOIN receiver.receiver_receipts r ON r.event_id = o.id WHERE o.id = :id",
            id=UUID(event_id),
        )
        counts = owned.counts()
        _require(
            replay_done["status"] == "succeeded"
            and replay_done["attempt_count"] == 1
            and replay_done["last_http_status"] == 200
            and source_done["status"] == "dead_letter"
            and source_done["attempt_count"] == 2
            and counts == {"outbox_events": 1, "delivery_jobs": 2, "receipts": 1, "effects": 1}
            and bytes(stored["payload_bytes"]) == original
            and bytes(stored["payload_hash"]) == hashlib.sha256(original).digest()
            and probe.responses == ["accepted", "duplicate", "duplicate"],
            "recovery_same_event_dedup_proof_failed",
        )
        context.emit(
            "recovery_replay_succeeded",
            event_id=event_id,
            generation=1,
            fresh_budget=2,
            attempts=replay_done["attempt_count"],
            audit_records=audit["records"],
            delivery_status=replay_done["status"],
            receipts=counts["receipts"],
            effects=counts["effects"],
        )
        retry_event, retry_delivery, _ = _publish(context, client, owned)
        probe.fail_next.set()
        _require(worker.run_once(), "recovery_transport_not_processed")
        retry = _detail(context, client, retry_delivery)
        _require(
            retry["status"] == "retry"
            and retry["attempt_count"] == 1
            and retry["last_http_status"] == 500
            and retry["last_error_code"] == "http_retryable"
            and owned.counts()["effects"] == 1
            and probe.refusals == 1,
            "recovery_http_retry_proof_failed",
        )
        context.emit(
            "recovery_http_retry",
            event_id=retry_event,
            delivery_status=retry["status"],
            http_status=500,
        )
        _require(worker.run_once(), "recovery_transport_retry_not_processed")
        retry_done = _detail(context, client, retry_delivery)
        totals = owned.counts()
        _require(
            retry_done["status"] == "succeeded"
            and retry_done["attempt_count"] == 2
            and retry_done["last_http_status"] == 200
            and totals == {"outbox_events": 2, "delivery_jobs": 3, "receipts": 2, "effects": 2}
            and probe.responses == ["accepted", "duplicate", "duplicate", "accepted"],
            "recovery_http_retry_success_failed",
        )
        context.emit(
            "recovery_http_retry_succeeded",
            event_id=retry_event,
            attempts=retry_done["attempt_count"],
            delivery_status=retry_done["status"],
            **totals,
        )
        return {
            "same_event": {
                "event_id": event_id,
                "source_delivery_id": delivery_id,
                "replay_delivery_id": replay["id"],
                "crash_exit_codes": exits,
                "expired_attempts": source_done["attempt_count"],
                "source_status": source_done["status"],
                "replay_generation": replay_done["generation"],
                "replay_initial_attempts": replay["attempt_count"],
                "replay_attempts": replay_done["attempt_count"],
                "replay_status": replay_done["status"],
                "replay_audit_records": audit["records"],
                "unchanged_event_bytes": True,
                "receipts": counts["receipts"],
                "effects": counts["effects"],
                "accepted_responses": probe.responses[:3].count("accepted"),
                "duplicate_responses": probe.responses[:3].count("duplicate"),
            },
            "http_retry": {
                "event_id": retry_event,
                "first_http_status": retry["last_http_status"],
                "first_status": retry["status"],
                "attempts": retry_done["attempt_count"],
                "status": retry_done["status"],
            },
            "totals": totals,
        }


def run_recovery(context: DemoContext) -> dict[str, Any]:
    """Prove crash ambiguity, budget exhaustion, audited replay and HTTP retry."""
    try:
        certificates = context.config_path.parent / "certs"
        _require(
            all(
                (certificates / name).is_file()
                for name in ("ca.pem", "receiver.pem", "receiver-key.pem")
            ),
            "recovery_certificates_missing",
        )
        with _OwnedDatabase(context) as owned:
            result = _run_owned(context, owned, certificates)
        result["owned_database_dropped"] = True
        result["private_files_removed"] = True
        context.emit("recovery_cleanup", owned_database_dropped=True, private_files_removed=True)
        return result
    except DemoError:
        raise
    except Exception:
        raise DemoError("recovery_failed") from None


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--owned-worker":
        raise SystemExit(_owned_worker(Path(sys.argv[2])))
    raise SystemExit(2)
