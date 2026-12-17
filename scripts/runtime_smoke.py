"""Real Compose acceptance, restricted to a generated, non-legacy local profile.

Only fixed case names and sanitized outcomes leave this process. Docker output,
SQL exceptions, bearer tokens, and generated configuration stay in memory.
"""

from __future__ import annotations

import argparse
import json
import re
import ssl
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError

from briefflow.db import SCHEMA_REVISION

ROOT = Path(__file__).resolve().parents[1]
LEGACY_PORTS = {15432, 18080, 18000, 18090}
SERVICES = ("postgres", "keycloak", "provision", "api", "receiver", "worker")
BUSINESS_TABLES = (
    "public.accounts",
    "public.requests",
    "public.request_audit",
    "public.outbox_events",
    "public.idempotency_records",
    "public.design_versions",
)
DELIVERY_TABLES = (
    "public.notification_deliveries",
    "public.delivery_attempt_events",
    "public.delivery_replays",
    "receiver.receiver_receipts",
    "receiver.receiver_counters",
)


class SafetyError(Exception):
    """A fixed public code, never the underlying command or SQL exception."""


class RuntimeAcceptance:
    def __init__(self) -> None:
        self.cases: list[dict[str, Any]] = []
        self.private_values: set[str] = set()
        self.provision_only_values: set[str] = set()
        self.runtime: dict[str, Any] = {}
        self.project = ""
        self.engine: Engine | None = None
        self.paused = False
        self.started = False
        self.logs_scanned = False
        self.http: httpx.Client | None = None

    def __repr__(self) -> str:
        return "<Compose acceptance; private runtime redacted>"

    @contextmanager
    def case(self, name: str) -> Iterator[None]:
        result = {"name": name, "status": "failed"}
        self.cases.append(result)
        yield
        result["status"] = "passed"

    @staticmethod
    def require(condition: bool, code: str) -> None:
        if not condition:
            raise SafetyError(code)

    def guard(self) -> None:
        local = ROOT / ".local"
        runtime = json.loads((local / "runtime.json").read_text(encoding="utf-8"))
        state = json.loads((local / "state.json").read_text(encoding="utf-8"))
        profile = runtime.get("profile", {})
        self.require(isinstance(profile, dict), "unrecognized_runtime_profile")
        self.require(
            state.get("profile") == profile
            and state.get("version") == 1
            and state.get("project") == profile.get("project"),
            "unrecognized_runtime_profile",
        )
        project = profile.get("project", "")
        self.require(
            isinstance(project, str)
            and re.fullmatch(r"briefflow-[a-z0-9][a-z0-9_-]{0,47}", project) is not None
            and project != "briefflow-gate1",
            "isolated_profile_required",
        )
        ports = [
            profile.get(name)
            for name in ("postgres_port", "keycloak_port", "api_port", "receiver_port")
        ]
        self.require(
            all(type(port) is int and 1024 <= port <= 65535 for port in ports)
            and len(set(ports)) == 4
            and not LEGACY_PORTS.intersection(ports),
            "isolated_ports_required",
        )
        environment = runtime["environment"]
        urls = {
            "admin_database_url": "briefflow_admin",
            "migration_database_url": "briefflow_migrator",
            "worker_database_url": "briefflow_worker",
            "receiver_database_url": "briefflow_receiver",
        }
        for key, user in urls.items():
            url = make_url(runtime[key])
            self.require(
                url.host == "127.0.0.1"
                and url.port == profile["postgres_port"]
                and url.database == "briefflow"
                and url.username == user,
                "database_profile_mismatch",
            )
            if url.password:
                self.private_values.add(url.password)
        api_database = make_url(environment["BF_DATABASE_URL"])
        self.require(
            api_database.host == "127.0.0.1"
            and api_database.port == profile["postgres_port"]
            and api_database.database == "briefflow"
            and api_database.username == "briefflow_api",
            "database_profile_mismatch",
        )
        if api_database.password:
            self.private_values.add(api_database.password)
        self.require(
            environment["BF_OIDC_ISSUER"]
            == f"http://localhost:{profile['keycloak_port']}/realms/briefflow"
            and runtime.get("api_url") == f"http://127.0.0.1:{profile['api_port']}"
            and runtime.get("receiver_url") == f"https://127.0.0.1:{profile['receiver_port']}",
            "endpoint_profile_mismatch",
        )
        ca_file = Path(runtime["webhook_ca_file"])
        self.require(
            ca_file.resolve() == (local / "certs" / "ca.pem").resolve() and ca_file.is_file(),
            "unrecognized_receiver_ca",
        )
        self._collect_secrets(state)
        self._collect_secrets(runtime)
        self.provision_only_values = {
            state["keycloak_admin_password"],
            *(client["secret"] for client in runtime["clients"].values()),
        }
        self.runtime = runtime
        self.project = project
        self.engine = create_engine(runtime["admin_database_url"], hide_parameters=True)
        self.http = httpx.Client(timeout=5, trust_env=False)

    def _collect_secrets(self, value: Any, key: str = "") -> None:
        if isinstance(value, dict):
            for name, child in value.items():
                self._collect_secrets(child, str(name).lower())
        elif isinstance(value, list):
            for child in value:
                self._collect_secrets(child, key)
        elif isinstance(value, str) and (
            "password" in key or "secret" in key or key == "client_secrets"
        ):
            if value:
                self.private_values.add(value)

    def command(
        self,
        arguments: list[str],
        *,
        timeout: float = 90,
        include_stderr: bool = False,
    ) -> str:
        try:
            completed = subprocess.run(
                arguments,
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise SafetyError("runtime_command_unavailable") from None
        self.require(completed.returncode == 0, "runtime_command_failed")
        return completed.stdout + (completed.stderr if include_stderr else "")

    def compose(
        self,
        *arguments: str,
        timeout: float = 90,
        include_stderr: bool = False,
    ) -> str:
        return self.command(
            [
                "docker",
                "compose",
                "--project-name",
                self.project,
                "--project-directory",
                str(ROOT),
                "--env-file",
                str(ROOT / ".local/compose.env"),
                "-f",
                str(ROOT / "compose.yaml"),
                *arguments,
            ],
            timeout=timeout,
            include_stderr=include_stderr,
        )

    def dev(self, *arguments: str) -> None:
        self.command([sys.executable, str(ROOT / "scripts/dev.py"), *arguments], timeout=240)

    def inspect(self, service: str) -> dict[str, Any]:
        identifier = self.compose("ps", "--all", "--quiet", service).strip().splitlines()
        self.require(len(identifier) == 1, "unexpected_compose_container_count")
        item = json.loads(self.command(["docker", "inspect", identifier[0]]))
        self.require(len(item) == 1, "unexpected_compose_container_count")
        self.require(
            item[0]["Config"]["Labels"].get("com.docker.compose.project") == self.project,
            "container_project_mismatch",
        )
        return item[0]

    def wait(self, predicate: Callable[[], bool], code: str, *, seconds: float = 45) -> None:
        deadline = time.monotonic() + seconds
        while True:
            if predicate():
                return
            if time.monotonic() >= deadline:
                raise SafetyError(code)
            time.sleep(0.25)

    def ready(self, service: str) -> bool:
        item = self.inspect(service)
        return item["State"].get("Health", {}).get("Status") == "healthy"

    def query(self, statement: str, parameters: dict[str, Any] | None = None) -> list[Any]:
        assert self.engine is not None
        with self.engine.connect() as connection:
            return list(connection.execute(text(statement), parameters or {}).mappings())

    def idle(self) -> bool:
        return (
            self.query(
                "SELECT count(*) AS count FROM notification_deliveries "
                "WHERE status IN ('pending','retry','in_flight')"
            )[0]["count"]
            == 0
        )

    def snapshot(self, tables: tuple[str, ...]) -> list[Any]:
        # Names are fixed constants, not configuration or request input.
        return [
            self.query(
                "SELECT count(*) AS count, md5(coalesce(string_agg(row_hash, '' "
                "ORDER BY row_hash), '')) AS digest FROM "
                f"(SELECT md5(to_jsonb(t)::text) AS row_hash FROM {table} t) snapshot_rows"
            )[0]
            for table in tables
        ]

    def get_api(self, path: str) -> httpx.Response:
        assert self.http is not None
        return self.http.get(self.runtime["api_url"] + path)

    def endpoint_ready(self) -> None:
        self.require(self.get_api("/health/ready").status_code == 200, "api_not_ready")
        context = ssl.create_default_context(cafile=self.runtime["webhook_ca_file"])
        with httpx.Client(verify=context, timeout=5, trust_env=False) as receiver:
            response = receiver.get(self.runtime["receiver_url"] + "/health/ready")
            self.require(response.status_code == 200, "https_receiver_not_ready")

    def provision_identity(self) -> tuple[str, str]:
        item = self.inspect("provision")
        self.require(
            item["State"]["Status"] == "exited" and item["State"]["ExitCode"] == 0,
            "provision_not_completed",
        )
        self.require(
            self.query("SELECT version_num FROM alembic_version")[0]["version_num"]
            == SCHEMA_REVISION,
            "runtime_schema_not_head",
        )
        return item["Id"], item["State"]["FinishedAt"]

    def least_privilege(self) -> None:
        forbidden = {
            "api": {"BF_WORKER_DATABASE_URL", "BF_RECEIVER_DATABASE_URL", "BF_WEBHOOK_SECRET"},
            "worker": {"BF_RECEIVER_DATABASE_URL"},
            "receiver": {"BF_WORKER_DATABASE_URL"},
        }
        other_credentials = {
            name: make_url(self.runtime[key]).password
            for name, key in (
                ("admin", "admin_database_url"),
                ("migrator", "migration_database_url"),
                ("worker", "worker_database_url"),
                ("receiver", "receiver_database_url"),
            )
        }
        other_credentials["api"] = make_url(self.runtime["environment"]["BF_DATABASE_URL"]).password
        for service in ("api", "worker", "receiver"):
            item = self.inspect(service)
            env = dict(entry.split("=", 1) for entry in item["Config"]["Env"] if "=" in entry)
            self.require(
                not forbidden[service].intersection(env)
                and not any(
                    "ADMIN" in key
                    or "MIGRATION" in key
                    or "CLIENT_SECRET" in key
                    or "KEYCLOAK" in key
                    for key in env
                ),
                "cross_role_environment_present",
            )
            serialized = json.dumps(env)
            self.require(
                not any(
                    secret and secret in serialized
                    for role, secret in other_credentials.items()
                    if role != service
                )
                and not any(value in serialized for value in self.provision_only_values),
                "cross_role_credential_present",
            )
            self.require(
                make_url(env["BF_DATABASE_URL"]).username == f"briefflow_{service}",
                "container_database_role_mismatch",
            )
            if service == "worker":
                self.require(
                    env.get("BF_WEBHOOK_URL") == "https://receiver:8081/webhooks/briefflow"
                    and env.get("BF_WEBHOOK_CA_FILE") == "/run/certs/ca.pem",
                    "worker_explicit_https_ca_not_configured",
                )
            self.require(
                item["HostConfig"]["ReadonlyRootfs"]
                and "ALL" in item["HostConfig"].get("CapDrop", [])
                and any(
                    value.startswith("no-new-privileges")
                    for value in item["HostConfig"].get("SecurityOpt", [])
                )
                and item["Config"].get("User", "").split(":", 1)[0] not in {"", "0", "root"},
                "container_sandbox_incomplete",
            )
            self.require(
                not any(
                    Path(mount["Source"]).name in {"runtime.json", ".local", "state.json"}
                    for mount in item.get("Mounts", [])
                ),
                "private_configuration_mounted",
            )

    def role_permissions(self) -> None:
        shared = (
            "CREATE TABLE public.gate4_forbidden (id integer)",
            "UPDATE public.accounts SET is_active=false WHERE false",
            "UPDATE public.request_audit SET command='create' WHERE false",
        )
        roles = {
            "api": self.runtime["environment"]["BF_DATABASE_URL"],
            "worker": self.runtime["worker_database_url"],
            "receiver": self.runtime["receiver_database_url"],
        }
        for role, url in roles.items():
            engine = create_engine(url, hide_parameters=True)
            statements = shared + (
                ("SELECT * FROM public.requests LIMIT 0",)
                if role == "receiver"
                else ("SELECT * FROM receiver.receiver_receipts LIMIT 0",)
            )
            try:
                for statement in statements:
                    denied = False
                    with engine.connect() as connection:
                        transaction = connection.begin()
                        try:
                            connection.execute(text(statement))
                        except DBAPIError as exc:
                            denied = getattr(exc.orig, "sqlstate", None) == "42501"
                        finally:
                            transaction.rollback()
                    self.require(denied, "database_privilege_not_denied")
            finally:
                engine.dispose()

    def issue_token(self) -> str:
        assert self.http is not None
        item = self.runtime["clients"]["requester-a"]
        response = self.http.post(
            self.runtime["environment"]["BF_OIDC_ISSUER"] + "/protocol/openid-connect/token",
            data={
                "grant_type": "client_credentials",
                "client_id": "requester-a",
                "client_secret": item["secret"],
            },
        )
        self.require(response.status_code == 200, "real_issuer_refused_token")
        token: str = response.json()["access_token"]
        self.private_values.add(token)
        return token

    def submit(self, token: str) -> tuple[UUID, UUID]:
        assert self.http is not None
        now = datetime.now(UTC)
        marker = "gate4-private-body-" + uuid4().hex
        self.private_values.add(marker)
        headers = {"Authorization": "Bearer " + token, "Idempotency-Key": str(uuid4())}
        malformed = self.http.post(
            self.runtime["api_url"] + "/v1/requests",
            headers=headers,
            json={"brief": {"title": marker, "unexpected_field": marker}},
        )
        self.require(malformed.status_code == 422, "invalid_request_not_rejected")
        self.require(
            marker not in malformed.text and token not in malformed.text,
            "http_error_leaked_private_input",
        )
        brief = {
            "title": "Gate 4 runtime acceptance",
            "activity_name": "Runtime acceptance",
            "objective": "Verify durable delivery",
            "target_audience": "Operators",
            "publication_channel": "instagram",
            "design_format": "story",
            "dimensions_px": {"width": 1080, "height": 1920},
            "output_count": 1,
            "final_copy": "Runtime delivery acceptance",
            "call_to_action": "Review",
            "publication_at": (now + timedelta(days=3)).isoformat(),
            "design_deadline_at": (now + timedelta(days=2)).isoformat(),
        }
        headers["Idempotency-Key"] = str(uuid4())
        created = self.http.post(
            self.runtime["api_url"] + "/v1/requests", headers=headers, json={"brief": brief}
        )
        self.require(created.status_code == 201, "real_api_create_failed")
        request = created.json()
        headers.update({"Idempotency-Key": str(uuid4()), "If-Match": f'"{request["version"]}"'})
        submitted = self.http.post(
            self.runtime["api_url"] + f"/v1/requests/{request['id']}/submit",
            headers=headers,
            json={},
        )
        self.require(submitted.status_code == 200, "real_api_submit_failed")
        request_id = UUID(request["id"])
        rows = self.query(
            "SELECT d.event_id FROM notification_deliveries d JOIN outbox_events e "
            "ON e.id=d.event_id WHERE e.request_id=:id",
            {"id": request_id},
        )
        self.require(len(rows) == 1, "submission_queue_not_atomic")
        return request_id, rows[0]["event_id"]

    def job(self, event_id: UUID) -> Any:
        return self.query(
            "SELECT status,attempt_count,claim_token,lease_until FROM notification_deliveries "
            "WHERE event_id=:id",
            {"id": event_id},
        )[0]

    def stopped_cleanly(self) -> None:
        item = self.inspect("worker")
        self.require(
            item["State"]["Status"] == "exited" and item["State"]["ExitCode"] == 0,
            "worker_shutdown_not_graceful",
        )
        self.require(
            self.query(
                "SELECT count(*) AS count FROM notification_deliveries "
                "WHERE claim_token IS NOT NULL OR lease_until IS NOT NULL"
            )[0]["count"]
            == 0,
            "worker_shutdown_left_active_lease",
        )

    def delivery_operations(self) -> None:
        self.wait(self.idle, "initial_runtime_queue_not_idle")
        self.compose("pause", "worker")
        self.paused = True
        self.require(self.inspect("worker")["State"]["Paused"], "worker_not_actually_paused")
        self.dev("stop", "receiver")
        baseline_effects = self.query(
            "SELECT effects_count FROM receiver.receiver_counters WHERE consumer_id='briefflow'"
        )[0]["effects_count"]
        token = self.issue_token()
        _, event_id = self.submit(token)
        self.require(
            self.get_api("/health/ready").status_code == 200, "receiver_outage_broke_api_readiness"
        )
        pending = self.job(event_id)
        self.require(
            pending["status"] == "pending" and pending["attempt_count"] == 0,
            "paused_worker_did_not_preserve_pending_source",
        )
        business = self.snapshot(BUSINESS_TABLES)
        self.compose("unpause", "worker")
        self.paused = False
        self.wait(
            lambda: self.job(event_id)["attempt_count"] >= 1,
            "receiver_outage_attempt_not_observed",
            seconds=15,
        )
        self.dev("stop", "worker")
        self.stopped_cleanly()
        job = self.job(event_id)
        self.require(job["status"] == "retry", "receiver_outage_lost_retryable_delivery")
        self.require(
            self.snapshot(BUSINESS_TABLES) == business, "receiver_outage_mutated_business_state"
        )
        self.dev("restart", "receiver")
        self.wait(lambda: self.ready("receiver"), "receiver_restart_not_ready")
        self.dev("restart", "worker")
        self.wait(
            lambda: self.job(event_id)["status"] == "succeeded", "https_delivery_not_completed"
        )
        self.wait(self.idle, "runtime_queue_not_idle")
        receipts = self.query(
            "SELECT count(*) AS count FROM receiver.receiver_receipts WHERE event_id=:id",
            {"id": event_id},
        )[0]["count"]
        self.require(receipts == 1, "receiver_receipt_not_exactly_once")
        self.require(
            self.query(
                "SELECT effects_count FROM receiver.receiver_counters WHERE consumer_id='briefflow'"
            )[0]["effects_count"]
            == baseline_effects + 1,
            "receiver_effect_not_exactly_once",
        )
        self.require(self.snapshot(BUSINESS_TABLES) == business, "delivery_mutated_business_state")

    def graceful_restart(self) -> None:
        self.wait(self.idle, "runtime_not_idle_before_shutdown")
        before = self.snapshot(BUSINESS_TABLES + DELIVERY_TABLES)
        self.dev("stop", "worker")
        self.stopped_cleanly()
        self.require(
            self.snapshot(BUSINESS_TABLES + DELIVERY_TABLES) == before,
            "idle_shutdown_mutated_persistent_state",
        )
        self.dev("restart", "worker")
        self.wait(lambda: self.ready("worker"), "worker_restart_not_ready")
        self.require(
            self.snapshot(BUSINESS_TABLES + DELIVERY_TABLES) == before,
            "idle_restart_mutated_persistent_state",
        )
        self.dev("restart", "api")
        self.dev("restart", "receiver")
        self.wait(
            lambda: self.ready("api") and self.ready("receiver"), "http_runtime_restart_not_ready"
        )
        self.endpoint_ready()
        self.require(
            self.snapshot(BUSINESS_TABLES + DELIVERY_TABLES) == before,
            "http_restart_mutated_persistent_state",
        )

    def scan_logs(self) -> None:
        # Do not write raw logs, even on failure. Scan actual values, not placeholders.
        raw = self.compose("logs", "--no-color", *SERVICES, include_stderr=True)
        self.require(
            not any(value in raw for value in self.private_values if value),
            "runtime_log_private_value_leak",
        )
        self.require(
            re.search(r"(?:postgres(?:ql)?(?:\+psycopg)?|https?)://[^\s/:]+:[^\s/@]+@", raw) is None
            and re.search(r"Bearer\s+eyJ[A-Za-z0-9_.-]+", raw) is None,
            "runtime_log_credential_pattern_leak",
        )
        self.logs_scanned = True

    def run(self) -> None:
        with self.case("isolated_generated_profile"):
            self.guard()
        with self.case("complete_compose_runtime"):
            self.dev("up")
            self.started = True
            self.wait(
                lambda: all(self.ready(name) for name in ("api", "receiver", "worker")),
                "runtime_not_healthy",
            )
            self.endpoint_ready()
            provision = self.provision_identity()
        with self.case("minimal_role_container_sandbox"):
            self.least_privilege()
        with self.case("postgres_role_denials"):
            self.role_permissions()
        with self.case("receiver_outage_paused_source_https_recovery"):
            self.delivery_operations()
        with self.case("idle_graceful_shutdown_and_restart"):
            self.graceful_restart()
        with self.case("restart_does_not_reprovision_or_migrate"):
            self.require(self.provision_identity() == provision, "restart_repeated_provision")
        with self.case("runtime_logs_redact_actual_secrets_and_input"):
            self.scan_logs()

    def close(self, *, restore: bool) -> None:
        try:
            if self.paused:
                self.compose("unpause", "worker")
                self.paused = False
            if self.started and restore:
                # Restart existing runtime containers without traversing dependencies.
                for service in ("receiver", "worker"):
                    self.dev("restart", service)
        finally:
            if self.http is not None:
                self.http.close()
            if self.engine is not None:
                self.engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated real Compose safety acceptance")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to((ROOT / "evidence").resolve()) or output.suffix != ".json":
        print("Runtime acceptance requires a JSON output inside evidence/.", file=sys.stderr)
        return 1
    acceptance = RuntimeAcceptance()
    error: str | None = None
    try:
        acceptance.run()
    except SafetyError as exc:
        error = str(exc)
    except Exception:
        error = "runtime_acceptance_failed"
    finally:
        try:
            acceptance.close(restore=error is not None)
        except Exception:
            error = "runtime_cleanup_failed"
        try:
            if acceptance.started and not acceptance.logs_scanned:
                acceptance.scan_logs()
        except SafetyError as exc:
            error = str(exc)
        except Exception:
            error = "runtime_log_scan_failed"
    result: dict[str, Any] = {
        "gate": 4,
        "status": "failed" if error else "passed",
        "cases": acceptance.cases,
        "logs": {"scanned": acceptance.logs_scanned, "services": len(SERVICES)},
    }
    if error:
        result["error_code"] = error
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except OSError:
        print("Runtime acceptance report could not be written.", file=sys.stderr)
        return 1
    print("Runtime acceptance passed." if error is None else "Runtime acceptance failed.")
    return int(error is not None)


if __name__ == "__main__":
    raise SystemExit(main())
