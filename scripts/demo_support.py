"""Private runtime handling and the small, sanitized interface shared by demo cases."""

from __future__ import annotations

import json
import math
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine, make_url

ROOT = Path(__file__).resolve().parents[1]
LEGACY_PORTS = frozenset({15432, 18080, 18000, 18090})
_PROFILE_KEYS = frozenset(
    {"project", "postgres_port", "keycloak_port", "api_port", "receiver_port"}
)
_LABEL = re.compile(r"[a-z][a-z0-9_]{0,79}\Z")
_PUBLIC_TEXT = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
_PUBLIC_KEYS = frozenset(
    {
        "name",
        "status",
        "code",
        "steps",
        "workflow",
        "recovery",
        "request_id",
        "state",
        "version",
        "design_number",
        "original_version",
        "http_status",
        "race",
        "accepted_count",
        "conflict_count",
        "conflict_status",
        "audit_count",
        "outbox_count",
        "design_count",
        "cached_retry_count",
        "idempotency_conflict_count",
        "access_denial_count",
        "denied_count",
        "same_event",
        "event_id",
        "source_delivery_id",
        "replay_delivery_id",
        "crash_exit_codes",
        "expired_attempts",
        "source_status",
        "replay_generation",
        "replay_initial_attempts",
        "replay_attempts",
        "replay_status",
        "replay_audit_records",
        "unchanged_event_bytes",
        "receipts",
        "effects",
        "accepted_responses",
        "duplicate_responses",
        "http_retry",
        "first_http_status",
        "first_status",
        "attempts",
        "totals",
        "outbox_events",
        "delivery_jobs",
        "owned_database_dropped",
        "private_files_removed",
        "attempt",
        "exit_code",
        "generation",
        "fresh_budget",
        "audit_records",
        "delivery_status",
        "count",
    }
)
_ERROR_CODES = frozenset(
    {
        "demo_failed",
        "unsafe_public_fact",
        "runtime_configuration_invalid",
        "demo_context_closed",
        "generated_runtime_required",
        "invalid_runtime_profile",
        "runtime_state_mismatch",
        "isolated_profile_required",
        "isolated_ports_required",
        "invalid_runtime_configuration",
        "database_profile_mismatch",
        "endpoint_profile_mismatch",
        "receiver_ca_mismatch",
        "actor_profile_mismatch",
        "issuer_token_failed",
        "issuer_token_invalid",
        "private_value_detected",
        "workflow_response_invalid",
        "workflow_snapshot_invalid",
        "workflow_timestamp_invalid",
        "workflow_location_invalid",
        "cached_response_changed",
        "access_denial_failed",
        "race_result_invalid",
        "race_winner_not_persisted",
        "race_side_effects_invalid",
        "api_not_ready",
        "workflow_brief_invalid",
        "design_version_invalid",
        "cached_submit_failed",
        "cached_submit_duplicated_effects",
        "cached_create_failed",
        "workflow_history_invalid",
        "workflow_atomic_effects_invalid",
        "workflow_final_snapshot_invalid",
        "invalid_arguments",
        "evidence_output_required",
        "resource_close_failed",
        "evidence_write_failed",
        "recovery_failed",
        "recovery_cleanup_failed",
        "demo_interrupted",
    }
)


class DemoError(Exception):
    """Only a caller-supplied fixed error code may cross the public interface."""

    def __init__(self, code: str) -> None:
        self.code = code if isinstance(code, str) and code in _ERROR_CODES else "demo_failed"
        super().__init__(self.code)


def require(condition: bool, code: str) -> None:
    if not condition:
        raise DemoError(code)


def public_json(value: Any) -> str:
    """Serialize facts, rejecting free text, URLs, credentials, and non-finite numbers."""

    def validate(item: Any) -> None:
        if item is None or type(item) in (bool, int):
            return
        if type(item) is float and math.isfinite(item):
            return
        if isinstance(item, str) and _PUBLIC_TEXT.fullmatch(item):
            return
        if isinstance(item, list):
            for child in item:
                validate(child)
            return
        if isinstance(item, dict):
            for key, child in item.items():
                require(
                    isinstance(key, str) and key in _PUBLIC_KEYS,
                    "unsafe_public_fact",
                )
                validate(child)
            return
        raise DemoError("unsafe_public_fact")

    validate(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


class DemoContext:
    """Validate a generated isolated profile before creating any network resource."""

    def __init__(self, config_path: Path) -> None:
        self.config_path = config_path.resolve()
        self.runtime: dict[str, Any] = {}
        self.steps: list[dict[str, Any]] = []
        self._private_values: set[bytes] = set()
        self._tokens: dict[str, tuple[str, float]] = {}
        self._engine: Engine | None = None
        self._client: httpx.Client | None = None
        try:
            self._guard()
            self._engine = create_engine(
                self.runtime["admin_database_url"],
                hide_parameters=True,
                connect_args={"connect_timeout": 5},
            )
            self._client = httpx.Client(timeout=5, trust_env=False, follow_redirects=False)
        except Exception as error:
            self.close()
            if isinstance(error, DemoError):
                raise
            raise DemoError("runtime_configuration_invalid") from None

    def __repr__(self) -> str:
        return "<DemoContext private runtime redacted>"

    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            raise DemoError("demo_context_closed")
        return self._client

    @property
    def engine(self) -> Engine:
        if self._engine is None:
            raise DemoError("demo_context_closed")
        return self._engine

    def _collect_secrets(self, value: Any, key: str = "") -> None:
        if isinstance(value, dict):
            for name, child in value.items():
                self._collect_secrets(child, key + "_" + str(name).lower())
        elif isinstance(value, list):
            for child in value:
                self._collect_secrets(child, key)
        elif (
            isinstance(value, str)
            and value
            and ("password" in key or "secret" in key or "token" in key)
        ):
            self._private_values.add(value.encode("utf-8"))

    def _guard(self) -> None:
        local = self.config_path.parent
        require(local.name == ".local", "generated_runtime_required")
        runtime = json.loads(self.config_path.read_text(encoding="utf-8"))
        state = json.loads((local / "state.json").read_text(encoding="utf-8"))
        require(isinstance(runtime, dict) and isinstance(state, dict), "invalid_runtime_profile")
        self._collect_secrets(runtime)
        self._collect_secrets(state)
        profile = runtime.get("profile")
        require(
            isinstance(profile, dict) and set(profile) == _PROFILE_KEYS,
            "invalid_runtime_profile",
        )
        require(
            type(state.get("version")) is int
            and state["version"] == 1
            and state.get("profile") == profile
            and state.get("project") == profile["project"],
            "runtime_state_mismatch",
        )
        project = profile["project"]
        require(
            isinstance(project, str)
            and re.fullmatch(r"briefflow-gate[45](?:-[a-z0-9][a-z0-9_-]{0,47})?", project)
            is not None,
            "isolated_profile_required",
        )
        ports = [profile[key] for key in _PROFILE_KEYS if key != "project"]
        require(
            all(type(port) is int and 1024 <= port <= 65535 for port in ports)
            and len(set(ports)) == 4
            and not LEGACY_PORTS.intersection(ports),
            "isolated_ports_required",
        )
        environment = runtime["environment"]
        require(isinstance(environment, dict), "invalid_runtime_configuration")
        database_urls = [
            (runtime["admin_database_url"], "admin"),
            (runtime["migration_database_url"], "migrator"),
            (runtime["worker_database_url"], "worker"),
            (runtime["receiver_database_url"], "receiver"),
            (environment["BF_DATABASE_URL"], "api"),
            (environment["BF_WORKER_DATABASE_URL"], "worker"),
            (environment["BF_RECEIVER_DATABASE_URL"], "receiver"),
        ]
        for raw_url, role in database_urls:
            url = make_url(raw_url)
            require(
                url.drivername == "postgresql+psycopg"
                and url.host == "127.0.0.1"
                and url.port == profile["postgres_port"]
                and url.database == "briefflow"
                and url.username == "briefflow_" + role
                and bool(url.password)
                and not url.query,
                "database_profile_mismatch",
            )
            self._private_values.add(url.password.encode("utf-8"))
        require(
            environment["BF_WORKER_DATABASE_URL"] == runtime["worker_database_url"]
            and environment["BF_RECEIVER_DATABASE_URL"] == runtime["receiver_database_url"],
            "database_profile_mismatch",
        )
        issuer = f"http://localhost:{profile['keycloak_port']}/realms/briefflow"
        receiver = f"https://127.0.0.1:{profile['receiver_port']}"
        require(
            environment["BF_OIDC_ISSUER"] == issuer
            and runtime["api_url"] == f"http://127.0.0.1:{profile['api_port']}"
            and runtime["receiver_url"] == receiver
            and environment["BF_WEBHOOK_URL"] == receiver + "/webhooks/briefflow"
            and environment["BF_OIDC_AUDIENCE"] == "briefflow-api",
            "endpoint_profile_mismatch",
        )
        ca = (local / "certs" / "ca.pem").resolve()
        require(
            Path(runtime["webhook_ca_file"]).resolve() == ca
            and Path(environment["BF_WEBHOOK_CA_FILE"]).resolve() == ca
            and ca.is_file(),
            "receiver_ca_mismatch",
        )
        clients = runtime["clients"]
        for actor, role in (
            ("requester-a", "requester"),
            ("requester-b", "requester"),
            ("designer-a", "designer"),
            ("designer-b", "designer"),
            ("coordinator", "coordinator"),
        ):
            item = clients[actor]
            require(
                item["issuer"] == issuer
                and item["role"] == role
                and item["is_active"] is True
                and isinstance(item["secret"], str)
                and bool(item["secret"]),
                "actor_profile_mismatch",
            )
            require(str(UUID(item["account_id"])) == item["account_id"], "actor_profile_mismatch")
        self.runtime = runtime

    def token(self, actor: str) -> str:
        cached = self._tokens.get(actor)
        if cached is not None and cached[1] > time.monotonic():
            return cached[0]
        try:
            item = self.runtime["clients"][actor]
            response = self.client.post(
                item["issuer"] + "/protocol/openid-connect/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": actor,
                    "client_secret": item["secret"],
                },
            )
            require(response.status_code == 200, "issuer_token_failed")
            result = response.json()
            token = result["access_token"]
            require(isinstance(token, str) and bool(token), "issuer_token_invalid")
            self._collect_secrets(result)
            # Refresh before expiry; never decode or print bearer credentials.
            lifetime = result["expires_in"]
            require(type(lifetime) is int and lifetime > 0, "issuer_token_invalid")
            self._tokens[actor] = (token, time.monotonic() + max(0, lifetime - 15))
            return token
        except DemoError:
            raise
        except Exception:
            raise DemoError("issuer_token_failed") from None

    def headers(
        self, actor: str, *, key: str | None = None, version: int | None = None
    ) -> dict[str, str]:
        headers = {"Authorization": "Bearer " + self.token(actor)}
        if key is not None:
            headers["Idempotency-Key"] = key
        if version is not None:
            headers["If-Match"] = f'"{version}"'
        return headers

    def scan_public(self, value: bytes | str) -> None:
        encoded = value.encode("utf-8") if isinstance(value, str) else value
        require(
            not any(secret in encoded for secret in self._private_values),
            "private_value_detected",
        )
        require(
            re.search(rb"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", encoded) is None,
            "private_value_detected",
        )

    def expect(self, response: httpx.Response, status: int, code: str) -> dict[str, Any]:
        self.scan_public(response.content)
        self.scan_public(json.dumps(dict(response.headers)))
        require(response.status_code == status, code)
        require(
            response.headers.get("content-type", "").split(";", 1)[0] == "application/json",
            code,
        )
        try:
            value = response.json()
        except ValueError:
            raise DemoError(code) from None
        require(isinstance(value, dict), code)
        return value

    def emit(self, name: str, **facts: Any) -> None:
        require(
            _LABEL.fullmatch(name) is not None and not {"name", "status"}.intersection(facts),
            "unsafe_public_fact",
        )
        step = {"name": name, "status": "passed", **facts}
        serialized = public_json(step)
        self.scan_public(serialized)
        self.steps.append(step)
        print(serialized, flush=True)

    def close(self) -> None:
        try:
            if self._client is not None:
                self._client.close()
        finally:
            self._client = None
            if self._engine is not None:
                self._engine.dispose()
                self._engine = None


def build_brief() -> dict[str, Any]:
    """A unique real draft, with dates relative to this invocation, not recording day."""
    now = datetime.now(UTC)
    return {
        "title": "Gate 5 recruiter demo " + uuid4().hex[:12],
        "activity_name": "BriefFlow recruiter demonstration",
        "objective": "Deliver an approved campaign through the real workflow",
        "target_audience": "Recruiters and engineering reviewers",
        "publication_channel": "instagram",
        "design_format": "story",
        "dimensions_px": {"width": 1080, "height": 1920},
        "output_count": 1,
        "final_copy": "A clear brief, reviewed design, and accountable delivery",
        "call_to_action": "Review the approved campaign",
        "publication_at": (now + timedelta(days=3)).isoformat().replace("+00:00", "Z"),
        "design_deadline_at": (now + timedelta(days=2)).isoformat().replace("+00:00", "Z"),
        "reference_urls": [],
    }
