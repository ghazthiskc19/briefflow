"""Private local configuration and bounded, non-destructive Compose orchestration."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, UUID, uuid5

import httpx
import psycopg
from local_tls import ensure_certificates
from psycopg import sql
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / ".local"
DEFAULT_PROFILE = {
    "project": "briefflow-gate1",
    "postgres_port": 15432,
    "keycloak_port": 18080,
    "api_port": 18000,
    "receiver_port": 18090,
}
RUNTIME_SERVICES = ("api", "receiver", "worker")
MARKER = "BriefFlow Gate1 local development database"
CLIENT_ROLES = {
    "requester-a": "requester",
    "requester-b": "requester",
    "designer-a": "designer",
    "designer-b": "designer",
    "coordinator": "coordinator",
    "inactive": "requester",
    "unmapped": "requester",
    "short-lived": "requester",
    "wrong-audience": "requester",
    "wrong-client": "requester",
    "wrong-issuer": "requester",
}
ALLOWED_CLIENTS = [name for name in CLIENT_ROLES if not name.startswith("wrong-")] + ["human-pkce"]


class SetupError(Exception):
    """An operator-facing error whose message never contains a credential."""


def _uuid(kind: str, name: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"https://briefflow.local/{kind}/{name}"))


def _atomic_json(path: Path, value: Any) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    if os.name != "nt":
        temporary.chmod(0o600)
    temporary.replace(path)


def _profile(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != set(DEFAULT_PROFILE):
        raise SetupError("Unrecognized local profile; refusing to select another environment.")
    project = value["project"]
    if not isinstance(project, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project):
        raise SetupError("Project must contain lowercase letters, digits, underscores or hyphens.")
    ports = [value[key] for key in DEFAULT_PROFILE if key != "project"]
    if any(type(port) is not int or not 1024 <= port <= 65535 for port in ports) or len(
        set(ports)
    ) != len(ports):
        raise SetupError("Profile ports must be distinct integers between 1024 and 65535.")
    return dict(value)


def _state(overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    overrides = overrides or {}
    LOCAL.mkdir(exist_ok=True)
    if os.name != "nt":
        LOCAL.chmod(0o700)
    path = LOCAL / "state.json"
    if path.exists():
        state = json.loads(path.read_text(encoding="utf-8"))
        if state.get("version") != 1:
            raise SetupError("Unrecognized local configuration; refusing to replace it.")
        legacy = "profile" not in state
        profile = _profile(state.get("profile", DEFAULT_PROFILE))
        if state.get("project") != profile["project"]:
            raise SetupError("Unrecognized local project; refusing to replace it.")
        if any(profile[key] != value for key, value in overrides.items()):
            raise SetupError(
                "Persisted profile is immutable; use a separate checkout for isolation."
            )
        changed = legacy
        state["profile"] = profile
        for key in ("worker_password", "receiver_password", "webhook_secret"):
            if key not in state:
                state[key] = secrets.token_urlsafe(32)
                changed = True
            elif not isinstance(state[key], str) or len(state[key].encode("utf-8")) < 32:
                raise SetupError("Invalid local worker or receiver secret; refusing to replace it.")
        if changed:
            _atomic_json(path, state)
        return state
    if any(
        (LOCAL / name).exists()
        for name in ("runtime.json", "compose.env", "realm.json", "realm-negative.json", "imports")
    ):
        raise SetupError(
            "Local configuration has no recognized state; refusing to replace secrets."
        )
    profile = _profile({**DEFAULT_PROFILE, **overrides})
    state = {
        "project": profile["project"],
        "profile": profile,
        "version": 1,
        "admin_password": secrets.token_urlsafe(32),
        "migration_password": secrets.token_urlsafe(32),
        "api_password": secrets.token_urlsafe(32),
        "worker_password": secrets.token_urlsafe(32),
        "receiver_password": secrets.token_urlsafe(32),
        "webhook_secret": secrets.token_urlsafe(32),
        "keycloak_admin_password": secrets.token_urlsafe(32),
        "client_secrets": {name: secrets.token_urlsafe(32) for name in CLIENT_ROLES},
    }
    _atomic_json(path, state)
    return state


def _database_url(
    user: str, password: str, profile: dict[str, Any], *, container: bool = False
) -> str:
    host, port = ("postgres", 5432) if container else ("127.0.0.1", profile["postgres_port"])
    return f"postgresql+psycopg://{user}:{password}@{host}:{port}/briefflow"


def _private_text(path: Path, content: str) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(content)
    if os.name != "nt":
        temporary.chmod(0o600)
    temporary.replace(path)


def _environment_file(path: Path, values: dict[str, str]) -> None:
    # Compose single quotes preserve JSON, dollar signs and backslashes literally.
    if any("\n" in value or "\r" in value or "'" in value for value in values.values()):
        raise SetupError("Local environment contains an unsupported value.")
    _private_text(path, "".join(f"{key}='{value}'\n" for key, value in values.items()))


def _realm(name: str, clients: dict[str, dict[str, Any]]) -> dict[str, Any]:
    realm_clients = []
    users = []
    for client_name, client in clients.items():
        audience = "not-briefflow-api" if client_name == "wrong-audience" else "briefflow-api"
        realm_clients.append(
            {
                "id": _uuid("oidc-client", name + "/" + client_name),
                "clientId": client_name,
                "protocol": "openid-connect",
                "enabled": True,
                "publicClient": False,
                "clientAuthenticatorType": "client-secret",
                "secret": client["secret"],
                "serviceAccountsEnabled": True,
                "standardFlowEnabled": False,
                "implicitFlowEnabled": False,
                "directAccessGrantsEnabled": False,
                "attributes": {
                    "access.token.lifespan": "2" if client_name == "short-lived" else "300"
                },
                "protocolMappers": [
                    {
                        "name": "fixed-api-audience",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-audience-mapper",
                        "consentRequired": False,
                        "config": {
                            "included.client.audience": audience,
                            "access.token.claim": "true",
                            "id.token.claim": "false",
                            "userinfo.token.claim": "false",
                        },
                    }
                ],
            }
        )
        users.append(
            {
                "id": client["subject"],
                "username": "service-account-" + client_name,
                "enabled": True,
                "serviceAccountClientId": client_name,
            }
        )
    if name == "briefflow":
        realm_clients.append(
            {
                "id": _uuid("oidc-client", "human-pkce"),
                "clientId": "human-pkce",
                "protocol": "openid-connect",
                "enabled": True,
                "publicClient": True,
                "standardFlowEnabled": True,
                "implicitFlowEnabled": False,
                "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": False,
                "redirectUris": [
                    "http://127.0.0.1:18765/callback",
                    "http://localhost:18765/callback",
                ],
                "webOrigins": [],
                "attributes": {"pkce.code.challenge.method": "S256"},
                "protocolMappers": [
                    {
                        "name": "fixed-api-audience",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-audience-mapper",
                        "consentRequired": False,
                        "config": {
                            "included.client.audience": "briefflow-api",
                            "access.token.claim": "true",
                            "id.token.claim": "false",
                        },
                    }
                ],
            }
        )
    return {
        "id": name,
        "realm": name,
        "enabled": True,
        "sslRequired": "none",
        "registrationAllowed": False,
        "resetPasswordAllowed": False,
        "accessTokenLifespan": 300,
        "revokeRefreshToken": True,
        "clients": realm_clients,
        "users": users,
    }


def _configuration(state: dict[str, Any]) -> dict[str, Any]:
    profile = _profile(state["profile"])
    issuer = f"http://localhost:{profile['keycloak_port']}/realms/briefflow"
    other_issuer = issuer + "-other"
    ca_file = str((LOCAL / "certs" / "ca.pem").resolve())
    ensure_certificates(LOCAL / "certs")
    clients = {
        name: {
            "secret": state["client_secrets"][name],
            "subject": _uuid("oidc-subject", name),
            "account_id": _uuid("account", name),
            "role": role,
            "is_active": name != "inactive",
            "issuer": other_issuer if name == "wrong-issuer" else issuer,
        }
        for name, role in CLIENT_ROLES.items()
    }
    database_urls = {
        role: _database_url("briefflow_" + role, state[password], profile)
        for role, password in (
            ("admin", "admin_password"),
            ("migrator", "migration_password"),
            ("api", "api_password"),
            ("worker", "worker_password"),
            ("receiver", "receiver_password"),
        )
    }
    runtime = {
        "profile": profile,
        "api_url": f"http://127.0.0.1:{profile['api_port']}",
        "receiver_url": f"https://127.0.0.1:{profile['receiver_port']}",
        "webhook_ca_file": ca_file,
        "environment": {
            "BF_DATABASE_URL": database_urls["api"],
            "BF_WORKER_DATABASE_URL": database_urls["worker"],
            "BF_RECEIVER_DATABASE_URL": database_urls["receiver"],
            "BF_WEBHOOK_SECRET": state["webhook_secret"],
            "BF_WEBHOOK_URL": f"https://127.0.0.1:{profile['receiver_port']}/webhooks/briefflow",
            "BF_WEBHOOK_CA_FILE": ca_file,
            "BF_OIDC_ISSUER": issuer,
            "BF_OIDC_AUDIENCE": "briefflow-api",
            "BF_OIDC_ALLOWED_CLIENTS": json.dumps(ALLOWED_CLIENTS),
        },
        "admin_database_url": database_urls["admin"],
        "migration_database_url": database_urls["migrator"],
        "worker_database_url": database_urls["worker"],
        "receiver_database_url": database_urls["receiver"],
        "clients": clients,
        "other_issuer": other_issuer,
        "keycloak_admin": {
            "username": "briefflow_admin",
            "password": state["keycloak_admin_password"],
        },
    }
    _atomic_json(LOCAL / "runtime.json", runtime)
    container_urls = {
        role: _database_url("briefflow_" + role, state[password], profile, container=True)
        for role, password in (
            ("admin", "admin_password"),
            ("migrator", "migration_password"),
            ("api", "api_password"),
            ("worker", "worker_password"),
            ("receiver", "receiver_password"),
        )
    }
    common = {"BF_OIDC_ISSUER": issuer, "BF_DATABASE_POOL_SIZE": "2"}
    _environment_file(
        LOCAL / "api.env",
        {
            **common,
            "BF_DATABASE_URL": container_urls["api"],
            "BF_DATABASE_POOL_SIZE": "5",
            "BF_OIDC_BACKCHANNEL_ISSUER": "http://keycloak:8080/realms/briefflow",
            "BF_OIDC_AUDIENCE": "briefflow-api",
            "BF_OIDC_ALLOWED_CLIENTS": json.dumps(ALLOWED_CLIENTS),
        },
    )
    _environment_file(
        LOCAL / "worker.env",
        {
            **common,
            "BF_DATABASE_URL": container_urls["worker"],
            "BF_WORKER_DATABASE_URL": container_urls["worker"],
            "BF_WEBHOOK_SECRET": state["webhook_secret"],
            "BF_WEBHOOK_URL": "https://receiver:8081/webhooks/briefflow",
            "BF_WEBHOOK_CA_FILE": "/run/certs/ca.pem",
        },
    )
    _environment_file(
        LOCAL / "receiver.env",
        {
            **common,
            "BF_DATABASE_URL": container_urls["receiver"],
            "BF_RECEIVER_DATABASE_URL": container_urls["receiver"],
            "BF_WEBHOOK_SECRET": state["webhook_secret"],
        },
    )
    _atomic_json(
        LOCAL / "provision.json",
        {
            "state": {
                key: state[key]
                for key in (
                    "migration_password",
                    "api_password",
                    "worker_password",
                    "receiver_password",
                )
            },
            "runtime": {
                "container": True,
                "profile": profile,
                "admin_database_url": container_urls["admin"],
                "migration_database_url": container_urls["migrator"],
                "clients": clients,
            },
        },
    )
    if os.name != "nt":
        # Only this file is mounted into provision; the host .local directory stays 0700.
        (LOCAL / "provision.json").chmod(0o444)
    imports = LOCAL / "imports"
    imports.mkdir(exist_ok=True)
    if os.name != "nt":
        # Keycloak runs as a different UID; .local remains private on the host.
        imports.chmod(0o755)
    _atomic_json(
        imports / "briefflow-realm.json",
        _realm(
            "briefflow",
            {name: client for name, client in clients.items() if name != "wrong-issuer"},
        ),
    )
    _atomic_json(
        imports / "briefflow-other-realm.json",
        _realm("briefflow-other", {"wrong-issuer": clients["wrong-issuer"]}),
    )
    if os.name != "nt":
        for name in ("briefflow-realm.json", "briefflow-other-realm.json"):
            (imports / name).chmod(0o644)
    _environment_file(
        LOCAL / "compose.env",
        {
            "BF_COMPOSE_PROJECT": profile["project"],
            **{
                f"BF_{key.upper()}": str(value)
                for key, value in profile.items()
                if key != "project"
            },
            "BF_POSTGRES_ADMIN_PASSWORD": state["admin_password"],
            "BF_KEYCLOAK_ADMIN_USERNAME": "briefflow_admin",
            "BF_KEYCLOAK_ADMIN_PASSWORD": state["keycloak_admin_password"],
        },
    )
    return runtime


def _compose(profile: dict[str, Any], *arguments: str, include_stderr: bool = False) -> str:
    command = [
        "docker",
        "compose",
        "--project-name",
        profile["project"],
        "--project-directory",
        str(ROOT),
        "--env-file",
        str(LOCAL / "compose.env"),
        "-f",
        str(ROOT / "compose.yaml"),
        *arguments,
    ]
    # Never inherit Compose/BriefFlow overrides that could select another cluster or secret.
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith(("BF_", "COMPOSE_"))
    }
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            env=environment,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
        return result.stdout + result.stderr if include_stderr else result.stdout
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as from_error:
        captured = (
            getattr(from_error, "stdout", None),
            getattr(from_error, "stderr", None),
        )
        diagnostic = "".join(
            part.decode("utf-8", errors="replace") if isinstance(part, bytes) else part or ""
            for part in captured
        )
        directory = LOCAL / "verification"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _private_text(
            directory / "compose.log",
            diagnostic or "Docker Compose failed without captured output.\n",
        )
        raise SetupError(
            "Docker Compose failed; private diagnostics: .local/verification/compose.log "
            "(do not share raw logs)."
        ) from from_error


def _connection_options(
    raw_url: str, user: str, profile: dict[str, Any], *, container: bool = False
) -> dict[str, Any]:
    url = make_url(raw_url)
    host, port = ("postgres", 5432) if container else ("127.0.0.1", profile["postgres_port"])
    if (
        url.drivername != "postgresql+psycopg"
        or url.host != host
        or url.port != port
        or url.database != "briefflow"
        or url.username != user
        or not url.password
        or url.query
    ):
        raise SetupError("Refusing to operate on a nonlocal or unrecognized database.")
    return {
        "host": host,
        "port": port,
        "dbname": "briefflow",
        "user": user,
        "password": url.password,
        "connect_timeout": 3,
        "options": "-c statement_timeout=5000ms -c lock_timeout=1000ms -c timezone=UTC",
    }


def _provision_options(runtime: dict[str, Any], key: str, user: str) -> dict[str, Any]:
    return _connection_options(
        runtime[key], user, _profile(runtime["profile"]), container=runtime.get("container") is True
    )


def _wait_issuer(runtime: dict[str, Any]) -> None:
    deadline = time.monotonic() + 180
    with httpx.Client(timeout=2, follow_redirects=False, trust_env=False) as client:
        while time.monotonic() < deadline:
            try:
                for issuer in (runtime["environment"]["BF_OIDC_ISSUER"], runtime["other_issuer"]):
                    response = client.get(issuer + "/.well-known/openid-configuration")
                    if response.status_code != 200 or response.json().get("issuer") != issuer:
                        break
                else:
                    return
            except (httpx.HTTPError, ValueError):
                pass
            time.sleep(1)
    raise SetupError("Local Keycloak realms did not become ready within 180 seconds.")


def _provision_roles(runtime: dict[str, Any], state: dict[str, Any]) -> None:
    options = _provision_options(runtime, "admin_database_url", "briefflow_admin")
    with psycopg.connect(**options, autocommit=True) as connection:
        # Credential DDL must not appear in PostgreSQL statement/error logs.
        connection.execute("SET log_statement = 'none'")
        connection.execute("SET log_min_error_statement = 'panic'")
        row = connection.execute(
            "SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = current_database()"
        ).fetchone()
        if row is None or row[0] not in (None, MARKER):
            raise SetupError("Database is not recognized as BriefFlow local development.")
        if row[0] is None:
            existing = connection.execute(
                "SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') "
                "AND n.nspname NOT LIKE 'pg_toast%' AND c.relkind IN ('r','p','v','m','S') LIMIT 1"
            ).fetchone()
            if existing:
                raise SetupError(
                    "Database has unrecognized existing objects; no changes were made."
                )
            connection.execute(
                sql.SQL("COMMENT ON DATABASE briefflow IS {}").format(sql.Literal(MARKER))
            )
        for role, password in (
            ("briefflow_migrator", state["migration_password"]),
            ("briefflow_api", state["api_password"]),
            ("briefflow_worker", state["worker_password"]),
            ("briefflow_receiver", state["receiver_password"]),
        ):
            exists = connection.execute(
                "SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)
            ).fetchone()
            identifier = sql.Identifier(role)
            if not exists:
                connection.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(identifier))
            login = sql.SQL("LOGIN PASSWORD {}").format(sql.Literal(password))
            connection.execute(
                sql.SQL(
                    "ALTER ROLE {} {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
                ).format(identifier, login)
            )
            connection.execute(
                sql.SQL("ALTER ROLE {} SET search_path TO public").format(identifier)
            )
            connection.execute(
                sql.SQL("ALTER ROLE {} SET lock_timeout TO '500ms'").format(identifier)
            )
            connection.execute(
                sql.SQL("ALTER ROLE {} SET statement_timeout TO '2s'").format(identifier)
            )
            connection.execute(
                sql.SQL("ALTER ROLE {} SET idle_in_transaction_session_timeout TO '3s'").format(
                    identifier
                )
            )
        connection.execute("ALTER DATABASE briefflow OWNER TO briefflow_migrator")
        connection.execute("REVOKE ALL ON DATABASE briefflow FROM PUBLIC")
        connection.execute(
            "GRANT CONNECT ON DATABASE briefflow TO "
            "briefflow_migrator, briefflow_api, briefflow_worker, briefflow_receiver"
        )
        connection.execute("ALTER SCHEMA public OWNER TO briefflow_migrator")
        connection.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")


def _migrate(runtime: dict[str, Any]) -> None:
    _provision_options(runtime, "migration_database_url", "briefflow_migrator")
    environment = os.environ.copy()
    environment["BF_MIGRATION_DATABASE_URL"] = runtime["migration_database_url"]
    try:
        subprocess.run(
            [sys.executable, "-m", "alembic", "-c", str(ROOT / "alembic.ini"), "upgrade", "head"],
            cwd=ROOT,
            env=environment,
            check=True,
            capture_output=True,
            timeout=60,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as from_error:
        raise SetupError("Local migration failed; runtime was not started.") from from_error


def _fixtures(runtime: dict[str, Any]) -> None:
    options = _provision_options(runtime, "migration_database_url", "briefflow_migrator")
    with psycopg.connect(**options) as connection:
        for name, client in runtime["clients"].items():
            if name in ("unmapped", "wrong-issuer"):
                continue
            account_id = UUID(client["account_id"])
            connection.execute(
                "INSERT INTO accounts (id, issuer, subject, role, is_active) VALUES (%s,%s,%s,%s,%s) "
                "ON CONFLICT (issuer, subject) DO NOTHING",
                (
                    account_id,
                    client["issuer"],
                    client["subject"],
                    client["role"],
                    client["is_active"],
                ),
            )
            current = connection.execute(
                "SELECT id FROM accounts WHERE issuer = %s AND subject = %s",
                (client["issuer"], client["subject"]),
            ).fetchone()
            if current is None or current[0] != account_id:
                raise SetupError(
                    "An existing account mapping does not match the local fixture namespace."
                )


def _runtime() -> dict[str, Any]:
    path = LOCAL / "runtime.json"
    if not path.exists():
        raise SetupError("Run setup before managing the local runtime.")
    runtime = json.loads(path.read_text(encoding="utf-8"))
    state = _state()
    profile = _profile(runtime.get("profile"))
    if profile != state["profile"]:
        raise SetupError("Runtime and persisted profile differ; refusing to select an environment.")
    for key, role in (
        ("admin_database_url", "admin"),
        ("migration_database_url", "migrator"),
        ("worker_database_url", "worker"),
        ("receiver_database_url", "receiver"),
    ):
        _connection_options(runtime[key], "briefflow_" + role, profile)
    _connection_options(runtime["environment"]["BF_DATABASE_URL"], "briefflow_api", profile)
    issuer = f"http://localhost:{profile['keycloak_port']}/realms/briefflow"
    if runtime["environment"]["BF_OIDC_ISSUER"] != issuer:
        raise SetupError("Unrecognized issuer configuration; refusing to start local runtime.")
    return runtime


def main() -> int:
    parser = argparse.ArgumentParser(
        description="BriefFlow local environment (no destructive reset)"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser(
        "setup", help="Create private configuration and provision dependencies"
    )
    setup.add_argument("--project")
    for key in DEFAULT_PROFILE:
        if key != "project":
            setup.add_argument("--" + key.replace("_", "-"), type=int)
    commands.add_parser("up", help="Start healthy runtime containers")
    commands.add_parser("down", help="Stop all containers; retain volumes and data")
    commands.add_parser("status", help="Print only service state and health")
    for name in ("stop", "restart"):
        command = commands.add_parser(name)
        command.add_argument("service", nargs="?", choices=RUNTIME_SERVICES)
    logs = commands.add_parser("logs", help="Write private raw logs to a file, never stdout")
    logs.add_argument(
        "service", nargs="?", choices=(*RUNTIME_SERVICES, "provision", "postgres", "keycloak")
    )
    logs.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        if arguments.command == "setup":
            overrides = {
                key: getattr(arguments, key)
                for key in DEFAULT_PROFILE
                if getattr(arguments, key) is not None
            }
            runtime = _configuration(_state(overrides))
            profile = runtime["profile"]
            _compose(profile, "up", "-d", "--wait", "--wait-timeout", "180", "postgres", "keycloak")
            _wait_issuer(runtime)
            _compose(profile, "build", "provision")
            _compose(
                profile,
                "up",
                "--no-deps",
                "--abort-on-container-exit",
                "--exit-code-from",
                "provision",
                "provision",
            )
            print("BriefFlow dependencies, schema and account fixtures are ready.")
            print("Private local configuration: .local/runtime.json (do not share).")
            return 0
        runtime = _runtime()
        profile = runtime["profile"]
        if arguments.command == "up":
            _compose(profile, "up", "-d", "--wait", "--wait-timeout", "180", *RUNTIME_SERVICES)
            print("BriefFlow API, HTTPS receiver and worker are healthy.")
        elif arguments.command == "down":
            _compose(profile, "down", "--timeout", "45")
            print("BriefFlow stopped; named volumes and data retained.")
        elif arguments.command in ("stop", "restart"):
            services = (arguments.service,) if arguments.service else RUNTIME_SERVICES
            options = ("--no-deps",) if arguments.command == "restart" else ()
            _compose(profile, arguments.command, *options, "--timeout", "45", *services)
            print("BriefFlow runtime command completed.")
        elif arguments.command == "logs":
            output = arguments.output.resolve()
            if LOCAL.resolve() not in output.parents or output.suffix != ".log":
                raise SetupError("Raw logs require a .log output file inside private .local/.")
            output.parent.mkdir(parents=True, exist_ok=True)
            services = (arguments.service,) if arguments.service else ()
            _private_text(
                output, _compose(profile, "logs", "--no-color", *services, include_stderr=True)
            )
            print("Private logs captured; scan and sanitize before sharing.")
        elif arguments.command == "status":
            raw = _compose(profile, "ps", "--all", "--format", "json")
            # Compose supports either a JSON array or newline-delimited JSON across versions.
            entries = (
                json.loads(raw)
                if raw.lstrip().startswith("[")
                else [json.loads(line) for line in raw.splitlines() if line.strip()]
            )
            for entry in entries:
                service = entry.get("Service")
                if service in ("postgres", "keycloak", "provision", *RUNTIME_SERVICES):
                    state = str(entry.get("State", "unknown"))
                    health = str(entry.get("Health", ""))
                    if state in ("running", "exited", "created", "restarting", "paused", "dead"):
                        suffix = (
                            f" ({health})" if health in ("healthy", "unhealthy", "starting") else ""
                        )
                        print(f"{service}: {state}{suffix}")
        return 0
    except SetupError as error:
        print(str(error), file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, psycopg.Error):
        print("Local operation failed; keep configuration and logs private.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
