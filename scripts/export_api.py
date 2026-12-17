"""Export the current OpenAPI document offline, or opt in to private HTTP credentials."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
from sqlalchemy.engine import make_url

from briefflow.app import create_app
from briefflow.config import Settings

ROOT = Path(__file__).resolve().parents[1]
LEGACY_PORTS = {15432, 18080, 18000, 18090}
PROFILE_FIELDS = {"project", "postgres_port", "keycloak_port", "api_port", "receiver_port"}
ACTORS = {
    "requester-a": "requesterToken",
    "requester-b": "otherRequesterToken",
    "designer-a": "designerAToken",
    "designer-b": "designerBToken",
    "coordinator": "coordinatorToken",
}


class ArtifactError(Exception):
    """A fixed public error code; private configuration and HTTP responses stay private."""


def openapi_bytes() -> bytes:
    """Compose real routes without starting the lifespan, opening a DB, or contacting OIDC."""
    settings = Settings(
        _env_file=None,
        _env_prefix="BF_OPENAPI_OFFLINE_",
        database_url="postgresql+psycopg://unused@127.0.0.1:1/unused",
        oidc_issuer="http://127.0.0.1:1/realms/offline",
    )
    document = create_app(settings).openapi()
    return (json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise ArtifactError(code)


def _private_destination() -> Path:
    local = ROOT / ".local"
    destination = local / "http-client.private.env.json"
    _require(
        local.resolve() == ROOT.resolve() / ".local"
        and not local.is_symlink()
        and not destination.is_symlink()
        and destination.resolve().parent == local.resolve(),
        "private_output_path_rejected",
    )
    return destination


def _load_runtime(config_path: Path) -> dict[str, Any]:
    path = config_path.resolve()
    _require(path.parent.name == ".local", "runtime_config_path_rejected")
    runtime = json.loads(path.read_text(encoding="utf-8"))
    state = json.loads((path.parent / "state.json").read_text(encoding="utf-8"))
    profile = runtime.get("profile")
    _require(
        isinstance(profile, dict)
        and set(profile) == PROFILE_FIELDS
        and state.get("version") == 1
        and state.get("profile") == profile
        and state.get("project") == profile.get("project"),
        "runtime_profile_rejected",
    )
    project = profile["project"]
    _require(
        isinstance(project, str)
        and re.fullmatch(r"briefflow-[a-z0-9][a-z0-9_-]{0,47}", project) is not None
        and project != "briefflow-gate1",
        "isolated_profile_required",
    )
    ports = [profile[key] for key in PROFILE_FIELDS - {"project"}]
    _require(
        all(type(port) is int and 1024 <= port <= 65535 for port in ports)
        and len(set(ports)) == 4
        and not LEGACY_PORTS.intersection(ports),
        "isolated_ports_required",
    )
    environment = runtime["environment"]
    issuer = f"http://localhost:{profile['keycloak_port']}/realms/briefflow"
    _require(
        environment["BF_OIDC_ISSUER"] == issuer
        and runtime["api_url"] == f"http://127.0.0.1:{profile['api_port']}"
        and runtime["receiver_url"] == f"https://127.0.0.1:{profile['receiver_port']}",
        "runtime_endpoints_rejected",
    )
    database_urls = {
        "admin": runtime["admin_database_url"],
        "migrator": runtime["migration_database_url"],
        "worker": runtime["worker_database_url"],
        "receiver": runtime["receiver_database_url"],
        "api": environment["BF_DATABASE_URL"],
    }
    for role, value in database_urls.items():
        url = make_url(value)
        _require(
            url.drivername == "postgresql+psycopg"
            and url.host == "127.0.0.1"
            and url.port == profile["postgres_port"]
            and url.database == "briefflow"
            and url.username == f"briefflow_{role}"
            and bool(url.password)
            and not url.query,
            "runtime_database_rejected",
        )
    for actor in ACTORS:
        item = runtime["clients"][actor]
        expected_role = (
            "requester"
            if actor.startswith("requester")
            else ("designer" if actor.startswith("designer") else "coordinator")
        )
        _require(
            item["issuer"] == issuer
            and item["role"] == expected_role
            and item["is_active"] is True
            and isinstance(item["secret"], str)
            and bool(item["secret"])
            and str(UUID(item["account_id"])) == item["account_id"],
            "runtime_client_rejected",
        )
    return runtime


def export_private_http_env(config_path: Path) -> Path:
    """Issue short-lived real tokens; atomically write only the ignored, fixed private path."""
    temporary: Path | None = None
    try:
        destination = _private_destination()
        runtime = _load_runtime(config_path)
        values = {
            "baseUrl": runtime["api_url"],
            "designerAId": runtime["clients"]["designer-a"]["account_id"],
            "designerBId": runtime["clients"]["designer-b"]["account_id"],
        }
        with httpx.Client(timeout=5, trust_env=False, follow_redirects=False) as client:
            for actor, variable in ACTORS.items():
                item = runtime["clients"][actor]
                response = client.post(
                    item["issuer"] + "/protocol/openid-connect/token",
                    data={
                        "grant_type": "client_credentials",
                        "client_id": actor,
                        "client_secret": item["secret"],
                    },
                )
                _require(response.status_code == 200, "issuer_token_request_failed")
                payload = response.json()
                token = payload.get("access_token")
                _require(
                    isinstance(token, str)
                    and bool(token)
                    and not any(char.isspace() for char in token)
                    and payload.get("token_type", "").lower() == "bearer",
                    "issuer_token_response_rejected",
                )
                values[variable] = token
        destination.parent.mkdir(exist_ok=True)
        if os.name != "nt":
            destination.parent.chmod(0o700)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=destination.parent,
            prefix=".http-client-",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            json.dump({"gate5": values}, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        if os.name != "nt":
            temporary.chmod(0o600)
        _private_destination()
        temporary.replace(destination)
        temporary = None
        return destination
    except ArtifactError:
        raise
    except Exception:
        # This CLI boundary must not expose URLs, issuer bodies, client secrets, or tokens.
        raise ArtifactError("private_http_env_failed") from None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Check OpenAPI drift without writing")
    mode.add_argument(
        "--private-http-env",
        action="store_true",
        help="Obtain real tokens and write .local/http-client.private.env.json only",
    )
    parser.add_argument("--config", type=Path, default=ROOT / ".local" / "runtime.json")
    args = parser.parse_args(argv)
    try:
        if args.private_http_env:
            export_private_http_env(args.config)
            print(
                "private_http_env_written: .local/http-client.private.env.json (environment gate5)"
            )
            return 0
        expected = openapi_bytes()
        artifact = ROOT / "api" / "openapi.json"
        if args.check:
            if not artifact.is_file() or artifact.read_bytes() != expected:
                raise ArtifactError("openapi_artifact_drift")
            print("openapi_artifact_current")
        else:
            artifact.parent.mkdir(exist_ok=True)
            artifact.write_bytes(expected)
            print("openapi_artifact_written: api/openapi.json")
        return 0
    except ArtifactError as error:
        print(str(error), file=sys.stderr)
    except Exception:
        print("api_artifact_failed", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
