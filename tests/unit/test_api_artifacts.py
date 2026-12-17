"""Check published requests against the composed routes, and keep credentials private."""

import importlib.util
import json
import os
import re
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx
import pytest

from briefflow.requests.brief import normalize_body

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("api_exporter", ROOT / "scripts" / "export_api.py")
assert SPEC is not None and SPEC.loader is not None
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)


def _requests() -> list[dict[str, Any]]:
    requests = []
    for block in re.split(r"^###.*$", (ROOT / "api" / "briefflow.http").read_text(), flags=re.M):
        lines = block.strip().splitlines()
        request_line = next(
            (index for index, line in enumerate(lines) if re.match(r"^(GET|POST|PATCH) ", line)),
            None,
        )
        if request_line is None:
            continue
        names = re.findall(r"^# @name (\w+)$", "\n".join(lines[:request_line]), re.M)
        assert len(names) == 1
        method, url = lines[request_line].split(" ", 1)
        headers = {}
        index = request_line + 1
        while index < len(lines) and lines[index].strip():
            key, value = lines[index].split(":", 1)
            headers[key.lower()] = value.strip()
            index += 1
        requests.append(
            {
                "name": names[0],
                "method": method.lower(),
                "url": url,
                "headers": headers,
                "body": "\n".join(lines[index + 1 :]).strip(),
                "prompts": re.findall(r"^# @prompt (\w+)", "\n".join(lines[:request_line]), re.M),
            }
        )
    assert len({request["name"] for request in requests}) == len(requests)
    return requests


def test_openapi_export_is_current_and_deterministic_without_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(*args: Any, **kwargs: Any) -> Any:
        pytest.fail("Offline OpenAPI export attempted a network/database connection")

    monkeypatch.setattr(httpx.Client, "send", refuse)
    monkeypatch.setattr("sqlalchemy.engine.Engine.connect", refuse)
    document = exporter.openapi_bytes()
    assert document == exporter.openapi_bytes()
    assert (ROOT / "api" / "openapi.json").read_bytes() == document
    schema = json.loads(document)
    assert schema["components"]["securitySchemes"]["BearerAuth"]["scheme"] == "bearer"


def test_collection_requests_match_live_route_bodies_headers_queries_and_chains() -> None:
    schema = json.loads(exporter.openapi_bytes())
    environment = {
        "baseUrl": "http://127.0.0.1:28000",
        "designerAId": str(uuid4()),
        "designerBId": str(uuid4()),
        **{variable: "private-test-access-token" for variable in exporter.ACTORS.values()},
    }
    captured: dict[str, dict[str, Any]] = {}
    covered = set()
    commands = {
        "/v1/requests": "create",
        "brief": "edit",
        "deliveries": "deliver",
        "revisions": "request_revision",
        "replay": "cancel",
    }

    for request in _requests():

        def substitute(match: re.Match[str], request: dict[str, Any] = request) -> str:
            value = match.group(1)
            if value == "$guid":
                return str(uuid4())
            if value.startswith("$datetime "):
                offset = re.fullmatch(r"\$datetime iso8601 (\d+) d", value)
                assert offset is not None
                return (datetime.now(UTC) + timedelta(days=int(offset[1]))).isoformat()
            if value in environment:
                return environment[value]
            if value in request["prompts"]:
                return str(uuid4())
            reference = re.fullmatch(r"(\w+)\.(request|response)\.(headers|body)\.(.+)", value)
            assert reference is not None, f"Unresolved HTTP-client variable: {value}"
            name, direction, part, selector = reference.groups()
            assert name in captured, f"Forward/unknown named request: {name}"
            previous = captured[name]
            if direction == "request":
                if part == "headers":
                    return previous["headers"][selector.lower()]
                assert selector == "*"
                return previous["body"]
            if part == "headers":
                assert selector in previous["response_headers"]
                return previous["etag"]
            assert selector == "$.id"
            properties = previous["response_schema"]["properties"]
            assert properties["id"]["format"] == "uuid"
            return previous["id"]

        def resolve(value: str) -> str:
            return re.sub(r"\{\{(.*?)\}\}", substitute, value)

        url = urlsplit(resolve(request["url"]))
        matches = []
        for path, operations in schema["paths"].items():
            pattern = re.sub(r"\{[^}]+\}", "[^/]+", path)
            if request["method"] in operations and re.fullmatch(pattern, url.path):
                matches.append((path, operations[request["method"]]))
        assert len(matches) == 1, f"Unknown/ambiguous request: {request['name']}"
        path, operation = matches[0]
        covered.add((path, request["method"]))
        parameters = operation.get("parameters", [])
        query = parse_qs(url.query)
        query_parameters = {
            item["name"]: item["schema"] for item in parameters if item["in"] == "query"
        }
        assert set(query) <= set(query_parameters)
        for name, values in query.items():
            definition = query_parameters[name]
            assert len(values) == 1
            if "enum" in definition:
                assert values[0] in definition["enum"]
            if definition.get("type") == "integer":
                assert definition["minimum"] <= int(values[0]) <= definition["maximum"]
        headers = {key: resolve(value) for key, value in request["headers"].items()}
        if operation.get("security") and request["name"] != "unauthenticated":
            assert headers["authorization"].startswith("Bearer ")
        for parameter in parameters:
            if parameter["in"] == "header" and parameter.get("required"):
                value = headers[parameter["name"].lower()]
                if "pattern" in parameter["schema"]:
                    assert re.fullmatch(parameter["schema"]["pattern"], value)
        body = resolve(request["body"])
        if "requestBody" in operation:
            assert headers["content-type"] == "application/json"
            suffix = path.rsplit("/", 1)[-1]
            command = commands.get(path, commands.get(suffix, suffix))
            normalize_body(command, json.loads(body))
        else:
            assert not body
        response = operation["responses"][
            "201"
            if request["method"] == "post" and (path == "/v1/requests" or path.endswith("/replay"))
            else "200"
        ]
        response_schema = response["content"]["application/json"]["schema"]
        if "$ref" in response_schema:
            response_schema = schema["components"]["schemas"][
                response_schema["$ref"].rsplit("/", 1)[-1]
            ]
        captured[request["name"]] = {
            "headers": headers,
            "body": body,
            "id": str(uuid4()),
            "response_headers": response.get("headers", {}),
            "response_schema": response_schema,
            "etag": f'"{len(captured) + 1}"',
        }
    actual_routes = {
        (path, method)
        for path, operations in schema["paths"].items()
        for method in operations
        if method in {"get", "post", "patch"}
    }
    assert covered == actual_routes
    assert captured["createRetry"]["body"] == captured["create"]["body"]
    assert (
        captured["createRetry"]["headers"]["idempotency-key"]
        == captured["create"]["headers"]["idempotency-key"]
    )
    assert captured["replayRetry"]["headers"] == captured["replay"]["headers"]
    assert captured["raceA"]["headers"]["if-match"] == captured["raceB"]["headers"]["if-match"]
    assert (
        captured["raceA"]["headers"]["idempotency-key"]
        != captured["raceB"]["headers"]["idempotency-key"]
    )
    assert captured["raceA"]["body"] != captured["raceB"]["body"]


def _runtime_fixture(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    local = tmp_path / "source" / ".local"
    local.mkdir(parents=True)
    profile = {
        "project": "briefflow-gate5-unit",
        "postgres_port": 25432,
        "keycloak_port": 28080,
        "api_port": 28000,
        "receiver_port": 28090,
    }
    issuer = "http://localhost:28080/realms/briefflow"
    runtime: dict[str, Any] = {
        "profile": profile,
        "api_url": "http://127.0.0.1:28000",
        "receiver_url": "https://127.0.0.1:28090",
        "environment": {"BF_OIDC_ISSUER": issuer},
        "clients": {},
    }
    for role, key in [
        ("admin", "admin_database_url"),
        ("migrator", "migration_database_url"),
        ("worker", "worker_database_url"),
        ("receiver", "receiver_database_url"),
        ("api", "api_database_url"),
    ]:
        runtime[key] = (
            f"postgresql+psycopg://briefflow_{role}:private-db-password@127.0.0.1:25432/briefflow"
        )
    runtime["environment"]["BF_DATABASE_URL"] = runtime.pop("api_database_url")
    for actor in exporter.ACTORS:
        role = (
            "requester"
            if actor.startswith("requester")
            else ("designer" if actor.startswith("designer") else "coordinator")
        )
        runtime["clients"][actor] = {
            "issuer": issuer,
            "secret": "private-client-secret-" + actor,
            "role": role,
            "is_active": True,
            "account_id": str(uuid4()),
        }
    (local / "state.json").write_text(
        json.dumps(
            {
                "version": 1,
                "project": profile["project"],
                "profile": profile,
            }
        )
    )
    path = local / "runtime.json"
    path.write_text(json.dumps(runtime))
    return path, runtime


def _issuer(monkeypatch: pytest.MonkeyPatch, handler: Any) -> None:
    real_client = httpx.Client
    monkeypatch.setattr(
        exporter.httpx,
        "Client",
        lambda **kwargs: real_client(
            transport=httpx.MockTransport(handler),
            **kwargs,
        ),
    )


def test_private_environment_writes_only_fixed_ignored_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    monkeypatch.setattr(exporter, "ROOT", root)
    config, runtime = _runtime_fixture(tmp_path)
    actors = []

    def handle(request: httpx.Request) -> httpx.Response:
        assert (
            str(request.url)
            == "http://localhost:28080/realms/briefflow/protocol/openid-connect/token"
        )
        form = parse_qs(request.content.decode())
        actor = form["client_id"][0]
        actors.append(actor)
        assert form["grant_type"] == ["client_credentials"]
        assert form["client_secret"] == [runtime["clients"][actor]["secret"]]
        return httpx.Response(
            200, json={"access_token": "issued-token-" + actor, "token_type": "Bearer"}
        )

    _issuer(monkeypatch, handle)
    assert exporter.main(["--private-http-env", "--config", str(config)]) == 0
    assert actors == list(exporter.ACTORS)
    destination = root / ".local" / "http-client.private.env.json"
    content = json.loads(destination.read_text())
    assert content == {
        "gate5": {
            "baseUrl": runtime["api_url"],
            "designerAId": runtime["clients"]["designer-a"]["account_id"],
            "designerBId": runtime["clients"]["designer-b"]["account_id"],
            **{variable: "issued-token-" + actor for actor, variable in exporter.ACTORS.items()},
        }
    }
    assert [path for path in root.rglob("*") if path.is_file()] == [destination]
    output = capsys.readouterr()
    assert "issued-token" not in output.out + output.err
    assert "private-client-secret" not in destination.read_text() + output.out + output.err
    assert "private-db-password" not in destination.read_text() + output.out + output.err


@pytest.mark.parametrize(
    "invalid", ["legacy", "foreign_issuer", "foreign_api", "state_mismatch", "foreign_database"]
)
def test_rejected_profile_neither_contacts_issuer_nor_replaces_private_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    invalid: str,
) -> None:
    root = tmp_path / "repo"
    (root / ".local").mkdir(parents=True)
    destination = root / ".local" / "http-client.private.env.json"
    destination.write_text("existing-private-file")
    monkeypatch.setattr(exporter, "ROOT", root)
    config, runtime = _runtime_fixture(tmp_path)
    if invalid == "legacy":
        runtime["profile"]["api_port"] = 18000
        (config.parent / "state.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "project": runtime["profile"]["project"],
                    "profile": runtime["profile"],
                }
            )
        )
    elif invalid == "foreign_issuer":
        runtime["clients"]["coordinator"]["issuer"] = "http://foreign.invalid/private-client-secret"
    elif invalid == "foreign_api":
        runtime["api_url"] = "http://foreign.invalid/private-client-secret"
    elif invalid == "foreign_database":
        runtime["admin_database_url"] = (
            "postgresql+psycopg://user:private-db-password@foreign.invalid/briefflow"
        )
    else:
        (config.parent / "state.json").write_text('{"version":1,"project":"other"}')
    config.write_text(json.dumps(runtime))

    def refuse(request: httpx.Request) -> httpx.Response:
        pytest.fail("Rejected configuration reached the issuer")

    _issuer(monkeypatch, refuse)
    assert exporter.main(["--private-http-env", "--config", str(config)]) == 1
    assert destination.read_text() == "existing-private-file"
    output = capsys.readouterr()
    assert not output.out
    assert "private-client-secret" not in output.err
    assert "private-db-password" not in output.err
    assert "foreign.invalid" not in output.err


def test_private_issuer_failure_cannot_publish_response_or_partial_tokens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    monkeypatch.setattr(exporter, "ROOT", root)
    config, _ = _runtime_fixture(tmp_path)
    calls = 0

    def handle(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(
                200, json={"access_token": "first-private-token", "token_type": "Bearer"}
            )
        return httpx.Response(400, text="private-client-secret and first-private-token")

    _issuer(monkeypatch, handle)
    assert exporter.main(["--private-http-env", "--config", str(config)]) == 1
    assert not (root / ".local").exists()
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err == "issuer_token_request_failed\n"


def test_private_output_symlink_cannot_write_outside_local(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (root / ".local").symlink_to(outside, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        # Directory junctions exercise the same resolved-path escape on Windows
        # without requiring the symlink privilege.
        created = subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/J", str(root / ".local"), str(outside)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert created.returncode == 0, "Could not create the real directory-junction fixture"
    monkeypatch.setattr(exporter, "ROOT", root)
    config, _ = _runtime_fixture(tmp_path)
    assert exporter.main(["--private-http-env", "--config", str(config)]) == 1
    assert list(outside.iterdir()) == []
    output = capsys.readouterr()
    assert output.err == "private_output_path_rejected\n"


def test_openapi_check_reports_drift_without_writing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "api").mkdir()
    artifact = tmp_path / "api" / "openapi.json"
    artifact.write_text('{"obsolete":true}\n')
    monkeypatch.setattr(exporter, "ROOT", tmp_path)
    assert exporter.main(["--check"]) == 1
    assert artifact.read_text() == '{"obsolete":true}\n'
    assert capsys.readouterr().err == "openapi_artifact_drift\n"
