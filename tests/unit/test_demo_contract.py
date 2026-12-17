"""Demo invocation guards and public output must fail closed before network activity."""

import importlib
import json
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any
from uuid import uuid4

import httpx
import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


@pytest.fixture
def modules(monkeypatch: pytest.MonkeyPatch) -> tuple[ModuleType, ModuleType]:
    monkeypatch.syspath_prepend(str(SCRIPTS))
    return importlib.import_module("demo_support"), importlib.import_module("demo")


@pytest.fixture
def generated(tmp_path: Path) -> tuple[Path, dict[str, Any], dict[str, Any]]:
    local = tmp_path / ".local"
    (local / "certs").mkdir(parents=True)
    ca = local / "certs" / "ca.pem"
    ca.write_text("unit fixture only; no network connection", encoding="utf-8")
    profile = {
        "project": "briefflow-gate5-contract",
        "postgres_port": 35432,
        "keycloak_port": 38080,
        "api_port": 38000,
        "receiver_port": 38090,
    }
    issuer = "http://localhost:38080/realms/briefflow"
    urls = {
        role: f"postgresql+psycopg://briefflow_{role}:private-{role}-password@127.0.0.1:35432/briefflow"
        for role in ("admin", "migrator", "api", "worker", "receiver")
    }
    runtime = {
        "profile": profile,
        "api_url": "http://127.0.0.1:38000",
        "receiver_url": "https://127.0.0.1:38090",
        "webhook_ca_file": str(ca),
        "environment": {
            "BF_DATABASE_URL": urls["api"],
            "BF_WORKER_DATABASE_URL": urls["worker"],
            "BF_RECEIVER_DATABASE_URL": urls["receiver"],
            "BF_OIDC_ISSUER": issuer,
            "BF_OIDC_AUDIENCE": "briefflow-api",
            "BF_WEBHOOK_URL": "https://127.0.0.1:38090/webhooks/briefflow",
            "BF_WEBHOOK_CA_FILE": str(ca),
            "BF_WEBHOOK_SECRET": "private-webhook-secret",
        },
        "admin_database_url": urls["admin"],
        "migration_database_url": urls["migrator"],
        "worker_database_url": urls["worker"],
        "receiver_database_url": urls["receiver"],
        "clients": {
            actor: {
                "issuer": issuer,
                "role": role,
                "account_id": str(uuid4()),
                "subject": str(uuid4()),
                "is_active": True,
                "secret": "private-client-" + actor,
            }
            for actor, role in (
                ("requester-a", "requester"),
                ("requester-b", "requester"),
                ("designer-a", "designer"),
                ("designer-b", "designer"),
                ("coordinator", "coordinator"),
            )
        },
    }
    state = {
        "version": 1,
        "project": profile["project"],
        "profile": profile.copy(),
        "keycloak_admin_password": "private-keycloak-password",
        "client_secrets": {"requester-a": "private-state-only-client-secret"},
    }
    path = local / "runtime.json"
    _persist(path, runtime, state)
    return path, runtime, state


def _persist(path: Path, runtime: dict[str, Any], state: dict[str, Any]) -> None:
    path.write_text(json.dumps(runtime), encoding="utf-8")
    (path.parent / "state.json").write_text(json.dumps(state), encoding="utf-8")


@pytest.mark.parametrize(
    "mutation,expected",
    [
        ("legacy_project", "isolated_profile_required"),
        ("legacy_port", "isolated_ports_required"),
        ("duplicate_port", "isolated_ports_required"),
        ("state_profile", "runtime_state_mismatch"),
        ("remote_database", "database_profile_mismatch"),
        ("database_query", "database_profile_mismatch"),
        ("worker_disagrees", "database_profile_mismatch"),
        ("foreign_api", "endpoint_profile_mismatch"),
        ("foreign_issuer", "endpoint_profile_mismatch"),
        ("foreign_webhook", "endpoint_profile_mismatch"),
        ("foreign_ca", "receiver_ca_mismatch"),
        ("foreign_actor", "actor_profile_mismatch"),
    ],
)
def test_unsafe_profile_opens_no_network_resources(
    modules: tuple[ModuleType, ModuleType],
    generated: tuple[Path, dict[str, Any], dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
    expected: str,
) -> None:
    support, _ = modules
    path, runtime, state = generated
    profile = runtime["profile"]
    if mutation == "legacy_project":
        profile["project"] = state["project"] = "briefflow-gate1"
        state["profile"] = profile.copy()
    elif mutation == "legacy_port":
        profile["postgres_port"] = 15432
        state["profile"] = profile.copy()
    elif mutation == "duplicate_port":
        profile["api_port"] = profile["keycloak_port"]
        state["profile"] = profile.copy()
    elif mutation == "state_profile":
        state["profile"]["api_port"] = 39000
    elif mutation == "remote_database":
        runtime["admin_database_url"] = runtime["admin_database_url"].replace(
            "127.0.0.1", "db.example.test"
        )
    elif mutation == "database_query":
        runtime["admin_database_url"] += "?host=db.example.test"
    elif mutation == "worker_disagrees":
        runtime["environment"]["BF_WORKER_DATABASE_URL"] = runtime["worker_database_url"].replace(
            "private-worker-password", "private-other-password"
        )
    elif mutation == "foreign_api":
        runtime["api_url"] = "http://127.0.0.1:18000"
    elif mutation == "foreign_issuer":
        runtime["environment"]["BF_OIDC_ISSUER"] = "http://localhost:18080/realms/briefflow"
    elif mutation == "foreign_webhook":
        runtime["environment"]["BF_WEBHOOK_URL"] = "https://127.0.0.1:18090/webhooks/briefflow"
    elif mutation == "foreign_ca":
        runtime["webhook_ca_file"] = str(path.parent / "other.pem")
    elif mutation == "foreign_actor":
        runtime["clients"]["requester-a"]["issuer"] = "https://foreign.example.test"
    _persist(path, runtime, state)
    opened: list[str] = []

    def forbidden(*args: Any, **kwargs: Any) -> None:
        opened.append("opened")
        raise AssertionError("A rejected profile attempted to create a network resource")

    monkeypatch.setattr(support, "create_engine", forbidden)
    monkeypatch.setattr(support.httpx, "Client", forbidden)
    with pytest.raises(support.DemoError) as error:
        support.DemoContext(path)
    assert str(error.value) == expected
    assert opened == []


@pytest.mark.parametrize("project", ["briefflow-gate4-proof-84db73a", "briefflow-gate5-demo"])
def test_generated_isolated_profiles_are_usable_without_connecting(
    modules: tuple[ModuleType, ModuleType],
    generated: tuple[Path, dict[str, Any], dict[str, Any]],
    project: str,
) -> None:
    support, _ = modules
    path, runtime, state = generated
    runtime["profile"]["project"] = state["project"] = project
    state["profile"] = runtime["profile"].copy()
    _persist(path, runtime, state)
    context = support.DemoContext(path)
    try:
        assert context.runtime["profile"]["project"] == project
        assert "private-" not in repr(context)
    finally:
        context.close()
    with pytest.raises(support.DemoError, match="demo_context_closed"):
        _ = context.client
    with pytest.raises(support.DemoError, match="demo_context_closed"):
        _ = context.engine


def test_partial_context_construction_disposes_owned_engine(
    modules: tuple[ModuleType, ModuleType],
    generated: tuple[Path, dict[str, Any], dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    support, _ = modules
    disposed: list[bool] = []

    class OwnedEngine:
        def dispose(self) -> None:
            disposed.append(True)

    def unavailable_client(**kwargs: Any) -> None:
        raise RuntimeError("private-client-construction-diagnostic")

    monkeypatch.setattr(support, "create_engine", lambda *args, **kwargs: OwnedEngine())
    monkeypatch.setattr(support.httpx, "Client", unavailable_client)
    with pytest.raises(support.DemoError, match="runtime_configuration_invalid"):
        support.DemoContext(generated[0])
    assert disposed == [True]


@pytest.mark.parametrize(
    "secret",
    [
        "private-admin-password",
        "private-webhook-secret",
        "private-client-requester-a",
        "private-keycloak-password",
        "private-state-only-client-secret",
    ],
)
def test_response_echo_and_public_facts_cannot_publish_credentials(
    modules: tuple[ModuleType, ModuleType],
    generated: tuple[Path, dict[str, Any], dict[str, Any]],
    capsys: pytest.CaptureFixture[str],
    secret: str,
) -> None:
    support, _ = modules
    context = support.DemoContext(generated[0])
    try:
        response = httpx.Response(500, json={"error": secret})
        with pytest.raises(support.DemoError, match="private_value_detected"):
            context.expect(response, 500, "unexpected_response")
        with pytest.raises(support.DemoError, match="private_value_detected"):
            context.emit("proof", state=secret)
        assert context.steps == []
        assert capsys.readouterr().out == ""
    finally:
        context.close()


@pytest.mark.parametrize(
    "value",
    [
        {"secret": "masked"},
        {"endpoint": "https://example.test"},
        {"claim_token": "masked"},
        {"notes": "Unbounded free text must not escape"},
        {"count": float("nan")},
    ],
)
def test_fact_allowlist_rejects_sensitive_shapes(
    modules: tuple[ModuleType, ModuleType], value: dict[str, Any]
) -> None:
    support, _ = modules
    with pytest.raises(support.DemoError, match="unsafe_public_fact"):
        support.public_json(value)


def test_cli_exception_is_fixed_json_without_private_diagnostics(
    modules: tuple[ModuleType, ModuleType],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _, demo = modules
    monkeypatch.setattr(demo, "ROOT", tmp_path)
    secret = "private-settings-http-sql-diagnostic"

    def unavailable(path: Path) -> None:
        raise RuntimeError(secret)

    monkeypatch.setattr(demo, "DemoContext", unavailable)
    output = tmp_path / "evidence" / "gate5" / "demo.json"
    assert demo.main(["--config", str(tmp_path / secret), "--output", str(output)]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert secret not in captured.out
    report = json.loads(captured.out)
    assert report == {"status": "failed", "code": "demo_failed", "steps": []}
    assert json.loads(output.read_text(encoding="utf-8")) == report


def test_output_cannot_escape_evidence_before_context_is_opened(
    modules: tuple[ModuleType, ModuleType],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _, demo = modules
    monkeypatch.setattr(demo, "ROOT", tmp_path)
    opened: list[Path] = []

    def forbidden(path: Path) -> None:
        opened.append(path)
        raise AssertionError("unsafe output was accepted")

    monkeypatch.setattr(demo, "DemoContext", forbidden)
    output = tmp_path / "private.json"
    assert demo.main(["--output", str(output)]) == 1
    assert json.loads(capsys.readouterr().out)["code"] == "evidence_output_required"
    assert opened == []
    assert not output.exists()


@pytest.mark.parametrize(
    "private_code", ["private_secret_value", "Secret: credential", "demo_failed "]
)
def test_exception_codes_are_closed_not_merely_safe_looking(
    modules: tuple[ModuleType, ModuleType], private_code: str
) -> None:
    support, _ = modules
    error = support.DemoError(private_code)
    assert str(error) == "demo_failed"
    assert private_code not in repr(error)


def test_cli_failure_preserves_only_emitted_passed_steps(
    modules: tuple[ModuleType, ModuleType],
    generated: tuple[Path, dict[str, Any], dict[str, Any]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    support, demo = modules
    context = support.DemoContext(generated[0])
    monkeypatch.setattr(demo, "ROOT", tmp_path)
    monkeypatch.setattr(demo, "DemoContext", lambda path: context)
    private = "private-network-database-error"

    def interrupted(context: Any) -> None:
        context.emit("proof_observed", count=1)
        raise RuntimeError(private)

    monkeypatch.setattr(demo, "run_workflow", interrupted)
    output = tmp_path / "evidence" / "demo.json"
    assert demo.main(["--output", str(output)]) == 1
    capture = capsys.readouterr()
    assert capture.err == "" and private not in capture.out
    lines = [json.loads(line) for line in capture.out.splitlines()]
    report = lines[-1]
    assert report["status"] == "failed" and report["code"] == "demo_failed"
    assert [step["name"] for step in report["steps"]] == [
        "isolated_profile_validated",
        "proof_observed",
    ]
    assert all(step["status"] == "passed" for step in report["steps"])
    assert json.loads(output.read_text(encoding="utf-8")) == report
    with pytest.raises(support.DemoError, match="demo_context_closed"):
        _ = context.engine


def test_real_fixture_uses_future_ordered_timestamps_and_unique_labels(
    modules: tuple[ModuleType, ModuleType],
) -> None:
    support, _ = modules
    before = datetime.now(UTC)
    first, second = support.build_brief(), support.build_brief()
    assert first["title"] != second["title"]
    deadline = datetime.fromisoformat(first["design_deadline_at"].replace("Z", "+00:00"))
    publication = datetime.fromisoformat(first["publication_at"].replace("Z", "+00:00"))
    assert before < deadline < publication
