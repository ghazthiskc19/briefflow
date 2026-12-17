"""Recovery must reject unsafe scopes and redact dependency failures before I/O."""

import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPTS))
try:
    import demo_recovery as recovery
finally:
    sys.path.remove(str(SCRIPTS))


def _runtime() -> dict[str, Any]:
    urls = {
        role: f"postgresql+psycopg://briefflow_{role}:unit-only@127.0.0.1:25432/briefflow"
        for role in ("admin", "migrator", "api", "worker", "receiver")
    }
    return {
        "profile": {
            "project": "briefflow-gate5-unit",
            "postgres_port": 25432,
            "keycloak_port": 28080,
            "api_port": 28000,
            "receiver_port": 28090,
        },
        "admin_database_url": urls["admin"],
        "migration_database_url": urls["migrator"],
        "worker_database_url": urls["worker"],
        "receiver_database_url": urls["receiver"],
        "environment": {
            "BF_DATABASE_URL": urls["api"],
            "BF_WORKER_DATABASE_URL": urls["worker"],
            "BF_RECEIVER_DATABASE_URL": urls["receiver"],
            "BF_OIDC_ISSUER": "http://localhost:28080/realms/briefflow",
            "BF_WEBHOOK_SECRET": "unit-only-signing-material-not-a-real-secret",
        },
    }


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("project", "briefflow-gate1"),
        ("postgres_port", 15432),
        ("keycloak_port", 18080),
        ("api_port", 18000),
        ("receiver_port", 18090),
        ("receiver_port", 28000),
    ],
)
def test_legacy_or_ambiguous_profile_cannot_select_a_database(field: str, value: Any) -> None:
    runtime = _runtime()
    runtime["profile"][field] = value
    with pytest.raises(recovery._RecoveryFailure):
        recovery._source_urls(runtime)


@pytest.mark.parametrize(
    "replacement",
    [
        "postgresql+psycopg://briefflow_admin:unit-only@remote.example:25432/briefflow",
        "postgresql+psycopg://briefflow_admin:unit-only@127.0.0.1:15432/briefflow",
        "postgresql+psycopg://briefflow_admin:unit-only@127.0.0.1:25432/unrelated",
        "postgresql+psycopg://briefflow_worker:unit-only@127.0.0.1:25432/briefflow",
        "postgresql+psycopg://briefflow_admin:unit-only@127.0.0.1:25432/briefflow?host=remote",
    ],
)
def test_noncanonical_database_connection_is_rejected(replacement: str) -> None:
    runtime = _runtime()
    runtime["admin_database_url"] = replacement
    with pytest.raises(recovery._RecoveryFailure):
        recovery._source_urls(runtime)


def test_worker_url_cannot_disagree_with_generated_environment() -> None:
    runtime = _runtime()
    runtime["environment"]["BF_WORKER_DATABASE_URL"] = runtime["receiver_database_url"]
    with pytest.raises(recovery._RecoveryFailure):
        recovery._source_urls(runtime)


def test_scoped_settings_ignore_inherited_database_and_tls_overrides(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runtime = _runtime()
    urls = {
        role: url.set(database="briefflow_demo_" + "a" * 32)
        for role, url in recovery._source_urls(runtime).items()
    }
    monkeypatch.setenv("BF_DATABASE_URL", "postgresql+psycopg://unrelated")
    monkeypatch.setenv("BF_WEBHOOK_CA_FILE", "/unrelated/ca.pem")
    monkeypatch.setenv("BF_OIDC_BACKCHANNEL_ISSUER", "https://unrelated.example")
    monkeypatch.setenv("BF_DELIVERY_MAX_ATTEMPTS", "6")
    settings = recovery._settings(runtime, urls, tmp_path)
    assert settings.database_url == urls["api"].render_as_string(hide_password=False)
    assert settings.webhook_ca_file == str(tmp_path / "ca.pem")
    assert settings.oidc_backchannel_issuer is None
    assert settings.delivery_max_attempts == 2


def test_public_failure_does_not_expose_dependency_exception(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    local = tmp_path / ".local"
    certificates = local / "certs"
    certificates.mkdir(parents=True)
    for name in ("ca.pem", "receiver.pem", "receiver-key.pem"):
        (certificates / name).touch()
    private_diagnostic = "private-db-password-and-connection-diagnostic"

    def unavailable(_: Any) -> None:
        raise RuntimeError(private_diagnostic)

    monkeypatch.setattr(recovery, "_OwnedDatabase", unavailable)
    context = SimpleNamespace(config_path=local / "runtime.json", runtime=_runtime())
    with pytest.raises(recovery.DemoError) as error:
        recovery.run_recovery(context)
    assert str(error.value) == "recovery_failed"
    assert private_diagnostic not in str(error.value)
