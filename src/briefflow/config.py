"""Typed runtime settings; secrets are supplied outside version control."""

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="BF_", extra="ignore")

    database_url: str = Field(repr=False)
    oidc_issuer: str
    oidc_backchannel_issuer: str | None = Field(default=None, repr=False)
    oidc_audience: str = "briefflow-api"
    oidc_allowed_clients: list[str] = Field(
        default_factory=lambda: [
            "requester-a",
            "requester-b",
            "designer-a",
            "designer-b",
            "coordinator",
            "inactive",
            "unmapped",
            "short-lived",
        ]
    )
    oidc_jwks_ttl_seconds: float = Field(default=300, gt=0)
    oidc_refresh_cooldown_seconds: float = Field(default=2, ge=0)
    oidc_timeout_seconds: float = Field(default=2, gt=0)
    oidc_max_document_bytes: int = Field(default=65536, gt=0)
    oidc_clock_leeway_seconds: int = Field(default=5, ge=0, le=30)
    database_pool_size: int = Field(default=5, ge=1)
    database_pool_timeout: float = Field(default=1, gt=0)
    database_lock_timeout_ms: int = Field(default=500, gt=0)
    database_statement_timeout_ms: int = Field(default=2000, gt=0)
    webhook_destination_id: str = "local-receiver"
    worker_database_url: str | None = Field(default=None, repr=False)
    receiver_database_url: str | None = Field(default=None, repr=False)
    webhook_url: str = Field(
        default="http://127.0.0.1:18090/webhooks/briefflow",
        repr=False,
    )
    webhook_ca_file: str | None = Field(default=None, repr=False)
    webhook_secret: SecretStr | None = None
    delivery_http_timeout_seconds: float = Field(default=10, gt=0, le=10)
    delivery_lease_seconds: float = Field(default=30, gt=0)
    delivery_max_attempts: int = Field(default=6, ge=1, le=6)
    delivery_backoff_base_seconds: float = Field(default=5, ge=0, le=300)
    delivery_backoff_cap_seconds: float = Field(default=300, ge=0, le=300)
    delivery_poll_interval_seconds: float = Field(default=0.5, gt=0, le=10)
    receiver_freshness_seconds: int = Field(default=300, ge=1, le=300)
