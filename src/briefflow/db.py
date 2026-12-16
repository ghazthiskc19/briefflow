"""Bounded PostgreSQL pool and explicitly owned, non-autobegin Sessions."""

from sqlalchemy import Engine, create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from briefflow.config import Settings

SCHEMA_REVISION = "0003_gate3"


def make_engine(settings: Settings) -> Engine:
    url = make_url(settings.database_url)
    if url.drivername != "postgresql+psycopg":
        raise ValueError("BriefFlow requires the PostgreSQL psycopg driver")
    return create_engine(
        url,
        isolation_level="READ COMMITTED",
        pool_size=settings.database_pool_size,
        max_overflow=0,
        pool_timeout=settings.database_pool_timeout,
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={
            "connect_timeout": 3,
            "options": (
                f"-c lock_timeout={settings.database_lock_timeout_ms}ms "
                f"-c statement_timeout={settings.database_statement_timeout_ms}ms "
                "-c idle_in_transaction_session_timeout=3000ms "
                "-c timezone=UTC -c search_path=public"
            ),
        },
    )


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Each operation must create, begin and close its own Session in one context."""
    return sessionmaker(bind=engine, autobegin=False, expire_on_commit=False)
