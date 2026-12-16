"""Database grants protect historical records independently of route code."""

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from briefflow.config import Settings

pytestmark = pytest.mark.integration


@pytest.mark.parametrize(
    "statement",
    [
        "CREATE TABLE gate1_should_not_exist (id integer)",
        "UPDATE request_audit SET command='create' WHERE false",
        "UPDATE outbox_events SET event_type='submit' WHERE false",
        "DELETE FROM requests WHERE false",
        "UPDATE accounts SET is_active=false WHERE false",
        "UPDATE design_versions SET notes='rewritten' WHERE false",
        "DELETE FROM design_versions WHERE false",
    ],
)
def test_runtime_cannot_mutate_history_accounts_or_schema(
    settings: Settings, statement: str
) -> None:
    engine = create_engine(settings.database_url, echo=False, hide_parameters=True)
    try:
        with pytest.raises(DBAPIError) as caught, engine.begin() as connection:
            connection.execute(text(statement))
        assert getattr(caught.value.orig, "sqlstate", None) == "42501"
    finally:
        engine.dispose()
