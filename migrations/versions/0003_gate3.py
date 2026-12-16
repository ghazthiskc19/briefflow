"""Append-only delivery history and isolated receiver effects for Gate 3."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "0003_gate3"
down_revision = "0002_gate2"
branch_labels = None
depends_on = None


def _id():
    return sa.Column("id", UUID(as_uuid=True), primary_key=True)


def _time(name):
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("clock_timestamp()"),
    )


def _fk(name, table):
    return sa.Column(
        name,
        UUID(as_uuid=True),
        sa.ForeignKey(f"{table}.id", ondelete="RESTRICT"),
        nullable=False,
    )


def _check(table, name, expression):
    return sa.CheckConstraint(expression, name=op.f(f"ck_{table}_{name}"))


def upgrade():
    op.create_table(
        "delivery_attempt_events",
        _id(),
        _fk("delivery_id", "notification_deliveries"),
        sa.Column("attempt_number", sa.Integer, nullable=False),
        sa.Column("kind", sa.Text, nullable=False),
        sa.Column("claim_token", UUID(as_uuid=True), nullable=False),
        sa.Column("outcome_code", sa.Text),
        sa.Column("http_status", sa.Integer),
        _time("created_at"),
        sa.UniqueConstraint(
            "delivery_id", "attempt_number", "kind", name="uq_delivery_attempt_kind"
        ),
        _check("delivery_attempt_events", "attempt_number", "attempt_number BETWEEN 1 AND 6"),
        _check("delivery_attempt_events", "kind", "kind IN ('claim','outcome')"),
        _check(
            "delivery_attempt_events",
            "outcome",
            "(kind = 'claim' AND outcome_code IS NULL AND http_status IS NULL) OR "
            "(kind = 'outcome' AND outcome_code IS NOT NULL AND outcome_code IN "
            "('succeeded','timeout','network_error','http_retryable','http_permanent','lease_expired'))",
        ),
        _check(
            "delivery_attempt_events",
            "http_status",
            "http_status IS NULL OR http_status BETWEEN 100 AND 599",
        ),
    )
    op.create_index(
        "ix_delivery_attempt_events_cursor",
        "delivery_attempt_events",
        ["delivery_id", sa.text("created_at DESC"), sa.text("id DESC")],
    )
    op.create_table(
        "delivery_replays",
        _id(),
        _fk("source_delivery_id", "notification_deliveries"),
        _fk("new_delivery_id", "notification_deliveries"),
        _fk("actor_id", "accounts"),
        sa.Column("reason", sa.Text, nullable=False),
        _time("created_at"),
        sa.UniqueConstraint("source_delivery_id", name="uq_delivery_replays_source"),
        sa.UniqueConstraint("new_delivery_id", name="uq_delivery_replays_new"),
        _check("delivery_replays", "distinct_delivery", "source_delivery_id <> new_delivery_id"),
        _check(
            "delivery_replays",
            "reason",
            "char_length(reason) BETWEEN 1 AND 2000 AND char_length(btrim(reason)) > 0",
        ),
    )
    op.create_index("ix_delivery_replays_actor_id", "delivery_replays", ["actor_id"])
    op.execute("CREATE SCHEMA receiver AUTHORIZATION briefflow_migrator")
    op.execute("REVOKE ALL ON SCHEMA receiver FROM PUBLIC, briefflow_api, briefflow_worker")
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA receiver REVOKE ALL ON TABLES FROM PUBLIC")
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA receiver REVOKE ALL ON SEQUENCES FROM PUBLIC")
    op.execute(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA receiver REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC"
    )
    op.create_table(
        "receiver_receipts",
        sa.Column("event_id", UUID(as_uuid=True), primary_key=True),
        sa.Column("payload_hash", sa.LargeBinary, nullable=False),
        _time("received_at"),
        _check("receiver_receipts", "payload_hash", "octet_length(payload_hash) = 32"),
        schema="receiver",
    )
    op.create_table(
        "receiver_counters",
        sa.Column("consumer_id", sa.Text, primary_key=True),
        sa.Column("effects_count", sa.BigInteger, nullable=False),
        _check("receiver_counters", "consumer", "consumer_id = 'briefflow'"),
        _check("receiver_counters", "effects_count", "effects_count >= 0"),
        schema="receiver",
    )
    # Seed exactly once in the migration, never during setup or receiver startup.
    op.execute(
        "INSERT INTO receiver.receiver_counters (consumer_id, effects_count) "
        "VALUES ('briefflow', 0)"
    )
    op.execute(
        "REVOKE ALL ON delivery_attempt_events, delivery_replays "
        "FROM PUBLIC, briefflow_api, briefflow_worker, briefflow_receiver"
    )
    op.execute("GRANT SELECT ON delivery_attempt_events, delivery_replays TO briefflow_api")
    op.execute("GRANT INSERT ON delivery_replays TO briefflow_api")
    op.execute(
        "GRANT SELECT ON outbox_events, notification_deliveries, "
        "delivery_attempt_events, alembic_version TO briefflow_worker"
    )
    op.execute("GRANT INSERT ON delivery_attempt_events TO briefflow_worker")
    op.execute(
        "GRANT UPDATE (status, attempt_count, available_at, lease_until, claim_token, "
        "last_error_code, last_http_status, version, updated_at) "
        "ON notification_deliveries TO briefflow_worker"
    )
    op.execute(
        "REVOKE ALL ON receiver.receiver_receipts, receiver.receiver_counters "
        "FROM PUBLIC, briefflow_api, briefflow_worker, briefflow_receiver"
    )
    op.execute("REVOKE ALL ON SCHEMA public FROM briefflow_receiver")
    op.execute("GRANT USAGE ON SCHEMA receiver TO briefflow_receiver")
    op.execute("GRANT SELECT, INSERT ON receiver.receiver_receipts TO briefflow_receiver")
    op.execute("GRANT SELECT, UPDATE ON receiver.receiver_counters TO briefflow_receiver")


def downgrade():
    op.execute("REVOKE SELECT ON alembic_version FROM briefflow_worker")
    op.drop_table("receiver_counters", schema="receiver")
    op.drop_table("receiver_receipts", schema="receiver")
    op.execute("DROP SCHEMA receiver")
    op.drop_table("delivery_replays")
    op.drop_table("delivery_attempt_events")
