"""Gate1 relational constraints and least-privilege runtime grants.

This revision is deliberately self-contained: later metadata changes must not
change the result of applying this migration to a fresh database.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0001_gate1"
down_revision = None
branch_labels = None
depends_on = None

STATES = "'draft','submitted','assigned','in_progress','in_review','revision_requested','completed','cancelled'"
COMMANDS = "'create','edit','submit','assign','reassign','start','deliver','request_revision','approve','cancel'"
EVENTS = "'submit','assign','reassign','start','deliver','request_revision','approve','cancel'"
STRINGS = {
    "title": 160,
    "activity_name": 160,
    "objective": 2000,
    "target_audience": 1000,
    "publication_channel": 50,
    "design_format": 50,
    "final_copy": 10000,
    "call_to_action": 1000,
    "visual_notes": 2000,
}


def _id():
    return sa.Column("id", UUID(as_uuid=True), primary_key=True)


def _time(name, nullable=False):
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=nullable,
        server_default=None if nullable else sa.text("clock_timestamp()"),
    )


def _fk(name, table, nullable=False):
    return sa.Column(
        name,
        UUID(as_uuid=True),
        sa.ForeignKey(f"{table}.id", ondelete="RESTRICT"),
        nullable=nullable,
    )


def _check(table, name, expression):
    return sa.CheckConstraint(expression, name=op.f(f"ck_{table}_{name}"))


def upgrade():
    # Setup provisions login roles; migrations are always run as briefflow_migrator.
    op.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC")
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC")
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC")
    op.execute("""
        CREATE FUNCTION public.briefflow_valid_references(value jsonb)
        RETURNS boolean LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
            SELECT CASE
                WHEN jsonb_typeof(value) <> 'array' THEN false
                WHEN jsonb_array_length(value) > 10 THEN false
                ELSE NOT EXISTS (
                    SELECT 1 FROM jsonb_array_elements(value) AS entry
                    WHERE jsonb_typeof(entry) <> 'string'
                       OR char_length(entry #>> '{}') NOT BETWEEN 1 AND 2048
                )
            END
        $$
    """)
    op.create_table(
        "accounts",
        _id(),
        sa.Column("issuer", sa.Text, nullable=False),
        sa.Column("subject", sa.Text, nullable=False),
        sa.Column("role", sa.Text, nullable=False),
        sa.Column("is_active", sa.Boolean, nullable=False),
        _time("created_at"),
        _time("updated_at"),
        sa.UniqueConstraint("issuer", "subject", name="uq_accounts_identity"),
        _check("accounts", "issuer_length", "char_length(issuer) BETWEEN 1 AND 2048"),
        _check("accounts", "subject_length", "char_length(subject) BETWEEN 1 AND 255"),
        _check("accounts", "role", "role IN ('requester','designer','coordinator')"),
    )
    brief_checks = [
        _check("requests", "brief_object", "jsonb_typeof(brief) = 'object'"),
        _check("requests", "brief_size", "octet_length(convert_to(brief::text, 'UTF8')) <= 65536"),
    ]
    keys = tuple(STRINGS) + (
        "dimensions_px",
        "output_count",
        "publication_at",
        "design_deadline_at",
        "reference_urls",
    )
    brief_checks.append(
        _check(
            "requests",
            "brief_keys",
            "brief - ARRAY[" + ",".join(f"'{key}'" for key in keys) + "]::text[] = '{}'::jsonb",
        )
    )
    for key, limit in STRINGS.items():
        brief_checks.append(
            _check(
                "requests",
                f"brief_{key}",
                f"NOT (brief ? '{key}') OR brief->'{key}' = 'null'::jsonb OR "
                f"(jsonb_typeof(brief->'{key}') = 'string' AND "
                f"char_length(brief->>'{key}') BETWEEN 1 AND {limit} AND "
                f"char_length(btrim(brief->>'{key}')) > 0)",
            )
        )
    for key in ("publication_at", "design_deadline_at"):
        brief_checks.append(
            _check(
                "requests",
                f"brief_{key}",
                f"NOT (brief ? '{key}') OR brief->'{key}' = 'null'::jsonb OR "
                f"(jsonb_typeof(brief->'{key}') = 'string' AND "
                f"brief->>'{key}' ~ '^[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}([.][0-9]{{1,6}})?(Z|[+-][0-9]{{2}}:[0-9]{{2}})$')",
            )
        )
    brief_checks.append(
        _check(
            "requests",
            "brief_output_count",
            "NOT (brief ? 'output_count') OR brief->'output_count' = 'null'::jsonb OR "
            "CASE WHEN jsonb_typeof(brief->'output_count') = 'number' AND "
            "brief->>'output_count' ~ '^[0-9]+$' THEN "
            "(brief->>'output_count')::numeric BETWEEN 1 AND 1000 ELSE false END",
        )
    )
    dimensions = [
        "brief->'dimensions_px' ?& ARRAY['width','height']",
        "(brief->'dimensions_px') - ARRAY['width','height']::text[] = '{}'::jsonb",
    ]
    for key in ("width", "height"):
        dimensions.append(
            f"CASE WHEN jsonb_typeof(brief->'dimensions_px'->'{key}') = 'number' AND "
            f"brief->'dimensions_px'->>'{key}' ~ '^[0-9]+$' THEN "
            f"(brief->'dimensions_px'->>'{key}')::numeric BETWEEN 1 AND 20000 ELSE false END"
        )
    brief_checks.append(
        _check(
            "requests",
            "brief_dimensions",
            "NOT (brief ? 'dimensions_px') OR brief->'dimensions_px' = 'null'::jsonb OR "
            "CASE WHEN jsonb_typeof(brief->'dimensions_px') = 'object' THEN ("
            + " AND ".join(dimensions)
            + ") ELSE false END",
        )
    )
    brief_checks.append(
        _check(
            "requests",
            "brief_references",
            "NOT (brief ? 'reference_urls') OR public.briefflow_valid_references(brief->'reference_urls')",
        )
    )
    required = tuple(key for key in STRINGS if key != "visual_notes") + (
        "dimensions_px",
        "output_count",
        "publication_at",
        "design_deadline_at",
    )
    brief_checks.append(
        _check(
            "requests",
            "brief_submitted",
            "submitted_at IS NULL OR ("
            + " AND ".join(
                f"(brief ? '{key}' AND brief->'{key}' <> 'null'::jsonb)" for key in required
            )
            + ")",
        )
    )
    op.create_table(
        "requests",
        _id(),
        _fk("owner_id", "accounts"),
        _fk("assignee_id", "accounts", True),
        sa.Column("state", sa.Text, nullable=False),
        sa.Column("version", sa.BigInteger, nullable=False),
        sa.Column("brief", JSONB, nullable=False),
        _time("created_at"),
        _time("updated_at"),
        _time("submitted_at", True),
        _check("requests", "state", f"state IN ({STATES})"),
        _check("requests", "version", "version > 0"),
        _check(
            "requests",
            "assignment",
            "(state IN ('draft','submitted') AND assignee_id IS NULL) OR "
            "(state IN ('assigned','in_progress','in_review','revision_requested','completed') "
            "AND assignee_id IS NOT NULL) OR state = 'cancelled'",
        ),
        *brief_checks,
    )
    op.create_table(
        "request_audit",
        _id(),
        _fk("request_id", "requests"),
        _fk("actor_id", "accounts"),
        sa.Column("command", sa.Text, nullable=False),
        sa.Column("from_state", sa.Text),
        sa.Column("to_state", sa.Text, nullable=False),
        sa.Column("aggregate_version", sa.BigInteger, nullable=False),
        sa.Column("request_correlation_id", sa.Text, nullable=False),
        sa.Column("reason", sa.Text),
        sa.Column("notes", sa.Text),
        _fk("from_assignee_id", "accounts", True),
        _fk("to_assignee_id", "accounts", True),
        sa.Column("design_version_id", UUID(as_uuid=True)),
        _time("created_at"),
        sa.UniqueConstraint("request_id", "aggregate_version", name="uq_request_audit_version"),
        _check("request_audit", "command", f"command IN ({COMMANDS})"),
        _check(
            "request_audit",
            "from_state",
            "(command = 'create' AND from_state IS NULL) OR "
            f"(command <> 'create' AND from_state IS NOT NULL AND from_state IN ({STATES}))",
        ),
        _check("request_audit", "to_state", f"to_state IN ({STATES})"),
        _check("request_audit", "aggregate_version", "aggregate_version > 0"),
        _check(
            "request_audit", "correlation", "char_length(request_correlation_id) BETWEEN 1 AND 128"
        ),
        _check(
            "request_audit",
            "reason",
            "reason IS NULL OR (char_length(reason) BETWEEN 1 AND 2000 "
            "AND char_length(btrim(reason)) > 0)",
        ),
        _check(
            "request_audit",
            "notes",
            "notes IS NULL OR (char_length(notes) BETWEEN 1 AND 2000 "
            "AND char_length(btrim(notes)) > 0)",
        ),
    )
    op.create_table(
        "idempotency_records",
        _id(),
        _fk("actor_id", "accounts"),
        sa.Column("command", sa.Text, nullable=False),
        sa.Column("target_scope", sa.Text, nullable=False),
        sa.Column("key", sa.Text, nullable=False),
        sa.Column("fingerprint", sa.LargeBinary, nullable=False),
        sa.Column("http_status", sa.Integer),
        sa.Column("response_body", sa.LargeBinary),
        sa.Column("response_headers", JSONB(none_as_null=True)),
        _time("created_at"),
        sa.UniqueConstraint(
            "actor_id", "command", "target_scope", "key", name="uq_idempotency_scope"
        ),
        _check("idempotency_records", "command", f"command IN ({COMMANDS},'replay')"),
        _check(
            "idempotency_records",
            "target_scope",
            "(command = 'create' AND target_scope = 'create') OR "
            "(command <> 'create' AND target_scope ~ "
            "'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')",
        ),
        _check("idempotency_records", "key", "key ~ '^[A-Za-z0-9._:-]{1,128}$'"),
        _check("idempotency_records", "fingerprint", "octet_length(fingerprint) = 32"),
        _check(
            "idempotency_records",
            "completion_shape",
            "(http_status IS NULL AND response_body IS NULL "
            "AND response_headers IS NULL) OR (http_status IS NOT NULL AND response_body IS NOT NULL "
            "AND response_headers IS NOT NULL)",
        ),
        _check(
            "idempotency_records", "http_status", "http_status IS NULL OR http_status IN (200,201)"
        ),
        _check(
            "idempotency_records",
            "response_size",
            "response_body IS NULL OR octet_length(response_body) <= 131072",
        ),
        _check(
            "idempotency_records",
            "response_headers",
            "response_headers IS NULL OR "
            "(jsonb_typeof(response_headers) = 'object' AND "
            "response_headers - ARRAY['Content-Type','Location','ETag']::text[] = '{}'::jsonb AND "
            "response_headers ?& ARRAY['Content-Type','ETag'] AND "
            "jsonb_typeof(response_headers->'Content-Type') = 'string' AND "
            "jsonb_typeof(response_headers->'ETag') = 'string' AND "
            "(NOT response_headers ? 'Location' OR jsonb_typeof(response_headers->'Location') = 'string'))",
        ),
    )
    op.create_table(
        "outbox_events",
        _id(),
        _fk("request_id", "requests"),
        sa.Column("aggregate_version", sa.BigInteger, nullable=False),
        sa.Column("event_type", sa.Text, nullable=False),
        sa.Column("payload_bytes", sa.LargeBinary, nullable=False),
        _time("created_at"),
        sa.UniqueConstraint("request_id", "aggregate_version", name="uq_outbox_events_version"),
        _check("outbox_events", "aggregate_version", "aggregate_version > 0"),
        _check("outbox_events", "event_type", f"event_type IN ({EVENTS})"),
        _check("outbox_events", "payload_size", "octet_length(payload_bytes) BETWEEN 1 AND 4096"),
    )
    op.create_table(
        "notification_deliveries",
        _id(),
        _fk("event_id", "outbox_events"),
        sa.Column("destination_id", sa.Text, nullable=False),
        sa.Column("generation", sa.Integer, nullable=False),
        sa.Column("status", sa.Text, nullable=False),
        sa.Column("attempt_count", sa.Integer, nullable=False),
        _time("available_at"),
        _time("lease_until", True),
        sa.Column("claim_token", UUID(as_uuid=True)),
        sa.Column("last_error_code", sa.Text),
        sa.Column("last_http_status", sa.Integer),
        sa.Column("version", sa.BigInteger, nullable=False),
        _time("created_at"),
        _time("updated_at"),
        sa.UniqueConstraint(
            "event_id", "destination_id", "generation", name="uq_delivery_generation"
        ),
        _check("notification_deliveries", "destination", "destination_id IN ('local-receiver')"),
        _check("notification_deliveries", "generation", "generation >= 0"),
        _check(
            "notification_deliveries",
            "status",
            "status IN ('pending','in_flight','retry','succeeded','dead_letter')",
        ),
        _check("notification_deliveries", "attempt_count", "attempt_count BETWEEN 0 AND 6"),
        _check("notification_deliveries", "version", "version > 0"),
        _check(
            "notification_deliveries",
            "lease",
            "(status = 'in_flight' AND lease_until IS NOT NULL "
            "AND claim_token IS NOT NULL) OR (status <> 'in_flight' AND lease_until IS NULL AND claim_token IS NULL)",
        ),
        _check(
            "notification_deliveries",
            "error_code",
            "last_error_code IS NULL OR last_error_code IN "
            "('timeout','network_error','http_retryable','http_permanent','lease_expired')",
        ),
        _check(
            "notification_deliveries",
            "http_status",
            "last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599",
        ),
    )
    for prefix in ((), ("owner_id",), ("assignee_id",), ("state",)):
        name = "ix_requests_" + ("_".join(prefix) + "_" if prefix else "") + "cursor"
        op.create_index(name, "requests", [*prefix, sa.text("created_at DESC"), sa.text("id DESC")])
    op.create_index(
        "ix_request_audit_cursor",
        "request_audit",
        ["request_id", sa.text("created_at DESC"), sa.text("id DESC")],
    )
    for name in ("actor_id", "from_assignee_id", "to_assignee_id", "design_version_id"):
        op.create_index(f"ix_request_audit_{name}", "request_audit", [name])
    op.create_index(
        "ix_notification_deliveries_cursor",
        "notification_deliveries",
        [sa.text("created_at DESC"), sa.text("id DESC")],
    )
    op.create_index(
        "ix_notification_deliveries_status_cursor",
        "notification_deliveries",
        ["status", sa.text("created_at DESC"), sa.text("id DESC")],
    )
    op.create_index(
        "ix_notification_deliveries_due",
        "notification_deliveries",
        ["available_at", "id"],
        postgresql_where=sa.text("status IN ('pending','retry')"),
    )
    op.create_index(
        "ix_notification_deliveries_lease",
        "notification_deliveries",
        ["lease_until", "id"],
        postgresql_where=sa.text("status = 'in_flight'"),
    )
    op.execute("GRANT USAGE ON SCHEMA public TO briefflow_api, briefflow_worker")
    op.execute(
        "GRANT EXECUTE ON FUNCTION public.briefflow_valid_references(jsonb) TO briefflow_api"
    )
    op.execute(
        "GRANT SELECT ON accounts, requests, request_audit, idempotency_records, "
        "outbox_events, notification_deliveries, alembic_version TO briefflow_api"
    )
    op.execute(
        "GRANT INSERT ON requests, request_audit, idempotency_records, outbox_events, "
        "notification_deliveries TO briefflow_api"
    )
    op.execute("GRANT UPDATE ON requests TO briefflow_api")
    op.execute(
        "GRANT UPDATE (http_status, response_body, response_headers) ON idempotency_records TO briefflow_api"
    )
    op.execute("GRANT UPDATE (version) ON notification_deliveries TO briefflow_api")
    op.execute("GRANT SELECT ON outbox_events, notification_deliveries TO briefflow_worker")
    op.execute(
        "GRANT UPDATE (status, attempt_count, available_at, lease_until, claim_token, "
        "last_error_code, last_http_status, version, updated_at) ON notification_deliveries TO briefflow_worker"
    )


def downgrade():
    for table in (
        "notification_deliveries",
        "outbox_events",
        "idempotency_records",
        "request_audit",
        "requests",
        "accounts",
    ):
        op.drop_table(table)
    op.execute("DROP FUNCTION public.briefflow_valid_references(jsonb)")
