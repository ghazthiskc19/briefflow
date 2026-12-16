"""Shared PostgreSQL table definitions; lifecycle owns cross-row invariants."""

from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    Table,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID

metadata = MetaData(
    naming_convention={
        "pk": "pk_%(table_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s",
        "uq": "uq_%(table_name)s_%(column_0_name)s",
        "ix": "ix_%(table_name)s_%(column_0_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s",
    }
)

_STATES = "'draft','submitted','assigned','in_progress','in_review','revision_requested','completed','cancelled'"
_COMMANDS = "'create','edit','submit','assign','reassign','start','deliver','request_revision','approve','cancel','replay'"
_EVENTS = "'submit','assign','reassign','start','deliver','request_revision','approve','cancel'"
_STRING_LIMITS = {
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
_REQUIRED = tuple(key for key in _STRING_LIMITS if key != "visual_notes") + (
    "dimensions_px",
    "output_count",
    "publication_at",
    "design_deadline_at",
)
_BRIEF_KEYS = tuple(_STRING_LIMITS) + (
    "dimensions_px",
    "output_count",
    "publication_at",
    "design_deadline_at",
    "reference_urls",
)


def _id() -> Column[Any]:
    return Column("id", UUID(as_uuid=True), primary_key=True)


def _time(name: str, *, nullable: bool = False) -> Column[Any]:
    return Column(
        name,
        DateTime(timezone=True),
        nullable=nullable,
        server_default=None if nullable else text("clock_timestamp()"),
    )


def _account(name: str, *, nullable: bool = False) -> Column[Any]:
    return Column(
        name, UUID(as_uuid=True), ForeignKey("accounts.id", ondelete="RESTRICT"), nullable=nullable
    )


def _brief_constraints() -> list[CheckConstraint]:
    keys = ",".join(f"'{key}'" for key in _BRIEF_KEYS)
    checks = [
        CheckConstraint("jsonb_typeof(brief) = 'object'", name="brief_object"),
        CheckConstraint(f"brief - ARRAY[{keys}]::text[] = '{{}}'::jsonb", name="brief_keys"),
        CheckConstraint(
            "octet_length(convert_to(brief::text, 'UTF8')) <= 65536", name="brief_size"
        ),
    ]
    for key, limit in _STRING_LIMITS.items():
        checks.append(
            CheckConstraint(
                f"NOT (brief ? '{key}') OR brief->'{key}' = 'null'::jsonb OR "
                f"(jsonb_typeof(brief->'{key}') = 'string' AND "
                f"char_length(brief->>'{key}') BETWEEN 1 AND {limit} AND "
                f"char_length(btrim(brief->>'{key}')) > 0)",
                name=f"brief_{key}",
            )
        )
    for key in ("publication_at", "design_deadline_at"):
        checks.append(
            CheckConstraint(
                f"NOT (brief ? '{key}') OR brief->'{key}' = 'null'::jsonb OR "
                f"(jsonb_typeof(brief->'{key}') = 'string' AND "
                f"brief->>'{key}' ~ '^[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}([.][0-9]{{1,6}})?(Z|[+-][0-9]{{2}}:[0-9]{{2}})$')",
                name=f"brief_{key}",
            )
        )
    checks.append(
        CheckConstraint(
            "NOT (brief ? 'output_count') OR brief->'output_count' = 'null'::jsonb OR "
            "CASE WHEN jsonb_typeof(brief->'output_count') = 'number' AND "
            "brief->>'output_count' ~ '^[0-9]+$' THEN "
            "(brief->>'output_count')::numeric BETWEEN 1 AND 1000 ELSE false END",
            name="brief_output_count",
        )
    )
    dimensions = [
        "jsonb_typeof(brief->'dimensions_px') = 'object'",
        "brief->'dimensions_px' ?& ARRAY['width','height']",
        "(brief->'dimensions_px') - ARRAY['width','height']::text[] = '{}'::jsonb",
    ]
    for key in ("width", "height"):
        dimensions.append(
            f"CASE WHEN jsonb_typeof(brief->'dimensions_px'->'{key}') = 'number' AND "
            f"brief->'dimensions_px'->>'{key}' ~ '^[0-9]+$' THEN "
            f"(brief->'dimensions_px'->>'{key}')::numeric BETWEEN 1 AND 20000 ELSE false END"
        )
    checks.append(
        CheckConstraint(
            "NOT (brief ? 'dimensions_px') OR brief->'dimensions_px' = 'null'::jsonb OR "
            "CASE WHEN jsonb_typeof(brief->'dimensions_px') = 'object' THEN ("
            + " AND ".join(dimensions)
            + ") ELSE false END",
            name="brief_dimensions",
        )
    )
    checks.append(
        CheckConstraint(
            "NOT (brief ? 'reference_urls') OR public.briefflow_valid_references(brief->'reference_urls')",
            name="brief_references",
        )
    )
    required = " AND ".join(
        f"(brief ? '{key}' AND brief->'{key}' <> 'null'::jsonb)" for key in _REQUIRED
    )
    checks.append(CheckConstraint(f"submitted_at IS NULL OR ({required})", name="brief_submitted"))
    return checks


accounts = Table(
    "accounts",
    metadata,
    _id(),
    Column("issuer", Text, nullable=False),
    Column("subject", Text, nullable=False),
    Column("role", Text, nullable=False),
    Column("is_active", Boolean, nullable=False),
    _time("created_at"),
    _time("updated_at"),
    UniqueConstraint("issuer", "subject", name="uq_accounts_identity"),
    CheckConstraint("char_length(issuer) BETWEEN 1 AND 2048", name="issuer_length"),
    CheckConstraint("char_length(subject) BETWEEN 1 AND 255", name="subject_length"),
    CheckConstraint("role IN ('requester','designer','coordinator')", name="role"),
)

requests = Table(
    "requests",
    metadata,
    _id(),
    _account("owner_id"),
    _account("assignee_id", nullable=True),
    Column("state", Text, nullable=False),
    Column("version", BigInteger, nullable=False),
    Column("brief", JSONB, nullable=False),
    _time("created_at"),
    _time("updated_at"),
    _time("submitted_at", nullable=True),
    CheckConstraint(f"state IN ({_STATES})", name="state"),
    CheckConstraint("version > 0", name="version"),
    CheckConstraint(
        "(state IN ('draft','submitted') AND assignee_id IS NULL) OR "
        "(state IN ('assigned','in_progress','in_review','revision_requested','completed') "
        "AND assignee_id IS NOT NULL) OR state = 'cancelled'",
        name="assignment",
    ),
    *_brief_constraints(),
)
for prefix in ((), ("owner_id",), ("assignee_id",), ("state",)):
    Index(
        "ix_requests_" + ("_".join(prefix) + "_" if prefix else "") + "cursor",
        *(requests.c[name] for name in prefix),
        requests.c.created_at.desc(),
        requests.c.id.desc(),
    )

design_versions = Table(
    "design_versions",
    metadata,
    _id(),
    Column(
        "request_id",
        UUID(as_uuid=True),
        ForeignKey("requests.id", ondelete="RESTRICT"),
        nullable=False,
    ),
    Column("number", Integer, nullable=False),
    _account("designer_id"),
    Column("result_urls", JSONB, nullable=False),
    Column("notes", Text, nullable=False),
    _time("created_at"),
    UniqueConstraint("request_id", "number", name="uq_design_versions_number"),
    CheckConstraint("number > 0", name="number"),
    CheckConstraint(
        "CASE WHEN public.briefflow_valid_references(result_urls) "
        "THEN jsonb_array_length(result_urls) >= 1 ELSE false END",
        name="result_urls",
    ),
    CheckConstraint(
        "char_length(notes) BETWEEN 1 AND 2000 AND char_length(btrim(notes)) > 0",
        name="notes",
    ),
)
Index("ix_design_versions_designer_id", design_versions.c.designer_id)

request_audit = Table(
    "request_audit",
    metadata,
    _id(),
    Column(
        "request_id",
        UUID(as_uuid=True),
        ForeignKey("requests.id", ondelete="RESTRICT"),
        nullable=False,
    ),
    _account("actor_id"),
    Column("command", Text, nullable=False),
    Column("from_state", Text),
    Column("to_state", Text, nullable=False),
    Column("aggregate_version", BigInteger, nullable=False),
    Column("request_correlation_id", Text, nullable=False),
    Column("reason", Text),
    Column("notes", Text),
    _account("from_assignee_id", nullable=True),
    _account("to_assignee_id", nullable=True),
    Column(
        "design_version_id",
        UUID(as_uuid=True),
        ForeignKey("design_versions.id", ondelete="RESTRICT"),
    ),
    _time("created_at"),
    UniqueConstraint("request_id", "aggregate_version", name="uq_request_audit_version"),
    CheckConstraint(
        "command NOT IN ('deliver','request_revision','approve') OR design_version_id IS NOT NULL",
        name="design_version",
    ),
    CheckConstraint(f"command IN ('create','edit',{_EVENTS})", name="command"),
    CheckConstraint(
        "(command = 'create' AND from_state IS NULL) OR "
        f"(command <> 'create' AND from_state IS NOT NULL AND from_state IN ({_STATES}))",
        name="from_state",
    ),
    CheckConstraint(f"to_state IN ({_STATES})", name="to_state"),
    CheckConstraint("aggregate_version > 0", name="aggregate_version"),
    CheckConstraint("char_length(request_correlation_id) BETWEEN 1 AND 128", name="correlation"),
    CheckConstraint(
        "reason IS NULL OR (char_length(reason) BETWEEN 1 AND 2000 AND "
        "char_length(btrim(reason)) > 0)",
        name="reason",
    ),
    CheckConstraint(
        "notes IS NULL OR (char_length(notes) BETWEEN 1 AND 2000 AND "
        "char_length(btrim(notes)) > 0)",
        name="notes",
    ),
)
Index(
    "ix_request_audit_cursor",
    request_audit.c.request_id,
    request_audit.c.created_at.desc(),
    request_audit.c.id.desc(),
)
for name in ("actor_id", "from_assignee_id", "to_assignee_id", "design_version_id"):
    Index(f"ix_request_audit_{name}", request_audit.c[name])

idempotency_records = Table(
    "idempotency_records",
    metadata,
    _id(),
    _account("actor_id"),
    Column("command", Text, nullable=False),
    Column("target_scope", Text, nullable=False),
    Column("key", Text, nullable=False),
    Column("fingerprint", LargeBinary, nullable=False),
    Column("http_status", Integer),
    Column("response_body", LargeBinary),
    Column("response_headers", JSONB(none_as_null=True)),
    _time("created_at"),
    UniqueConstraint("actor_id", "command", "target_scope", "key", name="uq_idempotency_scope"),
    CheckConstraint(f"command IN ({_COMMANDS})", name="command"),
    CheckConstraint(
        "(command = 'create' AND target_scope = 'create') OR "
        "(command <> 'create' AND target_scope ~ "
        "'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')",
        name="target_scope",
    ),
    CheckConstraint("key ~ '^[A-Za-z0-9._:-]{1,128}$'", name="key"),
    CheckConstraint("octet_length(fingerprint) = 32", name="fingerprint"),
    CheckConstraint(
        "(http_status IS NULL AND response_body IS NULL AND response_headers IS NULL) OR "
        "(http_status IS NOT NULL AND response_body IS NOT NULL AND response_headers IS NOT NULL)",
        name="completion_shape",
    ),
    CheckConstraint("http_status IS NULL OR http_status IN (200,201)", name="http_status"),
    CheckConstraint(
        "response_body IS NULL OR octet_length(response_body) <= 131072", name="response_size"
    ),
    CheckConstraint(
        "response_headers IS NULL OR (jsonb_typeof(response_headers) = 'object' AND "
        "response_headers - ARRAY['Content-Type','Location','ETag']::text[] = '{}'::jsonb AND "
        "response_headers ?& ARRAY['Content-Type','ETag'] AND "
        "jsonb_typeof(response_headers->'Content-Type') = 'string' AND "
        "jsonb_typeof(response_headers->'ETag') = 'string' AND "
        "(NOT response_headers ? 'Location' OR "
        "jsonb_typeof(response_headers->'Location') = 'string'))",
        name="response_headers",
    ),
)

outbox_events = Table(
    "outbox_events",
    metadata,
    _id(),
    Column(
        "request_id",
        UUID(as_uuid=True),
        ForeignKey("requests.id", ondelete="RESTRICT"),
        nullable=False,
    ),
    Column("aggregate_version", BigInteger, nullable=False),
    Column("event_type", Text, nullable=False),
    Column("payload_bytes", LargeBinary, nullable=False),
    _time("created_at"),
    UniqueConstraint("request_id", "aggregate_version", name="uq_outbox_events_version"),
    CheckConstraint("aggregate_version > 0", name="aggregate_version"),
    CheckConstraint(f"event_type IN ({_EVENTS})", name="event_type"),
    CheckConstraint("octet_length(payload_bytes) BETWEEN 1 AND 4096", name="payload_size"),
)

notification_deliveries = Table(
    "notification_deliveries",
    metadata,
    _id(),
    Column(
        "event_id",
        UUID(as_uuid=True),
        ForeignKey("outbox_events.id", ondelete="RESTRICT"),
        nullable=False,
    ),
    Column("destination_id", Text, nullable=False),
    Column("generation", Integer, nullable=False),
    Column("status", Text, nullable=False),
    Column("attempt_count", Integer, nullable=False),
    _time("available_at"),
    _time("lease_until", nullable=True),
    Column("claim_token", UUID(as_uuid=True)),
    Column("last_error_code", Text),
    Column("last_http_status", Integer),
    Column("version", BigInteger, nullable=False),
    _time("created_at"),
    _time("updated_at"),
    UniqueConstraint("event_id", "destination_id", "generation", name="uq_delivery_generation"),
    CheckConstraint("destination_id IN ('local-receiver')", name="destination"),
    CheckConstraint("generation >= 0", name="generation"),
    CheckConstraint(
        "status IN ('pending','in_flight','retry','succeeded','dead_letter')", name="status"
    ),
    CheckConstraint("attempt_count BETWEEN 0 AND 6", name="attempt_count"),
    CheckConstraint("version > 0", name="version"),
    CheckConstraint(
        "(status = 'in_flight' AND lease_until IS NOT NULL AND claim_token IS NOT NULL) OR "
        "(status <> 'in_flight' AND lease_until IS NULL AND claim_token IS NULL)",
        name="lease",
    ),
    CheckConstraint(
        "last_error_code IS NULL OR last_error_code IN "
        "('timeout','network_error','http_retryable','http_permanent','lease_expired')",
        name="error_code",
    ),
    CheckConstraint(
        "last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599", name="http_status"
    ),
)
Index(
    "ix_notification_deliveries_cursor",
    notification_deliveries.c.created_at.desc(),
    notification_deliveries.c.id.desc(),
)
Index(
    "ix_notification_deliveries_status_cursor",
    notification_deliveries.c.status,
    notification_deliveries.c.created_at.desc(),
    notification_deliveries.c.id.desc(),
)
Index(
    "ix_notification_deliveries_due",
    notification_deliveries.c.available_at,
    notification_deliveries.c.id,
    postgresql_where=text("status IN ('pending','retry')"),
)
Index(
    "ix_notification_deliveries_lease",
    notification_deliveries.c.lease_until,
    notification_deliveries.c.id,
    postgresql_where=text("status = 'in_flight'"),
)


delivery_attempt_events = Table(
    "delivery_attempt_events",
    metadata,
    _id(),
    Column(
        "delivery_id",
        UUID(as_uuid=True),
        ForeignKey("notification_deliveries.id", ondelete="RESTRICT"),
        nullable=False,
    ),
    Column("attempt_number", Integer, nullable=False),
    Column("kind", Text, nullable=False),
    Column("claim_token", UUID(as_uuid=True), nullable=False),
    Column("outcome_code", Text),
    Column("http_status", Integer),
    _time("created_at"),
    UniqueConstraint("delivery_id", "attempt_number", "kind", name="uq_delivery_attempt_kind"),
    CheckConstraint("attempt_number BETWEEN 1 AND 6", name="attempt_number"),
    CheckConstraint("kind IN ('claim','outcome')", name="kind"),
    CheckConstraint(
        "(kind = 'claim' AND outcome_code IS NULL AND http_status IS NULL) OR "
        "(kind = 'outcome' AND outcome_code IS NOT NULL AND outcome_code IN "
        "('succeeded','timeout','network_error','http_retryable','http_permanent','lease_expired'))",
        name="outcome",
    ),
    CheckConstraint("http_status IS NULL OR http_status BETWEEN 100 AND 599", name="http_status"),
)
Index(
    "ix_delivery_attempt_events_cursor",
    delivery_attempt_events.c.delivery_id,
    delivery_attempt_events.c.created_at.desc(),
    delivery_attempt_events.c.id.desc(),
)

delivery_replays = Table(
    "delivery_replays",
    metadata,
    _id(),
    Column(
        "source_delivery_id",
        UUID(as_uuid=True),
        ForeignKey("notification_deliveries.id", ondelete="RESTRICT"),
        nullable=False,
    ),
    Column(
        "new_delivery_id",
        UUID(as_uuid=True),
        ForeignKey("notification_deliveries.id", ondelete="RESTRICT"),
        nullable=False,
    ),
    _account("actor_id"),
    Column("reason", Text, nullable=False),
    _time("created_at"),
    UniqueConstraint("source_delivery_id", name="uq_delivery_replays_source"),
    UniqueConstraint("new_delivery_id", name="uq_delivery_replays_new"),
    CheckConstraint("source_delivery_id <> new_delivery_id", name="distinct_delivery"),
    CheckConstraint(
        "char_length(reason) BETWEEN 1 AND 2000 AND char_length(btrim(reason)) > 0",
        name="reason",
    ),
)
Index("ix_delivery_replays_actor_id", delivery_replays.c.actor_id)

receiver_receipts = Table(
    "receiver_receipts",
    metadata,
    Column("event_id", UUID(as_uuid=True), primary_key=True),
    Column("payload_hash", LargeBinary, nullable=False),
    _time("received_at"),
    CheckConstraint("octet_length(payload_hash) = 32", name="payload_hash"),
    schema="receiver",
)

receiver_counters = Table(
    "receiver_counters",
    metadata,
    Column("consumer_id", Text, primary_key=True),
    Column("effects_count", BigInteger, nullable=False),
    CheckConstraint("consumer_id = 'briefflow'", name="consumer"),
    CheckConstraint("effects_count >= 0", name="effects_count"),
    schema="receiver",
)
