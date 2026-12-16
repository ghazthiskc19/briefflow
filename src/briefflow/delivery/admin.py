"""Coordinator delivery metadata and atomic, event-serialized dead-letter replay."""

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from datetime import datetime
from itertools import islice
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import func, insert, select, tuple_, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, sessionmaker

from briefflow.config import Settings
from briefflow.errors import Problem
from briefflow.identity import VerifiedIdentity
from briefflow.requests.access import resolve_actor
from briefflow.requests.brief import MAX_BIGINT, canonical_bytes, format_datetime, normalize_body
from briefflow.requests.lifecycle import MutationResult
from briefflow.schema import (
    delivery_attempt_events,
    delivery_replays,
    idempotency_records,
    notification_deliveries,
    outbox_events,
)

_STATUSES = frozenset({"pending", "in_flight", "retry", "succeeded", "dead_letter"})
_CURSOR_TEXT = re.compile(r"[A-Za-z0-9_-]{1,1024}\Z", re.ASCII)
_CURSOR_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:[0-5]\d\.\d{6}Z\Z", re.ASCII)
_DELIVERY_COLUMNS = (
    notification_deliveries.c.id,
    notification_deliveries.c.event_id,
    outbox_events.c.request_id,
    notification_deliveries.c.destination_id,
    notification_deliveries.c.generation,
    notification_deliveries.c.status,
    notification_deliveries.c.attempt_count,
    notification_deliveries.c.available_at,
    notification_deliveries.c.lease_until,
    notification_deliveries.c.last_error_code,
    notification_deliveries.c.last_http_status,
    notification_deliveries.c.version,
    notification_deliveries.c.created_at,
    notification_deliveries.c.updated_at,
)
_ATTEMPT_COLUMNS = (
    delivery_attempt_events.c.id,
    delivery_attempt_events.c.attempt_number,
    delivery_attempt_events.c.kind,
    delivery_attempt_events.c.outcome_code,
    delivery_attempt_events.c.http_status,
    delivery_attempt_events.c.created_at,
)


def _invalid_field(field: str) -> Problem:
    return Problem(422, "validation_error", [{"field": field, "code": "value_error"}])


def _validate_page(after: str | None, limit: int, *, attempts: bool = False) -> None:
    if type(limit) is not int or not 1 <= limit <= 100:
        raise _invalid_field("attempt_limit" if attempts else "limit")
    if after is not None and not isinstance(after, str):
        raise _invalid_field("attempt_after" if attempts else "after")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate cursor field")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("invalid cursor constant")


def _decode_cursor(
    value: str | None, *, kind: str, binding: str | None
) -> tuple[datetime, UUID] | None:
    if value is None:
        return None
    try:
        if not _CURSOR_TEXT.fullmatch(value):
            raise ValueError("invalid cursor encoding")
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
            raise ValueError("noncanonical cursor encoding")
        payload = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        binding_key = "status" if kind == "deliveries" else "delivery_id"
        if not isinstance(payload, dict) or set(payload) != {
            "v",
            "kind",
            "created_at",
            "id",
            binding_key,
        }:
            raise ValueError("invalid cursor fields")
        if type(payload["v"]) is not int or payload["v"] != 1 or payload["kind"] != kind:
            raise ValueError("invalid cursor version or kind")
        if payload[binding_key] != binding:
            raise ValueError("cursor binding mismatch")
        timestamp, identifier = payload["created_at"], payload["id"]
        if not isinstance(timestamp, str) or not _CURSOR_TIME.fullmatch(timestamp):
            raise ValueError("invalid cursor time")
        if not isinstance(identifier, str):
            raise ValueError("invalid cursor id")
        created_at, row_id = datetime.fromisoformat(timestamp), UUID(identifier)
        if format_datetime(created_at) != timestamp or str(row_id) != identifier:
            raise ValueError("noncanonical cursor tuple")
        return created_at, row_id
    except (ValueError, TypeError, binascii.Error, UnicodeError, RecursionError):
        raise Problem(400, "invalid_cursor") from None


def _cursor(row: Mapping[Any, Any], *, kind: str, binding: str | None) -> str:
    payload = {
        "v": 1,
        "kind": kind,
        "created_at": format_datetime(row["created_at"]),
        "id": str(row["id"]),
        "status" if kind == "deliveries" else "delivery_id": binding,
    }
    return base64.urlsafe_b64encode(canonical_bytes(payload)).rstrip(b"=").decode("ascii")


def _metadata(row: Mapping[Any, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "event_id": str(row["event_id"]),
        "request_id": str(row["request_id"]),
        "destination_id": row["destination_id"],
        "generation": row["generation"],
        "status": row["status"],
        "attempt_count": row["attempt_count"],
        "available_at": format_datetime(row["available_at"]),
        "lease_until": (
            format_datetime(row["lease_until"]) if row["lease_until"] is not None else None
        ),
        "last_error_code": row["last_error_code"],
        "last_http_status": row["last_http_status"],
        "version": row["version"],
        "created_at": format_datetime(row["created_at"]),
        "updated_at": format_datetime(row["updated_at"]),
    }


def _coordinator(session: Session, identity: VerifiedIdentity) -> Mapping[Any, Any]:
    actor = resolve_actor(session, identity)
    if actor["role"] != "coordinator":
        raise Problem(403, "forbidden")
    return actor


def _event_lock_key(event_id: UUID) -> int:
    digest = hashlib.sha256(b"briefflow/event/" + event_id.bytes).digest()
    unsigned = int.from_bytes(digest[:8], "big") | 1
    return unsigned if unsigned < 1 << 63 else unsigned - (1 << 64)


class DeliveryAdmin:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        settings: Settings,
        *,
        before_commit: Callable[[Session], None] | None = None,
    ) -> None:
        self._sessions = session_factory
        self._before_commit = before_commit

    def list_deliveries(
        self,
        identity: VerifiedIdentity,
        status: str | None = None,
        after: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        _validate_page(after, limit)
        if status is not None and (not isinstance(status, str) or status not in _STATUSES):
            raise _invalid_field("status")
        position = _decode_cursor(after, kind="deliveries", binding=status)
        with self._sessions() as session, session.begin():
            _coordinator(session, identity)
            statement = select(*_DELIVERY_COLUMNS).select_from(
                notification_deliveries.join(outbox_events)
            )
            if status is not None:
                statement = statement.where(notification_deliveries.c.status == status)
            if position is not None:
                statement = statement.where(
                    tuple_(notification_deliveries.c.created_at, notification_deliveries.c.id)
                    < position
                )
            rows = (
                session.execute(
                    statement.order_by(
                        notification_deliveries.c.created_at.desc(),
                        notification_deliveries.c.id.desc(),
                    ).limit(limit + 1)
                )
                .mappings()
                .all()
            )
            return {
                "items": [_metadata(row) for row in islice(rows, limit)],
                "next_cursor": (
                    _cursor(rows[limit - 1], kind="deliveries", binding=status)
                    if len(rows) > limit
                    else None
                ),
            }

    def detail(
        self,
        identity: VerifiedIdentity,
        target: UUID,
        attempt_after: str | None = None,
        attempt_limit: int = 20,
    ) -> dict[str, Any]:
        _validate_page(attempt_after, attempt_limit, attempts=True)
        if not isinstance(target, UUID):
            raise _invalid_field("delivery_id")
        position = _decode_cursor(attempt_after, kind="attempts", binding=str(target))
        with self._sessions() as session, session.begin():
            _coordinator(session, identity)
            row = (
                session.execute(
                    select(*_DELIVERY_COLUMNS)
                    .select_from(notification_deliveries.join(outbox_events))
                    .where(notification_deliveries.c.id == target)
                    .with_for_update(read=True, of=notification_deliveries)
                )
                .mappings()
                .one_or_none()
            )
            if row is None:
                raise Problem(404, "not_found")
            statement = select(*_ATTEMPT_COLUMNS).where(
                delivery_attempt_events.c.delivery_id == target
            )
            if position is not None:
                statement = statement.where(
                    tuple_(delivery_attempt_events.c.created_at, delivery_attempt_events.c.id)
                    < position
                )
            rows = (
                session.execute(
                    statement.order_by(
                        delivery_attempt_events.c.created_at.desc(),
                        delivery_attempt_events.c.id.desc(),
                    ).limit(attempt_limit + 1)
                )
                .mappings()
                .all()
            )
            result = _metadata(row)
            result["attempt_events"] = {
                "items": [
                    {
                        "id": str(attempt["id"]),
                        "attempt_number": attempt["attempt_number"],
                        "kind": attempt["kind"],
                        "outcome_code": attempt["outcome_code"],
                        "http_status": attempt["http_status"],
                        "created_at": format_datetime(attempt["created_at"]),
                    }
                    for attempt in islice(rows, attempt_limit)
                ],
                "next_cursor": (
                    _cursor(rows[attempt_limit - 1], kind="attempts", binding=str(target))
                    if len(rows) > attempt_limit
                    else None
                ),
            }
            return result

    def replay(
        self,
        identity: VerifiedIdentity,
        target: UUID,
        body: dict[str, Any],
        key: str,
        expected_version: int | None,
        request_id: str,
    ) -> MutationResult:
        # Cancel and replay deliberately share the exact strict reason-only body contract.
        normalized = normalize_body("cancel", body)
        if not isinstance(target, UUID):
            raise _invalid_field("delivery_id")
        if expected_version is None:
            raise Problem(428, "precondition_required")
        scope = str(target)
        fingerprint = hashlib.sha256(
            canonical_bytes(
                {
                    "command": "replay",
                    "target_scope": scope,
                    "expected_version": expected_version,
                    "body": normalized,
                }
            )
        ).digest()
        with self._sessions() as session, session.begin():
            actor = _coordinator(session, identity)
            # Only an authorized coordinator can distinguish an absent source. The
            # immutable event ID can be resolved without taking a delivery lock first.
            event_id = session.execute(
                select(notification_deliveries.c.event_id).where(
                    notification_deliveries.c.id == target
                )
            ).scalar_one_or_none()
            if event_id is None:
                raise Problem(404, "not_found")
            session.execute(select(func.pg_advisory_xact_lock(_event_lock_key(event_id))))
            source = (
                session.execute(
                    select(*_DELIVERY_COLUMNS)
                    .select_from(notification_deliveries.join(outbox_events))
                    .where(notification_deliveries.c.id == target)
                    .with_for_update(of=notification_deliveries)
                )
                .mappings()
                .one()
            )
            reservation_id = uuid4()
            inserted = session.execute(
                pg_insert(idempotency_records)
                .values(
                    id=reservation_id,
                    actor_id=actor["id"],
                    command="replay",
                    target_scope=scope,
                    key=key,
                    fingerprint=fingerprint,
                )
                .on_conflict_do_nothing(
                    index_elements=[
                        idempotency_records.c.actor_id,
                        idempotency_records.c.command,
                        idempotency_records.c.target_scope,
                        idempotency_records.c.key,
                    ]
                )
                .returning(idempotency_records.c.id)
            ).scalar_one_or_none()
            if inserted is None:
                cached = (
                    session.execute(
                        select(idempotency_records)
                        .where(
                            idempotency_records.c.actor_id == actor["id"],
                            idempotency_records.c.command == "replay",
                            idempotency_records.c.target_scope == scope,
                            idempotency_records.c.key == key,
                        )
                        .with_for_update()
                    )
                    .mappings()
                    .one()
                )
                if bytes(cached["fingerprint"]) != fingerprint:
                    raise Problem(409, "idempotency_conflict")
                if cached["http_status"] is None:
                    raise RuntimeError("incomplete committed idempotency record")
                return MutationResult(
                    cached["http_status"],
                    bytes(cached["response_body"]),
                    dict(cached["response_headers"]),
                )
            if source["version"] != expected_version:
                raise Problem(412, "version_conflict")
            if source["status"] != "dead_letter":
                raise Problem(409, "invalid_transition")
            latest = session.execute(
                select(func.max(notification_deliveries.c.generation)).where(
                    notification_deliveries.c.event_id == event_id,
                    notification_deliveries.c.destination_id == source["destination_id"],
                )
            ).scalar_one()
            if source["generation"] != latest:
                raise Problem(409, "not_latest_generation")
            if source["version"] == MAX_BIGINT or source["generation"] == 2147483647:
                raise Problem(409, "invalid_transition")
            occurred_at: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            new_id = uuid4()
            session.execute(
                update(notification_deliveries)
                .where(notification_deliveries.c.id == target)
                .values(version=source["version"] + 1)
            )
            created = (
                session.execute(
                    insert(notification_deliveries)
                    .values(
                        id=new_id,
                        event_id=event_id,
                        destination_id=source["destination_id"],
                        generation=source["generation"] + 1,
                        status="pending",
                        attempt_count=0,
                        available_at=occurred_at,
                        lease_until=None,
                        claim_token=None,
                        last_error_code=None,
                        last_http_status=None,
                        version=1,
                        created_at=occurred_at,
                        updated_at=occurred_at,
                    )
                    .returning(notification_deliveries)
                )
                .mappings()
                .one()
            )
            session.execute(
                insert(delivery_replays).values(
                    id=uuid4(),
                    source_delivery_id=target,
                    new_delivery_id=new_id,
                    actor_id=actor["id"],
                    reason=normalized["reason"],
                    created_at=occurred_at,
                )
            )
            payload = _metadata({**created, "request_id": source["request_id"]})
            payload["attempt_events"] = {"items": [], "next_cursor": None}
            result = MutationResult(
                201,
                canonical_bytes(payload),
                {
                    "Content-Type": "application/json",
                    "Location": f"/v1/notification-deliveries/{new_id}",
                    "ETag": '"1"',
                },
            )
            session.execute(
                update(idempotency_records)
                .where(idempotency_records.c.id == reservation_id)
                .values(
                    http_status=result.status,
                    response_body=result.body,
                    response_headers=result.headers,
                )
            )
            if self._before_commit is not None:
                self._before_commit(session)
            return result
