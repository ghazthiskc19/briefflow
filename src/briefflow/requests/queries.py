"""Permission-filtered, keyset-paginated request lists and immutable history."""

import base64
import binascii
import json
import re
from collections.abc import Mapping
from datetime import datetime
from itertools import islice
from typing import Any
from uuid import UUID

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session, sessionmaker

from briefflow.errors import Problem
from briefflow.identity import VerifiedIdentity
from briefflow.schema import design_versions, request_audit, requests

from .access import load_request, resolve_actor, visibility_filter
from .brief import canonical_bytes, format_datetime
from .serialization import design_payload

_STATES = frozenset(
    {
        "draft",
        "submitted",
        "assigned",
        "in_progress",
        "in_review",
        "revision_requested",
        "completed",
        "cancelled",
    }
)
_CURSOR_TEXT = re.compile(r"[A-Za-z0-9_-]{1,1024}\Z", re.ASCII)
_CURSOR_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:[0-5]\d\.\d{6}Z\Z", re.ASCII)


def _invalid_field(field: str) -> Problem:
    return Problem(422, "validation_error", [{"field": field, "code": "value_error"}])


def _validate_page(after: str | None, limit: int) -> None:
    if type(limit) is not int or not 1 <= limit <= 100:
        raise _invalid_field("limit")
    if after is not None and not isinstance(after, str):
        raise _invalid_field("after")


def _encode_cursor(payload: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(canonical_bytes(payload)).rstrip(b"=").decode("ascii")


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
    value: str | None,
    *,
    kind: str,
    binding: str | None,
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
        binding_key = "state" if kind == "requests" else "request_id"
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
    return _encode_cursor(
        {
            "v": 1,
            "kind": kind,
            "created_at": format_datetime(row["created_at"]),
            "id": str(row["id"]),
            "state" if kind == "requests" else "request_id": binding,
        }
    )


def _summary(row: Mapping[Any, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "owner_id": str(row["owner_id"]),
        "assignee_id": str(row["assignee_id"]) if row["assignee_id"] is not None else None,
        "title": row["title"],
        "state": row["state"],
        "version": row["version"],
        "created_at": format_datetime(row["created_at"]),
        "updated_at": format_datetime(row["updated_at"]),
        "submitted_at": (
            format_datetime(row["submitted_at"]) if row["submitted_at"] is not None else None
        ),
    }


def _audit_payload(row: Mapping[Any, Any]) -> dict[str, Any]:
    return {
        "id": str(row["audit_id"]),
        "request_id": str(row["request_id"]),
        "actor_id": str(row["actor_id"]),
        "command": row["command"],
        "from_state": row["from_state"],
        "to_state": row["to_state"],
        "aggregate_version": row["aggregate_version"],
        "request_correlation_id": row["request_correlation_id"],
        "reason": row["reason"],
        "notes": row["audit_notes"],
        "from_assignee_id": (
            str(row["from_assignee_id"]) if row["from_assignee_id"] is not None else None
        ),
        "to_assignee_id": str(row["to_assignee_id"]) if row["to_assignee_id"] is not None else None,
        "design_version": design_payload(row),
        "created_at": format_datetime(row["audit_created_at"]),
    }


class RequestQueries:
    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._sessions = session_factory

    def list_requests(
        self,
        identity: VerifiedIdentity,
        *,
        state: str | None = None,
        after: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        _validate_page(after, limit)
        if state is not None and (not isinstance(state, str) or state not in _STATES):
            raise _invalid_field("state")
        position = _decode_cursor(after, kind="requests", binding=state)
        with self._sessions() as session, session.begin():
            actor = resolve_actor(session, identity)
            # Visibility and the selected summaries share one statement snapshot;
            # no brief, design payload or history is loaded for a list.
            statement = select(
                requests.c.id,
                requests.c.owner_id,
                requests.c.assignee_id,
                requests.c.brief["title"].astext.label("title"),
                requests.c.state,
                requests.c.version,
                requests.c.created_at,
                requests.c.updated_at,
                requests.c.submitted_at,
            ).where(visibility_filter(actor))
            if state is not None:
                statement = statement.where(requests.c.state == state)
            if position is not None:
                statement = statement.where(tuple_(requests.c.created_at, requests.c.id) < position)
            rows = (
                session.execute(
                    statement.order_by(
                        requests.c.created_at.desc(),
                        requests.c.id.desc(),
                    ).limit(limit + 1)
                )
                .mappings()
                .all()
            )
            items = [_summary(row) for row in islice(rows, limit)]
            return {
                "items": items,
                "next_cursor": (
                    _cursor(rows[limit - 1], kind="requests", binding=state)
                    if len(rows) > limit
                    else None
                ),
            }

    def history(
        self,
        identity: VerifiedIdentity,
        target: UUID,
        *,
        after: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        _validate_page(after, limit)
        if not isinstance(target, UUID):
            raise _invalid_field("request_id")
        position = _decode_cursor(after, kind="history", binding=str(target))
        with self._sessions() as session, session.begin():
            actor = resolve_actor(session, identity)
            load_request(session, actor, target, read=True)
            # Keep design fields under their ordinary keys so the shared serializer
            # consumes the joined row directly, including a NULL left-join result.
            statement = (
                select(
                    request_audit.c.id.label("audit_id"),
                    request_audit.c.request_id,
                    request_audit.c.actor_id,
                    request_audit.c.command,
                    request_audit.c.from_state,
                    request_audit.c.to_state,
                    request_audit.c.aggregate_version,
                    request_audit.c.request_correlation_id,
                    request_audit.c.reason,
                    request_audit.c.notes.label("audit_notes"),
                    request_audit.c.from_assignee_id,
                    request_audit.c.to_assignee_id,
                    request_audit.c.created_at.label("audit_created_at"),
                    design_versions.c.id,
                    design_versions.c.number,
                    design_versions.c.designer_id,
                    design_versions.c.result_urls,
                    design_versions.c.notes,
                    design_versions.c.created_at,
                )
                .select_from(
                    request_audit.outerjoin(
                        design_versions,
                        request_audit.c.design_version_id == design_versions.c.id,
                    )
                )
                .where(request_audit.c.request_id == target)
            )
            if position is not None:
                statement = statement.where(
                    tuple_(request_audit.c.created_at, request_audit.c.id) < position
                )
            rows = (
                session.execute(
                    statement.order_by(
                        request_audit.c.created_at.desc(),
                        request_audit.c.id.desc(),
                    ).limit(limit + 1)
                )
                .mappings()
                .all()
            )
            items = [_audit_payload(row) for row in islice(rows, limit)]
            return {
                "items": items,
                "next_cursor": (
                    _encode_cursor(
                        {
                            "v": 1,
                            "kind": "history",
                            "request_id": str(target),
                            "created_at": format_datetime(rows[limit - 1]["audit_created_at"]),
                            "id": str(rows[limit - 1]["audit_id"]),
                        }
                    )
                    if len(rows) > limit
                    else None
                ),
            }
