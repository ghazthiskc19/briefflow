"""The sole transaction owner for request lifecycle commands and detail reads."""

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, sessionmaker

from briefflow.config import Settings
from briefflow.errors import Problem
from briefflow.identity import VerifiedIdentity
from briefflow.schema import (
    accounts,
    design_versions,
    idempotency_records,
    notification_deliveries,
    outbox_events,
    request_audit,
    requests,
)

from .access import load_request, resolve_actor
from .brief import (
    MAX_BIGINT,
    canonical_bytes,
    format_datetime,
    normalize_body,
    validate_submit,
)
from .serialization import request_payload

_TRANSITIONS = {
    "edit": {"draft": "draft"},
    "submit": {"draft": "submitted"},
    "assign": {"submitted": "assigned"},
    "reassign": {"assigned": "assigned"},
    "start": {"assigned": "in_progress", "revision_requested": "in_progress"},
    "deliver": {"in_progress": "in_review"},
    "request_revision": {"in_review": "revision_requested"},
    "approve": {"in_review": "completed"},
}
_COMMAND_ROLES = {
    "create": {"requester"},
    "edit": {"requester"},
    "submit": {"requester"},
    "assign": {"coordinator"},
    "reassign": {"coordinator"},
    "start": {"designer"},
    "deliver": {"designer"},
    "request_revision": {"requester"},
    "approve": {"requester"},
    "cancel": {"requester", "coordinator"},
}


@dataclass(frozen=True)
class MutationResult:
    status: int
    body: bytes
    headers: dict[str, str]


class Lifecycle:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        settings: Settings,
        *,
        before_commit: Callable[[Session], None] | None = None,
    ) -> None:
        self._sessions = session_factory
        self._destination_id = settings.webhook_destination_id
        self._before_commit = before_commit

    def execute(
        self,
        identity: VerifiedIdentity,
        command: str,
        body: dict[str, Any],
        key: str,
        expected_version: int | None,
        request_id: str,
        target: UUID | None = None,
    ) -> MutationResult:
        # The same contract applies to non-HTTP callers; no HTTP or issuer calls
        # occur below, including while an account or request lock is held.
        normalized = normalize_body(command, body)
        if command == "create":
            if target is not None:
                raise ValueError("create has no target")
            if expected_version is not None:
                raise Problem(400, "unexpected_precondition")
        elif target is None:
            raise ValueError("existing command requires target")
        elif expected_version is None:
            raise Problem(428, "precondition_required")
        scope = "create" if target is None else str(target)
        fingerprint = hashlib.sha256(
            canonical_bytes(
                {
                    "command": command,
                    "target_scope": scope,
                    "expected_version": expected_version,
                    "body": normalized,
                }
            )
        ).digest()
        assignment_target = (
            UUID(normalized["designer_id"]) if command in {"assign", "reassign"} else None
        )
        with self._sessions() as session, session.begin():
            actor = resolve_actor(
                session,
                identity,
                related_account_ids=(assignment_target,) if assignment_target is not None else (),
            )
            current = load_request(session, actor, target) if target is not None else None
            # Visibility uses current ownership/assignment, including on retries.
            # State and target-designer availability are execution rules, not
            # permission requirements for disclosing an authorized cached result.
            if actor["role"] not in _COMMAND_ROLES[command]:
                raise Problem(403, "forbidden")
            reservation_id = uuid4()
            inserted = session.execute(
                pg_insert(idempotency_records)
                .values(
                    id=reservation_id,
                    actor_id=actor["id"],
                    command=command,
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
                # READ COMMITTED's next statement sees the winner after the
                # unique conflict has waited for its transaction to finish.
                cached = (
                    session.execute(
                        select(idempotency_records)
                        .where(
                            idempotency_records.c.actor_id == actor["id"],
                            idempotency_records.c.command == command,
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
            next_state = "draft"
            if current is not None:
                if current["version"] != expected_version:
                    raise Problem(412, "version_conflict")
                if command == "cancel":
                    cancellable = (
                        {"draft", "submitted"}
                        if actor["role"] == "requester"
                        else {
                            "draft",
                            "submitted",
                            "assigned",
                            "in_progress",
                            "in_review",
                            "revision_requested",
                        }
                    )
                    if current["state"] not in cancellable:
                        raise Problem(409, "invalid_transition")
                    next_state = "cancelled"
                else:
                    destination = _TRANSITIONS[command].get(current["state"])
                    if destination is None:
                        raise Problem(409, "invalid_transition")
                    next_state = destination
                if current["version"] == MAX_BIGINT:
                    raise Problem(409, "invalid_transition")
            if assignment_target is not None:
                designer = session.execute(
                    select(accounts.c.id).where(
                        accounts.c.id == assignment_target,
                        accounts.c.role == "designer",
                        accounts.c.is_active.is_(True),
                    )
                ).scalar_one_or_none()
                if designer is None or (
                    current is not None and current["assignee_id"] == assignment_target
                ):
                    raise Problem(409, "invalid_assignment")
            occurred_at: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            design_version_id: UUID | None = None
            if command == "create":
                row = (
                    session.execute(
                        insert(requests)
                        .values(
                            id=uuid4(),
                            owner_id=actor["id"],
                            assignee_id=None,
                            state="draft",
                            version=1,
                            brief=normalized["brief"],
                            created_at=occurred_at,
                            updated_at=occurred_at,
                            submitted_at=None,
                        )
                        .returning(requests)
                    )
                    .mappings()
                    .one()
                )
            else:
                assert current is not None
                changes: dict[str, Any] = {
                    "state": next_state,
                    "version": current["version"] + 1,
                    "updated_at": occurred_at,
                }
                if command == "edit":
                    changes["brief"] = normalized["brief"]
                elif command == "submit":
                    validate_submit(current["brief"], occurred_at)
                    changes["submitted_at"] = occurred_at
                elif assignment_target is not None:
                    changes["assignee_id"] = assignment_target
                elif command in {"deliver", "request_revision", "approve"}:
                    latest_query = (
                        select(design_versions.c.id, design_versions.c.number)
                        .where(design_versions.c.request_id == current["id"])
                        .order_by(design_versions.c.number.desc())
                        .limit(1)
                    )
                    if command == "deliver":
                        latest = session.execute(latest_query).mappings().one_or_none()
                        if latest is not None and latest["number"] == 2147483647:
                            raise Problem(409, "invalid_transition")
                        design_version_id = uuid4()
                        session.execute(
                            insert(design_versions).values(
                                id=design_version_id,
                                request_id=current["id"],
                                number=1 if latest is None else latest["number"] + 1,
                                designer_id=actor["id"],
                                result_urls=normalized["result_urls"],
                                notes=normalized["notes"],
                                created_at=occurred_at,
                            )
                        )
                    else:
                        # The locked in_review aggregate always has a delivered
                        # version; revision/approval refers to exactly that version.
                        design_version_id = session.execute(latest_query).mappings().one()["id"]
                row = (
                    session.execute(
                        update(requests)
                        .where(requests.c.id == current["id"])
                        .values(**changes)
                        .returning(requests)
                    )
                    .mappings()
                    .one()
                )
            session.execute(
                insert(request_audit).values(
                    id=uuid4(),
                    request_id=row["id"],
                    actor_id=actor["id"],
                    command=command,
                    from_state=current["state"] if current is not None else None,
                    to_state=row["state"],
                    aggregate_version=row["version"],
                    request_correlation_id=request_id,
                    reason=normalized.get("reason"),
                    notes=normalized.get("notes"),
                    from_assignee_id=current["assignee_id"] if current is not None else None,
                    to_assignee_id=row["assignee_id"],
                    design_version_id=design_version_id,
                    created_at=occurred_at,
                )
            )
            if command not in {"create", "edit"}:
                self._emit(session, command, row, occurred_at, request_id)
            headers = {"Content-Type": "application/json", "ETag": f'"{row["version"]}"'}
            status = 201 if command == "create" else 200
            if command == "create":
                headers["Location"] = f"/v1/requests/{row['id']}"
            result = MutationResult(status, canonical_bytes(request_payload(session, row)), headers)
            session.execute(
                update(idempotency_records)
                .where(idempotency_records.c.id == reservation_id)
                .values(
                    http_status=result.status,
                    response_body=result.body,
                    response_headers=result.headers,
                )
            )
            # This is after every business write AND response completion. Raising
            # here rolls back the entire unit, including its reserved key.
            if self._before_commit is not None:
                self._before_commit(session)
            return result

    def _emit(
        self,
        session: Session,
        command: str,
        row: Mapping[Any, Any],
        occurred_at: datetime,
        request_id: str,
    ) -> None:
        event_id = uuid4()
        payload = canonical_bytes(
            {
                "event_id": str(event_id),
                "request_id": str(row["id"]),
                "event_type": command,
                "aggregate_version": row["version"],
                "state": row["state"],
                "occurred_at": format_datetime(occurred_at),
                "request_correlation_id": request_id,
            }
        )
        session.execute(
            insert(outbox_events).values(
                id=event_id,
                request_id=row["id"],
                aggregate_version=row["version"],
                event_type=command,
                payload_bytes=payload,
                created_at=occurred_at,
            )
        )
        session.execute(
            insert(notification_deliveries).values(
                id=uuid4(),
                event_id=event_id,
                destination_id=self._destination_id,
                generation=0,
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
        )

    def read(self, identity: VerifiedIdentity, target: UUID) -> dict[str, Any]:
        with self._sessions() as session, session.begin():
            actor = resolve_actor(session, identity)
            # Retain a shared request lock through authorization and snapshot.
            return request_payload(session, load_request(session, actor, target, read=True))
