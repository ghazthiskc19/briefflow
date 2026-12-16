"""Transaction-local authorization shared by lifecycle and request queries."""

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any
from uuid import UUID

from sqlalchemy import false, func, select, true
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from briefflow.errors import Problem
from briefflow.identity import VerifiedIdentity
from briefflow.schema import accounts, requests


def account_lock_key(account_id: UUID) -> int:
    digest = hashlib.sha256(b"briefflow/account/" + account_id.bytes).digest()
    unsigned = int.from_bytes(digest[:8], "big") & ~1
    return unsigned if unsigned < 1 << 63 else unsigned - (1 << 64)


def resolve_actor(
    session: Session,
    identity: VerifiedIdentity,
    *,
    related_account_ids: Sequence[UUID] = (),
) -> Mapping[Any, Any]:
    actor_id: UUID | None = session.execute(
        select(accounts.c.id).where(
            accounts.c.issuer == identity.issuer, accounts.c.subject == identity.subject
        )
    ).scalar_one_or_none()
    if actor_id is None:
        raise Problem(403, "account_unavailable")
    # Related assignment targets are locked before the request, even if absent.
    # Existence/role checks occur only after request visibility and command permission.
    keys = {account_lock_key(value) for value in (actor_id, *related_account_ids)}
    for key in sorted(keys):
        session.execute(select(func.pg_advisory_xact_lock_shared(key)))
    actor = (
        session.execute(
            select(accounts).where(
                accounts.c.id == actor_id,
                accounts.c.issuer == identity.issuer,
                accounts.c.subject == identity.subject,
            )
        )
        .mappings()
        .one_or_none()
    )
    if actor is None or not actor["is_active"]:
        raise Problem(403, "account_unavailable")
    return actor


def visibility_filter(actor: Mapping[Any, Any]) -> ColumnElement[bool]:
    if actor["role"] == "coordinator":
        return true()
    if actor["role"] == "requester":
        owner_filter: ColumnElement[bool] = requests.c["owner_id"] == actor["id"]
        return owner_filter
    if actor["role"] == "designer":
        assignment_filter: ColumnElement[bool] = requests.c["assignee_id"] == actor["id"]
        return assignment_filter
    return false()


def load_request(
    session: Session,
    actor: Mapping[Any, Any],
    target: UUID,
    *,
    read: bool = False,
) -> Mapping[Any, Any]:
    # Filter before selecting/locking: invisible IDs never become an information oracle.
    row = (
        session.execute(
            select(requests)
            .where(
                requests.c.id == target,
                visibility_filter(actor),
            )
            .with_for_update(read=read)
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise Problem(404, "not_found")
    return row
