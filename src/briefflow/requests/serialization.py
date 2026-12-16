"""Wire snapshots shared by lifecycle mutations and authorized detail reads."""

from collections.abc import Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from briefflow.schema import design_versions

from .brief import format_datetime


def design_payload(row: Mapping[Any, Any] | None) -> dict[str, Any] | None:
    if row is None or row["id"] is None:
        return None
    return {
        "id": str(row["id"]),
        "number": row["number"],
        "designer_id": str(row["designer_id"]),
        "result_urls": row["result_urls"],
        "notes": row["notes"],
        "created_at": format_datetime(row["created_at"]),
    }


def request_payload(session: Session, row: Mapping[Any, Any]) -> dict[str, Any]:
    latest = (
        session.execute(
            select(design_versions)
            .where(design_versions.c.request_id == row["id"])
            .order_by(design_versions.c.number.desc())
            .limit(1)
        )
        .mappings()
        .one_or_none()
    )
    return {
        "id": str(row["id"]),
        "owner_id": str(row["owner_id"]),
        "assignee_id": str(row["assignee_id"]) if row["assignee_id"] is not None else None,
        "state": row["state"],
        "version": row["version"],
        "brief": row["brief"],
        "latest_design_version": design_payload(latest),
        "created_at": format_datetime(row["created_at"]),
        "updated_at": format_datetime(row["updated_at"]),
        "submitted_at": (
            format_datetime(row["submitted_at"]) if row["submitted_at"] is not None else None
        ),
    }
