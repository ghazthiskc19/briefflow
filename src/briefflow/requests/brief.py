"""Strict draft snapshots and submit rules, shared by HTTP and direct callers."""

import json
import re
from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError, field_validator

from briefflow.errors import Problem

MAX_BRIEF_BYTES = 32768
MAX_REFERENCES = 10
MAX_BIGINT = 9223372036854775807
_DATETIME = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:[0-5]\d(?:\.\d{1,6})?(?:[Zz]|[+-]\d{2}:\d{2})\Z"
)
_TEXT_LIMITS = {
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
_REQUIRED = (
    "title",
    "activity_name",
    "objective",
    "target_audience",
    "publication_channel",
    "design_format",
    "dimensions_px",
    "output_count",
    "final_copy",
    "call_to_action",
    "publication_at",
    "design_deadline_at",
)


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def format_datetime(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _datetime(value: str) -> str:
    if not _DATETIME.fullmatch(value):
        raise ValueError("invalid datetime")
    # datetime.fromisoformat permits out-of-range offset minutes; RFC 3339 does not.
    if value[-1].upper() != "Z" and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
        raise ValueError("invalid offset")
    try:
        return format_datetime(datetime.fromisoformat(value.upper().replace("Z", "+00:00")))
    except OverflowError:
        raise ValueError("datetime outside UTC range") from None


def _url(value: str) -> str:
    value = value.strip()
    if not 1 <= len(value) <= 2048:
        raise ValueError("invalid URL length")
    if any(char.isspace() or ord(char) < 32 or 127 <= ord(char) <= 159 for char in value):
        raise ValueError("invalid URL character")
    value.encode("utf-8")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or "@" in parsed.netloc
        or "#" in value
        or "\\" in value
    ):
        raise ValueError("invalid HTTPS URL")
    # Access validates malformed and out-of-range ports without DNS or HTTP.
    _ = parsed.port
    return value


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _Dimensions(_StrictModel):
    width: Annotated[int, Field(ge=1, le=20000)]
    height: Annotated[int, Field(ge=1, le=20000)]


class _Brief(_StrictModel):
    title: str | None = None
    activity_name: str | None = None
    objective: str | None = None
    target_audience: str | None = None
    publication_channel: str | None = None
    design_format: str | None = None
    dimensions_px: _Dimensions | None = None
    output_count: Annotated[int, Field(ge=1, le=1000)] | None = None
    final_copy: str | None = None
    call_to_action: str | None = None
    publication_at: str | None = None
    design_deadline_at: str | None = None
    visual_notes: str | None = None
    reference_urls: Annotated[list[str], Field(max_length=MAX_REFERENCES)] = Field(
        default_factory=list
    )

    @field_validator(*_TEXT_LIMITS)
    @classmethod
    def normalize_text(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        value = value.replace("\r\n", "\n").replace("\r", "\n").strip()
        value.encode("utf-8")
        if not value:
            if info.field_name == "visual_notes":
                return None
            raise ValueError("empty text")
        if len(value) > _TEXT_LIMITS[info.field_name]:
            raise ValueError("text too long")
        return value

    @field_validator("publication_at", "design_deadline_at")
    @classmethod
    def normalize_datetime(cls, value: str | None) -> str | None:
        return None if value is None else _datetime(value.strip())

    @field_validator("reference_urls")
    @classmethod
    def normalize_urls(cls, value: list[str]) -> list[str]:
        return [_url(item) for item in value]


class _BriefBody(_StrictModel):
    brief: _Brief


class _EmptyBody(_StrictModel):
    pass


def _command_text(value: str) -> str:
    value = value.replace("\r\n", "\n").replace("\r", "\n").strip()
    value.encode("utf-8")
    if not 1 <= len(value) <= 2000:
        raise ValueError("text must contain 1 to 2000 characters")
    return value


def _designer_id(value: str) -> str:
    return str(UUID(value.strip()))


_CommandText = Annotated[
    str,
    AfterValidator(_command_text),
    Field(json_schema_extra={"minLength": 1, "maxLength": 2000}),
]
_DesignerId = Annotated[
    str, AfterValidator(_designer_id), Field(json_schema_extra={"format": "uuid"})
]
_ResultUrl = Annotated[
    str,
    AfterValidator(_url),
    Field(
        json_schema_extra={
            "format": "uri",
            "minLength": 1,
            "maxLength": 2048,
            "description": "Absolute HTTPS URL without userinfo, fragment, or control characters.",
        }
    ),
]


class _AssignBody(_StrictModel):
    designer_id: _DesignerId


class _ReassignBody(_AssignBody):
    reason: _CommandText


class _DeliverBody(_StrictModel):
    result_urls: Annotated[list[_ResultUrl], Field(min_length=1, max_length=10)]
    notes: _CommandText


class _RevisionBody(_StrictModel):
    notes: _CommandText


class _CancelBody(_StrictModel):
    reason: _CommandText


_BODY_MODELS: dict[str, type[_StrictModel]] = {
    "create": _BriefBody,
    "edit": _BriefBody,
    "submit": _EmptyBody,
    "assign": _AssignBody,
    "reassign": _ReassignBody,
    "start": _EmptyBody,
    "deliver": _DeliverBody,
    "request_revision": _RevisionBody,
    "approve": _EmptyBody,
    "cancel": _CancelBody,
}


def _validation_problem(exc: ValidationError) -> Problem:
    return Problem(
        422,
        "validation_error",
        [
            {"field": ".".join(str(part) for part in item["loc"]), "code": item["type"]}
            for item in exc.errors(include_input=False, include_context=False, include_url=False)
        ],
    )


def _snapshot(brief: _Brief) -> dict[str, Any]:
    normalized = brief.model_dump()
    if len(canonical_bytes(normalized)) > MAX_BRIEF_BYTES:
        raise Problem(422, "validation_error", [{"field": "brief", "code": "too_large"}])
    return normalized


def normalize_brief(data: Any) -> dict[str, Any]:
    """Normalize a brief object (not its command envelope), rejecting invalid values."""
    try:
        return _snapshot(_Brief.model_validate(data))
    except ValidationError as exc:
        raise _validation_problem(exc) from None


def normalize_body(command: str, data: Any) -> dict[str, Any]:
    if command not in _BODY_MODELS:
        raise ValueError("unknown lifecycle command")
    try:
        body = _BODY_MODELS[command].model_validate(data)
        if isinstance(body, _BriefBody):
            # Apply the size limit to the snapshot, not to the envelope.
            return {"brief": _snapshot(body.brief)}
        return body.model_dump()
    except ValidationError as exc:
        raise _validation_problem(exc) from None


def body_schema(command: str) -> dict[str, Any]:
    """Inline OpenAPI input schema without dangling local Pydantic references."""
    if command not in {"create", "edit"}:
        schema = _BODY_MODELS[command].model_json_schema()
        schema["description"] = (
            "Strict JSON types; all listed fields are required; no unknown fields. "
            "Text is trimmed with CRLF/CR normalized to LF, without Unicode normalization. "
            "Designer UUIDs normalize to canonical lowercase. URL order and duplicates are preserved."
        )
        return schema
    schema = _BriefBody.model_json_schema()
    definitions = schema.pop("$defs")
    properties = definitions["_Brief"]["properties"]
    for name, maximum in _TEXT_LIMITS.items():
        properties[name]["anyOf"][0].update(minLength=1, maxLength=maximum)
    for name in ("publication_at", "design_deadline_at"):
        properties[name]["anyOf"][0].update(
            format="date-time",
            description="RFC 3339 with timezone; at most six fractional digits; normalized to UTC.",
        )
    properties["reference_urls"]["items"].update(
        format="uri",
        minLength=1,
        maxLength=2048,
        description="Absolute HTTPS URL without userinfo, fragment, or control characters.",
    )

    def inline(value: Any) -> Any:
        if isinstance(value, dict):
            if "$ref" in value:
                return inline(definitions[value["$ref"].rsplit("/", 1)[1]])
            return {key: inline(child) for key, child in value.items()}
        if isinstance(value, list):
            return [inline(child) for child in value]
        return value

    result: dict[str, Any] = inline(schema)
    result["description"] = (
        "Strict JSON types, no unknown fields. Strings are trimmed and line endings normalized. "
        "Omitted nullable fields become null; omitted reference_urls becomes []. "
        "The canonical UTF-8 brief snapshot must not exceed 32768 bytes."
    )
    return result


def validate_submit(brief: dict[str, Any], submitted_at: datetime) -> None:
    """Check completeness and times against the post-lock PostgreSQL clock."""
    details = [
        {"field": f"brief.{field}", "code": "required"}
        for field in _REQUIRED
        if brief[field] is None
    ]
    if details:
        raise Problem(422, "validation_error", details)
    deadline = datetime.fromisoformat(brief["design_deadline_at"])
    publication = datetime.fromisoformat(brief["publication_at"])
    if deadline <= submitted_at:
        details.append({"field": "brief.design_deadline_at", "code": "must_be_future"})
    if deadline > publication:
        details.append({"field": "brief.design_deadline_at", "code": "after_publication"})
    if details:
        raise Problem(422, "validation_error", details)
