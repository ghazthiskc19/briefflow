"""Consumer-visible workflow command validation and canonical idempotency input."""

from typing import Any
from uuid import UUID

import pytest

from briefflow.errors import Problem
from briefflow.requests.brief import canonical_bytes, normalize_body
from briefflow.requests.transport import parse_json

_DESIGNER = "c07dfc41-4f84-4f35-9226-d6eaf55d748d"
_URL = "https://example.test/design?q=1"
_BODIES: dict[str, dict[str, Any]] = {
    "assign": {"designer_id": _DESIGNER},
    "reassign": {"designer_id": _DESIGNER, "reason": "Availability changed"},
    "start": {},
    "deliver": {"result_urls": [_URL], "notes": "First version"},
    "request_revision": {"notes": "Increase the title size"},
    "approve": {},
    "cancel": {"reason": "Event cancelled"},
    "submit": {},
}


def _reject(command: str, body: Any) -> Problem:
    with pytest.raises(Problem) as error:
        normalize_body(command, body)
    problem = error.value
    assert (problem.status, problem.code) == (422, "validation_error")
    assert all(set(detail) == {"field", "code"} for detail in problem.details)
    return problem


def test_assignment_uuid_spellings_have_one_canonical_idempotency_body() -> None:
    canonical = normalize_body("assign", {"designer_id": _DESIGNER})
    uppercase = normalize_body("assign", {"designer_id": f"  {_DESIGNER.upper()}  "})
    assert canonical["designer_id"] == str(UUID(_DESIGNER))
    assert canonical_bytes(canonical) == canonical_bytes(uppercase)


@pytest.mark.parametrize("command", ["assign", "reassign"])
@pytest.mark.parametrize(
    "designer_id",
    ["", "not-a-uuid", "c07dfc41-4f84-4f35-9226", None, True, 123, [], {}],
)
def test_assignment_rejects_invalid_uuid_and_nonstring_values(
    command: str,
    designer_id: Any,
) -> None:
    body = {**_BODIES[command], "designer_id": designer_id}
    problem = _reject(command, body)
    assert any(detail["field"] == "designer_id" for detail in problem.details)


@pytest.mark.parametrize("command", list(_BODIES))
@pytest.mark.parametrize("body", [None, [], "{}", 1, True])
def test_commands_require_json_objects(command: str, body: Any) -> None:
    _reject(command, body)


@pytest.mark.parametrize("command", list(_BODIES))
def test_commands_forbid_unrecognized_fields(command: str) -> None:
    problem = _reject(command, {**_BODIES[command], "state": "completed"})
    assert {"field": "state", "code": "extra_forbidden"} in problem.details


@pytest.mark.parametrize(
    "command,field",
    [
        ("assign", "designer_id"),
        ("reassign", "designer_id"),
        ("reassign", "reason"),
        ("deliver", "result_urls"),
        ("deliver", "notes"),
        ("request_revision", "notes"),
        ("cancel", "reason"),
    ],
)
def test_command_fields_are_required(command: str, field: str) -> None:
    body = {name: value for name, value in _BODIES[command].items() if name != field}
    problem = _reject(command, body)
    assert {"field": field, "code": "missing"} in problem.details


@pytest.mark.parametrize(
    "command,field",
    [
        ("reassign", "reason"),
        ("deliver", "notes"),
        ("request_revision", "notes"),
        ("cancel", "reason"),
    ],
)
@pytest.mark.parametrize("value", ["", " \t\r\n ", "x" * 2001, None, 1, True, ["note"]])
def test_required_notes_and_reasons_are_bounded_strict_nonempty_text(
    command: str,
    field: str,
    value: Any,
) -> None:
    problem = _reject(command, {**_BODIES[command], field: value})
    assert any(detail["field"] == field for detail in problem.details)


@pytest.mark.parametrize(
    "command,field",
    [
        ("reassign", "reason"),
        ("deliver", "notes"),
        ("request_revision", "notes"),
        ("cancel", "reason"),
    ],
)
def test_text_normalization_preserves_internal_spaces_and_unicode(
    command: str,
    field: str,
) -> None:
    first = normalize_body(command, {**_BODIES[command], field: " \r\ne\u0301\r\n  B\rC\t "})
    equivalent = normalize_body(command, {**_BODIES[command], field: "e\u0301\n  B\nC"})
    assert first[field] == "e\u0301\n  B\nC"
    assert canonical_bytes(first) == canonical_bytes(equivalent)
    composed = normalize_body(command, {**_BODIES[command], field: "\u00e9\n  B\nC"})
    assert canonical_bytes(first) != canonical_bytes(composed)
    maximum = normalize_body(command, {**_BODIES[command], field: " " + "\U0001f600" * 2000 + " "})
    assert len(maximum[field]) == 2000


@pytest.mark.parametrize(
    "url",
    [
        "",
        "http://example.test/design",
        "/relative",
        "https:///missing-host",
        "https://user:password@example.test/design",
        "https://example.test/design#",
        "https://example.test/design#fragment",
        "https://example.test/a\nb",
        "https://example.test/a\x00b",
        "https://example.test/a\x80b",
        "https://example.test/a b",
        "https://example.test\\other",
        "https://example.test:70000/design",
        "https://example.test:bad/design",
        "https://example.test/" + "x" * 2049,
    ],
)
def test_delivery_urls_reject_unsafe_or_unbounded_values(url: str) -> None:
    problem = _reject("deliver", {"result_urls": [url], "notes": "Review this version"})
    assert any(detail["field"] == "result_urls.0" for detail in problem.details)


@pytest.mark.parametrize(
    "urls",
    [[], [_URL] * 11, None, _URL, (_URL,), [1], [True], [None], [{}]],
)
def test_delivery_urls_require_one_to_ten_strict_string_list_items(urls: Any) -> None:
    _reject("deliver", {"result_urls": urls, "notes": "Review this version"})


def test_delivery_fingerprint_preserves_url_order_and_duplicates() -> None:
    urls = [f" {_URL} ", "https://example.test/second", _URL]
    normalized = normalize_body("deliver", {"result_urls": urls, "notes": " Ready\r\nnow "})
    assert normalized["result_urls"] == [_URL, "https://example.test/second", _URL]
    equivalent = normalize_body(
        "deliver", {"result_urls": normalized["result_urls"], "notes": "Ready\nnow"}
    )
    reordered = normalize_body(
        "deliver", {"result_urls": [urls[1], urls[0], urls[2]], "notes": "Ready\nnow"}
    )
    assert canonical_bytes(normalized) == canonical_bytes(equivalent)
    assert canonical_bytes(normalized) != canonical_bytes(reordered)


def test_delivery_accepts_inclusive_url_length_and_count_limits() -> None:
    prefix = "https://example.test/"
    url = prefix + "x" * (2048 - len(prefix))
    normalized = normalize_body("deliver", {"result_urls": [url] * 10, "notes": "Ready"})
    assert normalized["result_urls"] == [url] * 10


@pytest.mark.parametrize(
    "raw",
    [b'{"notes":"a","notes":"b"}', b'{"notes":', b'{"result_urls":[NaN]}'],
)
def test_malformed_command_json_is_rejected_before_schema_validation(raw: bytes) -> None:
    with pytest.raises(Problem) as error:
        parse_json(raw)
    assert (error.value.status, error.value.code) == (400, "invalid_json")
