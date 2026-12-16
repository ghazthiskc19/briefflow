"""Consumer-visible brief normalization, strict types, limits, and submit dates."""

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from briefflow.errors import Problem
from briefflow.requests import normalize_brief, validate_submit
from briefflow.requests.transport import parse_json


def _complete() -> dict[str, Any]:
    return {
        "title": "Annual meeting",
        "activity_name": "ICN meeting",
        "objective": "Invite members",
        "target_audience": "Members",
        "publication_channel": "instagram",
        "design_format": "story",
        "dimensions_px": {"width": 1080, "height": 1920},
        "output_count": 1,
        "final_copy": "Join us",
        "call_to_action": "Register",
        "publication_at": "2030-01-03T10:00:00Z",
        "design_deadline_at": "2030-01-02T10:00:00Z",
    }


def _size(value: dict[str, Any]) -> int:
    return len(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )


def test_normalization_preserves_internal_whitespace_and_reference_order() -> None:
    result = normalize_brief(
        {
            "title": " \r\nA\r\n  B\rC \t",
            "visual_notes": " \r\n ",
            "publication_at": "2030-01-03T17:00:00.123+07:00",
            "reference_urls": [
                " https://example.test/b?q=1 ",
                "https://example.test/a",
                "https://example.test/a",
            ],
        }
    )
    assert result["title"] == "A\n  B\nC"
    assert result["visual_notes"] is None
    assert result["objective"] is None
    assert result["publication_at"] == "2030-01-03T10:00:00.123000Z"
    assert result["reference_urls"] == [
        "https://example.test/b?q=1",
        "https://example.test/a",
        "https://example.test/a",
    ]


def test_missing_and_explicit_null_optional_values_have_same_snapshot() -> None:
    assert normalize_brief({}) == normalize_brief({"title": None, "reference_urls": []})


@pytest.mark.parametrize(
    "data",
    [
        {"output_count": True},
        {"output_count": "1"},
        {"output_count": 1.0},
        {"output_count": 0},
        {"output_count": 1001},
        {"dimensions_px": {"width": 1}},
        {"dimensions_px": {"width": True, "height": 1}},
        {"dimensions_px": {"width": 20001, "height": 1}},
        {"dimensions_px": {"width": 1, "height": 1, "depth": 1}},
        {"reference_urls": None},
        {"reference_urls": ["https://example.test"] * 11},
        {"title": " \r\n "},
        {"title": "x" * 161},
        {"state": "submitted"},
    ],
)
def test_rejects_invalid_draft_values(data: dict[str, Any]) -> None:
    with pytest.raises(Problem) as error:
        normalize_brief(data)
    assert (error.value.status, error.value.code) == (422, "validation_error")
    assert all(set(detail) == {"field", "code"} for detail in error.value.details)


@pytest.mark.parametrize(
    "url",
    [
        "http://example.test",
        "/relative",
        "https:///missing-host",
        "https://u:p@example.test",
        "https://example.test/#",
        "https://example.test/path#fragment",
        "https://example.test/a\nb",
        "https://example.test/a\x00b",
        "https://example.test:70000",
        "https://example.test/a\x80b",
        "https://example.test\\other",
        "https://example.test/a b",
    ],
)
def test_reference_urls_are_data_only_safe_absolute_https(url: str) -> None:
    with pytest.raises(Problem) as error:
        normalize_brief({"reference_urls": [url]})
    assert error.value.code == "validation_error"


@pytest.mark.parametrize(
    "value",
    [
        "2030-01-01",
        "2030-01-01T01:02:03",
        "2030-01-01T01:02:60Z",
        "2030-01-01T01:02:03.1234567Z",
        "2030-02-30T01:02:03Z",
        "2030-01-01T01:02:03+24:00",
        "2030-01-01T01:02:03+07:60",
        "0001-01-01T00:00:00+01:00",
    ],
)
def test_rejects_non_rfc3339_or_unrepresentable_utc_times(value: str) -> None:
    with pytest.raises(Problem) as error:
        normalize_brief({"publication_at": value})
    assert error.value.code == "validation_error"


def test_datetime_offset_can_change_utc_date() -> None:
    result = normalize_brief({"publication_at": "2030-01-01T00:01:02.123456+07:00"})
    assert result["publication_at"] == "2029-12-31T17:01:02.123456Z"


def test_string_limits_count_unicode_codepoints_not_bytes() -> None:
    assert normalize_brief({"title": "\U0001f600" * 160})["title"] == "\U0001f600" * 160


def test_inclusive_brief_utf8_size_boundary() -> None:
    snapshot = normalize_brief({"final_copy": "x"})
    available = 32768 - _size(snapshot) + 1
    emoji_count, ascii_count = divmod(available, len("\U0001f600".encode("utf-8")))
    snapshot["final_copy"] = "\U0001f600" * emoji_count + "x" * ascii_count
    assert _size(normalize_brief(snapshot)) == 32768
    snapshot["final_copy"] += "x"
    with pytest.raises(Problem) as error:
        normalize_brief(snapshot)
    assert error.value.details == [{"field": "brief", "code": "too_large"}]


def test_inclusive_numeric_url_and_reference_count_boundaries() -> None:
    url = "https://example.test/" + "a" * (2048 - len("https://example.test/"))
    result = normalize_brief(
        {
            "dimensions_px": {"width": 1, "height": 20000},
            "output_count": 1000,
            "reference_urls": [url] * 10,
        }
    )
    assert result["reference_urls"] == [url] * 10
    with pytest.raises(Problem):
        normalize_brief({"reference_urls": [url + "a"]})


def test_submit_requires_complete_draft() -> None:
    with pytest.raises(Problem) as error:
        validate_submit(normalize_brief({}), datetime(2030, 1, 1, tzinfo=UTC))
    assert {detail["field"] for detail in error.value.details} == {
        "brief.title",
        "brief.activity_name",
        "brief.objective",
        "brief.target_audience",
        "brief.publication_channel",
        "brief.design_format",
        "brief.dimensions_px",
        "brief.output_count",
        "brief.final_copy",
        "brief.call_to_action",
        "brief.publication_at",
        "brief.design_deadline_at",
    }


@pytest.mark.parametrize(
    "deadline,publication,now,expected",
    [
        (
            "2030-01-02T10:00:00Z",
            "2030-01-03T10:00:00Z",
            datetime(2030, 1, 2, 10, tzinfo=UTC),
            "must_be_future",
        ),
        (
            "2030-01-04T10:00:00Z",
            "2030-01-03T10:00:00Z",
            datetime(2030, 1, 1, tzinfo=UTC),
            "after_publication",
        ),
    ],
)
def test_submit_rejects_deadline_relationships(
    deadline: str, publication: str, now: datetime, expected: str
) -> None:
    brief = _complete()
    brief.update(design_deadline_at=deadline, publication_at=publication)
    with pytest.raises(Problem) as error:
        validate_submit(normalize_brief(brief), now)
    assert {detail["code"] for detail in error.value.details} == {expected}


def test_submit_allows_deadline_equal_publication_and_future_by_one_microsecond() -> None:
    brief = _complete()
    brief["design_deadline_at"] = brief["publication_at"] = "2030-01-01T00:00:00.000001Z"
    validate_submit(normalize_brief(brief), datetime(2030, 1, 1, tzinfo=UTC))


@pytest.mark.parametrize(
    "raw",
    [
        b'{"brief":{},"brief":{}}',
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b'{"x":1e999}',
        b'{"x":"\\ud800"}',
        b'{"\\ud800":1}',
        b"\xff",
        b"[[[[[[[[[]]]]]]]]]",
        b"",
    ],
)
def test_json_parser_rejects_ambiguous_nonstandard_or_deep_input(raw: bytes) -> None:
    with pytest.raises(Problem) as error:
        parse_json(raw)
    assert (error.value.status, error.value.code) == (400, "invalid_json")


def test_json_depth_eight_is_accepted() -> None:
    assert parse_json(b"[[[[[[[[]]]]]]]]") == [[[[[[[[]]]]]]]]
