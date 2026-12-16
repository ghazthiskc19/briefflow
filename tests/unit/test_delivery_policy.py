"""Consumer-visible retry and exact-wire authentication contracts."""

import pytest

from briefflow.delivery.policy import classify_status, parse_retry_after, retry_delay
from briefflow.delivery.signing import sign_headers, verify_signature

_SECRET = b"0123456789abcdef0123456789abcdef"
_EVENT = "12345678-1234-5678-1234-567812345678"
_BODY = b'{"event_id":"12345678-1234-5678-1234-567812345678"}'
_SIGNATURE = "v1=00d692e69d550a9db18794c0d928c6b7f994b9a00f8e43e4306f99ed054eac80"


@pytest.mark.parametrize("now", [1699999700, 1700000300])
def test_exact_wire_signature_vector(now):
    headers = sign_headers(_SECRET, _BODY, event_id=_EVENT, timestamp=1700000000)
    assert headers == {
        "X-BriefFlow-Event-ID": _EVENT,
        "X-BriefFlow-Timestamp": "1700000000",
        "X-BriefFlow-Signature": _SIGNATURE,
    }
    assert verify_signature(
        _SECRET,
        _BODY,
        event_id=_EVENT,
        timestamp="1700000000",
        signature=_SIGNATURE,
        freshness_seconds=300,
        now=now,
    )
    assert not verify_signature(
        _SECRET,
        _BODY + b"\n",
        event_id=_EVENT,
        timestamp="1700000000",
        signature=_SIGNATURE,
        freshness_seconds=300,
        now=1700000000,
    )


@pytest.mark.parametrize("now", [1699999699, 1700000301])
def test_signature_rejects_past_and_future_outside_window(now):
    assert not verify_signature(
        _SECRET,
        _BODY,
        event_id=_EVENT,
        timestamp="1700000000",
        signature=_SIGNATURE,
        freshness_seconds=300,
        now=now,
    )


@pytest.mark.parametrize(
    "timestamp,signature",
    [
        ("１７００００００００", _SIGNATURE),
        ("9" * 10000, _SIGNATURE),
        ("1700000000", "v1=" + "é" * 64),
        ("1700000000", _SIGNATURE.upper()),
    ],
)
def test_signature_rejects_malformed_headers(timestamp, signature):
    assert not verify_signature(
        _SECRET,
        _BODY,
        event_id=_EVENT,
        timestamp=timestamp,
        signature=signature,
        freshness_seconds=300,
        now=1700000000,
    )


@pytest.mark.parametrize(
    "status,success,retryable,code",
    [
        (200, True, False, None),
        (299, True, False, None),
        (301, False, False, "http_permanent"),
        (400, False, False, "http_permanent"),
        (401, False, False, "http_permanent"),
        (408, False, True, "http_retryable"),
        (429, False, True, "http_retryable"),
        (500, False, True, "http_retryable"),
        (599, False, True, "http_retryable"),
    ],
)
def test_status_policy(status, success, retryable, code):
    result = classify_status(status, "20")
    assert (result.success, result.retryable, result.error_code, result.http_status) == (
        success,
        retryable,
        code,
        status,
    )
    assert result.retry_after_seconds == (20 if retryable else None)


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, None),
        ("", None),
        ("-1", None),
        ("1.5", None),
        ("１２", None),
        ("9" * 129, None),
        ("9" * 100, 300),
        (" 12 ", 12),
        ("0000000000000000002", 2),
        ("NaN", None),
        ("Tue, 14 Nov 2023 22:13:40 GMT", 20),
        ("Tue, 14 Nov 2023 22:00:00 GMT", 0),
        ("Tue, 14 Nov 2023 23:13:20 GMT", 300),
    ],
)
def test_retry_after_is_bounded_and_tolerates_hostile_input(value, expected):
    assert parse_retry_after(value, now=1700000000) == expected


def test_full_jitter_and_receiver_minimum_are_capped():
    assert retry_delay(3, base_seconds=5, cap_seconds=300, random_value=0) == 0
    assert retry_delay(3, base_seconds=5, cap_seconds=300, random_value=0.5) == 10
    assert retry_delay(6, base_seconds=100, cap_seconds=300, random_value=0.5) == 150
    assert (
        retry_delay(1, base_seconds=5, cap_seconds=300, random_value=0.5, retry_after_seconds=20)
        == 20
    )
    assert (
        retry_delay(
            6, base_seconds=100, cap_seconds=300, random_value=0.5, retry_after_seconds=1000
        )
        == 300
    )
