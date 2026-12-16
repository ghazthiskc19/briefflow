"""Pure delivery classification and bounded retry scheduling."""

import math
import re
import time
from dataclasses import dataclass
from datetime import UTC
from email.utils import parsedate_to_datetime


@dataclass(frozen=True)
class DeliveryOutcome:
    success: bool
    retryable: bool
    error_code: str | None
    http_status: int | None
    retry_after_seconds: float | None = None


def parse_retry_after(
    value: str | None, *, now: float | None = None, cap_seconds: float = 300
) -> float | None:
    if value is None or len(value) > 128 or not value.isascii():
        return None
    value = value.strip()
    if re.fullmatch(r"[0-9]+", value):
        # Compare length before conversion: hostile integers never reach int().
        stripped = value.lstrip("0") or "0"
        if len(stripped) > 9:
            return cap_seconds
        return min(float(int(stripped)), cap_seconds)
    try:
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:
            date = date.replace(tzinfo=UTC)
        seconds = date.timestamp() - (time.time() if now is None else now)
    except (ValueError, TypeError, OverflowError, OSError):
        return None
    return min(cap_seconds, max(0.0, seconds)) if math.isfinite(seconds) else None


def classify_status(
    status: int,
    retry_after: str | None = None,
    *,
    now: float | None = None,
    cap_seconds: float = 300,
) -> DeliveryOutcome:
    if 200 <= status < 300:
        return DeliveryOutcome(True, False, None, status)
    retryable = status in (408, 429) or 500 <= status < 600
    return DeliveryOutcome(
        False,
        retryable,
        "http_retryable" if retryable else "http_permanent",
        status,
        parse_retry_after(retry_after, now=now, cap_seconds=cap_seconds) if retryable else None,
    )


def retry_delay(
    attempt_number: int,
    *,
    base_seconds: float,
    cap_seconds: float,
    random_value: float,
    retry_after_seconds: float | None = None,
) -> float:
    ceiling: float = min(cap_seconds, base_seconds * 2 ** (attempt_number - 1))
    delay = ceiling * random_value
    return min(cap_seconds, max(delay, retry_after_seconds or 0.0))
