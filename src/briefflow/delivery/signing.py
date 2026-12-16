"""Exact-byte webhook authentication; event identity is checked against the signed body."""

import hashlib
import hmac
import re
import time
from uuid import UUID

from briefflow.config import Settings


def secret_bytes(settings: Settings) -> bytes:
    if settings.webhook_secret is None:
        raise ValueError("webhook_secret is required")
    secret = settings.webhook_secret.get_secret_value().encode("utf-8")
    if len(secret) < 32:
        raise ValueError("webhook_secret must contain at least 32 bytes")
    return secret


def sign_headers(
    secret: bytes, body: bytes, *, event_id: UUID | str, timestamp: int | None = None
) -> dict[str, str]:
    stamp = str(int(time.time()) if timestamp is None else timestamp)
    digest = hmac.new(secret, stamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    return {
        "X-BriefFlow-Event-ID": str(event_id),
        "X-BriefFlow-Timestamp": stamp,
        "X-BriefFlow-Signature": "v1=" + digest,
    }


def verify_signature(
    secret: bytes,
    body: bytes,
    *,
    event_id: str,
    timestamp: str,
    signature: str,
    freshness_seconds: int,
    now: float | None = None,
) -> bool:
    if not re.fullmatch(r"[0-9]{1,12}", timestamp):
        return False
    if not re.fullmatch(r"v1=[0-9a-f]{64}", signature):
        return False
    try:
        UUID(event_id)
    except (ValueError, TypeError, AttributeError):
        return False
    if abs((time.time() if now is None else now) - int(timestamp)) > freshness_seconds:
        return False
    expected = (
        "v1="
        + hmac.new(secret, timestamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    )
    return hmac.compare_digest(expected, signature)
