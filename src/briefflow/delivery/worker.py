"""Leased, at-least-once delivery with fenced acknowledgements."""

import ipaddress
import json
import logging
import random
import ssl
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from sqlalchemy import func, insert, select, update
from sqlalchemy.orm import Session, sessionmaker

from briefflow.config import Settings
from briefflow.schema import delivery_attempt_events, outbox_events
from briefflow.schema import notification_deliveries as jobs

from .policy import DeliveryOutcome, classify_status, retry_delay
from .signing import secret_bytes, sign_headers

_LOG = logging.getLogger(__name__)
_MAX_VERSION = 2**63 - 1


@dataclass(frozen=True)
class Claim:
    delivery_id: UUID
    event_id: UUID
    claim_token: UUID
    attempt_number: int
    payload: bytes
    destination_id: str
    lease_until: datetime


def _operator_url(value: str) -> str:
    if (
        any(char.isspace() or unicodedata.category(char) == "Cc" for char in value)
        or "\\" in value
        or "#" in value
    ):
        raise ValueError("invalid webhook URL")
    try:
        url = urlsplit(value)
        host = url.hostname
        port = url.port
    except ValueError:
        raise ValueError("invalid webhook URL") from None
    if not host or url.username is not None or url.password is not None or url.fragment:
        raise ValueError("invalid webhook URL")
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() == "localhost"
    if url.scheme != "https" and not (url.scheme == "http" and loopback):
        raise ValueError("webhook URL requires HTTPS or loopback HTTP")
    if port is not None and port == 0:
        raise ValueError("invalid webhook URL")
    return value


class Worker:
    """Deliver signed events; an injected private test client owns its TLS configuration."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        settings: Settings,
        *,
        client: httpx.Client | None = None,
        after_send: Callable[[Claim], None] | None = None,
        random_source: Callable[[], float] | None = None,
    ) -> None:
        self._sessions = session_factory
        self._settings = settings
        self._url = _operator_url(settings.webhook_url)
        self._secret = secret_bytes(settings)
        self._owned_client = client is None
        self._client = (
            client
            if client is not None
            else httpx.Client(
                verify=(
                    ssl.create_default_context(cafile=settings.webhook_ca_file)
                    if settings.webhook_ca_file is not None
                    else True
                ),
                trust_env=False,
                follow_redirects=False,
                timeout=httpx.Timeout(settings.delivery_http_timeout_seconds),
            )
        )
        self._after_send = after_send
        self._random = random_source or random.random

    @staticmethod
    def _version(row: Mapping[Any, Any]) -> int:
        version: int = row["version"]
        if version == _MAX_VERSION:
            raise RuntimeError("delivery version exhausted")
        return version + 1

    @staticmethod
    def _log_outcome(row: Mapping[Any, Any], outcome: DeliveryOutcome) -> None:
        _LOG.info(
            json.dumps(
                {
                    "event_id": str(row["event_id"]),
                    "delivery_id": str(row["id"]),
                    "attempt": row["attempt_count"],
                    "outcome_code": "succeeded" if outcome.success else outcome.error_code,
                },
                separators=(",", ":"),
            )
        )

    def claim_next(self) -> Claim | None:
        with self._sessions() as session, session.begin():
            row = (
                session.execute(
                    select(jobs)
                    .where(
                        jobs.c.status.in_(("pending", "retry")),
                        jobs.c.available_at <= func.clock_timestamp(),
                        jobs.c.destination_id == self._settings.webhook_destination_id,
                    )
                    .order_by(jobs.c.available_at, jobs.c.id)
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
                .mappings()
                .first()
            )
            if row is None:
                return None
            now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            lease = now + timedelta(seconds=self._settings.delivery_lease_seconds)
            token = uuid4()
            number = row["attempt_count"] + 1
            session.execute(
                update(jobs)
                .where(jobs.c.id == row["id"])
                .values(
                    status="in_flight",
                    attempt_count=number,
                    claim_token=token,
                    lease_until=lease,
                    updated_at=now,
                    version=self._version(row),
                )
            )
            session.execute(
                insert(delivery_attempt_events).values(
                    id=uuid4(),
                    delivery_id=row["id"],
                    attempt_number=number,
                    kind="claim",
                    claim_token=token,
                    outcome_code=None,
                    http_status=None,
                    created_at=now,
                )
            )
            payload: bytes = session.execute(
                select(outbox_events.c.payload_bytes).where(outbox_events.c.id == row["event_id"])
            ).scalar_one()
            return Claim(
                row["id"],
                row["event_id"],
                token,
                number,
                bytes(payload),
                row["destination_id"],
                lease,
            )

    def send_claim(self, claim: Claim) -> DeliveryOutcome:
        headers = sign_headers(self._secret, claim.payload, event_id=claim.event_id)
        headers["Content-Type"] = "application/json"
        try:
            with self._client.stream(
                "POST",
                self._url,
                content=claim.payload,
                headers=headers,
                follow_redirects=False,
                timeout=httpx.Timeout(self._settings.delivery_http_timeout_seconds),
            ) as response:
                # Never consume an untrusted response body.
                try:
                    retry_after = response.headers.get("Retry-After")
                except UnicodeError:
                    retry_after = None
                return classify_status(
                    response.status_code,
                    retry_after,
                    cap_seconds=self._settings.delivery_backoff_cap_seconds,
                )
        except httpx.TimeoutException:
            return DeliveryOutcome(False, True, "timeout", None)
        except httpx.RequestError:
            return DeliveryOutcome(False, True, "network_error", None)

    def _finish(
        self, session: Session, row: Mapping[Any, Any], now: datetime, outcome: DeliveryOutcome
    ) -> None:
        retry = (
            not outcome.success
            and outcome.retryable
            and row["attempt_count"] < self._settings.delivery_max_attempts
        )
        status = "succeeded" if outcome.success else "retry" if retry else "dead_letter"
        available = now
        if retry:
            available += timedelta(
                seconds=retry_delay(
                    row["attempt_count"],
                    base_seconds=self._settings.delivery_backoff_base_seconds,
                    cap_seconds=self._settings.delivery_backoff_cap_seconds,
                    random_value=self._random(),
                    retry_after_seconds=outcome.retry_after_seconds,
                )
            )
        session.execute(
            insert(delivery_attempt_events).values(
                id=uuid4(),
                delivery_id=row["id"],
                attempt_number=row["attempt_count"],
                kind="outcome",
                claim_token=row["claim_token"],
                outcome_code="succeeded" if outcome.success else outcome.error_code,
                http_status=outcome.http_status,
                created_at=now,
            )
        )
        session.execute(
            update(jobs)
            .where(jobs.c.id == row["id"])
            .values(
                status=status,
                available_at=available,
                lease_until=None,
                claim_token=None,
                last_error_code=outcome.error_code,
                last_http_status=outcome.http_status,
                updated_at=now,
                version=self._version(row),
            )
        )

    def acknowledge(self, claim: Claim, outcome: DeliveryOutcome) -> bool:
        with self._sessions() as session, session.begin():
            row = (
                session.execute(
                    select(jobs).where(jobs.c.id == claim.delivery_id).with_for_update()
                )
                .mappings()
                .first()
            )
            now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            if (
                row is None
                or row["status"] != "in_flight"
                or row["claim_token"] != claim.claim_token
                or row["lease_until"] <= now
            ):
                return False
            self._finish(session, row, now, outcome)
        self._log_outcome(row, outcome)
        return True

    def recover_expired(self) -> int:
        with self._sessions() as session, session.begin():
            row = (
                session.execute(
                    select(jobs)
                    .where(
                        jobs.c.status == "in_flight",
                        jobs.c.lease_until <= func.clock_timestamp(),
                        jobs.c.destination_id == self._settings.webhook_destination_id,
                    )
                    .order_by(jobs.c.lease_until, jobs.c.id)
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
                .mappings()
                .first()
            )
            if row is None:
                return 0
            now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            outcome = DeliveryOutcome(False, True, "lease_expired", None)
            self._finish(session, row, now, outcome)
        self._log_outcome(row, outcome)
        return 1

    def run_once(self) -> bool:
        recovered = self.recover_expired()
        claim = self.claim_next()
        if claim is None:
            return bool(recovered)
        outcome = self.send_claim(claim)
        if self._after_send is not None:
            self._after_send(claim)
        self.acknowledge(claim, outcome)
        return True

    def close(self) -> None:
        if self._owned_client:
            self._client.close()
