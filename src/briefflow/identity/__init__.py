"""Keycloak access-token verification, without database access."""

import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from briefflow.config import Settings
from briefflow.errors import Problem

__all__ = ["TokenVerifier", "VerifiedIdentity"]

_MAX_KEYS = 16
_MAX_TOKEN_LENGTH = 16384


@dataclass(frozen=True, slots=True)
class VerifiedIdentity:
    issuer: str
    subject: str


def _url_parts(value: str, *, backchannel: bool = False) -> SplitResult:
    """Accept HTTPS or loopback HTTP; private backchannels also allow Keycloak HTTP."""
    try:
        parts = urlsplit(value)
        _ = parts.port  # Access validates malformed/out-of-range ports.
    except ValueError:
        raise ValueError("Invalid OIDC URL configuration") from None
    if (
        not parts.hostname
        or parts.port == 0
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or "?" in value
        or "#" in value
        or "\\" in value
        or any(
            character.isspace() or ord(character) < 32 or ord(character) == 127
            for character in value
        )
        or parts.scheme not in {"https", "http"}
        or (
            parts.scheme == "http"
            and parts.hostname
            not in (
                {"localhost", "127.0.0.1", "::1", "keycloak"}
                if backchannel
                else {"localhost", "127.0.0.1"}
            )
        )
    ):
        raise ValueError("Invalid OIDC URL configuration")
    return parts


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate JSON member")
        result[name] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("Invalid JSON number")


class TokenVerifier:
    """Share one instance per process; fetches are serialized and never use stale keys.

    Transport and monotonic clock are private test seams, not runtime URL overrides.
    Only the operator-configured backchannel changes discovery/JWKS transport:
    metadata and token issuers must still identify the public canonical issuer.
    HTTPX timeouts bound each I/O phase, not the total elapsed refresh duration.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._issuer = settings.oidc_issuer
        if not 1 <= len(self._issuer) <= 2048:
            raise ValueError("Invalid OIDC issuer configuration")
        self._issuer_parts = _url_parts(self._issuer)
        self._backchannel = settings.oidc_backchannel_issuer
        if self._backchannel is not None:
            if not 1 <= len(self._backchannel) <= 2048:
                raise ValueError("Invalid OIDC backchannel configuration")
            _url_parts(self._backchannel, backchannel=True)
        network_issuer = self._backchannel or self._issuer
        self._discovery_url = network_issuer.rstrip("/") + "/.well-known/openid-configuration"
        self._expected_jwks_path = (
            self._issuer_parts.path.rstrip("/") + "/protocol/openid-connect/certs"
        )
        self._audience = settings.oidc_audience
        self._allowed_clients = frozenset(settings.oidc_allowed_clients)
        self._ttl = settings.oidc_jwks_ttl_seconds
        self._cooldown = settings.oidc_refresh_cooldown_seconds
        self._max_document_bytes = settings.oidc_max_document_bytes
        self._leeway = settings.oidc_clock_leeway_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: dict[str, RSAPublicKey] = {}
        self._expires_at = float("-inf")
        self._next_refresh_at = float("-inf")
        self._refresh_failed = False
        self._jwks_url: str | None = None
        self._closed = False
        self._client = httpx.Client(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(settings.oidc_timeout_seconds),
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=1),
            headers={"Accept": "application/json", "Accept-Encoding": "identity"},
        )

    def warmup(self) -> None:
        """Load discovery and usable keys, or raise sanitized unavailable (503)."""
        with self._lock:
            self._ensure_open()
            now = self._clock()
            if self._keys and now < self._expires_at:
                return
            if now < self._next_refresh_at:
                raise Problem(503, "temporarily_unavailable")
            self._refresh_locked()

    def verify(self, token: str) -> VerifiedIdentity:
        """Verify an RS256 Keycloak access token; return no client-supplied roles."""
        if not token.isascii() or not 1 <= len(token) <= _MAX_TOKEN_LENGTH:
            raise Problem(401, "unauthenticated")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError:
            raise Problem(401, "unauthenticated") from None
        kid = header.get("kid")
        if (
            header.get("alg") != "RS256"
            or not isinstance(kid, str)
            or not 1 <= len(kid) <= 256
            or "jku" in header
            or "x5u" in header
            or header.get("crit")
            or header.get("b64", True) is not True
        ):
            raise Problem(401, "unauthenticated")
        key = self._key_for(kid)
        try:
            payload = jwt.decode(
                token,
                key=key,
                algorithms=["RS256"],
                issuer=self._issuer,
                audience=self._audience,
                leeway=self._leeway,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except (jwt.InvalidTokenError, ValueError, TypeError, OverflowError):
            # NumericDate values can also fail Python int conversion inside PyJWT.
            raise Problem(401, "unauthenticated") from None
        subject = payload["sub"]
        client = payload.get("azp")
        if (
            not isinstance(subject, str)
            or not 1 <= len(subject) <= 255
            or payload.get("typ") != "Bearer"
            or not isinstance(client, str)
            or client not in self._allowed_clients
        ):
            raise Problem(401, "unauthenticated")
        return VerifiedIdentity(issuer=self._issuer, subject=subject)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._client.close()
                self._closed = True

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("TokenVerifier is closed")

    def _key_for(self, kid: str) -> RSAPublicKey:
        with self._lock:
            self._ensure_open()
            now = self._clock()
            if now < self._expires_at and kid in self._keys:
                return self._keys[kid]
            if now < self._next_refresh_at:
                status = 503 if now >= self._expires_at or self._refresh_failed else 401
                code = "temporarily_unavailable" if status == 503 else "unauthenticated"
                raise Problem(status, code)
            self._refresh_locked()
            key = self._keys.get(kid)
            if key is None:
                raise Problem(401, "unauthenticated")
            return key

    def _refresh_locked(self) -> None:
        try:
            if self._jwks_url is None:
                metadata = self._fetch_document(self._discovery_url)
                candidate = metadata.get("jwks_uri")
                if metadata.get("issuer") != self._issuer or not isinstance(candidate, str):
                    raise Problem(503, "temporarily_unavailable")
                try:
                    parts = _url_parts(candidate)
                except ValueError:
                    raise Problem(503, "temporarily_unavailable") from None
                issuer = self._issuer_parts
                if (
                    parts.scheme,
                    parts.hostname,
                    parts.port or (443 if parts.scheme == "https" else 80),
                ) != (
                    issuer.scheme,
                    issuer.hostname,
                    issuer.port or (443 if issuer.scheme == "https" else 80),
                ) or parts.path != self._expected_jwks_path:
                    raise Problem(503, "temporarily_unavailable")
                # Route only after checking the canonical origin and exact realm path.
                # Never resolve metadata-supplied URLs against the private backchannel.
                self._jwks_url = (
                    self._backchannel.rstrip("/") + "/protocol/openid-connect/certs"
                    if self._backchannel is not None
                    else candidate
                )
            keys = self._parse_keys(self._fetch_document(self._jwks_url))
        except Problem:
            self._refresh_failed = True
            raise
        else:
            self._keys = keys
            self._expires_at = self._clock() + self._ttl
            self._refresh_failed = False
        finally:
            # Begin cooldown after the attempt, including failed or slow refreshes.
            self._next_refresh_at = self._clock() + self._cooldown

    def _fetch_document(self, url: str) -> dict[str, Any]:
        try:
            with self._client.stream("GET", url) as response:
                if (
                    response.status_code != 200
                    or response.headers.get("Content-Encoding", "identity").lower() != "identity"
                ):
                    raise Problem(503, "temporarily_unavailable")
                body = bytearray()
                for chunk in response.iter_raw(chunk_size=min(4096, self._max_document_bytes + 1)):
                    if len(body) + len(chunk) > self._max_document_bytes:
                        raise Problem(503, "temporarily_unavailable")
                    body.extend(chunk)
            document = json.loads(
                body,
                object_pairs_hook=_object_pairs,
                parse_constant=_reject_constant,
            )
        except (httpx.HTTPError, ValueError, UnicodeError, RecursionError):
            raise Problem(503, "temporarily_unavailable") from None
        if not isinstance(document, dict):
            raise Problem(503, "temporarily_unavailable")
        return document

    @staticmethod
    def _parse_keys(document: dict[str, Any]) -> dict[str, RSAPublicKey]:
        candidates = document.get("keys")
        if not isinstance(candidates, list) or not 1 <= len(candidates) <= _MAX_KEYS:
            raise Problem(503, "temporarily_unavailable")
        keys: dict[str, RSAPublicKey] = {}
        for candidate in candidates:
            if not isinstance(candidate, dict):
                raise Problem(503, "temporarily_unavailable")
            if (
                candidate.get("kty") != "RSA"
                or candidate.get("alg", "RS256") != "RS256"
                or candidate.get("use", "sig") != "sig"
            ):
                continue
            operations = candidate.get("key_ops")
            if operations is not None and (
                not isinstance(operations, list) or "verify" not in operations
            ):
                continue
            kid = candidate.get("kid")
            if (
                not isinstance(kid, str)
                or not 1 <= len(kid) <= 256
                or kid in keys
                or any(name in candidate for name in ("d", "p", "q", "dp", "dq", "qi", "oth"))
                or not isinstance(candidate.get("n"), str)
                or not isinstance(candidate.get("e"), str)
            ):
                raise Problem(503, "temporarily_unavailable")
            try:
                key = jwt.PyJWK.from_dict(candidate, algorithm="RS256").key
            except (jwt.PyJWTError, ValueError, TypeError, OverflowError):
                raise Problem(503, "temporarily_unavailable") from None
            if not isinstance(key, RSAPublicKey) or not 2048 <= key.key_size <= 8192:
                raise Problem(503, "temporarily_unavailable")
            keys[kid] = key
        if not keys:
            raise Problem(503, "temporarily_unavailable")
        return keys
