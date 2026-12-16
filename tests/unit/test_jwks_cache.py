"""Transport/cache tests only; real Keycloak tokens are covered by integration tests."""

import base64
import json
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any

import httpx
import pytest

from briefflow.config import Settings
from briefflow.errors import Problem
from briefflow.identity import TokenVerifier

ISSUER = "http://127.0.0.1:18080/realms/briefflow"
DISCOVERY = ISSUER + "/.well-known/openid-configuration"
JWKS = ISSUER + "/protocol/openid-connect/certs"
# Public-only fixture from RFC 7517 Appendix A.1. No signing key or valid JWT is created.
PUBLIC_KEY: dict[str, str] = {
    "kty": "RSA",
    "alg": "RS256",
    "use": "sig",
    "kid": "published-key",
    "n": (
        "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx"
        "4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMs"
        "tn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2"
        "QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbI"
        "SD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqb"
        "w0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
    ),
    "e": "AQAB",
}


class Clock:
    now = 100.0

    def __call__(self) -> float:
        return self.now


class IssuerTransport(httpx.BaseTransport):
    def __init__(self) -> None:
        self.requests: list[str] = []
        self.keys = [PUBLIC_KEY]
        self.unavailable = False
        self.closed = False

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requests.append(url)
        if self.unavailable:
            raise httpx.ConnectError("issuer unavailable", request=request)
        if url == DISCOVERY:
            document: dict[str, Any] = {"issuer": ISSUER, "jwks_uri": JWKS}
        elif url == JWKS:
            document = {"keys": self.keys}
        else:
            raise AssertionError("Unexpected issuer request")
        return _json_response(document)

    def close(self) -> None:
        self.closed = True


def _json_response(document: dict[str, Any]) -> httpx.Response:
    return httpx.Response(
        200,
        stream=httpx.ByteStream(json.dumps(document).encode()),
        headers={"Content-Type": "application/json"},
    )


def _invalid_signature_token(kid: str, **header_fields: Any) -> str:
    # Deliberately invalid signature. Only exercise key selection, never fake acceptance.
    header = {"alg": "RS256", "typ": "JWT", "kid": kid, **header_fields}
    encoded = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    return encoded + ".e30.AA"


def _assert_problem(status: int, action: Callable[[], Any]) -> None:
    with pytest.raises(Problem) as error:
        action()
    assert error.value.status == status
    assert error.value.code == ("unauthenticated" if status == 401 else "temporarily_unavailable")
    assert error.value.details == []


@pytest.fixture
def verifier_factory() -> Iterator[Callable[..., TokenVerifier]]:
    created: list[TokenVerifier] = []

    def create(
        transport: httpx.BaseTransport,
        clock: Clock,
        **overrides: Any,
    ) -> TokenVerifier:
        settings = Settings(
            database_url="postgresql+psycopg://unused",
            oidc_issuer=ISSUER,
            oidc_jwks_ttl_seconds=10,
            oidc_refresh_cooldown_seconds=2,
            **overrides,
        )
        verifier = TokenVerifier(settings, transport=transport, clock=clock)
        created.append(verifier)
        return verifier

    yield create
    for verifier in created:
        verifier.close()


def test_warmup_reuses_keys_until_monotonic_ttl(
    verifier_factory: Callable[..., TokenVerifier],
) -> None:
    transport, clock = IssuerTransport(), Clock()
    verifier = verifier_factory(transport, clock)
    verifier.warmup()
    clock.now += 9.9
    verifier.warmup()
    assert transport.requests == [DISCOVERY, JWKS]
    clock.now += 0.1
    verifier.warmup()
    assert transport.requests == [DISCOVERY, JWKS, JWKS]


def test_expired_cache_never_uses_stale_key_during_outage(
    verifier_factory: Callable[..., TokenVerifier],
) -> None:
    transport, clock = IssuerTransport(), Clock()
    verifier = verifier_factory(transport, clock)
    verifier.warmup()
    transport.unavailable = True
    clock.now += 10
    token = _invalid_signature_token("published-key")
    _assert_problem(503, lambda: verifier.verify(token))
    # A stale key would instead reach signature verification and produce 401.
    _assert_problem(503, lambda: verifier.verify(token))
    _assert_problem(503, verifier.warmup)
    assert transport.requests == [DISCOVERY, JWKS, JWKS]
    transport.unavailable = False
    clock.now += 2
    _assert_problem(401, lambda: verifier.verify(token))
    assert transport.requests == [DISCOVERY, JWKS, JWKS, JWKS]


def test_cached_key_remains_usable_during_failed_unknown_key_refresh(
    verifier_factory: Callable[..., TokenVerifier],
) -> None:
    transport, clock = IssuerTransport(), Clock()
    verifier = verifier_factory(transport, clock)
    verifier.warmup()
    clock.now += 2
    transport.unavailable = True
    _assert_problem(503, lambda: verifier.verify(_invalid_signature_token("new-key")))
    _assert_problem(401, lambda: verifier.verify(_invalid_signature_token("published-key")))
    _assert_problem(503, lambda: verifier.verify(_invalid_signature_token("another-key")))
    assert transport.requests == [DISCOVERY, JWKS, JWKS]


def test_unknown_kid_flood_has_one_serialized_refresh_per_cooldown(
    verifier_factory: Callable[..., TokenVerifier],
) -> None:
    transport, clock = IssuerTransport(), Clock()
    verifier = verifier_factory(transport, clock)
    verifier.warmup()
    clock.now += 2
    barrier = Barrier(8)

    def attempt(index: int) -> None:
        barrier.wait(timeout=3)
        _assert_problem(401, lambda: verifier.verify(_invalid_signature_token(f"missing-{index}")))

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(attempt, range(8)))
    assert transport.requests == [DISCOVERY, JWKS, JWKS]
    clock.now += 2
    _assert_problem(401, lambda: verifier.verify(_invalid_signature_token("missing-later")))
    assert transport.requests == [DISCOVERY, JWKS, JWKS, JWKS]


def test_rotation_replaces_keys_instead_of_retaining_removed_key(
    verifier_factory: Callable[..., TokenVerifier],
) -> None:
    transport, clock = IssuerTransport(), Clock()
    verifier = verifier_factory(transport, clock)
    verifier.warmup()
    transport.keys = [{**PUBLIC_KEY, "kid": "rotated-key"}]
    clock.now += 2
    _assert_problem(401, lambda: verifier.verify(_invalid_signature_token("rotated-key")))
    transport.unavailable = True
    clock.now += 2
    # Removed keys must trigger refresh, not remain valid until their previous TTL.
    _assert_problem(503, lambda: verifier.verify(_invalid_signature_token("published-key")))
    _assert_problem(401, lambda: verifier.verify(_invalid_signature_token("rotated-key")))


@pytest.mark.parametrize(
    "header_fields",
    [
        {"alg": "none"},
        {"alg": "HS256"},
        {"jku": "https://attacker.invalid/keys"},
        {"x5u": "http://127.0.0.1/private"},
        {"crit": ["unhandled"]},
        {"b64": False},
    ],
)
def test_disallowed_headers_never_fetch(
    verifier_factory: Callable[..., TokenVerifier],
    header_fields: dict[str, Any],
) -> None:
    transport, clock = IssuerTransport(), Clock()
    verifier = verifier_factory(transport, clock)
    _assert_problem(
        401, lambda: verifier.verify(_invalid_signature_token("published-key", **header_fields))
    )
    assert transport.requests == []


@pytest.mark.parametrize(
    "jwks_url",
    [
        "https://attacker.invalid/keys",
        ISSUER + "/other",
        JWKS + "?redirect=1",
        JWKS + "#ignored",
        "http://user:password@127.0.0.1:18080/realms/briefflow/keys",
    ],
)
def test_discovery_cannot_expand_jwks_url_allowlist(
    verifier_factory: Callable[..., TokenVerifier],
    jwks_url: str,
) -> None:
    requests: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return _json_response({"issuer": ISSUER, "jwks_uri": jwks_url})

    verifier = verifier_factory(httpx.MockTransport(handle), Clock())
    _assert_problem(503, verifier.warmup)
    assert requests == [DISCOVERY]


def test_discovery_issuer_must_match_exactly(
    verifier_factory: Callable[..., TokenVerifier],
) -> None:
    transport = httpx.MockTransport(
        lambda request: _json_response({"issuer": ISSUER + "/", "jwks_uri": JWKS})
    )
    verifier = verifier_factory(transport, Clock())
    _assert_problem(503, verifier.warmup)


class OversizedStream(httpx.SyncByteStream):
    def __init__(self) -> None:
        self.read_chunks = 0
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        for _ in range(100):
            self.read_chunks += 1
            yield b"x" * 64

    def close(self) -> None:
        self.closed = True


def test_document_size_limit_stops_stream_and_closes_response(
    verifier_factory: Callable[..., TokenVerifier],
) -> None:
    stream = OversizedStream()
    verifier = verifier_factory(
        httpx.MockTransport(lambda request: httpx.Response(200, stream=stream)),
        Clock(),
        oidc_max_document_bytes=128,
    )
    _assert_problem(503, verifier.warmup)
    assert stream.closed
    assert stream.read_chunks <= 3


@pytest.mark.parametrize("status", [301, 302, 307, 429, 500])
def test_non_success_status_never_follows_redirect(
    verifier_factory: Callable[..., TokenVerifier],
    status: int,
) -> None:
    requests: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(status, headers={"Location": "https://attacker.invalid/keys"})

    verifier = verifier_factory(httpx.MockTransport(handle), Clock())
    _assert_problem(503, verifier.warmup)
    assert requests == [DISCOVERY]


@pytest.mark.parametrize("key_count", [0, 17])
def test_jwks_count_is_bounded(
    verifier_factory: Callable[..., TokenVerifier],
    key_count: int,
) -> None:
    transport = IssuerTransport()
    transport.keys = [{**PUBLIC_KEY, "kid": f"key-{index}"} for index in range(key_count)]
    verifier = verifier_factory(transport, Clock())
    _assert_problem(503, verifier.warmup)


@pytest.mark.parametrize(
    "issuer",
    [
        "http://keycloak.invalid/realms/test",
        "https://user:pass@example.com/realm",
        "https://example.com/realm?query",
        "https://example.com/realm#fragment",
        "https://example.com:99999/realm",
    ],
)
def test_unsafe_issuer_configuration_is_rejected_before_network(issuer: str) -> None:
    with pytest.raises(ValueError, match="Invalid OIDC"):
        TokenVerifier(Settings(database_url="unused", oidc_issuer=issuer))


def test_close_closes_owned_transport(verifier_factory: Callable[..., TokenVerifier]) -> None:
    transport = IssuerTransport()
    verifier = verifier_factory(transport, Clock())
    verifier.close()
    assert transport.closed
