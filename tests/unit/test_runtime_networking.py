"""Private OIDC routing and verified worker TLS, without database access."""

import ipaddress
import json
import ssl
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy.orm import sessionmaker

from briefflow.config import Settings
from briefflow.delivery.worker import Claim, Worker
from briefflow.errors import Problem
from briefflow.identity import TokenVerifier

ISSUER = "http://localhost:18080/realms/briefflow"
BACKCHANNEL = "http://keycloak:8080/realms/briefflow"
DISCOVERY_SUFFIX = "/.well-known/openid-configuration"
JWKS_SUFFIX = "/protocol/openid-connect/certs"


def _settings(**overrides: Any) -> Settings:
    return Settings(
        **{
            "database_url": "postgresql+psycopg://unused",
            "oidc_issuer": ISSUER,
            "oidc_backchannel_issuer": None,
            "webhook_ca_file": None,
            **overrides,
        }
    )


@pytest.fixture(scope="module")
def signing_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _document(value: dict[str, Any]) -> httpx.Response:
    return httpx.Response(
        200,
        stream=httpx.ByteStream(json.dumps(value).encode()),
        headers={"Content-Type": "application/json"},
    )


@pytest.mark.parametrize(
    "backchannel",
    [None, BACKCHANNEL, "https://identity.internal.example/private/realm"],
)
def test_routed_keys_verify_only_canonical_tokens(
    signing_key: rsa.RSAPrivateKey, backchannel: str | None
) -> None:
    requests: list[str] = []
    network_issuer = backchannel or ISSUER
    public_key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key()))
    public_key.update(kid="runtime-key", alg="RS256", use="sig")

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        assert "Authorization" not in request.headers
        if str(request.url) == network_issuer + DISCOVERY_SUFFIX:
            return _document({"issuer": ISSUER, "jwks_uri": ISSUER + JWKS_SUFFIX})
        assert str(request.url) == network_issuer + JWKS_SUFFIX
        return _document({"keys": [public_key]})

    verifier = TokenVerifier(
        _settings(oidc_backchannel_issuer=backchannel), transport=httpx.MockTransport(handle)
    )
    payload = {
        "iss": ISSUER,
        "aud": "briefflow-api",
        "sub": "runtime-user",
        "exp": int(time.time()) + 60,
        "typ": "Bearer",
        "azp": "requester-a",
    }

    def token(**claims: Any) -> str:
        return jwt.encode(
            {**payload, **claims}, signing_key, algorithm="RS256", headers={"kid": "runtime-key"}
        )

    try:
        identity = verifier.verify(token())
        assert (identity.issuer, identity.subject) == (ISSUER, "runtime-user")
        for claims in [
            {"iss": BACKCHANNEL},
            {"iss": ISSUER + "/"},
            {"aud": "another-api"},
            {"azp": "unapproved-client"},
        ]:
            with pytest.raises(Problem) as error:
                verifier.verify(token(**claims))
            assert (error.value.status, error.value.code) == (401, "unauthenticated")
        wrong_algorithm = jwt.encode(
            payload,
            "not-the-rsa-key-for-negative-test-only",
            algorithm="HS256",
            headers={"kid": "runtime-key"},
        )
        with pytest.raises(Problem) as error:
            verifier.verify(wrong_algorithm)
        assert error.value.status == 401
        assert requests == [network_issuer + DISCOVERY_SUFFIX, network_issuer + JWKS_SUFFIX]
    finally:
        verifier.close()


@pytest.mark.parametrize(
    ("metadata_issuer", "jwks_uri"),
    [
        (BACKCHANNEL, ISSUER + JWKS_SUFFIX),
        (ISSUER + "/", ISSUER + JWKS_SUFFIX),
        ("https://foreign.example/realm", ISSUER + JWKS_SUFFIX),
        (ISSUER, "https://foreign.example/keys"),
        (ISSUER, BACKCHANNEL + JWKS_SUFFIX),
        (ISSUER, ISSUER.replace("localhost", "localhost.evil.example") + JWKS_SUFFIX),
        (ISSUER, ISSUER + "-other" + JWKS_SUFFIX),
        (ISSUER, ISSUER + "/../other" + JWKS_SUFFIX),
        (ISSUER, ISSUER + "/%2e%2e/other" + JWKS_SUFFIX),
        (ISSUER, ISSUER + JWKS_SUFFIX + "?token=private"),
        (ISSUER, ISSUER + JWKS_SUFFIX + "#fragment"),
        (ISSUER, ISSUER.replace("localhost", "user:private@localhost") + JWKS_SUFFIX),
    ],
)
def test_metadata_cannot_redirect_backchannel_or_leak_to_foreign_urls(
    metadata_issuer: str, jwks_uri: str
) -> None:
    requests: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return _document({"issuer": metadata_issuer, "jwks_uri": jwks_uri})

    verifier = TokenVerifier(
        _settings(oidc_backchannel_issuer=BACKCHANNEL), transport=httpx.MockTransport(handle)
    )
    try:
        with pytest.raises(Problem) as error:
            verifier.warmup()
        assert (error.value.status, error.value.code, error.value.details) == (
            503,
            "temporarily_unavailable",
            [],
        )
        assert requests == [BACKCHANNEL + DISCOVERY_SUFFIX]
    finally:
        verifier.close()


def test_backchannel_discovery_does_not_follow_redirects() -> None:
    requests: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://foreign.example/private"})

    verifier = TokenVerifier(
        _settings(oidc_backchannel_issuer=BACKCHANNEL), transport=httpx.MockTransport(handle)
    )
    try:
        with pytest.raises(Problem) as error:
            verifier.warmup()
        assert error.value.status == 503
        assert requests == [BACKCHANNEL + DISCOVERY_SUFFIX]
    finally:
        verifier.close()


@pytest.mark.parametrize(
    "backchannel",
    [
        "",
        "http://foreign.example/realm",
        "http://keycloak.evil.example/realm",
        "https://user:private@identity.example/realm",
        "https://identity.example/realm?private=1",
        "https://identity.example/realm#fragment",
        "https://identity.example/realm?",
        "https://identity.example/realm#",
        "https://identity.example:0/realm",
        "https://identity.example:99999/realm",
        "https://identity.example/\\realm",
        "https://identity.example/ realm",
    ],
)
def test_invalid_operator_backchannel_is_rejected_before_network(backchannel: str) -> None:
    def unexpected_request(request: httpx.Request) -> httpx.Response:
        pytest.fail("Invalid operator configuration must not perform a request")

    with pytest.raises(ValueError, match="Invalid OIDC"):
        TokenVerifier(
            _settings(oidc_backchannel_issuer=backchannel),
            transport=httpx.MockTransport(unexpected_request),
        )


@pytest.fixture
def tls_receiver(tmp_path: Path) -> Iterator[tuple[str, Path, list[bytes]]]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "loopback-test")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    certificate_file = tmp_path / "receiver.pem"
    key_file = tmp_path / "receiver-key.pem"
    certificate_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    received: list[bytes] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(204)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate_file, key_file)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        yield (
            f"https://127.0.0.1:{server.server_port}/webhooks/briefflow",
            certificate_file,
            received,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_worker_requires_explicit_trust_for_private_https_receiver(
    tls_receiver: tuple[str, Path, list[bytes]],
) -> None:
    url, certificate_file, received = tls_receiver
    claim = Claim(
        delivery_id=uuid4(),
        event_id=uuid4(),
        claim_token=uuid4(),
        attempt_number=1,
        payload=b'{"event":"brief.submitted"}',
        destination_id="local-receiver",
        lease_until=datetime.now(UTC) + timedelta(seconds=30),
    )
    for ca_file in [None, str(certificate_file)]:
        worker = Worker(
            sessionmaker(),
            _settings(
                webhook_url=url,
                webhook_ca_file=ca_file,
                webhook_secret="loopback-test-signing-secret-32-bytes",
            ),
        )
        try:
            outcome = worker.send_claim(claim)
        finally:
            worker.close()
        if ca_file is None:
            assert (outcome.success, outcome.retryable, outcome.error_code) == (
                False,
                True,
                "network_error",
            )
            assert received == []
        else:
            assert outcome.success
            assert outcome.http_status == 204
            assert received == [claim.payload]
