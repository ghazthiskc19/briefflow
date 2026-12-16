"""Provision a private local CA and a receiver certificate without rotating existing keys."""

from __future__ import annotations

import ipaddress
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _write(path: Path, content: bytes, mode: int) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(content)
    if os.name != "nt":
        temporary.chmod(mode)
    temporary.replace(path)


def ensure_certificates(directory: Path) -> None:
    directory.mkdir(exist_ok=True)
    if os.name != "nt":
        directory.chmod(0o700)
    names = ("ca.pem", "ca-key.pem", "receiver.pem", "receiver-key.pem")
    present = [(directory / name).exists() for name in names]
    if any(present):
        if not all(present):
            raise ValueError("Incomplete local certificates; refusing to replace private keys.")
        ca = x509.load_pem_x509_certificate((directory / "ca.pem").read_bytes())
        receiver = x509.load_pem_x509_certificate((directory / "receiver.pem").read_bytes())
        key = serialization.load_pem_private_key(
            (directory / "receiver-key.pem").read_bytes(), password=None
        )
        ca_key = serialization.load_pem_private_key(
            (directory / "ca-key.pem").read_bytes(), password=None
        )
        receiver.verify_directly_issued_by(ca)
        ca.verify_directly_issued_by(ca)
        expected = x509.SubjectAlternativeName(
            [
                x509.DNSName("receiver"),
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]
        )
        now = datetime.now(UTC)
        encoding = serialization.Encoding.DER
        public_format = serialization.PublicFormat.SubjectPublicKeyInfo
        if (
            not ca.not_valid_before_utc <= now < ca.not_valid_after_utc
            or not receiver.not_valid_before_utc <= now < receiver.not_valid_after_utc
            or receiver.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            != expected
            or not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or key.public_key().public_bytes(encoding, public_format)
            != receiver.public_key().public_bytes(encoding, public_format)
            or ca_key.public_key().public_bytes(encoding, public_format)
            != ca.public_key().public_bytes(encoding, public_format)
        ):
            raise ValueError("Invalid local certificates; refusing to replace existing keys.")
        return
    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "BriefFlow private local CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    receiver_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    receiver = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "receiver")]))
        .issuer_name(ca.subject)
        .public_key(receiver_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("receiver"),
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    _write(
        directory / "ca-key.pem",
        ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        0o600,
    )
    _write(directory / "ca.pem", ca.public_bytes(serialization.Encoding.PEM), 0o444)
    # Read-only bind mounts must be readable by the unprivileged image UID. The host
    # parent directory is 0700, and only this leaf key (never the CA key) is mounted.
    _write(
        directory / "receiver-key.pem",
        receiver_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        0o444,
    )
    _write(directory / "receiver.pem", receiver.public_bytes(serialization.Encoding.PEM), 0o444)
