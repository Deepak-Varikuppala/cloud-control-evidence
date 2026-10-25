"""The TLS probe is tested against a real TLS server running on localhost, with a
certificate generated for the test, so the handshake code is exercised for real."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
from datetime import timedelta
from functools import partial

import pytest
from conftest import days_ago, days_ahead
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from cce.checks import crypto as crypto_checks
from cce.models import Status
from cce.tls_probe import parse_endpoint, probe


def _write_cert(tmp_path, not_after):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(days_ago(1))
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@pytest.fixture
def tls_server(tmp_path):
    servers = []

    def start(not_after):
        cert_path, key_path = _write_cert(tmp_path, not_after)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert_path, key_path)
        sock = socket.create_server(("127.0.0.1", 0))
        sock.settimeout(0.5)
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    conn, _ = sock.accept()
                except OSError:
                    continue
                try:
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except (ssl.SSLError, OSError):
                    conn.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        servers.append((stop, sock, thread))
        return f"localhost:{sock.getsockname()[1]}", str(cert_path)

    yield start
    for stop, sock, thread in servers:
        stop.set()
        thread.join(timeout=2)
        sock.close()


def test_parse_endpoint():
    assert parse_endpoint("example.com") == ("example.com", 443)
    assert parse_endpoint("example.com:8443") == ("example.com", 8443)


def test_trusted_modern_endpoint(tls_server):
    endpoint, ca = tls_server(days_ahead(90))
    r = probe(endpoint, cafile=ca)
    assert r.reachable and r.verified, r.error
    assert r.negotiated_version in ("TLSv1.2", "TLSv1.3")
    assert 88 <= r.days_remaining <= 90
    assert "localhost" in r.subject
    # The server refuses old versions; None means this machine could not even offer them.
    assert all(v in (False, None) for v in r.legacy_accepted.values())


def test_untrusted_certificate_fails_verification(tls_server):
    endpoint, _ = tls_server(days_ahead(90))
    r = probe(endpoint)  # system trust store only
    assert r.reachable and not r.verified
    assert r.error.startswith("Certificate verification failed")


def test_unreachable_endpoint():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    r = probe(f"127.0.0.1:{port}", timeout=2)
    assert not r.reachable and r.error


def test_endpoint_control_flags_certificate_near_expiry(tls_server, make_ctx, check, monkeypatch):
    endpoint, ca = tls_server(days_ahead(10))
    monkeypatch.setattr(crypto_checks, "probe", partial(probe, cafile=ca))
    ctx = make_ctx()
    ctx.endpoints = [endpoint]
    out = check("CRY-05", ctx)
    assert out.status is Status.FAIL
    assert "certificate expires in" in out.exceptions[0].detail


def test_endpoint_control_passes_healthy_endpoint(tls_server, make_ctx, check, monkeypatch):
    endpoint, ca = tls_server(days_ahead(200) + timedelta(hours=1))
    monkeypatch.setattr(crypto_checks, "probe", partial(probe, cafile=ca))
    ctx = make_ctx()
    ctx.endpoints = [endpoint]
    out = check("CRY-05", ctx)
    assert out.status is Status.PASS, out.exceptions
