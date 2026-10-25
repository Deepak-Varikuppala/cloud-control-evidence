"""Probe an external endpoint's TLS configuration directly, the way a client would see it.

This is deliberately independent of AWS: it tests what is actually served on the wire,
which is the operating effectiveness of the encryption controls rather than their
configuration.
"""

from __future__ import annotations

import socket
import ssl
import warnings
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

LEGACY_VERSIONS = ("TLSv1", "TLSv1.1")


def _legacy_version(name: str) -> ssl.TLSVersion:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        return {"TLSv1": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1}[name]


@dataclass
class ProbeResult:
    endpoint: str
    reachable: bool
    verified: bool = False
    negotiated_version: str | None = None
    cipher: str | None = None
    subject: str | None = None
    issuer: str | None = None
    not_after: str | None = None
    days_remaining: int | None = None
    legacy_accepted: dict[str, bool | None] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def parse_endpoint(endpoint: str) -> tuple[str, int]:
    host, _, port = endpoint.partition(":")
    return host, int(port) if port else 443


def _name(entries) -> str:
    return ", ".join(f"{k}={v}" for rdn in entries for k, v in rdn)


def _legacy_accepted(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool | None:
    """Does the server complete a handshake when the client offers only this old version?
    None means this machine's OpenSSL cannot offer that version, so it was not tested."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        # Offering a deprecated version is the whole point of this test, so the
        # deprecation warning Python raises for it is expected and suppressed here only.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = version
            ctx.maximum_version = version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return tls.version() is not None
    except ssl.SSLError as err:
        # "no protocols available" means this client could not offer the version at all,
        # which says nothing about the server. Anything else is the server refusing it.
        if "NO_PROTOCOLS_AVAILABLE" in (err.reason or "").upper():
            return None
        return False
    except OSError:
        return False


def probe(
    endpoint: str,
    *,
    now: datetime | None = None,
    timeout: float = 10.0,
    cafile: str | None = None,
    check_legacy: bool = True,
) -> ProbeResult:
    host, port = parse_endpoint(endpoint)
    now = now or datetime.now(timezone.utc)
    result = ProbeResult(endpoint=f"{host}:{port}", reachable=False)
    ctx = ssl.create_default_context(cafile=cafile)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            result.reachable = True
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                result.verified = True
                result.negotiated_version = tls.version()
                result.cipher = tls.cipher()[0] if tls.cipher() else None
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as err:
        result.error = f"Certificate verification failed: {err.verify_message}"
        return result
    except (OSError, ssl.SSLError) as err:
        result.error = f"{type(err).__name__}: {err}"
        return result

    result.subject = _name(cert.get("subject", ()))
    result.issuer = _name(cert.get("issuer", ()))
    expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    result.not_after = expiry.isoformat()
    result.days_remaining = (expiry - now).days
    if check_legacy:
        result.legacy_accepted = {
            name: _legacy_accepted(host, port, _legacy_version(name), timeout)
            for name in LEGACY_VERSIONS
        }
    return result
