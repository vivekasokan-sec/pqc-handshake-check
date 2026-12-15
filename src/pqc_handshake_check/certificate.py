"""Read the certificate the endpoint presents.

The TLS 1.3 certificate is encrypted, so it is fetched with a second,
ordinary handshake through the platform TLS stack. Trust is not checked:
this tool reports the key exchange, it does not decide whether the
certificate is authentic. A self-signed lab certificate is still reported.
"""

from __future__ import annotations

import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from pqc_handshake_check.models import CertificateInfo
from pqc_handshake_check.targets import Target

_SIGNATURE_NAMES: dict[str, str] = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}


class CertificateParseError(Exception):
    pass


def parse_certificate(der: bytes) -> CertificateInfo:
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError as exc:
        raise CertificateParseError("certificate could not be parsed") from exc
    oid = cert.signature_algorithm_oid.dotted_string
    name = _SIGNATURE_NAMES.get(oid, oid)
    hash_alg = cert.signature_hash_algorithm
    if oid == "1.2.840.113549.1.1.10" and hash_alg is not None:
        name = f"rsa-pss-{hash_alg.name}"
    key_type, bits, curve = _public_key(cert.public_key())
    return CertificateInfo(
        signature_algorithm=name,
        signature_oid=oid,
        public_key_type=key_type,
        public_key_bits=bits,
        curve=curve,
        subject=cert.subject.rfc4514_string(),
    )


def fetch_certificate(target: Target, timeout: float) -> tuple[CertificateInfo | None, str | None]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # CERT_NONE is intentional. This handshake only inspects the certificate
    # the peer presented (signature algorithm and key size). It does not
    # authenticate the peer, so hostname checks are off as well.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((target.connect_host, target.port), timeout) as raw:
            raw.settimeout(timeout)
            with context.wrap_socket(raw, server_hostname=target.sni) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as exc:
        return None, _short(exc)
    if not der:
        return None, "peer sent no certificate"
    try:
        return parse_certificate(der), None
    except CertificateParseError as exc:
        return None, str(exc)


def _public_key(key: object) -> tuple[str, int | None, str | None]:
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.key_size, key.curve.name
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, None
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 448, None
    return type(key).__name__, None, None


def _short(exc: BaseException) -> str:
    text = str(exc).strip() or exc.__class__.__name__
    return text[:200]
