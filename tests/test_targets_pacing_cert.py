from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from pqc_handshake_check.certificate import CertificateParseError, parse_certificate
from pqc_handshake_check.pacing import Pacer
from pqc_handshake_check.targets import TargetError, load_targets, parse_target


def test_targets_good_and_bad() -> None:
    host = parse_target("viveka.lab")
    assert (host.host, host.port, host.sni) == ("viveka.lab", 443, "viveka.lab")
    port = parse_target("viveka.lab:8443")
    assert port.port == 8443
    url = parse_target("https://viveka.lab/ignored")
    assert (url.host, url.port) == ("viveka.lab", 443)
    ipv6 = parse_target("[2001:db8::1]:443")
    assert ipv6.host == "2001:db8::1"
    assert ipv6.sni is None
    assert parse_target("127.0.0.1").sni is None
    idn = parse_target("bücher.invalid")
    assert idn.connect_host == "xn--bcher-kva.invalid"
    assert idn.sni == "xn--bcher-kva.invalid"
    text = "# comment\n\nviveka.lab\nhttps://web.viveka.lab:8443/x\n"
    loaded = load_targets(text)
    assert [item.display for item in loaded] == ["viveka.lab:443", "web.viveka.lab:8443"]
    with pytest.raises(TargetError):
        parse_target("http://viveka.lab")
    with pytest.raises(TargetError):
        parse_target("https://user:secret@viveka.lab/")
    with pytest.raises(TargetError):
        parse_target("viveka.lab:0")
    with pytest.raises(TargetError):
        parse_target("viveka.lab:99999")
    with pytest.raises(TargetError, match="line 2"):
        load_targets("viveka.lab\nbad:port\n")


def test_pacer_waits_between_calls() -> None:
    slept: list[float] = []
    now = {"t": 0.0}

    def clock() -> float:
        return now["t"]

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        now["t"] += seconds

    pacer = Pacer(0.5, sleep=sleep, clock=clock)
    pacer.wait()
    now["t"] += 0.1
    pacer.wait()
    assert slept == [0.4]
    quiet = Pacer(0, sleep=sleep, clock=clock)
    quiet.wait()
    assert slept == [0.4]


def test_certificate_rsa_and_p256_and_garbage() -> None:
    rsa_der = _cert(rsa.generate_private_key(public_exponent=65537, key_size=2048), hashes.SHA256())
    parsed = parse_certificate(rsa_der)
    assert parsed.public_key_type == "RSA"
    assert parsed.public_key_bits == 2048
    assert parsed.signature_algorithm == "sha256WithRSAEncryption"
    assert parsed.signature_oid == "1.2.840.113549.1.1.11"
    assert "fixture.invalid" in parsed.subject
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_parsed = parse_certificate(_cert(ec_key, hashes.SHA256()))
    assert ec_parsed.public_key_type == "EC"
    assert ec_parsed.public_key_bits == 256
    assert ec_parsed.curve == "secp256r1"
    assert "ecdsa-with-SHA256" in ec_parsed.signature_algorithm
    with pytest.raises(CertificateParseError):
        parse_certificate(b"not-a-certificate")


def _cert(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey, algorithm: hashes.HashAlgorithm) -> bytes:
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "fixture.invalid")])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
    )
    return builder.sign(key, algorithm).public_bytes(serialization.Encoding.DER)
