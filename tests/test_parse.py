import struct

import pytest

from pqc_handshake_check.parse import (
    ParseError,
    interpret_handshake,
    parse_server_hello,
    split_handshake,
)
from pqc_handshake_check.protocol import HRR_RANDOM


def test_tls13_x25519_server_hello() -> None:
    body = _server_hello(group=29, share=b"\x33" * 32)
    parsed = parse_server_hello(body)
    assert parsed.tls_version == "TLS1.3"
    assert parsed.group == 29
    assert parsed.share_length == 32
    assert parsed.is_hrr is False
    assert parsed.cipher_suite == 0x1301


def test_hybrid_server_share_length() -> None:
    parsed = parse_server_hello(_server_hello(group=4588, share=b"\x44" * 1120))
    assert parsed.group == 4588
    assert parsed.share_length == 1120


def test_hello_retry_names_the_group_and_cookie() -> None:
    parsed = parse_server_hello(_server_hello(group=4587, hrr=True, cookie=b"retry-token"))
    assert parsed.is_hrr is True
    assert parsed.hrr_group == 4587
    assert parsed.group is None
    assert parsed.cookie == b"retry-token"


def test_truncated_server_hello_is_an_error() -> None:
    with pytest.raises(ParseError):
        parse_server_hello(b"\x03\x03\x00")


def test_tls12_flight_yields_curve_and_certificate() -> None:
    der = b"\x30\x03\x01\x02\x03"
    flight = b"".join(
        [
            _handshake(2, _server_hello(version=0x0303, extensions=False)),
            _handshake(11, _certificate_body(der)),
            _handshake(12, _ske(23)),
            _handshake(14, b""),
        ]
    )
    parsed = interpret_handshake(flight)
    assert parsed.server_hello is not None
    assert parsed.server_hello.tls_version == "TLS1.2"
    assert parsed.server_hello.group is None
    assert parsed.ske_group == 23
    assert parsed.certificate_der == der
    assert split_handshake(flight)[-1][0] == 14


def test_bad_hrr_key_share_is_rejected() -> None:
    with pytest.raises(ParseError):
        parse_server_hello(_server_hello(group=4588, hrr=True, hrr_len=4))


def _server_hello(
    *,
    group: int = 29,
    share: bytes = b"",
    version: int = 0x0304,
    hrr: bool = False,
    cookie: bytes | None = None,
    extensions: bool = True,
    hrr_len: int | None = None,
) -> bytes:
    random = HRR_RANDOM if hrr else b"\x11" * 32
    session = b"\x22" * 32
    body = struct.pack("!H", 0x0303) + random + bytes((32,)) + session
    body += struct.pack("!HB", 0x1301, 0)
    if not extensions:
        return body
    exts = struct.pack("!HHH", 43, 2, version)
    if hrr:
        payload = struct.pack("!H", group)
        if hrr_len is not None:
            payload = payload + b"\x00" * (hrr_len - len(payload))
        exts += struct.pack("!HH", 51, len(payload)) + payload
    else:
        key = struct.pack("!HH", group, len(share)) + share
        exts += struct.pack("!HH", 51, len(key)) + key
    if cookie is not None:
        encoded = struct.pack("!H", len(cookie)) + cookie
        exts += struct.pack("!HH", 44, len(encoded)) + encoded
    return body + struct.pack("!H", len(exts)) + exts


def _certificate_body(der: bytes) -> bytes:
    cert = len(der).to_bytes(3, "big") + der
    return len(cert).to_bytes(3, "big") + cert


def _ske(group: int) -> bytes:
    point = b"\x04" + b"\x01" * 32
    return bytes((3,)) + struct.pack("!H", group) + bytes((len(point),)) + point


def _handshake(msg_type: int, body: bytes) -> bytes:
    return bytes((msg_type,)) + len(body).to_bytes(3, "big") + body
