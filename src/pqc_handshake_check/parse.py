"""Parse the cleartext part of a server flight.

TLS 1.3 encrypts everything after ServerHello. This parser stops at that
boundary: ServerHello, HelloRetryRequest, a TLS 1.2 certificate, and the
named group inside a TLS 1.2 ServerKeyExchange.
"""

from __future__ import annotations

from dataclasses import dataclass

from pqc_handshake_check.protocol import (
    EXT_COOKIE,
    EXT_KEY_SHARE,
    EXT_SUPPORTED_VERSIONS,
    HRR_RANDOM,
    HS_CERTIFICATE,
    HS_SERVER_HELLO,
    HS_SERVER_KEY_EXCHANGE,
    MAX_EXTENSIONS,
    version_name,
)


class ParseError(Exception):
    pass


class Buffer:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._i = 0

    def remaining(self) -> int:
        return len(self._data) - self._i

    def take(self, count: int) -> bytes:
        if count < 0 or self._i + count > len(self._data):
            raise ParseError("truncated handshake")
        chunk = self._data[self._i : self._i + count]
        self._i += count
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")


def parse_extension_list(data: bytes) -> list[tuple[int, bytes]]:
    buf = Buffer(data)
    found: list[tuple[int, bytes]] = []
    while buf.remaining():
        ext_type = buf.u16()
        length = buf.u16()
        found.append((ext_type, buf.take(length)))
        if len(found) > MAX_EXTENSIONS:
            raise ParseError("too many extensions")
    return found


@dataclass(frozen=True)
class ServerHelloView:
    tls_version: str
    is_hrr: bool
    group: int | None
    share_length: int | None
    hrr_group: int | None
    cipher_suite: int
    cookie: bytes | None


@dataclass(frozen=True)
class FlightView:
    server_hello: ServerHelloView | None
    certificate_der: bytes | None
    ske_group: int | None
    alert_level: int | None = None
    alert_description: int | None = None


def split_handshake(data: bytes) -> list[tuple[int, bytes]]:
    messages: list[tuple[int, bytes]] = []
    offset = 0
    while offset + 4 <= len(data):
        msg_type = data[offset]
        length = int.from_bytes(data[offset + 1 : offset + 4], "big")
        end = offset + 4 + length
        if end > len(data):
            break
        messages.append((msg_type, data[offset + 4 : end]))
        offset = end
        if len(messages) > 32:
            raise ParseError("too many handshake messages")
    return messages


def parse_server_hello(body: bytes) -> ServerHelloView:
    buf = Buffer(body)
    legacy = buf.u16()
    random = buf.take(32)
    session_len = buf.u8()
    if session_len > 32:
        raise ParseError("session id too long")
    buf.take(session_len)
    cipher = buf.u16()
    _compression = buf.u8()
    is_hrr = random == HRR_RANDOM
    version = version_name(legacy)
    group: int | None = None
    share_length: int | None = None
    hrr_group: int | None = None
    cookie: bytes | None = None
    if buf.remaining():
        ext_len = buf.u16()
        extensions = parse_extension_list(buf.take(ext_len))
        if buf.remaining():
            raise ParseError("trailing server hello")
        for ext_type, payload in extensions:
            if ext_type == EXT_SUPPORTED_VERSIONS:
                if len(payload) != 2:
                    raise ParseError("bad supported_versions")
                version = version_name(int.from_bytes(payload, "big"))
            elif ext_type == EXT_KEY_SHARE:
                group, share_length, hrr_group = _parse_key_share(payload, is_hrr=is_hrr)
            elif ext_type == EXT_COOKIE:
                cookie = _parse_cookie(payload)
    return ServerHelloView(
        tls_version=version,
        is_hrr=is_hrr,
        group=group,
        share_length=share_length,
        hrr_group=hrr_group,
        cipher_suite=cipher,
        cookie=cookie,
    )


def _parse_key_share(payload: bytes, *, is_hrr: bool) -> tuple[int | None, int | None, int | None]:
    if is_hrr:
        if len(payload) != 2:
            raise ParseError("bad hello retry key_share")
        return None, None, int.from_bytes(payload, "big")
    buf = Buffer(payload)
    group = buf.u16()
    length = buf.u16()
    buf.take(length)
    if buf.remaining():
        raise ParseError("trailing key share")
    return group, length, None


def _parse_cookie(payload: bytes) -> bytes:
    buf = Buffer(payload)
    length = buf.u16()
    cookie = buf.take(length)
    if buf.remaining():
        raise ParseError("trailing cookie")
    return cookie


def parse_tls12_certificate(body: bytes) -> bytes | None:
    buf = Buffer(body)
    list_len = buf.u24()
    certs = buf.take(list_len)
    if buf.remaining():
        raise ParseError("trailing certificate list")
    if list_len == 0:
        return None
    inner = Buffer(certs)
    cert_len = inner.u24()
    return inner.take(cert_len)


def parse_ecdhe_named_group(body: bytes) -> int | None:
    """Return the named group from a TLS 1.2 ECDHE ServerKeyExchange, if present."""
    if len(body) < 4 or body[0] != 3:
        return None
    return int.from_bytes(body[1:3], "big")


def interpret_handshake(
    handshake: bytes,
    *,
    alert_level: int | None = None,
    alert_description: int | None = None,
) -> FlightView:
    certificate: bytes | None = None
    ske_group: int | None = None
    server_hello: ServerHelloView | None = None
    for msg_type, body in split_handshake(handshake):
        if msg_type == HS_SERVER_HELLO and server_hello is None:
            server_hello = parse_server_hello(body)
        elif (
            msg_type == HS_CERTIFICATE
            and certificate is None
            and server_hello is not None
            and server_hello.tls_version != "TLS1.3"
        ):
            certificate = parse_tls12_certificate(body)
        elif msg_type == HS_SERVER_KEY_EXCHANGE and server_hello is not None and server_hello.tls_version != "TLS1.3":
            ske_group = parse_ecdhe_named_group(body)
    return FlightView(
        server_hello=server_hello,
        certificate_der=certificate,
        ske_group=ske_group,
        alert_level=alert_level,
        alert_description=alert_description,
    )
