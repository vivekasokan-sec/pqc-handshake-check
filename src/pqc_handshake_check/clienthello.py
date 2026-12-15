"""Build one TLS ClientHello record.

The record version is 0x0301, which RFC 8446 requires on an initial ClientHello.
The handshake legacy_version is 0x0303. supported_versions carries the real offer.
"""

from __future__ import annotations

import secrets
import struct

from pqc_handshake_check.protocol import (
    CIPHER_SUITES,
    EXT_COOKIE,
    EXT_EC_POINT_FORMATS,
    EXT_KEY_SHARE,
    EXT_SERVER_NAME,
    EXT_SIGNATURE_ALGORITHMS,
    EXT_SUPPORTED_GROUPS,
    EXT_SUPPORTED_VERSIONS,
    SIGNATURE_ALGORITHMS,
)


def build_client_hello(
    *,
    groups: tuple[int, ...],
    shares: tuple[tuple[int, bytes], ...],
    versions: tuple[int, ...],
    sni: str | None,
    client_random: bytes | None = None,
    session_id: bytes | None = None,
    cookie: bytes | None = None,
) -> bytes:
    if client_random is None:
        client_random = secrets.token_bytes(32)
    if session_id is None:
        session_id = secrets.token_bytes(32)
    if len(client_random) != 32 or len(session_id) != 32:
        raise ValueError("client random and session id must be 32 bytes")
    if not versions or not groups or not shares:
        raise ValueError("a ClientHello needs versions, groups, and a key share")

    extensions = bytearray()
    if sni is not None:
        extensions += _server_name(sni)
    extensions += _ec_point_formats()
    extensions += _supported_groups(groups)
    extensions += _signature_algorithms()
    extensions += _supported_versions(versions)
    if cookie is not None:
        extensions += _cookie(cookie)
    extensions += _key_share(shares)

    body = bytearray()
    body += struct.pack("!H", 0x0303)
    body += client_random
    body.append(len(session_id))
    body += session_id
    cipher_bytes = b"".join(struct.pack("!H", suite) for suite in CIPHER_SUITES)
    body += struct.pack("!H", len(cipher_bytes))
    body += cipher_bytes
    body += bytes((1, 0))
    body += struct.pack("!H", len(extensions))
    body += extensions

    handshake = bytes((1,)) + len(body).to_bytes(3, "big") + bytes(body)
    # Initial ClientHello records use legacy version 0x0301.
    return bytes((22, 0x03, 0x01)) + struct.pack("!H", len(handshake)) + handshake


def _ext(ext_type: int, payload: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(payload)) + payload


def _server_name(hostname: str) -> bytes:
    encoded = hostname.encode("ascii")
    entry = bytes((0,)) + struct.pack("!H", len(encoded)) + encoded
    return _ext(EXT_SERVER_NAME, struct.pack("!H", len(entry)) + entry)


def _ec_point_formats() -> bytes:
    return _ext(EXT_EC_POINT_FORMATS, bytes((1, 0)))


def _supported_groups(groups: tuple[int, ...]) -> bytes:
    listed = b"".join(struct.pack("!H", group) for group in groups)
    return _ext(EXT_SUPPORTED_GROUPS, struct.pack("!H", len(listed)) + listed)


def _signature_algorithms() -> bytes:
    listed = b"".join(struct.pack("!H", scheme) for scheme in SIGNATURE_ALGORITHMS)
    return _ext(EXT_SIGNATURE_ALGORITHMS, struct.pack("!H", len(listed)) + listed)


def _supported_versions(versions: tuple[int, ...]) -> bytes:
    listed = b"".join(struct.pack("!H", version) for version in versions)
    return _ext(EXT_SUPPORTED_VERSIONS, bytes((len(listed),)) + listed)


def _cookie(cookie: bytes) -> bytes:
    return _ext(EXT_COOKIE, struct.pack("!H", len(cookie)) + cookie)


def _key_share(shares: tuple[tuple[int, bytes], ...]) -> bytes:
    entries = bytearray()
    for group, key_exchange in shares:
        entries += struct.pack("!HH", group, len(key_exchange))
        entries += key_exchange
    return _ext(EXT_KEY_SHARE, struct.pack("!H", len(entries)) + bytes(entries))
