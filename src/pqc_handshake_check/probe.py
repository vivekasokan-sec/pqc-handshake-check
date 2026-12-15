"""Send one ClientHello and record the cleartext result.

One HelloRetryRequest is followed when the requested group can be built.
A second HelloRetryRequest is not chased. The TCP connection is closed
after the cleartext flight; TLS 1.3 would encrypt the rest, and this tool
does not derive handshake keys.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass

from pqc_handshake_check.clienthello import build_client_hello
from pqc_handshake_check.keyshare import UnsupportedShare, build_share, can_build_share
from pqc_handshake_check.models import Outcome, ProbeView
from pqc_handshake_check.pacing import Pacer
from pqc_handshake_check.parse import FlightView, ParseError, interpret_handshake
from pqc_handshake_check.protocol import (
    CONTENT_ALERT,
    CONTENT_APPLICATION_DATA,
    CONTENT_CHANGE_CIPHER_SPEC,
    CONTENT_HANDSHAKE,
    MAX_HANDSHAKE,
    MAX_RECORD,
)
from pqc_handshake_check.targets import Target


class _Closed(Exception):
    pass


@dataclass(frozen=True)
class Offer:
    name: str
    groups: tuple[int, ...]
    key_shares: tuple[int, ...]
    versions: tuple[int, ...]


def run_probe(target: Target, offer: Offer, timeout: float, pacer: Pacer) -> ProbeView:
    pacer.wait()
    try:
        shares = tuple((code, build_share(code)) for code in offer.key_shares)
    except UnsupportedShare as exc:
        return ProbeView(outcome=Outcome.ERROR, error=f"cannot build a key share for {exc.code}")
    client_random, session_id, record = _hello(target, offer, shares, cookie=None)
    try:
        sock = socket.create_connection((target.connect_host, target.port), timeout)
    except OSError as exc:
        return ProbeView(outcome=Outcome.UNREACHABLE, error=_short(exc))
    try:
        sock.settimeout(timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return _on_socket(
            sock,
            target,
            offer,
            record,
            client_random=client_random,
            session_id=session_id,
            retry_allowed=True,
        )
    except TimeoutError:
        return ProbeView(outcome=Outcome.TIMEOUT)
    except _Closed:
        return ProbeView(outcome=Outcome.CLOSED)
    except ParseError as exc:
        return ProbeView(outcome=Outcome.ERROR, error=str(exc))
    finally:
        sock.close()


def _hello(
    target: Target,
    offer: Offer,
    shares: tuple[tuple[int, bytes], ...],
    cookie: bytes | None,
    client_random: bytes | None = None,
    session_id: bytes | None = None,
) -> tuple[bytes, bytes, bytes]:
    record = build_client_hello(
        groups=offer.groups,
        shares=shares,
        versions=offer.versions,
        sni=target.sni,
        client_random=client_random,
        session_id=session_id,
        cookie=cookie,
    )
    # Random and session id sit at fixed offsets in the record we just built.
    # Re-read them so a retry can echo the same ClientHello identity.
    used_random = record[11:43]
    session_len = record[43]
    used_session = record[44 : 44 + session_len]
    return used_random, used_session, record


def _on_socket(
    sock: socket.socket,
    target: Target,
    offer: Offer,
    record: bytes,
    *,
    client_random: bytes,
    session_id: bytes,
    retry_allowed: bool,
    prior_hrr: int | None = None,
) -> ProbeView:
    try:
        sock.sendall(record)
        flight = _read_interpreted(sock)
    except TimeoutError:
        return _failed(Outcome.TIMEOUT, prior_hrr)
    except _Closed:
        return _failed(Outcome.CLOSED, prior_hrr)
    except OSError as exc:
        return _failed(Outcome.CLOSED, prior_hrr, error=_short(exc))
    view = _view_from_flight(flight, prior_hrr)
    hello = flight.server_hello
    if hello is None or not hello.is_hrr:
        return view
    if not retry_allowed:
        return ProbeView(
            outcome=Outcome.ERROR,
            tls_version=hello.tls_version,
            hello_retry_request=True,
            hrr_group=hello.hrr_group if hello.hrr_group is not None else prior_hrr,
            cipher_suite=hello.cipher_suite,
            error="second HelloRetryRequest",
        )
    if hello.hrr_group is None or not can_build_share(hello.hrr_group):
        return ProbeView(
            outcome=Outcome.HRR_UNANSWERED if hello.hrr_group is not None else Outcome.ERROR,
            tls_version=hello.tls_version,
            hello_retry_request=True,
            hrr_group=hello.hrr_group,
            cipher_suite=hello.cipher_suite,
            error=None if hello.hrr_group is not None else "HelloRetryRequest did not name a group",
        )
    try:
        share = build_share(hello.hrr_group)
    except UnsupportedShare as exc:
        return ProbeView(
            outcome=Outcome.HRR_UNANSWERED,
            tls_version=hello.tls_version,
            hello_retry_request=True,
            hrr_group=hello.hrr_group,
            error=str(exc),
        )
    _random, _session, second = _hello(
        target,
        offer,
        ((hello.hrr_group, share),),
        cookie=hello.cookie,
        client_random=client_random,
        session_id=session_id,
    )
    # Same connection. RFC 8446 requires the second ClientHello on this flight,
    # so this retry is not paced as a new handshake.
    return _on_socket(
        sock,
        target,
        offer,
        second,
        client_random=client_random,
        session_id=session_id,
        retry_allowed=False,
        prior_hrr=hello.hrr_group,
    )


def _view_from_flight(flight: FlightView, prior_hrr: int | None) -> ProbeView:
    if flight.server_hello is None:
        if flight.alert_level == 2 and flight.alert_description is not None:
            return ProbeView(
                outcome=Outcome.REJECTED,
                alert=flight.alert_description,
                hello_retry_request=prior_hrr is not None,
                hrr_group=prior_hrr,
            )
        if flight.alert_description is not None:
            return ProbeView(
                outcome=Outcome.ERROR,
                alert=flight.alert_description,
                error="alert before server hello",
                hello_retry_request=prior_hrr is not None,
                hrr_group=prior_hrr,
            )
        return _failed(Outcome.ERROR, prior_hrr, error="no server hello")
    hello = flight.server_hello
    if hello.is_hrr:
        return ProbeView(
            outcome=Outcome.HRR_UNANSWERED,
            tls_version=hello.tls_version,
            hello_retry_request=True,
            hrr_group=hello.hrr_group,
            cipher_suite=hello.cipher_suite,
        )
    group = hello.group if hello.group is not None else flight.ske_group
    return ProbeView(
        outcome=Outcome.SELECTED,
        tls_version=hello.tls_version,
        group=group,
        hello_retry_request=prior_hrr is not None,
        hrr_group=prior_hrr,
        share_length=hello.share_length,
        cipher_suite=hello.cipher_suite,
        certificate_der=flight.certificate_der,
    )


def _failed(outcome: Outcome, prior_hrr: int | None, error: str | None = None) -> ProbeView:
    return ProbeView(
        outcome=outcome,
        hello_retry_request=prior_hrr is not None,
        hrr_group=prior_hrr,
        error=error,
    )


def _short(exc: BaseException) -> str:
    text = str(exc).strip() or exc.__class__.__name__
    return text[:200]


def _read_interpreted(sock: socket.socket) -> FlightView:
    try:
        handshake, level, description = _read_flight(sock)
    except TimeoutError:
        raise
    except OSError as exc:
        raise _Closed() from exc
    return interpret_handshake(handshake, alert_level=level, alert_description=description)


def _read_flight(sock: socket.socket) -> tuple[bytes, int | None, int | None]:
    handshake = bytearray()
    alert_level: int | None = None
    alert_description: int | None = None
    saw_terminal = False
    for _ in range(32):
        if saw_terminal:
            break
        try:
            header = _read_exact(sock, 5)
        except TimeoutError:
            if handshake or alert_description is not None:
                break
            raise
        except _Closed:
            if handshake or alert_description is not None:
                break
            raise
        content_type = header[0]
        length = int.from_bytes(header[3:5], "big")
        if length > MAX_RECORD:
            raise ParseError("record too large")
        payload = _read_exact(sock, length)
        if content_type == CONTENT_CHANGE_CIPHER_SPEC:
            continue
        if content_type == CONTENT_APPLICATION_DATA:
            break
        if content_type == CONTENT_ALERT:
            if len(payload) < 2:
                raise ParseError("truncated alert")
            alert_level = payload[0]
            alert_description = payload[1]
            if alert_level == 2:
                break
            continue
        if content_type != CONTENT_HANDSHAKE:
            continue
        if len(handshake) + len(payload) > MAX_HANDSHAKE:
            raise ParseError("handshake too large")
        handshake += payload
        view = interpret_handshake(bytes(handshake))
        hello = view.server_hello
        if hello is not None and (hello.tls_version == "TLS1.3" or hello.is_hrr):
            saw_terminal = True
        if _saw_server_hello_done(bytes(handshake)):
            saw_terminal = True
    return bytes(handshake), alert_level, alert_description


def _saw_server_hello_done(handshake: bytes) -> bool:
    offset = 0
    while offset + 4 <= len(handshake):
        msg_type = handshake[offset]
        length = int.from_bytes(handshake[offset + 1 : offset + 4], "big")
        if offset + 4 + length > len(handshake):
            return False
        if msg_type == 14:
            return True
        offset += 4 + length
    return False


def _read_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise _Closed()
        buf += chunk
    return bytes(buf)
