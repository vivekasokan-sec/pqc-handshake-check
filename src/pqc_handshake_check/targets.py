"""Parse host[:port] and https URLs. Credentials and non-https schemes are rejected."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse


class TargetError(Exception):
    pass


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    connect_host: str
    sni: str | None

    @property
    def display(self) -> str:
        if ":" in self.host:
            return f"[{self.host}]:{self.port}"
        return f"{self.host}:{self.port}"


def parse_target(text: str) -> Target:
    raw = text.strip()
    if not raw or raw.startswith("#"):
        raise TargetError("empty target")
    if "://" in raw:
        return _from_url(raw)
    if raw.startswith("["):
        return _from_bracket(raw)
    if raw.count(":") == 1:
        host, port_text = raw.rsplit(":", 1)
        return _make(host, _port(port_text))
    if raw.count(":") > 1:
        return _make(raw, 443)
    return _make(raw, 443)


def load_targets(text: str) -> list[Target]:
    found: list[Target] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            found.append(parse_target(stripped))
        except TargetError as exc:
            raise TargetError(f"line {number}: {exc}") from exc
    return found


def with_sni(target: Target, sni: str) -> Target:
    encoded = _sni_name(sni)
    return Target(
        host=target.host,
        port=target.port,
        connect_host=target.connect_host,
        sni=encoded,
    )


def _from_url(raw: str) -> Target:
    parsed = urlparse(raw)
    if parsed.scheme != "https":
        raise TargetError("only https URLs are accepted; the check is TLS, not HTTP")
    if parsed.username or parsed.password:
        raise TargetError("credentials are not accepted")
    if parsed.hostname is None:
        raise TargetError("URL has no host")
    port = 443 if parsed.port is None else parsed.port
    return _make(parsed.hostname, port)


def _from_bracket(raw: str) -> Target:
    end = raw.find("]")
    if end < 0:
        raise TargetError("unclosed IPv6 bracket")
    host = raw[1:end]
    rest = raw[end + 1 :]
    if rest == "":
        return _make(host, 443)
    if not rest.startswith(":"):
        raise TargetError("junk after IPv6 address")
    return _make(host, _port(rest[1:]))


def _make(host: str, port: int) -> Target:
    if not host or any(char.isspace() for char in host):
        raise TargetError("empty host")
    if not 1 <= port <= 65535:
        raise TargetError(f"port {port} is out of range")
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        return Target(host=host, port=port, connect_host=host, sni=None)
    try:
        connect = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetError("host is not a valid domain name") from exc
    return Target(host=host, port=port, connect_host=connect, sni=connect)


def _sni_name(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetError("SNI is not a valid domain name") from exc


def _port(text: str) -> int:
    if not text.isdigit():
        raise TargetError(f"bad port {text!r}")
    return int(text)
