"""Shared result types. The verdict function consumes ProbeView and nothing else."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Outcome(Enum):
    SELECTED = "selected"
    REJECTED = "rejected"
    TIMEOUT = "timeout"
    UNREACHABLE = "unreachable"
    CLOSED = "closed"
    HRR_UNANSWERED = "hrr-unanswered"
    ERROR = "error"
    NOT_RUN = "not-run"


@dataclass(frozen=True)
class ProbeView:
    outcome: Outcome
    tls_version: str | None = None
    group: int | None = None
    hello_retry_request: bool = False
    hrr_group: int | None = None
    alert: int | None = None
    share_length: int | None = None
    cipher_suite: int | None = None
    error: str | None = None
    certificate_der: bytes | None = None


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    level: str
    message: str


@dataclass(frozen=True)
class Decision:
    verdict: str
    rules: tuple[RuleHit, ...]
    tls_version: str | None
    negotiated_group: int | None
    pq_group: int | None
    hello_retry_request: bool
    notes: tuple[str, ...]


@dataclass(frozen=True)
class CertificateInfo:
    signature_algorithm: str
    signature_oid: str
    public_key_type: str
    public_key_bits: int | None
    curve: str | None
    subject: str


@dataclass(frozen=True)
class EndpointResult:
    host: str
    port: int
    display: str
    decision: Decision
    certificate: CertificateInfo | None
    certificate_error: str | None
    probes: tuple[tuple[str, ProbeView], ...]
