"""Run the preference probe, and the capability probe when the first answer is not PQ."""

from __future__ import annotations

from dataclasses import dataclass, replace

from pqc_handshake_check.certificate import (
    CertificateParseError,
    fetch_certificate,
    parse_certificate,
)
from pqc_handshake_check.groups import group_by_name, group_name, is_current_pq, server_share_length
from pqc_handshake_check.models import CertificateInfo, EndpointResult, Outcome, ProbeView
from pqc_handshake_check.pacing import Pacer
from pqc_handshake_check.probe import Offer, run_probe
from pqc_handshake_check.targets import Target
from pqc_handshake_check.verdict import decide


def _code(name: str) -> int:
    return group_by_name(name).code


PREFERENCE = Offer(
    name="preference",
    groups=(
        _code("X25519MLKEM768"),
        _code("SecP256r1MLKEM768"),
        _code("SecP384r1MLKEM1024"),
        _code("x25519"),
        _code("secp256r1"),
        _code("secp384r1"),
    ),
    key_shares=(_code("X25519MLKEM768"), _code("x25519")),
    versions=(0x0304, 0x0303),
)

CAPABILITY = Offer(
    name="capability",
    groups=(
        _code("X25519MLKEM768"),
        _code("SecP256r1MLKEM768"),
        _code("SecP384r1MLKEM1024"),
        _code("MLKEM768"),
        _code("MLKEM1024"),
        _code("MLKEM512"),
    ),
    key_shares=(_code("X25519MLKEM768"),),
    versions=(0x0304,),
)

CLASSICAL = Offer(
    name="classical",
    groups=(_code("x25519"), _code("secp256r1"), _code("secp384r1")),
    key_shares=(_code("x25519"), _code("secp256r1")),
    versions=(0x0304, 0x0303),
)


@dataclass(frozen=True)
class ScanOptions:
    timeout: float = 5.0
    delay_s: float = 0.5
    fetch_cert: bool = True
    strict: bool = False
    require_hybrid: bool = False


def assess_target(target: Target, options: ScanOptions, pacer: Pacer) -> EndpointResult:
    preference = run_probe(target, PREFERENCE, options.timeout, pacer)
    if preference.outcome is Outcome.SELECTED and is_current_pq(preference.group):
        capability = ProbeView(outcome=Outcome.NOT_RUN)
        classical = ProbeView(outcome=Outcome.NOT_RUN)
    else:
        capability = run_probe(target, CAPABILITY, options.timeout, pacer)
        if _needs_classical_fallback(preference, capability):
            classical = run_probe(target, CLASSICAL, options.timeout, pacer)
        else:
            classical = ProbeView(outcome=Outcome.NOT_RUN)
    decision = decide(
        preference,
        capability,
        classical,
        strict=options.strict,
        require_hybrid=options.require_hybrid,
    )
    notes = list(decision.notes)
    for probe in (preference, capability, classical):
        note = share_length_note(probe)
        if note is not None:
            notes.append(note)
    decision = replace(decision, notes=tuple(notes))
    certificate, certificate_error = _certificate(target, options, pacer, preference, capability, classical)
    return EndpointResult(
        host=target.host,
        port=target.port,
        display=target.display,
        decision=decision,
        certificate=certificate,
        certificate_error=certificate_error,
        probes=(
            ("preference", preference),
            ("capability", capability),
            ("classical", classical),
        ),
    )


def share_length_note(probe: ProbeView) -> str | None:
    if probe.outcome is not Outcome.SELECTED or probe.group is None or probe.share_length is None:
        return None
    expected = server_share_length(probe.group)
    if expected is None or expected == probe.share_length:
        return None
    return f"{group_name(probe.group)} server share is {probe.share_length} bytes; the spec length is {expected}"


def _needs_classical_fallback(preference: ProbeView, capability: ProbeView) -> bool:
    if preference.outcome is Outcome.SELECTED and is_current_pq(preference.group):
        return False
    if capability.outcome is Outcome.SELECTED and is_current_pq(capability.group):
        return False
    if capability.outcome is Outcome.HRR_UNANSWERED and is_current_pq(capability.hrr_group):
        return False
    dropped = {Outcome.TIMEOUT, Outcome.CLOSED}
    return preference.outcome in dropped and capability.outcome in dropped | {
        Outcome.REJECTED,
        Outcome.ERROR,
    }


def _certificate(
    target: Target,
    options: ScanOptions,
    pacer: Pacer,
    preference: ProbeView,
    capability: ProbeView,
    classical: ProbeView,
) -> tuple[CertificateInfo | None, str | None]:
    parse_error: str | None = None
    for probe in (preference, capability, classical):
        if not probe.certificate_der:
            continue
        try:
            return parse_certificate(probe.certificate_der), None
        except CertificateParseError as exc:
            parse_error = str(exc)
    if not options.fetch_cert or preference.outcome is Outcome.UNREACHABLE:
        return None, parse_error
    pacer.wait()
    info, error = fetch_certificate(target, options.timeout)
    if info is not None:
        return info, None
    return None, error or parse_error
