"""Turn probe observations into a readiness verdict.

classical-only is reported only when the browser-like probe itself negotiated
a classical (or legacy) handshake and the post-quantum probe was explicitly
rejected. A timeout, an internal_error, or a HelloRetryRequest that named a
current group but was not completed does not become classical-only.
"""

from __future__ import annotations

from dataclasses import dataclass

from pqc_handshake_check.groups import GroupKind, classify, group_name, is_current_pq
from pqc_handshake_check.models import Decision, Outcome, ProbeView, RuleHit
from pqc_handshake_check.protocol import LEGACY_TLS_VERSIONS, REJECTION_ALERTS, alert_name

NOT_RUN = ProbeView(outcome=Outcome.NOT_RUN)

NOTE_BIG_HELLO = (
    "a smaller classical ClientHello completed, but the browser-like ClientHello did not; "
    "not reported as classical-only"
)
_HRR_INCOMPLETE = "HelloRetryRequest named a current post-quantum group but the follow-up did not complete"


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    name: str
    short: str
    full: str
    default_level: str
    help_text: str


RULES: dict[str, RuleSpec] = {
    "PQ-KE-001": RuleSpec(
        rule_id="PQ-KE-001",
        name="no-current-pq-key-exchange",
        short="No current post-quantum or hybrid key exchange",
        full=(
            "The endpoint negotiated TLS without a current post-quantum or hybrid group, "
            "or it negotiated TLS 1.2. TLS 1.2 has no key_share and cannot select the "
            "RFC 10024 groups. This is a migration finding. It does not mean the classical "
            "group is already broken."
        ),
        default_level="warning",
        help_text=(
            "Offer X25519MLKEM768 (or another RFC 10024 group) and let the server select it "
            "for TLS 1.3. Re-check only hosts you are authorized to assess. "
            "See RFC 10024 and NIST IR 8547."
        ),
    ),
    "PQ-KE-002": RuleSpec(
        rule_id="PQ-KE-002",
        name="pq-capable-not-preferred",
        short="Post-quantum group supported but not selected",
        full=(
            "A ClientHello offering only current post-quantum and hybrid groups negotiated "
            "one, but a ClientHello that also offered a classical key share did not. "
            "A browser that offers both still gets the classical group."
        ),
        default_level="note",
        help_text=(
            "Put a current hybrid group ahead of the classical groups in the server "
            "preference list, and send a key share for it."
        ),
    ),
    "PQ-KE-003": RuleSpec(
        rule_id="PQ-KE-003",
        name="obsolete-kyber-draft",
        short="Obsolete pre-standard Kyber group selected",
        full=(
            "The server selected X25519Kyber768Draft00 (25497) or "
            "SecP256r1Kyber768Draft00 (25498). IANA marks both Recommended D. "
            "RFC 10024 obsoletes them."
        ),
        default_level="warning",
        help_text="Stop offering the draft Kyber groups and use an RFC 10024 ML-KEM hybrid.",
    ),
    "PQ-KE-004": RuleSpec(
        rule_id="PQ-KE-004",
        name="draft-hybrid-only",
        short="Only a draft hybrid group was selected",
        full=(
            "The server selected a registered hybrid that is not one of the three "
            "RFC 10024 groups. That is not the current deployment profile."
        ),
        default_level="note",
        help_text="Prefer X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024.",
    ),
    "PQ-KE-005": RuleSpec(
        rule_id="PQ-KE-005",
        name="pure-mlkem-without-hybrid",
        short="Pure ML-KEM negotiated without a classical hybrid",
        full=(
            "The server selected MLKEM512, MLKEM768, or MLKEM1024. That is post-quantum "
            "key agreement without the classical ECDH half of an RFC 10024 hybrid. "
            "Reported only when --require-hybrid is set."
        ),
        default_level="warning",
        help_text="Select an RFC 10024 hybrid if a classical ECDH hedge is required.",
    ),
}

RULE_POSITIVES: dict[str, frozenset[str]] = {
    "PQ-KE-001": frozenset({"classical-only", "tls12-only"}),
    "PQ-KE-002": frozenset({"pq-capable-not-preferred"}),
    "PQ-KE-003": frozenset({"obsolete-draft"}),
    "PQ-KE-004": frozenset({"draft-hybrid"}),
}


def decide(
    preference: ProbeView,
    capability: ProbeView,
    classical: ProbeView | None = None,
    *,
    strict: bool = False,
    require_hybrid: bool = False,
) -> Decision:
    extra = classical if classical is not None else NOT_RUN
    hrr = preference.hello_retry_request or capability.hello_retry_request
    failed_hrr = _failed_pq_hrr(preference) or _failed_pq_hrr(capability)

    if preference.outcome is Outcome.SELECTED and preference.group is not None:
        kind = classify(preference.group)
        if kind is GroupKind.HYBRID:
            return _positive(preference, "hybrid", hrr, require_hybrid=require_hybrid)
        if kind is GroupKind.PQ:
            return _positive(preference, "pq-only", hrr, require_hybrid=require_hybrid)
        if kind is GroupKind.OBSOLETE_DRAFT:
            return _obsolete(preference, capability, hrr)
        if kind is GroupKind.HYBRID_DRAFT:
            return _draft(preference, hrr)
        if kind is GroupKind.CLASSICAL:
            return _after_classical(preference, capability, extra, hrr, strict, failed_hrr)

    unanswered = _unanswered_current(preference) or _unanswered_current(capability)
    selected = _selected_current(preference) or _selected_current(capability)
    if preference.outcome is Outcome.SELECTED and preference.tls_version in LEGACY_TLS_VERSIONS:
        return _after_classical(preference, capability, extra, hrr, strict, failed_hrr)
    if selected is not None:
        source = capability if _selected_current(capability) == selected else preference
        kind = classify(selected)
        verdict = "pq-only" if kind is GroupKind.PQ else "hybrid"
        return _positive(source, verdict, hrr, group=selected, require_hybrid=require_hybrid)
    if unanswered is not None:
        source = capability if _unanswered_current(capability) == unanswered else preference
        kind = classify(unanswered)
        verdict = "pq-only" if kind is GroupKind.PQ else "hybrid"
        note = f"HelloRetryRequest named {group_name(unanswered)}; the follow-up was not sent"
        return _positive(
            source,
            verdict,
            True,
            group=unanswered,
            extra_notes=(note,),
            require_hybrid=require_hybrid,
        )

    named = _named(capability)
    if named is not None and classify(named) is GroupKind.OBSOLETE_DRAFT:
        return _obsolete(capability, preference, True)
    if named is not None and classify(named) is GroupKind.HYBRID_DRAFT:
        return _draft(capability, True)
    if failed_hrr:
        return _inconclusive(
            preference,
            capability,
            extra,
            hrr,
            _HRR_INCOMPLETE,
        )
    if preference.outcome is Outcome.UNREACHABLE and capability.outcome is Outcome.UNREACHABLE:
        return _base(
            "unreachable",
            preference,
            None,
            None,
            hrr,
            (),
            ("TCP connection failed for the preference and capability probes",),
        )
    return _inconclusive(preference, capability, extra, hrr, _why(preference, capability))


def _after_classical(
    preference: ProbeView,
    capability: ProbeView,
    extra: ProbeView,
    hrr: bool,
    strict: bool,
    failed_hrr: bool,
) -> Decision:
    if failed_hrr:
        return _inconclusive(
            preference,
            capability,
            extra,
            hrr,
            _HRR_INCOMPLETE,
        )
    current = _selected_current(capability) or _unanswered_current(capability)
    if current is not None:
        level = "warning" if strict else RULES["PQ-KE-002"].default_level
        how = "named in HelloRetryRequest" if capability.outcome is Outcome.HRR_UNANSWERED else "selected"
        message = (
            f"Negotiated {group_name(preference.group)} with {preference.tls_version} when a "
            f"classical key share was offered, but {group_name(current)} was {how} when only "
            "current post-quantum groups were offered."
        )
        return _base(
            "pq-capable-not-preferred",
            preference,
            preference.group,
            current,
            hrr or capability.hello_retry_request,
            (_hit("PQ-KE-002", message, level=level),),
            (),
        )
    named = _named(capability)
    if named is not None and classify(named) is GroupKind.OBSOLETE_DRAFT:
        return _obsolete(capability, preference, hrr or capability.hello_retry_request)
    if named is not None and classify(named) is GroupKind.HYBRID_DRAFT:
        return _draft(capability, hrr or capability.hello_retry_request)
    if capability.outcome is Outcome.NOT_RUN:
        return _inconclusive(
            preference,
            capability,
            extra,
            hrr,
            "post-quantum capability was not checked",
        )
    if _explicit_reject(capability):
        tls12 = preference.tls_version == "TLS1.2"
        verdict = "tls12-only" if tls12 else "classical-only"
        group = group_name(preference.group) if preference.group is not None else "no named group"
        if tls12:
            message = (
                f"Negotiated TLS 1.2 ({group}). TLS 1.2 cannot select an RFC 10024 group. "
                f"The post-quantum-only ClientHello {_reject_phrase(capability)}."
            )
        else:
            message = (
                f"Negotiated {group} with {preference.tls_version}. "
                f"The post-quantum-only ClientHello {_reject_phrase(capability)}."
            )
        return _base(
            verdict,
            preference,
            preference.group,
            None,
            hrr,
            (_hit("PQ-KE-001", message),),
            (),
        )
    return _inconclusive(preference, capability, extra, hrr, _why(preference, capability))


def _positive(
    source: ProbeView,
    verdict: str,
    hrr: bool,
    *,
    group: int | None = None,
    extra_notes: tuple[str, ...] = (),
    require_hybrid: bool,
) -> Decision:
    chosen = source.group if group is None else group
    rules: tuple[RuleHit, ...] = ()
    if require_hybrid and verdict == "pq-only":
        rules = (
            _hit(
                "PQ-KE-005",
                f"Selected {group_name(chosen)}. The key exchange is post-quantum but not a "
                "hybrid with classical ECDH.",
            ),
        )
    return _base(verdict, source, chosen, chosen, hrr, rules, extra_notes)


def _obsolete(source: ProbeView, other: ProbeView, hrr: bool) -> Decision:
    chosen = source.group if source.group is not None else source.hrr_group
    message = f"Selected {group_name(chosen)}, a pre-standard Kyber group obsoleted by RFC 10024."
    notes: tuple[str, ...] = ()
    other_group = _selected_current(other)
    if other_group is not None:
        notes = (f"A current group ({group_name(other_group)}) was also accepted.",)
    return _base(
        "obsolete-draft",
        source,
        chosen,
        None,
        hrr,
        (_hit("PQ-KE-003", message),),
        notes,
    )


def _draft(source: ProbeView, hrr: bool) -> Decision:
    chosen = source.group if source.group is not None else source.hrr_group
    message = f"Selected {group_name(chosen)}, a draft hybrid that is not an RFC 10024 group."
    return _base(
        "draft-hybrid",
        source,
        chosen,
        None,
        hrr,
        (_hit("PQ-KE-004", message),),
        (),
    )


def _inconclusive(
    preference: ProbeView,
    capability: ProbeView,
    extra: ProbeView,
    hrr: bool,
    reason: str,
) -> Decision:
    notes = [reason]
    if _classical_handshake(extra):
        notes.append(NOTE_BIG_HELLO)
    version = preference.tls_version or capability.tls_version
    group = preference.group if preference.outcome is Outcome.SELECTED else None
    return _base("inconclusive", preference, group, None, hrr, (), tuple(notes), version=version)


def _base(
    verdict: str,
    source: ProbeView,
    negotiated: int | None,
    pq_group: int | None,
    hrr: bool,
    rules: tuple[RuleHit, ...],
    notes: tuple[str, ...],
    version: str | None = None,
) -> Decision:
    return Decision(
        verdict=verdict,
        rules=rules,
        tls_version=source.tls_version if version is None else version,
        negotiated_group=negotiated,
        pq_group=pq_group,
        hello_retry_request=hrr,
        notes=notes,
    )


def _hit(rule_id: str, message: str, *, level: str | None = None) -> RuleHit:
    spec = RULES[rule_id]
    return RuleHit(rule_id=rule_id, level=level or spec.default_level, message=message)


def _selected_current(probe: ProbeView) -> int | None:
    if probe.outcome is Outcome.SELECTED and is_current_pq(probe.group):
        return probe.group
    return None


def _unanswered_current(probe: ProbeView) -> int | None:
    if probe.outcome is Outcome.HRR_UNANSWERED and is_current_pq(probe.hrr_group):
        return probe.hrr_group
    return None


def _failed_pq_hrr(probe: ProbeView) -> bool:
    if not is_current_pq(probe.hrr_group):
        return False
    if probe.outcome is Outcome.HRR_UNANSWERED:
        return False
    if probe.outcome is Outcome.SELECTED and is_current_pq(probe.group):
        return False
    return True


def _named(probe: ProbeView) -> int | None:
    if probe.outcome is Outcome.SELECTED and probe.group is not None:
        return probe.group
    if probe.outcome is Outcome.HRR_UNANSWERED and probe.hrr_group is not None:
        return probe.hrr_group
    return None


def _classical_handshake(probe: ProbeView) -> bool:
    if probe.outcome is not Outcome.SELECTED:
        return False
    if probe.tls_version in LEGACY_TLS_VERSIONS:
        return True
    return probe.group is not None and classify(probe.group) is GroupKind.CLASSICAL


def _explicit_reject(probe: ProbeView) -> bool:
    if probe.outcome is Outcome.CLOSED:
        return True
    return probe.outcome is Outcome.REJECTED and probe.alert in REJECTION_ALERTS


def _reject_phrase(probe: ProbeView) -> str:
    if probe.outcome is Outcome.CLOSED:
        return "was closed without a ServerHello"
    return f"was rejected ({alert_name(probe.alert)})"


def _why(preference: ProbeView, capability: ProbeView) -> str:
    if capability.outcome is Outcome.TIMEOUT:
        return "the post-quantum ClientHello timed out"
    if capability.outcome is Outcome.REJECTED:
        return f"the post-quantum ClientHello failed with {alert_name(capability.alert)}"
    if preference.outcome is Outcome.UNREACHABLE:
        return "the preference probe did not connect"
    if preference.outcome is Outcome.SELECTED:
        return f"selected {group_name(preference.group)} is not a classified readiness result"
    return "the probes did not support a readiness verdict"
