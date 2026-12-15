from pathlib import Path

from pqc_handshake_check.assess import share_length_note
from pqc_handshake_check.models import Outcome, ProbeView
from pqc_handshake_check.score import format_score, load_samples, score_samples
from pqc_handshake_check.verdict import NOTE_BIG_HELLO, RULE_POSITIVES, decide

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples" / "labelled.json"


def test_labelled_samples_match_and_rates_are_perfect() -> None:
    report = score_samples(load_samples(SAMPLES))
    assert report.mismatches == ()
    assert report.perfect
    text = format_score(report)
    assert f"verdict agreement: {report.sample_count}/{report.sample_count} = 1.000" in text
    for rule in report.rules:
        assert rule.positives >= 2
        assert rule.negatives >= 2
        assert f"detected: {rule.detected}/{rule.positives} = 1.000" in text
        assert f"false positives: 0/{rule.negatives} = 0.000" in text
    for _rule_id, positives in RULE_POSITIVES.items():
        seen = {sample.label for sample in load_samples(SAMPLES)}
        assert positives <= seen


def test_each_rule_has_a_negative_sample() -> None:
    samples = load_samples(SAMPLES)
    for _rule_id, positives in RULE_POSITIVES.items():
        assert any(sample.label in positives for sample in samples)
        assert any(sample.label not in positives for sample in samples)


def test_large_hello_drop_is_not_classical_only() -> None:
    samples = {sample.sample_id: sample for sample in load_samples(SAMPLES)}
    sample = samples["inconclusive-large-hello-dropped"]
    decision = decide(sample.preference, sample.capability, sample.classical)
    assert decision.verdict == "inconclusive"
    assert NOTE_BIG_HELLO in decision.notes
    assert decision.rules == ()


def test_failed_hrr_is_not_classical_only() -> None:
    samples = {sample.sample_id: sample for sample in load_samples(SAMPLES)}
    decision = decide(
        samples["inconclusive-hrr-follow-up-rejected"].preference,
        samples["inconclusive-hrr-follow-up-rejected"].capability,
    )
    assert decision.verdict == "inconclusive"
    assert "PQ-KE-001" not in {rule.rule_id for rule in decision.rules}


def test_obsolete_preference_mentions_a_current_group_when_one_was_accepted() -> None:
    samples = {sample.sample_id: sample for sample in load_samples(SAMPLES)}
    sample = samples["obsolete-preferred-even-if-current-also-works"]
    decision = decide(sample.preference, sample.capability)
    assert decision.verdict == "obsolete-draft"
    assert any("X25519MLKEM768" in note for note in decision.notes)
    assert {rule.rule_id for rule in decision.rules} == {"PQ-KE-003"}


def test_require_hybrid_adds_a_warning_for_pure_mlkem() -> None:
    preference = ProbeView(outcome=Outcome.SELECTED, tls_version="TLS1.3", group=513)
    decision = decide(preference, ProbeView(outcome=Outcome.NOT_RUN), require_hybrid=True)
    assert decision.verdict == "pq-only"
    assert decision.rules[0].rule_id == "PQ-KE-005"
    assert decision.rules[0].level == "warning"
    plain = decide(preference, ProbeView(outcome=Outcome.NOT_RUN))
    assert plain.rules == ()


def test_strict_promotes_not_preferred() -> None:
    samples = {sample.sample_id: sample for sample in load_samples(SAMPLES)}
    sample = samples["not-preferred-x25519"]
    relaxed = decide(sample.preference, sample.capability)
    strict = decide(sample.preference, sample.capability, strict=True)
    assert relaxed.rules[0].level == "note"
    assert strict.rules[0].level == "warning"
    assert strict.verdict == "pq-capable-not-preferred"


def test_share_length_mismatch_is_a_note_not_a_verdict() -> None:
    probe = ProbeView(
        outcome=Outcome.SELECTED,
        tls_version="TLS1.3",
        group=4588,
        share_length=32,
    )
    note = share_length_note(probe)
    assert note is not None
    assert "32" in note
    assert "1120" in note
    decision = decide(probe, ProbeView(outcome=Outcome.NOT_RUN))
    assert decision.verdict == "hybrid"
