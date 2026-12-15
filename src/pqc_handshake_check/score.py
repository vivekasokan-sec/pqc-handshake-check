"""Score the verdict function against labelled handshake observations."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from pqc_handshake_check.models import Outcome, ProbeView
from pqc_handshake_check.verdict import NOT_RUN, RULE_POSITIVES, RULES, decide


@dataclass(frozen=True)
class LabelledSample:
    sample_id: str
    label: str
    preference: ProbeView
    capability: ProbeView
    classical: ProbeView


@dataclass(frozen=True)
class RuleScore:
    rule_id: str
    name: str
    positives: int
    detected: int
    negatives: int
    false_positives: int

    @property
    def detection_rate(self) -> float:
        if self.positives == 0:
            return 0.0
        return self.detected / self.positives

    @property
    def false_positive_rate(self) -> float:
        if self.negatives == 0:
            return 0.0
        return self.false_positives / self.negatives


@dataclass(frozen=True)
class Mismatch:
    sample_id: str
    label: str
    got: str


@dataclass(frozen=True)
class ScoreReport:
    sample_count: int
    verdict_matches: int
    rules: tuple[RuleScore, ...]
    mismatches: tuple[Mismatch, ...]

    @property
    def verdict_agreement(self) -> float:
        if self.sample_count == 0:
            return 0.0
        return self.verdict_matches / self.sample_count

    @property
    def perfect(self) -> bool:
        if self.mismatches or self.verdict_matches != self.sample_count:
            return False
        return all(
            rule.positives > 0 and rule.detected == rule.positives and rule.false_positives == 0 for rule in self.rules
        )


def load_samples(path: Path) -> tuple[LabelledSample, ...]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    rows = payload["samples"]
    if not isinstance(rows, list) or not rows:
        raise ValueError("samples must be a non-empty list")
    found: list[LabelledSample] = []
    seen: set[str] = set()
    for row in rows:
        sample_id = str(row["id"])
        if sample_id in seen:
            raise ValueError(f"duplicate sample id {sample_id}")
        seen.add(sample_id)
        label = str(row["label"])
        found.append(
            LabelledSample(
                sample_id=sample_id,
                label=label,
                preference=_probe(row.get("preference")),
                capability=_probe(row.get("capability")),
                classical=_probe(row.get("classical")),
            )
        )
    return tuple(found)


def score_samples(samples: tuple[LabelledSample, ...]) -> ScoreReport:
    mismatches: list[Mismatch] = []
    fired: dict[str, list[bool]] = {rule_id: [] for rule_id in RULE_POSITIVES}
    labels: dict[str, list[str]] = {rule_id: [] for rule_id in RULE_POSITIVES}
    matches = 0
    for sample in samples:
        decision = decide(sample.preference, sample.capability, sample.classical)
        if decision.verdict == sample.label:
            matches += 1
        else:
            mismatches.append(Mismatch(sample.sample_id, sample.label, decision.verdict))
        got = {rule.rule_id for rule in decision.rules}
        for rule_id in RULE_POSITIVES:
            labels[rule_id].append(sample.label)
            fired[rule_id].append(rule_id in got)
    rule_scores: list[RuleScore] = []
    for rule_id, positives in RULE_POSITIVES.items():
        positive_flags = [label in positives for label in labels[rule_id]]
        detected = sum(
            1 for is_positive, did_fire in zip(positive_flags, fired[rule_id], strict=True) if is_positive and did_fire
        )
        false_positives = sum(
            1
            for is_positive, did_fire in zip(positive_flags, fired[rule_id], strict=True)
            if not is_positive and did_fire
        )
        positive_count = sum(1 for flag in positive_flags if flag)
        rule_scores.append(
            RuleScore(
                rule_id=rule_id,
                name=RULES[rule_id].name,
                positives=positive_count,
                detected=detected,
                negatives=len(samples) - positive_count,
                false_positives=false_positives,
            )
        )
    return ScoreReport(
        sample_count=len(samples),
        verdict_matches=matches,
        rules=tuple(rule_scores),
        mismatches=tuple(mismatches),
    )


def score_path(path: Path) -> ScoreReport:
    return score_samples(load_samples(path))


def format_score(report: ScoreReport) -> str:
    lines = [
        f"samples: {report.sample_count}",
        (f"verdict agreement: {report.verdict_matches}/{report.sample_count} = {report.verdict_agreement:.3f}"),
        "",
    ]
    for rule in report.rules:
        lines.append(f"{rule.rule_id} {rule.name}")
        lines.append(f"  positives: {rule.positives}")
        lines.append(f"  detected: {rule.detected}/{rule.positives} = {rule.detection_rate:.3f}")
        lines.append(f"  false positives: {rule.false_positives}/{rule.negatives} = {rule.false_positive_rate:.3f}")
        lines.append("")
    if report.mismatches:
        lines.append("mismatches:")
        for mismatch in report.mismatches:
            lines.append(f"  {mismatch.sample_id}: label {mismatch.label} tool {mismatch.got}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _probe(data: object) -> ProbeView:
    if data is None:
        return NOT_RUN
    if not isinstance(data, dict):
        raise ValueError("probe must be an object")
    outcome = Outcome(str(data["outcome"]))
    return ProbeView(
        outcome=outcome,
        tls_version=_optional_str(data.get("tls_version")),
        group=_optional_int(data.get("group")),
        hello_retry_request=bool(data.get("hello_retry_request", False)),
        hrr_group=_optional_int(data.get("hrr_group")),
        alert=_optional_int(data.get("alert")),
        share_length=_optional_int(data.get("share_length")),
    )


def _optional_str(value: object) -> str | None:
    if value is None:
        return None
    return str(value)


def _optional_int(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"expected an integer, got {value!r}")
    return value
