from pathlib import Path

from pqc_handshake_check.cli import AUTHORIZED_USE
from pqc_handshake_check.score import format_score, score_path

ROOT = Path(__file__).resolve().parents[1]


def test_readme_has_authorized_use_and_measured_score() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    report = format_score(score_path(ROOT / "samples" / "labelled.json"))
    assert AUTHORIZED_USE in readme
    assert (
        "Built with AI assistance; designed, reviewed and validated by "
        "Vivek Asokan, security researcher and red teamer."
    ) in readme
    assert "pqc-handshake-check score --samples samples/labelled.json" in readme
    assert report.strip() in readme
    assert report.startswith("samples: 49\n")
