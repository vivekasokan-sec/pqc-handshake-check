PY ?= .venv/bin/python
PIP ?= .venv/bin/pip

.PHONY: verify verify-invited unit integration

verify: unit integration
	$(PY) -c 'from pathlib import Path; from pqc_handshake_check.score import format_score, score_path; text=format_score(score_path(Path("samples/labelled.json"))); readme=Path("README.md").read_text(encoding="utf-8"); \
assert text.strip() in readme, "README score block does not match samples/labelled.json"'

unit:
	$(PY) -m ruff check .
	$(PY) -m ruff format --check .
	$(PY) -m mypy
	$(PY) -m pytest -m "not integration"

integration:
	$(PY) -m pytest -m integration

verify-invited:
	$(PY) scripts/invited_check.py
