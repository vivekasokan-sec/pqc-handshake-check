"""One handshake each to public servers that invite post-quantum testing.

Does not scan any other host. Open Quantum Safe publishes the port list at
https://test.openquantumsafe.org/assignments.json and asks clients to use it.
This script uses one published row: signature ecdsap256, group X25519MLKEM768.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from pqc_handshake_check.assess import ScanOptions, assess_target
from pqc_handshake_check.groups import group_name
from pqc_handshake_check.pacing import Pacer
from pqc_handshake_check.targets import parse_target

# Port taken from assignments.json (ecdsap256 / X25519MLKEM768) on 2026-12-15.
# Download that file again before repeating the check. Ports move between releases.
OQS_PORT = 6006

TARGETS = (
    "pq.cloudflareresearch.com:443",
    f"test.openquantumsafe.org:{OQS_PORT}",
)


def main() -> int:
    pacer = Pacer(1.0)
    options = ScanOptions(timeout=8, delay_s=1.0, fetch_cert=True)
    rows = []
    for text in TARGETS:
        result = assess_target(parse_target(text), options, pacer)
        negotiated = result.decision.negotiated_group
        rows.append(
            {
                "target": result.display,
                "verdict": result.decision.verdict,
                "tls": result.decision.tls_version,
                "negotiated": negotiated,
                "negotiated_name": group_name(negotiated) if negotiated is not None else None,
                "pq_group": result.decision.pq_group,
                "rules": [rule.rule_id for rule in result.decision.rules],
                "notes": list(result.decision.notes),
            }
        )
    text = json.dumps(rows, indent=2) + "\n"
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    if out is not None:
        out.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
