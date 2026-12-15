"""Table, JSON, and SARIF 2.1.0 renderers."""

from __future__ import annotations

import json
from collections.abc import Sequence

from pqc_handshake_check import __version__
from pqc_handshake_check.groups import REGISTRY_URL, classify, group_name
from pqc_handshake_check.models import CertificateInfo, Decision, EndpointResult, ProbeView
from pqc_handshake_check.protocol import alert_name, cipher_name
from pqc_handshake_check.verdict import RULES

_TOOL = "pqc-handshake-check"
_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_REFERENCES = [
    "https://www.rfc-editor.org/info/rfc10024",
    "https://www.rfc-editor.org/info/rfc8446",
    REGISTRY_URL,
    "https://doi.org/10.6028/NIST.IR.8547",
    "https://doi.org/10.6028/NIST.FIPS.203",
]


def render_table(results: Sequence[EndpointResult]) -> str:
    header = ["TARGET", "TLS", "NEGOTIATED", "PQ", "CERT", "VERDICT", "RULES"]
    rows = [header]
    for result in results:
        decision = result.decision
        rows.append(
            [
                result.display,
                decision.tls_version or "-",
                group_name(decision.negotiated_group),
                _pq_column(decision),
                _cert_column(result.certificate),
                decision.verdict,
                ",".join(rule.rule_id for rule in decision.rules) or "-",
            ]
        )
    widths = [max(len(row[index]) for row in rows) for index in range(len(header))]
    lines = []
    for row_index, row in enumerate(rows):
        lines.append("  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row)).rstrip())
        if row_index == 0:
            lines.append("  ".join("-" * widths[index] for index in range(len(header))))
    return "\n".join(lines) + "\n"


def render_json(results: Sequence[EndpointResult]) -> str:
    payload = {
        "tool": {"name": _TOOL, "version": __version__},
        "results": [_endpoint(result) for result in results],
    }
    return json.dumps(payload, indent=2) + "\n"


def render_sarif(results: Sequence[EndpointResult]) -> str:
    rules = []
    for spec in RULES.values():
        rules.append(
            {
                "id": spec.rule_id,
                "name": spec.name,
                "shortDescription": {"text": spec.short},
                "fullDescription": {"text": spec.full},
                "help": {"text": spec.help_text},
                "defaultConfiguration": {"level": spec.default_level},
                "properties": {"references": _REFERENCES},
            }
        )
    sarif_results = []
    for result in results:
        for hit in result.decision.rules:
            sarif_results.append(
                {
                    "ruleId": hit.rule_id,
                    "level": hit.level,
                    "message": {"text": f"{result.display}: {hit.message}"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"tls://{result.display}"}}}],
                    "properties": {
                        "verdict": result.decision.verdict,
                        "tlsVersion": result.decision.tls_version,
                        "negotiatedGroup": group_name(result.decision.negotiated_group),
                        "pqGroup": group_name(result.decision.pq_group)
                        if result.decision.pq_group is not None
                        else None,
                    },
                }
            )
    document = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": _TOOL,
                        "version": __version__,
                        "informationUri": "https://www.rfc-editor.org/info/rfc10024",
                        "rules": rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"


def render(results: Sequence[EndpointResult], fmt: str) -> str:
    if fmt == "json":
        return render_json(results)
    if fmt == "sarif":
        return render_sarif(results)
    if fmt == "table":
        return render_table(results)
    raise ValueError(f"unknown format {fmt}")


def _endpoint(result: EndpointResult) -> dict[str, object]:
    decision = result.decision
    certificate: dict[str, object] | None
    if result.certificate is None:
        certificate = None
    else:
        certificate = {
            "subject": result.certificate.subject,
            "signature_algorithm": result.certificate.signature_algorithm,
            "signature_oid": result.certificate.signature_oid,
            "public_key_type": result.certificate.public_key_type,
            "public_key_bits": result.certificate.public_key_bits,
            "curve": result.certificate.curve,
        }
    return {
        "target": result.display,
        "host": result.host,
        "port": result.port,
        "verdict": decision.verdict,
        "tls_version": decision.tls_version,
        "negotiated_group": _group(decision.negotiated_group),
        "pq_group": _group(decision.pq_group),
        "hello_retry_request": decision.hello_retry_request,
        "rules": [{"id": rule.rule_id, "level": rule.level, "message": rule.message} for rule in decision.rules],
        "notes": list(decision.notes),
        "certificate": certificate,
        "certificate_error": result.certificate_error,
        "probes": [{"name": name, **_probe(probe)} for name, probe in result.probes],
    }


def _probe(probe: ProbeView) -> dict[str, object]:
    body: dict[str, object] = {
        "outcome": probe.outcome.value,
        "tls_version": probe.tls_version,
        "group": _group(probe.group),
        "hello_retry_request": probe.hello_retry_request,
        "hrr_group": _group(probe.hrr_group),
        "alert": None if probe.alert is None else {"id": probe.alert, "name": alert_name(probe.alert)},
        "share_length": probe.share_length,
        "cipher_suite": None
        if probe.cipher_suite is None
        else {"id": probe.cipher_suite, "name": cipher_name(probe.cipher_suite)},
    }
    if probe.error is not None:
        body["error"] = probe.error
    return body


def _group(code: int | None) -> dict[str, object] | None:
    if code is None:
        return None
    return {"id": code, "name": group_name(code), "kind": classify(code).value}


def _pq_column(decision: Decision) -> str:
    if decision.pq_group is not None:
        return group_name(decision.pq_group)
    if decision.verdict in {"classical-only", "tls12-only"}:
        return "no"
    if decision.verdict == "obsolete-draft":
        return "obsolete"
    if decision.verdict == "draft-hybrid":
        return "draft"
    if decision.verdict == "unreachable":
        return "-"
    return "unknown"


def _cert_column(certificate: CertificateInfo | None) -> str:
    if certificate is None:
        return "-"
    bits = "-" if certificate.public_key_bits is None else str(certificate.public_key_bits)
    return f"{certificate.public_key_type} {bits} {certificate.signature_algorithm}"
