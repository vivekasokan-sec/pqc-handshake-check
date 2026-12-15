"""Scan command, registry listing, and offline scoring."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pqc_handshake_check import __version__
from pqc_handshake_check.assess import ScanOptions, assess_target
from pqc_handshake_check.groups import REGISTRY_DATE, classify, registry_rows
from pqc_handshake_check.models import EndpointResult
from pqc_handshake_check.pacing import Pacer
from pqc_handshake_check.render import render
from pqc_handshake_check.score import format_score, score_path
from pqc_handshake_check.targets import TargetError, load_targets, parse_target, with_sni

AUTHORIZED_USE = "Only use this tool on systems you own or are explicitly authorized to assess."

_EPILOG = f"""\
{AUTHORIZED_USE}
This tool sends TLS ClientHello messages and records the selected group,
HelloRetryRequest, or alert. It does not exploit vulnerabilities, sweep
cipher suites, or validate certificate trust.

exit status:
  0  every target assessed, no warning
  1  a warning finding
  2  usage error
  3  inconclusive or unreachable targets, and no warning
"""


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if not args or args[0] in {"-h", "--help"}:
            _top_parser().print_help()
            return 0
        if args[0] == "--version":
            print(f"pqc-handshake-check {__version__}")
            return 0
        if args[0] == "groups":
            return _groups(args[1:])
        if args[0] == "score":
            return _score(args[1:])
        if args[0] == "scan":
            args = args[1:]
        return _scan(args)
    except TargetError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _top_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-handshake-check",
        description=("Check whether authorized TLS endpoints negotiate a post-quantum or hybrid key exchange."),
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"pqc-handshake-check {__version__}")
    return parser


def _scan(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="pqc-handshake-check",
        description="Scan authorized TLS endpoints for post-quantum key exchange.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("targets", nargs="*", help="host, host:port, [ipv6]:port, or https URL")
    parser.add_argument("--hosts", type=Path, help="file of targets, one per line")
    parser.add_argument("--format", choices=("table", "json", "sarif"), default="table")
    parser.add_argument("--output", type=Path, help="write the report here instead of stdout")
    parser.add_argument("--timeout", type=float, default=5.0, help="seconds per connect and read")
    parser.add_argument("--delay", type=float, default=0.5, help="seconds between handshakes")
    parser.add_argument("--sni", help="send this SNI on every target")
    parser.add_argument("--no-cert", action="store_true", help="do not open a second handshake for the certificate")
    parser.add_argument("--strict", action="store_true", help="treat PQ-KE-002 as a warning")
    parser.add_argument(
        "--require-hybrid",
        action="store_true",
        help="warn when pure ML-KEM is selected instead of an RFC 10024 hybrid",
    )
    parser.add_argument("--version", action="version", version=f"pqc-handshake-check {__version__}")
    namespace = parser.parse_args(argv)
    if namespace.timeout <= 0:
        print("error: --timeout must be > 0", file=sys.stderr)
        return 2
    if namespace.delay < 0:
        print("error: --delay must be >= 0", file=sys.stderr)
        return 2
    targets = [parse_target(item) for item in namespace.targets]
    if namespace.hosts is not None:
        if not namespace.hosts.is_file():
            print(f"error: hosts file not found: {namespace.hosts}", file=sys.stderr)
            return 2
        targets.extend(load_targets(namespace.hosts.read_text(encoding="utf-8")))
    if namespace.sni is not None:
        targets = [with_sni(target, namespace.sni) for target in targets]
    if not targets:
        print("error: provide a target or --hosts", file=sys.stderr)
        return 2
    options = ScanOptions(
        timeout=namespace.timeout,
        delay_s=namespace.delay,
        fetch_cert=not namespace.no_cert,
        strict=namespace.strict,
        require_hybrid=namespace.require_hybrid,
    )
    pacer = Pacer(options.delay_s)
    results = [assess_target(target, options, pacer) for target in targets]
    text = render(results, namespace.format)
    if namespace.output is None:
        sys.stdout.write(text)
    else:
        namespace.output.write_text(text, encoding="utf-8")
    return _exit_code(results)


def _groups(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="pqc-handshake-check groups",
        description="Print the embedded IANA TLS Supported Groups snapshot.",
        epilog=AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.parse_args(argv)
    rows = [("CODE", "NAME", "RECOMMENDED", "KIND")]
    for group in registry_rows():
        rows.append((str(group.code), group.name, group.recommended, classify(group.code).value))
    widths = [max(len(row[index]) for row in rows) for index in range(4)]
    print(f"IANA TLS Supported Groups snapshot: {REGISTRY_DATE}")
    for row in rows:
        print("  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row)).rstrip())
    return 0


def _score(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="pqc-handshake-check score",
        description="Score labelled handshake observations. Does not contact the network.",
        epilog=AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--samples", type=Path, required=True)
    namespace = parser.parse_args(argv)
    if not namespace.samples.is_file():
        print(f"error: samples not found: {namespace.samples}", file=sys.stderr)
        return 2
    report = score_path(namespace.samples)
    sys.stdout.write(format_score(report))
    return 0 if report.perfect else 1


def _exit_code(results: list[EndpointResult]) -> int:
    if any(rule.level == "warning" for result in results for rule in result.decision.rules):
        return 1
    if any(result.decision.verdict in {"inconclusive", "unreachable"} for result in results):
        return 3
    return 0
