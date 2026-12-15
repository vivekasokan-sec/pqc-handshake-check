import json
import socket
import threading
from pathlib import Path

import pytest

from pqc_handshake_check.cli import AUTHORIZED_USE, main
from pqc_handshake_check.models import Decision, EndpointResult, Outcome
from pqc_handshake_check.pacing import Pacer
from pqc_handshake_check.parse import interpret_handshake
from pqc_handshake_check.probe import Offer, run_probe
from pqc_handshake_check.targets import Target

ROOT = Path(__file__).resolve().parents[1]


def test_help_states_authorized_use(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == 0
    assert AUTHORIZED_USE in capsys.readouterr().out
    with pytest.raises(SystemExit) as caught:
        main(["scan", "--help"])
    assert caught.value.code == 0
    assert AUTHORIZED_USE in capsys.readouterr().out


def test_groups_command_prints_the_snapshot(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["groups"]) == 0
    out = capsys.readouterr().out
    assert "IANA TLS Supported Groups snapshot: 2026-11-05" in out
    assert "4588" in out
    assert "X25519MLKEM768" in out
    assert "hybrid" in out


def test_score_command_passes_on_the_corpus(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["score", "--samples", str(ROOT / "samples" / "labelled.json")])
    assert code == 0
    out = capsys.readouterr().out
    assert " = 1.000" in out
    assert " = 0.000" in out


def test_scan_exit_codes(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    def fake(target: Target, options: object, pacer: object) -> EndpointResult:
        verdict = "hybrid" if target.port == 443 else "classical-only"
        rules = ()
        if verdict == "classical-only":
            from pqc_handshake_check.models import RuleHit

            rules = (RuleHit("PQ-KE-001", "warning", "classical"),)
        decision = Decision(
            verdict,
            rules,
            "TLS1.3",
            4588 if verdict == "hybrid" else 29,
            4588 if verdict == "hybrid" else None,
            False,
            (),
        )
        return EndpointResult(target.host, target.port, target.display, decision, None, None, ())

    monkeypatch.setattr("pqc_handshake_check.cli.assess_target", fake)
    assert main(["viveka.lab", "--delay", "0", "--no-cert"]) == 0
    assert "hybrid" in capsys.readouterr().out
    assert main(["viveka.lab:8443", "--format", "json", "--delay", "0", "--no-cert"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["results"][0]["verdict"] == "classical-only"
    sarif_path = tmp_path / "out.sarif"
    assert (
        main(
            [
                "viveka.lab:8443",
                "--format",
                "sarif",
                "--output",
                str(sarif_path),
                "--delay",
                "0",
                "--no-cert",
            ]
        )
        == 1
    )
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "PQ-KE-001"
    assert {rule["id"] for rule in sarif["runs"][0]["tool"]["driver"]["rules"]} >= {
        "PQ-KE-001",
        "PQ-KE-002",
        "PQ-KE-003",
    }
    assert main(["scan"]) == 2
    assert main(["--timeout", "0", "viveka.lab"]) == 2
    assert main(["--delay", "-1", "viveka.lab"]) == 2


def test_inconclusive_exit_code(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def fake(target: Target, options: object, pacer: object) -> EndpointResult:
        decision = Decision("unreachable", (), None, None, None, False, ("down",))
        return EndpointResult(target.host, target.port, target.display, decision, None, None, ())

    monkeypatch.setattr("pqc_handshake_check.cli.assess_target", fake)
    assert main(["viveka.lab", "--delay", "0", "--no-cert"]) == 3
    capsys.readouterr()


def test_probe_reads_server_hello_alert_and_retries_hrr() -> None:
    share = b"\x11" * 32
    selected = _record(_flight(group=29, share=share))
    port = _serve([selected])
    target = Target("127.0.0.1", port, "127.0.0.1", None)
    offer = Offer("unit", (29,), (29,), (0x0304,))
    result = run_probe(target, offer, timeout=2, pacer=Pacer(0))
    assert result.outcome is Outcome.SELECTED
    assert result.group == 29
    assert result.tls_version == "TLS1.3"
    assert result.share_length == 32

    alert = _record(bytes((2, 40)), content_type=21)
    port = _serve([alert])
    refused = run_probe(
        Target("127.0.0.1", port, "127.0.0.1", None),
        offer,
        timeout=2,
        pacer=Pacer(0),
    )
    assert refused.outcome is Outcome.REJECTED
    assert refused.alert == 40

    hrr = _record(_flight(group=29, hrr=True, cookie=b"abc"))
    second = _record(_flight(group=29, share=share))
    captured: list[bytes] = []
    port = _serve([hrr, second], captured=captured)
    retried = run_probe(
        Target("127.0.0.1", port, "127.0.0.1", None),
        offer,
        timeout=2,
        pacer=Pacer(0),
    )
    assert retried.outcome is Outcome.SELECTED
    assert retried.hello_retry_request is True
    assert retried.hrr_group == 29
    assert retried.group == 29
    assert captured[0][11:43] == captured[1][11:43]
    assert b"abc" in captured[1]


def test_closed_port_is_unreachable() -> None:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    result = run_probe(
        Target("127.0.0.1", port, "127.0.0.1", None),
        Offer("unit", (29,), (29,), (0x0304,)),
        timeout=1,
        pacer=Pacer(0),
    )
    assert result.outcome is Outcome.UNREACHABLE


def test_silent_listener_times_out() -> None:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = sock.getsockname()[1]
    try:
        result = run_probe(
            Target("127.0.0.1", port, "127.0.0.1", None),
            Offer("unit", (29,), (29,), (0x0304,)),
            timeout=0.2,
            pacer=Pacer(0),
        )
    finally:
        sock.close()
    assert result.outcome is Outcome.TIMEOUT


def test_interpret_matches_bytes_used_by_the_probe() -> None:
    flight = _flight(group=4588, share=b"\x22" * 1120)
    parsed = interpret_handshake(flight)
    assert parsed.server_hello is not None
    assert parsed.server_hello.group == 4588


def _serve(payloads: list[bytes], captured: list[bytes] | None = None) -> int:
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def run() -> None:
        try:
            conn, _addr = listener.accept()
            try:
                conn.settimeout(2)
                for payload in payloads:
                    data = _read_record(conn)
                    if captured is not None:
                        captured.append(data)
                    conn.sendall(payload)
            finally:
                conn.close()
        finally:
            listener.close()

    threading.Thread(target=run, daemon=True).start()
    return port


def _read_record(conn: socket.socket) -> bytes:
    data = bytearray()
    while True:
        chunk = conn.recv(8192)
        if not chunk:
            break
        data += chunk
        if len(data) >= 5:
            length = int.from_bytes(data[3:5], "big")
            if len(data) >= 5 + length:
                break
    return bytes(data)


def _flight(*, group: int, share: bytes = b"", hrr: bool = False, cookie: bytes | None = None) -> bytes:
    from pqc_handshake_check.protocol import HRR_RANDOM

    random = HRR_RANDOM if hrr else b"\x11" * 32
    session = b"\x22" * 32
    body = b"\x03\x03" + random + bytes((32,)) + session + b"\x13\x01\x00"
    exts = b"\x00\x2b\x00\x02\x03\x04"
    if hrr:
        key = group.to_bytes(2, "big")
    else:
        key = group.to_bytes(2, "big") + len(share).to_bytes(2, "big") + share
    exts += b"\x00\x33" + len(key).to_bytes(2, "big") + key
    if cookie is not None:
        encoded = len(cookie).to_bytes(2, "big") + cookie
        exts += b"\x00\x2c" + len(encoded).to_bytes(2, "big") + encoded
    body += len(exts).to_bytes(2, "big") + exts
    return bytes((2,)) + len(body).to_bytes(3, "big") + body


def _record(payload: bytes, content_type: int = 22) -> bytes:
    return bytes((content_type, 3, 3)) + len(payload).to_bytes(2, "big") + payload
