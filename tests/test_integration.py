import shutil
import subprocess
import time
from pathlib import Path

import pytest

from pqc_handshake_check.assess import PREFERENCE, ScanOptions, assess_target
from pqc_handshake_check.models import EndpointResult, Outcome
from pqc_handshake_check.pacing import Pacer
from pqc_handshake_check.probe import run_probe
from pqc_handshake_check.targets import parse_target

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[1]
PORTS = {
    "hybrid-only": 18443,
    "classical-only": 18444,
    "hybrid-preferred": 18445,
    "classical-preferred": 18446,
    "tls12-only": 18447,
    "nginx-hybrid": 18448,
    "nginx-classical": 18449,
    "nginx-capable": 18450,
    "go-hybrid": 18451,
    "go-classical": 18452,
}
IMAGES = (
    "viveka-lab-openssl:3.5.10",
    "viveka-lab-nginx:1.30.9",
    "viveka-lab-go:1.27.5",
)


@pytest.fixture(scope="session")
def openssl_servers() -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker is not installed")
    missing = False
    for image in IMAGES:
        found = subprocess.run(
            ["docker", "image", "inspect", image],
            cwd=ROOT,
            capture_output=True,
        )
        missing = missing or found.returncode != 0
    command = ["docker", "compose", "up", "-d"]
    if missing:
        command.append("--build")
    subprocess.run(command, cwd=ROOT, check=True)
    deadline = time.monotonic() + 90
    for port in PORTS.values():
        _wait_for_tls(port, deadline)


def test_hybrid_only_selects_x25519mlkem768(openssl_servers: None) -> None:
    result = _scan(PORTS["hybrid-only"])
    assert result.decision.verdict == "hybrid"
    assert result.decision.negotiated_group == 4588
    assert result.decision.tls_version == "TLS1.3"
    assert result.decision.rules == ()


def test_hybrid_preferred_and_certificate(openssl_servers: None) -> None:
    result = _scan(PORTS["hybrid-preferred"])
    assert result.decision.verdict == "hybrid"
    assert result.decision.negotiated_group == 4588
    assert result.certificate is not None
    assert result.certificate.public_key_type == "RSA"
    assert result.certificate.public_key_bits == 2048
    assert "viveka.lab" in result.certificate.subject


def test_classical_only_is_a_warning(openssl_servers: None) -> None:
    result = _scan(PORTS["classical-only"])
    assert result.decision.verdict == "classical-only"
    assert result.decision.negotiated_group == 29
    assert result.decision.tls_version == "TLS1.3"
    assert [rule.rule_id for rule in result.decision.rules] == ["PQ-KE-001"]
    assert result.certificate is not None


def test_classical_preferred_is_not_called_classical_only(openssl_servers: None) -> None:
    result = _scan(PORTS["classical-preferred"])
    assert result.decision.verdict == "pq-capable-not-preferred"
    assert result.decision.negotiated_group == 29
    assert result.decision.pq_group == 4588
    assert [rule.rule_id for rule in result.decision.rules] == ["PQ-KE-002"]
    assert result.decision.rules[0].level == "note"


def test_nginx_hybrid_and_classical(openssl_servers: None) -> None:
    hybrid = _scan(PORTS["nginx-hybrid"])
    assert hybrid.decision.verdict == "hybrid"
    assert hybrid.decision.negotiated_group == 4588
    assert hybrid.certificate is not None
    assert "web.viveka.lab" in hybrid.certificate.subject
    classical = _scan(PORTS["nginx-classical"])
    assert classical.decision.verdict == "classical-only"
    assert classical.decision.negotiated_group == 29
    assert [rule.rule_id for rule in classical.decision.rules] == ["PQ-KE-001"]


def test_nginx_capable_is_not_classical_only(openssl_servers: None) -> None:
    result = _scan(PORTS["nginx-capable"])
    assert result.decision.verdict == "pq-capable-not-preferred"
    assert result.decision.negotiated_group == 29
    assert result.decision.pq_group == 4588
    assert [rule.rule_id for rule in result.decision.rules] == ["PQ-KE-002"]


def test_go_hybrid_and_classical(openssl_servers: None) -> None:
    hybrid = _scan(PORTS["go-hybrid"])
    assert hybrid.decision.verdict == "hybrid"
    assert hybrid.decision.negotiated_group == 4588
    assert hybrid.decision.tls_version == "TLS1.3"
    classical = _scan(PORTS["go-classical"])
    assert classical.decision.verdict == "classical-only"
    assert classical.decision.negotiated_group == 29
    assert [rule.rule_id for rule in classical.decision.rules] == ["PQ-KE-001"]
    assert classical.certificate is not None
    assert "go.viveka.lab" in classical.certificate.subject


def test_tls12_only(openssl_servers: None) -> None:
    result = _scan(PORTS["tls12-only"])
    assert result.decision.verdict == "tls12-only"
    assert result.decision.tls_version == "TLS1.2"
    assert [rule.rule_id for rule in result.decision.rules] == ["PQ-KE-001"]


def _wait_for_tls(port: int, deadline: float) -> None:
    """Wait until the server inside the container answers a ClientHello.

    A plain TCP connect is not enough. Docker publishes 127.0.0.1:<port> through
    docker-proxy as soon as the container starts, so the connect succeeds while
    the server in the container is still creating its certificate. The proxy then
    drops the connection and the scan reports "inconclusive". Which lab server was
    late changed from run to run, so different tests failed each time.
    """
    target = parse_target(f"127.0.0.1:{port}")
    not_ready = {Outcome.UNREACHABLE, Outcome.CLOSED, Outcome.TIMEOUT}
    while run_probe(target, PREFERENCE, 2, Pacer(0)).outcome in not_ready:
        if time.monotonic() > deadline:
            pytest.fail(f"lab server on port {port} did not answer a TLS ClientHello")
        time.sleep(0.5)


def _scan(port: int) -> EndpointResult:
    return assess_target(
        parse_target(f"127.0.0.1:{port}"),
        ScanOptions(timeout=5, delay_s=0, fetch_cert=True),
        Pacer(0),
    )
