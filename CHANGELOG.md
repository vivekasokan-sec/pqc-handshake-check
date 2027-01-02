# Changelog

## Unreleased

## 0.1.3 - 2027-01-02

- The release workflow keeps the generated SBOM as a workflow artifact without trying to attach it to a GitHub Release, so it works with the workflow's read-only token.

## 0.1.2 - 2026-12-28

- Updated the development dependencies `ruff` to 0.17.8 and `mypy` to 2.5.0.
- Documentation: problem, why it matters, the gap, findings, and credits.
- THIRD_PARTY notices for the IANA registry snapshot and the cryptography dependency.
- The 5 March 2024 figure is worded "would have failed".

## 0.1.1 - 2026-12-15

- Lab servers for nginx 1.30.9 (VIVEKA-WEB) and Go 1.27.5 `crypto/tls`, beside the OpenSSL 3.5.10 servers. Container names are `viveka-*`. Certificates use `viveka.lab`.
- Validation against those labs and against two public servers that invite post-quantum tests.
- `make verify` runs lint, types, tests, and checks the README score block.
- GitHub Actions pinned by commit, with least-privilege permissions, CodeQL, OpenSSF Scorecard, Dependabot, and a tag-only release workflow that builds a CycloneDX SBOM and Sigstore build attestations.
- Short homepage, with the longer notes under `docs/`.

## 0.1.0 - 2026-12-15

Initial release.

- Preference, capability, and conditional classical ClientHello probes for authorized TLS endpoints.
- Verdicts for RFC 10024 hybrids, pure ML-KEM, classical-only and TLS 1.2 results, obsolete Kyber drafts, and other registered draft hybrids.
- Table, JSON, and SARIF 2.1.0 output.
- Offline scoring against `samples/labelled.json`.
- Local OpenSSL 3.5.10 servers for hybrid and classical modes.
