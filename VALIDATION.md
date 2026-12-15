# Validation

Date of the runs below: 2026-12-15.

## Test lab

To validate this tool, Vivek A scanned three servers from `viveka@viveka-lab`: VIVEKA-WEB (nginx 1.30.9, container `viveka-web`, hostname `VIVEKA-WEB`), viveka-tls-hybrid (OpenSSL 3.5.10, hostname `viveka-tls-hybrid`), and viveka-go-hybrid (Go 1.27.5 `crypto/tls`, hostname `viveka-go-hybrid`). The same images also run the classical and TLS 1.2 settings listed below. Each of those containers has its own `viveka-` hostname. Only `viveka-web` is `VIVEKA-WEB`.

```mermaid
flowchart LR
  operator["viveka@viveka-lab"]
  web["VIVEKA-WEB<br/>nginx 1.30.9<br/>127.0.0.1:18448"]
  ossl["viveka-tls-hybrid<br/>OpenSSL 3.5.10<br/>127.0.0.1:18443"]
  go["viveka-go-hybrid<br/>Go 1.27.5<br/>127.0.0.1:18451"]
  operator --> web
  operator --> ossl
  operator --> go
```

| Name | Role | Image and version | What was configured |
| --- | --- | --- | --- |
| viveka-tls-hybrid | OpenSSL, hybrid only | `viveka-lab-openssl:3.5.10`, OpenSSL 3.5.10 (1 Dec 2026), hostname `viveka-tls-hybrid`, user `viveka` | `-groups X25519MLKEM768 -serverpref`. Port 18443. Cert `CN=openssl.viveka.lab`. |
| viveka-tls-hybrid-pref | OpenSSL, hybrid before classical | same image | `-groups X25519MLKEM768:X25519:secp256r1 -serverpref`. Port 18445. |
| viveka-tls-classical-pref | OpenSSL, classical before hybrid | same image | `-groups X25519:secp256r1:X25519MLKEM768 -serverpref`. Port 18446. |
| viveka-tls-classical | OpenSSL, classical only | same image | `-groups X25519:secp256r1:secp384r1 -serverpref`. Port 18444. |
| viveka-tls12 | OpenSSL, TLS 1.2 only | same image | `-tls1_2 -groups X25519:secp256r1 -serverpref`. Port 18447. |
| VIVEKA-WEB (`viveka-web`) | nginx, hybrid in its own tier | `viveka-lab-nginx:1.30.9`, nginx 1.30.9, hostname `VIVEKA-WEB`, user `viveka` | `ssl_ecdh_curve X25519MLKEM768/X25519:secp256r1`. Port 18448. Cert `CN=web.viveka.lab`. |
| viveka-web-classical | nginx, classical only | same image, hostname `viveka-web-classical` | `ssl_ecdh_curve X25519:secp256r1:secp384r1`. Port 18449. |
| viveka-web-capable | nginx, classical tier then hybrid | same image, hostname `viveka-web-capable` | `ssl_ecdh_curve X25519:secp256r1/X25519MLKEM768`. Port 18450. |
| viveka-go-hybrid | Go `crypto/tls`, hybrid only | `viveka-lab-go:1.27.5`, Go 1.27.5, hostname `viveka-go-hybrid`, user `viveka` | `CurvePreferences` = `X25519MLKEM768`. Port 18451. Cert `CN=go.viveka.lab`. |
| viveka-go-classical | Go `crypto/tls`, classical only | same image | `CurvePreferences` = `X25519`, `P-256`. Port 18452. |

How it was built: `docker compose up -d --build` from this repository. Base image `debian:bookworm-slim` pinned to `sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e`. OpenSSL, nginx, and Go were downloaded as release tarballs and checked against the SHA-256 values in the Dockerfiles before compile. Rebuild steps are in [docs/lab-setup.md](docs/lab-setup.md).

What each scenario was there to prove:

- VIVEKA-WEB and viveka-tls-hybrid: a server that prefers the hybrid reports `hybrid`, including when the stack is nginx or OpenSSL rather than the tool's own test double.
- viveka-go-hybrid: Go's stack selects `X25519MLKEM768` when that group is the only one enabled. Go ignores list order, so this image cannot express "classical preferred, hybrid still on."
- The classical containers: rejection of a post-quantum-only ClientHello is `classical-only` or `tls12-only`, rule PQ-KE-001.
- viveka-tls-classical-pref and viveka-web-capable: the server still accepts the hybrid, and a browser-like hello gets `x25519`. That is PQ-KE-002, a note, not PQ-KE-001.

## Environment

| Piece | Version |
| --- | --- |
| Date | 2026-12-15 |
| Python running the tool | 3.12.3 |
| Tool | pqc-handshake-check 0.1.1 |
| `cryptography` | 51.0.1 |
| pytest | 9.2.0 (newer than the 9.0.3 fix for PYSEC-2026-1845) |
| Platform TLS, used only for the certificate read | OpenSSL 3.0.13 (30 Jan 2024) |
| Docker | 29.1.3 |
| Lab OpenSSL | 3.5.10 (1 Dec 2026) |
| Lab nginx | 1.30.9 |
| Lab Go | 1.27.5 |

## Scenarios and commands

Labelled agreement, no network:

```sh
pqc-handshake-check score --samples samples/labelled.json
```

Lab, all ten listeners:

```sh
pqc-handshake-check --delay 0 --timeout 5 \
  127.0.0.1:18443 127.0.0.1:18445 127.0.0.1:18446 \
  127.0.0.1:18444 127.0.0.1:18447 \
  127.0.0.1:18448 127.0.0.1:18449 127.0.0.1:18450 \
  127.0.0.1:18451 127.0.0.1:18452
```

The same lab is what `pytest -m integration` asserts. `make verify` runs that plus lint, types, the unit tests, and a check that the README score block matches the command above.

Invited public servers, one handshake family each. These two publish pages that ask people to try post-quantum TLS. The Open Quantum Safe port is the `ecdsap256` / `X25519MLKEM768` row in `https://test.openquantumsafe.org/assignments.json` as fetched on this date (port 6006). No other public host was contacted.

```sh
python scripts/invited_check.py
```

## Results

Labelled corpus (unchanged from 0.1.0):

| Rule | Positives | Detected | False positives |
| --- | --- | --- | --- |
| verdict | 49 | 49/49 = 1.000 | |
| PQ-KE-001 | 9 | 9/9 = 1.000 | 0/40 = 0.000 |
| PQ-KE-002 | 5 | 5/5 = 1.000 | 0/44 = 0.000 |
| PQ-KE-003 | 5 | 5/5 = 1.000 | 0/44 = 0.000 |
| PQ-KE-004 | 4 | 4/4 = 1.000 | 0/45 = 0.000 |

Lab listeners:

| Target | Planted | Verdict | Rule | Match |
| --- | --- | --- | --- | --- |
| 127.0.0.1:18443 viveka-tls-hybrid | hybrid only | `hybrid`, group 4588, TLS 1.3, cert column empty | none | yes |
| 127.0.0.1:18445 viveka-tls-hybrid-pref | hybrid first | `hybrid`, group 4588, cert `CN=openssl.viveka.lab` | none | yes |
| 127.0.0.1:18446 viveka-tls-classical-pref | classical first, hybrid enabled | `pq-capable-not-preferred`, negotiated `x25519`, PQ group 4588 | PQ-KE-002 note | yes |
| 127.0.0.1:18444 viveka-tls-classical | classical only | `classical-only`, `x25519` | PQ-KE-001 | yes |
| 127.0.0.1:18447 viveka-tls12 | TLS 1.2 only | `tls12-only` | PQ-KE-001 | yes |
| 127.0.0.1:18448 VIVEKA-WEB | hybrid tier | `hybrid`, group 4588, cert `CN=web.viveka.lab` | none | yes |
| 127.0.0.1:18449 viveka-web-classical | classical only | `classical-only` | PQ-KE-001 | yes |
| 127.0.0.1:18450 viveka-web-capable | classical tier, then hybrid | `pq-capable-not-preferred` | PQ-KE-002 note | yes |
| 127.0.0.1:18451 viveka-go-hybrid | hybrid only | `hybrid`, group 4588, cert column empty | none | yes |
| 127.0.0.1:18452 viveka-go-classical | classical only | `classical-only`, cert `CN=go.viveka.lab` | PQ-KE-001 | yes |

Lab totals: 10 planted configurations, 10 detections, 0 misses, 0 false positives. The process exit status on the ten-row command was 1 because PQ-KE-001 is a warning. PQ-KE-002 stayed a note.

Invited public servers:

| Target | Verdict | Group | Rules |
| --- | --- | --- | --- |
| pq.cloudflareresearch.com:443 | `hybrid` | 4588 `X25519MLKEM768` | none |
| test.openquantumsafe.org:6006 | `hybrid` | 4588 `X25519MLKEM768` | none |

Both were reached. 2 detections, 0 misses, 0 false positives. They are test servers, not a claim about any other deployment.

## What it missed, and why

- The certificate column is empty for viveka-tls-hybrid and viveka-go-hybrid. Those servers allow only `X25519MLKEM768`. The certificate read uses the platform OpenSSL 3.0.13, which cannot finish that handshake. The verdict still came from the Python ClientHello and was `hybrid`.
- A middlebox that drops a split ClientHello was not planted. That path stays `inconclusive` by design, so it would be a miss for PQ-KE-001. It is not in the 10/10 above.
- Go 1.27 cannot be configured so that `x25519` wins while `X25519MLKEM768` stays enabled, because `CurvePreferences` order is ignored. That case was measured on OpenSSL and on nginx instead.
- ML-KEM-512 was not offered a real key share. No lab server asked for it.
- No third-party production hostname was scanned, and no project is named here as vulnerable.

The labelled false-positive rates did not change. They are still the figures in the README.
