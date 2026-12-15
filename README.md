[![CI](https://github.com/vivekasokan-sec/pqc-handshake-check/actions/workflows/ci.yml/badge.svg)](https://github.com/vivekasokan-sec/pqc-handshake-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/vivekasokan-sec/pqc-handshake-check/blob/main/LICENSE)

# pqc-handshake-check

Check whether an authorized TLS server negotiates a post-quantum or [hybrid key exchange](docs/explained/hybrid-key-exchange.md).

Only use this tool on systems you own or are explicitly authorized to assess.

## The problem

On 5 March 2024 Cloudflare reported that 0.34% of TLS connections to customer origins would have failed when the client sent a [post-quantum key share](docs/explained/hybrid-key-exchange.md) first, mostly because the [ClientHello](docs/explained/client-hello.md) no longer fits in one packet or because the server mishandles [HelloRetryRequest](docs/explained/hello-retry-request.md) ([The state of the post-quantum Internet](https://blog.cloudflare.com/pq-2024/)).

## Why it matters now

By 8 September 2026 the share of origins that could complete a post-quantum handshake had grown from about 0.5% to 12.8%, and advertising a [group](docs/explained/groups.md) was still counted apart from selecting it ([Automatic Key Exchange](https://blog.cloudflare.com/automatic-key-exchange-for-origins/)). NIST FIPS 203 standardizes ML-KEM ([10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203)). RFC 10024 (August 2026) specifies the TLS hybrid that combines it with a classical key agreement. NIST IR 8547 ([10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547)) describes hybrids as a transition. It does not say that a classical group is already broken.

## The gap

A server can list a post-quantum group, or have the code compiled in, and still give a browser-like client a classical group. A large ClientHello can be dropped on the way, and a HelloRetryRequest can fail after the server asks for a different share. A list of enabled groups does not record which of those happened.

## Where this fits

[A scan](docs/explained/how-it-works.md) complements that inventory. It answers a different question: which group the server selected, whether a current post-quantum group was available at all, and whether a HelloRetryRequest completed. The result is a table or a [SARIF file](docs/explained/sarif.md). It does not sweep ciphers, and it does not test vulnerabilities.

## Findings

On 15 December 2026 the [lab](docs/lab-setup.md) matched 10 of 10 planted configurations, with 0 misses and 0 false positives. The process exit status on that run was 1, because PQ-KE-001 is a warning. Two public servers that publish themselves for this kind of test, `pq.cloudflareresearch.com:443` and `test.openquantumsafe.org:6006`, both negotiated group 4588 (`X25519MLKEM768`) and raised no rules (2 of 2). The labelled file agrees on 49 of 49 probe results. The per-rule counts are in [Known limits](#known-limits) and match `samples/labelled.json`. Commands and the miss column are in [VALIDATION.md](VALIDATION.md).

![Lab scan from viveka@viveka-lab](docs/demo/pqc-handshake-check.svg)

A full table, JSON, and SARIF from the same lab are in [docs/sample-output/](docs/sample-output/).

## Quick start

You need Python 3.11 or newer, and Docker if you want the lab. If a command fails, see [troubleshooting](docs/troubleshooting.md).

1. Create a virtual environment. This prints nothing and exits 0.

```sh
python3 -m venv .venv
```

2. Check the interpreter.

```sh
.venv/bin/python -V
```

Expected: a version of 3.11 or newer, for example `Python 3.12.3`.

3. Install the tool.

```sh
.venv/bin/pip install -e .
```

Expected: the last line contains `Successfully installed` and `pqc-handshake-check-0.1.1`.

4. Confirm the command.

```sh
.venv/bin/pqc-handshake-check --version
```

Expected:

```text
pqc-handshake-check 0.1.1
```

`pip install -e ".[dev]"` adds the test tools. Then `make verify` runs lint, types, tests, and a check that the numbers below still match.

5. Start the lab. The first build compiles OpenSSL and nginx and takes several minutes. Later starts are quick. The web server is **VIVEKA-WEB** (container `viveka-web`, port 18448). The same nginx image is also started with two other TLS settings, on 18449 and 18450. Those two are not extra copies of the hostname. Rebuild steps are in [lab setup](docs/lab-setup.md).

```sh
docker compose up -d --build
```

Expected: the command exits 0. Each service line ends with `Started` or `Running`.

6. Check that the three servers are up.

```sh
docker compose ps --format '{{.Name}} {{.Status}} {{.Ports}}'
```

Expected: `viveka-web`, `viveka-tls-hybrid`, and `viveka-go-hybrid` are listed, each status starts with `Up`, and the ports are `127.0.0.1:18448`, `127.0.0.1:18443`, and `127.0.0.1:18451`.

7. Scan VIVEKA-WEB and the two other nginx settings. Port 18448 prefers the hybrid. Port 18449 allows only classical groups. Port 18450 prefers `x25519` and still accepts the hybrid. How to read each word is in [Verdicts](docs/explained/verdicts.md). Questions about a row are in the [FAQ](docs/faq.md).

```sh
pqc-handshake-check --delay 0 --timeout 5 \
  127.0.0.1:18448 127.0.0.1:18449 127.0.0.1:18450
```

Expected table (the process then exits 1, because one row is a warning):

```text
TARGET           TLS     NEGOTIATED      PQ              CERT                              VERDICT                   RULES
---------------  ------  --------------  --------------  --------------------------------  ------------------------  ---------
127.0.0.1:18448  TLS1.3  X25519MLKEM768  X25519MLKEM768  RSA 2048 sha256WithRSAEncryption  hybrid                    -
127.0.0.1:18449  TLS1.3  x25519          no              RSA 2048 sha256WithRSAEncryption  classical-only            PQ-KE-001
127.0.0.1:18450  TLS1.3  x25519          X25519MLKEM768  RSA 2048 sha256WithRSAEncryption  pq-capable-not-preferred  PQ-KE-002
```

8. Read the exit status.

```sh
echo $?
```

Expected:

```text
1
```

| Column | Meaning |
| --- | --- |
| TLS | Version the server finished on. |
| NEGOTIATED | Group selected for the browser-like hello. |
| PQ | Current post-quantum group seen, or `no` when the server rejected that hello. |
| CERT | Key type, size, and signature. A dash means the second connection did not finish. Trust is not checked. |
| VERDICT | One word for the target. |
| RULES | `PQ-KE-001` is a warning (exit 1). `PQ-KE-002` is a note (exit 0 unless you pass `--strict`). |

Other commands:

```sh
pqc-handshake-check --hosts hosts.txt --format json --output report.json
pqc-handshake-check --hosts hosts.txt --format sarif --output report.sarif
pqc-handshake-check groups
```

Batch files take one target per line. `--delay` defaults to 0.5 seconds between handshakes. There is no worker pool.

## Problem background

- Cloudflare, "The state of the post-quantum Internet", 5 Mar 2024. https://blog.cloudflare.com/pq-2024/
- Cloudflare, "Automatic Key Exchange: faster, post-quantum secure origin handshakes". https://blog.cloudflare.com/automatic-key-exchange-for-origins/
- RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3. https://www.rfc-editor.org/info/rfc10024
- RFC 8446 (TLS 1.3) and RFC 8701 (GREASE). https://www.rfc-editor.org/info/rfc8446 and https://www.rfc-editor.org/info/rfc8701
- NIST FIPS 203 (ML-KEM). https://csrc.nist.gov/pubs/fips/203/final

## Our approach

Performs a TLS 1.3 handshake with a host that you are authorised to test and reports which key-exchange group was negotiated, whether it is post-quantum or hybrid, and whether the server copes with a large ClientHello and a HelloRetryRequest. The group table and the classification are this project's own.

## Third-party components and data

- IANA TLS Supported Groups registry snapshot dated 2026-11-05 (public domain per the IANA and IETF licensing statement), in `src/pqc_handshake_check/groups.py`.
- cryptography (pyca), Apache-2.0 OR BSD-3-Clause (runtime dependency).

Licence text and the build-time downloads that are not shipped in this package are in [THIRD_PARTY.md](THIRD_PARTY.md).

## Related open-source tools

SSLyze (AGPL-3.0) and testssl.sh (GPL-2.0) are general TLS scanners. This project is not affiliated with them and contains none of their code.

Product and project names are trademarks of their owners. They are used only to say what this tool reads, writes or relates to. This project is not affiliated with or endorsed by them.

## Known limits

The labelled file `samples/labelled.json` is 49 hand-written probe results, not a scan of the internet. Reproduce the agreement numbers with:

```sh
pqc-handshake-check score --samples samples/labelled.json
```

```text
samples: 49
verdict agreement: 49/49 = 1.000

PQ-KE-001 no-current-pq-key-exchange
  positives: 9
  detected: 9/9 = 1.000
  false positives: 0/40 = 0.000

PQ-KE-002 pq-capable-not-preferred
  positives: 5
  detected: 5/5 = 1.000
  false positives: 0/44 = 0.000

PQ-KE-003 obsolete-kyber-draft
  positives: 5
  detected: 5/5 = 1.000
  false positives: 0/44 = 0.000

PQ-KE-004 draft-hybrid-only
  positives: 4
  detected: 4/4 = 1.000
  false positives: 0/45 = 0.000
```

On that file the [false-positive](docs/faq.md) rate for each scored rule is 0. A [middlebox](docs/explained/client-hello.md) that drops the large ClientHello still produces `inconclusive`, which is a miss for PQ-KE-001, not a false positive. A TCP close on the post-quantum hello is counted as a rejection, which can be a false `classical-only` if a middlebox is what closed it. Group names are the IANA snapshot of 2026-11-05. [ML-KEM-512](docs/explained/hybrid-key-exchange.md) shares are not built. More of this is in the [FAQ](docs/faq.md) and [troubleshooting](docs/troubleshooting.md).

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.

Author: Vivek Asokan. License: MIT.

[CHANGELOG](CHANGELOG.md) · [CITATION.cff](CITATION.cff) · [CONTRIBUTING](CONTRIBUTING.md) · [ROADMAP](ROADMAP.md) · [SECURITY](SECURITY.md)
