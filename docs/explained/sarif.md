# What is a SARIF file?

## Beginner explanation

SARIF is a JSON format for analysis results. Version 2.1.0 is the one GitHub and other reviewers already know how to open. This tool writes it when you pass `--format sarif`.

## What you will see

The file names the tool, the rules PQ-KE-001 through PQ-KE-005, and one result per finding. A target with no finding does not get a result row. The rule help links point at RFC 10024, not at a project homepage.

The run also lists the references the rules are based on: RFC 10024, RFC 8446, the IANA TLS parameters registry, NIST IR 8547 (`10.6028/NIST.IR.8547`), and FIPS 203 (`10.6028/NIST.FIPS.203`). There is no CWE id. Classical `x25519` is not filed as a broken algorithm.

## A simple example

```sh
pqc-handshake-check --delay 0 --format sarif --output lab.sarif 127.0.0.1:18444
```

On the lab's classical OpenSSL server this writes a SARIF file whose result rule is PQ-KE-001. The same command against VIVEKA-WEB (`127.0.0.1:18448`) writes a run with an empty results list, because that server selects the hybrid and no rule fires.

A sample from the lab is in [docs/sample-output/lab-report.sarif](../sample-output/lab-report.sarif). It contains loopback addresses and certificates for `viveka.lab` only.

## Why it matters

A table is easy to read once. SARIF is what you keep, diff, or hand to a reviewer. The JSON format (`--format json`) is the same facts without the SARIF wrapper, including the probes that did not fire a rule.
