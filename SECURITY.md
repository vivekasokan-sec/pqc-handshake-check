# Security policy

`pqc-handshake-check` is a local command-line program. It is not a network service, and it does not listen for traffic.

## Reporting

Report a vulnerability in this program through the private security advisory flow on the repository host. Include the version, the input that triggers the issue, and the effect you observed. Do not include credentials, packet captures from systems you are not allowed to share, or live hostnames that are not yours.

A `classical-only` or `tls12-only` result is a migration finding about an endpoint you were authorized to assess. It is not a vulnerability report against this project, and it is not a claim that the negotiated classical group is broken.

## Scope

In scope: the ClientHello builder, the handshake parser, verdict rules, SARIF and JSON output, and the Docker lab images under `docker/`.

The lab images generate an ephemeral RSA-2048 certificate at start. The subjects are `CN=openssl.viveka.lab`, `CN=web.viveka.lab`, and `CN=go.viveka.lab`. The keys are not committed. Do not publish the images or reuse a container as a production listener.

## What a scan does

A scan opens TLS connections and writes ClientHello messages. It records the cleartext ServerHello, HelloRetryRequest, alert, or TCP close, and it may open one more connection to read a certificate. Certificate verification is off on that connection (`CERT_NONE`): the tool inspects the certificate, it does not authenticate the peer. The report can contain hostnames and certificate subjects.

The authorized-use notice in the help text is a notice. The program cannot tell whether you are allowed to connect to a host.

## Dependencies

Development installs pin `pytest==9.2.0`, which is newer than the 9.0.3 fix for PYSEC-2026-1845 (CVE-2025-71176). `cryptography==51.0.1` and `setuptools==84.2.1` are pinned in `pyproject.toml`. Docker base images are pinned by digest. GitHub Actions are pinned by commit SHA.
