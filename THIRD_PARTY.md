# Third-party components and data

## IANA TLS Supported Groups

Names and code points in src/pqc_handshake_check/groups.py come from the IANA TLS Supported Groups registry (last updated 2026-11-05), which IANA and the IETF Trust have dedicated to the public domain.

The copy is the names, the code points, and the Recommended column. The Kind column is this project's classification. Source URL: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8

## cryptography

cryptography (pyca) is a runtime dependency declared in pyproject.toml. It is not vendored. Licence: Apache-2.0 OR BSD-3-Clause.

## Build-time downloads

These are fetched when a lab image is built. They are not copied into the source tree, the sdist, or the wheel. This repository does not publish a built image. A published image would need their licence texts beside it.

- Debian bookworm-slim, the base image. Packages in that image keep their own licences.
- OpenSSL 3.5.10, Apache-2.0.
- nginx 1.30.9, BSD-2-Clause.
- Go 1.27.5, BSD-3-Clause. The lab server uses Go's `crypto/tls`.
