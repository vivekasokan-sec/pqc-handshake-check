# Contributing

Only use this tool on systems you own or are explicitly authorized to assess. Do not point tests, examples, or pull requests at hosts you are not allowed to scan. Lab names are under `viveka.lab`. Do not commit keys, tokens, or packet captures from real systems.

The repository is https://github.com/vivekasokan-sec/pqc-handshake-check.

## Setup

Python 3.11 or newer.

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
make verify
```

`make verify` runs ruff, mypy, the unit tests, the Docker lab tests, and a check that the score block in `README.md` matches `samples/labelled.json`.

`make verify-invited` connects to the two public servers that invite post-quantum tests. It is not part of `make verify`, and it is not part of CI.

The first integration run builds OpenSSL 3.5.10, nginx 1.30.9, and Go 1.27.5. Later runs reuse the local images. Rebuild after you change a Dockerfile.

`pytest` is pinned to 9.2.0, which is newer than the 9.0.3 release that fixed PYSEC-2026-1845.

## Group registry

Names, code points, and the Recommended column in `src/pqc_handshake_check/groups.py` come from the IANA TLS Supported Groups registry. `REGISTRY_DATE` is the "Last Updated" value of the text file that was copied. When you refresh the table, update that date from the file you copied. Do not invent code points.

Do not add a CWE, ATT&CK, ATLAS, or OWASP id because it sounds related. Classical-only TLS is a migration finding.

## Tests

Every verdict and parser behavior needs a passing and a failing case. Live lab checks belong in `tests/test_integration.py`. If you change `decide` or the labelled corpus, update the measured block in `README.md` from a fresh score run.

## Lab names

Prompts in demos are `viveka@viveka-lab:~$`. Hostnames are `VIVEKA-WEB`, `viveka-tls-hybrid`, and `viveka-go-hybrid`. Container names are lowercase `viveka-*`. Do not rename them to a person's full surname, and do not add an employer or a course name.
