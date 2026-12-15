# Troubleshooting

## `error: provide a target or --hosts` (exit 2)

You ran `pqc-handshake-check scan` with nothing to connect to. Pass a host, or a file:

```sh
pqc-handshake-check 127.0.0.1:18448
pqc-handshake-check --hosts samples/hosts.example.txt
```

The example file is comments only until you remove the `#` from a line. Expected result with the line still commented: exit 2 and the same error.

## A lab port refuses the connection

The containers listen on 127.0.0.1 only.

```sh
docker compose ps
```

You want `viveka-web`, `viveka-tls-hybrid`, and `viveka-go-hybrid` listed as running. If they exited, read the log:

```sh
docker logs viveka-web
```

A missing image is rebuilt with:

```sh
docker compose up -d --build
```

The first build compiles OpenSSL 3.5.10 and nginx 1.30.9. That takes a few minutes. Later starts reuse `viveka-lab-openssl:3.5.10`, `viveka-lab-nginx:1.30.9`, and `viveka-lab-go:1.27.5`.

## The verdict is inconclusive and the note mentions a smaller ClientHello

Both large handshakes failed, and the small classical one succeeded. The tool will not call that classical-only. Try the host from a network path that does not drop packets over about 1,500 bytes, or raise `--timeout`.

## The verdict is inconclusive and the alert is internal_error

That alert is not treated as "the server rejected the group." It can mean the server crashed on the key share. Capture it with `--format json` and look at `probes`. Do not file it as a false positive for PQ-KE-001.

## `make verify` says the README score block does not match

You changed `decide` or `samples/labelled.json`. Run:

```sh
.venv/bin/pqc-handshake-check score --samples samples/labelled.json
```

Paste that output into the known-limits section of README.md. The block has to match exactly, including the blank lines.

## Docker says it cannot pull debian

The Dockerfiles pin `debian:bookworm-slim` by digest `sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e`. An anonymous pull from Docker Hub can return HTTP 429. That happened on the first build of this lab. Retry later. The image id after a successful pull is `e67eeead736f`. Do not delete the digest to make the build start.

A warning that the legacy builder is in use, because buildx is not installed, is not a failure. The images still build.

## A lab server says "inconclusive" right after it starts

Docker opens the published port as soon as the container starts, but the server inside still has to create its certificate. A scan in that gap gets a closed connection and reports `inconclusive`. Wait a few seconds and scan again. The integration tests do this on their own: they wait until each server answers a TLS ClientHello before the first scan.

## `docker compose` cannot talk to the daemon

```text
Cannot connect to the Docker daemon
```

The daemon is not running. Start it the way this machine usually starts Docker, then repeat `docker compose up -d`. The lab ports are bound to `127.0.0.1` only, so a host firewall is not in front of them. A refused connection means the container is not up.

## A port is already allocated

An older compose project can still hold 18443–18452. `docker ps` shows the container name. Stop that project, then start this one. This lab's project name is `viveka-lab`.

## nginx exits with `unknown directive "return"`

This image is built with `--without-http_rewrite_module`, because that module needs PCRE and the lab does not use rewrites. `return` is a rewrite-module directive. The shipped config uses an empty `location / { }`. Do not add `return 200`.

## nginx exits with `Permission denied` on `/opt/nginx/client_body_temp`

The server runs as user `viveka`, who cannot create directories under `/opt/nginx`. The first build of this lab failed that way. The config now sets `client_body_temp_path` and the other temp paths under `/tmp`, and `/opt/nginx/logs` is mode `1777` for the default error log. If you still see the error, the running image is older than that config:

```sh
docker compose up -d --build viveka-web
docker logs viveka-web
```

Expected after a good start: the log does not repeat the `mkdir()` error, and `docker compose ps` shows `viveka-web` as `Up`.

## The certificate subject is not the name you typed

The subject comes from the certificate the server sent, not from your `--sni` value. In this lab the subjects are `openssl.viveka.lab`, `web.viveka.lab`, and `go.viveka.lab`. A dash means the second connection did not complete. See the FAQ.
