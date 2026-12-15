# Rebuild the lab

Vivek A ran this lab from the client shell `viveka@viveka-lab:~$`. Four machines were involved. Nothing else was built.

| Machine | What it is |
| --- | --- |
| viveka-lab | The client. You type the commands at `viveka@viveka-lab:~$`. The compose project has the same name. There is no extra container for the client. |
| VIVEKA-WEB | The web server. nginx 1.30.9, container `viveka-web`, hostname `VIVEKA-WEB`, user `viveka`, port `127.0.0.1:18448`. Certificate `CN=web.viveka.lab`. |
| viveka-tls-hybrid | The OpenSSL TLS server. OpenSSL 3.5.10, hostname `viveka-tls-hybrid`, user `viveka`, port `127.0.0.1:18443`. Certificate `CN=openssl.viveka.lab`. |
| viveka-go-hybrid | The Go TLS server. Go 1.27.5 `crypto/tls` (not BoringSSL), hostname `viveka-go-hybrid`, user `viveka`, port `127.0.0.1:18451`. Certificate `CN=go.viveka.lab`. |

The same three images are started again with other TLS settings, so each case can be scanned on its own port. Each of those containers has its own `viveka-` hostname. Only `viveka-web` is `VIVEKA-WEB`.

## 1. Start the containers

From the repository root, with Docker installed:

```sh
docker compose up -d --build
```

The first build checks the OpenSSL 3.5.10, nginx 1.30.9, and Go 1.27.5 tarballs against the SHA-256 values in the Dockerfiles, then compiles them. Expect several minutes. Later runs print `Running` or `Started` and exit 0. The images are `viveka-lab-openssl:3.5.10`, `viveka-lab-nginx:1.30.9`, and `viveka-lab-go:1.27.5`.

## 2. Check the four machines

```sh
docker compose ps --format '{{.Name}} {{.Status}} {{.Ports}}'
```

Expected: `viveka-web`, `viveka-tls-hybrid`, and `viveka-go-hybrid` are `Up`, on ports 18448, 18443, and 18451, bound to `127.0.0.1` only.

```sh
docker exec viveka-web hostname
docker exec viveka-tls-hybrid hostname
docker exec viveka-go-hybrid hostname
docker exec viveka-web id
```

Expected:

```text
VIVEKA-WEB
viveka-tls-hybrid
viveka-go-hybrid
uid=999(viveka) gid=999(viveka) groups=999(viveka)
```

```sh
docker exec viveka-web-classical hostname
```

Expected:

```text
viveka-web-classical
```

That container is another TLS setting of the nginx image. It is not `VIVEKA-WEB`.

Each container generates a two-day RSA-2048 certificate at start. Nothing is written into the git tree.

## 3. TLS settings on those images

OpenSSL 3.5 treats a colon-separated group list as one tier. Unless `-serverpref` is set, the server takes the client's first key share in that tier. A slash starts a lower tier. `ssl_prefer_server_ciphers` does not change TLS 1.3 group selection. Go ignores the order of `CurvePreferences`.

| Container | Image | Port | TLS setting |
| --- | --- | --- | --- |
| viveka-tls-hybrid | OpenSSL | 18443 | `-groups X25519MLKEM768` and `-serverpref` |
| viveka-tls-hybrid-pref | OpenSSL | 18445 | `X25519MLKEM768` before `X25519` and `secp256r1`, `-serverpref` |
| viveka-tls-classical-pref | OpenSSL | 18446 | `X25519` and `secp256r1` before the hybrid, `-serverpref` |
| viveka-tls-classical | OpenSSL | 18444 | `X25519`, `secp256r1`, `secp384r1` only |
| viveka-tls12 | OpenSSL | 18447 | TLS 1.2 only, `X25519` and `secp256r1` |
| viveka-web (`VIVEKA-WEB`) | nginx | 18448 | `ssl_ecdh_curve X25519MLKEM768/X25519:secp256r1` |
| viveka-web-classical | nginx | 18449 | classical groups only |
| viveka-web-capable | nginx | 18450 | `X25519:secp256r1/X25519MLKEM768` |
| viveka-go-hybrid | Go | 18451 | `CurvePreferences` = `X25519MLKEM768` only |
| viveka-go-classical | Go | 18452 | `X25519` and `P-256` only |

## 4. Scan

```sh
pqc-handshake-check --delay 0 --timeout 5 \
  127.0.0.1:18448 127.0.0.1:18449 127.0.0.1:18450
```

Expected exit status 1, and this table:

```text
TARGET           TLS     NEGOTIATED      PQ              CERT                              VERDICT                   RULES
---------------  ------  --------------  --------------  --------------------------------  ------------------------  ---------
127.0.0.1:18448  TLS1.3  X25519MLKEM768  X25519MLKEM768  RSA 2048 sha256WithRSAEncryption  hybrid                    -
127.0.0.1:18449  TLS1.3  x25519          no              RSA 2048 sha256WithRSAEncryption  classical-only            PQ-KE-001
127.0.0.1:18450  TLS1.3  x25519          X25519MLKEM768  RSA 2048 sha256WithRSAEncryption  pq-capable-not-preferred  PQ-KE-002
```

```sh
echo $?
```

Expected:

```text
1
```

The full ten-row table from 15 December 2026 is in [sample-output/lab-table.txt](sample-output/lab-table.txt). If a row does not match, read `docker logs` for that container and [troubleshooting](troubleshooting.md).

## 5. Stop

Leave the containers running if you are still testing. When you are done:

```sh
docker compose stop
```

Expected: each container line ends with `Stopped`.
