# Questions people ask

## Is a classical-only result a vulnerability?

No. PQ-KE-001 means the server finished on a classical group or on TLS 1.2, and it rejected a post-quantum ClientHello. `x25519` is not a broken algorithm. NIST IR 8547 describes hybrids as a transition. Fix the server configuration when you are allowed to, then scan it again.

## Can I point this at the whole internet?

No. Only use this tool on systems you own or are explicitly authorized to assess. The notice in `--help` is a notice. The program cannot tell whether you are allowed to connect.

Two public hosts are the exception recorded in [VALIDATION.md](../VALIDATION.md), because they publish pages that ask people to test post-quantum handshakes: `pq.cloudflareresearch.com` and `test.openquantumsafe.org`. Do not add other names to that list because they look interesting.

## Why is the certificate column a dash?

The certificate is read with a second connection through the TLS library on your machine. Ubuntu 24.04's OpenSSL 3.0 cannot finish a handshake that allows only `X25519MLKEM768`. Hybrid-only servers then show a dash. The verdict still comes from the first handshake, which this tool builds itself. A server that also accepts `x25519` will show the certificate.

The second connection uses `CERT_NONE` on purpose. It reports the key type and size. It does not tell you whether to trust the certificate.

## Why did I get inconclusive instead of classical-only?

The post-quantum hello timed out, the TCP connection closed before a ServerHello on both large hellos, or the server sent an alert this tool does not treat as a clean rejection (`internal_error`, `decode_error`, `unrecognized_name`). A middlebox that drops the large ClientHello is a miss for PQ-KE-001, not a false alarm. See [troubleshooting](troubleshooting.md).

## What is PQ-KE-002?

The server can do a current group, and a browser-like client still gets `x25519` or `secp256r1`. On OpenSSL 3.5 that happens when the hybrid and the classical group sit in the same `:` tier and the client sent the classical key share first, or when the classical groups are in a higher `/` tier. It is a note unless you pass `--strict`.

## Related open-source tools

SSLyze (AGPL-3.0) and testssl.sh (GPL-2.0) are general TLS scanners. This project is not affiliated with them and contains none of their code.

## Why are there three nginx ports if there is one VIVEKA-WEB?

`viveka-web` is VIVEKA-WEB. `viveka-web-classical` and `viveka-web-capable` are the same nginx image with two other TLS settings, so those cases can be scanned without changing the web server. `docker exec viveka-web hostname` prints `VIVEKA-WEB`. The same command prints `viveka-web-classical` and `viveka-web-capable` on the other two. `viveka-tls-hybrid` and `viveka-go-hybrid` print those names.

## Why does Go in the lab not have a "classical but still capable" mode?

From Go 1.24 on, `CurvePreferences` is a set. The order is ignored. If `X25519MLKEM768` is enabled, Go's own preference selects it when the client sent that share. The lab's viveka-go-hybrid and viveka-go-classical show the two outcomes Go can actually produce. The "capable but not preferred" case is the nginx container viveka-web-capable and the OpenSSL container viveka-tls-classical-pref.

## The score command printed 1.000. Is that a field false-positive rate?

No. `samples/labelled.json` is a hand-labelled set of probe results. The score checks that the verdict function agrees with those labels. It does not open a socket. The live checks are the lab and the two invited servers, written up in VALIDATION.md.
