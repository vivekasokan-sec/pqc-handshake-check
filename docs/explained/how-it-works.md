# How a scan works

## Beginner explanation

A scan answers one question: when a normal TLS 1.3 client offers a [hybrid key exchange](hybrid-key-exchange.md) and a classical one, which one does the server pick?

## The three handshakes

1. **Preference.** This is the browser-shaped [ClientHello](client-hello.md). It offers `X25519MLKEM768`, two other hybrids from RFC 10024, `x25519`, `secp256r1`, and `secp384r1`. It includes key shares for `X25519MLKEM768` and `x25519`, and it allows TLS 1.3 and TLS 1.2.
2. **Capability.** Sent only when the preference handshake did not select a current post-quantum group. It offers only current hybrid and ML-KEM groups, with one `X25519MLKEM768` key share, and TLS 1.3 only.
3. **Small classical hello.** Sent only when both of the above time out or the TCP connection closes before a ServerHello. A big ClientHello is what some middleboxes drop. If the small hello then succeeds, the result stays `inconclusive`. It is not called classical-only.

The program stops early. A preference handshake that already selected `X25519MLKEM768` does not send the other two.

## What is recorded

The cleartext part of the server's answer: the TLS version, the selected group, a [HelloRetryRequest](hello-retry-request.md), or an alert. The certificate is read on a second connection when the platform TLS stack can finish one. That second connection does not check trust. See [What is a SARIF file?](sarif.md) for the report format.

## A small example

Against VIVEKA-WEB in the lab (nginx, hybrid group in its own first tier):

- Preference selects `X25519MLKEM768`.
- Capability is not sent.
- Verdict is `hybrid`. No rule fires.

Against viveka-tls-classical (OpenSSL, no hybrid group):

- Preference selects `x25519`.
- Capability is rejected.
- Verdict is `classical-only`. Rule PQ-KE-001 fires as a warning.

## Why it matters

Cloudflare measured origin servers in 2024 and again in 2026. Advertising a post-quantum group, or even having it compiled in, is not the same as selecting it for the clients you actually have. The two handshakes above are how this tool separates those cases. The verdicts are listed in [Verdicts](verdicts.md).
