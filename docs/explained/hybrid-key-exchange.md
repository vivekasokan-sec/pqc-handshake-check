# Hybrid key exchange

## Beginner explanation

A hybrid key exchange runs a classical algorithm and a post-quantum algorithm and mixes the two shared secrets. If one of them is broken later, the other still protects the session.

## The group this tool treats as current

`X25519MLKEM768` is the hybrid most browsers send. Its TLS code point is 4588. The name means X25519 plus ML-KEM-768. ML-KEM-768 is the parameter set NIST recommends in FIPS 203. The TLS packaging is RFC 10024 (August 2026).

Two other RFC 10024 groups are in the preference list:

- `SecP256r1MLKEM768` (4587), P-256 plus ML-KEM-768
- `SecP384r1MLKEM1024` (4589), P-384 plus ML-KEM-1024

Pure ML-KEM, with no classical half, is a different result (`pq-only`). It is a successful post-quantum handshake. It becomes a warning only if you pass `--require-hybrid`.

## A simple example

The client sends a 1,216-byte key share: the ML-KEM-768 encapsulation key (1,184 bytes) and then the X25519 public key (32 bytes). The server answers with a 1,120-byte share: the ML-KEM ciphertext (1,088 bytes) and its X25519 public key (32 bytes). The tool checks those lengths when it knows them. A mismatch is a note. It does not change the verdict.

The shares are real keys. RFC 10024 says the server must reject a malformed encapsulation key, so a dummy share would make a capable server look broken.

## Why it matters

An older draft, `X25519Kyber768Draft00` (code point 25497), is marked obsolete by IANA and by RFC 10024. This tool does not offer it. If a server selects it anyway, the verdict is `obsolete-draft` (PQ-KE-003), not `hybrid`.

`cryptography` 51.0.1 can build ML-KEM-768 and ML-KEM-1024. It cannot build ML-KEM-512. A HelloRetryRequest that names `MLKEM512` is recorded and still counts as evidence of a current group. The tool does not invent an 800-byte share.
