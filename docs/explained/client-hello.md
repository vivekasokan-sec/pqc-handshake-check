# ClientHello

## Beginner explanation

The ClientHello is the first TLS message. The client lists the groups it supports and, for TLS 1.3, attaches key shares for the groups it hopes the server will pick. The server then chooses one group. It does not have to choose the first group in the list.

## What this tool sends

The preference ClientHello is built in Python. It does not call the OpenSSL installed on your machine, so an older system library can still ask the question.

Rough contents:

1. Supported versions: TLS 1.3 and TLS 1.2.
2. Supported groups, most preferred first: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `x25519`, `secp256r1`, `secp384r1`.
3. Key shares for `X25519MLKEM768` (1,216 bytes) and `x25519` (32 bytes).
4. Server Name Indication when the target is a DNS name. IP addresses are connected without a name unless you pass `--sni`.

The cipher list is the usual TLS 1.3 AES-GCM and ChaCha20 suites, plus TLS 1.2 ECDHE suites. There is no CBC suite and no RSA key transport. A server that speaks only those old suites comes back `inconclusive`.

## A simple example

On 15 December 2026 the preference ClientHello to `pq.cloudflareresearch.com` was answered with TLS 1.3 and group 4588, `X25519MLKEM768`. That server publishes a page for this kind of check. The same ClientHello to viveka-tls-classical in the lab was answered with group 29, `x25519`.

## Why it matters

Cloudflare wrote on 29 September 2023 that a Kyber key share no longer fits in one typical TCP packet, and that some middleboxes drop a split ClientHello ([post-quantum to origins](https://blog.cloudflare.com/post-quantum-to-origins/)). On 5 March 2024 they reported that 0.34% of connections to origins would have failed when the post-quantum key share was sent first ([the state of the post-quantum Internet](https://blog.cloudflare.com/pq-2024/)). Asking whether the group is enabled misses both the selection and that failure mode.

The group codes in the report come from the [IANA snapshot](groups.md) dated 2026-11-05.
