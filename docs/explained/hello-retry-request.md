# HelloRetryRequest

## Beginner explanation

A HelloRetryRequest is the server saying: I want a different group than the one you sent a key share for. Please start the handshake again on this same connection and include that share.

The retry message is recognized by a fixed random value, the SHA-256 of the text `HelloRetryRequest`. That value is in RFC 8446.

## What this tool does with one

It answers one HelloRetryRequest when it can build the requested key share. The second ClientHello reuses the same client random and session id, and it echoes a cookie if the server sent one. A second HelloRetryRequest is not followed.

If the requested group is `MLKEM512`, the share cannot be built with the pinned `cryptography` release. The outcome is `hrr-unanswered`. That still counts as evidence the server asked for a current post-quantum group. It does not become `classical-only`.

If the server names a current group and the follow-up then fails, the verdict stays `inconclusive`.

## A simple example

Some servers keep `X25519MLKEM768` in a higher priority tier than `x25519`, and they only have an X25519 key share in the first ClientHello. They answer with a HelloRetryRequest for 4588. A browser that can build the hybrid share then negotiates it. A client that cannot is stuck.

OpenSSL 3.5 expresses those tiers with `/` in the group list. A colon keeps groups in one tier, and inside that tier the server takes the client's first key share. `ssl_prefer_server_ciphers` does not change the TLS 1.3 group choice. The lab's VIVEKA-WEB config uses the slash. See [the lab setup](../lab-setup.md).

## Why it matters

Cloudflare used HelloRetryRequest for years so that origins which could not handle a large ClientHello still completed a classical handshake ([automatic key exchange](https://blog.cloudflare.com/automatic-key-exchange-for-origins/), 8 September 2026). Their measurements also found servers that advertise a post-quantum group and then fail the retry. This tool records that failure instead of calling the server classical-only.
