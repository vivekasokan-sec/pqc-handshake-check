# Roadmap

The versions below are the next three. They are not promises of a date.

## 0.2.0

Build an ML-KEM-512 key share when the pinned `cryptography` release can. Until then a HelloRetryRequest for code point 512 is evidence of a current group, and the follow-up is not sent. 0.2.0 should answer that retry with a real share and add a labelled sample for the completed handshake.

## 0.3.0

Record when the preference ClientHello is larger than one typical TCP segment (about 1,500 bytes). The report should say so next to a timeout, so the middlebox failure mode from the 2023–2024 Cloudflare measurements is visible without changing the verdict rules.

## 0.4.0

Diff a saved JSON report against a new scan of the same authorized list. Show which targets moved between `hybrid`, `pq-capable-not-preferred`, and `classical-only`. No new probes, and no scanning of hosts that are not in the file you pass.
