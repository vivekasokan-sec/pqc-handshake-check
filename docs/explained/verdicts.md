# Verdicts and rules

## Beginner explanation

The verdict is one word for the whole target. A rule is the finding inside the report. Warnings change the exit status. Notes do not, except PQ-KE-002 when you pass `--strict`.

## Verdicts

| Verdict | Plain meaning |
| --- | --- |
| `hybrid` | The server selected an RFC 10024 group. |
| `pq-only` | The server selected pure ML-KEM. |
| `pq-capable-not-preferred` | A browser-like hello got a classical group. A post-quantum-only hello still got a current group. |
| `classical-only` | The browser-like hello got TLS 1.3 and a classical group, and the post-quantum hello was rejected. |
| `tls12-only` | The browser-like hello got TLS 1.2, and the post-quantum hello was rejected. TLS 1.2 cannot select the RFC 10024 groups. |
| `obsolete-draft` | The server selected Kyber draft 25497 or 25498. |
| `draft-hybrid` | The server selected some other registered hybrid that is not in RFC 10024. |
| `inconclusive` | The probes do not support a narrower answer. |
| `unreachable` | Both probes failed to connect. |

## Rules

| Id | Default | When |
| --- | --- | --- |
| PQ-KE-001 | warning | `classical-only` or `tls12-only`. This is a migration finding. It does not mean `x25519` is already broken. |
| PQ-KE-002 | note | `pq-capable-not-preferred`. Pass `--strict` to make it a warning. |
| PQ-KE-003 | warning | An obsolete Kyber draft was selected. |
| PQ-KE-004 | note | A draft hybrid outside RFC 10024 was selected. |
| PQ-KE-005 | warning | Pure ML-KEM, and only when you pass `--require-hybrid`. |

## How to read an exit status

- `0` means every target was assessed and no warning fired.
- `1` means a warning fired. Findings win over inconclusive results.
- `2` means the command line was wrong.
- `3` means a target was inconclusive or unreachable, and nothing warned.

## A small example

viveka-web-capable in the lab prefers `x25519` and still accepts `X25519MLKEM768`. The table shows negotiated `x25519`, PQ column `X25519MLKEM768`, verdict `pq-capable-not-preferred`, rule PQ-KE-002. The process does not exit 1 for that note.

viveka-tls-classical shows `classical-only` and PQ-KE-001. The process exits 1.

## Why it matters

The exit status is what a script should branch on. A note is a configuration to plan for. A warning is a server that did not select a current group for the client you sent. `inconclusive` means the probes were not enough, so treating it as classical-only would be a false finding.
