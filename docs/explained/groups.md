# Group names and code points

## Beginner explanation

TLS names key-exchange groups with a 16-bit code. The names and the codes live in the IANA TLS Supported Groups registry. This tool carries a copy dated 2026-11-05, which is the "Last Updated" line on the registry file that was copied. `pqc-handshake-check groups` prints that snapshot.

## Kinds

The kind column is this tool's label, not an IANA column.

| Kind | Meaning |
| --- | --- |
| `hybrid` | The three RFC 10024 groups. |
| `pq` | `MLKEM512`, `MLKEM768`, `MLKEM1024`. |
| `hybrid-draft` | Another registered hybrid that is not in RFC 10024. |
| `obsolete-draft` | `X25519Kyber768Draft00` (25497) and `SecP256r1Kyber768Draft00` (25498). IANA Recommended D. |
| `classical` | The curves and finite-field groups in the snapshot, including `x25519` (29) and `secp256r1` (23). |
| `grease` | Reserved values from RFC 8701. Both bytes match and the low nibble is `0xA`. |
| `private-use` | Code points IANA reserves for private use. |

A code that is not in the snapshot is `unknown`. The verdict is then `inconclusive` rather than a guess.

## A simple example

```sh
pqc-handshake-check groups | head
```

The first lines name the snapshot date and the columns CODE, NAME, RECOMMENDED, KIND. `X25519MLKEM768` is code 4588.

## Why it matters

Servers and scanners have used draft Kyber code points and private numbers as if they were the finished hybrid. The snapshot is how this tool refuses to call those "current." When IANA updates the registry, the table in `src/pqc_handshake_check/groups.py` and `REGISTRY_DATE` have to be updated from the file that was copied. Do not invent a code point.
