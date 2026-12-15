"""IANA TLS Supported Groups snapshot.

Source: https://www.iana.org/assignments/tls-parameters/tls-parameters.txt
The "Last Updated" field on that file was 2026-11-05 when this table was taken.
Names, code points, and the Recommended column are copied from that registry.
IANA and the IETF Trust have dedicated that registry data to the public domain.
See THIRD_PARTY.md.
Kind is this tool's classification, not an IANA column:

- hybrid: the three groups in RFC 10024
- pq: MLKEM512, MLKEM768, MLKEM1024 (FIPS 203 parameter sets; the TLS code points
  are registered, Recommended N, and the TLS mapping was still an Internet-Draft)
- hybrid-draft: other registered hybrids that are not RFC 10024
- obsolete-draft: X25519Kyber768Draft00 and SecP256r1Kyber768Draft00, Recommended D,
  obsoleted by RFC 10024
- classical: every other assigned name in the snapshot (curves and ffdhe groups)
- grease: RFC 8701 reserved values, where both octets match and the low nibble is 0xA
- private-use: RFC 7919 (508-511) and RFC 8422 (65024-65279)

Share lengths for the hybrid groups are the client and server key_exchange sizes in
RFC 10024 sections 4.1 and 4.2. Pure ML-KEM sizes are FIPS 203 Table 3.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

REGISTRY_DATE = "2026-11-05"
REGISTRY_URL = "https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8"


class GroupKind(Enum):
    CLASSICAL = "classical"
    HYBRID = "hybrid"
    PQ = "pq"
    HYBRID_DRAFT = "hybrid-draft"
    OBSOLETE_DRAFT = "obsolete-draft"
    GREASE = "grease"
    PRIVATE_USE = "private-use"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Group:
    code: int
    name: str
    recommended: str


# (code, name, recommended). Recommended is Y, N, or D as published.
_ROWS: tuple[tuple[int, str, str], ...] = (
    (1, "sect163k1", "D"),
    (2, "sect163r1", "D"),
    (3, "sect163r2", "D"),
    (4, "sect193r1", "D"),
    (5, "sect193r2", "D"),
    (6, "sect233k1", "D"),
    (7, "sect233r1", "D"),
    (8, "sect239k1", "D"),
    (9, "sect283k1", "N"),
    (10, "sect283r1", "N"),
    (11, "sect409k1", "N"),
    (12, "sect409r1", "N"),
    (13, "sect571k1", "N"),
    (14, "sect571r1", "N"),
    (15, "secp160k1", "D"),
    (16, "secp160r1", "D"),
    (17, "secp160r2", "D"),
    (18, "secp192k1", "D"),
    (19, "secp192r1", "D"),
    (20, "secp224k1", "D"),
    (21, "secp224r1", "D"),
    (22, "secp256k1", "N"),
    (23, "secp256r1", "Y"),
    (24, "secp384r1", "Y"),
    (25, "secp521r1", "N"),
    (26, "brainpoolP256r1", "N"),
    (27, "brainpoolP384r1", "N"),
    (28, "brainpoolP512r1", "N"),
    (29, "x25519", "Y"),
    (30, "x448", "Y"),
    (31, "brainpoolP256r1tls13", "N"),
    (32, "brainpoolP384r1tls13", "N"),
    (33, "brainpoolP512r1tls13", "N"),
    (34, "GC256A", "N"),
    (35, "GC256B", "N"),
    (36, "GC256C", "N"),
    (37, "GC256D", "N"),
    (38, "GC512A", "N"),
    (39, "GC512B", "N"),
    (40, "GC512C", "N"),
    (41, "curveSM2", "N"),
    (42, "bign-curve256v1", "N"),
    (43, "bign-curve384v1", "N"),
    (44, "bign-curve512v1", "N"),
    (256, "ffdhe2048", "N"),
    (257, "ffdhe3072", "N"),
    (258, "ffdhe4096", "N"),
    (259, "ffdhe6144", "N"),
    (260, "ffdhe8192", "N"),
    (512, "MLKEM512", "N"),
    (513, "MLKEM768", "N"),
    (514, "MLKEM1024", "N"),
    (4585, "SecP256r1MLKEM512", "N"),
    (4586, "MLKEM512X25519", "N"),
    (4587, "SecP256r1MLKEM768", "N"),
    (4588, "X25519MLKEM768", "Y"),
    (4589, "SecP384r1MLKEM1024", "N"),
    (4590, "curveSM2MLKEM768", "N"),
    (4591, "MLKEM1024X448", "N"),
    (25497, "X25519Kyber768Draft00", "D"),
    (25498, "SecP256r1Kyber768Draft00", "D"),
    (65281, "arbitrary_explicit_prime_curves", "N"),
    (65282, "arbitrary_explicit_char2_curves", "N"),
)

GROUPS: dict[int, Group] = {code: Group(code, name, recommended) for code, name, recommended in _ROWS}
GROUPS_BY_NAME: dict[str, Group] = {group.name: group for group in GROUPS.values()}

_HYBRID: frozenset[int] = frozenset({4587, 4588, 4589})
_PQ: frozenset[int] = frozenset({512, 513, 514})
_HYBRID_DRAFT: frozenset[int] = frozenset({4585, 4586, 4590, 4591})
_OBSOLETE: frozenset[int] = frozenset({25497, 25498})

# Client key_exchange length, then server key_exchange length.
SHARE_LENGTHS: dict[int, tuple[int, int]] = {
    23: (65, 65),
    24: (97, 97),
    25: (133, 133),
    29: (32, 32),
    30: (56, 56),
    512: (800, 768),
    513: (1184, 1088),
    514: (1568, 1568),
    4587: (1249, 1153),
    4588: (1216, 1120),
    4589: (1665, 1665),
}


def is_grease(code: int) -> bool:
    if not 0 <= code <= 0xFFFF:
        return False
    high = code >> 8
    low = code & 0xFF
    return high == low and (high & 0x0F) == 0x0A


def classify(code: int) -> GroupKind:
    if is_grease(code):
        return GroupKind.GREASE
    if code in _HYBRID:
        return GroupKind.HYBRID
    if code in _PQ:
        return GroupKind.PQ
    if code in _HYBRID_DRAFT:
        return GroupKind.HYBRID_DRAFT
    if code in _OBSOLETE:
        return GroupKind.OBSOLETE_DRAFT
    if 508 <= code <= 511 or 65024 <= code <= 65279:
        return GroupKind.PRIVATE_USE
    if code in GROUPS:
        return GroupKind.CLASSICAL
    return GroupKind.UNKNOWN


def is_current_pq(code: int | None) -> bool:
    if code is None:
        return False
    return classify(code) in {GroupKind.HYBRID, GroupKind.PQ}


def group_by_name(name: str) -> Group:
    try:
        return GROUPS_BY_NAME[name]
    except KeyError as exc:
        raise KeyError(f"unknown TLS group {name}") from exc


def group_name(code: int | None) -> str:
    if code is None:
        return "-"
    if is_grease(code):
        return "GREASE"
    group = GROUPS.get(code)
    if group is not None:
        return group.name
    if classify(code) is GroupKind.PRIVATE_USE:
        return "private-use"
    return f"unknown-{code}"


def client_share_length(code: int) -> int | None:
    sizes = SHARE_LENGTHS.get(code)
    if sizes is None:
        return None
    return sizes[0]


def server_share_length(code: int) -> int | None:
    sizes = SHARE_LENGTHS.get(code)
    if sizes is None:
        return None
    return sizes[1]


def registry_rows() -> tuple[Group, ...]:
    return tuple(sorted(GROUPS.values(), key=lambda group: group.code))
