import struct

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from pqc_handshake_check.assess import CAPABILITY, PREFERENCE
from pqc_handshake_check.clienthello import build_client_hello
from pqc_handshake_check.keyshare import build_share
from pqc_handshake_check.protocol import HRR_RANDOM


def test_hrr_random_is_the_rfc8446_digest() -> None:
    assert HRR_RANDOM == bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def test_x25519mlkem768_share_is_ek_then_x25519() -> None:
    share = build_share(4588)
    assert len(share) == 1216
    ek, public = share[:1184], share[1184:]
    x25519.X25519PublicKey.from_public_bytes(public)
    _secret, ciphertext = mlkem.MLKEM768PublicKey.from_public_bytes(ek).encapsulate()
    assert len(ciphertext) == 1088


def test_nist_hybrids_put_the_ec_point_first() -> None:
    p256 = build_share(4587)
    assert len(p256) == 1249
    assert p256[0] == 0x04
    mlkem.MLKEM768PublicKey.from_public_bytes(p256[65:])
    p384 = build_share(4589)
    assert len(p384) == 1665
    assert p384[0] == 0x04
    mlkem.MLKEM1024PublicKey.from_public_bytes(p384[97:])


def test_pure_mlkem_lengths() -> None:
    assert len(build_share(513)) == 1184
    assert len(build_share(514)) == 1568


def test_preference_offer_matches_browser_shape() -> None:
    assert PREFERENCE.groups == (4588, 4587, 4589, 29, 23, 24)
    assert PREFERENCE.key_shares == (4588, 29)
    assert 0x0303 in PREFERENCE.versions
    assert CAPABILITY.groups[:3] == (4588, 4587, 4589)
    assert 29 not in CAPABILITY.groups
    assert 25497 not in PREFERENCE.groups
    assert 25497 not in CAPABILITY.groups
    assert CAPABILITY.versions == (0x0304,)


def test_client_hello_carries_those_shares_and_sni() -> None:
    shares = tuple((code, build_share(code)) for code in PREFERENCE.key_shares)
    record = build_client_hello(
        groups=PREFERENCE.groups,
        shares=shares,
        versions=PREFERENCE.versions,
        sni="viveka.lab",
        client_random=b"\x01" * 32,
        session_id=b"\x02" * 32,
    )
    assert record[0] == 22
    assert record[1:3] == b"\x03\x01"
    assert record[11:43] == b"\x01" * 32
    parsed = _extensions(record)
    assert _named_groups(parsed[10]) == PREFERENCE.groups
    assert _versions(parsed[43]) == (0x0304, 0x0303)
    assert b"viveka.lab" in parsed[0]
    key_shares = _key_shares(parsed[51])
    assert [group for group, _share in key_shares] == [4588, 29]
    assert len(key_shares[0][1]) == 1216
    assert len(key_shares[1][1]) == 32
    assert 25497 not in _named_groups(parsed[10])
    assert 25497 not in [group for group, _share in key_shares]


def _extensions(record: bytes) -> dict[int, bytes]:
    body = record[9:]
    index = 34
    session_len = body[index]
    index += 1 + session_len
    cipher_len = int.from_bytes(body[index : index + 2], "big")
    index += 2 + cipher_len
    comp_len = body[index]
    index += 1 + comp_len
    ext_len = int.from_bytes(body[index : index + 2], "big")
    index += 2
    end = index + ext_len
    found: dict[int, bytes] = {}
    while index < end:
        ext_type, length = struct.unpack("!HH", body[index : index + 4])
        found[ext_type] = body[index + 4 : index + 4 + length]
        index += 4 + length
    return found


def _named_groups(payload: bytes) -> tuple[int, ...]:
    listed = payload[2:]
    return tuple(int.from_bytes(listed[i : i + 2], "big") for i in range(0, len(listed), 2))


def _versions(payload: bytes) -> tuple[int, ...]:
    listed = payload[1:]
    return tuple(int.from_bytes(listed[i : i + 2], "big") for i in range(0, len(listed), 2))


def _key_shares(payload: bytes) -> list[tuple[int, bytes]]:
    total = int.from_bytes(payload[:2], "big")
    data = payload[2 : 2 + total]
    index = 0
    shares: list[tuple[int, bytes]] = []
    while index < len(data):
        group = int.from_bytes(data[index : index + 2], "big")
        length = int.from_bytes(data[index + 2 : index + 4], "big")
        shares.append((group, data[index + 4 : index + 4 + length]))
        index += 4 + length
    return shares
