"""Build client key_exchange values for the groups this tool offers.

Hybrid layout is RFC 10024 section 4.1, not the group name's word order.
X25519MLKEM768 is ML-KEM-768 encapsulation key || X25519 public key.
SecP256r1MLKEM768 and SecP384r1MLKEM1024 are the uncompressed EC point || ML-KEM key.
The private keys exist only long enough to produce the public share and are discarded.
"""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey

from pqc_handshake_check.groups import client_share_length

X25519MLKEM768 = 4588
SECP256R1MLKEM768 = 4587
SECP384R1MLKEM1024 = 4589
MLKEM512 = 512
MLKEM768 = 513
MLKEM1024 = 514
X25519 = 29
X448 = 30
SECP256R1 = 23
SECP384R1 = 24
SECP521R1 = 25


class UnsupportedShare(Exception):
    def __init__(self, code: int) -> None:
        self.code = code
        super().__init__(f"no key share builder for group {code}")


def can_build_share(code: int) -> bool:
    if code == MLKEM512:
        return hasattr(mlkem, "MLKEM512PrivateKey")
    return code in {
        X25519,
        X448,
        SECP256R1,
        SECP384R1,
        SECP521R1,
        MLKEM768,
        MLKEM1024,
        X25519MLKEM768,
        SECP256R1MLKEM768,
        SECP384R1MLKEM1024,
    }


def build_share(code: int) -> bytes:
    share = _build(code)
    expected = client_share_length(code)
    if expected is not None and len(share) != expected:
        raise UnsupportedShare(code)
    return share


def _build(code: int) -> bytes:
    if code == X25519:
        return _x25519()
    if code == X448:
        return X448PrivateKey.generate().public_key().public_bytes_raw()
    if code == SECP256R1:
        return _uncompressed(ec.SECP256R1())
    if code == SECP384R1:
        return _uncompressed(ec.SECP384R1())
    if code == SECP521R1:
        return _uncompressed(ec.SECP521R1())
    if code == MLKEM512:
        return _mlkem_ek(512)
    if code == MLKEM768:
        return _mlkem_ek(768)
    if code == MLKEM1024:
        return _mlkem_ek(1024)
    if code == X25519MLKEM768:
        return _mlkem_ek(768) + _x25519()
    if code == SECP256R1MLKEM768:
        return _uncompressed(ec.SECP256R1()) + _mlkem_ek(768)
    if code == SECP384R1MLKEM1024:
        return _uncompressed(ec.SECP384R1()) + _mlkem_ek(1024)
    raise UnsupportedShare(code)


def _x25519() -> bytes:
    return x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()


def _uncompressed(curve: ec.EllipticCurve) -> bytes:
    private = ec.generate_private_key(curve)
    return private.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )


def _mlkem_ek(bits: int) -> bytes:
    cls = getattr(mlkem, f"MLKEM{bits}PrivateKey", None)
    if cls is None:
        raise UnsupportedShare(MLKEM512 if bits == 512 else bits)
    private = cls.generate()
    raw = private.public_key().public_bytes_raw()
    if not isinstance(raw, bytes):
        raise UnsupportedShare(bits)
    return raw
