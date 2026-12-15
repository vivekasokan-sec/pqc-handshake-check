from pqc_handshake_check.groups import (
    REGISTRY_DATE,
    GroupKind,
    classify,
    group_by_name,
    group_name,
    is_grease,
    server_share_length,
)


def test_snapshot_date_and_recommended_hybrid() -> None:
    assert REGISTRY_DATE == "2026-11-05"
    group = group_by_name("X25519MLKEM768")
    assert group.code == 4588
    assert group.recommended == "Y"
    assert classify(4588) is GroupKind.HYBRID
    assert server_share_length(4588) == 1120


def test_other_rfc10024_groups_are_not_recommended() -> None:
    p256 = group_by_name("SecP256r1MLKEM768")
    p384 = group_by_name("SecP384r1MLKEM1024")
    assert (p256.code, p256.recommended) == (4587, "N")
    assert (p384.code, p384.recommended) == (4589, "N")
    assert classify(4587) is GroupKind.HYBRID
    assert classify(4589) is GroupKind.HYBRID


def test_pure_mlkem_and_obsolete_drafts() -> None:
    assert group_by_name("MLKEM512").code == 512
    assert group_by_name("MLKEM768").code == 513
    assert group_by_name("MLKEM1024").code == 514
    assert classify(513) is GroupKind.PQ
    assert group_by_name("MLKEM768").recommended == "N"
    assert group_by_name("X25519Kyber768Draft00").code == 25497
    assert group_by_name("X25519Kyber768Draft00").recommended == "D"
    assert classify(25497) is GroupKind.OBSOLETE_DRAFT
    assert classify(25498) is GroupKind.OBSOLETE_DRAFT


def test_classical_grease_private_and_unknown() -> None:
    assert classify(29) is GroupKind.CLASSICAL
    assert classify(23) is GroupKind.CLASSICAL
    assert classify(256) is GroupKind.CLASSICAL
    assert classify(4585) is GroupKind.HYBRID_DRAFT
    assert classify(4591) is GroupKind.HYBRID_DRAFT
    assert is_grease(0x0A0A)
    assert is_grease(0xFAFA)
    assert not is_grease(0x0A0B)
    assert classify(2570) is GroupKind.GREASE
    assert classify(65024) is GroupKind.PRIVATE_USE
    assert classify(511) is GroupKind.PRIVATE_USE
    assert classify(4660) is GroupKind.UNKNOWN
    assert group_name(4660) == "unknown-4660"
    assert group_name(None) == "-"
