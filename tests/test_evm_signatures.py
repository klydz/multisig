from __future__ import annotations

import inspect

import pytest
from eth_keys import keys
from eth_utils.crypto import keccak

from multisig_escrow.core import SignatureError, ValidationError
from multisig_escrow.evm import (
    SECP256K1_HALF_N,
    SECP256K1_N,
    SIGNATURE_LENGTH,
    EvmAddress,
    SafeAccount,
    SafeApproval,
    SafeVersion,
    approval_bytes,
    normalize_signature,
    order_signatures,
    parse_signature,
    recover_owner,
    recover_owners,
    validate_approvals,
)

PRIVATE_KEYS = tuple(keys.PrivateKey(bytes([seed]) * 32) for seed in (1, 2, 3))
OWNERS = tuple(
    EvmAddress.parse(key.public_key.to_checksum_address()) for key in PRIVATE_KEYS
)
SAFE_ADDRESS = EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
DIGEST = keccak(b"phase9-signatures")
SAFE = SafeAccount(SAFE_ADDRESS, 1, OWNERS, 2, SafeVersion.V1_4_1)


def raw(index: int, digest: bytes = DIGEST) -> bytes:
    return PRIVATE_KEYS[index].sign_msg_hash(digest).to_bytes()


def test_constants_and_normalization() -> None:
    assert SIGNATURE_LENGTH == 65
    assert SECP256K1_HALF_N == SECP256K1_N // 2
    signature = raw(0)
    normalized = normalize_signature(signature)
    assert len(normalized) == 65
    assert normalized[:64] == signature[:64]
    assert normalized[64] in (27, 28)
    assert parse_signature(signature).signature == normalized
    assert bytes(SafeApproval(signature)) == normalized


def test_recover_owner() -> None:
    for index in range(3):
        signature = raw(index)
        assert recover_owner(DIGEST, signature) == OWNERS[index]
        assert recover_owner(DIGEST, SafeApproval(signature)) == OWNERS[index]


def test_v_normalization() -> None:
    for index in range(3):
        signature = raw(index)
        external = signature[:64] + bytes([signature[64] + 27])
        assert normalize_signature(signature)[64] == signature[64] + 27
        assert normalize_signature(external)[64] == signature[64] + 27
        assert recover_owner(DIGEST, signature) == OWNERS[index]
        assert recover_owner(DIGEST, external) == OWNERS[index]


def test_rejects_bad_v() -> None:
    signature = raw(0)
    for v in (2, 26, 29, 30, 31, 32, 255):
        with pytest.raises(SignatureError):
            SafeApproval(signature[:64] + bytes([v]))


def test_rejects_bad_lengths_and_ranges() -> None:
    signature = raw(0)
    for candidate in (b"", signature[:64], signature + b"\x00"):
        with pytest.raises(SignatureError):
            SafeApproval(candidate)
    for r, s in (
        (0, int.from_bytes(signature[32:64], "big")),
        (SECP256K1_N, int.from_bytes(signature[32:64], "big")),
        (int.from_bytes(signature[:32], "big"), 0),
        (int.from_bytes(signature[:32], "big"), SECP256K1_N),
    ):
        candidate = r.to_bytes(32, "big") + s.to_bytes(32, "big") + signature[64:]
        with pytest.raises(SignatureError):
            SafeApproval(candidate)


def test_rejects_high_s() -> None:
    signature = raw(0)
    s = int.from_bytes(signature[32:64], "big")
    high = SECP256K1_N - s
    assert high > SECP256K1_HALF_N
    candidate = signature[:32] + high.to_bytes(32, "big") + signature[64:]
    with pytest.raises(SignatureError):
        SafeApproval(candidate)


def test_rejects_bad_types_and_digest() -> None:
    for value in ("signature", bytearray(raw(0)), 1, None):
        with pytest.raises(ValidationError):
            SafeApproval(value)  # type: ignore[arg-type]
    for digest in (b"", b"\x00" * 31, b"\x00" * 33, "digest", 1):
        with pytest.raises(ValidationError):
            recover_owner(digest, raw(0))  # type: ignore[arg-type]


def test_recovery_failure(monkeypatch) -> None:
    from multisig_escrow.evm import signatures as module

    def broken(*args, **kwargs):
        raise RuntimeError("recovery")

    monkeypatch.setattr(module, "EthSignature", broken)
    with pytest.raises(SignatureError):
        recover_owner(DIGEST, raw(0))


def test_recover_owners_and_order() -> None:
    signatures = (raw(2), raw(0), raw(1))
    assert recover_owners(DIGEST, signatures) == (OWNERS[2], OWNERS[0], OWNERS[1])
    ordered = order_signatures(DIGEST, signatures)
    ordered_owners = recover_owners(DIGEST, ordered)
    assert ordered_owners == tuple(sorted(OWNERS, key=lambda owner: owner.to_bytes()))
    assert all(isinstance(item, SafeApproval) for item in ordered)


def test_approval_bytes_order_and_threshold() -> None:
    signatures = (raw(2), raw(0), raw(1))
    encoded = approval_bytes(SAFE, DIGEST, signatures)
    assert len(encoded) == 3 * 65
    chunks = tuple(
        encoded[offset : offset + 65] for offset in range(0, len(encoded), 65)
    )
    owners = recover_owners(DIGEST, chunks)
    assert owners == tuple(sorted(OWNERS, key=lambda owner: owner.to_bytes()))
    assert validate_approvals(SAFE, DIGEST, signatures) == owners

    two = (raw(2), raw(0))
    assert len(approval_bytes(SAFE, DIGEST, two)) == 2 * 65
    with pytest.raises(SignatureError):
        approval_bytes(SAFE, DIGEST, (raw(0),))

    strict = SafeAccount(SAFE_ADDRESS, 1, OWNERS, 3, SafeVersion.V1_4_1)
    with pytest.raises(SignatureError):
        approval_bytes(strict, DIGEST, two)
    assert len(approval_bytes(strict, DIGEST, signatures)) == 3 * 65


def test_rejects_duplicate_owner() -> None:
    with pytest.raises(SignatureError):
        approval_bytes(SAFE, DIGEST, (raw(0), raw(0)))
    with pytest.raises(SignatureError):
        order_signatures(DIGEST, (raw(0), raw(0)))


def test_rejects_unknown_owner() -> None:
    other_safe = SafeAccount(SAFE_ADDRESS, 1, OWNERS[:2], 2, SafeVersion.V1_4_1)
    with pytest.raises(SignatureError):
        approval_bytes(other_safe, DIGEST, (raw(0), raw(2)))
    with pytest.raises(SignatureError):
        validate_approvals(other_safe, DIGEST, (raw(0), raw(2)))


def test_approval_surface() -> None:
    approval = SafeApproval(raw(0))
    assert approval.to_canonical() == {"signature": approval.signature.hex()}
    assert len(bytes(approval)) == 65
    assert parse_signature(approval.signature) == approval
    assert approval_bytes(SAFE, DIGEST, (approval, SafeApproval(raw(1))))


def test_no_private_key_or_signing_logic() -> None:
    from multisig_escrow.evm import signatures as module

    source = inspect.getsource(module)
    assert "PrivateKey" not in source
    assert "sign_msg_hash" not in source
    assert "sign_digest" not in source


def test_single_and_invalid_sequences() -> None:
    assert recover_owners(DIGEST, raw(0)) == (OWNERS[0],)
    assert recover_owners(DIGEST, SafeApproval(raw(0))) == (OWNERS[0],)
    assert recover_owners(DIGEST, raw(0) + raw(1)) == (OWNERS[0], OWNERS[1])
    for value in ((), 1, "signatures", None):
        with pytest.raises(ValidationError):
            recover_owners(DIGEST, value)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        recover_owners(DIGEST, (raw(0), 1))  # type: ignore[arg-type]
    with pytest.raises(SignatureError):
        recover_owners(DIGEST, b"\x00" * 64)
    with pytest.raises(ValidationError):
        validate_approvals(object(), DIGEST, (raw(0), raw(1)))  # type: ignore[arg-type]
