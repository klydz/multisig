from __future__ import annotations

import pytest

from multisig_escrow.core import (
    EscrowId,
    ProposalId,
    SignerId,
    ValidationError,
)


def test_escrow_id_round_trip() -> None:
    escrow_id = EscrowId.generate()
    assert len(escrow_id.value) == 32
    assert EscrowId.from_hex(escrow_id.to_hex()) == escrow_id


def test_escrow_id_rejects_bad_hex() -> None:
    with pytest.raises(ValidationError):
        EscrowId.from_hex("00" * 31)
    with pytest.raises(ValidationError):
        EscrowId.from_hex("AA" * 32)
    with pytest.raises(ValidationError):
        EscrowId.from_hex("zz" * 32)


def test_escrow_id_rejects_bad_bytes() -> None:
    with pytest.raises(ValidationError):
        EscrowId(b"short")
    with pytest.raises(ValidationError):
        EscrowId(bytearray(32))  # type: ignore[arg-type]


def test_proposal_id_round_trip() -> None:
    proposal_id = ProposalId(b"\x01" * 32)
    assert ProposalId.from_hex(proposal_id.to_hex()) == proposal_id


def test_signer_id_rules() -> None:
    assert str(SignerId("buyer_1")) == "buyer_1"
    for value in ("", "Buyer", "buyer one", "buyer-one", "a" * 33):
        with pytest.raises(ValidationError):
            SignerId(value)
