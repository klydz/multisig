from __future__ import annotations

import copy
import dataclasses
import pickle

import pytest

from multisig_escrow.core import EscrowId, ProposalId, SignerId
from multisig_escrow.core.errors import ValidationError, VerificationError
from multisig_escrow.fsm.tokens import (
    VerifiedApproval,
    VerifiedBroadcast,
    VerifiedFunding,
    VerifiedSettlement,
    _issue_approval,
    _issue_broadcast,
    _issue_funding,
    _issue_settlement,
)

_BINDING: dict[str, object] = {
    "chain_hash": b"\x10" * 32,
    "adapter_id": "test",
    "adapter_version": "1",
    "asset_hash": b"\x11" * 32,
}


def _funding() -> VerifiedFunding:
    return _issue_funding(**_BINDING,

        escrow_id=EscrowId(b"\x01" * 32),
        terms_hash=b"\x02" * 32,
        target_hash=b"\x03" * 32,
        txid=b"\x04" * 32,
        output_index=0,
        amount=1,
        confirmations=1,
        block_height=1,
        evidence_hash=b"\x05" * 32,
    )


def test_public_construction_fails() -> None:
    for factory in (
        VerifiedFunding,
        VerifiedApproval,
        VerifiedBroadcast,
        VerifiedSettlement,
    ):
        with pytest.raises(TypeError):
            factory()  # type: ignore[call-arg]


def test_tokens_are_sealed() -> None:
    token = _funding()
    assert token.assert_valid() is None
    object.__setattr__(token, "amount", 2)
    with pytest.raises(VerificationError):
        token.assert_valid()


def test_tokens_block_replace_copy_and_pickle() -> None:
    token = _funding()
    for operation in (
        lambda: dataclasses.replace(token, amount=2),
        lambda: copy.copy(token),
        lambda: pickle.dumps(token),
    ):
        with pytest.raises(TypeError):
            operation()


def test_issue_tokens() -> None:
    approval = _issue_approval(**_BINDING,

        escrow_id=EscrowId(b"\x01" * 32),
        terms_hash=b"\x02" * 32,
        proposal_id=ProposalId(b"\x03" * 32),
        signer_id=SignerId("buyer"),
        payload_hash=b"\x04" * 32,
        signature_hash=b"\x05" * 32,
    )
    approval.assert_valid()
    broadcast = _issue_broadcast(**_BINDING,

        escrow_id=EscrowId(b"\x01" * 32),
        terms_hash=b"\x02" * 32,
        proposal_id=ProposalId(b"\x03" * 32),
        payload_hash=b"\x04" * 32,
        txid=b"\x06" * 32,
        raw_tx_hash=None,
    )
    broadcast.assert_valid()
    settlement = _issue_settlement(**_BINDING,

        escrow_id=EscrowId(b"\x01" * 32),
        terms_hash=b"\x02" * 32,
        proposal_id=ProposalId(b"\x03" * 32),
        payload_hash=b"\x04" * 32,
        txid=b"\x06" * 32,
        fee=0,
    )
    settlement.assert_valid()


def test_issue_funding_rejects_bad_fields() -> None:
    base = dict(
        escrow_id=EscrowId(b"\x01" * 32),
        terms_hash=b"\x02" * 32,
        target_hash=b"\x03" * 32,
        txid=b"\x04" * 32,
        output_index=0,
        amount=1,
        confirmations=1,
        block_height=1,
        evidence_hash=b"\x05" * 32,
    )
    for change in (
        {"escrow_id": b"\x01" * 32},
        {"terms_hash": b"\x02"},
        {"target_hash": b"\x03"},
        {"txid": b"\x04"},
        {"output_index": -1},
        {"output_index": 1 << 32},
        {"amount": 0},
        {"confirmations": -1},
        {"block_height": -1},
        {"evidence_hash": b"\x05"},
    ):
        values = dict(base)
        values.update(change)
        with pytest.raises((ValidationError, VerificationError)):
            _issue_funding(**_BINDING,
        **values)  # type: ignore[arg-type]


def test_issue_other_tokens_rejects_bad_fields() -> None:
    with pytest.raises((ValidationError, VerificationError)):
        _issue_approval(**_BINDING,

            escrow_id=b"\x01" * 32,  # type: ignore[arg-type]
            terms_hash=b"\x02" * 32,
            proposal_id=ProposalId(b"\x03" * 32),
            signer_id=SignerId("buyer"),
            payload_hash=b"\x04" * 32,
            signature_hash=b"\x05" * 32,
        )
    with pytest.raises((ValidationError, VerificationError)):
        _issue_broadcast(**_BINDING,

            escrow_id=EscrowId(b"\x01" * 32),
            terms_hash=b"\x02" * 32,
            proposal_id=ProposalId(b"\x03" * 32),
            payload_hash=b"\x04" * 32,
            txid=b"\x06" * 32,
            raw_tx_hash=b"\x07",
        )
    with pytest.raises((ValidationError, VerificationError)):
        _issue_settlement(**_BINDING,

            escrow_id=EscrowId(b"\x01" * 32),
            terms_hash=b"\x02" * 32,
            proposal_id=ProposalId(b"\x03" * 32),
            payload_hash=b"\x04" * 32,
            txid=b"\x06" * 32,
            fee=-1,
        )


def test_tokens_block_deepcopy_and_copy_replace() -> None:
    token = _funding()
    with pytest.raises(TypeError):
        copy.deepcopy(token)
    replace = getattr(copy, "replace", None)
    if replace is not None:
        with pytest.raises(TypeError):
            replace(token, amount=2)


def test_all_tokens_detect_tampering() -> None:
    approval = _issue_approval(**_BINDING,

        escrow_id=EscrowId(b"\x01" * 32),
        terms_hash=b"\x02" * 32,
        proposal_id=ProposalId(b"\x03" * 32),
        signer_id=SignerId("buyer"),
        payload_hash=b"\x04" * 32,
        signature_hash=b"\x05" * 32,
    )
    broadcast = _issue_broadcast(**_BINDING,

        escrow_id=EscrowId(b"\x01" * 32),
        terms_hash=b"\x02" * 32,
        proposal_id=ProposalId(b"\x03" * 32),
        payload_hash=b"\x04" * 32,
        txid=b"\x06" * 32,
        raw_tx_hash=None,
    )
    settlement = _issue_settlement(**_BINDING,

        escrow_id=EscrowId(b"\x01" * 32),
        terms_hash=b"\x02" * 32,
        proposal_id=ProposalId(b"\x03" * 32),
        payload_hash=b"\x04" * 32,
        txid=b"\x06" * 32,
        fee=0,
    )
    for token, field, value in (
        (approval, "payload_hash", b"\x09" * 32),
        (broadcast, "txid", b"\x09" * 32),
        (settlement, "fee", 1),
    ):
        object.__setattr__(token, field, value)
        with pytest.raises(VerificationError):
            token.assert_valid()


def test_issue_approval_bad_types() -> None:
    for change in (
        {"escrow_id": b"\x01" * 32},
        {"proposal_id": b"\x03" * 32},
        {"signer_id": "buyer"},
    ):
        values = {
            "escrow_id": EscrowId(b"\x01" * 32),
            "terms_hash": b"\x02" * 32,
            "proposal_id": ProposalId(b"\x03" * 32),
            "signer_id": SignerId("buyer"),
            "payload_hash": b"\x04" * 32,
            "signature_hash": b"\x05" * 32,
        }
        values.update(change)
        with pytest.raises(VerificationError):
            _issue_approval(**_BINDING,
        **values)  # type: ignore[arg-type]


def test_issue_broadcast_and_settlement_bad_types() -> None:
    for factory, extra in (
        (_issue_broadcast, {"txid": b"\x06" * 32, "raw_tx_hash": None}),
        (_issue_settlement, {"txid": b"\x06" * 32, "fee": 0}),
    ):
        for change in (
            {"escrow_id": b"\x01" * 32},
            {"proposal_id": b"\x03" * 32},
        ):
            values = {
                "escrow_id": EscrowId(b"\x01" * 32),
                "terms_hash": b"\x02" * 32,
                "proposal_id": ProposalId(b"\x03" * 32),
                "payload_hash": b"\x04" * 32,
                **extra,
            }
            values.update(change)
            with pytest.raises(VerificationError):
                factory(**values)  # type: ignore[arg-type]
