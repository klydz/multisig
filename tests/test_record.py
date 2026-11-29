from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

from multisig_escrow.core import SignerId, ValidationError
from multisig_escrow.fsm import (
    EscrowRecord,
    Status,
    check,
)
from tests.fsm_fakes import (
    at,
    base_terms,
    broadcast_record,
    funded,
    ready,
    released,
)


def test_funding_record_validation() -> None:
    record = funded()
    assert record.funding is not None
    for change in (
        {"target_hash": b"\x00"},
        {"txid": b"\x00"},
        {"output_index": -1},
        {"amount": 0},
        {"confirmations": -1},
        {"block_height": -1},
        {"evidence_hash": b"\x00"},
    ):
        with pytest.raises(ValidationError):
            replace(record.funding, **change)
    with pytest.raises(ValidationError):
        replace(record.funding, observed_at=record.funding.observed_at.replace(microsecond=1))


def test_dispute_record_validation() -> None:
    from multisig_escrow.fsm import DisputeRecord

    with pytest.raises(ValidationError):
        DisputeRecord("buyer", at(0), b"\x00" * 32)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        DisputeRecord(SignerId("buyer"), at(0), b"\x00")


def test_proposal_validation() -> None:
    record = ready()
    assert record.proposal is not None
    for change in (
        {"proposal_id": b"\x00"},
        {"escrow_id": b"\x00"},
        {"terms_hash": b"\x00"},
        {"action": "release"},
        {"path": "primary"},
        {"origin_status": "funded"},
        {"proposer_id": "buyer"},
        {"policy": object()},
        {"amount": 0},
        {"fee": -1},
        {"payload_hash": b"\x00"},
        {"expected_txid": b"\x00"},
        {"maturity_verified": 1},
    ):
        with pytest.raises(ValidationError):
            replace(record.proposal, **change)


def test_approval_validation() -> None:
    record = ready()
    assert record.approvals
    for change in (
        {"proposal_id": b"\x00"},
        {"escrow_id": b"\x00"},
        {"signer_id": "buyer"},
        {"terms_hash": b"\x00"},
        {"payload_hash": b"\x00"},
        {"signature_hash": b"\x00"},
    ):
        with pytest.raises(ValidationError):
            replace(record.approvals[0], **change)
    with pytest.raises(ValidationError):
        replace(
            record.approvals[0],
            approved_at=record.approvals[0].approved_at.replace(microsecond=1),
        )


def test_broadcast_and_settlement_validation() -> None:
    broadcast = broadcast_record()
    assert broadcast.broadcast is not None
    for change in (
        {"payload_hash": b"\x00"},
        {"txid": b"\x00"},
        {"raw_tx_hash": b"\x00"},
    ):
        with pytest.raises(ValidationError):
            replace(broadcast.broadcast, **change)
    with pytest.raises(ValidationError):
        replace(
            broadcast.broadcast,
            broadcast_at=broadcast.broadcast.broadcast_at.replace(microsecond=1),
        )
    settlement = released()
    assert settlement.settlement is not None
    for change in (
        {"payload_hash": b"\x00"},
        {"txid": b"\x00"},
        {"confirmations": -1},
    ):
        with pytest.raises(ValidationError):
            replace(settlement.settlement, **change)


def test_record_validation() -> None:
    record = funded()
    for change in (
        {"terms": object()},
        {"terms_hash": b"\x00"},
        {"status": "funded"},
        {"revision": -1},
        {"event_hash": b"\x00"},
    ):
        with pytest.raises(ValidationError):
            replace(record, **change)
    with pytest.raises(ValidationError):
        replace(record, updated_at=record.created_at - timedelta(seconds=1))
    with pytest.raises(ValidationError):
        replace(record, created_at=record.created_at.replace(microsecond=1))


def test_record_new() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    assert record.status is Status.DRAFT
    check(record)
