from __future__ import annotations

from datetime import timedelta

import pytest

from multisig_escrow.core import SignerId, ValidationError
from multisig_escrow.core.errors import StateError, TransitionError
from multisig_escrow.fsm import (
    Abandon,
    Approve,
    Broadcast,
    Cancel,
    Confirm,
    EscrowRecord,
    Expire,
    Fund,
    OpenDispute,
    ProposeRefund,
    ProposeRelease,
    SettlementAction,
    SettlementPath,
    Status,
    apply,
    check,
)
from multisig_escrow.fsm.tokens import _issue_approval
from tests.fsm_fakes import (
    approval,
    at,
    base_terms,
    broadcast,
    broadcast_record,
    cancelled,
    confirm,
    disputed,
    expired,
    expired_time,
    funding,
    pending,
    proposal,
    refunded,
    released,
)


def test_happy_release() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    record = apply(record, funding(record, at(1)), at(1))
    assert record.status is Status.FUNDED
    record = apply(
        record,
        proposal(record, SettlementAction.RELEASE, SettlementPath.PRIMARY),
        at(2),
    )
    assert record.status is Status.RELEASE_PENDING
    record = apply(record, approval(record, "buyer"), at(3))
    assert record.status is Status.RELEASE_PENDING
    record = apply(record, approval(record, "seller"), at(4))
    assert record.status is Status.RELEASE_READY
    assert len(record.approvals) == 2
    record = apply(record, broadcast(record), at(5))
    assert record.status is Status.RELEASE_BROADCAST
    record = apply(record, confirm(record), at(6))
    assert record.status is Status.RELEASED
    assert record.proposal is None
    assert record.approvals == ()
    assert record.settlement is not None
    assert record.revision == 6


def test_dispute_requires_arbiter() -> None:
    record = disputed()
    record = apply(
        record,
        proposal(record, SettlementAction.RELEASE, SettlementPath.PRIMARY),
        at(3),
    )
    record = apply(record, approval(record, "buyer"), at(4))
    assert record.status is Status.RELEASE_PENDING
    record = apply(record, approval(record, "seller"), at(5))
    assert record.status is Status.RELEASE_PENDING
    record = apply(record, approval(record, "arbiter"), at(6))
    assert record.status is Status.RELEASE_READY


def test_refund_happy() -> None:
    record = broadcast_record(action=SettlementAction.REFUND)
    assert record.status is Status.REFUND_BROADCAST
    record = apply(record, confirm(record), at(6))
    assert record.status is Status.REFUNDED


def test_expiry_refund_primary() -> None:
    record = expired()
    assert record.status is Status.EXPIRED
    start = expired_time()
    record = apply(
        record,
        proposal(record, SettlementAction.REFUND, SettlementPath.PRIMARY),
        start + timedelta(seconds=1),
    )
    assert record.status is Status.REFUND_PENDING
    record = apply(record, approval(record, "buyer"), start + timedelta(seconds=2))
    record = apply(record, approval(record, "seller"), start + timedelta(seconds=3))
    assert record.status is Status.REFUND_READY


def test_timelock_refund() -> None:
    record = EscrowRecord.new(base_terms(timelock=True), at(0))
    record = apply(record, funding(record, at(1)), at(1))
    record = apply(record, Expire(), expired_time())
    assert record.status is Status.EXPIRED
    record = apply(
        record,
        proposal(
            record,
            SettlementAction.REFUND,
            SettlementPath.TIMELOCK,
            maturity=True,
        ),
        expired_time() + timedelta(seconds=1),
    )
    assert record.status is Status.REFUND_PENDING
    record = apply(
        record,
        approval(record, "buyer"),
        expired_time() + timedelta(seconds=2),
    )
    assert record.status is Status.REFUND_READY


def test_timelock_requires_maturity() -> None:
    record = EscrowRecord.new(base_terms(timelock=True), at(0))
    record = apply(record, funding(record, at(1)), at(1))
    record = apply(record, Expire(), expired_time())
    with pytest.raises(TransitionError):
        apply(
            record,
            proposal(record, SettlementAction.REFUND, SettlementPath.TIMELOCK),
            expired_time() + timedelta(seconds=1),
        )


def test_cancel() -> None:
    record = cancelled()
    assert record.status is Status.CANCELLED


def test_terminal_absorbing() -> None:
    events = [
        Fund(object()),  # type: ignore[arg-type]
        Cancel(SignerId("buyer")),
        Expire(),
        OpenDispute(SignerId("buyer"), b"\x00" * 32),
        ProposeRelease(SignerId("buyer"), object()),  # type: ignore[arg-type]
        ProposeRefund(SignerId("buyer"), object()),  # type: ignore[arg-type]
        Approve(object()),  # type: ignore[arg-type]
        Broadcast(object()),  # type: ignore[arg-type]
        Confirm(b"\x00" * 32, 1),
    ]
    for record in (released(), refunded(), cancelled()):
        for event in events:
            with pytest.raises(TransitionError):
                apply(record, event, at(10))  # type: ignore[arg-type]


def test_duplicate_approval_rejected() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    record = apply(record, funding(record, at(1)), at(1))
    record = apply(
        record,
        proposal(record, SettlementAction.RELEASE, SettlementPath.PRIMARY),
        at(2),
    )
    record = apply(record, approval(record, "buyer"), at(3))
    with pytest.raises(TransitionError):
        apply(record, approval(record, "buyer"), at(4))


def test_wrong_payload_rejected() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    record = apply(record, funding(record, at(1)), at(1))
    record = apply(
        record,
        proposal(record, SettlementAction.RELEASE, SettlementPath.PRIMARY),
        at(2),
    )
    assert record.proposal is not None
    token = _issue_approval(
        escrow_id=record.terms.escrow_id,
        terms_hash=record.terms_hash,
        proposal_id=record.proposal.proposal_id,
        signer_id=SignerId("buyer"),
        payload_hash=b"\x99" * 32,
        signature_hash=b"\x55" * 32,
        terms=record.terms,
    )
    with pytest.raises(TransitionError):
        apply(record, Approve(token), at(3))


def test_release_after_expiry_rejected() -> None:
    record = expired()
    with pytest.raises(TransitionError):
        apply(
            record,
            proposal(record, SettlementAction.RELEASE, SettlementPath.PRIMARY),
            expired_time() + timedelta(seconds=1),
        )


def test_abandon_ready_rejected() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    record = apply(record, funding(record, at(1)), at(1))
    record = apply(
        record,
        proposal(record, SettlementAction.RELEASE, SettlementPath.PRIMARY),
        at(2),
    )
    record = apply(record, approval(record, "buyer"), at(3))
    record = apply(record, approval(record, "seller"), at(4))
    with pytest.raises(TransitionError):
        apply(record, Abandon(SignerId("buyer")), at(5))


def test_confirm_wrong_txid_rejected() -> None:
    record = broadcast_record()
    assert record.broadcast is not None
    with pytest.raises(TransitionError):
        apply(record, Confirm(b"\x00" * 32, 6), at(6))


def test_expire_ready_rejected() -> None:
    record = broadcast_record()
    with pytest.raises(TransitionError):
        apply(record, Expire(), expired_time())


def test_check_rejects_tampered_record() -> None:
    record = released()
    tampered = record.__class__(
        terms=record.terms,
        terms_hash=b"\x00" * 32,
        status=record.status,
        funding=record.funding,
        dispute=record.dispute,
        proposal=record.proposal,
        approvals=record.approvals,
        broadcast=record.broadcast,
        settlement=record.settlement,
        revision=record.revision,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )
    with pytest.raises(StateError):
        check(tampered)


def test_draft_expire() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    record = apply(record, Expire(), at(2 * 24 * 60 * 60))
    assert record.status is Status.CANCELLED


def test_pending_abandon() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    record = apply(record, funding(record, at(1)), at(1))
    record = apply(
        record,
        proposal(record, SettlementAction.RELEASE, SettlementPath.PRIMARY),
        at(2),
    )
    record = apply(record, Abandon(SignerId("buyer")), at(3))
    assert record.status is Status.FUNDED
    assert record.proposal is None


def test_pending_expire() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    record = apply(record, funding(record, at(1)), at(1))
    record = apply(
        record,
        proposal(record, SettlementAction.RELEASE, SettlementPath.PRIMARY),
        at(2),
    )
    record = apply(record, Expire(), expired_time())
    assert record.status is Status.EXPIRED
    assert record.proposal is None


def test_refund_pending_abandon() -> None:
    record = pending(action=SettlementAction.REFUND)
    record = apply(record, Abandon(SignerId("buyer")), at(3))
    assert record.status is Status.FUNDED
    assert record.proposal is None


def test_disputed_refund() -> None:
    record = disputed()
    record = apply(record, proposal(record, SettlementAction.REFUND, SettlementPath.PRIMARY), at(3))
    record = apply(record, approval(record, "buyer"), at(4))
    record = apply(record, approval(record, "seller"), at(5))
    record = apply(record, approval(record, "arbiter"), at(6))
    assert record.status is Status.REFUND_READY


def test_disputed_expire() -> None:
    record = disputed()
    record = apply(record, Expire(), expired_time())
    assert record.status is Status.EXPIRED


def test_time_backwards() -> None:
    record = EscrowRecord.new(base_terms(), at(1))
    with pytest.raises(ValidationError):
        apply(record, Expire(), at(0))


def test_apply_deterministic() -> None:
    def run() -> EscrowRecord:
        record = EscrowRecord.new(base_terms(), at(0))
        record = apply(record, funding(record, at(1)), at(1))
        record = apply(
            record,
            proposal(record, SettlementAction.RELEASE, SettlementPath.PRIMARY),
            at(2),
        )
        record = apply(record, approval(record, "buyer"), at(3))
        return apply(record, approval(record, "seller"), at(4))

    assert run() == run()


def test_arbiter_approval_requires_dispute() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    record = apply(record, funding(record, at(1)), at(1))
    record = apply(
        record,
        proposal(record, SettlementAction.RELEASE, SettlementPath.PRIMARY),
        at(2),
    )
    record = apply(record, approval(record, "seller"), at(3))
    with pytest.raises(TransitionError):
        apply(record, approval(record, "arbiter"), at(4))
