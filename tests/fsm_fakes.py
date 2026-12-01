from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta

from multisig_escrow.core import EscrowId, EscrowTerms, RecoveryPolicy, SignerId
from multisig_escrow.fsm import (
    EscrowRecord,
    SettlementAction,
    SettlementPath,
    Status,
)
from multisig_escrow.fsm.events import (
    Approve,
    Broadcast,
    Confirm,
    Expire,
    Fund,
    OpenDispute,
    ProposeRefund,
    ProposeRelease,
)
from multisig_escrow.fsm.tokens import (
    _issue_approval,
    _issue_broadcast,
    _issue_funding,
)
from tests.fakes import NOW, SETTLEMENT, FakeDelay, FakeTimelock, make_terms


@dataclass(frozen=True)
class FakePlan:
    action: SettlementAction
    path: SettlementPath
    recipient: object
    amount: int
    fee: int
    payload_hash: bytes
    expected_txid: bytes | None
    required_approvers: frozenset[SignerId]
    maturity_verified: bool
    chain_payload: object


def base_terms(*, timelock: bool = False) -> EscrowTerms:
    buyer = SignerId("buyer")
    recover = FakeTimelock(
        FakeDelay(144),
        buyer,
        RecoveryPolicy(1, (buyer,)),
    )
    return make_terms(
        escrow_id=EscrowId(b"\x09" * 32),
        timelock=recover if timelock else None,
    )


def funding(record: EscrowRecord, now: datetime) -> Fund:
    terms = record.terms
    token = _issue_funding(
        escrow_id=terms.escrow_id,
        terms_hash=record.terms_hash,
        target_hash=b"\x11" * 32,
        txid=b"\x22" * 32,
        output_index=0,
        amount=terms.amount + terms.fee_policy.max_fee,
        confirmations=terms.confirmation_policy.funding_confirmations,
        block_height=1 + max(0, int((now - NOW).total_seconds())) // 600,
        evidence_hash=b"\x33" * 32,
        terms=terms,
    )
    return Fund(token)


def plan(
    record: EscrowRecord,
    action: SettlementAction,
    path: SettlementPath,
    *,
    maturity: bool = False,
) -> FakePlan:
    terms = record.terms
    if action is SettlementAction.RELEASE:
        policy = terms.release_policy
        recipient = terms.seller_payout
    elif path is SettlementPath.TIMELOCK:
        if terms.timelock is None:
            raise AssertionError("timelock")
        policy = terms.timelock.recovery_policy
        recipient = terms.buyer_payout
    else:
        policy = terms.refund_policy
        recipient = terms.buyer_payout
    payload = hashlib.sha256(action.value.encode() + path.value.encode()).digest()
    return FakePlan(
        action=action,
        path=path,
        recipient=recipient,
        amount=terms.amount,
        fee=1500,
        payload_hash=payload,
        expected_txid=b"\x44" * 32,
        required_approvers=frozenset(policy.allowed),
        maturity_verified=maturity,
        chain_payload={"kind": action.value},
    )


def proposal(
    record: EscrowRecord,
    action: SettlementAction,
    path: SettlementPath,
    *,
    maturity: bool = False,
) -> ProposeRelease | ProposeRefund:
    item = plan(record, action, path, maturity=maturity)
    if action is SettlementAction.RELEASE:
        return ProposeRelease(SignerId("buyer"), item)
    return ProposeRefund(SignerId("buyer"), item)


def approval(record: EscrowRecord, signer: str, signature: bytes | None = None) -> Approve:
    if record.proposal is None:
        raise AssertionError("proposal")
    item = _issue_approval(
        escrow_id=record.terms.escrow_id,
        terms_hash=record.terms_hash,
        proposal_id=record.proposal.proposal_id,
        signer_id=SignerId(signer),
        payload_hash=record.proposal.payload_hash,
        signature_hash=(
            hashlib.sha256(signer.encode()).digest()
            if signature is None
            else signature
        ),
        terms=record.terms,
    )
    return Approve(item)


def broadcast(record: EscrowRecord) -> Broadcast:
    if record.proposal is None:
        raise AssertionError("proposal")
    expected = record.proposal.expected_txid or b"\x66" * 32
    token = _issue_broadcast(
        escrow_id=record.terms.escrow_id,
        terms_hash=record.terms_hash,
        proposal_id=record.proposal.proposal_id,
        payload_hash=record.proposal.payload_hash,
        txid=expected,
        raw_tx_hash=b"\x77" * 32,
        terms=record.terms,
    )
    return Broadcast(token)


def confirm(record: EscrowRecord) -> Confirm:
    if record.broadcast is None:
        raise AssertionError("broadcast")
    return Confirm(
        record.broadcast.txid,
        record.terms.confirmation_policy.settlement_confirmations,
        10,
    )


def dispute(record: EscrowRecord) -> OpenDispute:
    if record.status is not Status.FUNDED:
        raise AssertionError("dispute state")
    return OpenDispute(SignerId("buyer"), b"\x88" * 32)


def at(seconds: int) -> datetime:
    return NOW + timedelta(seconds=seconds)


def expired_time() -> datetime:
    return SETTLEMENT + timedelta(seconds=1)


def funded(now: datetime | None = None, *, timelock: bool = False) -> EscrowRecord:
    from multisig_escrow.fsm import apply

    stamp = now or at(1)
    record = EscrowRecord.new(base_terms(timelock=timelock), NOW)
    return apply(record, funding(record, stamp), stamp)


def pending(
    now: datetime | None = None,
    *,
    action: SettlementAction = SettlementAction.RELEASE,
) -> EscrowRecord:
    from multisig_escrow.fsm import apply

    stamp = now or at(2)
    record = funded(now=at(1))
    path = SettlementPath.PRIMARY
    return apply(record, proposal(record, action, path), stamp)


def ready(
    now: datetime | None = None,
    *,
    action: SettlementAction = SettlementAction.RELEASE,
) -> EscrowRecord:
    from multisig_escrow.fsm import apply

    stamp = now or at(4)
    record = pending(now=at(2), action=action)
    proposal = record.proposal
    if proposal is None:
        raise AssertionError("proposal")
    forbidden: set[str] = set()
    if (
        proposal.origin_status is not Status.DISPUTED
        and record.terms.dispute_policy.arbiter_required
    ):
        forbidden = {
            item.value for item in record.terms.dispute_policy.arbiter_ids
        }
    required = sorted(
        (
            item
            for item in proposal.policy.allowed
            if item.value not in forbidden
        ),
        key=lambda item: item.value,
    )
    for signer_id in required[: proposal.policy.threshold]:
        record = apply(record, approval(record, signer_id.value), stamp)
    return record


def broadcast_record(
    now: datetime | None = None,
    *,
    action: SettlementAction = SettlementAction.RELEASE,
) -> EscrowRecord:
    from multisig_escrow.fsm import apply

    stamp = now or at(5)
    record = ready(now=at(4), action=action)
    return apply(record, broadcast(record), stamp)


def released(now: datetime | None = None) -> EscrowRecord:
    from multisig_escrow.fsm import apply

    stamp = now or at(6)
    record = broadcast_record(now=at(5))
    return apply(record, confirm(record), stamp)


def refunded(now: datetime | None = None) -> EscrowRecord:
    from multisig_escrow.fsm import apply

    stamp = now or at(6)
    record = broadcast_record(now=at(5), action=SettlementAction.REFUND)
    return apply(record, confirm(record), stamp)


def disputed(now: datetime | None = None) -> EscrowRecord:
    from multisig_escrow.fsm import apply

    stamp = now or at(2)
    record = funded(now=at(1))
    return apply(record, dispute(record), stamp)


def expired(now: datetime | None = None) -> EscrowRecord:
    from multisig_escrow.fsm import apply

    stamp = now or expired_time()
    record = funded(now=at(1))
    return apply(record, Expire(), stamp)


def cancelled(now: datetime | None = None) -> EscrowRecord:
    from multisig_escrow.fsm import Cancel, apply

    stamp = now or at(1)
    record = EscrowRecord.new(base_terms(), NOW)
    return apply(record, Cancel(SignerId("buyer")), stamp)
