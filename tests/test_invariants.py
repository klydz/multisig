from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

from multisig_escrow.core import EscrowId, ProposalId, RecoveryPolicy, SignerId
from multisig_escrow.core.errors import StateError
from multisig_escrow.fsm import (
    EscrowRecord,
    SettlementAction,
    SettlementPath,
    Status,
    apply,
    check,
    make_proposal_id,
)
from tests.fsm_fakes import (
    at,
    base_terms,
    broadcast_record,
    cancelled,
    disputed,
    expired,
    expired_time,
    funded,
    pending,
    proposal,
    ready,
    released,
)


def bad(record: EscrowRecord, **changes: object) -> EscrowRecord:
    return replace(record, **changes)


def bad_proposal(record: EscrowRecord, **changes: object) -> EscrowRecord:
    assert record.proposal is not None
    proposal = record.proposal
    if "proposal_id" not in changes:
        changes["proposal_id"] = make_proposal_id(
            changes.get("escrow_id", proposal.escrow_id),
            changes.get("terms_hash", proposal.terms_hash),
            changes.get("action", proposal.action),
            changes.get("path", proposal.path),
            changes.get("payload_hash", proposal.payload_hash),
        )
    return replace(record, proposal=replace(proposal, **changes))


def bad_path(record: EscrowRecord, path: SettlementPath, **changes: object) -> EscrowRecord:
    assert record.proposal is not None
    proposal_id = make_proposal_id(
        record.terms.escrow_id,
        record.terms_hash,
        record.proposal.action,
        path,
        record.proposal.payload_hash,
    )
    return bad_proposal(
        record,
        path=path,
        proposal_id=proposal_id,
        **changes,
    )


def bad_approval(record: EscrowRecord, **changes: object) -> EscrowRecord:
    assert record.approvals
    return replace(
        record,
        approvals=(replace(record.approvals[0], **changes), *record.approvals[1:]),
    )


def expect(record: EscrowRecord) -> None:
    with pytest.raises(StateError):
        check(record)


def test_bad_terms_hash() -> None:
    expect(bad(funded(), terms_hash=b"\x00" * 32))


def test_bad_draft_funding() -> None:
    expect(bad(EscrowRecord.new(base_terms(), at(0)), funding=funded().funding))


def test_bad_funding_missing() -> None:
    expect(bad(funded(), funding=None))


def test_bad_cancelled_state() -> None:
    expect(bad(cancelled(), proposal=pending().proposal))


def test_bad_draft_state() -> None:
    expect(bad(EscrowRecord.new(base_terms(), at(0)), proposal=pending().proposal))


def test_bad_funded_state() -> None:
    expect(bad(funded(), dispute=disputed().dispute))


def test_bad_funded_settlement() -> None:
    expect(bad(funded(), broadcast=released().broadcast))


def test_bad_funded_approvals() -> None:
    expect(bad(funded(), approvals=ready().approvals))


def test_bad_dispute_missing() -> None:
    expect(bad(disputed(), dispute=None))


def test_bad_disputed_proposal() -> None:
    expect(bad(disputed(), proposal=pending().proposal))


def test_bad_disputed_approvals() -> None:
    expect(bad(disputed(), approvals=ready().approvals))


def test_bad_expired_state() -> None:
    expect(bad(expired(), proposal=pending().proposal))


def test_bad_expired_approvals() -> None:
    expect(bad(expired(), approvals=ready().approvals))


def test_bad_proposal_missing() -> None:
    expect(bad(pending(), proposal=None))


def test_bad_release_family() -> None:
    expect(bad(pending(), status=Status.REFUND_PENDING))


def test_bad_refund_family() -> None:
    expect(bad(pending(action=SettlementAction.REFUND), status=Status.RELEASE_PENDING))


def test_bad_dispute_origin() -> None:
    record = apply(
        disputed(),
        proposal(disputed(), SettlementAction.RELEASE, SettlementPath.PRIMARY),
        at(3),
    )
    expect(bad(record, dispute=None))


def test_bad_funded_origin() -> None:
    expect(bad(pending(), dispute=disputed().dispute))


def test_bad_expired_origin() -> None:
    record = apply(
        expired(),
        proposal(expired(), SettlementAction.REFUND, SettlementPath.PRIMARY),
        expired_time() + timedelta(seconds=1),
    )
    expect(bad(record, dispute=disputed().dispute))


def test_bad_premature_quorum() -> None:
    expect(bad(ready(), status=Status.RELEASE_PENDING))


def test_bad_quorum_missing() -> None:
    expect(bad(pending(), status=Status.RELEASE_READY))


def test_bad_broadcast_missing() -> None:
    expect(bad(broadcast_record(), broadcast=None))


def test_bad_settlement_early() -> None:
    expect(bad(broadcast_record(), settlement=released().settlement))


def test_bad_broadcast_payload() -> None:
    record = broadcast_record()
    assert record.broadcast is not None
    expect(bad(record, broadcast=replace(record.broadcast, payload_hash=b"\x00" * 32)))


def test_bad_broadcast_txid() -> None:
    record = broadcast_record()
    assert record.broadcast is not None
    expect(bad(record, broadcast=replace(record.broadcast, txid=b"\x00" * 32)))


def test_bad_terminal_settlement() -> None:
    expect(bad(released(), settlement=None))


def test_bad_settlement_payload() -> None:
    record = released()
    assert record.settlement is not None
    expect(
        bad(record, settlement=replace(record.settlement, payload_hash=b"\x00" * 32))
    )


def test_bad_settlement_txid() -> None:
    record = released()
    assert record.settlement is not None
    expect(bad(record, settlement=replace(record.settlement, txid=b"\x00" * 32)))


def test_bad_settlement_confirmations() -> None:
    record = released()
    assert record.settlement is not None
    expect(bad(record, settlement=replace(record.settlement, confirmations=0)))


def test_bad_funding_amount_low() -> None:
    record = funded()
    assert record.funding is not None
    expect(bad(record, funding=replace(record.funding, amount=1)))


def test_bad_funding_amount_high() -> None:
    record = funded()
    assert record.funding is not None
    expect(
        bad(
            record,
            funding=replace(
                record.funding,
                amount=(
                    record.terms.amount
                    + record.terms.fee_policy.max_fee
                    + record.terms.overfunding_tolerance
                    + 1
                ),
            ),
        )
    )


def test_bad_funding_confirmations() -> None:
    record = funded()
    assert record.funding is not None
    expect(bad(record, funding=replace(record.funding, confirmations=0)))


def test_bad_proposal_fields() -> None:
    record = pending()
    assert record.proposal is not None
    cases = [
        {"escrow_id": EscrowId(b"\x00" * 32)},
        {"terms_hash": b"\x00" * 32},
        {"amount": record.terms.amount + 1},
        {"fee": 0},
        {"recipient": record.terms.buyer_payout},
        {"path": SettlementPath.TIMELOCK},
        {"policy": RecoveryPolicy(1, (SignerId("buyer"),))},
        {"proposer_id": SignerId("ghost")},
    ]
    for change in cases:
        expect(bad_proposal(record, **change))


def test_bad_approval_fields() -> None:
    record = ready()
    assert record.proposal is not None
    cases = [
        {"proposal_id": ProposalId(b"\x00" * 32)},
        {"escrow_id": EscrowId(b"\x00" * 32)},
        {"terms_hash": b"\x00" * 32},
        {"payload_hash": b"\x00" * 32},
        {"signer_id": SignerId("ghost")},
    ]
    for change in cases:
        expect(bad_approval(record, **change))


def test_bad_time_order() -> None:
    record = funded()
    assert record.funding is not None
    expect(
        bad(
            record,
            funding=replace(
                record.funding,
                observed_at=record.updated_at + timedelta(seconds=1),
            )
        )
    )
    record = ready()
    assert record.proposal is not None
    expect(
        bad(
            record,
            proposal=replace(
                record.proposal,
                created_at=record.updated_at + timedelta(seconds=1),
            )
        )
    )
    assert record.approvals
    expect(
        bad(
            record,
            approvals=(
                replace(
                    record.approvals[0],
                    approved_at=record.updated_at + timedelta(seconds=1),
                ),
                *record.approvals[1:],
            ),
        )
    )


def test_check_rejects_non_record() -> None:
    with pytest.raises(StateError):
        check(object())  # type: ignore[arg-type]


def test_bad_release_timelock_path() -> None:
    record = pending()
    expect(bad_path(record, SettlementPath.TIMELOCK))


def test_bad_refund_payout() -> None:
    record = pending(action=SettlementAction.REFUND)
    expect(bad_proposal(record, recipient=record.terms.seller_payout))


def test_bad_timelock_origin() -> None:
    record = pending(action=SettlementAction.REFUND)
    expect(bad_path(record, SettlementPath.TIMELOCK))


def test_bad_timelock_maturity() -> None:
    record = apply(
        expired(),
        proposal(expired(), SettlementAction.REFUND, SettlementPath.PRIMARY),
        expired_time() + timedelta(seconds=1),
    )
    expect(
        bad_path(
            record,
            SettlementPath.TIMELOCK,
            maturity_verified=False,
        )
    )


def test_bad_timelock_missing_terms() -> None:
    record = apply(
        expired(),
        proposal(expired(), SettlementAction.REFUND, SettlementPath.PRIMARY),
        expired_time() + timedelta(seconds=1),
    )
    expect(
        bad_path(
            record,
            SettlementPath.TIMELOCK,
            maturity_verified=True,
        )
    )


def test_bad_duplicate_approval() -> None:
    record = ready()
    assert record.approvals
    expect(bad(record, approvals=(record.approvals[0], record.approvals[0])))


def test_bad_cancelled_and_draft_approvals() -> None:
    expect(bad(cancelled(), approvals=ready().approvals))
    expect(
        bad(
            EscrowRecord.new(base_terms(), at(0)),
            approvals=ready().approvals,
        )
    )


def test_bad_terminal_proposal_and_approvals() -> None:
    expect(bad(released(), proposal=ready().proposal))
    expect(bad(released(), approvals=ready().approvals))


def test_bad_ready_settlement() -> None:
    expect(bad(ready(), settlement=released().settlement))


def test_bad_record_time() -> None:
    record = funded()
    object.__setattr__(record, "updated_at", record.created_at - timedelta(seconds=1))
    expect(record)


def test_bad_dispute_time() -> None:
    record = disputed()
    assert record.dispute is not None
    expect(
        bad(
            record,
            dispute=replace(
                record.dispute,
                opened_at=record.updated_at + timedelta(seconds=1),
            ),
        )
    )


def test_bad_broadcast_time() -> None:
    record = broadcast_record()
    assert record.broadcast is not None
    expect(
        bad(
            record,
            broadcast=replace(
                record.broadcast,
                broadcast_at=record.updated_at + timedelta(seconds=1),
            ),
        )
    )


def test_bad_settlement_time() -> None:
    record = released()
    assert record.settlement is not None
    expect(
        bad(
            record,
            settlement=replace(
                record.settlement,
                settled_at=record.updated_at + timedelta(seconds=1),
            ),
        )
    )
