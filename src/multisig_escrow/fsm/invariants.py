from __future__ import annotations

from typing import NoReturn, cast

from ..core.errors import StateError
from ..core.roles import QuorumPolicy, RecoveryPolicy
from ..core.validation import require_hash
from .record import Approval, EscrowRecord, Proposal, make_proposal_id
from .states import (
    BROADCAST,
    PENDING,
    READY,
    REFUND_STATES,
    RELEASE_STATES,
    SETTLING,
    SettlementAction,
    SettlementPath,
    Status,
)


def _fail(message: str) -> NoReturn:
    raise StateError(message)


def _expected_policy(record: EscrowRecord, proposal: Proposal) -> QuorumPolicy | RecoveryPolicy:
    if proposal.action is SettlementAction.RELEASE:
        return record.terms.release_policy
    if proposal.path is SettlementPath.TIMELOCK:
        if record.terms.timelock is None:
            _fail("timelock missing")
        return record.terms.timelock.recovery_policy
    return record.terms.refund_policy


def _proposal_shape(record: EscrowRecord, proposal: Proposal) -> None:
    terms = record.terms
    if proposal.escrow_id != terms.escrow_id:
        _fail("proposal escrow")
    if proposal.terms_hash != record.terms_hash:
        _fail("proposal terms")
    expected_id = make_proposal_id(
        terms.escrow_id,
        record.terms_hash,
        proposal.action,
        proposal.path,
        proposal.payload_hash,
    )
    if proposal.proposal_id != expected_id:
        _fail("proposal id")
    if terms.chain.kind == "monero":
        if proposal.amount > terms.amount:
            _fail("proposal amount")
    elif proposal.amount != terms.amount:
        _fail("proposal amount")
    if not terms.fee_policy.min_fee <= proposal.fee <= terms.fee_policy.max_fee:
        _fail("proposal fee")
    if (
        record.funding is not None
        and proposal.amount + proposal.fee > record.funding.amount
    ):
        _fail("proposal funding")
    if proposal.action is SettlementAction.RELEASE:
        if proposal.origin_status not in {Status.FUNDED, Status.DISPUTED}:
            _fail("release origin")
        if proposal.path is not SettlementPath.PRIMARY:
            _fail("release path")
        if proposal.recipient != terms.seller_payout:
            _fail("release payout")
    else:
        if proposal.origin_status not in {
            Status.FUNDED,
            Status.DISPUTED,
            Status.EXPIRED,
        }:
            _fail("refund origin")
        if proposal.recipient != terms.buyer_payout:
            _fail("refund payout")
        if proposal.path is SettlementPath.TIMELOCK:
            if proposal.origin_status is not Status.EXPIRED:
                _fail("timelock origin")
            if not proposal.maturity_verified:
                _fail("timelock maturity")
    policy = _expected_policy(record, proposal)
    if proposal.policy != policy:
        _fail("proposal policy")
    if proposal.proposer_id.value not in {item.value for item in policy.allowed}:
        _fail("proposer policy")
    require_hash(proposal.payload_hash, "payload hash")
    payload_hash = getattr(proposal.chain_payload, "payload_hash", None)
    if callable(payload_hash):
        payload_hash = payload_hash()
    signing_hash = getattr(proposal.chain_payload, "signing_hash", None)
    if callable(signing_hash):
        signing_hash = signing_hash()
    if isinstance(payload_hash, bytes) and payload_hash != proposal.payload_hash:
        _fail("payload hash")
    if isinstance(signing_hash, bytes) and signing_hash != proposal.payload_hash:
        _fail("payload hash")
    if proposal.expected_txid is not None:
        require_hash(proposal.expected_txid, "expected txid")


def _approval_shape(record: EscrowRecord, approval: Approval, proposal: Proposal) -> None:
    if approval.proposal_id != proposal.proposal_id:
        _fail("approval proposal")
    if approval.escrow_id != record.terms.escrow_id:
        _fail("approval escrow")
    if approval.terms_hash != record.terms_hash:
        _fail("approval terms")
    if approval.payload_hash != proposal.payload_hash:
        _fail("approval payload")
    if approval.signer_id.value not in {item.value for item in proposal.policy.allowed}:
        _fail("approval signer")
    require_hash(approval.signature_hash, "signature hash")


def _approvals(record: EscrowRecord, proposal: Proposal) -> None:
    seen: set[str] = set()
    hashes: set[bytes] = set()
    for approval in record.approvals:
        if approval.signer_id.value in seen:
            _fail("approval duplicate")
        if approval.signature_hash in hashes:
            _fail("signature duplicate")
        seen.add(approval.signer_id.value)
        hashes.add(approval.signature_hash)
        _approval_shape(record, approval, proposal)


def _quorum(record: EscrowRecord, proposal: Proposal) -> bool:
    if len(record.approvals) < proposal.policy.threshold:
        return False
    if proposal.origin_status is Status.DISPUTED and record.terms.dispute_policy.arbiter_required:
        approvers = {approval.signer_id.value for approval in record.approvals}
        if not approvers.intersection(
            {signer_id.value for signer_id in record.terms.dispute_policy.arbiter_ids}
        ):
            return False
    return True


def _time_order(record: EscrowRecord) -> None:
    if record.updated_at < record.created_at:
        _fail("record time")
    if record.funding is not None:
        if record.funding.observed_at > record.updated_at:
            _fail("funding time")
        if record.funding.observed_at < record.created_at:
            _fail("funding time")
    if record.dispute is not None:
        if record.dispute.opened_at > record.updated_at:
            _fail("dispute time")
        if record.dispute.opened_at < record.created_at:
            _fail("dispute time")
    if record.proposal is not None:
        if record.proposal.created_at > record.updated_at:
            _fail("proposal time")
        if record.proposal.created_at < record.created_at:
            _fail("proposal time")
    for approval in record.approvals:
        if approval.approved_at > record.updated_at:
            _fail("approval time")
        if approval.approved_at < record.created_at:
            _fail("approval time")
    if record.broadcast is not None:
        if record.broadcast.broadcast_at > record.updated_at:
            _fail("broadcast time")
        if record.broadcast.broadcast_at < record.created_at:
            _fail("broadcast time")
    if record.settlement is not None:
        if record.settlement.settled_at > record.updated_at:
            _fail("settlement time")
        if record.settlement.settled_at < record.created_at:
            _fail("settlement time")


def check(record: EscrowRecord) -> None:
    if not isinstance(record, EscrowRecord):
        _fail("record type")
    if record.terms_hash != record.terms.terms_hash:
        _fail("terms hash")
    if record.status in {Status.DRAFT, Status.CANCELLED}:
        if record.funding is not None:
            _fail("unexpected funding")
    elif record.funding is None:
        _fail("funding missing")
    if record.status is Status.CANCELLED:
        if any(
            item is not None
            for item in (record.dispute, record.proposal, record.broadcast, record.settlement)
        ):
            _fail("cancelled state")
        if record.approvals:
            _fail("cancelled approvals")
    if record.status is Status.DRAFT:
        if any(
            item is not None
            for item in (record.dispute, record.proposal, record.broadcast, record.settlement)
        ):
            _fail("draft state")
        if record.approvals:
            _fail("draft approvals")
    if record.status is Status.FUNDED:
        if record.dispute is not None or record.proposal is not None:
            _fail("funded state")
        if record.broadcast is not None or record.settlement is not None:
            _fail("funded settlement")
        if record.approvals:
            _fail("funded approvals")
    if record.status is Status.DISPUTED:
        if record.dispute is None:
            _fail("dispute missing")
        if (
            record.proposal is not None
            or record.broadcast is not None
            or record.settlement is not None
        ):
            _fail("disputed proposal")
        if record.approvals:
            _fail("disputed approvals")
    if record.status is Status.EXPIRED:
        if record.dispute is not None:
            _fail("expired dispute")
        if (
            record.proposal is not None
            or record.broadcast is not None
            or record.settlement is not None
        ):
            _fail("expired state")
        if record.approvals:
            _fail("expired approvals")
    proposal = record.proposal
    if record.status in SETTLING:
        if proposal is None:
            _fail("proposal missing")
        if proposal.action is SettlementAction.RELEASE and record.status not in RELEASE_STATES:
            _fail("release family")
        if proposal.action is SettlementAction.REFUND and record.status not in REFUND_STATES:
            _fail("refund family")
        if proposal.origin_status is Status.DISPUTED and record.dispute is None:
            _fail("dispute origin")
        if proposal.origin_status is Status.FUNDED and record.dispute is not None:
            _fail("funded origin")
        if proposal.origin_status is Status.EXPIRED and record.dispute is not None:
            _fail("expired origin")
        _proposal_shape(record, proposal)
        _approvals(record, proposal)
        if record.status in PENDING and _quorum(record, proposal):
            _fail("premature quorum")
        if record.status in READY | BROADCAST and not _quorum(record, proposal):
            _fail("quorum missing")
    else:
        if proposal is not None:
            _fail("proposal in state")
        if record.approvals:
            _fail("approvals in state")
    if record.status in {Status.RELEASE_BROADCAST, Status.REFUND_BROADCAST}:
        proposal = cast(Proposal, proposal)
        broadcast = record.broadcast
        if broadcast is None:
            _fail("broadcast missing")
        if record.settlement is not None:
            _fail("settlement early")
        if broadcast.payload_hash != proposal.payload_hash:
            _fail("broadcast payload")
        if proposal.expected_txid is not None:
            if broadcast.txid != proposal.expected_txid:
                _fail("broadcast txid")
    elif record.status in {Status.RELEASED, Status.REFUNDED}:
        broadcast = record.broadcast
        settlement = record.settlement
        if broadcast is None or settlement is None:
            _fail("terminal settlement")
        if settlement.payload_hash != broadcast.payload_hash:
            _fail("settlement payload")
        if settlement.txid != broadcast.txid:
            _fail("settlement txid")
        required = record.terms.confirmation_policy.settlement_confirmations
        if settlement.confirmations < required:
            _fail("settlement confirmations")
        if (
            settlement.block_height is not None
            and record.funding is not None
            and record.funding.block_height is not None
            and settlement.block_height < record.funding.block_height
        ):
            _fail("settlement height")
        policy = settlement.policy
        if policy is None:
            _fail("settlement policy")
        allowed = {item.value for item in policy.allowed}
        approvers = {item.value for item in settlement.approver_ids}
        if len(approvers) < policy.threshold or not approvers <= allowed:
            _fail("settlement quorum")
        if (
            settlement.origin_status is Status.DISPUTED
            and record.terms.dispute_policy.arbiter_required
            and not approvers.intersection(
                {item.value for item in record.terms.dispute_policy.arbiter_ids}
            )
        ):
            _fail("settlement arbiter")
    elif record.broadcast is not None or record.settlement is not None:
        _fail("settlement state")
    if record.funding is not None:
        if record.funding.amount < record.terms.amount:
            _fail("funding amount")
        maximum_funding = (
            record.terms.amount
            + record.terms.fee_policy.max_fee
            + record.terms.overfunding_tolerance
        )
        if record.funding.amount > maximum_funding:
            _fail("funding over")
        if record.funding.confirmations < record.terms.confirmation_policy.funding_confirmations:
            _fail("funding confirmations")
    _time_order(record)


__all__ = ["check"]
