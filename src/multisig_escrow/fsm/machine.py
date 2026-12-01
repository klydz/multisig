from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

from ..core.errors import (
    StateError,
    TransitionError,
    ValidationError,
    VerificationError,
)
from ..core.ids import SignerId
from ..core.roles import QuorumPolicy, RecoveryPolicy, Role
from ..core.time import require_monotonic, require_seconds
from ..core.validation import require_hash, require_int
from .events import (
    Abandon,
    Approve,
    Broadcast,
    Cancel,
    Confirm,
    Event,
    Expire,
    Fund,
    OpenDispute,
    ProposeRefund,
    ProposeRelease,
    ResetProposal,
)
from .invariants import check
from .plan import SettlementPlan
from .record import (
    Approval,
    BroadcastRecord,
    DisputeRecord,
    EscrowRecord,
    FundingRecord,
    Proposal,
    SettlementRecord,
    make_proposal_id,
)
from .states import SettlementAction, SettlementPath, Status
from .tokens import binding_for_terms

_FUNDING_GRACE = timedelta(hours=1)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise TransitionError(message)


def _check_binding(token: object, record: EscrowRecord) -> None:
    try:
        binding = binding_for_terms(record.terms)
    except VerificationError as exc:
        raise TransitionError("token binding") from exc
    for field in ("chain_hash", "asset_hash"):
        _require(getattr(token, field) == getattr(binding, field), "token binding")
    for field in ("adapter_id", "adapter_version"):
        _require(getattr(token, field) == getattr(binding, field), "token binding")


def _actor(record: EscrowRecord, actor: SignerId) -> Role:
    for signer in record.terms.signers:
        if signer.signer_id == actor:
            return signer.role
    raise TransitionError("actor unknown")


def _policy(
    record: EscrowRecord,
    action: SettlementAction,
    path: SettlementPath,
) -> QuorumPolicy | RecoveryPolicy:
    if action is SettlementAction.RELEASE:
        return record.terms.release_policy
    if path is SettlementPath.TIMELOCK:
        if record.terms.timelock is None:
            raise TransitionError("timelock missing")
        return record.terms.timelock.recovery_policy
    return record.terms.refund_policy


def _arbiter_ids(record: EscrowRecord) -> set[str]:
    return {signer_id.value for signer_id in record.terms.dispute_policy.arbiter_ids}


def _has_arbiter(policy: QuorumPolicy | RecoveryPolicy, record: EscrowRecord) -> bool:
    allowed = {signer_id.value for signer_id in policy.allowed}
    return bool(allowed.intersection(_arbiter_ids(record)))


def _approvers(record: EscrowRecord) -> set[str]:
    return {approval.signer_id.value for approval in record.approvals}


def _arbiter_ok(record: EscrowRecord, origin: Status) -> bool:
    if origin is not Status.DISPUTED:
        return True
    if not record.terms.dispute_policy.arbiter_required:
        return True
    return bool(_approvers(record).intersection(_arbiter_ids(record)))


def _check_plan(
    record: EscrowRecord,
    plan: SettlementPlan,
    action: SettlementAction,
    path: SettlementPath,
    policy: QuorumPolicy | RecoveryPolicy,
) -> None:
    if plan.action is not action:
        raise TransitionError("plan action")
    if plan.path is not path:
        raise TransitionError("plan path")
    require_int(plan.amount, "amount", 1, (1 << 256) - 1)
    require_int(plan.fee, "fee", 0, (1 << 256) - 1)
    if record.terms.chain.kind == "monero":
        if plan.amount > record.terms.amount:
            raise TransitionError("plan amount")
    elif plan.amount != record.terms.amount:
        raise TransitionError("plan amount")
    if not record.terms.fee_policy.min_fee <= plan.fee <= record.terms.fee_policy.max_fee:
        raise TransitionError("plan fee")
    funding = record.funding
    if funding is not None and plan.amount + plan.fee > funding.amount:
        raise TransitionError("plan funding")
    require_hash(plan.payload_hash, "payload hash")
    if plan.expected_txid is not None:
        require_hash(plan.expected_txid, "expected txid")
    if type(plan.maturity_verified) is not bool:
        raise TransitionError("maturity flag")
    try:
        required = set(plan.required_approvers)
    except TypeError as exc:
        raise TransitionError("plan approvers") from exc
    if any(not isinstance(item, SignerId) for item in required):
        raise TransitionError("plan approvers")
    if required != set(policy.allowed):
        raise TransitionError("plan approvers")


def _proposal(
    record: EscrowRecord,
    plan: SettlementPlan,
    action: SettlementAction,
    path: SettlementPath,
    policy: QuorumPolicy | RecoveryPolicy,
    origin: Status,
    proposer: SignerId,
    now: datetime,
) -> Proposal:
    return Proposal(
        proposal_id=make_proposal_id(
            record.terms.escrow_id,
            record.terms_hash,
            action,
            path,
            plan.payload_hash,
        ),
        escrow_id=record.terms.escrow_id,
        terms_hash=record.terms_hash,
        action=action,
        path=path,
        recipient=plan.recipient,
        amount=plan.amount,
        fee=plan.fee,
        payload_hash=plan.payload_hash,
        expected_txid=plan.expected_txid,
        maturity_verified=plan.maturity_verified,
        chain_payload=plan.chain_payload,
        policy=policy,
        origin_status=origin,
        created_at=now,
        proposer_id=proposer,
    )


def _advance(
    record: EscrowRecord,
    now: datetime,
    status: Status,
    **changes: Any,
) -> EscrowRecord:
    new = replace(
        record,
        status=status,
        revision=record.revision + 1,
        updated_at=now,
        **changes,
    )
    check(new)
    return new


def _fund(record: EscrowRecord, event: Fund, now: datetime) -> EscrowRecord:
    _require(record.status is Status.DRAFT, "fund state")
    _require(record.funding is None, "funded already")
    evidence = event.evidence
    evidence.assert_valid()
    _check_binding(evidence, record)
    _require(evidence.escrow_id == record.terms.escrow_id, "fund escrow")
    _require(evidence.terms_hash == record.terms_hash, "fund terms")
    _require(now <= record.terms.funding_deadline + _FUNDING_GRACE, "fund late")
    _require(evidence.amount >= record.terms.amount, "fund low")
    maximum_funding = (
        record.terms.amount
        + record.terms.fee_policy.max_fee
        + record.terms.overfunding_tolerance
    )
    _require(evidence.amount <= maximum_funding, "fund high")
    _require(
        evidence.confirmations >= record.terms.confirmation_policy.funding_confirmations,
        "fund confirmations",
    )
    funding = FundingRecord(
        target_hash=evidence.target_hash,
        txid=evidence.txid,
        output_index=evidence.output_index,
        amount=evidence.amount,
        confirmations=evidence.confirmations,
        block_height=evidence.block_height,
        observed_at=now,
        evidence_hash=evidence.evidence_hash,
    )
    return _advance(record, now, Status.FUNDED, funding=funding)


def _cancel(record: EscrowRecord, event: Cancel, now: datetime) -> EscrowRecord:
    _require(record.status is Status.DRAFT, "cancel state")
    _require(record.funding is None, "cancel funded")
    _actor(record, event.actor)
    return _advance(record, now, Status.CANCELLED)


def _expire(record: EscrowRecord, now: datetime) -> EscrowRecord:
    if record.status is Status.DRAFT:
        _require(now > record.terms.funding_deadline + _FUNDING_GRACE, "expire early")
        return _advance(record, now, Status.CANCELLED)
    allowed = {
        Status.FUNDED,
        Status.DISPUTED,
        Status.RELEASE_PENDING,
        Status.REFUND_PENDING,
    }
    _require(record.status in allowed, "expire state")
    _require(now > record.terms.settlement_deadline, "expire early")
    return _advance(
        record,
        now,
        Status.EXPIRED,
        dispute=None,
        proposal=None,
        approvals=(),
    )


def _open_dispute(record: EscrowRecord, event: OpenDispute, now: datetime) -> EscrowRecord:
    _require(record.status is Status.FUNDED, "dispute state")
    _require(record.terms.dispute_policy.enabled, "dispute disabled")
    require_hash(event.reason_hash, "reason hash")
    role = _actor(record, event.actor)
    _require(role in record.terms.dispute_policy.allowed_openers, "opener role")
    _require(now <= record.terms.settlement_deadline, "dispute late")
    dispute = DisputeRecord(
        opened_by=event.actor,
        opened_at=now,
        reason_hash=event.reason_hash,
    )
    return _advance(record, now, Status.DISPUTED, dispute=dispute)


def _propose_release(
    record: EscrowRecord,
    event: ProposeRelease,
    now: datetime,
) -> EscrowRecord:
    _require(
        record.status in {Status.FUNDED, Status.DISPUTED},
        "release state",
    )
    _require(now <= record.terms.settlement_deadline, "release late")
    _require(record.proposal is None, "proposal exists")
    _actor(record, event.proposer)
    origin = record.status
    policy = _policy(record, SettlementAction.RELEASE, SettlementPath.PRIMARY)
    _require(
        event.proposer.value in {item.value for item in policy.allowed},
        "proposer policy",
    )
    _check_plan(
        record,
        event.plan,
        SettlementAction.RELEASE,
        SettlementPath.PRIMARY,
        policy,
    )
    if origin is Status.DISPUTED and record.terms.dispute_policy.arbiter_required:
        _require(_has_arbiter(policy, record), "arbiter policy")
    _require(event.plan.recipient == record.terms.seller_payout, "release payout")
    proposal = _proposal(
        record,
        event.plan,
        SettlementAction.RELEASE,
        SettlementPath.PRIMARY,
        policy,
        origin,
        event.proposer,
        now,
    )
    return _advance(
        record,
        now,
        Status.RELEASE_PENDING,
        proposal=proposal,
        approvals=(),
    )


def _propose_refund(
    record: EscrowRecord,
    event: ProposeRefund,
    now: datetime,
) -> EscrowRecord:
    _require(
        record.status in {Status.FUNDED, Status.DISPUTED, Status.EXPIRED},
        "refund state",
    )
    if record.status is Status.EXPIRED:
        _require(now > record.terms.settlement_deadline, "refund early")
    else:
        _require(now <= record.terms.settlement_deadline, "refund late")
    _require(record.proposal is None, "proposal exists")
    _actor(record, event.proposer)
    origin = record.status
    path = event.plan.path
    if path is SettlementPath.TIMELOCK:
        _require(origin is Status.EXPIRED, "timelock origin")
        _require(record.terms.timelock is not None, "timelock missing")
        _require(event.plan.maturity_verified, "timelock maturity")
    elif path is not SettlementPath.PRIMARY:
        raise TransitionError("refund path")
    policy = _policy(record, SettlementAction.REFUND, path)
    _require(
        event.proposer.value in {item.value for item in policy.allowed},
        "proposer policy",
    )
    _check_plan(record, event.plan, SettlementAction.REFUND, path, policy)
    if origin is Status.DISPUTED and record.terms.dispute_policy.arbiter_required:
        _require(_has_arbiter(policy, record), "arbiter policy")
    _require(event.plan.recipient == record.terms.buyer_payout, "refund payout")
    proposal = _proposal(
        record,
        event.plan,
        SettlementAction.REFUND,
        path,
        policy,
        origin,
        event.proposer,
        now,
    )
    return _advance(
        record,
        now,
        Status.REFUND_PENDING,
        proposal=proposal,
        approvals=(),
    )


def _approve(record: EscrowRecord, event: Approve, now: datetime) -> EscrowRecord:
    _require(
        record.status in {Status.RELEASE_PENDING, Status.REFUND_PENDING},
        "approve state",
    )
    if record.proposal is None:
        raise StateError("proposal missing")
    proposal = record.proposal
    approval = event.approval
    approval.assert_valid()
    _check_binding(approval, record)
    _require(approval.escrow_id == record.terms.escrow_id, "approval escrow")
    _require(approval.terms_hash == record.terms_hash, "approval terms")
    _require(approval.proposal_id == proposal.proposal_id, "approval proposal")
    _require(approval.payload_hash == proposal.payload_hash, "approval payload")
    _require(
        approval.signer_id.value in {item.value for item in proposal.policy.allowed},
        "approval signer",
    )
    if (
        proposal.origin_status is not Status.DISPUTED
        and record.terms.dispute_policy.arbiter_required
        and approval.signer_id.value in _arbiter_ids(record)
    ):
        raise TransitionError("arbiter not allowed")
    _require(
        approval.signer_id.value not in _approvers(record),
        "approval duplicate",
    )
    _require(
        all(item.signature_hash != approval.signature_hash for item in record.approvals),
        "signature duplicate",
    )
    if proposal.origin_status in {Status.FUNDED, Status.DISPUTED}:
        _require(now <= record.terms.settlement_deadline, "approval late")
    item = Approval(
        proposal_id=proposal.proposal_id,
        escrow_id=record.terms.escrow_id,
        terms_hash=record.terms_hash,
        signer_id=approval.signer_id,
        payload_hash=proposal.payload_hash,
        signature_hash=approval.signature_hash,
        approved_at=now,
    )
    approvals = record.approvals + (item,)
    _require(len(approvals) <= len(proposal.policy.allowed), "approval count")
    quorum = len(approvals) >= proposal.policy.threshold
    temp = replace(record, approvals=approvals)
    arbiter_ok = _arbiter_ok(temp, proposal.origin_status)
    status = record.status
    if quorum and arbiter_ok:
        status = (
            Status.RELEASE_READY
            if proposal.action is SettlementAction.RELEASE
            else Status.REFUND_READY
        )
    return _advance(record, now, status, approvals=approvals)


def _abandon(record: EscrowRecord, event: Abandon, now: datetime) -> EscrowRecord:
    _require(
        record.status in {Status.RELEASE_PENDING, Status.REFUND_PENDING},
        "abandon state",
    )
    role = _actor(record, event.actor)
    if record.proposal is None:
        raise StateError("proposal missing")
    _require(
        event.actor == record.proposal.proposer_id or role is Role.ARBITER,
        "abandon actor",
    )
    return _advance(
        record,
        now,
        record.proposal.origin_status,
        proposal=None,
        approvals=(),
    )


def _reset_proposal(
    record: EscrowRecord,
    event: ResetProposal,
    now: datetime,
) -> EscrowRecord:
    _require(
        record.status in {
            Status.RELEASE_READY,
            Status.REFUND_READY,
            Status.RELEASE_BROADCAST,
            Status.REFUND_BROADCAST,
        },
        "reset state",
    )
    if record.proposal is None:
        raise StateError("proposal missing")
    role = _actor(record, event.actor)
    require_hash(event.reason_hash, "reason hash")
    _require(
        event.actor == record.proposal.proposer_id or role is Role.ARBITER,
        "reset actor",
    )
    if record.status in {Status.RELEASE_BROADCAST, Status.REFUND_BROADCAST}:
        _require(now > record.terms.settlement_deadline, "reset early")
    return _advance(
        record,
        now,
        record.proposal.origin_status,
        proposal=None,
        approvals=(),
        broadcast=None,
    )


def _broadcast(record: EscrowRecord, event: Broadcast, now: datetime) -> EscrowRecord:
    _require(record.status in {Status.RELEASE_READY, Status.REFUND_READY}, "broadcast state")
    if record.proposal is None:
        raise StateError("proposal missing")
    proposal = record.proposal
    evidence = event.evidence
    evidence.assert_valid()
    _check_binding(evidence, record)
    _require(evidence.escrow_id == record.terms.escrow_id, "broadcast escrow")
    _require(evidence.terms_hash == record.terms_hash, "broadcast terms")
    _require(evidence.proposal_id == proposal.proposal_id, "broadcast proposal")
    _require(evidence.payload_hash == proposal.payload_hash, "broadcast payload")
    require_hash(evidence.txid, "txid")
    if proposal.expected_txid is not None:
        _require(evidence.txid == proposal.expected_txid, "broadcast expected")
    broadcast = BroadcastRecord(
        payload_hash=proposal.payload_hash,
        txid=evidence.txid,
        raw_tx_hash=evidence.raw_tx_hash,
        raw_tx=evidence.raw_tx,
        safe_execution_log=evidence.safe_execution_log,
        broadcast_at=now,
    )
    status = (
        Status.RELEASE_BROADCAST
        if proposal.action is SettlementAction.RELEASE
        else Status.REFUND_BROADCAST
    )
    return _advance(record, now, status, broadcast=broadcast)


def _confirm(record: EscrowRecord, event: Confirm, now: datetime) -> EscrowRecord:
    _require(
        record.status in {Status.RELEASE_BROADCAST, Status.REFUND_BROADCAST},
        "confirm state",
    )
    if record.broadcast is None:
        raise StateError("broadcast missing")
    require_hash(event.txid, "txid")
    confirmations = require_int(event.confirmations, "confirmations", 0, (1 << 32) - 1)
    if event.block_height is not None:
        require_int(event.block_height, "block height", 0, (1 << 32) - 1)
    _require(event.txid == record.broadcast.txid, "confirm txid")
    _require(
        confirmations >= record.terms.confirmation_policy.settlement_confirmations,
        "confirm depth",
    )
    proposal = record.proposal
    if proposal is None:
        raise StateError("proposal missing")
    settlement = SettlementRecord(
        payload_hash=record.broadcast.payload_hash,
        txid=record.broadcast.txid,
        confirmations=confirmations,
        block_height=event.block_height,
        approver_ids=tuple(item.signer_id for item in record.approvals),
        policy=proposal.policy,
        origin_status=proposal.origin_status,
        settled_at=now,
    )
    status = (
        Status.RELEASED
        if record.status is Status.RELEASE_BROADCAST
        else Status.REFUNDED
    )
    return _advance(
        record,
        now,
        status,
        proposal=None,
        approvals=(),
        settlement=settlement,
    )


def _dispatch(record: EscrowRecord, event: Event, now: datetime) -> EscrowRecord:
    if isinstance(event, Fund):
        return _fund(record, event, now)
    if isinstance(event, Cancel):
        return _cancel(record, event, now)
    if isinstance(event, Expire):
        return _expire(record, now)
    if isinstance(event, OpenDispute):
        return _open_dispute(record, event, now)
    if isinstance(event, ProposeRelease):
        return _propose_release(record, event, now)
    if isinstance(event, ProposeRefund):
        return _propose_refund(record, event, now)
    if isinstance(event, Approve):
        return _approve(record, event, now)
    if isinstance(event, Abandon):
        return _abandon(record, event, now)
    if isinstance(event, ResetProposal):
        return _reset_proposal(record, event, now)
    if isinstance(event, Broadcast):
        return _broadcast(record, event, now)
    if isinstance(event, Confirm):
        return _confirm(record, event, now)
    raise TransitionError("event type")


def apply(record: EscrowRecord, event: Event, now: datetime) -> EscrowRecord:
    if not isinstance(record, EscrowRecord):
        raise StateError("record type")
    stamp = require_seconds(now, "now")
    require_monotonic(stamp, record.updated_at)
    if record.terms_hash != record.terms.terms_hash:
        raise StateError("terms hash")
    check(record)
    try:
        return _dispatch(record, event, stamp)
    except TransitionError as exc:
        exc.context.setdefault("state", record.status.value)
        exc.context.setdefault("event", type(event).__name__)
        raise
    except ValidationError as exc:
        raise TransitionError(
            "event invalid",
            state=record.status.value,
            event=type(event).__name__,
        ) from exc


__all__ = ["apply"]
