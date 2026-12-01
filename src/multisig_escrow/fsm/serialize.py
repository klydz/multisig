from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any, cast

from ..core.codec import canonical_json, strict_loads
from ..core.errors import ValidationError
from ..core.ids import EscrowId, ProposalId, SignerId
from ..core.roles import QuorumPolicy, RecoveryPolicy
from ..core.terms import EscrowTerms
from ..core.time import from_iso, to_iso
from .record import (
    Approval,
    BroadcastRecord,
    DisputeRecord,
    EscrowRecord,
    FundingRecord,
    Proposal,
    SettlementRecord,
)
from .states import SettlementAction, SettlementPath, Status

SCHEMA_VERSION = 3

_RECORD_KEYS = {
    "schema_version",
    "terms",
    "terms_hash",
    "status",
    "funding",
    "dispute",
    "proposal",
    "approvals",
    "broadcast",
    "settlement",
    "revision",
    "created_at",
    "updated_at",
    "event_hash",
}
_FUNDING_KEYS = {
    "target_hash",
    "txid",
    "output_index",
    "amount",
    "confirmations",
    "block_height",
    "observed_at",
    "evidence_hash",
}
_DISPUTE_KEYS = {"opened_by", "opened_at", "reason_hash"}
_PROPOSAL_KEYS = {
    "proposal_id",
    "escrow_id",
    "terms_hash",
    "action",
    "path",
    "amount",
    "fee",
    "payload_hash",
    "expected_txid",
    "maturity_verified",
    "chain_payload",
    "policy",
    "origin_status",
    "created_at",
    "proposer_id",
}
_APPROVAL_KEYS = {
    "proposal_id",
    "escrow_id",
    "terms_hash",
    "signer_id",
    "payload_hash",
    "signature_hash",
    "approved_at",
}
_BROADCAST_KEYS = {
    "payload_hash",
    "txid",
    "raw_tx_hash",
    "raw_tx",
    "safe_execution_log",
    "broadcast_at",
}
_SETTLEMENT_KEYS = {
    "payload_hash",
    "txid",
    "confirmations",
    "block_height",
    "approver_ids",
    "policy",
    "policy_recovery",
    "origin_status",
    "settled_at",
}
_POLICY_KEYS = {"threshold", "allowed"}


def _mapping(value: object, keys: set[str], field: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or set(value) != keys:
        raise ValidationError(f"{field} fields")
    return value


def _text(value: object, field: str) -> str:
    if type(value) is not str:
        raise ValidationError(f"{field} str")
    return value


def _hex(value: object, field: str, length: int = 32) -> bytes:
    text = _text(value, field)
    if len(text) != length * 2 or text.lower() != text:
        raise ValidationError(f"{field} hex")
    try:
        return bytes.fromhex(text)
    except ValueError as exc:
        raise ValidationError(f"{field} hex") from exc


def _optional_hex(value: object, field: str) -> bytes | None:
    return None if value is None else _hex(value, field)


def _int(value: object, field: str, minimum: int = 0, maximum: int = (1 << 63) - 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValidationError(f"{field} int")
    return value


def _enum(value: object, enum: object, field: str) -> Any:
    try:
        return enum(_text(value, field))  # type: ignore[operator]
    except (ValueError, TypeError) as exc:
        raise ValidationError(field) from exc


def _bool(value: object, field: str) -> bool:
    if type(value) is not bool:
        raise ValidationError(f"{field} bool")
    return value


def _time(value: object, field: str) -> datetime:
    return from_iso(_text(value, field))


def _policy(value: object, field: str) -> QuorumPolicy | RecoveryPolicy:
    data = _mapping(value, _POLICY_KEYS, field)
    allowed = data["allowed"]
    if not isinstance(allowed, list):
        raise ValidationError(f"{field} allowed")
    threshold = _int(data["threshold"], f"{field} threshold", 1, 15)
    items = tuple(SignerId(_text(item, f"{field} signer")) for item in allowed)
    if field == "recovery":
        return RecoveryPolicy(threshold, items)
    return QuorumPolicy(threshold, items)


def _funding(value: object) -> FundingRecord | None:
    if value is None:
        return None
    data = _mapping(value, _FUNDING_KEYS, "funding")
    block_height = data["block_height"]
    return FundingRecord(
        target_hash=_hex(data["target_hash"], "target hash"),
        txid=_hex(data["txid"], "txid"),
        output_index=_int(data["output_index"], "output index", 0, (1 << 32) - 1),
        amount=_int(data["amount"], "amount", 1, (1 << 256) - 1),
        confirmations=_int(data["confirmations"], "confirmations", 0, (1 << 32) - 1),
        block_height=(
            None
            if block_height is None
            else _int(block_height, "block height", 0, (1 << 32) - 1)
        ),
        observed_at=_time(data["observed_at"], "observed at"),
        evidence_hash=_hex(data["evidence_hash"], "evidence hash"),
    )


def _dispute(value: object) -> DisputeRecord | None:
    if value is None:
        return None
    data = _mapping(value, _DISPUTE_KEYS, "dispute")
    return DisputeRecord(
        opened_by=SignerId(_text(data["opened_by"], "dispute signer")),
        opened_at=_time(data["opened_at"], "dispute time"),
        reason_hash=_hex(data["reason_hash"], "reason hash"),
    )


def _proposal(
    value: object,
    terms: EscrowTerms,
    adapter: object,
) -> Proposal | None:
    if value is None:
        return None
    data = _mapping(value, _PROPOSAL_KEYS, "proposal")
    action = _enum(data["action"], SettlementAction, "action")
    path = _enum(data["path"], SettlementPath, "path")
    policy = _policy(
        data["policy"],
        "recovery"
        if action is SettlementAction.REFUND and path is SettlementPath.TIMELOCK
        else "policy",
    )
    decode = getattr(adapter, "chain_payload_from_canonical", None)
    if not callable(decode):
        raise ValidationError("adapter payload")
    payload = decode(data["chain_payload"])
    return Proposal(
        proposal_id=ProposalId(_hex(data["proposal_id"], "proposal id")),
        escrow_id=EscrowId(_hex(data["escrow_id"], "escrow id")),
        terms_hash=_hex(data["terms_hash"], "terms hash"),
        action=action,
        path=path,
        recipient=terms.seller_payout if action is SettlementAction.RELEASE else terms.buyer_payout,
        amount=_int(data["amount"], "amount", 1, (1 << 256) - 1),
        fee=_int(data["fee"], "fee", 0, (1 << 256) - 1),
        payload_hash=_hex(data["payload_hash"], "payload hash"),
        expected_txid=_optional_hex(data["expected_txid"], "expected txid"),
        maturity_verified=_bool(data["maturity_verified"], "maturity flag"),
        chain_payload=payload,
        policy=policy,
        origin_status=_enum(data["origin_status"], Status, "origin"),
        created_at=_time(data["created_at"], "proposal time"),
        proposer_id=SignerId(_text(data["proposer_id"], "proposer")),
    )


def _approval(value: object) -> Approval:
    data = _mapping(value, _APPROVAL_KEYS, "approval")
    return Approval(
        proposal_id=ProposalId(_hex(data["proposal_id"], "proposal id")),
        escrow_id=EscrowId(_hex(data["escrow_id"], "escrow id")),
        terms_hash=_hex(data["terms_hash"], "terms hash"),
        signer_id=SignerId(_text(data["signer_id"], "signer")),
        payload_hash=_hex(data["payload_hash"], "payload hash"),
        signature_hash=_hex(data["signature_hash"], "signature hash"),
        approved_at=_time(data["approved_at"], "approval time"),
    )


def _broadcast(value: object) -> BroadcastRecord | None:
    if value is None:
        return None
    data = _mapping(value, _BROADCAST_KEYS, "broadcast")
    return BroadcastRecord(
        payload_hash=_hex(data["payload_hash"], "payload hash"),
        txid=_hex(data["txid"], "txid"),
        raw_tx_hash=_optional_hex(data["raw_tx_hash"], "raw tx hash"),
        raw_tx=_optional_bytes(data["raw_tx"], "raw tx"),
        safe_execution_log=_optional_bytes(data["safe_execution_log"], "execution log"),
        broadcast_at=_time(data["broadcast_at"], "broadcast time"),
    )


def _bytes_field(value: object, field: str) -> bytes:
    text = _text(value, field)
    if len(text) % 2 or text.lower() != text:
        raise ValidationError(f"{field} hex")
    try:
        return bytes.fromhex(text)
    except ValueError as exc:
        raise ValidationError(f"{field} hex") from exc


def _optional_bytes(value: object, field: str) -> bytes | None:
    return None if value is None else _bytes_field(value, field)


def _settlement(value: object) -> SettlementRecord | None:
    if value is None:
        return None
    data = _mapping(value, _SETTLEMENT_KEYS, "settlement")
    block_height = data["block_height"]
    approvers = data["approver_ids"]
    if not isinstance(approvers, list):
        raise ValidationError("settlement approvers")
    recovery = _bool(data["policy_recovery"], "policy recovery")
    policy = None
    if data["policy"] is not None:
        policy = _policy(
            data["policy"],
            "recovery" if recovery else "policy",
        )
    origin = data["origin_status"]
    return SettlementRecord(
        payload_hash=_hex(data["payload_hash"], "payload hash"),
        txid=_hex(data["txid"], "txid"),
        confirmations=_int(data["confirmations"], "confirmations", 0, (1 << 32) - 1),
        block_height=(
            None
            if block_height is None
            else _int(block_height, "block height", 0, (1 << 32) - 1)
        ),
        approver_ids=tuple(SignerId(_text(item, "settlement signer")) for item in approvers),
        policy=policy,
        origin_status=None if origin is None else _enum(origin, Status, "origin"),
        settled_at=_time(data["settled_at"], "settlement time"),
    )


def record_to_canonical(record: EscrowRecord) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "terms": record.terms.to_canonical(),
        "terms_hash": record.terms_hash.hex(),
        "status": record.status.value,
        "funding": None
        if record.funding is None
        else {
            "target_hash": record.funding.target_hash.hex(),
            "txid": record.funding.txid.hex(),
            "output_index": record.funding.output_index,
            "amount": record.funding.amount,
            "confirmations": record.funding.confirmations,
            "block_height": record.funding.block_height,
            "observed_at": to_iso(record.funding.observed_at),
            "evidence_hash": record.funding.evidence_hash.hex(),
        },
        "dispute": None
        if record.dispute is None
        else {
            "opened_by": record.dispute.opened_by.value,
            "opened_at": to_iso(record.dispute.opened_at),
            "reason_hash": record.dispute.reason_hash.hex(),
        },
        "proposal": None
        if record.proposal is None
        else {
            "proposal_id": record.proposal.proposal_id.to_hex(),
            "escrow_id": record.proposal.escrow_id.to_hex(),
            "terms_hash": record.proposal.terms_hash.hex(),
            "action": record.proposal.action.value,
            "path": record.proposal.path.value,
            "amount": record.proposal.amount,
            "fee": record.proposal.fee,
            "payload_hash": record.proposal.payload_hash.hex(),
            "expected_txid": None
            if record.proposal.expected_txid is None
            else record.proposal.expected_txid.hex(),
            "maturity_verified": record.proposal.maturity_verified,
            "chain_payload": cast(Any, record.proposal.chain_payload).to_canonical(),
            "policy": {
                "threshold": record.proposal.policy.threshold,
                "allowed": [item.value for item in record.proposal.policy.allowed],
            },
            "origin_status": record.proposal.origin_status.value,
            "created_at": to_iso(record.proposal.created_at),
            "proposer_id": record.proposal.proposer_id.value,
        },
        "approvals": [
            {
                "proposal_id": item.proposal_id.to_hex(),
                "escrow_id": item.escrow_id.to_hex(),
                "terms_hash": item.terms_hash.hex(),
                "signer_id": item.signer_id.value,
                "payload_hash": item.payload_hash.hex(),
                "signature_hash": item.signature_hash.hex(),
                "approved_at": to_iso(item.approved_at),
            }
            for item in record.approvals
        ],
        "broadcast": None
        if record.broadcast is None
        else {
            "payload_hash": record.broadcast.payload_hash.hex(),
            "txid": record.broadcast.txid.hex(),
            "raw_tx_hash": None
            if record.broadcast.raw_tx_hash is None
            else record.broadcast.raw_tx_hash.hex(),
            "raw_tx": None
            if record.broadcast.raw_tx is None
            else record.broadcast.raw_tx.hex(),
            "safe_execution_log": None
            if record.broadcast.safe_execution_log is None
            else record.broadcast.safe_execution_log.hex(),
            "broadcast_at": to_iso(record.broadcast.broadcast_at),
        },
        "settlement": None
        if record.settlement is None
        else {
            "payload_hash": record.settlement.payload_hash.hex(),
            "txid": record.settlement.txid.hex(),
            "confirmations": record.settlement.confirmations,
            "block_height": record.settlement.block_height,
            "approver_ids": [item.value for item in record.settlement.approver_ids],
            "policy": None
            if record.settlement.policy is None
            else {
                "threshold": record.settlement.policy.threshold,
                "allowed": [item.value for item in record.settlement.policy.allowed],
            },
            "policy_recovery": isinstance(record.settlement.policy, RecoveryPolicy),
            "origin_status": None
            if record.settlement.origin_status is None
            else record.settlement.origin_status.value,
            "settled_at": to_iso(record.settlement.settled_at),
        },
        "revision": record.revision,
        "created_at": to_iso(record.created_at),
        "updated_at": to_iso(record.updated_at),
        "event_hash": None if record.event_hash is None else record.event_hash.hex(),
    }


def record_to_json(record: EscrowRecord) -> str:
    return canonical_json(record_to_canonical(record))


def record_from_json(value: str | bytes, adapter: object) -> EscrowRecord:
    data = strict_loads(value)
    if not isinstance(data, Mapping):
        raise ValidationError("record mapping")
    data = _mapping(data, _RECORD_KEYS, "record")
    if data["schema_version"] != SCHEMA_VERSION:
        raise ValidationError("schema")
    decode_terms = getattr(adapter, "terms_from_canonical", None)
    if not callable(decode_terms):
        raise ValidationError("adapter terms")
    terms = decode_terms(data["terms"])
    validate_terms = getattr(adapter, "validate_terms", None)
    if callable(validate_terms):
        validate_terms(terms)
    terms_hash = _hex(data["terms_hash"], "terms hash")
    if terms_hash != terms.terms_hash:
        raise ValidationError("terms hash")
    proposal = _proposal(data["proposal"], terms, adapter)
    approvals = data["approvals"]
    if not isinstance(approvals, list):
        raise ValidationError("approvals")
    record = EscrowRecord(
        terms=terms,
        terms_hash=terms_hash,
        status=_enum(data["status"], Status, "status"),
        funding=_funding(data["funding"]),
        dispute=_dispute(data["dispute"]),
        proposal=proposal,
        approvals=tuple(_approval(item) for item in approvals),
        broadcast=_broadcast(data["broadcast"]),
        settlement=_settlement(data["settlement"]),
        revision=_int(data["revision"], "revision"),
        created_at=_time(data["created_at"], "created at"),
        updated_at=_time(data["updated_at"], "updated at"),
        event_hash=_optional_hex(data["event_hash"], "event hash"),
    )
    from .invariants import check

    check(record)
    return record
