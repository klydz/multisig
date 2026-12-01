from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime

from ..core.errors import ValidationError
from ..core.ids import EscrowId, ProposalId, SignerId
from ..core.protocol import Payout
from ..core.roles import QuorumPolicy, RecoveryPolicy
from ..core.terms import EscrowTerms
from ..core.time import require_seconds
from ..core.validation import require_bytes, require_hash, require_int
from .states import SettlementAction, SettlementPath, Status


def make_proposal_id(
    escrow_id: EscrowId,
    terms_hash: bytes,
    action: SettlementAction,
    path: SettlementPath,
    payload_hash: bytes,
) -> ProposalId:
    require_hash(terms_hash, "terms hash")
    require_hash(payload_hash, "payload hash")
    raw = (
        escrow_id.value
        + terms_hash
        + len(action.value).to_bytes(4, "big")
        + action.value.encode("ascii")
        + len(path.value).to_bytes(4, "big")
        + path.value.encode("ascii")
        + payload_hash
    )
    return ProposalId(hashlib.sha256(raw).digest())


@dataclass(frozen=True, slots=True)
class FundingRecord:
    target_hash: bytes
    txid: bytes
    output_index: int
    amount: int
    confirmations: int
    block_height: int | None
    observed_at: datetime
    evidence_hash: bytes

    def __post_init__(self) -> None:
        require_hash(self.target_hash, "target hash")
        require_hash(self.txid, "txid")
        require_int(self.output_index, "output index", 0, (1 << 32) - 1)
        require_int(self.amount, "amount", 1, (1 << 256) - 1)
        require_int(self.confirmations, "confirmations", 0, (1 << 32) - 1)
        if self.block_height is not None:
            require_int(self.block_height, "block height", 0, (1 << 32) - 1)
        require_seconds(self.observed_at, "observed at")
        require_hash(self.evidence_hash, "evidence hash")


@dataclass(frozen=True, slots=True)
class DisputeRecord:
    opened_by: SignerId
    opened_at: datetime
    reason_hash: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.opened_by, SignerId):
            raise ValidationError("dispute signer")
        require_seconds(self.opened_at, "opened at")
        require_hash(self.reason_hash, "reason hash")


@dataclass(frozen=True, slots=True)
class Proposal:
    proposal_id: ProposalId
    escrow_id: EscrowId
    terms_hash: bytes
    action: SettlementAction
    path: SettlementPath
    recipient: Payout
    amount: int
    fee: int
    payload_hash: bytes
    expected_txid: bytes | None
    maturity_verified: bool
    chain_payload: object
    policy: QuorumPolicy | RecoveryPolicy
    origin_status: Status
    created_at: datetime
    proposer_id: SignerId

    def __post_init__(self) -> None:
        if not isinstance(self.proposal_id, ProposalId):
            raise ValidationError("proposal id")
        if not isinstance(self.escrow_id, EscrowId):
            raise ValidationError("escrow id")
        require_hash(self.terms_hash, "terms hash")
        if not isinstance(self.action, SettlementAction):
            raise ValidationError("action")
        if not isinstance(self.path, SettlementPath):
            raise ValidationError("path")
        if not isinstance(self.origin_status, Status):
            raise ValidationError("origin")
        if not isinstance(self.proposer_id, SignerId):
            raise ValidationError("proposer")
        if not isinstance(self.policy, (QuorumPolicy, RecoveryPolicy)):
            raise ValidationError("policy")
        require_int(self.amount, "amount", 1, (1 << 256) - 1)
        require_int(self.fee, "fee", 0, (1 << 256) - 1)
        require_hash(self.payload_hash, "payload hash")
        if self.expected_txid is not None:
            require_hash(self.expected_txid, "expected txid")
        expected_id = make_proposal_id(
            self.escrow_id,
            self.terms_hash,
            self.action,
            self.path,
            self.payload_hash,
        )
        if self.proposal_id != expected_id:
            raise ValidationError("proposal id")
        if type(self.maturity_verified) is not bool:
            raise ValidationError("maturity flag")
        require_seconds(self.created_at, "created at")


@dataclass(frozen=True, slots=True)
class Approval:
    proposal_id: ProposalId
    escrow_id: EscrowId
    terms_hash: bytes
    signer_id: SignerId
    payload_hash: bytes
    signature_hash: bytes
    approved_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.proposal_id, ProposalId):
            raise ValidationError("proposal id")
        if not isinstance(self.escrow_id, EscrowId):
            raise ValidationError("escrow id")
        if not isinstance(self.signer_id, SignerId):
            raise ValidationError("signer id")
        require_hash(self.terms_hash, "terms hash")
        require_hash(self.payload_hash, "payload hash")
        require_hash(self.signature_hash, "signature hash")
        require_seconds(self.approved_at, "approved at")


@dataclass(frozen=True, slots=True)
class BroadcastRecord:
    payload_hash: bytes
    txid: bytes
    raw_tx_hash: bytes | None
    broadcast_at: datetime
    raw_tx: bytes | None = None
    safe_execution_log: bytes | None = None

    def __post_init__(self) -> None:
        require_hash(self.payload_hash, "payload hash")
        require_hash(self.txid, "txid")
        if self.raw_tx_hash is not None:
            require_hash(self.raw_tx_hash, "raw tx hash")
        if self.raw_tx is not None:
            require_bytes(self.raw_tx, "raw tx", minimum=1, maximum=4 * 1024 * 1024)
            if (
                self.raw_tx_hash is not None
                and hashlib.sha256(self.raw_tx).digest() != self.raw_tx_hash
            ):
                raise ValidationError("raw tx hash")
        if self.safe_execution_log is not None:
            require_bytes(
                self.safe_execution_log,
                "execution log",
                minimum=1,
                maximum=1024 * 1024,
            )
        require_seconds(self.broadcast_at, "broadcast at")


@dataclass(frozen=True, slots=True)
class SettlementRecord:
    payload_hash: bytes
    txid: bytes
    confirmations: int
    settled_at: datetime
    block_height: int | None = None
    approver_ids: tuple[SignerId, ...] = ()
    policy: QuorumPolicy | RecoveryPolicy | None = None
    origin_status: Status | None = None

    def __post_init__(self) -> None:
        require_hash(self.payload_hash, "payload hash")
        require_hash(self.txid, "txid")
        require_int(self.confirmations, "confirmations", 0, (1 << 32) - 1)
        require_seconds(self.settled_at, "settled at")
        if self.block_height is not None:
            require_int(self.block_height, "block height", 0, (1 << 32) - 1)
        seen: set[str] = set()
        for signer_id in self.approver_ids:
            if not isinstance(signer_id, SignerId):
                raise ValidationError("settlement signer")
            if signer_id.value in seen:
                raise ValidationError("settlement duplicate")
            seen.add(signer_id.value)
        if self.policy is not None and not isinstance(
            self.policy, (QuorumPolicy, RecoveryPolicy)
        ):
            raise ValidationError("settlement policy")
        if self.origin_status is not None and not isinstance(self.origin_status, Status):
            raise ValidationError("settlement origin")


@dataclass(frozen=True, slots=True)
class EscrowRecord:
    terms: EscrowTerms
    terms_hash: bytes
    status: Status
    funding: FundingRecord | None
    dispute: DisputeRecord | None
    proposal: Proposal | None
    approvals: tuple[Approval, ...]
    broadcast: BroadcastRecord | None
    settlement: SettlementRecord | None
    revision: int
    created_at: datetime
    updated_at: datetime
    event_hash: bytes | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.terms, EscrowTerms):
            raise ValidationError("terms")
        require_hash(self.terms_hash, "terms hash")
        if not isinstance(self.status, Status):
            raise ValidationError("status")
        require_int(self.revision, "revision", 0, (1 << 63) - 1)
        require_seconds(self.created_at, "created at")
        require_seconds(self.updated_at, "updated at")
        if self.updated_at < self.created_at:
            raise ValidationError("time order")
        if self.event_hash is not None:
            require_hash(self.event_hash, "event hash")
        for name, expected in (
            ("funding", FundingRecord),
            ("dispute", DisputeRecord),
            ("proposal", Proposal),
            ("broadcast", BroadcastRecord),
            ("settlement", SettlementRecord),
        ):
            value = getattr(self, name)
            if value is not None and not isinstance(value, expected):
                raise ValidationError(name)
        if not isinstance(self.approvals, tuple):
            raise ValidationError("approvals")
        if any(not isinstance(item, Approval) for item in self.approvals):
            raise ValidationError("approvals")

    def to_json(self) -> str:
        from .serialize import record_to_json

        return record_to_json(self)

    @classmethod
    def from_json(cls, value: str | bytes, adapter: object) -> EscrowRecord:
        from .serialize import record_from_json

        return record_from_json(value, adapter)

    @classmethod
    def new(cls, terms: EscrowTerms, now: datetime) -> EscrowRecord:
        if not isinstance(terms, EscrowTerms):
            raise ValidationError("terms")
        stamp = require_seconds(now, "now")
        record = cls(
            terms=terms,
            terms_hash=terms.terms_hash,
            status=Status.DRAFT,
            funding=None,
            dispute=None,
            proposal=None,
            approvals=(),
            broadcast=None,
            settlement=None,
            revision=0,
            created_at=stamp,
            updated_at=stamp,
        )
        from .invariants import check

        check(record)
        return record


__all__ = [
    "Approval",
    "BroadcastRecord",
    "DisputeRecord",
    "EscrowRecord",
    "FundingRecord",
    "Proposal",
    "SettlementRecord",
]
