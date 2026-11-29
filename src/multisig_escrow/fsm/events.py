from __future__ import annotations

from dataclasses import dataclass

from ..core.ids import SignerId
from .plan import SettlementPlan
from .tokens import (
    VerifiedApproval,
    VerifiedBroadcast,
    VerifiedFunding,
)


@dataclass(frozen=True, slots=True)
class Fund:
    evidence: VerifiedFunding


@dataclass(frozen=True, slots=True)
class Cancel:
    actor: SignerId


@dataclass(frozen=True, slots=True)
class Expire:
    pass


@dataclass(frozen=True, slots=True)
class OpenDispute:
    actor: SignerId
    reason_hash: bytes


@dataclass(frozen=True, slots=True)
class ProposeRelease:
    proposer: SignerId
    plan: SettlementPlan


@dataclass(frozen=True, slots=True)
class ProposeRefund:
    proposer: SignerId
    plan: SettlementPlan


@dataclass(frozen=True, slots=True)
class Approve:
    approval: VerifiedApproval


@dataclass(frozen=True, slots=True)
class Abandon:
    actor: SignerId


@dataclass(frozen=True, slots=True)
class ResetProposal:
    actor: SignerId
    reason_hash: bytes


@dataclass(frozen=True, slots=True)
class Broadcast:
    evidence: VerifiedBroadcast


@dataclass(frozen=True, slots=True)
class Confirm:
    txid: bytes
    confirmations: int
    block_height: int | None = None


Event = (
    Fund
    | Cancel
    | Expire
    | OpenDispute
    | ProposeRelease
    | ProposeRefund
    | Approve
    | Abandon
    | ResetProposal
    | Broadcast
    | Confirm
)


__all__ = [
    "Abandon",
    "Approve",
    "Broadcast",
    "Cancel",
    "Confirm",
    "Event",
    "Expire",
    "Fund",
    "OpenDispute",
    "ProposeRefund",
    "ProposeRelease",
    "ResetProposal",
]
