from __future__ import annotations

from typing import Protocol

from ..core.ids import ProposalId, SignerId
from ..core.protocol import Payout
from .states import SettlementAction, SettlementPath


class SettlementPlan(Protocol):
    action: SettlementAction
    path: SettlementPath
    recipient: Payout
    amount: int
    fee: int
    payload_hash: bytes
    expected_txid: bytes | None
    required_approvers: frozenset[SignerId]
    maturity_verified: bool
    chain_payload: object
    proposal_id: ProposalId | None


__all__ = ["SettlementPlan"]
