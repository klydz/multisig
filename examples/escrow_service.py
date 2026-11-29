"""Small production-shaped escrow service built on multisig_escrow.

This module is intentionally outside the library package. It demonstrates a
single-process service that creates, reloads, and advances Bitcoin, EVM, and
Monero escrows through the public facades. It does not create keys, sign, or
contact a chain.
"""

from __future__ import annotations

from typing import Any

from multisig_escrow import (
    BitcoinEscrow,
    BroadcastEvidence,
    Clock,
    EscrowId,
    EscrowRecord,
    EscrowTerms,
    EvmEscrow,
    FinalizedSettlement,
    MemoryStore,
    SignerId,
    SystemClock,
)
from multisig_escrow.core import EvidenceContext
from multisig_escrow.monero import (
    MoneroApproval,
    MoneroCryptoVerifier,
    MoneroEscrow,
    MoneroFundingEvidence,
    MoneroFundingVerifier,
    MoneroRefundAcknowledgement,
    MoneroRefundParams,
    MoneroReleaseParams,
    MoneroRingContext,
    MoneroSettlementPlan,
    MoneroSettlementVerifier,
    MoneroSignedTxSet,
    MoneroTerms,
)


class EscrowService:
    def __init__(
        self,
        store: MemoryStore | None = None,
        clock: Clock | None = None,
    ) -> None:
        self.store = MemoryStore() if store is None else store
        self.clock = SystemClock() if clock is None else clock
        self._monero_terms: dict[bytes, MoneroTerms] = {}

    # --- Bitcoin ---------------------------------------------------------

    def create_bitcoin(self, terms: EscrowTerms) -> EscrowId:
        escrow = BitcoinEscrow.create(terms, store=self.store, clock=self.clock)
        return escrow.terms.escrow_id

    def load_bitcoin(self, escrow_id: EscrowId) -> BitcoinEscrow:
        return BitcoinEscrow.load(escrow_id, store=self.store, clock=self.clock)

    def fund_bitcoin(
        self,
        escrow_id: EscrowId,
        evidence: object,
        context: EvidenceContext | None = None,
    ) -> EscrowRecord:
        return self.load_bitcoin(escrow_id).fund(evidence, context)

    def propose_release_bitcoin(
        self,
        escrow_id: EscrowId,
        proposer: SignerId,
        params: object,
    ) -> object:
        return self.load_bitcoin(escrow_id).propose_release(proposer, params)

    def propose_refund_bitcoin(
        self,
        escrow_id: EscrowId,
        proposer: SignerId,
        params: object,
    ) -> object:
        return self.load_bitcoin(escrow_id).propose_refund(proposer, params)

    def approve_bitcoin(
        self,
        escrow_id: EscrowId,
        signed: object,
        context: EvidenceContext | None = None,
    ) -> EscrowRecord:
        return self.load_bitcoin(escrow_id).approve(signed, context)

    def finalize_bitcoin(
        self,
        escrow_id: EscrowId,
        context: EvidenceContext | None = None,
    ) -> FinalizedSettlement:
        return self.load_bitcoin(escrow_id).finalize(context)

    def mark_broadcast_bitcoin(
        self,
        escrow_id: EscrowId,
        evidence: BroadcastEvidence,
        context: EvidenceContext | None = None,
    ) -> EscrowRecord:
        return self.load_bitcoin(escrow_id).mark_broadcast(evidence, context)

    def confirm_bitcoin(
        self,
        escrow_id: EscrowId,
        txid: bytes,
        confirmations: int,
        block_height: int | None = None,
    ) -> EscrowRecord:
        return self.load_bitcoin(escrow_id).confirm(txid, confirmations, block_height)

    def cancel_bitcoin(self, escrow_id: EscrowId, actor: SignerId) -> EscrowRecord:
        return self.load_bitcoin(escrow_id).cancel(actor)

    def expire_bitcoin(self, escrow_id: EscrowId) -> EscrowRecord:
        return self.load_bitcoin(escrow_id).expire()

    def abandon_bitcoin(self, escrow_id: EscrowId, actor: SignerId) -> EscrowRecord:
        return self.load_bitcoin(escrow_id).abandon(actor)

    # --- EVM -------------------------------------------------------------

    def create_evm(self, terms: EscrowTerms) -> EscrowId:
        escrow = EvmEscrow.create(terms, store=self.store, clock=self.clock)
        return escrow.terms.escrow_id

    def load_evm(self, escrow_id: EscrowId) -> EvmEscrow:
        return EvmEscrow.load(escrow_id, store=self.store, clock=self.clock)

    def fund_evm(
        self,
        escrow_id: EscrowId,
        evidence: object,
        context: EvidenceContext,
    ) -> EscrowRecord:
        return self.load_evm(escrow_id).fund(evidence, context)

    def propose_release_evm(
        self,
        escrow_id: EscrowId,
        proposer: SignerId,
        params: object,
    ) -> object:
        return self.load_evm(escrow_id).propose_release(proposer, params)

    def propose_refund_evm(
        self,
        escrow_id: EscrowId,
        proposer: SignerId,
        params: object,
    ) -> object:
        return self.load_evm(escrow_id).propose_refund(proposer, params)

    def approve_evm(
        self,
        escrow_id: EscrowId,
        signed: object,
        context: EvidenceContext | None = None,
    ) -> EscrowRecord:
        return self.load_evm(escrow_id).approve(signed, context)

    def finalize_evm(
        self,
        escrow_id: EscrowId,
        context: EvidenceContext | None = None,
    ) -> FinalizedSettlement:
        return self.load_evm(escrow_id).finalize(context)

    def mark_broadcast_evm(
        self,
        escrow_id: EscrowId,
        evidence: BroadcastEvidence,
        context: EvidenceContext | None = None,
    ) -> EscrowRecord:
        return self.load_evm(escrow_id).mark_broadcast(evidence, context)

    def confirm_evm(
        self,
        escrow_id: EscrowId,
        txid: bytes,
        confirmations: int,
        block_height: int | None = None,
    ) -> EscrowRecord:
        return self.load_evm(escrow_id).confirm(txid, confirmations, block_height)

    def cancel_evm(self, escrow_id: EscrowId, actor: SignerId) -> EscrowRecord:
        return self.load_evm(escrow_id).cancel(actor)

    def expire_evm(self, escrow_id: EscrowId) -> EscrowRecord:
        return self.load_evm(escrow_id).expire()

    def abandon_evm(self, escrow_id: EscrowId, actor: SignerId) -> EscrowRecord:
        return self.load_evm(escrow_id).abandon(actor)

    # --- Monero ----------------------------------------------------------

    def create_monero(self, terms: MoneroTerms, **kwargs: Any) -> EscrowId:
        escrow = MoneroEscrow.create(
            terms,
            store=self.store,
            clock=self.clock,
            **kwargs,
        )
        self._monero_terms[escrow.terms.escrow_id.value] = terms
        return escrow.terms.escrow_id

    def load_monero(
        self,
        escrow_id: EscrowId,
        terms: MoneroTerms | None = None,
    ) -> MoneroEscrow:
        actual = terms or self._monero_terms.get(escrow_id.value)
        if actual is None:
            raise KeyError("monero terms are not available")
        self._monero_terms[escrow_id.value] = actual
        return MoneroEscrow.load(escrow_id, actual, self.store, self.clock)

    def fund_monero(
        self,
        escrow_id: EscrowId,
        evidence: MoneroFundingEvidence,
        context: EvidenceContext,
        *,
        verifier: MoneroFundingVerifier | None = None,
    ) -> EscrowRecord:
        return self.load_monero(escrow_id).fund(
            evidence,
            context,
            verifier=verifier,
        )

    def propose_release_monero(
        self,
        escrow_id: EscrowId,
        proposer: SignerId,
        params: MoneroReleaseParams,
    ) -> MoneroSettlementPlan:
        return self.load_monero(escrow_id).propose_release(proposer, params)

    def propose_refund_monero(
        self,
        escrow_id: EscrowId,
        proposer: SignerId,
        params: MoneroRefundParams,
        acknowledgement: MoneroRefundAcknowledgement | None = None,
    ) -> MoneroSettlementPlan:
        return self.load_monero(escrow_id).propose_refund(
            proposer,
            params,
            acknowledgement,
        )

    def approve_monero(
        self,
        escrow_id: EscrowId,
        approval: MoneroApproval,
    ) -> EscrowRecord:
        return self.load_monero(escrow_id).approve(approval)

    def verify_settlement_monero(
        self,
        escrow_id: EscrowId,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
        verifier: MoneroCryptoVerifier | None = None,
        *,
        settlement_verifier: MoneroSettlementVerifier | None = None,
    ) -> object:
        return self.load_monero(escrow_id).verify_settlement(
            signed,
            ring,
            verifier,
            settlement_verifier=settlement_verifier,
        )

    def finalize_monero(
        self,
        escrow_id: EscrowId,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
        verifier: MoneroCryptoVerifier | None = None,
        *,
        settlement_verifier: MoneroSettlementVerifier | None = None,
    ) -> FinalizedSettlement:
        return self.load_monero(escrow_id).finalize(
            signed,
            ring,
            verifier,
            settlement_verifier=settlement_verifier,
        )

    def mark_broadcast_monero(
        self,
        escrow_id: EscrowId,
        token: object,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
        verifier: MoneroCryptoVerifier | None = None,
        *,
        settlement_verifier: MoneroSettlementVerifier | None = None,
    ) -> EscrowRecord:
        return self.load_monero(escrow_id).mark_broadcast(
            token,  # type: ignore[arg-type]
            signed,
            ring,
            verifier,
            settlement_verifier=settlement_verifier,
        )

    def confirm_monero(
        self,
        escrow_id: EscrowId,
        txid: bytes,
        confirmations: int,
        block_height: int | None = None,
    ) -> EscrowRecord:
        return self.load_monero(escrow_id).confirm(txid, confirmations, block_height)

    # --- Common ----------------------------------------------------------

    def record(self, escrow_id: EscrowId) -> EscrowRecord:
        return self.store.load(escrow_id)

    def status(self, escrow_id: EscrowId) -> str:
        return self.record(escrow_id).status.value
