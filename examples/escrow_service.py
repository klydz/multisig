"""Small production-shaped escrow service built on multisig_escrow.

This module is intentionally outside the library package. It demonstrates a
single-process service that creates, reloads, and advances Bitcoin, EVM, and
Monero escrows through the public facades. It does not create keys, sign, or
contact a chain.
"""

from __future__ import annotations

import hashlib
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
    SettlementProposal,
    SignerId,
    StoreNotFoundError,
    SystemClock,
)
from multisig_escrow.bitcoin import (
    BitcoinFundingEvidence,
    BtcRefundParams,
    BtcReleaseParams,
    PsbtApproval,
)
from multisig_escrow.core import EvidenceContext
from multisig_escrow.evm import (
    EvmRefundParams,
    EvmReleaseParams,
    SafeApproval,
    SafeFundingEvidence,
)
from multisig_escrow.fsm.tokens import VerifiedSettlement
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


    def create_bitcoin(self, terms: EscrowTerms) -> EscrowId:
        escrow = BitcoinEscrow.create(terms, store=self.store, clock=self.clock)
        return escrow.terms.escrow_id

    def load_bitcoin(self, escrow_id: EscrowId) -> BitcoinEscrow:
        return BitcoinEscrow.load(escrow_id, store=self.store, clock=self.clock)

    def fund_bitcoin(
        self,
        escrow_id: EscrowId,
        evidence: BitcoinFundingEvidence,
        context: EvidenceContext | None = None,
    ) -> EscrowRecord:
        return self.load_bitcoin(escrow_id).fund(evidence, context)

    def propose_release_bitcoin(
        self,
        escrow_id: EscrowId,
        proposer: SignerId,
        params: BtcReleaseParams,
    ) -> SettlementProposal:
        return self.load_bitcoin(escrow_id).propose_release(proposer, params)

    def propose_refund_bitcoin(
        self,
        escrow_id: EscrowId,
        proposer: SignerId,
        params: BtcRefundParams,
    ) -> SettlementProposal:
        return self.load_bitcoin(escrow_id).propose_refund(proposer, params)

    def approve_bitcoin(
        self,
        escrow_id: EscrowId,
        signed: PsbtApproval | str,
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


    def create_evm(self, terms: EscrowTerms) -> EscrowId:
        escrow = EvmEscrow.create(terms, store=self.store, clock=self.clock)
        return escrow.terms.escrow_id

    def load_evm(self, escrow_id: EscrowId) -> EvmEscrow:
        return EvmEscrow.load(escrow_id, store=self.store, clock=self.clock)

    def fund_evm(
        self,
        escrow_id: EscrowId,
        evidence: SafeFundingEvidence,
        context: EvidenceContext,
    ) -> EscrowRecord:
        return self.load_evm(escrow_id).fund(evidence, context)

    def propose_release_evm(
        self,
        escrow_id: EscrowId,
        proposer: SignerId,
        params: EvmReleaseParams,
    ) -> SettlementProposal:
        return self.load_evm(escrow_id).propose_release(proposer, params)

    def propose_refund_evm(
        self,
        escrow_id: EscrowId,
        proposer: SignerId,
        params: EvmRefundParams,
    ) -> SettlementProposal:
        return self.load_evm(escrow_id).propose_refund(proposer, params)

    def approve_evm(
        self,
        escrow_id: EscrowId,
        signed: SafeApproval | bytes,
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


    @staticmethod
    def _monero_terms_key(escrow_id: EscrowId) -> bytes:
        return hashlib.sha256(
            b"multisig.example.monero-terms.v1" + escrow_id.value
        ).digest()

    def _cached_monero_terms(self, escrow_id: EscrowId) -> MoneroTerms | None:
        try:
            value = self.store.load_payload(
                escrow_id,
                self._monero_terms_key(escrow_id),
            )
        except StoreNotFoundError:
            return self._monero_terms.get(escrow_id.value)
        if not isinstance(value, MoneroTerms):
            raise KeyError("monero terms are not available")
        return value

    def create_monero(self, terms: MoneroTerms, **kwargs: Any) -> EscrowId:
        options: dict[str, Any] = dict(kwargs)
        options.setdefault("store", self.store)
        options.setdefault("clock", self.clock)
        escrow = MoneroEscrow.create(terms, **options)
        self._monero_terms[escrow.terms.escrow_id.value] = terms
        self.store.save_payload(
            escrow.terms.escrow_id,
            self._monero_terms_key(escrow.terms.escrow_id),
            terms,
        )
        return escrow.terms.escrow_id

    def load_monero(
        self,
        escrow_id: EscrowId,
        terms: MoneroTerms | None = None,
    ) -> MoneroEscrow:
        cached = self._cached_monero_terms(escrow_id)
        actual = cached if terms is None else terms
        if actual is None:
            raise KeyError("monero terms are not available")
        if cached is not None and cached.terms_hash != actual.terms_hash:
            raise ValueError("monero terms mismatch")
        escrow = MoneroEscrow.load(escrow_id, actual, self.store, self.clock)
        self._monero_terms[escrow_id.value] = actual
        self.store.save_payload(
            escrow_id,
            self._monero_terms_key(escrow_id),
            actual,
        )
        return escrow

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
    ) -> VerifiedSettlement:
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
        token: VerifiedSettlement,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
        verifier: MoneroCryptoVerifier | None = None,
        *,
        settlement_verifier: MoneroSettlementVerifier | None = None,
    ) -> EscrowRecord:
        return self.load_monero(escrow_id).mark_broadcast(
            token,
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


    def record(self, escrow_id: EscrowId) -> EscrowRecord:
        return self.store.load(escrow_id)

    def status(self, escrow_id: EscrowId) -> str:
        return self.record(escrow_id).status.value
