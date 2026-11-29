from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, cast

from ..authenticity import require_trusted_terms
from ..core.capabilities import EvidenceContext
from ..core.codec import canonical_hash
from ..core.errors import (
    FreshnessError,
    SettlementError,
    StateError,
    ValidationError,
    VerificationError,
)
from ..core.ids import EscrowId, ProposalId, SignerId
from ..core.roles import DisputePolicy, QuorumPolicy, Role, Signer
from ..core.terms import ConfirmationPolicy, EscrowTerms, FeePolicy
from ..core.time import require_seconds
from ..facade import Clock, FinalizedSettlement, SystemClock
from ..fsm import (
    READY,
    Approve,
    Broadcast,
    Confirm,
    EscrowRecord,
    Fund,
    ProposeRefund,
    ProposeRelease,
    SettlementAction,
    SettlementPath,
    Status,
    VerifiedSettlement,
    apply,
    check,
)
from ..fsm.tokens import _issue_approval, _issue_broadcast, _issue_funding
from ..store import Store
from .adapter import MoneroAdapter, MoneroSettlementVerifier
from .approval import MoneroApproval, MoneroApprovalContext
from .crypto import MoneroCryptoVerifier
from .funding import (
    MoneroFundingEvidence,
    MoneroFundingTarget,
    MoneroFundingVerifier,
    MoneroRingContext,
)
from .keys import MoneroSigner
from .params import MoneroRefundParams, MoneroReleaseParams
from .settlement import MoneroRefundAcknowledgement, MoneroSettlementPlan, MoneroSignedTxSet
from .terms import MoneroAsset, MoneroPayout, MoneroTerms

_SYSTEM_CLOCK = SystemClock()


@dataclass(frozen=True, slots=True)
class _FacadePayout:
    payout: MoneroPayout
    chain: object

    def display(self) -> str:
        return (
            f"{self.payout.address.value}:"
            f"{self.payout.account_index}:{self.payout.address_index}"
        )

    def validate(self) -> None:
        if not self.payout.address.value:
            raise ValidationError("payout")

    def to_canonical(self) -> dict[str, object]:
        return {
            "payout": self.payout.to_canonical(),
            "chain": self.chain.to_canonical(),  # type: ignore[attr-defined]
        }


@dataclass(slots=True)
class _FacadePlan:
    action: SettlementAction
    path: SettlementPath
    recipient: Any
    amount: int
    fee: int
    payload_hash: bytes
    expected_txid: bytes | None
    required_approvers: frozenset[SignerId]
    maturity_verified: bool
    chain_payload: object
    proposal_id: ProposalId | None = None
    approver_threshold: int = 0
    origin_status: Status | None = None


def _validate_monero_record(
    record: EscrowRecord,
    terms: MoneroTerms,
) -> None:
    core = record.terms
    if core.metadata_hash != terms.terms_hash:
        raise StateError("monero metadata")
    if core.adapter_id != "monero" or core.adapter_version != "3.0":
        raise StateError("monero adapter")
    if core.chain.to_canonical() != terms.chain.to_canonical():
        raise StateError("monero chain")
    if core.asset.to_canonical() != MoneroAsset().to_canonical():
        raise StateError("monero asset")
    if core.amount != terms.amount:
        raise StateError("monero amount")
    if core.threshold != terms.multisig.threshold:
        raise StateError("monero threshold")
    expected_signers = tuple(
        (item.signer_id, item.role, item.to_canonical())
        for item in terms.multisig.signers
    )
    actual_signers = tuple(
        (item.signer_id, item.role, item.key.to_canonical())
        for item in core.signers
    )
    if actual_signers != expected_signers:
        raise StateError("monero signers")
    expected_ids = frozenset(item.signer_id for item in terms.multisig.signers)
    for policy in (core.release_policy, core.refund_policy):
        if policy.threshold != terms.multisig.threshold:
            raise StateError("monero policy")
        if frozenset(policy.allowed) != expected_ids:
            raise StateError("monero policy")
    arbiters = frozenset(
        item.signer_id for item in terms.multisig.signers if item.role is Role.ARBITER
    )
    if not core.dispute_policy.enabled or not core.dispute_policy.arbiter_required:
        raise StateError("monero dispute")
    if frozenset(core.dispute_policy.arbiter_ids) != arbiters:
        raise StateError("monero dispute")
    expected_buyer = _FacadePayout(terms.buyer_payout, terms.chain).to_canonical()
    expected_seller = _FacadePayout(terms.seller_payout, terms.chain).to_canonical()
    if core.buyer_payout.to_canonical() != expected_buyer:
        raise StateError("monero buyer payout")
    if core.seller_payout.to_canonical() != expected_seller:
        raise StateError("monero seller payout")
    if (
        core.fee_policy.min_fee != terms.fee_policy.min_fee
        or core.fee_policy.max_fee != terms.fee_policy.max_fee
    ):
        raise StateError("monero fee")
    if core.overfunding_tolerance != 0 or core.timelock is not None:
        raise StateError("monero recovery")


class MoneroEscrow:
    def __init__(
        self,
        record: EscrowRecord,
        monero_terms: MoneroTerms,
        store: Store,
        clock: Clock,
    ) -> None:
        if not isinstance(record, EscrowRecord):
            raise ValidationError("record")
        if not isinstance(monero_terms, MoneroTerms):
            raise ValidationError("monero terms")
        if record.terms_hash != record.terms.terms_hash:
            raise StateError("terms hash")
        _validate_monero_record(record, monero_terms)
        check(record)
        self._record = record
        self._monero_terms = monero_terms
        self._store = store
        self._clock = clock
        self._adapter = MoneroAdapter()

    @classmethod
    def create(
        cls,
        terms: MoneroTerms,
        store: Store,
        clock: Clock = _SYSTEM_CLOCK,
        *,
        funding_deadline: datetime | None = None,
        settlement_deadline: datetime | None = None,
        confirmation_policy: ConfirmationPolicy | None = None,
        escrow_id: EscrowId | None = None,
    ) -> MoneroEscrow:
        """Create a Monero escrow.

        R24 remains Critical: Monero CLSAG, RingCT, multisig, parser, wallet
        interoperability, and the external native verifier are unaudited. This
        facade is experimental and must remain testnet/value-capped until an
        independent audit closes R24.
        """

        if not isinstance(terms, MoneroTerms):
            raise ValidationError("monero terms")
        now = require_seconds(clock.now(), "now")
        funding = now + timedelta(days=1) if funding_deadline is None else funding_deadline
        settlement = (
            now + timedelta(days=30) if settlement_deadline is None else settlement_deadline
        )
        confirmation = (
            ConfirmationPolicy(1, 1)
            if confirmation_policy is None
            else confirmation_policy
        )
        core = _core_terms(
            terms,
            EscrowId.generate() if escrow_id is None else escrow_id,
            funding,
            settlement,
            confirmation,
            now,
        )
        if core.metadata_hash != terms.terms_hash:
            raise StateError("monero terms")
        record = EscrowRecord.new(core, now)
        short = cls(record, terms, store, clock)
        store.save(record, 0)
        return short

    @classmethod
    def load(
        cls,
        escrow_id: EscrowId,
        terms: MoneroTerms,
        store: Store,
        clock: Clock = _SYSTEM_CLOCK,
        trusted_terms_hash: bytes | None = None,
    ) -> MoneroEscrow:
        record = store.load(escrow_id)
        if not isinstance(record, EscrowRecord):
            raise StateError("record")
        if record.terms.escrow_id != escrow_id:
            raise StateError("record escrow")
        if record.terms.metadata_hash != terms.terms_hash:
            raise StateError("monero terms")
        if trusted_terms_hash is not None:
            require_trusted_terms(record, trusted_terms_hash)
        return cls(record, terms, store, clock)

    @property
    def record(self) -> EscrowRecord:
        return self._record

    @property
    def status(self) -> Status:
        return self._record.status

    @property
    def monero_terms(self) -> MoneroTerms:
        return self._monero_terms

    @property
    def terms(self) -> EscrowTerms:
        return self._record.terms

    @property
    def terms_hash(self) -> bytes:
        return self._record.terms_hash

    @property
    def adapter(self) -> MoneroAdapter:
        return self._adapter

    def _apply(self, event: object) -> EscrowRecord:
        new = apply(self._record, event, self._clock.now())  # type: ignore[arg-type]
        self._store.save(new, self._record.revision)
        self._record = new
        return new

    def funding_target(self, confirmations: int = 1) -> MoneroFundingTarget:
        return self._adapter.funding_target(self._monero_terms, confirmations)

    def fund(
        self,
        evidence: MoneroFundingEvidence,
        context: EvidenceContext,
        *,
        verifier: MoneroFundingVerifier | None = None,
    ) -> EscrowRecord:
        """Record funding only after the required external verifier succeeds.

        Missing or malformed funding evidence fails closed. R24 remains
        Critical.
        """

        now = require_seconds(self._clock.now(), "now")
        if abs((context.now - now).total_seconds()) > 300:
            raise FreshnessError("context clock")
        self._adapter.verify_funding(
            self._monero_terms,
            evidence,
            context,
            verifier=verifier,
        )
        target = self.funding_target(evidence.confirmations)
        token = _issue_funding(
            escrow_id=self._record.terms.escrow_id,
            terms_hash=self._record.terms_hash,
            target_hash=canonical_hash(target.to_canonical()),
            txid=evidence.txid,
            output_index=evidence.output_index,
            amount=evidence.amount,
            confirmations=evidence.confirmations,
            block_height=evidence.block_height,
            evidence_hash=evidence.evidence_hash,
            terms=self._record.terms,
        )
        return self._apply(Fund(token))

    def propose_release(
        self,
        proposer: SignerId,
        params: MoneroReleaseParams,
    ) -> MoneroSettlementPlan:
        plan = self._adapter.build_release(self._monero_terms, params)
        self._adapter.validate_settlement_plan(
            self._monero_terms,
            plan,
            SettlementAction.RELEASE,
            self._record.terms.escrow_id,
        )
        _check_key_image_funding(self._record, plan)
        if not plan.output_bindings:
            raise SettlementError("plan output binding")
        self._apply(
            ProposeRelease(
                proposer,
                _facade_plan(self._record, plan, SettlementAction.RELEASE),
            )
        )
        return plan

    def propose_refund(
        self,
        proposer: SignerId,
        params: MoneroRefundParams,
        acknowledgement: MoneroRefundAcknowledgement | None = None,
    ) -> MoneroSettlementPlan:
        plan = self._adapter.build_refund(self._monero_terms, params)
        self._adapter.validate_settlement_plan(
            self._monero_terms,
            plan,
            SettlementAction.REFUND,
            self._record.terms.escrow_id,
            acknowledgement,
        )
        _check_key_image_funding(self._record, plan)
        if not plan.output_bindings:
            raise SettlementError("plan output binding")
        self._apply(
            ProposeRefund(
                proposer,
                _facade_plan(self._record, plan, SettlementAction.REFUND),
            )
        )
        return plan

    def approval_context(self, key_image: bytes) -> MoneroApprovalContext:
        proposal = self._record.proposal
        if proposal is None:
            raise StateError("proposal missing")
        plan = proposal.chain_payload
        if not isinstance(plan, MoneroSettlementPlan):
            raise StateError("plan")
        return MoneroApprovalContext(
            self._monero_terms.chain,
            self._record.terms.escrow_id,
            self._record.terms_hash,
            proposal.proposal_id,
            proposal.payload_hash,
            key_image,
            plan.unlock_time,
            tuple(item.key_image for item in plan.key_images),
        )

    def approve(self, approval: MoneroApproval) -> EscrowRecord:
        if not isinstance(approval, MoneroApproval):
            raise ValidationError("monero approval")
        proposal = self._record.proposal
        if proposal is None:
            raise StateError("proposal missing")
        signer = _signer(self._monero_terms, approval.signer_id)
        context = self.approval_context(approval.key_image)
        self._adapter.verify_approval(approval, signer.approval_key, context)
        digest = hashlib.sha256(approval.signature).digest()
        token = _issue_approval(
            escrow_id=self._record.terms.escrow_id,
            terms_hash=self._record.terms_hash,
            proposal_id=proposal.proposal_id,
            signer_id=approval.signer_id,
            payload_hash=proposal.payload_hash,
            signature_hash=digest,
            evidence_hash=digest,
            terms=self._record.terms,
        )
        return self._apply(Approve(token))

    def verify_settlement(
        self,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
        verifier: MoneroCryptoVerifier | None = None,
        *,
        settlement_verifier: MoneroSettlementVerifier | None = None,
    ) -> VerifiedSettlement:
        if self._record.status not in READY:
            raise StateError("not ready")
        proposal = self._record.proposal
        if proposal is None:
            raise StateError("proposal missing")
        plan = proposal.chain_payload
        if not isinstance(plan, MoneroSettlementPlan):
            raise StateError("plan")
        if settlement_verifier is None:
            raise VerificationError("monero settlement verifier")
        _check_ring_freshness(ring, require_seconds(self._clock.now(), "now"))
        return self._adapter.verify_settlement(
            self._record.terms,
            self._monero_terms,
            self._record.terms.escrow_id,
            proposal.proposal_id,
            plan,
            signed,
            ring,
            verifier,
            settlement_verifier,
        )

    def finalize(
        self,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
        verifier: MoneroCryptoVerifier | None = None,
        *,
        settlement_verifier: MoneroSettlementVerifier | None = None,
    ) -> FinalizedSettlement:
        self.verify_settlement(
            signed,
            ring,
            verifier,
            settlement_verifier=settlement_verifier,
        )
        proposal = self._record.proposal
        if proposal is None:
            raise StateError("proposal missing")
        plan = proposal.chain_payload
        if not isinstance(plan, MoneroSettlementPlan):
            raise StateError("plan")
        return FinalizedSettlement(
            action=proposal.action,
            payload_hash=plan.unsigned_tx_set_hash,
            expected_txid=None,
            raw_tx=signed.raw,
            calldata=None,
            outer_to=None,
            outer_value=0,
            fee=signed.fee,
            txid=signed.txid,
        )

    def mark_broadcast(
        self,
        token: VerifiedSettlement,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
        verifier: MoneroCryptoVerifier | None = None,
        *,
        settlement_verifier: MoneroSettlementVerifier | None = None,
    ) -> EscrowRecord:
        if not isinstance(token, VerifiedSettlement):
            raise SettlementError("settlement token")
        token.assert_valid()
        expected = self.verify_settlement(
            signed,
            ring,
            verifier,
            settlement_verifier=settlement_verifier,
        )
        if token._bound() != expected._bound():
            raise SettlementError("settlement token")
        proposal = self._record.proposal
        if proposal is None:
            raise StateError("proposal missing")
        broadcast = _issue_broadcast(
            escrow_id=self._record.terms.escrow_id,
            terms_hash=self._record.terms_hash,
            proposal_id=proposal.proposal_id,
            payload_hash=proposal.payload_hash,
            txid=signed.txid,
            raw_tx_hash=hashlib.sha256(signed.raw).digest(),
            raw_tx=signed.raw,
            terms=self._record.terms,
        )
        return self._apply(Broadcast(broadcast))

    def confirm(
        self,
        txid: bytes,
        confirmations: int,
        block_height: int | None = None,
    ) -> EscrowRecord:
        """Record caller-supplied Monero confirmation evidence.

        The facade cannot query a node. Verify inclusion and depth against a
        trusted chain source before calling. R24 remains Critical.
        """

        return self._apply(Confirm(txid, confirmations, block_height))


def _core_terms(
    terms: MoneroTerms,
    escrow_id: EscrowId,
    funding: datetime,
    settlement: datetime,
    confirmation: ConfirmationPolicy,
    now: datetime,
) -> EscrowTerms:
    signers = tuple(
        Signer(item.signer_id, item.role, item)
        for item in terms.multisig.signers
    )
    allowed = tuple(item.signer_id for item in signers)
    arbiter = tuple(
        item.signer_id for item in signers if item.role is Role.ARBITER
    )
    return EscrowTerms.create(
        escrow_id=escrow_id,
        chain=cast(Any, terms.chain),
        asset=cast(Any, MoneroAsset()),
        amount=terms.amount,
        signers=signers,
        threshold=terms.multisig.threshold,
        buyer_payout=cast(Any, _FacadePayout(terms.buyer_payout, terms.chain)),
        seller_payout=cast(Any, _FacadePayout(terms.seller_payout, terms.chain)),
        funding_deadline=funding,
        settlement_deadline=settlement,
        confirmation_policy=confirmation,
        fee_policy=FeePolicy(terms.fee_policy.min_fee, terms.fee_policy.max_fee),
        release_policy=QuorumPolicy(
            terms.multisig.threshold,
            allowed,
        ),
        refund_policy=QuorumPolicy(
            terms.multisig.threshold,
            allowed,
        ),
        dispute_policy=DisputePolicy(True, True, arbiter),
        metadata_hash=terms.terms_hash,
        now=now,
    )


def _check_ring_freshness(ring: MoneroRingContext, now: datetime) -> None:
    if ring.tip.timestamp > now:
        raise FreshnessError("monero ring tip future")
    if now - ring.tip.timestamp > timedelta(hours=1):
        raise FreshnessError("monero ring tip stale")


def _check_key_image_funding(
    record: EscrowRecord,
    plan: MoneroSettlementPlan,
) -> None:
    funding = record.funding
    if funding is None:
        raise StateError("funding missing")
    for image in plan.key_images:
        if image.txid != funding.txid or image.output_index != funding.output_index:
            raise SettlementError("key image funding")


def _facade_plan(
    record: EscrowRecord,
    plan: MoneroSettlementPlan,
    action: SettlementAction,
) -> _FacadePlan:
    policy = (
        record.terms.release_policy
        if action is SettlementAction.RELEASE
        else record.terms.refund_policy
    )
    recipient = (
        record.terms.seller_payout
        if action is SettlementAction.RELEASE
        else record.terms.buyer_payout
    )
    return _FacadePlan(
        action,
        SettlementPath.PRIMARY,
        recipient,
        plan.outputs[0].amount,
        plan.fee,
        plan.unsigned_tx_set_hash,
        None,
        frozenset(policy.allowed),
        False,
        plan,
        None,
        policy.threshold,
        record.status,
    )


def _signer(terms: MoneroTerms, signer_id: SignerId) -> MoneroSigner:
    for signer in terms.multisig.signers:
        if signer.signer_id == signer_id:
            return signer
    raise StateError("signer")


__all__ = ["MoneroEscrow"]
