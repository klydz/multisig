from __future__ import annotations

import hashlib
from datetime import timedelta
from typing import Any, Protocol, cast

from ..core.capabilities import AdapterCapabilities, AdapterManifest, EvidenceContext
from ..core.errors import (
    FreshnessError,
    SettlementError,
    SignatureError,
    TermsError,
    ValidationError,
    VerificationError,
)
from ..core.ids import EscrowId, ProposalId, SignerId
from ..core.roles import Role
from ..core.terms import EscrowTerms
from ..fsm.states import SettlementAction
from ..fsm.tokens import VerifiedSettlement, _issue_settlement
from .addresses import MoneroAddress, MoneroChain, MoneroNetwork
from .approval import MoneroApproval, MoneroApprovalContext
from .approval import verify_approval as check_approval
from .crypto import (
    MoneroCryptoEvidence,
    MoneroCryptoVerifier,
    MoneroOxideVerifier,
)
from .funding import (
    MoneroFundingEvidence,
    MoneroFundingMode,
    MoneroFundingTarget,
    MoneroFundingVerifier,
    MoneroRingContext,
)
from .key_images import MoneroKeyImage
from .keys import MoneroApprovalKey, MoneroSigner
from .manifest import MONERO_MANIFEST
from .multisig import MoneroMultisigDescriptor
from .params import MoneroRefundParams, MoneroReleaseParams
from .refund import (
    MoneroRefundAcknowledgementContext,
)
from .refund import (
    verify_refund_acknowledgement as check_refund_acknowledgement,
)
from .settlement import (
    MoneroOutput,
    MoneroRefundAcknowledgement,
    MoneroSettlementPlan,
    MoneroSignedOutput,
    MoneroSignedTxSet,
)
from .terms import (
    MoneroFeePolicy,
    MoneroPayout,
    MoneroRefundMode,
    MoneroTerms,
    MoneroUnlockUnit,
    MoneroViewKeyPolicy,
)


def _map(value: object, keys: set[str], field: str) -> dict[str, object]:
    if type(value) is not dict or set(value) != keys:
        raise ValidationError(f"{field} fields")
    return cast(dict[str, object], value)


def _str(value: object, field: str) -> str:
    if type(value) is not str:
        raise ValidationError(f"{field} str")
    return value


def _int(value: object, field: str, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ValidationError(f"{field} int")
    return value


def _bool(value: object, field: str) -> bool:
    if type(value) is not bool:
        raise ValidationError(f"{field} bool")
    return value


def _hex(value: object, field: str) -> bytes:
    text = _str(value, field)
    if (
        len(text) != 64
        or text.lower() != text
        or any(char not in "0123456789abcdef" for char in text)
    ):
        raise ValidationError(f"{field} hex")
    try:
        return bytes.fromhex(text)
    except ValueError as exc:
        raise ValidationError(f"{field} hex") from exc


def _enum(value: object, enum: Any, field: str) -> Any:
    try:
        return enum(_str(value, field))
    except (ValueError, TypeError) as exc:
        raise ValidationError(field) from exc


def _address(value: object) -> MoneroAddress:
    data = _map(
        value,
        {"network", "public_spend_key", "public_view_key", "value"},
        "monero address",
    )
    return MoneroAddress(
        _enum(data["network"], MoneroNetwork, "network"),
        _hex(data["public_spend_key"], "spend key"),
        _hex(data["public_view_key"], "view key"),
        _str(data["value"], "address"),
    )


def _payout(value: object) -> MoneroPayout:
    data = _map(
        value,
        {"address", "account_index", "address_index"},
        "monero payout",
    )
    return MoneroPayout(
        _address(data["address"]),
        _int(data["account_index"], "account index"),
        _int(data["address_index"], "address index"),
    )


def _signer(value: object) -> MoneroSigner:
    data = _map(
        value,
        {"signer_id", "role", "public_spend_key", "approval_key"},
        "monero signer",
    )
    key_data = _map(data["approval_key"], {"value"}, "approval key")
    return MoneroSigner(
        SignerId(_str(data["signer_id"], "signer id")),
        _enum(data["role"], Role, "role"),
        _hex(data["public_spend_key"], "spend key"),
        MoneroApprovalKey(_hex(key_data["value"], "approval key")),
    )


def _multisig(value: object) -> MoneroMultisigDescriptor:
    data = _map(
        value,
        {"address", "signers", "threshold", "ring_size", "wallet_identity_hash"},
        "monero multisig",
    )
    signers = data["signers"]
    if type(signers) is not list:
        raise ValidationError("monero signers")
    return MoneroMultisigDescriptor(
        _address(data["address"]),
        tuple(_signer(item) for item in signers),
        _int(data["threshold"], "threshold"),
        _int(data["ring_size"], "ring size"),
        _hex(data["wallet_identity_hash"], "wallet identity"),
    )


def _fee(value: object) -> MoneroFeePolicy:
    data = _map(value, {"min_fee", "max_fee"}, "fee policy")
    return MoneroFeePolicy(
        _int(data["min_fee"], "min fee"),
        _int(data["max_fee"], "max fee"),
    )


def _view(value: object) -> MoneroViewKeyPolicy:
    data = _map(
        value,
        {
            "scanner_ids",
            "coordinator_access",
            "auditor_access",
            "transaction_proof_required",
            "attestation_required",
        },
        "view policy",
    )
    scanners = data["scanner_ids"]
    if type(scanners) is not list:
        raise ValidationError("view scanners")
    return MoneroViewKeyPolicy(
        tuple(SignerId(_str(item, "scanner")) for item in scanners),
        _bool(data["coordinator_access"], "coordinator access"),
        _bool(data["auditor_access"], "auditor access"),
        _bool(data["transaction_proof_required"], "proof required"),
        _bool(data["attestation_required"], "attestation required"),
    )


def _raw_hex(value: object, field: str) -> bytes:
    text = _str(value, field)
    if (
        not text
        or len(text) % 2
        or text.lower() != text
        or any(char not in "0123456789abcdef" for char in text)
    ):
        raise ValidationError(f"{field} hex")
    try:
        return bytes.fromhex(text)
    except ValueError as exc:
        raise ValidationError(f"{field} hex") from exc


def _key_image(value: object) -> MoneroKeyImage:
    data = _map(
        value,
        {"key_image", "txid", "output_index", "ring_size", "unsigned_tx_hash"},
        "key image",
    )
    return MoneroKeyImage(
        _hex(data["key_image"], "key image"),
        _hex(data["txid"], "key image txid"),
        _int(data["output_index"], "key image index"),
        _int(data["ring_size"], "ring size"),
        _hex(data["unsigned_tx_hash"], "unsigned tx hash"),
    )


def _signed_output(value: object) -> MoneroSignedOutput:
    data = _map(
        value,
        {"payout", "amount", "output_key", "commitment"},
        "signed output",
    )
    return MoneroSignedOutput(
        _payout(data["payout"]),
        _int(data["amount"], "output amount", 1),
        _hex(data["output_key"], "output key"),
        _hex(data["commitment"], "commitment"),
    )


class MoneroSettlementVerifier(Protocol):
    def verify(
        self,
        terms: MoneroTerms,
        plan: MoneroSettlementPlan,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
    ) -> None: ...


class MoneroAdapter:
    manifest: AdapterManifest = MONERO_MANIFEST
    capabilities: AdapterCapabilities = MONERO_MANIFEST.capabilities

    def validate_terms(self, terms: MoneroTerms) -> None:
        if not isinstance(terms, MoneroTerms):
            raise TermsError("monero terms")

    def funding_target(
        self,
        terms: MoneroTerms,
        confirmations: int = 1,
    ) -> MoneroFundingTarget:
        if not isinstance(terms, MoneroTerms):
            raise TermsError("monero terms")
        return MoneroFundingTarget(
            terms.multisig.address,
            terms.amount,
            confirmations,
            0,
        )

    def _build_plan(
        self,
        terms: MoneroTerms,
        params: MoneroReleaseParams | MoneroRefundParams,
        payout: MoneroPayout,
        unlock_time: int,
    ) -> MoneroSettlementPlan:
        if not isinstance(terms, MoneroTerms):
            raise ValidationError("monero terms")
        if not isinstance(params, (MoneroReleaseParams, MoneroRefundParams)):
            raise ValidationError("monero params")
        if not terms.fee_policy.min_fee <= params.fee <= terms.fee_policy.max_fee:
            raise SettlementError("plan fee")
        if any(
            item.unsigned_tx_hash != params.unsigned_tx_set_hash
            for item in params.key_images
        ):
            raise SettlementError("key image tx")
        if params.fee >= terms.amount:
            raise SettlementError("plan fee")
        if params.change > terms.amount - params.fee:
            raise SettlementError("plan change")
        primary = terms.amount - params.fee - params.change
        if primary < 1:
            raise SettlementError("plan amount")
        outputs = [MoneroOutput(payout, primary)]
        if params.change:
            outputs.append(
                MoneroOutput(
                    MoneroPayout(terms.multisig.address, 0, 0),
                    params.change,
                )
            )
        if params.output_bindings and len(params.output_bindings) != len(outputs):
            raise SettlementError("output binding count")
        return MoneroSettlementPlan(
            params.unsigned_tx_set_hash,
            tuple(outputs),
            params.fee,
            unlock_time,
            params.key_images,
            params.ring_context_hash,
            params.output_bindings,
        )

    def build_release(
        self,
        terms: MoneroTerms,
        funding_or_params: object,
        params: MoneroReleaseParams | None = None,
    ) -> MoneroSettlementPlan:
        concrete = funding_or_params if params is None else params
        if not isinstance(concrete, MoneroReleaseParams):
            raise ValidationError("monero release params")
        if not isinstance(terms, MoneroTerms):
            raise ValidationError("monero terms")
        return self._build_plan(
            terms,
            concrete,
            terms.seller_payout,
            0,
        )

    def build_refund(
        self,
        terms: MoneroTerms,
        funding_or_params: object,
        params: MoneroRefundParams | None = None,
    ) -> MoneroSettlementPlan:
        concrete = funding_or_params if params is None else params
        if not isinstance(concrete, MoneroRefundParams):
            raise ValidationError("monero refund params")
        if not isinstance(terms, MoneroTerms):
            raise ValidationError("monero terms")
        unlock = (
            terms.unlock_time
            if terms.refund_mode is MoneroRefundMode.PRE_SIGNED_UNLOCK
            else 0
        )
        if unlock is None:
            raise SettlementError("refund unlock")
        return self._build_plan(
            terms,
            concrete,
            terms.buyer_payout,
            unlock,
        )

    def verify_funding(
        self,
        terms: MoneroTerms,
        evidence: MoneroFundingEvidence,
        context: EvidenceContext,
        *,
        min_confirmations: int = 1,
        max_age: timedelta = timedelta(hours=1),
        verifier: MoneroFundingVerifier | None = None,
    ) -> MoneroFundingEvidence:
        if not isinstance(terms, MoneroTerms):
            raise ValidationError("monero terms")
        if not isinstance(evidence, MoneroFundingEvidence):
            raise ValidationError("monero evidence")
        if not isinstance(context, EvidenceContext):
            raise ValidationError("monero context")
        if max_age < timedelta(0):
            raise ValidationError("monero age")
        if context.tip is None:
            raise FreshnessError("monero tip")
        if context.tip.timestamp > context.now:
            raise FreshnessError("monero tip future")
        if context.now - context.tip.timestamp > max_age:
            raise FreshnessError("monero tip stale")
        policy = terms.view_key_policy
        if (
            policy.transaction_proof_required
            and evidence.mode is not MoneroFundingMode.TRANSACTION_PROOF
        ):
            raise VerificationError("monero proof required")
        if policy.attestation_required and evidence.attestation is None:
            raise VerificationError("monero attestation required")
        if evidence.mode is MoneroFundingMode.TRANSACTION_PROOF:
            if evidence.proof is None or len(evidence.proof) != 64:
                raise VerificationError("monero proof")
        elif evidence.attestation is None or len(evidence.attestation) != 64:
            raise VerificationError("monero attestation")
        target = self.funding_target(terms)
        if evidence.amount < target.amount:
            raise VerificationError("monero amount")
        if evidence.amount > target.amount + target.tolerance:
            raise VerificationError("monero amount")
        if evidence.confirmations < max(target.confirmations, min_confirmations):
            raise VerificationError("monero confirmations")
        if evidence.block_height is not None:
            if evidence.block_height > context.tip.height:
                raise FreshnessError("monero height")
            depth = context.tip.height - evidence.block_height + 1
            if evidence.confirmations > depth:
                raise VerificationError("monero depth")
        if verifier is None or not callable(getattr(verifier, "verify", None)):
            raise VerificationError("monero funding verifier")
        verifier.verify(terms, evidence, context)
        return evidence

    def verify_signed_tx_set(
        self,
        terms: MoneroTerms,
        plan: MoneroSettlementPlan,
        signed: MoneroSignedTxSet,
    ) -> MoneroSignedTxSet:
        if not isinstance(terms, MoneroTerms):
            raise ValidationError("monero terms")
        if not isinstance(plan, MoneroSettlementPlan):
            raise ValidationError("monero plan")
        if not isinstance(signed, MoneroSignedTxSet):
            raise ValidationError("signed tx set")
        if not terms.fee_policy.min_fee <= signed.fee <= terms.fee_policy.max_fee:
            raise SettlementError("signed fee")
        if signed.fee != plan.fee:
            raise SettlementError("signed fee plan")
        if signed.unlock_time != plan.unlock_time:
            raise SettlementError("signed unlock")
        plan_images = sorted(item.key_image for item in plan.key_images)
        signed_images = sorted(item.key_image for item in signed.key_images)
        if plan_images != signed_images:
            raise SignatureError("signed key image")
        if len(signed.outputs) != len(plan.outputs):
            raise SettlementError("signed output count")
        for actual, expected in zip(signed.outputs, plan.outputs, strict=True):
            if actual.payout != expected.payout or actual.amount != expected.amount:
                raise SettlementError("signed output")
        if plan.output_bindings:
            for actual, binding in zip(
                signed.outputs,
                plan.output_bindings,
                strict=True,
            ):
                if (
                    actual.output_key != binding.output_key
                    or actual.commitment != binding.commitment
                ):
                    raise SettlementError("signed output binding")
        return signed

    def verify_signed_transaction(
        self,
        terms: MoneroTerms,
        plan: MoneroSettlementPlan,
        signed: MoneroSignedTxSet,
    ) -> MoneroSignedTxSet:
        return self.verify_signed_tx_set(terms, plan, signed)

    def verify_signed_tx_set_crypto(
        self,
        terms: MoneroTerms,
        plan: MoneroSettlementPlan,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
        verifier: MoneroCryptoVerifier | None = None,
    ) -> MoneroCryptoEvidence:
        if not isinstance(ring, MoneroRingContext):
            raise ValidationError("ring context")
        if ring.context_hash != plan.ring_context_hash:
            raise VerificationError("crypto context")
        if not plan.output_bindings:
            raise SettlementError("plan output binding")
        self.verify_signed_tx_set(terms, plan, signed)
        backend = MoneroOxideVerifier.from_env() if verifier is None else verifier
        if not isinstance(backend.backend_id, str) or not isinstance(
            backend.backend_version,
            str,
        ):
            raise ValidationError("crypto backend")
        evidence = backend.verify(signed, ring)
        if not isinstance(evidence, MoneroCryptoEvidence):
            raise VerificationError("crypto evidence")
        if evidence.backend_id != backend.backend_id:
            raise VerificationError("crypto backend")
        if evidence.backend_version != backend.backend_version:
            raise VerificationError("crypto backend")
        if evidence.txid != signed.txid:
            raise VerificationError("crypto txid")
        if evidence.fee != signed.fee:
            raise VerificationError("crypto fee")
        if evidence.unlock_time != signed.unlock_time:
            raise VerificationError("crypto unlock")
        evidence_images = sorted(item for item in evidence.key_images)
        signed_images = sorted(item.key_image for item in signed.key_images)
        if evidence_images != signed_images:
            raise VerificationError("crypto key image")
        if len(evidence.outputs) != len(plan.output_bindings):
            raise VerificationError("crypto output count")
        for actual, expected in zip(
            evidence.outputs,
            plan.output_bindings,
            strict=True,
        ):
            if (
                actual.output_key != expected.output_key
                or actual.commitment != expected.commitment
            ):
                raise VerificationError("crypto output")
        return evidence

    def verify_approval(
        self,
        approval: MoneroApproval,
        key: MoneroApprovalKey,
        context: MoneroApprovalContext,
    ) -> None:
        check_approval(approval, key, context)

    def _seller(self, terms: MoneroTerms) -> MoneroSigner:
        for signer in terms.multisig.signers:
            if signer.role is Role.SELLER:
                return signer
        raise ValidationError("monero seller")

    def verify_refund_acknowledgement(
        self,
        terms: MoneroTerms,
        plan: MoneroSettlementPlan,
        acknowledgement: MoneroRefundAcknowledgement,
        escrow_id: EscrowId,
    ) -> None:
        if not isinstance(terms, MoneroTerms):
            raise ValidationError("monero terms")
        if not isinstance(plan, MoneroSettlementPlan):
            raise ValidationError("monero plan")
        if not isinstance(acknowledgement, MoneroRefundAcknowledgement):
            raise ValidationError("refund acknowledgement")
        if terms.refund_mode is not MoneroRefundMode.PRE_SIGNED_UNLOCK:
            raise SettlementError("refund mode")
        seller = self._seller(terms)
        if acknowledgement.seller_id != seller.signer_id:
            raise SignatureError("refund seller")
        if acknowledgement.refund_hash != plan.unsigned_tx_set_hash:
            raise SignatureError("refund hash")
        if acknowledgement.fee != plan.fee:
            raise SignatureError("refund fee")
        if acknowledgement.unlock_time != plan.unlock_time:
            raise SignatureError("refund unlock")
        if acknowledgement.key_image not in {item.key_image for item in plan.key_images}:
            raise SignatureError("refund key image")
        context = MoneroRefundAcknowledgementContext(
            terms.chain,
            escrow_id,
            terms.terms_hash,
            acknowledgement.refund_hash,
            acknowledgement.key_image,
            acknowledgement.fee,
            acknowledgement.unlock_time,
            acknowledgement.seller_id,
        )
        check_refund_acknowledgement(acknowledgement, seller.approval_key, context)

    def verify_settlement(
        self,
        terms: EscrowTerms,
        monero_terms: MoneroTerms,
        escrow_id: EscrowId,
        proposal_id: ProposalId,
        plan: MoneroSettlementPlan,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
        verifier: MoneroCryptoVerifier | None = None,
        settlement_verifier: MoneroSettlementVerifier | None = None,
    ) -> VerifiedSettlement:
        if not isinstance(terms, EscrowTerms):
            raise ValidationError("settlement terms")
        if not isinstance(monero_terms, MoneroTerms):
            raise ValidationError("monero terms")
        if not isinstance(escrow_id, EscrowId) or not isinstance(proposal_id, ProposalId):
            raise ValidationError("settlement identity")
        if terms.metadata_hash != monero_terms.terms_hash:
            raise SettlementError("settlement terms binding")
        if settlement_verifier is None or not callable(
            getattr(settlement_verifier, "verify", None)
        ):
            raise VerificationError("monero settlement verifier")
        self.verify_signed_tx_set_crypto(
            monero_terms,
            plan,
            signed,
            ring,
            verifier,
        )
        settlement_verifier.verify(monero_terms, plan, signed, ring)
        return _issue_settlement(
            escrow_id=escrow_id,
            terms_hash=terms.terms_hash,
            proposal_id=proposal_id,
            payload_hash=plan.unsigned_tx_set_hash,
            txid=signed.txid,
            fee=signed.fee,
            terms=terms,
            evidence_hash=hashlib.sha256(signed.raw).digest(),
        )

    def validate_settlement_plan(
        self,
        terms: MoneroTerms,
        plan: MoneroSettlementPlan,
        action: SettlementAction,
        escrow_id: EscrowId,
        acknowledgement: MoneroRefundAcknowledgement | None = None,
        approvals: tuple[MoneroApproval, ...] = (),
    ) -> MoneroSettlementPlan:
        if not isinstance(terms, MoneroTerms):
            raise ValidationError("monero terms")
        if not isinstance(plan, MoneroSettlementPlan):
            raise ValidationError("monero plan")
        if not isinstance(action, SettlementAction):
            raise ValidationError("monero action")
        for approval in approvals:
            if not isinstance(approval, MoneroApproval):
                raise ValidationError("monero approval")
            if approval.key_image not in {item.key_image for item in plan.key_images}:
                raise SignatureError("approval key image")
        if action is SettlementAction.RELEASE:
            payout = terms.seller_payout
            if plan.unlock_time != 0:
                raise SettlementError("release unlock")
            if acknowledgement is not None:
                raise SettlementError("release acknowledgement")
        else:
            payout = terms.buyer_payout
            if terms.refund_mode is MoneroRefundMode.PRE_SIGNED_UNLOCK:
                if acknowledgement is None:
                    raise SettlementError("refund acknowledgement")
                if plan.unlock_time != terms.unlock_time:
                    raise SettlementError("refund unlock")
                self.verify_refund_acknowledgement(
                    terms,
                    plan,
                    acknowledgement,
                    escrow_id,
                )
            else:
                if plan.unlock_time != 0:
                    raise SettlementError("refund unlock")
                if acknowledgement is not None:
                    raise SettlementError("refund acknowledgement")
        if len(plan.outputs) not in (1, 2):
            raise SettlementError("plan output count")
        primary = plan.outputs[0]
        if primary.payout != payout or primary.amount < 1:
            raise SettlementError("plan payout")
        if len(plan.outputs) == 2:
            change = plan.outputs[1]
            expected_change = MoneroPayout(terms.multisig.address, 0, 0)
            if change.payout != expected_change or change.amount <= 0:
                raise SettlementError("plan change")
        if not terms.fee_policy.min_fee <= plan.fee <= terms.fee_policy.max_fee:
            raise SettlementError("plan fee")
        total = sum(item.amount for item in plan.outputs) + plan.fee
        if total != terms.amount:
            raise SettlementError("plan value")
        return plan

    def validate_plan(
        self,
        terms: MoneroTerms,
        plan: MoneroSettlementPlan,
        action: SettlementAction,
        escrow_id: EscrowId,
        acknowledgement: MoneroRefundAcknowledgement | None = None,
        approvals: tuple[MoneroApproval, ...] = (),
    ) -> MoneroSettlementPlan:
        return self.validate_settlement_plan(
            terms,
            plan,
            action,
            escrow_id,
            acknowledgement,
            approvals,
        )

    def terms_to_canonical(self, terms: MoneroTerms) -> dict[str, object]:
        if not isinstance(terms, MoneroTerms):
            raise TermsError("monero terms")
        return terms.to_canonical()

    def signed_tx_set_from_canonical(self, value: object) -> MoneroSignedTxSet:
        data = _map(
            value,
            {"raw", "txid", "key_images", "unlock_time", "fee", "outputs"},
            "signed tx set",
        )
        images = data["key_images"]
        outputs = data["outputs"]
        if type(images) is not list or type(outputs) is not list:
            raise ValidationError("signed tx list")
        return MoneroSignedTxSet(
            _raw_hex(data["raw"], "signed tx"),
            _hex(data["txid"], "txid"),
            tuple(_key_image(item) for item in images),
            _int(data["unlock_time"], "unlock time"),
            _int(data["fee"], "fee"),
            tuple(_signed_output(item) for item in outputs),
        )

    def terms_from_canonical(self, value: object) -> MoneroTerms:
        data = _map(
            value,
            {
                "chain",
                "multisig",
                "buyer_payout",
                "seller_payout",
                "amount",
                "fee_policy",
                "view_key_policy",
                "refund_mode",
                "unlock_time",
                "unlock_unit",
            },
            "monero terms",
        )
        chain_data = _map(data["chain"], {"kind", "network", "genesis_hash"}, "monero chain")
        if chain_data["kind"] != "monero":
            raise ValidationError("monero kind")
        chain = MoneroChain(
            _enum(chain_data["network"], MoneroNetwork, "network"),
            _hex(chain_data["genesis_hash"], "genesis"),
        )
        unlock = data["unlock_time"]
        if unlock is not None and type(unlock) is not int:
            raise ValidationError("unlock time")
        unit = data["unlock_unit"]
        unlock_unit = None if unit is None else _enum(unit, MoneroUnlockUnit, "unlock unit")
        return MoneroTerms(
            chain,
            _multisig(data["multisig"]),
            _payout(data["buyer_payout"]),
            _payout(data["seller_payout"]),
            _int(data["amount"], "amount", 1),
            _fee(data["fee_policy"]),
            _view(data["view_key_policy"]),
            _enum(data["refund_mode"], MoneroRefundMode, "refund mode"),
            unlock,
            unlock_unit,
        )


__all__ = ["MoneroAdapter", "MoneroSettlementVerifier"]
