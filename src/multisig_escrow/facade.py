from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any, Protocol, cast

from .authenticity import require_trusted_terms
from .core.capabilities import (
    AdapterCapabilities,
    AdapterManifest,
    ChainFamily,
    EvidenceContext,
    FinalityModel,
    OfflineSigningCapability,
    ResidualRiskDeclaration,
    Severity,
    TimelockModel,
    VerificationCapability,
)
from .core.errors import (
    FreshnessError,
    FundingError,
    SettlementError,
    SignatureError,
    StateError,
    TermsError,
    ValidationError,
    VerificationError,
)
from .core.ids import EscrowId, ProposalId, SignerId
from .core.protocol import Payout
from .core.roles import DisputePolicy, QuorumPolicy, RecoveryPolicy, Role
from .core.terms import ConfirmationPolicy, EscrowTerms, FeePolicy, TermsVersion
from .core.time import from_iso, require_seconds, utc_now
from .core.validation import require_bytes, require_hash, require_int, require_str
from .fsm import (
    READY,
    Abandon,
    Approve,
    Broadcast,
    Cancel,
    Confirm,
    EscrowRecord,
    Expire,
    Fund,
    OpenDispute,
    Proposal,
    ProposeRefund,
    ProposeRelease,
    ResetProposal,
    SettlementAction,
    SettlementPath,
    Status,
    VerifiedApproval,
    VerifiedSettlement,
    apply,
    check,
)
from .fsm.plan import SettlementPlan
from .fsm.record import FundingRecord
from .fsm.tokens import (
    _issue_approval,
    _issue_broadcast,
    _issue_funding,
    _issue_settlement,
)
from .store import Store


def _risk(
    risk_id: str,
    severity: Severity,
    summary: str,
    why: str,
    control: str,
    owner: str,
    scope: str,
) -> ResidualRiskDeclaration:
    return ResidualRiskDeclaration(risk_id, severity, summary, why, control, owner, (scope,))


_BITCOIN_CAPABILITIES = AdapterCapabilities(
    VerificationCapability.PARTIAL_OFFLINE,
    VerificationCapability.FULL_OFFLINE,
    VerificationCapability.FULL_OFFLINE,
    VerificationCapability.FULL_OFFLINE,
    OfflineSigningCapability.FULL,
    True,
    False,
    False,
    False,
    TimelockModel.SCRIPT,
    FinalityModel.PROBABILISTIC,
)

_BITCOIN_MANIFEST = AdapterManifest(
    adapter_id="bitcoin",
    adapter_version="3.0",
    family=ChainFamily.BITCOIN,
    support_tier=1,
    audit_status="reviewed",
    terms_schema="escrow.terms.bitcoin.v3",
    payload_schema="escrow.payload.bitcoin.psbt.v3",
    approval_schema="escrow.approval.bitcoin.psbt.v3",
    capabilities=_BITCOIN_CAPABILITIES,
    residual_risks=(
        _risk(
            "R8",
            Severity.HIGH,
            "False funding evidence",
            "Offline funding evidence is caller supplied",
            "Trusted node and raw transaction",
            "Operator",
            "bitcoin",
        ),
        _risk(
            "R9",
            Severity.HIGH,
            "Deep reorg",
            "Consensus is external",
            "Confirmation policy",
            "Operator",
            "bitcoin",
        ),
        _risk(
            "R10",
            Severity.HIGH,
            "Lost quorum",
            "No key recovery",
            "Backups and optional CSV",
            "Operator",
            "bitcoin",
        ),
        _risk(
            "R16",
            Severity.MEDIUM,
            "CSV refund tradeoff",
            "Unilateral refund after delay",
            "Disclose and choose signer",
            "Operator",
            "bitcoin",
        ),
    ),
)

_EVM_CAPABILITIES = AdapterCapabilities(
    VerificationCapability.PARTIAL_OFFLINE,
    VerificationCapability.PARTIAL_OFFLINE,
    VerificationCapability.PARTIAL_OFFLINE,
    VerificationCapability.PARTIAL_OFFLINE,
    OfflineSigningCapability.PARTIAL,
    True,
    True,
    False,
    True,
    TimelockModel.NONE,
    FinalityModel.DETERMINISTIC,
)

_EVM_MANIFEST = AdapterManifest(
    adapter_id="evm",
    adapter_version="3.0",
    family=ChainFamily.EVM,
    support_tier=1,
    audit_status="reviewed",
    terms_schema="escrow.terms.evm.v3",
    payload_schema="escrow.payload.evm.safe.v3",
    approval_schema="escrow.approval.evm.safe.v3",
    capabilities=_EVM_CAPABILITIES,
    residual_risks=(
        _risk(
            "R4",
            Severity.CRITICAL,
            "Safe configuration",
            "Offline library trusts supplied Safe state",
            "Code hash and owner check",
            "Operator",
            "evm",
        ),
        _risk(
            "R8",
            Severity.HIGH,
            "False funding evidence",
            "Offline funding evidence is caller supplied",
            "Trusted node and raw evidence",
            "Operator",
            "evm",
        ),
        _risk(
            "R11",
            Severity.HIGH,
            "No native timelock",
            "Safe has no relative timelock",
            "FSM deadlines",
            "Operator",
            "evm",
        ),
        _risk(
            "R12",
            Severity.HIGH,
            "Token behavior",
            "Token code is external",
            "Allowlist and balance delta",
            "Operator",
            "evm",
        ),
    ),
)


class Clock(Protocol):
    def now(self) -> datetime: ...


class SystemClock:
    def now(self) -> datetime:
        return utc_now()


_SYSTEM_CLOCK = SystemClock()


class ReleaseParams(Protocol):
    pass


class RefundParams(Protocol):
    pass


class FundingTarget(Protocol):
    pass


class FundingEvidence(Protocol):
    pass


@dataclass(frozen=True, slots=True)
class SettlementProposal:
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
    plan: SettlementPlan

    def summary(self) -> ProposalSummary:
        payload = self.plan.chain_payload
        unsigned = getattr(payload, "unsigned_txid", None)
        safe_hash = getattr(payload, "signing_hash", None)
        warnings: list[str] = []
        if self.path is SettlementPath.TIMELOCK:
            warnings.append("timelock")
        if getattr(payload, "change", 0):
            warnings.append("change")
        if getattr(getattr(payload, "asset", None), "address", None) is not None:
            warnings.append("token")
        return ProposalSummary(
            action=self.action,
            path=self.path,
            recipient_display=self.recipient.display(),
            amount=self.amount,
            fee=self.fee,
            payload_hash_hex=self.payload_hash.hex(),
            unsigned_txid=None if unsigned is None else unsigned.hex(),
            safe_tx_hash=None if safe_hash is None else safe_hash.hex(),
            warnings=tuple(warnings),
        )


@dataclass(frozen=True, slots=True)
class FinalizedSettlement:
    action: SettlementAction
    payload_hash: bytes
    expected_txid: bytes | None
    raw_tx: bytes | None
    calldata: bytes | None
    outer_to: str | None
    outer_value: int
    fee: int
    txid: bytes | None

    def __post_init__(self) -> None:
        if not isinstance(self.action, SettlementAction):
            raise ValidationError("action")
        require_hash(self.payload_hash, "payload hash")
        if self.expected_txid is not None:
            require_hash(self.expected_txid, "expected txid")
        if self.raw_tx is not None:
            require_bytes(self.raw_tx, "raw tx", minimum=1)
        if self.calldata is not None:
            require_bytes(self.calldata, "calldata", minimum=1)
        if self.outer_to is not None:
            require_str(self.outer_to, "outer to", 1, 128, True)
        require_int(self.outer_value, "outer value", 0, (1 << 256) - 1)
        require_int(self.fee, "fee", 0, (1 << 256) - 1)
        if self.txid is not None:
            require_hash(self.txid, "txid")

    @property
    def raw_tx_hex(self) -> str | None:
        return None if self.raw_tx is None else self.raw_tx.hex()

    @property
    def calldata_hex(self) -> str | None:
        return None if self.calldata is None else self.calldata.hex()

    @property
    def txid_hex(self) -> str | None:
        return None if self.txid is None else self.txid.hex()


@dataclass(frozen=True, slots=True)
class BroadcastEvidence:
    txid: bytes
    payload_hash: bytes
    raw_tx: bytes | None = None
    safe_execution_log: bytes | None = None

    def __post_init__(self) -> None:
        require_hash(self.txid, "txid")
        require_hash(self.payload_hash, "payload hash")
        if self.raw_tx is not None:
            require_bytes(self.raw_tx, "raw tx", minimum=1, maximum=4 * 1024 * 1024)
        if self.safe_execution_log is not None:
            require_bytes(
                self.safe_execution_log,
                "execution log",
                minimum=1,
                maximum=1024 * 1024,
            )


@dataclass(frozen=True, slots=True)
class ProposalSummary:
    action: SettlementAction
    path: SettlementPath
    recipient_display: str
    amount: int
    fee: int
    payload_hash_hex: str
    unsigned_txid: str | None
    safe_tx_hash: str | None
    warnings: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class EscrowSummary:
    escrow_id: EscrowId
    status: Status
    terms_hash_hex: str
    funding_txid: bytes | None
    proposal_id: ProposalId | None
    approval_count: int
    revision: int
    adapter_id: str = ""
    adapter_version: str = ""
    capabilities: AdapterCapabilities | None = None
    residual_risk_ids: tuple[str, ...] = ()


@dataclass(slots=True)
class _SettlementPlan:
    action: SettlementAction
    path: SettlementPath
    recipient: Payout
    amount: int
    fee: int
    payload_hash: bytes
    expected_txid: bytes | None
    required_approvers: frozenset[SignerId]
    maturity_verified: bool
    chain_payload: Any
    proposal_id: ProposalId | None = None
    approver_threshold: int = 0
    origin_status: Status | None = None

    def __getattr__(self, name: str) -> object:
        return getattr(self.chain_payload, name)


@dataclass(frozen=True, slots=True)
class _FundingProof:
    target_hash: bytes
    txid: bytes
    output_index: int
    amount: int
    confirmations: int
    block_height: int | None
    evidence_hash: bytes


@dataclass(frozen=True, slots=True)
class _ApprovalProof:
    signer_id: SignerId
    signature_hash: bytes


@dataclass(frozen=True, slots=True)
class _BroadcastProof:
    txid: bytes
    payload_hash: bytes
    raw_tx_hash: bytes | None
    raw_tx: bytes | None = None
    safe_execution_log: bytes | None = None


class ChainAdapter(Protocol):
    manifest: AdapterManifest
    capabilities: AdapterCapabilities

    def validate_terms(self, terms: EscrowTerms) -> None: ...

    def terms_to_canonical(self, terms: EscrowTerms) -> dict[str, object]: ...

    def terms_from_canonical(self, value: object) -> EscrowTerms: ...

    def funding_target(self, terms: EscrowTerms) -> object: ...

    def verify_funding(
        self,
        terms: EscrowTerms,
        evidence: object,
        context: EvidenceContext | None = None,
    ) -> _FundingProof: ...

    def build_release(
        self,
        terms: EscrowTerms,
        funding: object,
        params: object,
    ) -> SettlementPlan: ...

    def build_refund(
        self,
        terms: EscrowTerms,
        funding: object,
        params: object,
    ) -> SettlementPlan: ...

    def verify_approval(
        self,
        plan: SettlementPlan,
        approval: object,
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> tuple[_ApprovalProof, ...]: ...

    def finalize(
        self,
        plan: SettlementPlan,
        approvals: tuple[VerifiedApproval, ...],
        payloads: tuple[object, ...],
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> FinalizedSettlement: ...

    def verify_broadcast(
        self,
        plan: SettlementPlan,
        evidence: BroadcastEvidence,
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> _BroadcastProof: ...

    def verify_settlement(
        self,
        plan: SettlementPlan,
        final: FinalizedSettlement,
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> VerifiedSettlement: ...


def _wrapper(proposal: Proposal) -> _SettlementPlan:
    return _SettlementPlan(
        action=proposal.action,
        path=proposal.path,
        recipient=proposal.recipient,
        amount=proposal.amount,
        fee=proposal.fee,
        payload_hash=proposal.payload_hash,
        expected_txid=proposal.expected_txid,
        required_approvers=frozenset(proposal.policy.allowed),
        maturity_verified=proposal.maturity_verified,
        chain_payload=proposal.chain_payload,
        proposal_id=proposal.proposal_id,
        approver_threshold=proposal.policy.threshold,
        origin_status=proposal.origin_status,
    )


def _approval_policy(
    plan: SettlementPlan,
    terms: EscrowTerms,
) -> tuple[frozenset[SignerId], int, bool, frozenset[SignerId]]:
    required = frozenset(getattr(plan, "required_approvers", frozenset()))
    threshold = getattr(plan, "approver_threshold", 0) or len(required)
    origin = getattr(plan, "origin_status", None)
    required_arbiter = origin is Status.DISPUTED and terms.dispute_policy.arbiter_required
    arbiters = frozenset(terms.dispute_policy.arbiter_ids) if required_arbiter else frozenset()
    return required, threshold, required_arbiter, arbiters


def _state_map(value: object, keys: set[str], field: str) -> dict[str, object]:
    if type(value) is not dict or set(value) != keys:
        raise ValidationError(f"{field} fields")
    return cast(dict[str, object], value)


def _state_str(value: object, field: str) -> str:
    if type(value) is not str:
        raise ValidationError(f"{field} str")
    return value


def _state_enum(value: object, enum: Any, field: str) -> Any:
    try:
        return enum(_state_str(value, field))
    except Exception as exc:
        raise ValidationError(field) from exc


def _state_bool(value: object, field: str) -> bool:
    if type(value) is not bool:
        raise ValidationError(f"{field} bool")
    return value


def _state_int(value: object, field: str, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ValidationError(f"{field} int")
    return value


def _state_bytes(value: object, field: str) -> bytes:
    if type(value) is not dict or set(value) != {"$bytes"}:
        raise ValidationError(f"{field} bytes")
    text = _state_str(value["$bytes"], field)
    if len(text) % 2 or text.lower() != text:
        raise ValidationError(f"{field} bytes")
    try:
        return bytes.fromhex(text)
    except ValueError as exc:
        raise ValidationError(f"{field} bytes") from exc


def _state_hex(value: object, field: str) -> bytes:
    text = _state_str(value, field)
    if len(text) % 2 or text.lower() != text:
        raise ValidationError(f"{field} hex")
    try:
        return bytes.fromhex(text)
    except ValueError as exc:
        raise ValidationError(f"{field} hex") from exc


def _state_time(value: object, field: str) -> datetime:
    if type(value) is not dict or set(value) != {"$time"}:
        raise ValidationError(f"{field} time")
    return from_iso(_state_str(value["$time"], field))


def _state_policy(
    value: object,
    field: str,
    recovery: bool = False,
) -> QuorumPolicy | RecoveryPolicy:
    data = _state_map(value, {"threshold", "allowed"}, field)
    allowed = data["allowed"]
    if type(allowed) is not list:
        raise ValidationError(f"{field} allowed")
    items = tuple(SignerId(_state_str(item, field)) for item in allowed)
    threshold = _state_int(data["threshold"], field, 1)
    return RecoveryPolicy(threshold, items) if recovery else QuorumPolicy(threshold, items)


def _state_dispute(value: object) -> DisputePolicy:
    data = _state_map(
        value,
        {"enabled", "arbiter_required", "arbiter_ids", "allowed_openers"},
        "dispute",
    )
    arbiter_ids = data["arbiter_ids"]
    openers = data["allowed_openers"]
    if type(arbiter_ids) is not list or type(openers) is not list:
        raise ValidationError("dispute lists")
    return DisputePolicy(
        _state_bool(data["enabled"], "enabled"),
        _state_bool(data["arbiter_required"], "arbiter_required"),
        tuple(SignerId(_state_str(item, "arbiter")) for item in arbiter_ids),
        tuple(_state_enum(item, Role, "opener") for item in openers),
    )


def _state_confirmation(value: object) -> ConfirmationPolicy:
    data = _state_map(
        value,
        {"funding_confirmations", "settlement_confirmations"},
        "confirmation",
    )
    return ConfirmationPolicy(
        _state_int(data["funding_confirmations"], "funding confirmations", 1),
        _state_int(data["settlement_confirmations"], "settlement confirmations", 1),
    )


def _state_fee(value: object) -> FeePolicy:
    data = _state_map(
        value,
        {"min_fee", "max_fee", "max_fee_rate_sat_vb", "min_fee_rate_sat_vb"},
        "fee",
    )
    rate = data["max_fee_rate_sat_vb"]
    return FeePolicy(
        _state_int(data["min_fee"], "min fee"),
        _state_int(data["max_fee"], "max fee"),
        None if rate is None else _state_int(rate, "max rate"),
        _state_int(data["min_fee_rate_sat_vb"], "min rate"),
    )


def _bitcoin_signers(value: object, network: object) -> tuple[Any, ...]:
    from .bitcoin import BitcoinNetwork, BtcSigner
    from .core.roles import Signer

    if not isinstance(network, BitcoinNetwork):
        raise ValidationError("network")
    if type(value) is not list:
        raise ValidationError("signers")
    out = []
    for item in value:
        data = _state_map(item, {"signer_id", "role", "key"}, "signer")
        key_data = data["key"]
        if type(key_data) is not dict:
            raise ValidationError("signer key")
        xpub = _state_str(key_data.get("xpub"), "xpub")
        fingerprint = _state_hex(key_data.get("fingerprint"), "fingerprint")
        origin = _state_str(key_data.get("origin_path"), "origin")
        derive = _state_str(key_data.get("derive_path"), "derive")
        key_network = key_data.get("network")
        if not isinstance(key_network, str):
            raise ValidationError("signer network")
        signer_id = SignerId(_state_str(data["signer_id"], "signer id"))
        signer_network = _state_enum(key_network, BitcoinNetwork, "network")
        if signer_network is not network:
            raise ValidationError("signer network")
        key = BtcSigner(
            xpub,
            fingerprint,
            origin,
            derive,
            signer_network,
            signer_id,
        )
        out.append(Signer(signer_id, _state_enum(data["role"], Role, "role"), key))
    return tuple(out)


def _bitcoin_policy_signers(value: object) -> tuple[Any, ...]:
    from .bitcoin import BitcoinNetwork, BtcSigner

    if type(value) is not list:
        raise ValidationError("policy signers")
    out = []
    for item in value:
        data = _state_map(
            item,
            {
                "xpub",
                "fingerprint",
                "origin_path",
                "derive_path",
                "network",
                "signer_id",
            },
            "policy signer",
        )
        signer_id = data.get("signer_id")
        out.append(
            BtcSigner(
                _state_str(data["xpub"], "xpub"),
                _state_hex(data["fingerprint"], "fingerprint"),
                _state_str(data["origin_path"], "origin"),
                _state_str(data["derive_path"], "derive"),
                BitcoinNetwork(_state_str(data["network"], "network")),
                None if signer_id is None else SignerId(_state_str(signer_id, "signer id")),
            )
        )
    return tuple(out)


def _bitcoin_fee(value: object) -> Any:
    from .bitcoin import BitcoinFeePolicy

    fee = _state_fee(value)
    return BitcoinFeePolicy(
        fee.min_fee,
        fee.max_fee,
        fee.max_fee_rate_sat_vb,
        fee.min_fee_rate_sat_vb,
    )


def _bitcoin_policy_from_canonical(value: object) -> Any:
    from .bitcoin import BitcoinNetwork, BitcoinPolicy, CsvDelay, CsvUnit, TimelockRefund

    data = _state_map(
        value,
        {"threshold", "signers", "network", "wrapped", "timelock", "fee_policy"},
        "policy",
    )
    network = _state_enum(data["network"], BitcoinNetwork, "network")
    signers = _bitcoin_policy_signers(data["signers"])
    timelock = None
    raw_timelock = data["timelock"]
    if raw_timelock is not None:
        lock = _state_map(
            raw_timelock,
            {"delay", "refund_signer_id", "refund_policy"},
            "timelock",
        )
        delay = _state_map(lock["delay"], {"value", "unit"}, "delay")
        timelock = TimelockRefund(
            CsvDelay(
                _state_int(delay["value"], "delay", 1),
                _state_enum(delay["unit"], CsvUnit, "unit"),
            ),
            SignerId(_state_str(lock["refund_signer_id"], "refund signer")),
            cast(RecoveryPolicy, _state_policy(lock["refund_policy"], "recovery", True)),
        )
    fee = None if data["fee_policy"] is None else _bitcoin_fee(data["fee_policy"])
    return BitcoinPolicy(
        _state_int(data["threshold"], "threshold", 2),
        signers,
        network,
        cast(bool, data["wrapped"]),
        timelock,
        fee,
    )


def _bitcoin_terms_from_canonical(value: object) -> EscrowTerms:
    from .bitcoin import BitcoinChain, BitcoinNetwork, BtcAsset, BtcPayout

    data = _state_map(
        value,
        {
            "terms_version",
            "escrow_id",
            "chain",
            "asset",
            "amount",
            "signers",
            "threshold",
            "release_policy",
            "refund_policy",
            "dispute_policy",
            "buyer_payout",
            "seller_payout",
            "funding_deadline",
            "settlement_deadline",
            "confirmation_policy",
            "fee_policy",
            "overfunding_tolerance",
            "timelock",
            "metadata_hash",
            "deployment_salt",
            "adapter_id",
            "adapter_version",
        },
        "terms",
    )
    chain_data = _state_map(data["chain"], {"kind", "network"}, "chain")
    if chain_data["kind"] != "bitcoin":
        raise ValidationError("chain kind")
    network = _state_enum(chain_data["network"], BitcoinNetwork, "network")
    asset_data = _state_map(data["asset"], {"symbol", "decimals"}, "asset")
    buyer_data = _state_map(data["buyer_payout"], {"address", "network", "script_pubkey"}, "payout")
    seller_data = _state_map(
        data["seller_payout"], {"address", "network", "script_pubkey"}, "payout"
    )
    signers = _bitcoin_signers(data["signers"], network)
    timelock = None
    raw = data["timelock"]
    if raw is not None:
        from .bitcoin import CsvDelay, CsvUnit, TimelockRefund

        lock = _state_map(raw, {"delay", "refund_signer_id", "refund_policy"}, "timelock")
        delay = _state_map(lock["delay"], {"value", "unit"}, "delay")
        timelock = TimelockRefund(
            CsvDelay(
                _state_int(delay["value"], "delay", 1),
                _state_enum(delay["unit"], CsvUnit, "unit"),
            ),
            SignerId(_state_str(lock["refund_signer_id"], "refund signer")),
            cast(RecoveryPolicy, _state_policy(lock["refund_policy"], "recovery", True)),
        )
    metadata = data["metadata_hash"]
    return EscrowTerms(
        terms_version=TermsVersion(_state_str(data["terms_version"], "version")),
        escrow_id=EscrowId(_state_hex(data["escrow_id"], "escrow id")),
        chain=cast(Any, BitcoinChain(network)),
        asset=cast(
            Any,
            BtcAsset(
                _state_str(asset_data["symbol"], "symbol"),
                _state_int(asset_data["decimals"], "decimals"),
            ),
        ),
        amount=_state_int(data["amount"], "amount", 1),
        signers=signers,
        threshold=_state_int(data["threshold"], "threshold", 2),
        release_policy=cast(QuorumPolicy, _state_policy(data["release_policy"], "release")),
        refund_policy=cast(QuorumPolicy, _state_policy(data["refund_policy"], "refund")),
        dispute_policy=_state_dispute(data["dispute_policy"]),
        buyer_payout=cast(
            Any,
            BtcPayout(
                _state_str(buyer_data["address"], "buyer address"),
                BitcoinNetwork(_state_str(buyer_data["network"], "buyer network")),
                _state_bytes(buyer_data["script_pubkey"], "buyer script"),
            ),
        ),
        seller_payout=cast(
            Any,
            BtcPayout(
                _state_str(seller_data["address"], "seller address"),
                BitcoinNetwork(_state_str(seller_data["network"], "seller network")),
                _state_bytes(seller_data["script_pubkey"], "seller script"),
            ),
        ),
        funding_deadline=_state_time(data["funding_deadline"], "funding deadline"),
        settlement_deadline=_state_time(data["settlement_deadline"], "settlement deadline"),
        confirmation_policy=_state_confirmation(data["confirmation_policy"]),
        fee_policy=_bitcoin_fee(data["fee_policy"]),
        overfunding_tolerance=_state_int(data["overfunding_tolerance"], "tolerance"),
        timelock=cast(Any, timelock),
        metadata_hash=None if metadata is None else _state_bytes(metadata, "metadata"),
        deployment_salt=None,
        adapter_id=_state_str(data["adapter_id"], "adapter id"),
        adapter_version=_state_str(data["adapter_version"], "adapter version"),
    )


def _bitcoin_payload_from_canonical(value: object) -> Any:
    from embit.psbt import PSBT
    from embit.transaction import Transaction

    from .bitcoin import (
        BitcoinSettlementPlan,
        BtcPayout,
        BtcUtxo,
        TimelockMaturity,
    )

    data = _state_map(
        value,
        {
            "kind",
            "action",
            "policy",
            "payout",
            "amount",
            "fee",
            "change",
            "change_payout",
            "utxos",
            "tx",
            "psbt",
            "path",
            "maturity",
            "fee_policy",
            "required_approvers",
            "approver_threshold",
        },
        "payload",
    )
    payout_data = _state_map(data["payout"], {"address", "network", "script_pubkey"}, "payout")
    payout = BtcPayout(
        _state_str(payout_data["address"], "payout address"),
        __import__("multisig_escrow.bitcoin", fromlist=["BitcoinNetwork"]).BitcoinNetwork(
            _state_str(payout_data["network"], "payout network")
        ),
        _state_bytes(payout_data["script_pubkey"], "payout script"),
    )
    raw_utxos = data["utxos"]
    if type(raw_utxos) is not list:
        raise ValidationError("utxos")
    utxos = []
    for item in raw_utxos:
        utxo = _state_map(
            item,
            {"txid", "output_index", "amount", "script_pubkey", "confirmations", "block_height"},
            "utxo",
        )
        utxos.append(
            BtcUtxo(
                _state_hex(utxo["txid"], "utxo txid"),
                _state_int(utxo["output_index"], "utxo index"),
                _state_int(utxo["amount"], "utxo amount", 1),
                _state_bytes(utxo["script_pubkey"], "utxo script"),
                _state_int(utxo["confirmations"], "utxo confirmations"),
                None
                if utxo["block_height"] is None
                else _state_int(utxo["block_height"], "block height"),
            )
        )
    try:
        tx = Transaction.parse(_state_hex(data["tx"], "tx"))
        psbt = PSBT.from_base64(_state_str(data["psbt"], "psbt"))
    except Exception as exc:
        raise ValidationError("payload parse") from exc
    if tx.serialize() != psbt.tx.serialize():
        raise ValidationError("psbt tx")
    maturity = None
    if data["maturity"] is not None:
        raw = _state_map(data["maturity"], {"confirmations"}, "maturity")
        maturity = TimelockMaturity(_state_int(raw["confirmations"], "maturity"))
    fee_policy = None if data["fee_policy"] is None else _bitcoin_fee(data["fee_policy"])
    change_payout = None
    if data["change_payout"] is not None:
        raw_change = _state_map(
            data["change_payout"],
            {"address", "network", "script_pubkey"},
            "change payout",
        )
        change_payout = BtcPayout(
            _state_str(raw_change["address"], "change address"),
            __import__("multisig_escrow.bitcoin", fromlist=["BitcoinNetwork"]).BitcoinNetwork(
                _state_str(raw_change["network"], "change network")
            ),
            _state_bytes(raw_change["script_pubkey"], "change script"),
        )
    raw_required = data["required_approvers"]
    if raw_required is None:
        required_approvers = None
    elif type(raw_required) is list:
        required_approvers = frozenset(
            SignerId(_state_str(item, "approver")) for item in raw_required
        )
    else:
        raise ValidationError("approvers")
    return BitcoinSettlementPlan(
        action=SettlementAction(_state_str(data["action"], "action")),
        policy=_bitcoin_policy_from_canonical(data["policy"]),
        payout=payout,
        amount=_state_int(data["amount"], "amount", 1),
        fee=_state_int(data["fee"], "fee"),
        change=_state_int(data["change"], "change"),
        utxos=tuple(utxos),
        tx=tx,
        psbt=psbt,
        path=SettlementPath(_state_str(data["path"], "path")),
        maturity=maturity,
        fee_policy=fee_policy,
        required_approvers=required_approvers,
        approver_threshold=None
        if data["approver_threshold"] is None
        else _state_int(data["approver_threshold"], "approver threshold", 1),
        change_payout=change_payout,
    )


def _evm_safe_from_canonical(value: object) -> Any:
    from .evm import EvmAddress, SafeAccount, SafeDeployment, SafeVersion

    data = _state_map(
        value,
        {"address", "chain_id", "owners", "threshold", "version", "deployment"},
        "safe",
    )
    owners = data["owners"]
    if type(owners) is not list:
        raise ValidationError("owners")
    deployment = None
    raw = data["deployment"]
    if raw is not None:
        dep = _state_map(
            raw,
            {
                "chain_id",
                "factory",
                "singleton",
                "proxy_creation_code",
                "fallback_handler",
                "version",
            },
            "deployment",
        )
        deployment = SafeDeployment(
            _state_int(dep["chain_id"], "deployment chain", 1),
            EvmAddress(_state_str(dep["factory"], "factory")),
            EvmAddress(_state_str(dep["singleton"], "singleton")),
            _state_hex(dep["proxy_creation_code"], "proxy code"),
            EvmAddress(_state_str(dep["fallback_handler"], "fallback")),
            _state_enum(dep["version"], SafeVersion, "version"),
        )
    return SafeAccount(
        EvmAddress(_state_str(data["address"], "safe address")),
        _state_int(data["chain_id"], "chain id", 1),
        tuple(EvmAddress(_state_str(item, "owner")) for item in owners),
        _state_int(data["threshold"], "threshold", 2),
        _state_enum(data["version"], SafeVersion, "version"),
        deployment,
    )


def _evm_asset_from_canonical(value: object) -> Any:
    from .evm import Erc20Asset, EvmAddress, NativeAsset

    if type(value) is not dict:
        raise ValidationError("asset")
    if "address" in value:
        data = _state_map(value, {"chain_id", "address", "symbol", "decimals"}, "asset")
        return Erc20Asset(
            _state_int(data["chain_id"], "chain", 1),
            EvmAddress(_state_str(data["address"], "token")),
            _state_str(data["symbol"], "symbol"),
            _state_int(data["decimals"], "decimals"),
        )
    data = _state_map(value, {"chain_id", "symbol", "decimals"}, "asset")
    return NativeAsset(
        _state_int(data["chain_id"], "chain", 1),
        _state_str(data["symbol"], "symbol"),
        _state_int(data["decimals"], "decimals"),
    )


def _evm_terms_from_canonical(value: object) -> EscrowTerms:
    from .evm import EvmAddress, EvmChain, EvmPayout

    data = _state_map(
        value,
        {
            "terms_version",
            "escrow_id",
            "chain",
            "asset",
            "amount",
            "signers",
            "threshold",
            "release_policy",
            "refund_policy",
            "dispute_policy",
            "buyer_payout",
            "seller_payout",
            "funding_deadline",
            "settlement_deadline",
            "confirmation_policy",
            "fee_policy",
            "overfunding_tolerance",
            "timelock",
            "metadata_hash",
            "deployment_salt",
            "adapter_id",
            "adapter_version",
        },
        "terms",
    )
    chain_data = _state_map(
        data["chain"],
        {"kind", "chain_id", "name", "safe", "token_allowlist"},
        "chain",
    )
    if chain_data["kind"] != "evm":
        raise ValidationError("chain kind")
    safe = _evm_safe_from_canonical(chain_data["safe"])
    raw_allowlist = chain_data["token_allowlist"]
    if raw_allowlist is None:
        token_allowlist = None
    elif type(raw_allowlist) is list:
        token_allowlist = frozenset(
            EvmAddress(_state_str(item, "token")) for item in raw_allowlist
        )
    else:
        raise ValidationError("token allowlist")
    chain = EvmChain(
        _state_int(chain_data["chain_id"], "chain id", 1),
        _state_str(chain_data["name"], "chain name"),
        safe,
        token_allowlist,
    )
    signers_data = data["signers"]
    if type(signers_data) is not list:
        raise ValidationError("signers")
    from .core.roles import Signer

    signers = []
    for item in signers_data:
        signer = _state_map(item, {"signer_id", "role", "key"}, "signer")
        key = _state_str(signer["key"], "key")
        signers.append(
            Signer(
                SignerId(_state_str(signer["signer_id"], "signer")),
                _state_enum(signer["role"], Role, "role"),
                EvmAddress(key),
            )
        )
    buyer = _state_map(data["buyer_payout"], {"address", "chain_id"}, "payout")
    seller = _state_map(data["seller_payout"], {"address", "chain_id"}, "payout")
    metadata = data["metadata_hash"]
    salt = data["deployment_salt"]
    return EscrowTerms(
        terms_version=TermsVersion(_state_str(data["terms_version"], "version")),
        escrow_id=EscrowId(_state_hex(data["escrow_id"], "escrow id")),
        chain=cast(Any, chain),
        asset=cast(Any, _evm_asset_from_canonical(data["asset"])),
        amount=_state_int(data["amount"], "amount", 1),
        signers=tuple(signers),
        threshold=_state_int(data["threshold"], "threshold", 2),
        release_policy=cast(QuorumPolicy, _state_policy(data["release_policy"], "release")),
        refund_policy=cast(QuorumPolicy, _state_policy(data["refund_policy"], "refund")),
        dispute_policy=_state_dispute(data["dispute_policy"]),
        buyer_payout=cast(
            Any,
            EvmPayout(
                EvmAddress(_state_str(buyer["address"], "buyer")),
                _state_int(buyer["chain_id"], "buyer chain", 1),
            ),
        ),
        seller_payout=cast(
            Any,
            EvmPayout(
                EvmAddress(_state_str(seller["address"], "seller")),
                _state_int(seller["chain_id"], "seller chain", 1),
            ),
        ),
        funding_deadline=_state_time(data["funding_deadline"], "funding deadline"),
        settlement_deadline=_state_time(data["settlement_deadline"], "settlement deadline"),
        confirmation_policy=_state_confirmation(data["confirmation_policy"]),
        fee_policy=_state_fee(data["fee_policy"]),
        overfunding_tolerance=_state_int(data["overfunding_tolerance"], "tolerance"),
        timelock=None,
        metadata_hash=None if metadata is None else _state_bytes(metadata, "metadata"),
        deployment_salt=None if salt is None else _state_bytes(salt, "salt"),
        adapter_id=_state_str(data["adapter_id"], "adapter id"),
        adapter_version=_state_str(data["adapter_version"], "adapter version"),
    )


def _state_addresses(value: object, field: str) -> frozenset[Any] | None:
    from .evm import EvmAddress

    if value is None:
        return None
    if type(value) is not list:
        raise ValidationError(f"{field} owners")
    return frozenset(EvmAddress(_state_str(item, field)) for item in value)


def _evm_payload_from_canonical(value: object) -> Any:
    from .evm import EvmAddress, SafeTransferPlan, SafeTx

    data = _state_map(
        value,
        {
            "kind",
            "safe",
            "asset",
            "to",
            "amount",
            "nonce",
            "safe_tx",
            "required_owners",
            "approver_threshold",
            "arbiter_owners",
        },
        "payload",
    )
    tx_data = _state_map(
        data["safe_tx"],
        {
            "to",
            "value",
            "data",
            "operation",
            "safe_tx_gas",
            "base_gas",
            "gas_price",
            "gas_token",
            "refund_receiver",
            "nonce",
        },
        "safe tx",
    )
    safe_tx = SafeTx(
        EvmAddress(_state_str(tx_data["to"], "tx to")),
        _state_int(tx_data["value"], "tx value"),
        _state_hex(tx_data["data"], "tx data"),
        _state_int(tx_data["operation"], "operation"),
        _state_int(tx_data["safe_tx_gas"], "safe gas"),
        _state_int(tx_data["base_gas"], "base gas"),
        _state_int(tx_data["gas_price"], "gas price"),
        EvmAddress(_state_str(tx_data["gas_token"], "gas token")),
        EvmAddress(_state_str(tx_data["refund_receiver"], "refund receiver")),
        _state_int(tx_data["nonce"], "nonce"),
    )
    return SafeTransferPlan(
        _evm_safe_from_canonical(data["safe"]),
        _evm_asset_from_canonical(data["asset"]),
        EvmAddress(_state_str(data["to"], "recipient")),
        _state_int(data["amount"], "amount", 1),
        _state_int(data["nonce"], "nonce"),
        safe_tx,
        _state_addresses(data["required_owners"], "owner"),
        None
        if data["approver_threshold"] is None
        else _state_int(data["approver_threshold"], "threshold", 1),
        _state_addresses(data["arbiter_owners"], "arbiter"),
    )


def _proof_list(value: object) -> tuple[_ApprovalProof, ...]:
    if isinstance(value, _ApprovalProof):
        return (value,)
    if not isinstance(value, tuple):
        raise VerificationError("approval proofs")
    if any(not isinstance(item, _ApprovalProof) for item in value):
        raise VerificationError("approval proofs")
    return cast(tuple[_ApprovalProof, ...], value)


def _check_approval_tokens(
    plan: SettlementPlan,
    approvals: tuple[VerifiedApproval, ...],
    terms: EscrowTerms,
) -> None:
    if not approvals:
        raise SettlementError("approvals missing")
    proposal_id = getattr(plan, "proposal_id", None)
    seen: set[str] = set()
    for approval in approvals:
        approval.assert_valid()
        if approval.escrow_id != terms.escrow_id:
            raise SignatureError("approval escrow")
        if approval.terms_hash != terms.terms_hash:
            raise SignatureError("approval terms")
        if proposal_id is not None and approval.proposal_id != proposal_id:
            raise SignatureError("approval proposal")
        if approval.payload_hash != plan.payload_hash:
            raise SignatureError("approval payload")
        if approval.signer_id.value in seen:
            raise SignatureError("approval duplicate")
        seen.add(approval.signer_id.value)


class Escrow:
    def __init__(
        self,
        record: EscrowRecord,
        adapter: ChainAdapter,
        store: Store,
        clock: Clock,
    ) -> None:
        self._record = record
        self._adapter = adapter
        self._store = store
        self._clock = clock
        self._payloads: dict[bytes, object] = {}
        self._approval_tokens: dict[bytes, VerifiedApproval] = {}

    @classmethod
    def create(
        cls,
        terms: EscrowTerms,
        adapter: ChainAdapter,
        store: Store,
        clock: Clock = _SYSTEM_CLOCK,
    ) -> Escrow:
        if not isinstance(terms, EscrowTerms):
            raise ValidationError("terms")
        adapter.manifest.validate()
        if adapter.manifest.adapter_id != terms.adapter_id:
            raise TermsError("adapter id")
        if adapter.manifest.adapter_version != terms.adapter_version:
            raise TermsError("adapter version")
        now = require_seconds(clock.now(), "now")
        adapter.validate_terms(terms)
        terms.validate(now)
        record = EscrowRecord.new(terms, now)
        store.save(record, 0)
        return cls(record, adapter, store, clock)

    @classmethod
    def load(
        cls,
        escrow_id: EscrowId,
        adapter: ChainAdapter,
        store: Store,
        clock: Clock = _SYSTEM_CLOCK,
        trusted_terms_hash: bytes | None = None,
    ) -> Escrow:
        if not isinstance(escrow_id, EscrowId):
            raise ValidationError("escrow id")
        record = store.load(escrow_id)
        if not isinstance(record, EscrowRecord):
            raise StateError("record")
        if record.terms.escrow_id != escrow_id:
            raise StateError("record escrow")
        if record.terms_hash != record.terms.terms_hash:
            raise StateError("terms hash")
        adapter.manifest.validate()
        if adapter.manifest.adapter_id != record.terms.adapter_id:
            raise TermsError("adapter id")
        if adapter.manifest.adapter_version != record.terms.adapter_version:
            raise TermsError("adapter version")
        check(record)
        adapter.validate_terms(record.terms)
        if trusted_terms_hash is not None:
            require_trusted_terms(record, trusted_terms_hash)
        return cls(record, adapter, store, clock)

    @property
    def record(self) -> EscrowRecord:
        return self._record

    @property
    def status(self) -> Status:
        return self._record.status

    @property
    def terms(self) -> EscrowTerms:
        return self._record.terms

    @property
    def terms_hash(self) -> bytes:
        return self._record.terms_hash

    @property
    def manifest(self) -> AdapterManifest:
        return self._adapter.manifest

    @property
    def capabilities(self) -> AdapterCapabilities:
        return self._adapter.capabilities

    def _apply(self, event: object) -> EscrowRecord:
        new = apply(self._record, cast(Any, event), self._clock.now())
        self._store.save(new, self._record.revision)
        self._record = new
        return new

    def funding_target(self) -> object:
        return self._adapter.funding_target(self._record.terms)

    def fund(
        self,
        evidence: FundingEvidence,
        context: EvidenceContext | None = None,
    ) -> EscrowRecord:
        """Fund from caller-supplied evidence.

        The library verifies the supplied artifact structurally, but funding
        and confirmation truth remain external evidence. Use a trusted node,
        independent verifier, and explicit freshness policy.
        """

        if self._adapter.capabilities.requires_fresh_context and context is None:
            raise FreshnessError("context required")
        if context is not None:
            now = require_seconds(self._clock.now(), "now")
            if abs((context.now - now).total_seconds()) > 300:
                raise FreshnessError("context clock")
        proof = (
            self._adapter.verify_funding(self._record.terms, evidence)
            if context is None
            else self._adapter.verify_funding(self._record.terms, evidence, context)
        )
        token = _issue_funding(
            escrow_id=self._record.terms.escrow_id,
            terms_hash=self._record.terms_hash,
            target_hash=proof.target_hash,
            txid=proof.txid,
            output_index=proof.output_index,
            amount=proof.amount,
            confirmations=proof.confirmations,
            block_height=proof.block_height,
            evidence_hash=proof.evidence_hash,
            terms=self._record.terms,
        )
        return self._apply(Fund(token))

    def cancel(self, actor: SignerId) -> EscrowRecord:
        return self._apply(Cancel(actor))

    def expire(self) -> EscrowRecord:
        return self._apply(Expire())

    def open_dispute(self, actor: SignerId, reason_hash: bytes) -> EscrowRecord:
        return self._apply(OpenDispute(actor, reason_hash))

    def _proposal(self, plan: SettlementPlan) -> SettlementProposal:
        proposal = self._record.proposal
        if proposal is None:
            raise StateError("proposal missing")
        return SettlementProposal(
            proposal_id=proposal.proposal_id,
            escrow_id=proposal.escrow_id,
            terms_hash=proposal.terms_hash,
            action=proposal.action,
            path=proposal.path,
            recipient=proposal.recipient,
            amount=proposal.amount,
            fee=proposal.fee,
            payload_hash=proposal.payload_hash,
            expected_txid=proposal.expected_txid,
            plan=plan,
        )

    def propose_release(self, proposer: SignerId, params: ReleaseParams) -> SettlementProposal:
        if self._record.funding is None:
            raise StateError("funding missing")
        plan = self._adapter.build_release(
            self._record.terms,
            self._record.funding,
            params,
        )
        self._apply(ProposeRelease(proposer, plan))
        return self._proposal(plan)

    def propose_refund(self, proposer: SignerId, params: RefundParams) -> SettlementProposal:
        if self._record.funding is None:
            raise StateError("funding missing")
        plan = self._adapter.build_refund(
            self._record.terms,
            self._record.funding,
            params,
        )
        self._apply(ProposeRefund(proposer, plan))
        return self._proposal(plan)

    def approve(
        self,
        signed: object,
        context: EvidenceContext | None = None,
    ) -> EscrowRecord:
        proposal = self._record.proposal
        if proposal is None:
            raise StateError("proposal missing")
        plan = _wrapper(proposal)
        proofs = _proof_list(
            self._adapter.verify_approval(
                plan,
                signed,
                self._record.terms,
            )
            if context is None
            else self._adapter.verify_approval(
                plan,
                signed,
                self._record.terms,
                context,
            )
        )
        if (
            proposal.origin_status is not Status.DISPUTED
            and self._record.terms.dispute_policy.arbiter_required
        ):
            arbiter_ids = {
                signer_id.value
                for signer_id in self._record.terms.dispute_policy.arbiter_ids
            }
            proofs = tuple(
                proof
                for proof in proofs
                if proof.signer_id.value not in arbiter_ids
            )
            if not proofs:
                raise SignatureError("approval signer")
        allowed = {signer_id.value for signer_id in proposal.policy.allowed}
        for proof in proofs:
            if proof.signer_id.value not in allowed:
                raise SignatureError("approval signer")
        existing = {approval.signer_id.value for approval in self._record.approvals}
        hashes = {approval.signature_hash for approval in self._record.approvals}
        accepted = []
        for proof in proofs:
            if proof.signer_id.value in existing:
                continue
            if proof.signature_hash in hashes:
                continue
            accepted.append(proof)
            existing.add(proof.signer_id.value)
            hashes.add(proof.signature_hash)
        if not accepted:
            return self._record
        tokens = []
        for proof in accepted:
            tokens.append(
                _issue_approval(
                    escrow_id=self._record.terms.escrow_id,
                    terms_hash=self._record.terms_hash,
                    proposal_id=proposal.proposal_id,
                    signer_id=proof.signer_id,
                    payload_hash=proposal.payload_hash,
                    signature_hash=proof.signature_hash,
                    terms=self._record.terms,
                )
            )
        save_payload = getattr(self._store, "save_payload", None)
        for proof, token in zip(accepted, tokens, strict=True):
            if callable(save_payload):
                save_payload(
                    self._record.terms.escrow_id,
                    proof.signature_hash,
                    signed,
                )
            self._apply(Approve(token))
            self._payloads[proof.signature_hash] = signed
            self._approval_tokens[proof.signature_hash] = token
            if self._record.status in READY:
                break
        return self._record

    def abandon(self, actor: SignerId) -> EscrowRecord:
        return self._apply(Abandon(actor))

    def reset(self, actor: SignerId, reason_hash: bytes) -> EscrowRecord:
        """Clear a ready or broadcast proposal and return to its origin state.

        For a broadcast proposal this is only allowed after the settlement
        deadline. The caller is asserting that the broadcast did not settle.
        """

        return self._apply(ResetProposal(actor, reason_hash))

    def finalize(self, context: EvidenceContext | None = None) -> FinalizedSettlement:
        check(self._record)
        if self._record.status not in READY:
            raise StateError("not ready")
        proposal = self._record.proposal
        if proposal is None:
            raise StateError("proposal missing")
        plan = _wrapper(proposal)
        payloads: list[object] = []
        tokens: list[VerifiedApproval] = []
        for approval in self._record.approvals:
            payload = self._payloads.get(approval.signature_hash)
            token = self._approval_tokens.get(approval.signature_hash)
            if payload is None:
                load_payload = getattr(self._store, "load_payload", None)
                if callable(load_payload):
                    payload = load_payload(
                        self._record.terms.escrow_id,
                        approval.signature_hash,
                    )
            if payload is None:
                raise SettlementError("approval payload")
            if token is None:
                token = _issue_approval(
                    escrow_id=self._record.terms.escrow_id,
                    terms_hash=self._record.terms_hash,
                    proposal_id=proposal.proposal_id,
                    signer_id=approval.signer_id,
                    payload_hash=proposal.payload_hash,
                    signature_hash=approval.signature_hash,
                    terms=self._record.terms,
                )
            payloads.append(payload)
            tokens.append(token)
        final = (
            self._adapter.finalize(
                plan,
                tuple(tokens),
                tuple(payloads),
                self._record.terms,
            )
            if context is None
            else self._adapter.finalize(
                plan,
                tuple(tokens),
                tuple(payloads),
                self._record.terms,
                context,
            )
        )
        if final.payload_hash != proposal.payload_hash:
            raise SettlementError("final hash")
        if final.action != proposal.action:
            raise SettlementError("final action")
        if proposal.expected_txid is not None and final.txid != proposal.expected_txid:
            raise SettlementError("final txid")
        return final

    def verify_settlement(
        self,
        final: FinalizedSettlement,
        context: EvidenceContext | None = None,
    ) -> VerifiedSettlement:
        proposal = self._record.proposal
        if proposal is None:
            raise StateError("proposal missing")
        return self._adapter.verify_settlement(
            _wrapper(proposal),
            final,
            self._record.terms,
            context,
        )

    def mark_broadcast(
        self,
        evidence: BroadcastEvidence,
        context: EvidenceContext | None = None,
    ) -> EscrowRecord:
        proposal = self._record.proposal
        if proposal is None:
            raise StateError("proposal missing")
        plan = _wrapper(proposal)
        if evidence.payload_hash != proposal.payload_hash:
            raise SettlementError("broadcast payload")
        proof = (
            self._adapter.verify_broadcast(
                plan,
                evidence,
                self._record.terms,
            )
            if context is None
            else self._adapter.verify_broadcast(
                plan,
                evidence,
                self._record.terms,
                context,
            )
        )
        if proof.payload_hash != proposal.payload_hash:
            raise SettlementError("broadcast payload")
        token = _issue_broadcast(
            escrow_id=self._record.terms.escrow_id,
            terms_hash=self._record.terms_hash,
            proposal_id=proposal.proposal_id,
            payload_hash=proposal.payload_hash,
            txid=proof.txid,
            raw_tx_hash=proof.raw_tx_hash,
            raw_tx=evidence.raw_tx,
            safe_execution_log=evidence.safe_execution_log,
            terms=self._record.terms,
        )
        return self._apply(Broadcast(token))

    def confirm(
        self,
        txid: bytes,
        confirmations: int,
        block_height: int | None = None,
    ) -> EscrowRecord:
        """Record caller-supplied confirmation evidence.

        This method cannot query the chain. A caller that supplies false
        confirmations can advance state incorrectly; verify against a trusted
        chain source before calling.
        """

        return self._apply(Confirm(txid, confirmations, block_height))

    def summary(self) -> EscrowSummary:
        record = self._record
        return EscrowSummary(
            escrow_id=record.terms.escrow_id,
            status=record.status,
            terms_hash_hex=record.terms_hash.hex(),
            funding_txid=None if record.funding is None else record.funding.txid,
            proposal_id=None if record.proposal is None else record.proposal.proposal_id,
            approval_count=len(record.approvals),
            revision=record.revision,
            adapter_id=self._adapter.manifest.adapter_id,
            adapter_version=self._adapter.manifest.adapter_version,
            capabilities=self._adapter.capabilities,
            residual_risk_ids=tuple(
                risk.risk_id for risk in self._adapter.manifest.residual_risks
            ),
        )


class BitcoinAdapter:
    manifest = _BITCOIN_MANIFEST
    capabilities = _BITCOIN_MANIFEST.capabilities

    def _policy(self, terms: EscrowTerms) -> Any:
        from .bitcoin import (
            BitcoinPolicy,
            BtcSigner,
            TimelockRefund,
            escrow_derivation_path,
        )

        index = escrow_derivation_path(terms.escrow_id)
        suffix = "/".join(str(item) for item in index)
        signers = []
        for signer in terms.signers:
            if not isinstance(signer.key, BtcSigner):
                raise TermsError("bitcoin signer")
            base_path = signer.key.derive_path.strip()
            child_path = suffix if base_path in ("", "m") else f"{base_path}/{suffix}"
            signers.append(
                replace(
                    signer.key,
                    derive_path=child_path,
                    signer_id=signer.signer_id,
                )
            )
        timelock = terms.timelock
        if timelock is not None and not isinstance(timelock, TimelockRefund):
            raise TermsError("timelock type")
        chain: Any = terms.chain
        return BitcoinPolicy(
            terms.threshold,
            tuple(signers),
            chain.network,
            False,
            timelock,
            terms.fee_policy,
        )

    def terms_to_canonical(self, terms: EscrowTerms) -> dict[str, object]:
        return terms.to_canonical()

    def validate_terms(self, terms: EscrowTerms) -> None:
        from .bitcoin import BitcoinChain, BtcAsset, BtcPayout

        chain: Any = terms.chain
        if not isinstance(chain, BitcoinChain):
            raise TermsError("bitcoin chain")
        if not isinstance(terms.asset, BtcAsset):
            raise TermsError("bitcoin asset")
        network = chain.network
        for payout in (terms.buyer_payout, terms.seller_payout):
            if not isinstance(payout, BtcPayout):
                raise TermsError("bitcoin payout")
            if payout.network != network:
                raise TermsError("payout network")
        try:
            self._policy(terms)
        except (ValidationError, TermsError) as exc:
            raise TermsError("bitcoin policy") from exc

    def funding_target(self, terms: EscrowTerms) -> Any:
        from .bitcoin import BitcoinFundingTarget

        policy = self._policy(terms)
        funding_amount = terms.amount + terms.fee_policy.max_fee
        return BitcoinFundingTarget.from_policy(
            policy,
            funding_amount,
            terms.confirmation_policy.funding_confirmations,
            terms.overfunding_tolerance,
        )

    def _target_hash(self, target: Any) -> bytes:
        from .core.codec import canonical_hash

        return canonical_hash(
            {
                "policy": target.policy.to_canonical(),
                "address": target.address,
                "script_pubkey": target.script_pubkey,
                "descriptor": target.descriptor,
                "amount": target.amount,
                "confirmations": target.confirmations,
                "tolerance": target.tolerance,
            }
        )

    def verify_funding(
        self,
        terms: EscrowTerms,
        evidence: object,
        context: EvidenceContext | None = None,
    ) -> _FundingProof:
        from .bitcoin import BitcoinFundingEvidence, validate_funding

        if not isinstance(evidence, BitcoinFundingEvidence):
            raise FundingError("evidence type")
        target: Any = self.funding_target(terms)
        utxo = validate_funding(target, evidence)
        evidence_hash = hashlib.sha256(evidence.raw_tx).digest()
        return _FundingProof(
            target_hash=self._target_hash(target),
            txid=utxo.txid,
            output_index=utxo.output_index,
            amount=utxo.amount,
            confirmations=utxo.confirmations,
            block_height=utxo.block_height,
            evidence_hash=evidence_hash,
        )

    def _check_utxos(self, terms: EscrowTerms, utxos: tuple[Any, ...]) -> None:
        for utxo in utxos:
            if utxo.confirmations < terms.confirmation_policy.funding_confirmations:
                raise FundingError("utxo confirmations")

    def _check_funding(self, funding: object, utxos: tuple[Any, ...]) -> None:
        if not isinstance(funding, FundingRecord):
            raise FundingError("funding type")
        if len(utxos) != 1:
            raise FundingError("funding utxos")
        utxo = utxos[0]
        if utxo.txid != funding.txid or utxo.output_index != funding.output_index:
            raise FundingError("funding utxo")
        if utxo.amount != funding.amount:
            raise FundingError("funding amount")

    def _plan(
        self,
        terms: EscrowTerms,
        concrete: Any,
        policy: QuorumPolicy | RecoveryPolicy,
        action: SettlementAction,
        path: SettlementPath,
        maturity: bool,
    ) -> _SettlementPlan:
        concrete = replace(
            concrete,
            required_approvers=frozenset(policy.allowed),
            approver_threshold=policy.threshold,
        )
        return _SettlementPlan(
            action=action,
            path=path,
            recipient=(
                terms.seller_payout if action is SettlementAction.RELEASE else terms.buyer_payout
            ),
            amount=terms.amount,
            fee=concrete.fee,
            payload_hash=concrete.payload_hash,
            expected_txid=concrete.unsigned_txid,
            required_approvers=frozenset(policy.allowed),
            maturity_verified=maturity,
            chain_payload=concrete,
            approver_threshold=policy.threshold,
        )

    def build_release(self, terms: EscrowTerms, funding: Any, params: Any) -> SettlementPlan:
        from .bitcoin import BtcReleaseParams, build_settlement_psbt

        if not isinstance(params, BtcReleaseParams):
            raise TermsError("bitcoin params")
        self._check_funding(funding, params.utxos)
        self._check_utxos(terms, params.utxos)
        concrete = build_settlement_psbt(
            self._policy(terms),
            cast(Any, terms.seller_payout),
            terms.amount,
            params.utxos,
            params.fee,
            SettlementAction.RELEASE,
            SettlementPath.PRIMARY,
            None,
            terms.fee_policy,
            cast(Any, terms.buyer_payout),
        )
        return self._plan(
            terms,
            concrete,
            terms.release_policy,
            SettlementAction.RELEASE,
            SettlementPath.PRIMARY,
            False,
        )

    def build_refund(self, terms: EscrowTerms, funding: Any, params: Any) -> SettlementPlan:
        from .bitcoin import BtcRefundParams, build_settlement_psbt

        if not isinstance(params, BtcRefundParams):
            raise TermsError("bitcoin params")
        policy: QuorumPolicy | RecoveryPolicy
        if params.path is SettlementPath.TIMELOCK:
            if terms.timelock is None:
                raise TermsError("timelock missing")
            policy = terms.timelock.recovery_policy
        else:
            policy = terms.refund_policy
        self._check_funding(funding, params.utxos)
        self._check_utxos(terms, params.utxos)
        concrete = build_settlement_psbt(
            self._policy(terms),
            cast(Any, terms.buyer_payout),
            terms.amount,
            params.utxos,
            params.fee,
            SettlementAction.REFUND,
            params.path,
            params.maturity,
            terms.fee_policy,
            cast(Any, terms.buyer_payout),
        )
        return self._plan(
            terms,
            concrete,
            policy,
            SettlementAction.REFUND,
            params.path,
            params.path is SettlementPath.TIMELOCK and params.maturity is not None,
        )

    def _signature_hash(self, psbt: Any, public: bytes) -> bytes:
        signatures: list[bytes] = []
        for inp in psbt.inputs:
            signature = None
            for key, sig in inp.partial_sigs.items():
                if key.sec() == public:
                    signature = sig
                    break
            if signature is None:
                raise SignatureError("partial signature")
            signatures.append(signature)
        if not signatures:
            raise SignatureError("partial signature")
        return hashlib.sha256(b"".join(signatures)).digest()

    def verify_approval(
        self,
        plan: SettlementPlan,
        approval: Any,
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> tuple[_ApprovalProof, ...]:
        from embit.psbt import PSBT

        from .bitcoin import BtcSigner, PsbtApproval, verify_psbt

        if isinstance(approval, str):
            approval = PsbtApproval(approval)
        if not isinstance(approval, PsbtApproval):
            raise TermsError("bitcoin approval")
        concrete: Any = plan.chain_payload
        required, threshold, arbiter_required, arbiters = _approval_policy(plan, terms)
        verification = verify_psbt(
            approval.psbt_base64,
            concrete,
            required_approvers=required,
            approver_threshold=threshold,
            arbiter_required=arbiter_required,
            arbiter_ids=arbiters,
        )
        psbt = PSBT.from_base64(approval.psbt_base64)
        keys: dict[bytes, SignerId] = {}
        for signer in self._policy(terms).signers:
            if not isinstance(signer, BtcSigner):
                raise TermsError("bitcoin signer")
            if signer.signer_id is not None:
                keys[signer.public_key()] = signer.signer_id
        required_set = set(plan.required_approvers)
        proofs: list[_ApprovalProof] = []
        for public in verification.signer_pubkeys:
            signer_id = keys.get(public)
            if signer_id is None or signer_id not in required_set:
                continue
            proofs.append(
                _ApprovalProof(
                    signer_id=signer_id,
                    signature_hash=self._signature_hash(psbt, public),
                )
            )
        if not proofs:
            raise SignatureError("approval signer")
        return tuple(proofs)

    def finalize(
        self,
        plan: SettlementPlan,
        approvals: tuple[VerifiedApproval, ...],
        payloads: tuple[Any, ...],
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> FinalizedSettlement:
        from embit.psbt import PSBT

        from .bitcoin import (
            PsbtApproval,
            combine_psbts,
            finalize_psbt,
        )

        _check_approval_tokens(plan, approvals, terms)
        concrete: Any = plan.chain_payload
        psbts = tuple(
            dict.fromkeys(
                item.psbt_base64 if isinstance(item, PsbtApproval) else str(item)
                for item in payloads
            )
        )
        if not psbts:
            raise SettlementError("approvals missing")
        combined = combine_psbts(concrete, psbts)
        parsed = PSBT.from_base64(combined)
        approved: set[bytes] = set()
        policy = self._policy(terms)
        for approval in approvals:
            for signer in policy.signers:
                if signer.signer_id == approval.signer_id:
                    public = signer.public_key()
                    if self._signature_hash(parsed, public) != approval.signature_hash:
                        raise SignatureError("approval payload")
                    approved.add(public)
                    break
            else:
                raise SignatureError("approval signer")
        for inp in parsed.inputs:
            for key in tuple(inp.partial_sigs):
                if key.sec() not in approved:
                    del inp.partial_sigs[key]
        required, threshold, arbiter_required, arbiters = _approval_policy(plan, terms)
        final = finalize_psbt(
            concrete,
            parsed.to_base64(),
            required_approvers=required,
            approver_threshold=threshold,
            arbiter_required=arbiter_required,
            arbiter_ids=arbiters,
        )
        return FinalizedSettlement(
            action=plan.action,
            payload_hash=plan.payload_hash,
            expected_txid=plan.expected_txid,
            raw_tx=final.raw_tx,
            calldata=None,
            outer_to=None,
            outer_value=0,
            fee=final.fee,
            txid=final.txid,
        )

    def verify_broadcast(
        self,
        plan: SettlementPlan,
        evidence: BroadcastEvidence,
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> _BroadcastProof:
        from .bitcoin import verify_final_transaction

        if evidence.raw_tx is None:
            raise VerificationError("raw tx missing")
        if evidence.payload_hash != plan.payload_hash:
            raise VerificationError("broadcast payload")
        concrete: Any = plan.chain_payload
        required, threshold, arbiter_required, arbiters = _approval_policy(plan, terms)
        final = verify_final_transaction(
            evidence.raw_tx,
            concrete,
            required_approvers=required,
            approver_threshold=threshold,
            arbiter_required=arbiter_required,
            arbiter_ids=arbiters,
        )
        if final.txid != evidence.txid:
            raise VerificationError("broadcast txid")
        if plan.expected_txid is not None and final.txid != plan.expected_txid:
            raise VerificationError("broadcast expected")
        return _BroadcastProof(
            txid=final.txid,
            payload_hash=plan.payload_hash,
            raw_tx_hash=hashlib.sha256(evidence.raw_tx).digest(),
            raw_tx=evidence.raw_tx,
        )

    def verify_settlement(
        self,
        plan: SettlementPlan,
        final: FinalizedSettlement,
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> VerifiedSettlement:
        from .bitcoin import verify_final_transaction

        if not isinstance(final, FinalizedSettlement) or final.raw_tx is None:
            raise SettlementError("final settlement")
        proposal_id = plan.proposal_id
        if proposal_id is None:
            raise SettlementError("proposal id")
        concrete: Any = plan.chain_payload
        required, threshold, arbiter_required, arbiters = _approval_policy(plan, terms)
        verified = verify_final_transaction(
            final.raw_tx,
            concrete,
            required_approvers=required,
            approver_threshold=threshold,
            arbiter_required=arbiter_required,
            arbiter_ids=arbiters,
        )
        if final.txid is not None and verified.txid != final.txid:
            raise SettlementError("final txid")
        if final.payload_hash != plan.payload_hash:
            raise SettlementError("final payload")
        return _issue_settlement(
            escrow_id=terms.escrow_id,
            terms_hash=terms.terms_hash,
            proposal_id=proposal_id,
            payload_hash=plan.payload_hash,
            txid=verified.txid,
            fee=verified.fee,
            terms=terms,
            evidence_hash=hashlib.sha256(final.raw_tx).digest(),
        )

    def terms_from_canonical(self, value: object) -> EscrowTerms:
        return _bitcoin_terms_from_canonical(value)

    def chain_payload_from_canonical(self, value: object) -> object:
        return _bitcoin_payload_from_canonical(value)


class EvmAdapter:
    manifest = _EVM_MANIFEST
    capabilities = _EVM_MANIFEST.capabilities

    def terms_to_canonical(self, terms: EscrowTerms) -> dict[str, object]:
        return terms.to_canonical()

    def validate_terms(self, terms: EscrowTerms) -> None:
        from .evm import Erc20Asset, EvmAddress, EvmChain, EvmPayout, NativeAsset, SafeAccount

        chain: Any = terms.chain
        if not isinstance(chain, EvmChain):
            raise TermsError("evm chain")
        if not isinstance(chain.safe, SafeAccount):
            raise TermsError("safe")
        if not isinstance(terms.asset, (NativeAsset, Erc20Asset)):
            raise TermsError("evm asset")
        if terms.asset.chain_id != chain.chain_id:
            raise TermsError("asset chain")
        if isinstance(terms.asset, Erc20Asset):
            allowlist = chain.token_allowlist
            if allowlist is None or terms.asset.address not in allowlist:
                raise TermsError("erc20 allowlist")
        if (
            terms.fee_policy.min_fee != 0
            or terms.fee_policy.max_fee != 0
            or terms.fee_policy.max_fee_rate_sat_vb is not None
        ):
            raise TermsError("evm fee")
        for payout in (terms.buyer_payout, terms.seller_payout):
            if not isinstance(payout, EvmPayout):
                raise TermsError("evm payout")
            if payout.chain_id != chain.chain_id:
                raise TermsError("payout chain")
        keys: set[str] = set()
        for signer in terms.signers:
            if not isinstance(signer.key, EvmAddress):
                raise TermsError("evm signer")
            if signer.key.is_zero():
                raise TermsError("signer zero")
            keys.add(signer.key.value.lower())
        owners = {owner.value.lower() for owner in chain.safe.owners}
        if keys != owners:
            raise TermsError("safe owners")
        if chain.safe.threshold != terms.threshold:
            raise TermsError("safe threshold")
        deployment = getattr(chain.safe, "deployment", None)
        if deployment is None:
            raise TermsError("safe deployment")
        if getattr(deployment, "chain_id", None) != chain.chain_id:
            raise TermsError("safe deployment chain")
        if getattr(deployment, "version", None) != chain.safe.version:
            raise TermsError("safe deployment version")
        if terms.deployment_salt is None:
            raise TermsError("deployment salt")
        try:
            predicted = deployment.predict_address(
                chain.safe.owners,
                chain.safe.threshold,
                terms.deployment_salt,
            )
        except Exception as exc:
            raise TermsError("safe deployment") from exc
        if predicted != chain.safe.address:
            raise TermsError("safe address")

    def funding_target(self, terms: EscrowTerms) -> Any:
        from .evm import SafeFundingTarget

        chain: Any = terms.chain
        return SafeFundingTarget(
            chain.safe.address,
            chain.chain_id,
            cast(Any, terms.asset),
            terms.amount,
            terms.confirmation_policy.funding_confirmations,
        )

    def _target_hash(self, target: Any) -> bytes:
        from .core.codec import canonical_hash

        return canonical_hash(target.to_canonical())

    def verify_funding(
        self,
        terms: EscrowTerms,
        evidence: object,
        context: EvidenceContext | None = None,
    ) -> _FundingProof:
        from .evm import SafeFundingEvidence

        if not isinstance(evidence, SafeFundingEvidence):
            raise FundingError("evidence type")
        if context is None:
            raise FreshnessError("evm context")
        if context.tip is None:
            raise FreshnessError("evm tip")
        if context.tip.timestamp > context.now:
            raise FreshnessError("evm tip future")
        if context.now - context.tip.timestamp > timedelta(hours=1):
            raise FreshnessError("evm tip stale")
        target: Any = self.funding_target(terms)
        if (
            evidence.safe != target.safe
            or evidence.chain_id != target.chain_id
            or evidence.asset != target.asset
        ):
            raise FundingError("funding target")
        if evidence.amount < terms.amount:
            raise FundingError("amount low")
        if evidence.amount > terms.amount + terms.overfunding_tolerance:
            raise FundingError("amount high")
        if evidence.confirmations < target.confirmations:
            raise FundingError("confirmations")
        if evidence.block_height is None:
            raise FundingError("evm block height")
        if evidence.block_height > context.tip.height:
            raise FreshnessError("evm height")
        depth = context.tip.height - evidence.block_height + 1
        if evidence.confirmations > depth:
            raise FundingError("evm depth")
        return _FundingProof(
            target_hash=self._target_hash(target),
            txid=evidence.txid,
            output_index=0,
            amount=evidence.amount,
            confirmations=evidence.confirmations,
            block_height=evidence.block_height,
            evidence_hash=self._evidence_hash(evidence),
        )

    def _evidence_hash(self, evidence: Any) -> bytes:
        from .core.codec import canonical_hash

        return canonical_hash(evidence.to_canonical())

    def _plan(
        self,
        terms: EscrowTerms,
        concrete: Any,
        policy: QuorumPolicy | RecoveryPolicy,
        action: SettlementAction,
    ) -> _SettlementPlan:
        from .evm import EvmAddress

        owners = {
            signer.signer_id: signer.key
            for signer in terms.signers
            if isinstance(signer.key, EvmAddress)
        }
        concrete = replace(
            concrete,
            required_owners=frozenset(
                owners[item] for item in policy.allowed if item in owners
            ),
            approver_threshold=policy.threshold,
            arbiter_owners=frozenset(
                owners[item]
                for item in terms.dispute_policy.arbiter_ids
                if item in owners
            ),
        )
        return _SettlementPlan(
            action=action,
            path=SettlementPath.PRIMARY,
            recipient=(
                terms.seller_payout if action is SettlementAction.RELEASE else terms.buyer_payout
            ),
            amount=terms.amount,
            fee=0,
            payload_hash=concrete.signing_hash,
            expected_txid=None,
            required_approvers=frozenset(policy.allowed),
            maturity_verified=False,
            chain_payload=concrete,
            approver_threshold=policy.threshold,
        )

    def _build(self, terms: EscrowTerms, payout: Any, nonce: int) -> Any:
        from .evm import (
            Erc20Asset,
            NativeAsset,
            SafeTransferPlan,
            SafeTx,
            encode_erc20_transfer,
        )

        address = payout.address
        if isinstance(terms.asset, NativeAsset):
            tx = SafeTx(address, terms.amount, b"", nonce=nonce)
        elif isinstance(terms.asset, Erc20Asset):
            data = encode_erc20_transfer(address, terms.amount)
            tx = SafeTx(terms.asset.address, 0, data, nonce=nonce)
        else:
            raise TermsError("evm asset")
        chain: Any = terms.chain
        return SafeTransferPlan(chain.safe, terms.asset, address, terms.amount, nonce, tx)

    def build_release(self, terms: EscrowTerms, funding: Any, params: Any) -> SettlementPlan:
        from .evm import EvmReleaseParams

        if not isinstance(params, EvmReleaseParams):
            raise TermsError("evm params")
        concrete = self._build(terms, terms.seller_payout, params.nonce)
        return self._plan(terms, concrete, terms.release_policy, SettlementAction.RELEASE)

    def build_refund(self, terms: EscrowTerms, funding: Any, params: Any) -> SettlementPlan:
        from .evm import EvmRefundParams

        if not isinstance(params, EvmRefundParams):
            raise TermsError("evm params")
        concrete = self._build(terms, terms.buyer_payout, params.nonce)
        return self._plan(terms, concrete, terms.refund_policy, SettlementAction.REFUND)

    def verify_approval(
        self,
        plan: SettlementPlan,
        approval: Any,
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> tuple[_ApprovalProof, ...]:
        from .evm import EvmAddress, SafeApproval, recover_owner

        if isinstance(approval, bytes):
            signature = approval
        elif isinstance(approval, SafeApproval):
            signature = approval.signature
        else:
            raise TermsError("evm approval")
        concrete: Any = plan.chain_payload
        digest = concrete.signing_hash
        owner = recover_owner(digest, signature)
        keys = {
            signer.key.value.lower(): signer.signer_id
            for signer in terms.signers
            if isinstance(signer.key, EvmAddress)
        }
        signer_id = keys.get(owner.value.lower())
        if signer_id is None or signer_id not in plan.required_approvers:
            raise SignatureError("approval signer")
        return (
            _ApprovalProof(
                signer_id=signer_id,
                signature_hash=hashlib.sha256(signature).digest(),
            ),
        )

    def finalize(
        self,
        plan: SettlementPlan,
        approvals: tuple[VerifiedApproval, ...],
        payloads: tuple[Any, ...],
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> FinalizedSettlement:
        from .evm import (
            EvmAddress,
            SafeApproval,
            approval_bytes,
            encode_exec_transaction,
            recover_owner,
            verify_safe_transfer,
        )

        _check_approval_tokens(plan, approvals, terms)
        required, threshold, arbiter_required, arbiters = _approval_policy(plan, terms)
        approved_ids = {approval.signer_id for approval in approvals}
        if not approved_ids <= required or len(approved_ids) < threshold:
            raise SignatureError("approval policy")
        if arbiter_required and not approved_ids.intersection(arbiters):
            raise SignatureError("approval arbiter")
        concrete: Any = plan.chain_payload
        signatures: list[bytes] = []
        for item in payloads:
            if isinstance(item, SafeApproval):
                signatures.append(item.signature)
            elif type(item) is bytes:
                signatures.append(item)
            else:
                raise TermsError("evm payload")
        if not signatures:
            raise SettlementError("approvals missing")
        digest = concrete.signing_hash
        by_hash = {hashlib.sha256(signature).digest(): signature for signature in signatures}
        if len(by_hash) != len(signatures):
            raise SignatureError("approval duplicate")
        if set(by_hash) != {approval.signature_hash for approval in approvals}:
            raise SignatureError("approval payload")
        keys = {
            signer.signer_id.value: signer.key
            for signer in terms.signers
            if isinstance(signer.key, EvmAddress)
        }
        for approval in approvals:
            signature = by_hash[approval.signature_hash]
            owner = recover_owner(digest, signature)
            if keys.get(approval.signer_id.value) != owner:
                raise SignatureError("approval signer")
        owners = {
            signer.signer_id: signer.key
            for signer in terms.signers
            if isinstance(signer.key, EvmAddress)
        }
        required_owners = frozenset(owners[item] for item in required if item in owners)
        arbiter_owners = frozenset(owners[item] for item in arbiters if item in owners)
        encoded = approval_bytes(concrete.safe, digest, signatures)
        calldata = encode_exec_transaction(concrete.safe_tx, encoded)
        verified = verify_safe_transfer(
            concrete,
            calldata,
            signatures,
            required_owners=required_owners,
            approver_threshold=threshold,
            arbiter_required=arbiter_required,
            arbiter_owners=arbiter_owners,
        )
        if verified.policy_quorum is not True:
            raise SignatureError("quorum")
        return FinalizedSettlement(
            action=plan.action,
            payload_hash=digest,
            expected_txid=None,
            raw_tx=None,
            calldata=calldata,
            outer_to=concrete.safe.address.value,
            outer_value=0,
            fee=0,
            txid=None,
        )

    def verify_broadcast(
        self,
        plan: SettlementPlan,
        evidence: BroadcastEvidence,
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> _BroadcastProof:
        from eth_abi.abi import decode
        from eth_utils.crypto import keccak

        from .evm.verify import EXECUTION_SUCCESS_TOPIC, _outer_data, verify_safe_transfer

        concrete: Any = plan.chain_payload
        digest = concrete.signing_hash
        if evidence.payload_hash != digest:
            raise VerificationError("broadcast payload")
        if evidence.raw_tx is not None:
            if (
                evidence.raw_tx[0] in (1, 2)
                or evidence.raw_tx[0] >= 0xC0
            ) and keccak(evidence.raw_tx) != evidence.txid:
                raise VerificationError("broadcast txid")
            calldata = _outer_data(evidence.raw_tx, concrete.safe.address)
            required, threshold, arbiter_required, arbiters = _approval_policy(plan, terms)
            from .evm import EvmAddress

            owners = {
                signer.signer_id: signer.key
                for signer in terms.signers
                if isinstance(signer.key, EvmAddress)
            }
            verified = verify_safe_transfer(
                concrete,
                calldata,
                required_owners=frozenset(owners[item] for item in required if item in owners),
                approver_threshold=threshold,
                arbiter_required=arbiter_required,
                arbiter_owners=frozenset(owners[item] for item in arbiters if item in owners),
            )
            if verified.policy_quorum is not True:
                raise VerificationError("broadcast policy")
        log = evidence.safe_execution_log
        if log is None:
            if evidence.raw_tx is None:
                raise VerificationError("execution log missing")
            return _BroadcastProof(
                txid=evidence.txid,
                payload_hash=digest,
                raw_tx_hash=hashlib.sha256(evidence.raw_tx).digest(),
                raw_tx=evidence.raw_tx,
            )
        if len(log) != 96:
            raise VerificationError("execution log")
        if log[:32] != EXECUTION_SUCCESS_TOPIC:
            raise VerificationError("execution log")
        payload = log[32:]
        try:
            bound, _ = decode(("bytes32", "uint256"), payload)
        except Exception as exc:
            raise VerificationError("execution log") from exc
        if bound != digest:
            raise VerificationError("execution log")
        return _BroadcastProof(
            txid=evidence.txid,
            payload_hash=digest,
            raw_tx_hash=(
                None if evidence.raw_tx is None else hashlib.sha256(evidence.raw_tx).digest()
            ),
            raw_tx=evidence.raw_tx,
            safe_execution_log=evidence.safe_execution_log,
        )

    def verify_settlement(
        self,
        plan: SettlementPlan,
        final: FinalizedSettlement,
        terms: EscrowTerms,
        context: EvidenceContext | None = None,
    ) -> VerifiedSettlement:
        from .evm import EvmAddress, verify_safe_transfer

        if not isinstance(final, FinalizedSettlement) or final.calldata is None:
            raise SettlementError("final settlement")
        proposal_id = plan.proposal_id
        if proposal_id is None:
            raise SettlementError("proposal id")
        concrete: Any = plan.chain_payload
        required, threshold, arbiter_required, arbiters = _approval_policy(plan, terms)
        owners = {
            signer.signer_id: signer.key
            for signer in terms.signers
            if isinstance(signer.key, EvmAddress)
        }
        verified = verify_safe_transfer(
            concrete,
            final.calldata,
            required_owners=frozenset(owners[item] for item in required if item in owners),
            approver_threshold=threshold,
            arbiter_required=arbiter_required,
            arbiter_owners=frozenset(owners[item] for item in arbiters if item in owners),
        )
        if verified.policy_quorum is not True:
            raise SettlementError("final quorum")
        if final.outer_to is None:
            raise SettlementError("final outer to")
        if final.outer_to.lower() != concrete.safe.address.value.lower():
            raise SettlementError("final outer to")
        if final.outer_value != 0:
            raise SettlementError("final outer value")
        if verified.safe_tx_hash != final.payload_hash:
            raise SettlementError("final payload")
        txid = verified.safe_tx_hash if final.txid is None else final.txid
        return _issue_settlement(
            escrow_id=terms.escrow_id,
            terms_hash=terms.terms_hash,
            proposal_id=proposal_id,
            payload_hash=plan.payload_hash,
            txid=txid,
            fee=final.fee,
            terms=terms,
            evidence_hash=hashlib.sha256(final.calldata).digest(),
        )

    def terms_from_canonical(self, value: object) -> EscrowTerms:
        return _evm_terms_from_canonical(value)

    def chain_payload_from_canonical(self, value: object) -> object:
        return _evm_payload_from_canonical(value)


class BitcoinEscrow(Escrow):
    @classmethod
    def create(  # type: ignore[override]
        cls,
        terms: EscrowTerms,
        store: Store,
        clock: Clock = _SYSTEM_CLOCK,
    ) -> BitcoinEscrow:
        return cast(BitcoinEscrow, super().create(terms, BitcoinAdapter(), store, clock))

    @classmethod
    def load(  # type: ignore[override]
        cls,
        escrow_id: EscrowId,
        store: Store,
        clock: Clock = _SYSTEM_CLOCK,
        trusted_terms_hash: bytes | None = None,
    ) -> BitcoinEscrow:
        return cast(
            BitcoinEscrow,
            super().load(
                escrow_id,
                BitcoinAdapter(),
                store,
                clock,
                trusted_terms_hash,
            ),
        )


class EvmEscrow(Escrow):
    @classmethod
    def create(  # type: ignore[override]
        cls,
        terms: EscrowTerms,
        store: Store,
        clock: Clock = _SYSTEM_CLOCK,
    ) -> EvmEscrow:
        return cast(EvmEscrow, super().create(terms, EvmAdapter(), store, clock))

    @classmethod
    def load(  # type: ignore[override]
        cls,
        escrow_id: EscrowId,
        store: Store,
        clock: Clock = _SYSTEM_CLOCK,
        trusted_terms_hash: bytes | None = None,
    ) -> EvmEscrow:
        return cast(
            EvmEscrow,
            super().load(
                escrow_id,
                EvmAdapter(),
                store,
                clock,
                trusted_terms_hash,
            ),
        )


__all__ = [
    "BitcoinEscrow",
    "BroadcastEvidence",
    "ChainAdapter",
    "Clock",
    "Escrow",
    "EscrowSummary",
    "EvmEscrow",
    "FinalizedSettlement",
    "ProposalSummary",
    "SettlementProposal",
    "SystemClock",
]
