from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from .amounts import MAX_UINT256, validate_amount, validate_overfunding
from .codec import canonical_bytes
from .errors import PolicyError, TermsError, ValidationError
from .ids import EscrowId, SignerId
from .protocol import Asset, ChainRef, Payout
from .roles import (
    DisputePolicy,
    QuorumPolicy,
    RecoveryPolicy,
    Role,
    Signer,
    TimelockPolicy,
)
from .time import (
    DEFAULT_MAX_HORIZON,
    require_horizon,
    require_seconds,
)
from .validation import (
    require_bytes,
    require_int,
    require_sequence,
    require_str,
)


class TermsVersion(StrEnum):
    V1 = "1"


@dataclass(frozen=True, slots=True)
class FeePolicy:
    min_fee: int
    max_fee: int
    max_fee_rate_sat_vb: int | None = None
    min_fee_rate_sat_vb: int = 1

    def __post_init__(self) -> None:
        minimum = require_int(self.min_fee, "min fee", 0, MAX_UINT256)
        maximum = require_int(self.max_fee, "max fee", 0, MAX_UINT256)
        minimum_rate = require_int(self.min_fee_rate_sat_vb, "min rate", 0, MAX_UINT256)
        if minimum > maximum:
            raise ValidationError("fee order")
        if self.max_fee_rate_sat_vb is not None:
            maximum_rate = require_int(self.max_fee_rate_sat_vb, "max rate", 0, MAX_UINT256)
            if maximum_rate < minimum_rate:
                raise ValidationError("rate order")
            object.__setattr__(self, "max_fee_rate_sat_vb", maximum_rate)
        object.__setattr__(self, "min_fee", minimum)
        object.__setattr__(self, "max_fee", maximum)
        object.__setattr__(self, "min_fee_rate_sat_vb", minimum_rate)

    def to_canonical(self) -> dict[str, object]:
        return {
            "min_fee": self.min_fee,
            "max_fee": self.max_fee,
            "max_fee_rate_sat_vb": self.max_fee_rate_sat_vb,
            "min_fee_rate_sat_vb": self.min_fee_rate_sat_vb,
        }


@dataclass(frozen=True, slots=True)
class ConfirmationPolicy:
    funding_confirmations: int
    settlement_confirmations: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "funding_confirmations",
            require_int(self.funding_confirmations, "funding confirmations", 1, 1000),
        )
        object.__setattr__(
            self,
            "settlement_confirmations",
            require_int(self.settlement_confirmations, "settlement confirmations", 1, 1000),
        )

    @classmethod
    def recommended(cls, chain: str) -> ConfirmationPolicy:
        name = require_str(chain, "chain", 1, 64, True)
        values = {
            "bitcoin": (3, 6),
            "bitcoin_testnet": (1, 1),
            "bitcoin_signet": (1, 1),
            "bitcoin_regtest": (1, 1),
            "evm": (12, 12),
            "evm_testnet": (3, 3),
        }
        if name not in values:
            raise ValidationError("chain name")
        funding, settlement = values[name]
        return cls(funding, settlement)

    def to_canonical(self) -> dict[str, object]:
        return {
            "funding_confirmations": self.funding_confirmations,
            "settlement_confirmations": self.settlement_confirmations,
        }


def _canonical(value: object, field: str) -> object:
    method = getattr(value, "to_canonical", None)
    if not callable(method):
        raise TermsError(f"{field} canonical")
    try:
        return method()
    except ValidationError:
        raise
    except Exception as exc:
        raise TermsError(f"{field} canonical") from exc


def _protocol(value: object, field: str, *attrs: str) -> None:
    for attr in attrs:
        if not hasattr(value, attr):
            raise TermsError(f"{field} attribute")


def _signer_list(value: object) -> tuple[Signer, ...]:
    items = require_sequence(value, "signers", 2, 15)
    out: list[Signer] = []
    for item in items:
        if not isinstance(item, Signer):
            raise TermsError("signer type")
        out.append(item)
    return tuple(out)


def _unique_signers(signers: tuple[Signer, ...]) -> None:
    ids: set[str] = set()
    keys: list[object] = []
    for signer in signers:
        if signer.signer_id.value in ids:
            raise TermsError("signer duplicate")
        ids.add(signer.signer_id.value)
        if any(signer.key == key for key in keys):
            raise TermsError("key duplicate")
        keys.append(signer.key)


def _role_count(signers: tuple[Signer, ...], role: Role) -> int:
    return sum(1 for signer in signers if signer.role is role)


@dataclass(frozen=True, slots=True)
class EscrowTerms:
    terms_version: TermsVersion
    escrow_id: EscrowId
    chain: ChainRef
    asset: Asset
    amount: int
    signers: tuple[Signer, ...]
    threshold: int
    release_policy: QuorumPolicy
    refund_policy: QuorumPolicy
    dispute_policy: DisputePolicy
    buyer_payout: Payout
    seller_payout: Payout
    funding_deadline: datetime
    settlement_deadline: datetime
    confirmation_policy: ConfirmationPolicy
    fee_policy: FeePolicy
    overfunding_tolerance: int = 0
    timelock: TimelockPolicy | None = None
    metadata_hash: bytes | None = None
    deployment_salt: bytes | None = None
    adapter_id: str = ""
    adapter_version: str = "3.0"

    def __post_init__(self) -> None:
        signers = _signer_list(self.signers)
        object.__setattr__(self, "signers", signers)
        self._validate_structure()

    def _validate_structure(self) -> None:
        try:
            self._validate_fields()
        except PolicyError:
            raise
        except TermsError:
            raise
        except ValidationError as exc:
            raise TermsError("terms invalid") from exc

    def _validate_fields(self) -> None:
        if not isinstance(self.terms_version, TermsVersion):
            raise TermsError("terms version")
        if not isinstance(self.escrow_id, EscrowId):
            raise TermsError("escrow id")
        _protocol(self.chain, "chain", "kind", "to_canonical")
        require_str(self.chain.kind, "chain kind", 1, 32, True)
        _canonical(self.chain, "chain")
        adapter_id = require_str(
            self.adapter_id or self.chain.kind,
            "adapter id",
            1,
            64,
            True,
        )
        adapter_version = require_str(
            self.adapter_version,
            "adapter version",
            1,
            64,
            True,
        )
        object.__setattr__(self, "adapter_id", adapter_id)
        object.__setattr__(self, "adapter_version", adapter_version)
        _protocol(self.asset, "asset", "symbol", "decimals", "validate_amount", "to_canonical")
        require_str(self.asset.symbol, "asset symbol", 1, 32, True)
        require_int(self.asset.decimals, "asset decimals", 0, 255)
        validate_amount(self.amount, self.asset)
        _canonical(self.asset, "asset")

        if not isinstance(self.dispute_policy, DisputePolicy):
            raise TermsError("dispute policy")
        _unique_signers(self.signers)
        if _role_count(self.signers, Role.BUYER) < 1:
            raise TermsError("buyer missing")
        if _role_count(self.signers, Role.SELLER) < 1:
            raise TermsError("seller missing")
        if self.dispute_policy.enabled and self.dispute_policy.arbiter_required:
            if _role_count(self.signers, Role.ARBITER) < 1:
                raise TermsError("arbiter missing")

        threshold = require_int(self.threshold, "threshold", 2, 15)
        if threshold > len(self.signers):
            raise TermsError("threshold size")
        if not isinstance(self.release_policy, QuorumPolicy):
            raise TermsError("release policy")
        if not isinstance(self.refund_policy, QuorumPolicy):
            raise TermsError("refund policy")
        self.release_policy.validate_for(self.signers, threshold)
        self.refund_policy.validate_for(self.signers, threshold)
        self.dispute_policy.validate_for(self.signers)

        self._validate_payout(self.buyer_payout, "buyer payout")
        self._validate_payout(self.seller_payout, "seller payout")
        if self.buyer_payout.chain != self.chain:
            raise TermsError("buyer chain")
        if self.seller_payout.chain != self.chain:
            raise TermsError("seller chain")

        funding = require_seconds(self.funding_deadline, "funding deadline")
        settlement = require_seconds(self.settlement_deadline, "settlement deadline")
        if settlement <= funding:
            raise TermsError("deadline order")
        if not isinstance(self.confirmation_policy, ConfirmationPolicy):
            raise TermsError("confirmation policy")
        if not isinstance(self.fee_policy, FeePolicy):
            raise TermsError("fee policy")

        tolerance = validate_overfunding(self.overfunding_tolerance)
        object.__setattr__(self, "overfunding_tolerance", tolerance)

        if self.timelock is not None:
            self._validate_timelock(self.timelock)
        if self.metadata_hash is not None:
            require_bytes(self.metadata_hash, "metadata hash", 32)
        if self.deployment_salt is not None:
            require_bytes(self.deployment_salt, "deployment salt", 32)
        if self.chain.kind == "evm":
            if self.deployment_salt is None:
                raise TermsError("deployment salt")
        elif self.deployment_salt is not None:
            raise TermsError("deployment chain")

    def _validate_payout(self, payout: Payout, field: str) -> None:
        _protocol(payout, field, "chain", "display", "validate", "to_canonical")
        try:
            payout.validate()
        except Exception as exc:
            raise TermsError(f"{field} validate") from exc
        try:
            display = payout.display()
        except Exception as exc:
            raise TermsError(f"{field} display") from exc
        require_str(display, f"{field} display", 1, 256)
        _canonical(payout, field)

    def _validate_timelock(self, timelock: TimelockPolicy) -> None:
        if self.chain.kind != "bitcoin":
            raise TermsError("timelock chain")
        _protocol(
            timelock,
            "timelock",
            "delay",
            "refund_signer_id",
            "recovery_policy",
            "to_canonical",
        )
        if not isinstance(timelock.refund_signer_id, SignerId):
            raise TermsError("timelock signer")
        if not isinstance(timelock.recovery_policy, RecoveryPolicy):
            raise TermsError("timelock policy")
        timelock.recovery_policy.validate_for(self.signers)
        if timelock.refund_signer_id not in timelock.recovery_policy.allowed:
            raise TermsError("timelock allowed")
        _canonical(timelock.delay, "timelock delay")
        _canonical(timelock, "timelock")

    def validate(self, now: datetime, max_horizon: timedelta = DEFAULT_MAX_HORIZON) -> None:
        self._validate_structure()
        try:
            stamp = require_seconds(now, "now")
            if self.funding_deadline <= stamp:
                raise TermsError("funding past")
            require_horizon(stamp, self.settlement_deadline, max_horizon)
        except TermsError:
            raise
        except ValidationError as exc:
            raise TermsError("terms time") from exc

    @property
    def terms_hash(self) -> bytes:
        return hashlib.sha256(canonical_bytes(self.to_canonical())).digest()

    def to_canonical(self) -> dict[str, object]:
        return {
            "terms_version": self.terms_version.value,
            "escrow_id": self.escrow_id.to_hex(),
            "chain": self.chain.to_canonical(),
            "asset": self.asset.to_canonical(),
            "amount": self.amount,
            "signers": [signer.to_canonical() for signer in self.signers],
            "threshold": self.threshold,
            "release_policy": self.release_policy.to_canonical(),
            "refund_policy": self.refund_policy.to_canonical(),
            "dispute_policy": self.dispute_policy.to_canonical(),
            "buyer_payout": self.buyer_payout.to_canonical(),
            "seller_payout": self.seller_payout.to_canonical(),
            "funding_deadline": self.funding_deadline,
            "settlement_deadline": self.settlement_deadline,
            "confirmation_policy": self.confirmation_policy.to_canonical(),
            "fee_policy": self.fee_policy.to_canonical(),
            "overfunding_tolerance": self.overfunding_tolerance,
            "timelock": self.timelock.to_canonical() if self.timelock is not None else None,
            "metadata_hash": self.metadata_hash,
            "deployment_salt": self.deployment_salt,
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
        }

    @classmethod
    def create(
        cls,
        *,
        escrow_id: EscrowId,
        chain: ChainRef,
        asset: Asset,
        amount: int,
        signers: tuple[Signer, ...],
        threshold: int,
        buyer_payout: Payout,
        seller_payout: Payout,
        funding_deadline: datetime,
        settlement_deadline: datetime,
        confirmation_policy: ConfirmationPolicy,
        fee_policy: FeePolicy,
        now: datetime,
        release_policy: QuorumPolicy | None = None,
        refund_policy: QuorumPolicy | None = None,
        dispute_policy: DisputePolicy | None = None,
        overfunding_tolerance: int = 0,
        timelock: TimelockPolicy | None = None,
        metadata_hash: bytes | None = None,
        deployment_salt: bytes | None = None,
        adapter_id: str | None = None,
        adapter_version: str = "3.0",
        terms_version: TermsVersion = TermsVersion.V1,
        max_horizon: timedelta = DEFAULT_MAX_HORIZON,
    ) -> EscrowTerms:
        signer_tuple = _signer_list(signers)
        _unique_signers(signer_tuple)
        try:
            threshold_value = require_int(threshold, "threshold", 2, 15)
        except ValidationError as exc:
            raise TermsError("threshold") from exc
        if threshold_value > len(signer_tuple):
            raise TermsError("threshold size")
        allowed = tuple(signer.signer_id for signer in signer_tuple)
        if release_policy is None:
            release_policy = QuorumPolicy(threshold_value, allowed)
        if refund_policy is None:
            refund_policy = QuorumPolicy(threshold_value, allowed)
        if dispute_policy is None:
            arbiters = tuple(
                signer.signer_id for signer in signer_tuple if signer.role is Role.ARBITER
            )
            dispute_policy = DisputePolicy(
                enabled=bool(arbiters),
                arbiter_required=bool(arbiters),
                arbiter_ids=arbiters,
            )
        if deployment_salt is None and getattr(chain, "kind", None) == "evm":
            deployment_salt = secrets.token_bytes(32)
        terms = cls(
            terms_version=terms_version,
            escrow_id=escrow_id,
            chain=chain,
            asset=asset,
            amount=amount,
            signers=signer_tuple,
            threshold=threshold_value,
            release_policy=release_policy,
            refund_policy=refund_policy,
            dispute_policy=dispute_policy,
            buyer_payout=buyer_payout,
            seller_payout=seller_payout,
            funding_deadline=funding_deadline,
            settlement_deadline=settlement_deadline,
            confirmation_policy=confirmation_policy,
            fee_policy=fee_policy,
            overfunding_tolerance=overfunding_tolerance,
            timelock=timelock,
            metadata_hash=metadata_hash,
            deployment_salt=deployment_salt,
            adapter_id=adapter_id or chain.kind,
            adapter_version=adapter_version,
        )
        terms.validate(now, max_horizon)
        return terms


__all__ = [
    "ConfirmationPolicy",
    "EscrowTerms",
    "FeePolicy",
    "TermsVersion",
]
