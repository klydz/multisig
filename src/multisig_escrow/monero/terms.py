from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ..core.codec import canonical_hash
from ..core.errors import ValidationError
from ..core.ids import SignerId
from ..core.validation import require_bool, require_int, require_sequence
from .addresses import MoneroAddress, MoneroChain
from .multisig import MoneroMultisigDescriptor


@dataclass(frozen=True, slots=True)
class MoneroAsset:
    symbol: str = "XMR"
    decimals: int = 12

    def __post_init__(self) -> None:
        if self.symbol != "XMR":
            raise ValidationError("monero asset")
        object.__setattr__(self, "decimals", require_int(self.decimals, "decimals", 12, 12))

    def validate_amount(self, amount: int) -> None:
        require_int(amount, "amount", 1, (1 << 64) - 1)

    def to_canonical(self) -> dict[str, object]:
        return {"symbol": self.symbol, "decimals": self.decimals}


class MoneroRefundMode(StrEnum):
    QUORUM_ONLY = "quorum_only"
    PRE_SIGNED_UNLOCK = "pre_signed_unlock"


class MoneroUnlockUnit(StrEnum):
    BLOCK = "block"
    TIMESTAMP = "timestamp"


@dataclass(frozen=True, slots=True)
class MoneroPayout:
    address: MoneroAddress
    account_index: int
    address_index: int

    def __post_init__(self) -> None:
        if not isinstance(self.address, MoneroAddress):
            raise ValidationError("monero payout address")
        object.__setattr__(
            self,
            "account_index",
            require_int(self.account_index, "account index", 0, (1 << 32) - 1),
        )
        object.__setattr__(
            self,
            "address_index",
            require_int(self.address_index, "address index", 0, (1 << 32) - 1),
        )

    def to_canonical(self) -> dict[str, object]:
        return {
            "address": self.address.to_canonical(),
            "account_index": self.account_index,
            "address_index": self.address_index,
        }


@dataclass(frozen=True, slots=True)
class MoneroFeePolicy:
    min_fee: int
    max_fee: int

    def __post_init__(self) -> None:
        minimum = require_int(self.min_fee, "min fee", 0, (1 << 64) - 1)
        maximum = require_int(self.max_fee, "max fee", 0, (1 << 64) - 1)
        if minimum > maximum:
            raise ValidationError("fee order")
        object.__setattr__(self, "min_fee", minimum)
        object.__setattr__(self, "max_fee", maximum)

    def to_canonical(self) -> dict[str, object]:
        return {"min_fee": self.min_fee, "max_fee": self.max_fee}


@dataclass(frozen=True, slots=True)
class MoneroViewKeyPolicy:
    scanner_ids: tuple[SignerId, ...]
    coordinator_access: bool = False
    auditor_access: bool = False
    transaction_proof_required: bool = True
    attestation_required: bool = False

    def __post_init__(self) -> None:
        raw = require_sequence(self.scanner_ids, "view scanners", 0, 3)
        scanners: list[SignerId] = []
        seen: set[str] = set()
        for item in raw:
            if not isinstance(item, SignerId):
                raise ValidationError("view scanner")
            if item.value in seen:
                raise ValidationError("view scanner duplicate")
            seen.add(item.value)
            scanners.append(item)
        for field in (
            "coordinator_access",
            "auditor_access",
            "transaction_proof_required",
            "attestation_required",
        ):
            object.__setattr__(self, field, require_bool(getattr(self, field), field))
        if not scanners and not (self.transaction_proof_required or self.attestation_required):
            raise ValidationError("view access")
        object.__setattr__(self, "scanner_ids", tuple(scanners))

    def to_canonical(self) -> dict[str, object]:
        return {
            "scanner_ids": sorted(item.value for item in self.scanner_ids),
            "coordinator_access": self.coordinator_access,
            "auditor_access": self.auditor_access,
            "transaction_proof_required": self.transaction_proof_required,
            "attestation_required": self.attestation_required,
        }


@dataclass(frozen=True, slots=True)
class MoneroTerms:
    chain: MoneroChain
    multisig: MoneroMultisigDescriptor
    buyer_payout: MoneroPayout
    seller_payout: MoneroPayout
    amount: int
    fee_policy: MoneroFeePolicy
    view_key_policy: MoneroViewKeyPolicy
    refund_mode: MoneroRefundMode = MoneroRefundMode.QUORUM_ONLY
    unlock_time: int | None = None
    unlock_unit: MoneroUnlockUnit | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.chain, MoneroChain):
            raise ValidationError("monero chain")
        if not isinstance(self.multisig, MoneroMultisigDescriptor):
            raise ValidationError("monero multisig")
        if not isinstance(self.buyer_payout, MoneroPayout):
            raise ValidationError("buyer payout")
        if not isinstance(self.seller_payout, MoneroPayout):
            raise ValidationError("seller payout")
        if not isinstance(self.fee_policy, MoneroFeePolicy):
            raise ValidationError("fee policy")
        if not isinstance(self.view_key_policy, MoneroViewKeyPolicy):
            raise ValidationError("view policy")
        if not isinstance(self.refund_mode, MoneroRefundMode):
            raise ValidationError("refund mode")
        object.__setattr__(
            self,
            "amount",
            require_int(self.amount, "monero amount", 1, (1 << 64) - 1),
        )
        network = self.chain.network
        if self.multisig.address.network != network:
            raise ValidationError("multisig network")
        if self.buyer_payout.address.network != network:
            raise ValidationError("buyer network")
        if self.seller_payout.address.network != network:
            raise ValidationError("seller network")
        if self.buyer_payout.address.value == self.seller_payout.address.value:
            raise ValidationError("payout address")
        if self.multisig.address.value in (
            self.buyer_payout.address.value,
            self.seller_payout.address.value,
        ):
            raise ValidationError("payout multisig address")
        signers = {signer.signer_id.value for signer in self.multisig.signers}
        if any(item.value not in signers for item in self.view_key_policy.scanner_ids):
            raise ValidationError("view scanner signer")
        unlock: int | None
        if self.refund_mode is MoneroRefundMode.PRE_SIGNED_UNLOCK:
            if self.unlock_time is None or self.unlock_unit is None:
                raise ValidationError("unlock time")
            if not isinstance(self.unlock_unit, MoneroUnlockUnit):
                raise ValidationError("unlock unit")
            unlock = require_int(self.unlock_time, "unlock time", 1, (1 << 64) - 1)
            if self.unlock_unit is MoneroUnlockUnit.BLOCK:
                if unlock >= 500_000_000:
                    raise ValidationError("unlock unit")
            elif unlock < 500_000_000:
                raise ValidationError("unlock unit")
        else:
            if self.unlock_unit is not None:
                raise ValidationError("unlock mode")
            if self.unlock_time is not None:
                require_int(self.unlock_time, "unlock time", 0, 0)
            unlock = None
        object.__setattr__(self, "unlock_time", unlock)

    @property
    def terms_hash(self) -> bytes:
        return canonical_hash(self.to_canonical())

    def to_canonical(self) -> dict[str, object]:
        return {
            "chain": self.chain.to_canonical(),
            "multisig": self.multisig.to_canonical(),
            "buyer_payout": self.buyer_payout.to_canonical(),
            "seller_payout": self.seller_payout.to_canonical(),
            "amount": self.amount,
            "fee_policy": self.fee_policy.to_canonical(),
            "view_key_policy": self.view_key_policy.to_canonical(),
            "refund_mode": self.refund_mode.value,
            "unlock_time": self.unlock_time,
            "unlock_unit": None if self.unlock_unit is None else self.unlock_unit.value,
        }


__all__ = [
    "MoneroAsset",
    "MoneroFeePolicy",
    "MoneroPayout",
    "MoneroRefundMode",
    "MoneroTerms",
    "MoneroUnlockUnit",
    "MoneroViewKeyPolicy",
]
