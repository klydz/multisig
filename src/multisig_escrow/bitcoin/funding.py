from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from ..core.errors import DependencyError, FundingError, ValidationError
from ..core.validation import require_bytes, require_hash, require_int, require_str
from .policy import BitcoinPolicy

try:
    from embit.transaction import Transaction
except ImportError as exc:
    raise DependencyError("embit") from exc


@dataclass(frozen=True, slots=True)
class BitcoinFundingTarget:
    policy: BitcoinPolicy
    address: str
    script_pubkey: bytes
    descriptor: str | None
    amount: int
    confirmations: int
    tolerance: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.policy, BitcoinPolicy):
            raise ValidationError("policy")
        require_str(self.address, "address", 14, 128, True)
        require_bytes(self.script_pubkey, "script pubkey", minimum=1, maximum=10000)
        if self.descriptor is not None:
            require_str(self.descriptor, "descriptor", 1, 100000, True)
        require_int(self.amount, "amount", 1, (1 << 64) - 1)
        require_int(self.confirmations, "confirmations", 1, (1 << 32) - 1)
        require_int(self.tolerance, "tolerance", 0, (1 << 64) - 1)
        if self.address != self.policy.address():
            raise ValidationError("funding address")
        if self.script_pubkey != self.policy.script_pubkey():
            raise ValidationError("funding script")
        if self.descriptor != self.policy.descriptor():
            raise ValidationError("funding descriptor")

    @classmethod
    def from_policy(
        cls,
        policy: BitcoinPolicy,
        amount: int,
        confirmations: int,
        tolerance: int = 0,
    ) -> BitcoinFundingTarget:
        return cls(
            policy=policy,
            address=policy.address(),
            script_pubkey=policy.script_pubkey(),
            descriptor=policy.descriptor(),
            amount=amount,
            confirmations=confirmations,
            tolerance=tolerance,
        )


@dataclass(frozen=True, slots=True)
class BitcoinFundingEvidence:
    raw_tx: bytes
    txid: bytes
    output_index: int
    amount: int
    confirmations: int
    block_height: int | None = None

    def __post_init__(self) -> None:
        require_bytes(self.raw_tx, "raw tx", minimum=1, maximum=4 * 1024 * 1024)
        require_hash(self.txid, "txid")
        require_int(self.output_index, "output index", 0, (1 << 32) - 1)
        require_int(self.amount, "amount", 1, (1 << 64) - 1)
        require_int(self.confirmations, "confirmations", 0, (1 << 32) - 1)
        if self.block_height is not None:
            require_int(self.block_height, "block height", 0, (1 << 32) - 1)


@dataclass(frozen=True, slots=True)
class BtcUtxo:
    txid: bytes
    output_index: int
    amount: int
    script_pubkey: bytes
    confirmations: int
    block_height: int | None = None

    def __post_init__(self) -> None:
        require_hash(self.txid, "txid")
        require_int(self.output_index, "output index", 0, (1 << 32) - 1)
        require_int(self.amount, "amount", 1, (1 << 64) - 1)
        require_bytes(self.script_pubkey, "script pubkey", minimum=1, maximum=10000)
        require_int(self.confirmations, "confirmations", 0, (1 << 32) - 1)
        if self.block_height is not None:
            require_int(self.block_height, "block height", 0, (1 << 32) - 1)

    def to_canonical(self) -> dict[str, object]:
        return {
            "txid": self.txid.hex(),
            "output_index": self.output_index,
            "amount": self.amount,
            "script_pubkey": self.script_pubkey,
            "confirmations": self.confirmations,
            "block_height": self.block_height,
        }


def validate_funding(
    target: BitcoinFundingTarget,
    evidence: BitcoinFundingEvidence,
) -> BtcUtxo:
    if not isinstance(target, BitcoinFundingTarget):
        raise FundingError("target type")
    if not isinstance(evidence, BitcoinFundingEvidence):
        raise FundingError("evidence type")
    try:
        tx = cast(Transaction, Transaction.parse(evidence.raw_tx))
    except Exception as exc:
        raise FundingError("raw tx parse") from exc
    if tx.txid()[::-1] != evidence.txid:
        raise FundingError("txid")
    if evidence.output_index >= len(tx.vout):
        raise FundingError("output index")
    output = tx.vout[evidence.output_index]
    script = cast(bytes, output.script_pubkey.data)
    if script != target.script_pubkey:
        raise FundingError("funding script")
    if output.value != evidence.amount:
        raise FundingError("evidence amount")
    if output.value < target.amount:
        raise FundingError("amount low")
    if output.value > target.amount + target.tolerance:
        raise FundingError("amount high")
    if evidence.confirmations < target.confirmations:
        raise FundingError("confirmations")
    return BtcUtxo(
        txid=evidence.txid,
        output_index=evidence.output_index,
        amount=output.value,
        script_pubkey=script,
        confirmations=evidence.confirmations,
        block_height=evidence.block_height,
    )


__all__ = [
    "BitcoinFundingEvidence",
    "BitcoinFundingTarget",
    "BtcUtxo",
    "validate_funding",
]
