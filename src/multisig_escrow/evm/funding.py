from __future__ import annotations

from dataclasses import dataclass

from ..core.amounts import MAX_UINT256
from ..core.errors import ValidationError
from ..core.validation import require_hash, require_int
from .addresses import EvmAddress
from .assets import Erc20Asset, NativeAsset

FundingAsset = NativeAsset | Erc20Asset


def _asset(value: object, chain_id: int) -> FundingAsset:
    if not isinstance(value, (NativeAsset, Erc20Asset)):
        raise ValidationError("funding asset")
    if value.chain_id != chain_id:
        raise ValidationError("funding asset chain")
    return value


@dataclass(frozen=True, slots=True)
class SafeFundingTarget:
    safe: EvmAddress
    chain_id: int
    asset: FundingAsset
    amount: int
    confirmations: int

    def __post_init__(self) -> None:
        if not isinstance(self.safe, EvmAddress):
            raise ValidationError("safe")
        if self.safe.is_zero():
            raise ValidationError("safe zero")
        chain_id = require_int(self.chain_id, "chain id", 1, MAX_UINT256)
        object.__setattr__(self, "asset", _asset(self.asset, chain_id))
        require_int(self.amount, "amount", 1, MAX_UINT256)
        require_int(self.confirmations, "confirmations", 1, (1 << 32) - 1)

    @property
    def address(self) -> str:
        return self.safe.value

    def to_canonical(self) -> dict[str, object]:
        return {
            "safe": self.safe.to_canonical(),
            "chain_id": self.chain_id,
            "asset": self.asset.to_canonical(),
            "amount": self.amount,
            "confirmations": self.confirmations,
        }


@dataclass(frozen=True, slots=True)
class SafeFundingEvidence:
    safe: EvmAddress
    chain_id: int
    asset: FundingAsset
    txid: bytes
    amount: int
    confirmations: int
    block_height: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.safe, EvmAddress):
            raise ValidationError("safe")
        if self.safe.is_zero():
            raise ValidationError("safe zero")
        chain_id = require_int(self.chain_id, "chain id", 1, MAX_UINT256)
        object.__setattr__(self, "asset", _asset(self.asset, chain_id))
        require_hash(self.txid, "txid")
        require_int(self.amount, "amount", 1, MAX_UINT256)
        require_int(self.confirmations, "confirmations", 0, (1 << 32) - 1)
        if self.block_height is not None:
            require_int(self.block_height, "block height", 0, (1 << 32) - 1)

    def to_canonical(self) -> dict[str, object]:
        return {
            "safe": self.safe.to_canonical(),
            "chain_id": self.chain_id,
            "asset": self.asset.to_canonical(),
            "txid": self.txid.hex(),
            "amount": self.amount,
            "confirmations": self.confirmations,
            "block_height": self.block_height,
        }


__all__ = ["SafeFundingEvidence", "SafeFundingTarget"]
