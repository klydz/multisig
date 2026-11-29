from __future__ import annotations

from dataclasses import dataclass

from ..core.amounts import MAX_UINT256
from ..core.errors import ValidationError
from ..core.validation import require_int, require_str
from .addresses import EvmAddress

_DECIMALS_MAX = 255
_SYMBOL_MAX = 32


def _chain_id(value: object) -> int:
    return require_int(value, "chain id", 1, MAX_UINT256)


def _symbol(value: object) -> str:
    return require_str(value, "symbol", 1, _SYMBOL_MAX, True)


def _decimals(value: object) -> int:
    return require_int(value, "decimals", 0, _DECIMALS_MAX)


@dataclass(frozen=True, slots=True)
class NativeAsset:
    chain_id: int
    symbol: str = "ETH"
    decimals: int = 18

    def __post_init__(self) -> None:
        object.__setattr__(self, "chain_id", _chain_id(self.chain_id))
        object.__setattr__(self, "symbol", _symbol(self.symbol))
        object.__setattr__(self, "decimals", _decimals(self.decimals))

    def validate_amount(self, amount: int) -> None:
        require_int(amount, "amount", 1, MAX_UINT256)

    def to_canonical(self) -> dict[str, object]:
        return {
            "chain_id": self.chain_id,
            "symbol": self.symbol,
            "decimals": self.decimals,
        }


@dataclass(frozen=True, slots=True)
class Erc20Asset:
    chain_id: int
    address: EvmAddress
    symbol: str
    decimals: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "chain_id", _chain_id(self.chain_id))
        if not isinstance(self.address, EvmAddress):
            raise ValidationError("token address")
        if self.address.is_zero():
            raise ValidationError("token zero")
        object.__setattr__(self, "symbol", _symbol(self.symbol))
        object.__setattr__(self, "decimals", _decimals(self.decimals))

    def validate_amount(self, amount: int) -> None:
        require_int(amount, "amount", 1, MAX_UINT256)

    def to_canonical(self) -> dict[str, object]:
        return {
            "chain_id": self.chain_id,
            "address": self.address.to_canonical(),
            "symbol": self.symbol,
            "decimals": self.decimals,
        }


__all__ = ["Erc20Asset", "NativeAsset"]
