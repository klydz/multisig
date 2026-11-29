from __future__ import annotations

from dataclasses import dataclass

from ..core.amounts import MAX_BTC_SATS
from ..core.errors import ValidationError
from ..core.validation import require_int, require_str


@dataclass(frozen=True, slots=True)
class BtcAsset:
    symbol: str = "BTC"
    decimals: int = 8

    def __post_init__(self) -> None:
        symbol = require_str(self.symbol, "symbol", 1, 16, True)
        if symbol != "BTC":
            raise ValidationError("symbol")
        require_int(self.decimals, "decimals", 8, 8)
        object.__setattr__(self, "symbol", symbol)

    def validate_amount(self, amount: int) -> None:
        require_int(amount, "amount", 1, MAX_BTC_SATS)

    def to_canonical(self) -> dict[str, object]:
        return {"symbol": self.symbol, "decimals": self.decimals}


__all__ = ["BtcAsset"]
