from __future__ import annotations

from .errors import ValidationError
from .protocol import Asset
from .validation import require_int

MAX_UINT256 = (1 << 256) - 1
MAX_BTC_SATS = 2_100_000_000_000_000


def validate_amount(value: object, asset: Asset) -> int:
    amount = require_int(value, "amount", 1, MAX_UINT256)
    try:
        asset.validate_amount(amount)
    except Exception as exc:
        raise ValidationError("asset amount") from exc
    return amount


def validate_overfunding(value: object) -> int:
    return require_int(value, "overfunding", 0, MAX_UINT256)


__all__ = ["MAX_BTC_SATS", "MAX_UINT256", "validate_amount", "validate_overfunding"]
