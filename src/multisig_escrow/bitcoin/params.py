from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..core.errors import ValidationError
from ..core.validation import require_int, require_sequence, require_str
from ..fsm.states import SettlementPath
from .funding import BtcUtxo
from .timelock import TimelockMaturity


class PsbtSigner(Protocol):
    def sign_psbt(self, psbt_base64: str) -> str: ...


@dataclass(frozen=True, slots=True)
class PsbtApproval:
    psbt_base64: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "psbt_base64",
            require_str(self.psbt_base64, "psbt", 1, 1024 * 1024),
        )


@dataclass(frozen=True, slots=True)
class BtcReleaseParams:
    utxos: tuple[BtcUtxo, ...]
    fee: int

    def __post_init__(self) -> None:
        items = require_sequence(self.utxos, "utxos", 1, 100)
        if any(not isinstance(item, BtcUtxo) for item in items):
            raise ValidationError("utxo")
        require_int(self.fee, "fee", 0, (1 << 64) - 1)
        object.__setattr__(self, "utxos", tuple(items))


@dataclass(frozen=True, slots=True)
class BtcRefundParams:
    utxos: tuple[BtcUtxo, ...]
    fee: int
    path: SettlementPath = SettlementPath.PRIMARY
    maturity: TimelockMaturity | None = None

    def __post_init__(self) -> None:
        items = require_sequence(self.utxos, "utxos", 1, 100)
        if any(not isinstance(item, BtcUtxo) for item in items):
            raise ValidationError("utxo")
        require_int(self.fee, "fee", 0, (1 << 64) - 1)
        if not isinstance(self.path, SettlementPath):
            raise ValidationError("path")
        if self.maturity is not None and not isinstance(self.maturity, TimelockMaturity):
            raise ValidationError("maturity")
        object.__setattr__(self, "utxos", tuple(items))


__all__ = [
    "BtcRefundParams",
    "BtcReleaseParams",
    "PsbtApproval",
    "PsbtSigner",
]
