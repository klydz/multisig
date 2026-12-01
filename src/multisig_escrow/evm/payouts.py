from __future__ import annotations

from dataclasses import dataclass

from ..core.amounts import MAX_UINT256
from ..core.errors import ValidationError
from ..core.validation import require_int
from .addresses import EvmAddress


@dataclass(frozen=True, slots=True, eq=False)
class _PayoutChain:
    chain_id: int

    @property
    def kind(self) -> str:
        return "evm"

    def to_canonical(self) -> dict[str, object]:
        return {"kind": self.kind, "chain_id": self.chain_id}

    def __eq__(self, other: object) -> bool:
        if isinstance(other, _PayoutChain):
            return self.chain_id == other.chain_id
        return (
            getattr(other, "kind", None) == self.kind
            and getattr(other, "chain_id", None) == self.chain_id
        )

    def __hash__(self) -> int:
        return hash((self.kind, self.chain_id))


@dataclass(frozen=True, slots=True)
class EvmPayout:
    address: EvmAddress
    chain_id: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.address, EvmAddress):
            raise ValidationError("payout address")
        if self.address.is_zero():
            raise ValidationError("payout zero")
        object.__setattr__(
            self,
            "chain_id",
            require_int(self.chain_id, "chain id", 1, MAX_UINT256),
        )

    @classmethod
    def from_chain(cls, address: EvmAddress, chain_id: int) -> EvmPayout:
        return cls(address, chain_id)

    @property
    def chain(self) -> _PayoutChain:
        return _PayoutChain(self.chain_id)

    def display(self) -> str:
        return self.address.value

    def validate(self) -> None:
        if self.address.is_zero():
            raise ValidationError("payout zero")

    def to_canonical(self) -> dict[str, object]:
        return {"address": self.address.value, "chain_id": self.chain_id}


__all__ = ["EvmPayout"]
