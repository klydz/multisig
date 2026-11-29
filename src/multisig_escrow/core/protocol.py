from __future__ import annotations

from typing import Protocol

from .capabilities import ChainFamily


class Canonical(Protocol):
    def to_canonical(self) -> object: ...


class ChainRef(Canonical, Protocol):
    kind: str
    family: ChainFamily


class Asset(Canonical, Protocol):
    symbol: str
    decimals: int

    def validate_amount(self, amount: int) -> None: ...


class Payout(Canonical, Protocol):
    chain: ChainRef

    def display(self) -> str: ...

    def validate(self) -> None: ...


class SignerKey(Canonical, Protocol):
    pass


class ChainReader(Protocol):
    def confirmations(self, txid: bytes) -> int: ...

    def safe_nonce(self, safe: object) -> int: ...

    def safe_owners(self, safe: object) -> tuple[object, ...]: ...

    def safe_threshold(self, safe: object) -> int: ...


__all__ = ["Asset", "Canonical", "ChainReader", "ChainRef", "Payout", "SignerKey"]
