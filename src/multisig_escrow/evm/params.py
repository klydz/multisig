from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..core.amounts import MAX_UINT256
from ..core.validation import require_int


class DigestSigner(Protocol):
    def sign_digest(self, digest: bytes) -> bytes: ...


@dataclass(frozen=True, slots=True)
class EvmReleaseParams:
    nonce: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "nonce",
            require_int(self.nonce, "nonce", 0, MAX_UINT256),
        )


@dataclass(frozen=True, slots=True)
class EvmRefundParams:
    nonce: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "nonce",
            require_int(self.nonce, "nonce", 0, MAX_UINT256),
        )


__all__ = ["DigestSigner", "EvmRefundParams", "EvmReleaseParams"]
