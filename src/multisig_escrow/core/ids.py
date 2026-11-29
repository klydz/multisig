from __future__ import annotations

import secrets
from dataclasses import dataclass

from .validation import require_bytes, require_hex, require_identifier


@dataclass(frozen=True, slots=True)
class EscrowId:
    value: bytes

    def __post_init__(self) -> None:
        require_bytes(self.value, "escrow id", 32)

    @classmethod
    def generate(cls) -> EscrowId:
        return cls(secrets.token_bytes(32))

    @classmethod
    def from_hex(cls, value: str) -> EscrowId:
        text = require_hex(value, "escrow id", 64)
        return cls(bytes.fromhex(text))

    def to_hex(self) -> str:
        return self.value.hex()


@dataclass(frozen=True, slots=True)
class SignerId:
    value: str

    def __post_init__(self) -> None:
        require_identifier(self.value, "signer id")

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class ProposalId:
    value: bytes

    def __post_init__(self) -> None:
        require_bytes(self.value, "proposal id", 32)

    @classmethod
    def from_hex(cls, value: str) -> ProposalId:
        text = require_hex(value, "proposal id", 64)
        return cls(bytes.fromhex(text))

    def to_hex(self) -> str:
        return self.value.hex()


__all__ = ["EscrowId", "ProposalId", "SignerId"]
