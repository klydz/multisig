from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from ..core.errors import ValidationError
from ..core.roles import Role
from ..core.validation import require_hash, require_int, require_sequence
from .addresses import MoneroAddress
from .keys import MoneroSigner


@dataclass(frozen=True, slots=True)
class MoneroMultisigDescriptor:
    address: MoneroAddress
    signers: tuple[MoneroSigner, ...]
    threshold: int
    ring_size: int
    wallet_identity_hash: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.address, MoneroAddress):
            raise ValidationError("monero address")
        raw_signers = require_sequence(self.signers, "monero signers", 3, 3)
        if any(not isinstance(signer, MoneroSigner) for signer in raw_signers):
            raise ValidationError("monero signer")
        signers = cast(tuple[MoneroSigner, ...], raw_signers)
        threshold = require_int(self.threshold, "monero threshold", 2, 2)
        ring_size = require_int(self.ring_size, "ring size", 16, 16)
        identity = require_hash(self.wallet_identity_hash, "wallet identity")
        roles = {signer.role for signer in signers}
        if roles != {Role.BUYER, Role.SELLER, Role.ARBITER}:
            raise ValidationError("monero roles")
        if len({signer.signer_id.value for signer in signers}) != 3:
            raise ValidationError("monero signer duplicate")
        if len({signer.public_spend_key for signer in signers}) != 3:
            raise ValidationError("monero spend duplicate")
        if len({signer.approval_key.value for signer in signers}) != 3:
            raise ValidationError("monero approval duplicate")
        object.__setattr__(self, "signers", signers)
        object.__setattr__(self, "threshold", threshold)
        object.__setattr__(self, "ring_size", ring_size)
        object.__setattr__(self, "wallet_identity_hash", identity)

    def to_canonical(self) -> dict[str, object]:
        return {
            "address": self.address.to_canonical(),
            "signers": [signer.to_canonical() for signer in self.signers],
            "threshold": self.threshold,
            "ring_size": self.ring_size,
            "wallet_identity_hash": self.wallet_identity_hash.hex(),
        }


__all__ = ["MoneroMultisigDescriptor"]
