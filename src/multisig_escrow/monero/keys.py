from __future__ import annotations

from dataclasses import dataclass

from ..core.errors import ValidationError
from ..core.ids import SignerId
from ..core.roles import Role
from ..core.validation import require_bytes


@dataclass(frozen=True, slots=True)
class MoneroApprovalKey:
    value: bytes

    def __post_init__(self) -> None:
        value = require_bytes(self.value, "approval key", 32)
        if value == b"\x00" * 32:
            raise ValidationError("approval key zero")
        object.__setattr__(self, "value", value)

    def to_canonical(self) -> dict[str, object]:
        return {"value": self.value.hex()}


@dataclass(frozen=True, slots=True)
class MoneroSigner:
    signer_id: SignerId
    role: Role
    public_spend_key: bytes
    approval_key: MoneroApprovalKey

    def __post_init__(self) -> None:
        if not isinstance(self.signer_id, SignerId):
            raise ValidationError("signer id")
        if not isinstance(self.role, Role):
            raise ValidationError("signer role")
        key = require_bytes(self.public_spend_key, "public spend key", 32)
        if key == b"\x00" * 32:
            raise ValidationError("public spend key zero")
        if not isinstance(self.approval_key, MoneroApprovalKey):
            raise ValidationError("approval key")
        if self.approval_key.value == key:
            raise ValidationError("approval key spend key")
        object.__setattr__(self, "public_spend_key", key)

    def to_canonical(self) -> dict[str, object]:
        return {
            "signer_id": self.signer_id.value,
            "role": self.role.value,
            "public_spend_key": self.public_spend_key.hex(),
            "approval_key": self.approval_key.to_canonical(),
        }


__all__ = ["MoneroApprovalKey", "MoneroSigner"]
