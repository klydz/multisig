from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ..core.codec import canonical_json
from ..core.errors import DependencyError, SignatureError, ValidationError
from ..core.ids import EscrowId, ProposalId, SignerId
from ..core.validation import (
    require_bytes,
    require_hash,
    require_int,
    require_sequence,
    require_str,
)
from .addresses import MoneroChain
from .keys import MoneroApprovalKey

_DOMAIN = "multisig_escrow.monero.approval.v1"
_MAX_UINT64 = (1 << 64) - 1


@dataclass(frozen=True, slots=True)
class MoneroApprovalContext:
    chain: MoneroChain
    escrow_id: EscrowId
    terms_hash: bytes
    proposal_id: ProposalId
    payload_hash: bytes
    key_image: bytes
    unlock_time: int | None
    plan_key_images: tuple[bytes, ...] = ()
    adapter_id: str = "monero"
    adapter_version: str = "3.0"

    def __post_init__(self) -> None:
        if not isinstance(self.chain, MoneroChain):
            raise ValidationError("approval chain")
        if not isinstance(self.escrow_id, EscrowId):
            raise ValidationError("approval escrow")
        if not isinstance(self.proposal_id, ProposalId):
            raise ValidationError("approval proposal")
        object.__setattr__(self, "terms_hash", require_hash(self.terms_hash, "terms hash"))
        object.__setattr__(self, "payload_hash", require_hash(self.payload_hash, "payload hash"))
        key_image = require_hash(self.key_image, "key image")
        if key_image == b"\x00" * 32:
            raise ValidationError("approval key image zero")
        object.__setattr__(self, "key_image", key_image)
        if self.unlock_time is not None:
            object.__setattr__(
                self,
                "unlock_time",
                require_int(self.unlock_time, "unlock time", 0, _MAX_UINT64),
            )
        raw = require_sequence(self.plan_key_images, "plan key images", 0, 16)
        images = tuple(require_hash(item, "plan key image") for item in raw)
        if len(set(images)) != len(images):
            raise ValidationError("plan key image duplicate")
        if images and key_image not in images:
            raise ValidationError("key image plan")
        object.__setattr__(self, "plan_key_images", images)
        object.__setattr__(
            self,
            "adapter_id",
            require_str(self.adapter_id, "adapter id", 1, 64, True),
        )
        object.__setattr__(
            self,
            "adapter_version",
            require_str(self.adapter_version, "adapter version", 1, 64, True),
        )

    def body(self) -> dict[str, object]:
        return {
            "domain": _DOMAIN,
            "chain": self.chain.to_canonical(),
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
            "escrow_id": self.escrow_id.to_hex(),
            "terms_hash": self.terms_hash.hex(),
            "proposal_id": self.proposal_id.to_hex(),
            "payload_hash": self.payload_hash.hex(),
            "key_image": self.key_image.hex(),
            "unlock_time": self.unlock_time,
        }

    def message(self) -> bytes:
        return canonical_json(self.body()).encode("utf-8")

    def digest(self) -> bytes:
        return hashlib.sha256(self.message()).digest()


@dataclass(frozen=True, slots=True)
class MoneroApproval:
    signer_id: SignerId
    key_id: str
    signature: bytes
    key_image: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.signer_id, SignerId):
            raise ValidationError("approval signer")
        object.__setattr__(
            self,
            "key_id",
            require_str(self.key_id, "approval key id", 1, 64, True),
        )
        object.__setattr__(
            self,
            "signature",
            require_bytes(self.signature, "approval signature", 64),
        )
        key_image = require_hash(self.key_image, "key image")
        if key_image == b"\x00" * 32:
            raise ValidationError("approval key image zero")
        object.__setattr__(self, "key_image", key_image)


def verify_approval(
    approval: MoneroApproval,
    key: MoneroApprovalKey,
    context: MoneroApprovalContext,
) -> None:
    if not isinstance(approval, MoneroApproval):
        raise ValidationError("approval")
    if not isinstance(key, MoneroApprovalKey):
        raise ValidationError("approval key")
    if not isinstance(context, MoneroApprovalContext):
        raise ValidationError("approval context")
    if approval.key_image != context.key_image:
        raise SignatureError("approval key image")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise DependencyError("cryptography") from exc
    public = Ed25519PublicKey.from_public_bytes(key.value)
    try:
        public.verify(approval.signature, context.digest())
    except InvalidSignature as exc:
        raise SignatureError("approval signature") from exc


__all__ = [
    "MoneroApproval",
    "MoneroApprovalContext",
    "verify_approval",
]
