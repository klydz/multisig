from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ..core.codec import canonical_json
from ..core.errors import DependencyError, SignatureError, ValidationError
from ..core.ids import EscrowId, SignerId
from ..core.validation import require_hash, require_int, require_str
from .addresses import MoneroChain
from .keys import MoneroApprovalKey
from .settlement import MoneroRefundAcknowledgement

_DOMAIN = "multisig_escrow.monero.refund_ack.v1"
_MAX_UINT64 = (1 << 64) - 1


@dataclass(frozen=True, slots=True)
class MoneroRefundAcknowledgementContext:
    chain: MoneroChain
    escrow_id: EscrowId
    terms_hash: bytes
    refund_hash: bytes
    key_image: bytes
    fee: int
    unlock_time: int
    seller_id: SignerId
    adapter_id: str = "monero"
    adapter_version: str = "3.0"

    def __post_init__(self) -> None:
        if not isinstance(self.chain, MoneroChain):
            raise ValidationError("refund chain")
        if not isinstance(self.escrow_id, EscrowId):
            raise ValidationError("refund escrow")
        if not isinstance(self.seller_id, SignerId):
            raise ValidationError("refund seller")
        object.__setattr__(self, "terms_hash", require_hash(self.terms_hash, "terms hash"))
        object.__setattr__(self, "refund_hash", require_hash(self.refund_hash, "refund hash"))
        key_image = require_hash(self.key_image, "key image")
        if key_image == b"\x00" * 32:
            raise ValidationError("refund key image zero")
        object.__setattr__(self, "key_image", key_image)
        object.__setattr__(
            self,
            "fee",
            require_int(self.fee, "fee", 0, _MAX_UINT64),
        )
        object.__setattr__(
            self,
            "unlock_time",
            require_int(self.unlock_time, "unlock time", 1, _MAX_UINT64),
        )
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
            "refund_hash": self.refund_hash.hex(),
            "key_image": self.key_image.hex(),
            "fee": self.fee,
            "unlock_time": self.unlock_time,
            "seller_id": self.seller_id.value,
        }

    def message(self) -> bytes:
        return canonical_json(self.body()).encode("utf-8")

    def digest(self) -> bytes:
        return hashlib.sha256(self.message()).digest()


def verify_refund_acknowledgement(
    acknowledgement: MoneroRefundAcknowledgement,
    key: MoneroApprovalKey,
    context: MoneroRefundAcknowledgementContext,
) -> None:
    if not isinstance(acknowledgement, MoneroRefundAcknowledgement):
        raise ValidationError("refund acknowledgement")
    if not isinstance(key, MoneroApprovalKey):
        raise ValidationError("refund key")
    if not isinstance(context, MoneroRefundAcknowledgementContext):
        raise ValidationError("refund context")
    if acknowledgement.seller_id != context.seller_id:
        raise SignatureError("refund seller")
    if acknowledgement.key_image != context.key_image:
        raise SignatureError("refund key image")
    if acknowledgement.refund_hash != context.refund_hash:
        raise SignatureError("refund hash")
    if acknowledgement.fee != context.fee:
        raise SignatureError("refund fee")
    if acknowledgement.unlock_time != context.unlock_time:
        raise SignatureError("refund unlock")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise DependencyError("cryptography") from exc
    public = Ed25519PublicKey.from_public_bytes(key.value)
    try:
        public.verify(acknowledgement.signature, context.digest())
    except InvalidSignature as exc:
        raise SignatureError("refund signature") from exc


__all__ = [
    "MoneroRefundAcknowledgementContext",
    "verify_refund_acknowledgement",
]
