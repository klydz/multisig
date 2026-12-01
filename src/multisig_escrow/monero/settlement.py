from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from ..core.errors import ValidationError
from ..core.ids import SignerId
from ..core.validation import require_bytes, require_hash, require_int, require_sequence
from .key_images import MoneroKeyImage
from .terms import MoneroPayout


@dataclass(frozen=True, slots=True)
class MoneroOutputBinding:
    output_key: bytes
    commitment: bytes

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "output_key",
            require_bytes(self.output_key, "output key", 32),
        )
        object.__setattr__(
            self,
            "commitment",
            require_bytes(self.commitment, "commitment", 32),
        )

    def to_canonical(self) -> dict[str, object]:
        return {
            "output_key": self.output_key.hex(),
            "commitment": self.commitment.hex(),
        }


@dataclass(frozen=True, slots=True)
class MoneroOutput:
    payout: MoneroPayout
    amount: int

    def __post_init__(self) -> None:
        if not isinstance(self.payout, MoneroPayout):
            raise ValidationError("monero output payout")
        object.__setattr__(
            self,
            "amount",
            require_int(self.amount, "output amount", 1, (1 << 64) - 1),
        )

    def to_canonical(self) -> dict[str, object]:
        return {"payout": self.payout.to_canonical(), "amount": self.amount}


@dataclass(frozen=True, slots=True)
class MoneroSettlementPlan:
    unsigned_tx_set_hash: bytes
    outputs: tuple[MoneroOutput, ...]
    fee: int
    unlock_time: int
    key_images: tuple[MoneroKeyImage, ...]
    ring_context_hash: bytes
    output_bindings: tuple[MoneroOutputBinding, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "unsigned_tx_set_hash",
            require_hash(self.unsigned_tx_set_hash, "unsigned tx hash"),
        )
        raw_outputs = require_sequence(self.outputs, "outputs", 1, 4)
        if any(not isinstance(item, MoneroOutput) for item in raw_outputs):
            raise ValidationError("monero output")
        object.__setattr__(self, "outputs", tuple(raw_outputs))
        object.__setattr__(
            self,
            "fee",
            require_int(self.fee, "fee", 0, (1 << 64) - 1),
        )
        object.__setattr__(
            self,
            "unlock_time",
            require_int(self.unlock_time, "unlock time", 0, (1 << 64) - 1),
        )
        raw_images = require_sequence(self.key_images, "key images", 1, 16)
        if any(not isinstance(item, MoneroKeyImage) for item in raw_images):
            raise ValidationError("key image")
        images = cast(tuple[MoneroKeyImage, ...], raw_images)
        if len({item.key_image for item in images}) != len(images):
            raise ValidationError("key image duplicate")
        object.__setattr__(self, "key_images", images)
        object.__setattr__(
            self,
            "ring_context_hash",
            require_hash(self.ring_context_hash, "ring context hash"),
        )
        raw_bindings = require_sequence(self.output_bindings, "output bindings", 0, 4)
        if any(not isinstance(item, MoneroOutputBinding) for item in raw_bindings):
            raise ValidationError("output binding")
        bindings = cast(tuple[MoneroOutputBinding, ...], raw_bindings)
        if bindings and len(bindings) != len(raw_outputs):
            raise ValidationError("output binding count")
        object.__setattr__(self, "output_bindings", bindings)

    def to_canonical(self) -> dict[str, object]:
        return {
            "unsigned_tx_set_hash": self.unsigned_tx_set_hash.hex(),
            "outputs": [item.to_canonical() for item in self.outputs],
            "fee": self.fee,
            "unlock_time": self.unlock_time,
            "key_images": [item.to_canonical() for item in self.key_images],
            "ring_context_hash": self.ring_context_hash.hex(),
            "output_bindings": [item.to_canonical() for item in self.output_bindings],
        }


@dataclass(frozen=True, slots=True)
class MoneroSignedOutput:
    payout: MoneroPayout
    amount: int
    output_key: bytes
    commitment: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.payout, MoneroPayout):
            raise ValidationError("signed payout")
        object.__setattr__(
            self,
            "amount",
            require_int(self.amount, "signed amount", 1, (1 << 64) - 1),
        )
        object.__setattr__(
            self,
            "output_key",
            require_bytes(self.output_key, "output key", 32),
        )
        object.__setattr__(
            self,
            "commitment",
            require_bytes(self.commitment, "commitment", 32),
        )

    def to_canonical(self) -> dict[str, object]:
        return {
            "payout": self.payout.to_canonical(),
            "amount": self.amount,
            "output_key": self.output_key.hex(),
            "commitment": self.commitment.hex(),
        }


@dataclass(frozen=True, slots=True)
class MoneroSignedTxSet:
    raw: bytes
    txid: bytes
    key_images: tuple[MoneroKeyImage, ...]
    unlock_time: int = 0
    fee: int = 0
    outputs: tuple[MoneroSignedOutput, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "raw",
            require_bytes(self.raw, "signed tx set", minimum=1, maximum=4 * 1024 * 1024),
        )
        object.__setattr__(self, "txid", require_hash(self.txid, "txid"))
        raw_images = require_sequence(self.key_images, "key images", 1, 16)
        if any(not isinstance(item, MoneroKeyImage) for item in raw_images):
            raise ValidationError("key image")
        images = cast(tuple[MoneroKeyImage, ...], raw_images)
        if len({item.key_image for item in images}) != len(images):
            raise ValidationError("key image duplicate")
        object.__setattr__(self, "key_images", images)
        object.__setattr__(
            self,
            "unlock_time",
            require_int(self.unlock_time, "unlock time", 0, (1 << 64) - 1),
        )
        object.__setattr__(
            self,
            "fee",
            require_int(self.fee, "fee", 0, (1 << 64) - 1),
        )
        raw_outputs = require_sequence(self.outputs, "signed outputs", 0, 4)
        if any(not isinstance(item, MoneroSignedOutput) for item in raw_outputs):
            raise ValidationError("signed output")
        object.__setattr__(self, "outputs", tuple(raw_outputs))

    def to_canonical(self) -> dict[str, object]:
        return {
            "raw": self.raw.hex(),
            "txid": self.txid.hex(),
            "key_images": [item.to_canonical() for item in self.key_images],
            "unlock_time": self.unlock_time,
            "fee": self.fee,
            "outputs": [item.to_canonical() for item in self.outputs],
        }


@dataclass(frozen=True, slots=True)
class MoneroRefundAcknowledgement:
    seller_id: SignerId
    refund_hash: bytes
    key_image: bytes
    fee: int
    unlock_time: int
    signature: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.seller_id, SignerId):
            raise ValidationError("seller id")
        object.__setattr__(self, "refund_hash", require_hash(self.refund_hash, "refund hash"))
        object.__setattr__(self, "key_image", require_hash(self.key_image, "key image"))
        object.__setattr__(
            self,
            "fee",
            require_int(self.fee, "fee", 0, (1 << 64) - 1),
        )
        object.__setattr__(
            self,
            "unlock_time",
            require_int(self.unlock_time, "unlock time", 1, (1 << 64) - 1),
        )
        object.__setattr__(
            self,
            "signature",
            require_bytes(self.signature, "ack signature", 64),
        )

    def to_canonical(self) -> dict[str, object]:
        return {
            "seller_id": self.seller_id.value,
            "refund_hash": self.refund_hash.hex(),
            "key_image": self.key_image.hex(),
            "fee": self.fee,
            "unlock_time": self.unlock_time,
            "signature": self.signature.hex(),
        }


@dataclass(frozen=True, slots=True)
class MoneroFinalizedSettlement:
    signed_tx_set: MoneroSignedTxSet
    txid: bytes
    key_images: tuple[MoneroKeyImage, ...]
    fee: int
    unlock_time: int

    def __post_init__(self) -> None:
        if not isinstance(self.signed_tx_set, MoneroSignedTxSet):
            raise ValidationError("signed tx set")
        txid = require_hash(self.txid, "txid")
        if txid != self.signed_tx_set.txid:
            raise ValidationError("final txid")
        object.__setattr__(self, "txid", txid)
        raw_images = require_sequence(self.key_images, "key images", 1, 16)
        if any(not isinstance(item, MoneroKeyImage) for item in raw_images):
            raise ValidationError("key image")
        images = cast(tuple[MoneroKeyImage, ...], raw_images)
        expected_images = sorted(
            item.key_image for item in self.signed_tx_set.key_images
        )
        actual_images = sorted(item.key_image for item in images)
        if len(actual_images) != len(expected_images) or actual_images != expected_images:
            raise ValidationError("final key image")
        object.__setattr__(self, "key_images", images)
        object.__setattr__(
            self,
            "fee",
            require_int(self.fee, "fee", 0, (1 << 64) - 1),
        )
        object.__setattr__(
            self,
            "unlock_time",
            require_int(self.unlock_time, "unlock time", 0, (1 << 64) - 1),
        )
        if self.fee != self.signed_tx_set.fee:
            raise ValidationError("final fee")
        if self.unlock_time != self.signed_tx_set.unlock_time:
            raise ValidationError("final unlock")

    def to_canonical(self) -> dict[str, object]:
        return {
            "signed_tx_set": self.signed_tx_set.to_canonical(),
            "txid": self.txid.hex(),
            "key_images": [item.to_canonical() for item in self.key_images],
            "fee": self.fee,
            "unlock_time": self.unlock_time,
        }


__all__ = [
    "MoneroFinalizedSettlement",
    "MoneroOutput",
    "MoneroOutputBinding",
    "MoneroRefundAcknowledgement",
    "MoneroSettlementPlan",
    "MoneroSignedOutput",
    "MoneroSignedTxSet",
]
