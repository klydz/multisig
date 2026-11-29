from __future__ import annotations

from dataclasses import dataclass

from ..core.errors import ValidationError
from ..core.validation import require_hash, require_int


@dataclass(frozen=True, slots=True)
class MoneroKeyImage:
    key_image: bytes
    txid: bytes
    output_index: int
    ring_size: int
    unsigned_tx_hash: bytes

    def __post_init__(self) -> None:
        key_image = require_hash(self.key_image, "key image")
        if key_image == b"\x00" * 32:
            raise ValidationError("key image zero")
        object.__setattr__(self, "key_image", key_image)
        object.__setattr__(self, "txid", require_hash(self.txid, "txid"))
        object.__setattr__(
            self,
            "output_index",
            require_int(self.output_index, "output index", 0, (1 << 32) - 1),
        )
        object.__setattr__(
            self,
            "ring_size",
            require_int(self.ring_size, "ring size", 16, 16),
        )
        object.__setattr__(
            self,
            "unsigned_tx_hash",
            require_hash(self.unsigned_tx_hash, "unsigned tx hash"),
        )

    def to_canonical(self) -> dict[str, object]:
        return {
            "key_image": self.key_image.hex(),
            "txid": self.txid.hex(),
            "output_index": self.output_index,
            "ring_size": self.ring_size,
            "unsigned_tx_hash": self.unsigned_tx_hash.hex(),
        }


__all__ = ["MoneroKeyImage"]
