from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from ..core.errors import ValidationError
from ..core.validation import require_hash, require_int, require_sequence
from .key_images import MoneroKeyImage
from .settlement import MoneroOutputBinding


@dataclass(frozen=True, slots=True)
class _MoneroParams:
    key_images: tuple[MoneroKeyImage, ...]
    fee: int
    ring_context_hash: bytes
    unsigned_tx_set_hash: bytes
    change: int = 0
    output_bindings: tuple[MoneroOutputBinding, ...] = ()

    def __post_init__(self) -> None:
        _validate(self)


@dataclass(frozen=True, slots=True)
class MoneroReleaseParams(_MoneroParams):
    pass


@dataclass(frozen=True, slots=True)
class MoneroRefundParams(_MoneroParams):
    pass


def _validate(value: _MoneroParams) -> None:
    raw = require_sequence(value.key_images, "key images", 1, 16)
    if any(not isinstance(item, MoneroKeyImage) for item in raw):
        raise ValidationError("key image")
    images = cast(tuple[MoneroKeyImage, ...], raw)
    if len({item.key_image for item in images}) != len(images):
        raise ValidationError("key image duplicate")
    object.__setattr__(value, "key_images", images)
    object.__setattr__(
        value,
        "fee",
        require_int(value.fee, "fee", 0, (1 << 64) - 1),
    )
    object.__setattr__(
        value,
        "change",
        require_int(value.change, "change", 0, (1 << 64) - 1),
    )
    object.__setattr__(
        value,
        "ring_context_hash",
        require_hash(value.ring_context_hash, "ring context hash"),
    )
    object.__setattr__(
        value,
        "unsigned_tx_set_hash",
        require_hash(value.unsigned_tx_set_hash, "unsigned tx hash"),
    )
    raw_bindings = require_sequence(value.output_bindings, "output bindings", 0, 4)
    if any(not isinstance(item, MoneroOutputBinding) for item in raw_bindings):
        raise ValidationError("output binding")
    bindings = cast(tuple[MoneroOutputBinding, ...], raw_bindings)
    if bindings:
        expected = 2 if value.change else 1
        if len(bindings) != expected:
            raise ValidationError("output binding count")
        pairs = {(item.output_key, item.commitment) for item in bindings}
        if len(pairs) != len(bindings):
            raise ValidationError("output binding duplicate")
    object.__setattr__(value, "output_bindings", bindings)


__all__ = ["MoneroRefundParams", "MoneroReleaseParams"]
