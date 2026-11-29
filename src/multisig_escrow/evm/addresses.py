from __future__ import annotations

from dataclasses import dataclass
from string import hexdigits
from typing import cast

from ..core.errors import DependencyError, ValidationError
from ..core.validation import require_str

try:
    from eth_utils.address import to_checksum_address
except ImportError as exc:
    raise DependencyError("eth-utils") from exc

_HEX = frozenset(hexdigits)
_ZERO = "0x" + "00" * 20


@dataclass(frozen=True, slots=True)
class EvmAddress:
    value: str

    def __post_init__(self) -> None:
        text = require_str(self.value, "address", 42, 42, True)
        if not text.startswith("0x"):
            raise ValidationError("address prefix")
        body = text[2:]
        if not body or any(char not in _HEX for char in body):
            raise ValidationError("address hex")
        try:
            checksum = cast(str, to_checksum_address(text))
        except Exception as exc:
            raise ValidationError("address checksum") from exc
        if body == body.lower() or body == body.upper():
            normalized = checksum
        elif text != checksum:
            raise ValidationError("address checksum")
        else:
            normalized = text
        object.__setattr__(self, "value", normalized)

    @classmethod
    def parse(cls, value: str) -> EvmAddress:
        return cls(value)

    @classmethod
    def zero(cls) -> EvmAddress:
        return cls(_ZERO)

    def checksum(self) -> str:
        try:
            return cast(str, to_checksum_address(self.value))
        except Exception as exc:
            raise ValidationError("address checksum") from exc

    def to_bytes(self) -> bytes:
        return bytes.fromhex(self.value[2:])

    def is_zero(self) -> bool:
        return self.value == _ZERO

    def display(self) -> str:
        return self.value

    def to_canonical(self) -> str:
        return self.value

    def __str__(self) -> str:
        return self.value


__all__ = ["EvmAddress"]
