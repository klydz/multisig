from __future__ import annotations

import re
from collections.abc import Sequence

from .errors import CodecError, ValidationError

_ID = re.compile(r"[a-z0-9_]{1,32}")


def require_int(
    value: object,
    field: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if type(value) is not int:
        raise ValidationError(f"{field} int")
    if minimum is not None and value < minimum:
        raise ValidationError(f"{field} low")
    if maximum is not None and value > maximum:
        raise ValidationError(f"{field} high")
    return value


def require_bool(value: object, field: str) -> bool:
    if type(value) is not bool:
        raise ValidationError(f"{field} bool")
    return value


def require_str(
    value: object,
    field: str,
    minimum: int = 0,
    maximum: int = 4096,
    ascii_only: bool = False,
) -> str:
    if type(value) is not str:
        raise ValidationError(f"{field} str")
    if not minimum <= len(value) <= maximum:
        raise ValidationError(f"{field} length")
    if ascii_only and not value.isascii():
        raise ValidationError(f"{field} ascii")
    return value


def require_identifier(value: object, field: str) -> str:
    text = require_str(value, field, 1, 32, True)
    if _ID.fullmatch(text) is None:
        raise ValidationError(f"{field} format")
    return text


def require_bytes(
    value: object,
    field: str,
    length: int | None = None,
    minimum: int = 0,
    maximum: int = 4 * 1024 * 1024,
) -> bytes:
    if type(value) is not bytes:
        raise ValidationError(f"{field} bytes")
    if length is not None and len(value) != length:
        raise ValidationError(f"{field} length")
    if not minimum <= len(value) <= maximum:
        raise ValidationError(f"{field} length")
    return value


def require_hash(value: object, field: str) -> bytes:
    return require_bytes(value, field, 32)


def require_sequence(
    value: object,
    field: str,
    minimum: int = 0,
    maximum: int = 1024,
) -> tuple[object, ...]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise ValidationError(f"{field} sequence")
    if not minimum <= len(value) <= maximum:
        raise ValidationError(f"{field} length")
    return tuple(value)


def require_hex(value: object, field: str, length: int) -> str:
    text = require_str(value, field, length, length, True)
    if text != text.lower():
        raise ValidationError(f"{field} lower")
    if any(char not in "0123456789abcdef" for char in text):
        raise ValidationError(f"{field} hex")
    return text


def require_json_depth(value: object, maximum: int = 64) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > maximum:
            raise CodecError("json depth")
        if isinstance(item, dict):
            for key, child in item.items():
                if type(key) is not str:
                    raise CodecError("json key")
                stack.append((child, depth + 1))
        elif isinstance(item, list):
            for child in item:
                stack.append((child, depth + 1))
        elif item is None or type(item) in (bool, int, str):
            continue
        else:
            raise CodecError("json type")


__all__ = [
    "require_bool",
    "require_bytes",
    "require_hash",
    "require_hex",
    "require_identifier",
    "require_int",
    "require_json_depth",
    "require_sequence",
    "require_str",
]
