from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import datetime
from enum import Enum, StrEnum

from .errors import CodecError
from .time import require_seconds, to_iso
from .validation import require_json_depth

MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 64


def _float(value: str) -> object:
    raise CodecError("json float")


def _constant(value: str) -> object:
    raise CodecError("json constant")


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise CodecError("json duplicate")
        out[key] = value
    return out


def _json_value(value: object, depth: int = 0) -> object:
    if depth > MAX_DEPTH:
        raise CodecError("json depth")
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        return value
    if type(value) is str:
        return value
    if type(value) is bytes:
        return {"$bytes": value.hex()}
    if isinstance(value, datetime):
        return {"$time": to_iso(require_seconds(value, "time"))}
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, Enum):
        return _json_value(value.value, depth + 1)
    if isinstance(value, Mapping):
        out: dict[str, object] = {}
        for key, child in value.items():
            if type(key) is not str:
                raise CodecError("json key")
            out[key] = _json_value(child, depth + 1)
        return out
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_json_value(child, depth + 1) for child in value]
    method = getattr(value, "to_canonical", None)
    if callable(method):
        return _json_value(method(), depth + 1)
    raise CodecError("json type")


def canonical_json(value: object) -> str:
    text = json.dumps(
        _json_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    if len(text.encode("utf-8")) > MAX_JSON_BYTES:
        raise CodecError("json size")
    return text


def canonical_bytes(value: object) -> bytes:
    return canonical_json(value).encode("utf-8")


def canonical_hash(value: object) -> bytes:
    return hashlib.sha256(canonical_bytes(value)).digest()


def strict_loads(value: str | bytes) -> object:
    if isinstance(value, bytes):
        if len(value) > MAX_JSON_BYTES:
            raise CodecError("json size")
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CodecError("json utf8") from exc
    elif type(value) is str:
        if len(value.encode("utf-8")) > MAX_JSON_BYTES:
            raise CodecError("json size")
        text = value
    else:
        raise CodecError("json input")
    try:
        parsed = json.loads(
            text,
            parse_float=_float,
            parse_constant=_constant,
            object_pairs_hook=_pairs,
        )
    except CodecError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CodecError("json parse") from exc
    require_json_depth(parsed)
    return parsed


__all__ = [
    "MAX_JSON_BYTES",
    "canonical_bytes",
    "canonical_hash",
    "canonical_json",
    "strict_loads",
]
