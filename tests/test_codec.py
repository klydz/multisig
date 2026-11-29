from __future__ import annotations

from datetime import UTC, datetime

import pytest

from multisig_escrow.core import (
    MAX_JSON_BYTES,
    CodecError,
    canonical_bytes,
    canonical_hash,
    canonical_json,
    strict_loads,
)


def test_canonical_json_is_sorted_and_compact() -> None:
    assert canonical_json({"b": 1, "a": [True, None]}) == '{"a":[true,null],"b":1}'


def test_bytes_and_time_are_tagged() -> None:
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    value = canonical_json({"b": b"\x01", "t": stamp})
    assert value == '{"b":{"$bytes":"01"},"t":{"$time":"2026-01-01T00:00:00Z"}}'


def test_hash_is_stable() -> None:
    value = {"b": 1, "a": 2}
    assert canonical_hash(value) == canonical_hash({"a": 2, "b": 1})
    assert len(canonical_hash(value)) == 32
    assert canonical_bytes(value) == b'{"a":2,"b":1}'


def test_strict_loads_rejects_duplicates_and_floats() -> None:
    with pytest.raises(CodecError):
        strict_loads('{"a":1,"a":2}')
    with pytest.raises(CodecError):
        strict_loads('{"a":1.5}')
    with pytest.raises(CodecError):
        strict_loads('{"a":NaN}')
    with pytest.raises(CodecError):
        strict_loads("[" * 70 + "]" * 70)


def test_strict_loads_size() -> None:
    with pytest.raises(CodecError):
        strict_loads(b" " * (MAX_JSON_BYTES + 1))


def test_unsupported_value() -> None:
    with pytest.raises(CodecError):
        canonical_json(object())
