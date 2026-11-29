from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum, StrEnum

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from multisig_escrow.core import (
    MAX_JSON_BYTES,
    CodecError,
    ValidationError,
    canonical_bytes,
    canonical_hash,
    canonical_json,
    strict_loads,
)
from multisig_escrow.core.validation import require_json_depth


class Colour(StrEnum):
    RED = "red"


class Number(Enum):
    ONE = 1


def test_json_scalars_and_extensions() -> None:
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    value = {
        "none": None,
        "bool": True,
        "int": 2**200,
        "str": "hello",
        "bytes": b"\x00\xff",
        "time": stamp,
        "strenum": Colour.RED,
        "enum": Number.ONE,
        "sequence": (1, 2),
    }
    text = canonical_json(value)
    assert '"$bytes":"00ff"' in text
    assert '"$time":"2026-01-01T00:00:00Z"' in text
    assert '"strenum":"red"' in text
    assert '"enum":1' in text
    assert canonical_bytes(value) == text.encode()
    assert canonical_hash(value) == canonical_hash(dict(reversed(list(value.items()))))


def test_canonical_rejects_non_json_types() -> None:
    for value in (1.5, {1: "x"}, {"x": {1, 2}}, object(), bytearray(b"x")):
        with pytest.raises(CodecError):
            canonical_json(value)


def test_canonical_uses_to_canonical() -> None:
    class Custom:
        def to_canonical(self) -> object:
            return {"x": 1}

    assert canonical_json(Custom()) == '{"x":1}'


def test_canonical_rejects_bad_timestamp() -> None:
    with pytest.raises(ValidationError):
        canonical_json(datetime(2026, 1, 1))


def test_strict_loads_rejects_ambiguous_json() -> None:
    for value in (
        '{"a":1,"a":2}',
        '{"a":1.0}',
        '{"a":NaN}',
        '{"a":Infinity}',
        '{"a":-Infinity}',
        '{"a":',
    ):
        with pytest.raises(CodecError):
            strict_loads(value)
    assert strict_loads("[]") == []
    assert strict_loads("null") is None
    assert strict_loads("true") is True
    assert strict_loads("1") == 1
    assert strict_loads('"x"') == "x"


def test_strict_loads_rejects_bad_inputs() -> None:
    for value in (object(), bytearray(b"{}"), b"\xff"):
        with pytest.raises(CodecError):
            strict_loads(value)  # type: ignore[arg-type]


def test_strict_loads_size_limits() -> None:
    payload = "[" + "0," * (MAX_JSON_BYTES // 2) + "0]"
    with pytest.raises(CodecError):
        strict_loads(payload)
    with pytest.raises(CodecError):
        canonical_json(payload)


def test_json_depth_boundaries() -> None:
    accepted: object = 0
    for _ in range(64):
        accepted = [accepted]
    require_json_depth(accepted)
    canonical_json(accepted)
    rejected: object = 0
    for _ in range(65):
        rejected = [rejected]
    with pytest.raises(CodecError):
        require_json_depth(rejected)
    with pytest.raises(CodecError):
        canonical_json(rejected)
    with pytest.raises(CodecError):
        require_json_depth({1: 2})
    with pytest.raises(CodecError):
        require_json_depth([object()])


@settings(max_examples=150)
@given(
    st.recursive(
        st.none()
        | st.booleans()
        | st.integers(min_value=-(2**63), max_value=2**63)
        | st.text(max_size=24),
        lambda children: st.lists(children, max_size=5)
        | st.dictionaries(st.text(max_size=12), children, max_size=5),
        max_leaves=40,
    )
)
def test_canonical_json_round_trip(value: object) -> None:
    assert strict_loads(canonical_json(value)) == value


@settings(max_examples=300)
@given(st.binary(max_size=512))
def test_strict_loads_is_total(data: bytes) -> None:
    try:
        strict_loads(data)
    except CodecError:
        pass


def test_strict_loads_wraps_huge_integer() -> None:
    with pytest.raises(CodecError):
        strict_loads("1" + "0" * 5000)
